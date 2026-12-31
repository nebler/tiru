// Instruction-level test cases and the static ELF that runs a batch of them.
//
// Each case is a function `case_k` called from _start. It saves x30, points sp at its output block, sets NZCV
// (cmp xzr, xzr; ccmp xzr, #0, #nzcv, ne), loads q0-q31 and x0-x30 from its state block, runs the random
// sequence, stores x0-x30, NZCV and q0-q31 to the output block and writes the output block and its 512-byte memory
// region to stdout. The same ELF runs natively (arm64 Linux in Docker) and translated by tiru; the outputs must be
// byte-identical.
use crate::elf::{write_exec, DATA_VA, TEXT_VA};
use crate::gen::{mem_ok, Ctx, Fix, GenOpts, Insn, REGION};
use crate::rng::Rng;

pub const REC: usize = 768 + REGION as usize;
pub const START_MAGIC: u32 = 0x5452_5354; // "TRST"
pub const END_MAGIC: u32 = 0x5452_454E; // "TREN"
const NLIT: usize = 8;
const BLOCK: u64 = 2048; // per-case data: state (768) + memory region (512) + output (768)

#[derive(Clone, Debug, PartialEq)]
pub enum RunState {
    Done(Vec<u8>),
    Trapped,
    NotRun,
}

/// parse stdout produced by `build_marked`: each case writes `[START_MAGIC, k]` before running its sequence
/// and `[END_MAGIC, k]` followed by `REC` bytes after completing.
pub fn parse_marked(out: &[u8], n: usize) -> Vec<RunState> {
    let mut res = vec![RunState::NotRun; n];
    let mut pos = 0usize;
    for (k, slot) in res.iter_mut().enumerate() {
        if pos + 8 > out.len() {
            break;
        }
        let sm = u32::from_le_bytes(out[pos..pos + 4].try_into().unwrap());
        let si = u32::from_le_bytes(out[pos + 4..pos + 8].try_into().unwrap());
        if sm != START_MAGIC || si != k as u32 {
            break;
        }
        pos += 8;
        if pos + 8 + REC > out.len() {
            *slot = RunState::Trapped;
            break;
        }
        let em = u32::from_le_bytes(out[pos..pos + 4].try_into().unwrap());
        let ei = u32::from_le_bytes(out[pos + 4..pos + 8].try_into().unwrap());
        if em != END_MAGIC || ei != k as u32 {
            *slot = RunState::Trapped;
            break;
        }
        pos += 8;
        *slot = RunState::Done(out[pos..pos + REC].to_vec());
        pos += REC;
    }
    res
}

#[derive(Clone)]
pub struct Case {
    pub seed: u64,
    pub x: [u64; 31],
    pub v: [[u64; 2]; 32],
    pub nzcv: u32,
    pub ptrs: Vec<u8>,
    pub idx: Vec<(u8, u64)>,
    pub off0: [i64; 32],
    pub mem: Vec<u8>,
    pub lit: Vec<u8>,
    pub seq: Vec<Insn>,
}

/// integer values that hit edge cases of flags, shifts, extensions and division
fn ival(r: &mut Rng) -> u64 {
    match r.u32(12) {
        0 => r.pick(&[
            0,
            1,
            2,
            u64::MAX,
            u64::MAX - 1,
            0x7FFF_FFFF,
            0x8000_0000,
            0xFFFF_FFFF,
            0x1_0000_0000,
            0x8000_0000_0000_0000,
            0x7FFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_8000_0000,
        ]),
        1 => r.below(64),
        2 => (r.below(64) as i64 - 32) as u64,
        3 => 1u64 << r.below(64),
        4 => (1u64 << r.below(64)).wrapping_sub(1),
        5 => r.next() & 0xFFFF_FFFF,
        6 => (r.next() as u32 as i32) as i64 as u64,
        7 => r.pick(&[
            0x80,
            0xFF,
            0x7F,
            0x8000,
            0xFFFF,
            0x7FFF,
            0xFFFF_FF80,
            0xFFFF_FFFF_FFFF_FF80,
        ]),
        _ => r.next(),
    }
}
/// FP bit patterns: signed zeros, infinities, quiet and signalling NaNs with payloads, subnormals, halfway cases
pub fn dval(r: &mut Rng) -> u64 {
    match r.u32(4) {
        0 => r.pick(&[
            0u64,
            0x8000_0000_0000_0000,
            0x7FF0_0000_0000_0000,
            0xFFF0_0000_0000_0000,
            0x7FF8_0000_0000_0000,
            0xFFF8_0000_0000_0000,
            0x7FF8_0000_0000_1234,
            0x7FF0_0000_0000_0001,
            0x7FF4_0000_0000_0000,
            0xFFF0_0000_0000_5678,
            1,
            0x000F_FFFF_FFFF_FFFF,
            0x0010_0000_0000_0000,
            0x7FEF_FFFF_FFFF_FFFF,
            0x8000_0000_0000_0001,
        ]),
        1 => r
            .pick(&[
                1.0f64,
                -1.0,
                0.5,
                1.5,
                2.5,
                -2.5,
                -0.5,
                0.49999999999999994,
                2147483647.0,
                2147483648.0,
                -2147483648.0,
                -2147483649.0,
                4294967295.0,
                4294967296.0,
                9.223372036854776e18,
                -9.223372036854776e18,
                1.8446744073709552e19,
                1e300,
                -1e-300,
                3.0,
                255.5,
                -7.25,
                1e10,
            ])
            .to_bits(),
        2 => (r.range(-300, 300) as f64 / r.pick(&[1.0, 2.0, 4.0, 3.0, 10.0])).to_bits(),
        _ => {
            let e = r.range(900, 1150) as u64;
            (r.next() & 0x800F_FFFF_FFFF_FFFF) | e << 52
        }
    }
}
pub fn sval(r: &mut Rng) -> u32 {
    match r.u32(4) {
        0 => r.pick(&[
            0u32,
            0x8000_0000,
            0x7F80_0000,
            0xFF80_0000,
            0x7FC0_0000,
            0xFFC0_0000,
            0x7FC0_1234,
            0x7F80_0001,
            0x7FA0_0000,
            0xFF80_5678,
            1,
            0x007F_FFFF,
            0x0080_0000,
            0x7F7F_FFFF,
            0x8000_0001,
        ]),
        1 => r
            .pick(&[
                1.0f32,
                -1.0,
                0.5,
                1.5,
                2.5,
                -2.5,
                -0.5,
                0.49999997,
                2147483648.0,
                -2147483648.0,
                4294967296.0,
                9.223372e18,
                1.8446744e19,
                3.0e38,
                255.5,
                -7.25,
                16777217.0,
            ])
            .to_bits(),
        2 => (r.range(-300, 300) as f32 / r.pick(&[1.0, 2.0, 4.0, 3.0])).to_bits(),
        _ => {
            let e = r.range(100, 160) as u32;
            (r.next() as u32 & 0x807F_FFFF) | e << 23
        }
    }
}
fn vhalf(r: &mut Rng) -> u64 {
    match r.u32(5) {
        0 => dval(r),
        1 => sval(r) as u64 | (sval(r) as u64) << 32,
        2 => {
            let a = ival(r) & 0xFFFF;
            let b = ival(r) & 0xFFFF;
            a | b << 16 | (r.next() << 32)
        }
        3 => {
            let mut v = 0u64;
            for k in 0..8 {
                v |= r.pick(&[0u64, 1, 0x7F, 0x80, 0xFF, 0xFE, 0x40]) << (8 * k)
            }
            v
        }
        _ => r.next(),
    }
}

impl Case {
    pub fn gen(seed: u64, len: usize, only: &[String]) -> Case {
        Case::gen_with(seed, len, only, GenOpts::default())
    }
    pub fn gen_with(seed: u64, len: usize, only: &[String], opts: GenOpts) -> Case {
        let mut r = Rng::new(seed);
        let mut x = [0u64; 31];
        for v in x.iter_mut() {
            *v = ival(&mut r)
        }
        let mut v = [[0u64; 2]; 32];
        for q in v.iter_mut() {
            *q = [vhalf(&mut r), vhalf(&mut r)]
        }
        let nzcv = r.u32(16);
        // two or three pointer registers and two index registers, all distinct
        let mut regs: Vec<u8> = (0..31).collect();
        for k in 0..30 {
            let j = k + r.below((31 - k) as u64) as usize;
            regs.swap(k, j)
        }
        let np = 2 + r.u32(2) as usize;
        let ptrs: Vec<u8> = regs[..np].to_vec();
        let mut off0 = [0i64; 32];
        for &p in &ptrs {
            off0[p as usize] = if r.chance(2, 3) {
                r.range(4, 28) * 16
            } else {
                r.range(32, 480)
            }
        }
        let idx: Vec<(u8, u64)> = regs[np..np + 2]
            .iter()
            .map(|&q| {
                (
                    q,
                    match r.u32(5) {
                        0 => r.range(0, 24) as u64,
                        1 => (r.range(-8, 8) * 8) as u64,
                        2 => r.pick(&[16u64, 32, 48, 64]),
                        3 => (r.next() & 0xFFFF_FFFF_0000_0000) | r.range(0, 32) as u64,
                        _ => (r.next() & 0xFFFF_FFFF_0000_0000) | (r.range(-16, -1) as u32) as u64,
                    },
                )
            })
            .collect();
        let mem: Vec<u8> = (0..REGION).map(|_| r.next() as u8).collect();
        let lit: Vec<u8> = (0..NLIT * 16).map(|_| r.next() as u8).collect();
        let mut seq = Vec::new();
        {
            let mut c = Ctx {
                r: &mut r,
                ptrs: ptrs.clone(),
                idx: idx.clone(),
                off: off0,
                nlit: NLIT,
                only: only.to_vec(),
                opts,
            };
            while seq.len() < len {
                let want_pair = (c.only.is_empty() || c.only.iter().any(|o| o == "atomic"))
                    && c.r.chance(1, 40);
                if want_pair {
                    if let Some(p) = c.excl_pair() {
                        seq.extend(p);
                        continue;
                    }
                }
                seq.push(c.insn());
            }
        }
        Case {
            seed,
            x,
            v,
            nzcv,
            ptrs,
            idx,
            off0,
            mem,
            lit,
            seq,
        }
    }
    pub fn with_seq(&self, seq: Vec<Insn>) -> Case {
        Case {
            seq,
            ..self.clone()
        }
    }
    pub fn valid(&self) -> bool {
        mem_ok(&self.seq, &self.off0)
    }
    fn init_x(&self, k: usize, base: u64) -> [u64; 31] {
        let mut x = self.x;
        for &p in &self.ptrs {
            x[p as usize] = base + region_off(k) + self.off0[p as usize] as u64
        }
        for &(q, v) in &self.idx {
            x[q as usize] = v
        }
        x
    }
    /// initial register values as the case sees them (case slot k of a batch)
    pub fn initial(&self, k: usize) -> [u64; 31] {
        self.init_x(k, DATA_VA)
    }
}

fn state_off(k: usize) -> u64 {
    64 + k as u64 * BLOCK
}
fn region_off(k: usize) -> u64 {
    state_off(k) + 768
}
fn out_off(k: usize) -> u64 {
    state_off(k) + 768 + REGION as u64
}

// ---------------------------------------------------------------------- tiny assembler for the harness
struct Asm {
    w: Vec<u32>,
}
impl Asm {
    fn pc(&self) -> u64 {
        TEXT_VA + 4 * self.w.len() as u64
    }
    fn e(&mut self, w: u32) {
        self.w.push(w)
    }
    /// rd = absolute address a (adrp + add)
    fn addr(&mut self, rd: u32, a: u64) {
        let pg = ((a >> 12) as i64 - (self.pc() >> 12) as i64) as u32 & 0x1F_FFFF;
        self.e(0x9000_0000 | (pg & 3) << 29 | (pg >> 2) << 5 | rd);
        self.e(0x9100_0000 | ((a & 0xFFF) as u32) << 10 | rd << 5 | rd);
    }
    fn movz(&mut self, rd: u32, imm: u32) {
        self.e(0xD280_0000 | imm << 5 | rd)
    }
}

/// build one ELF running `cases` in order (raw 1280-byte records per case, used by suite-gen)
pub fn build(cases: &[Case]) -> Vec<u8> {
    build_inner(cases, false)
}

/// build one ELF running `cases` in order with per-case `[START_MAGIC, k]` and `[END_MAGIC, k]`
/// markers around each case so a trap in case k is cleanly distinguished from cases k+1.. that never ran
pub fn build_marked(cases: &[Case]) -> Vec<u8> {
    build_inner(cases, true)
}

fn build_inner(cases: &[Case], marked: bool) -> Vec<u8> {
    let mut a = Asm { w: Vec::new() };
    let mut entries = Vec::new();
    let slot = DATA_VA;
    let markers_off = 64 + cases.len() as u64 * BLOCK;
    for (k, c) in cases.iter().enumerate() {
        entries.push(a.pc());
        let st = DATA_VA + state_off(k);
        let out = DATA_VA + out_off(k);
        let reg = DATA_VA + region_off(k);
        a.addr(16, slot);
        a.e(0xF900_0000 | 16 << 5 | 30); // str x30, [x16]
        a.addr(16, out);
        a.e(0x9100_0000 | 16 << 5 | 31); // mov sp, x16
        if marked {
            a.movz(0, 1);
            a.addr(1, DATA_VA + markers_off + 16 * k as u64);
            a.movz(2, 8);
            a.movz(8, 64);
            a.e(0xD400_0001); // write(1, start_marker, 8)
        }
        a.e(0xEB1F_03FF); // cmp xzr, xzr
        a.e(0xFA40_0800 | 1 << 12 | 31 << 5 | c.nzcv); // ccmp xzr, #0, #nzcv, ne
        a.addr(0, st);
        a.e(0x9100_0000 | 256 << 10 | 1); // add x1, x0, #256
        for q in 0..16 {
            a.e(0xACC0_0000 | 2 << 15 | (2 * q + 1) << 10 | 1 << 5 | 2 * q)
        } // ldp q, q, [x1], #32
        for p in 0..15u32 {
            let r1 = 2 * p + 1;
            a.e(0xA940_0000 | (((8 + 16 * p) / 8) << 15) | (r1 + 1) << 10 | r1)
        } // ldp x(r1), x(r1+1), [x0, #8+16p]
        a.e(0xF940_0000); // ldr x0, [x0]
                          // the sequence
        let n = c.seq.len();
        let seq_at = a.w.len();
        for _ in 0..n {
            a.e(0)
        }
        // dump
        for p in 0..15u32 {
            a.e(0xA900_0000 | (2 * p) << 15 | (2 * p + 1) << 10 | 31 << 5 | 2 * p)
        } // stp x2p, x2p+1, [sp, #16p]
        a.e(0xF900_0000 | 30 << 10 | 31 << 5 | 30); // str x30, [sp, #240]
        a.e(0xD53B_4200);
        a.e(0xF900_0000 | 31 << 10 | 31 << 5); // mrs x0, nzcv ; str x0, [sp, #248]
        a.e(0x9100_0000 | 256 << 10 | 31 << 5 | 1); // add x1, sp, #256
        for q in 0..16 {
            a.e(0xAC80_0000 | 2 << 15 | (2 * q + 1) << 10 | 1 << 5 | 2 * q)
        } // stp q, q, [x1], #32
        if marked {
            a.movz(0, 1);
            a.addr(1, DATA_VA + markers_off + 16 * k as u64 + 8);
            a.movz(2, 8);
            a.movz(8, 64);
            a.e(0xD400_0001); // write(1, end_marker, 8)
        }
        a.movz(0, 1);
        a.e(0x9100_0000 | 31 << 5 | 1);
        a.movz(2, 768);
        a.movz(8, 64);
        a.e(0xD400_0001); // write(1, sp, 768)
        a.movz(0, 1);
        a.addr(1, reg);
        a.movz(2, REGION as u32);
        a.movz(8, 64);
        a.e(0xD400_0001); // write(1, region, 512)
        a.addr(16, slot);
        a.e(0xF940_0000 | 16 << 5 | 30);
        a.e(0xD65F_03C0); // ldr x30, [x16] ; ret
        while a.w.len() % 4 != 0 {
            a.e(0xD503_201F)
        }
        let pool = a.w.len();
        for ch in c.lit.chunks(4) {
            a.e(u32::from_le_bytes(ch.try_into().unwrap()))
        }
        // place the sequence now that the pool and the end of the sequence are known
        for (i, ins) in c.seq.iter().enumerate() {
            let here = (seq_at + i) as i64 * 4;
            let off = match ins.fix {
                Fix::None => 0,
                Fix::Br { skip, .. } => ((seq_at + target(&c.seq, i, skip)) as i64 * 4) - here,
                Fix::Lit { slot } => (pool as i64 * 4 + 16 * slot as i64) - here,
            };
            a.w[seq_at + i] = ins.render(off).0;
        }
    }
    let entry = a.pc();
    for &e in &entries {
        let d = ((e as i64 - a.pc() as i64) >> 2) as u32;
        a.e(0x9400_0000 | (d & 0x3FF_FFFF))
    }
    a.movz(0, 0);
    a.movz(8, 93);
    a.e(0xD400_0001);
    let data_len = (markers_off + if marked { cases.len() as u64 * 16 } else { 0 }) as usize;
    let mut data = vec![0u8; data_len];
    for (k, c) in cases.iter().enumerate() {
        let x = c.init_x(k, DATA_VA);
        let s = state_off(k) as usize;
        for (i, v) in x.iter().enumerate() {
            data[s + 8 * i..s + 8 * i + 8].copy_from_slice(&v.to_le_bytes())
        }
        for (i, q) in c.v.iter().enumerate() {
            let o = s + 256 + 16 * i;
            data[o..o + 8].copy_from_slice(&q[0].to_le_bytes());
            data[o + 8..o + 16].copy_from_slice(&q[1].to_le_bytes())
        }
        let m = region_off(k) as usize;
        data[m..m + REGION as usize].copy_from_slice(&c.mem);
        if marked {
            let mo = markers_off as usize + 16 * k;
            data[mo..mo + 4].copy_from_slice(&START_MAGIC.to_le_bytes());
            data[mo + 4..mo + 8].copy_from_slice(&(k as u32).to_le_bytes());
            data[mo + 8..mo + 12].copy_from_slice(&END_MAGIC.to_le_bytes());
            data[mo + 12..mo + 16].copy_from_slice(&(k as u32).to_le_bytes());
        }
    }
    write_exec(&a.w, &data, 0, entry)
}

/// the sequence as text, branch targets and literal slots resolved as in `build`
pub fn listing(c: &Case) -> Vec<String> {
    let n = c.seq.len();
    c.seq
        .iter()
        .enumerate()
        .map(|(i, ins)| match ins.fix {
            Fix::None => format!("{:08x}  {}", ins.word, ins.text),
            Fix::Br { skip, .. } => {
                let t = target(&c.seq, i, skip);
                let (w, s) = ins.render((t - i) as i64 * 4);
                format!(
                    "{:08x}  {}{}",
                    w,
                    s,
                    if t == n { "   (to the end)" } else { "" }
                )
            }
            Fix::Lit { slot } => format!("{:08x}  {}<literal slot {}>", ins.word, ins.text, slot),
        })
        .collect()
}

/// human-readable differences between two output records
pub fn diff(c: &Case, k: usize, native: &[u8], tiru: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if native.len() < REC || tiru.len() < REC {
        out.push(format!(
            "output length: native {} bytes, tiru {} bytes (want {})",
            native.len(),
            tiru.len(),
            REC
        ));
        if native.len() < REC || tiru.len() < REC {
            return out;
        }
    }
    let u = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let init = c.initial(k);
    for (i, iv) in init.iter().enumerate() {
        let (a, b) = (u(native, 8 * i), u(tiru, 8 * i));
        if a != b {
            out.push(format!(
                "x{}: native {:#018x} tiru {:#018x} (initial {:#x})",
                i, a, b, iv
            ))
        }
    }
    let (a, b) = (u(native, 248), u(tiru, 248));
    if a != b {
        let f = |v: u64| {
            format!(
                "{}{}{}{}",
                if v >> 31 & 1 == 1 { 'N' } else { 'n' },
                if v >> 30 & 1 == 1 { 'Z' } else { 'z' },
                if v >> 29 & 1 == 1 { 'C' } else { 'c' },
                if v >> 28 & 1 == 1 { 'V' } else { 'v' }
            )
        };
        out.push(format!(
            "nzcv: native {} tiru {} (initial {})",
            f(a),
            f(b),
            f((c.nzcv as u64) << 28)
        ))
    }
    for i in 0..32 {
        let o = 256 + 16 * i;
        let (a0, a1, b0, b1) = (u(native, o), u(native, o + 8), u(tiru, o), u(tiru, o + 8));
        if (a0, a1) != (b0, b1) {
            out.push(format!(
                "v{}: native {:016x}:{:016x} tiru {:016x}:{:016x} (hi:lo; initial {:016x}:{:016x})",
                i, a1, a0, b1, b0, c.v[i][1], c.v[i][0]
            ))
        }
    }
    for j in 0..REGION as usize {
        if native[768 + j] != tiru[768 + j] {
            out.push(format!(
                "mem[{}]: native {:02x} tiru {:02x} (initial {:02x})",
                j,
                native[768 + j],
                tiru[768 + j],
                c.mem[j]
            ));
            if out.len() > 40 {
                break;
            }
        }
    }
    out
}

/// index a forward branch at i lands on: `skip` instructions further, never between a load-exclusive and its
/// store-exclusive (a store-exclusive reached without its load fails natively; tiru models one thread)
pub fn target(seq: &[Insn], i: usize, skip: usize) -> usize {
    let t = (i + 1 + skip).min(seq.len());
    if t < seq.len() && seq[t].class == "excl-store" {
        t + 1
    } else {
        t
    }
}
