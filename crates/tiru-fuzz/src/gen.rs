// Random A64 instructions, one generator per encoding class that tiru's lifter claims to support (crates/tiru/src/
// lift.rs). Every instruction carries its encoding, LLVM-syntax text (checked against a real assembler by
// `tiru-fuzz selfcheck`), and, for memory accesses, the bytes it touches relative to its base register so a case
// (or a minimised case) can be checked to stay inside its memory region.
//
// Register roles inside a case: pointer registers hold addresses inside the case's memory region and are only
// changed by address writeback; index registers hold fixed small values (register-offset addressing, post-index by
// register); every other x register and all of v0-v31 and NZCV are free. SP is never written by test code.
use crate::rng::Rng;

/// bytes of memory each case owns
pub const REGION: i64 = 512;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Field {
    Imm19,
    Imm14,
    Imm26,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Fix {
    None,
    /// forward branch over the next `skip` instructions (clamped to the end of the sequence)
    Br {
        field: Field,
        skip: usize,
    },
    /// pc-relative literal load of 16-byte literal-pool slot `slot`
    Lit {
        slot: usize,
    },
}

/// memory touched by an instruction: [base+lo, base+hi), then base += wb. `align`: required alignment of base+lo
#[derive(Clone, Debug, PartialEq)]
pub struct Mem {
    pub base: u8,
    pub lo: i64,
    pub hi: i64,
    pub wb: i64,
    pub align: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Insn {
    pub word: u32,
    pub text: String,
    pub fix: Fix,
    pub mem: Option<Mem>,
    pub class: &'static str,
}

impl Insn {
    fn new(class: &'static str, word: u32, text: String) -> Insn {
        Insn {
            word,
            text,
            fix: Fix::None,
            mem: None,
            class,
        }
    }
    /// the final word and text, given the byte offset from this instruction to its branch target / literal
    pub fn render(&self, off: i64) -> (u32, String) {
        let field = match self.fix {
            Fix::None => return (self.word, self.text.clone()),
            Fix::Br { field, .. } => field,
            Fix::Lit { .. } => Field::Imm19,
        };
        let imm = (off >> 2) as u32;
        let w = match field {
            Field::Imm19 => self.word | ((imm & 0x7FFFF) << 5),
            Field::Imm14 => self.word | ((imm & 0x3FFF) << 5),
            Field::Imm26 => self.word | (imm & 0x3FF_FFFF),
        };
        (w, format!("{}#{}", self.text, off))
    }
}

pub const CLASSES: &[&str] = &[
    "int", "flags", "branch", "ldst", "atomic", "fp", "fpconv", "simd", "simdldst",
];
const WEIGHTS: &[u32] = &[30, 18, 8, 18, 6, 18, 10, 26, 8];

#[derive(Clone, Copy, Debug)]
pub struct GenOpts {
    /// Emit extended SIMD forms (vector FP compares/conversions/fsqrt and 2-4 reg tbl/tbx).
    /// Enabled for fuzzing and selfcheck; disabled only for suite-gen's legacy expected.json ELFs.
    pub extended_simd: bool,
}

impl Default for GenOpts {
    fn default() -> Self {
        Self {
            extended_simd: true,
        }
    }
}

pub struct Ctx<'a> {
    pub r: &'a mut Rng,
    pub ptrs: Vec<u8>,
    pub idx: Vec<(u8, u64)>,
    /// current offset of each pointer register from the region start (as generation proceeds)
    pub off: [i64; 32],
    pub nlit: usize,
    /// allowed classes (empty = all)
    pub only: Vec<String>,
    pub opts: GenOpts,
}

const COND: [&str; 16] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];
const ARR: [&str; 8] = ["8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d"];
const ELT: [&str; 4] = ["b", "h", "s", "d"];

pub fn rx(r: u8, sf: bool, sp: bool) -> String {
    if r == 31 {
        return (if sp {
            if sf {
                "sp"
            } else {
                "wsp"
            }
        } else if sf {
            "xzr"
        } else {
            "wzr"
        })
        .to_string();
    }
    format!("{}{}", if sf { "x" } else { "w" }, r)
}
fn arr(size: u32, q: bool) -> &'static str {
    ARR[(size * 2 + q as u32) as usize]
}
fn vl(n: u32, a: &str) -> String {
    format!("v{}.{}", n, a)
}
fn fpr(dbl: bool, n: u32) -> String {
    format!("{}{}", if dbl { "d" } else { "s" }, n)
}
fn bsel(sz: u32, n: u32) -> String {
    format!("{}{}", ["b", "h", "s", "d", "q"][sz as usize], n)
}

pub fn ones(n: u32) -> u64 {
    if n >= 64 {
        !0
    } else {
        (1u64 << n) - 1
    }
}
/// A64 DecodeBitMasks (immediate form); None for reserved encodings
pub fn decode_bitmask(n: u32, imms: u32, immr: u32, size: u32) -> Option<u64> {
    let v = (n << 6) | (!imms & 0x3F);
    if v == 0 {
        return None;
    }
    let len = 31 - v.leading_zeros();
    let esize = 1u32 << len;
    if esize > size {
        return None;
    }
    let levels = esize - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let welem = ones(s + 1);
    let rot = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize - r))) & ones(esize)
    };
    let mut out = 0u64;
    let mut i = 0;
    while i < size {
        out |= rot << i;
        i += esize;
    }
    Some(out)
}
/// VFPExpandImm as f64 bits
pub fn fimm(imm8: u32) -> u64 {
    let sign = ((imm8 >> 7) & 1) as u64;
    let b6 = ((imm8 >> 6) & 1) as u64;
    let exp = ((b6 ^ 1) << 10) | (if b6 == 1 { 0xFF << 2 } else { 0 }) | ((imm8 as u64 >> 4) & 3);
    (sign << 63) | (exp << 52) | (((imm8 & 0xF) as u64) << 48)
}
fn fimm_text(imm8: u32) -> String {
    format!("{:?}", f64::from_bits(fimm(imm8)))
}

impl Ctx<'_> {
    fn reserved(&self, r: u8) -> bool {
        self.ptrs.contains(&r) || self.idx.iter().any(|x| x.0 == r)
    }
    /// a writable general register (never a pointer or index register)
    fn g(&mut self) -> u8 {
        loop {
            let r = self.r.u32(31) as u8;
            if !self.reserved(r) {
                return r;
            }
        }
    }
    /// writable, or the zero register
    fn gz(&mut self) -> u8 {
        if self.r.chance(1, 16) {
            31
        } else {
            self.g()
        }
    }
    /// any source register, 31 = zero register
    fn s(&mut self) -> u8 {
        if self.r.chance(1, 16) {
            31
        } else {
            self.r.u32(31) as u8
        }
    }
    fn v(&mut self) -> u32 {
        self.r.u32(32)
    }
    fn cond(&mut self) -> u32 {
        self.r.u32(16)
    }
    fn mem(&mut self, base: u8, lo: i64, hi: i64, wb: i64, align: i64) -> Option<Mem> {
        self.off[base as usize] += wb;
        Some(Mem {
            base,
            lo,
            hi,
            wb,
            align,
        })
    }
    fn ptr(&mut self) -> u8 {
        let k = self.r.below(self.ptrs.len() as u64) as usize;
        self.ptrs[k]
    }
    /// a pointer register whose current offset is a multiple of `align` with room for `n` bytes
    fn aligned_ptr(&mut self, n: i64, align: i64) -> Option<u8> {
        let c: Vec<u8> = self
            .ptrs
            .iter()
            .copied()
            .filter(|&p| {
                self.off[p as usize] % align == 0
                    && self.off[p as usize] + n <= REGION
                    && self.off[p as usize] >= 0
            })
            .collect();
        if c.is_empty() {
            None
        } else {
            Some(c[self.r.below(c.len() as u64) as usize])
        }
    }
    /// a multiple of m in [lo, hi]
    fn mult(&mut self, lo: i64, hi: i64, m: i64) -> Option<i64> {
        let a = lo.div_euclid(m) + if lo.rem_euclid(m) != 0 { 1 } else { 0 };
        let b = hi.div_euclid(m);
        if a > b {
            None
        } else {
            Some(self.r.range(a, b) * m)
        }
    }

    pub fn insn(&mut self) -> Insn {
        loop {
            let k = self.r.weighted(WEIGHTS);
            let cls = CLASSES[k];
            if !self.only.is_empty() && !self.only.iter().any(|o| o == cls) {
                continue;
            }
            let saved = self.off;
            let got = match cls {
                "int" => self.int(),
                "flags" => self.flags(),
                "branch" => self.branch(),
                "ldst" => self.ldst(),
                "atomic" => self.atomic(),
                "fp" => self.fp(),
                "fpconv" => self.fpconv(),
                "simd" => self.simd(),
                _ => self.simd_ldst(),
            };
            match got {
                Some(mut i) => {
                    i.class = cls;
                    return i;
                }
                None => self.off = saved,
            }
        }
    }

    // ------------------------------------------------------------------ integer data processing
    fn int(&mut self) -> Option<Insn> {
        let sf = self.r.bool();
        let size = if sf { 64 } else { 32 };
        let sfw = (sf as u32) << 31;
        let i = |w: u32, t: String| Some(Insn::new("", w, t));
        match self.r.u32(14) {
            0 => {
                // add/sub immediate, no flags (rd may not be SP)
                let op = self.r.u32(2);
                let sh = self.r.u32(2);
                let imm = if self.r.bool() {
                    self.r.u32(16)
                } else {
                    self.r.u32(4096)
                };
                let rd = self.g();
                let rn = self.r.u32(32) as u8;
                i(
                    sfw | op << 30
                        | 0x1100_0000
                        | sh << 22
                        | imm << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, #{}, lsl #{}",
                        ["add", "sub"][op as usize],
                        rx(rd, sf, true),
                        rx(rn, sf, true),
                        imm,
                        sh * 12
                    ),
                )
            }
            1 => {
                // logical immediate
                let opc = self.r.u32(3);
                let n = if sf { self.r.u32(2) } else { 0 };
                let (immr, imms) = (self.r.u32(64) % size, self.r.u32(64));
                let v = decode_bitmask(n, imms, immr, size)?;
                let immr = immr & canon(n, imms);
                let rd = self.g();
                let rn = self.s();
                i(
                    sfw | opc << 29
                        | 0x1200_0000
                        | n << 22
                        | immr << 16
                        | imms << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, #0x{:x}",
                        ["and", "orr", "eor"][opc as usize],
                        rx(rd, sf, true),
                        rx(rn, sf, false),
                        v
                    ),
                )
            }
            2 => {
                // movn / movz / movk
                let opc = self.r.pick(&[0u32, 2, 3]);
                let hw = self.r.u32(if sf { 4 } else { 2 });
                let imm = if self.r.bool() {
                    self.r.u32(65536)
                } else {
                    self.r.pick(&[0, 1, 0xFFFF, 0x8000, 0x7FFF])
                };
                let rd = self.g();
                i(
                    sfw | opc << 29 | 0x1280_0000 | hw << 21 | imm << 5 | rd as u32,
                    format!(
                        "{} {}, #{}, lsl #{}",
                        ["movn", "", "movz", "movk"][opc as usize],
                        rx(rd, sf, false),
                        imm,
                        hw * 16
                    ),
                )
            }
            3 => {
                // sbfm / bfm / ubfm
                let opc = self.r.u32(3);
                let (r, s) = (self.r.u32(size), self.r.u32(size));
                let rd = self.g();
                let rn = self.s();
                i(
                    sfw | opc << 29
                        | 0x1300_0000
                        | (sf as u32) << 22
                        | r << 16
                        | s << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, #{}, #{}",
                        ["sbfm", "bfm", "ubfm"][opc as usize],
                        rx(rd, sf, false),
                        rx(rn, sf, false),
                        r,
                        s
                    ),
                )
            }
            4 => {
                // extr
                let lsb = self.r.u32(size);
                let rd = self.g();
                let rn = self.s();
                let rm = if self.r.chance(1, 4) { rn } else { self.s() };
                i(
                    sfw | 0x1380_0000
                        | (sf as u32) << 22
                        | (rm as u32) << 16
                        | lsb << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "extr {}, {}, {}, #{}",
                        rx(rd, sf, false),
                        rx(rn, sf, false),
                        rx(rm, sf, false),
                        lsb
                    ),
                )
            }
            5 => {
                // adr / adrp (results depend only on the pc: the same ELF runs on both sides)
                // adr targets stay near the case's own code: tiru treats code addresses formed by adr as function entries (a
                // split point), and a failure should not depend on where other cases sit in the ELF
                let p = self.r.u32(2);
                let imm = if p == 0 {
                    if self.r.chance(3, 4) {
                        self.r.range(-32, 32) * 4
                    } else {
                        self.r.range(-(1 << 20), (1 << 20) - 1) | 1
                    }
                } else {
                    self.r.range(-4, 4)
                };
                let rd = self.g();
                let u = imm as u32 & 0x1F_FFFF;
                i(
                    p << 31 | (u & 3) << 29 | 0x1000_0000 | (u >> 2) << 5 | rd as u32,
                    if p == 0 {
                        format!("adr {}, #{}", rx(rd, true, false), imm)
                    } else {
                        format!("adrp {}, #{}", rx(rd, true, false), imm * 4096)
                    },
                )
            }
            6 => {
                // logical shifted register (no flags)
                let opc = self.r.u32(3);
                let nb = self.r.u32(2);
                let sh = self.r.u32(4);
                let amt = if self.r.bool() {
                    self.r.u32(4)
                } else {
                    self.r.u32(size)
                };
                let rd = self.gz();
                let rn = self.s();
                let rm = self.s();
                let m = [["and", "bic"], ["orr", "orn"], ["eor", "eon"]][opc as usize][nb as usize];
                i(
                    sfw | opc << 29
                        | 0x0A00_0000
                        | sh << 22
                        | nb << 21
                        | (rm as u32) << 16
                        | amt << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, {}, {} #{}",
                        m,
                        rx(rd, sf, false),
                        rx(rn, sf, false),
                        rx(rm, sf, false),
                        ["lsl", "lsr", "asr", "ror"][sh as usize],
                        amt
                    ),
                )
            }
            7 => {
                // add/sub shifted register, no flags
                let op = self.r.u32(2);
                let sh = self.r.u32(3);
                let amt = if self.r.bool() {
                    self.r.u32(4)
                } else {
                    self.r.u32(size)
                };
                let rd = self.gz();
                let rn = self.s();
                let rm = self.s();
                i(
                    sfw | op << 30
                        | 0x0B00_0000
                        | sh << 22
                        | (rm as u32) << 16
                        | amt << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, {}, {} #{}",
                        ["add", "sub"][op as usize],
                        rx(rd, sf, false),
                        rx(rn, sf, false),
                        rx(rm, sf, false),
                        ["lsl", "lsr", "asr"][sh as usize],
                        amt
                    ),
                )
            }
            8 => {
                // add/sub extended register, no flags (rd may not be SP)
                let op = self.r.u32(2);
                let opt = self.r.u32(8);
                let amt = self.r.u32(5);
                let rd = self.g();
                let rn = self.r.u32(32) as u8;
                let rm = self.s();
                let rmx = sf && (opt & 3) == 3;
                i(
                    sfw | op << 30
                        | 0x0B20_0000
                        | (rm as u32) << 16
                        | opt << 13
                        | amt << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, {}, {} #{}",
                        ["add", "sub"][op as usize],
                        rx(rd, sf, true),
                        rx(rn, sf, true),
                        rx(rm, rmx, false),
                        ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"]
                            [opt as usize],
                        amt
                    ),
                )
            }
            9 => {
                // udiv sdiv lslv lsrv asrv rorv
                let opc = self.r.pick(&[2u32, 3, 8, 9, 10, 11]);
                let rd = self.gz();
                let rn = self.s();
                let rm = self.s();
                let m = match opc {
                    2 => "udiv",
                    3 => "sdiv",
                    8 => "lsl",
                    9 => "lsr",
                    10 => "asr",
                    _ => "ror",
                };
                i(
                    sfw | 0x1AC0_0000
                        | (rm as u32) << 16
                        | opc << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, {}",
                        m,
                        rx(rd, sf, false),
                        rx(rn, sf, false),
                        rx(rm, sf, false)
                    ),
                )
            }
            10 => {
                // rbit rev16 rev32/rev rev clz cls
                let opc = if sf {
                    self.r.u32(6)
                } else {
                    self.r.pick(&[0u32, 1, 2, 4, 5])
                };
                let rd = self.gz();
                let rn = self.s();
                let m = match (opc, sf) {
                    (0, _) => "rbit",
                    (1, _) => "rev16",
                    (2, true) => "rev32",
                    (2, false) | (3, _) => "rev",
                    (4, _) => "clz",
                    _ => "cls",
                };
                i(
                    sfw | 0x5AC0_0000 | opc << 10 | (rn as u32) << 5 | rd as u32,
                    format!("{} {}, {}", m, rx(rd, sf, false), rx(rn, sf, false)),
                )
            }
            11 => {
                // madd msub (32/64), smaddl smsubl umaddl umsubl smulh umulh (64)
                let rd = self.gz();
                let rn = self.s();
                let rm = self.s();
                let ra = self.s();
                let o0 = self.r.u32(2);
                match self.r.u32(4) {
                    0 => i(
                        sfw | 0x1B00_0000
                            | (rm as u32) << 16
                            | o0 << 15
                            | (ra as u32) << 10
                            | (rn as u32) << 5
                            | rd as u32,
                        format!(
                            "{} {}, {}, {}, {}",
                            ["madd", "msub"][o0 as usize],
                            rx(rd, sf, false),
                            rx(rn, sf, false),
                            rx(rm, sf, false),
                            rx(ra, sf, false)
                        ),
                    ),
                    1 | 2 => {
                        let op31 = self.r.pick(&[1u32, 5]);
                        i(
                            1 << 31
                                | 0x1B00_0000
                                | op31 << 21
                                | (rm as u32) << 16
                                | o0 << 15
                                | (ra as u32) << 10
                                | (rn as u32) << 5
                                | rd as u32,
                            format!(
                                "{}{} {}, {}, {}, {}",
                                if op31 == 1 { "s" } else { "u" },
                                ["maddl", "msubl"][o0 as usize],
                                rx(rd, true, false),
                                rx(rn, false, false),
                                rx(rm, false, false),
                                rx(ra, true, false)
                            ),
                        )
                    }
                    _ => {
                        let op31 = self.r.pick(&[2u32, 6]);
                        i(
                            1 << 31
                                | 0x1B00_0000
                                | op31 << 21
                                | (rm as u32) << 16
                                | 31 << 10
                                | (rn as u32) << 5
                                | rd as u32,
                            format!(
                                "{} {}, {}, {}",
                                if op31 == 2 { "smulh" } else { "umulh" },
                                rx(rd, true, false),
                                rx(rn, true, false),
                                rx(rm, true, false)
                            ),
                        )
                    }
                }
            }
            12 => {
                // msr/mrs tpidr_el0
                if self.r.bool() {
                    let rt = self.s();
                    i(
                        0xD51B_D040 | rt as u32,
                        format!("msr tpidr_el0, {}", rx(rt, true, false)),
                    )
                } else {
                    let rt = self.g();
                    i(
                        0xD53B_D040 | rt as u32,
                        format!("mrs {}, tpidr_el0", rx(rt, true, false)),
                    )
                }
            }
            _ => i(0xD503_201F, "nop".into()),
        }
    }

    // ------------------------------------------------------------------ flag setters and users
    fn flags(&mut self) -> Option<Insn> {
        let sf = self.r.bool();
        let size = if sf { 64 } else { 32 };
        let sfw = (sf as u32) << 31;
        let i = |w: u32, t: String| Some(Insn::new("", w, t));
        match self.r.u32(10) {
            0 => {
                // adds/subs immediate (cmp/cmn when rd = zr)
                let op = self.r.u32(2);
                let sh = self.r.u32(2);
                let imm = if self.r.bool() {
                    self.r.u32(8)
                } else {
                    self.r.u32(4096)
                };
                let rd = self.gz();
                let rn = self.r.u32(32) as u8;
                i(
                    sfw | op << 30
                        | 1 << 29
                        | 0x1100_0000
                        | sh << 22
                        | imm << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, #{}, lsl #{}",
                        ["adds", "subs"][op as usize],
                        rx(rd, sf, false),
                        rx(rn, sf, true),
                        imm,
                        sh * 12
                    ),
                )
            }
            1 => {
                // adds/subs shifted register
                let op = self.r.u32(2);
                let sh = self.r.u32(3);
                let amt = if self.r.chance(2, 3) {
                    0
                } else {
                    self.r.u32(size)
                };
                let rd = self.gz();
                let rn = self.s();
                let rm = self.s();
                i(
                    sfw | op << 30
                        | 1 << 29
                        | 0x0B00_0000
                        | sh << 22
                        | (rm as u32) << 16
                        | amt << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, {}, {} #{}",
                        ["adds", "subs"][op as usize],
                        rx(rd, sf, false),
                        rx(rn, sf, false),
                        rx(rm, sf, false),
                        ["lsl", "lsr", "asr"][sh as usize],
                        amt
                    ),
                )
            }
            2 => {
                // adds/subs extended register
                let op = self.r.u32(2);
                let opt = self.r.u32(8);
                let amt = self.r.u32(5);
                let rd = self.gz();
                let rn = self.r.u32(32) as u8;
                let rm = self.s();
                i(
                    sfw | op << 30
                        | 1 << 29
                        | 0x0B20_0000
                        | (rm as u32) << 16
                        | opt << 13
                        | amt << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, {}, {} #{}",
                        ["adds", "subs"][op as usize],
                        rx(rd, sf, false),
                        rx(rn, sf, true),
                        rx(rm, sf && (opt & 3) == 3, false),
                        ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"]
                            [opt as usize],
                        amt
                    ),
                )
            }
            3 => {
                // ands immediate / ands bics shifted
                let rd = self.gz();
                let rn = self.s();
                if self.r.bool() {
                    let n = if sf { self.r.u32(2) } else { 0 };
                    let (immr, imms) = (self.r.u32(64) % size, self.r.u32(64));
                    let v = decode_bitmask(n, imms, immr, size)?;
                    let immr = immr & canon(n, imms);
                    i(
                        sfw | 3 << 29
                            | 0x1200_0000
                            | n << 22
                            | immr << 16
                            | imms << 10
                            | (rn as u32) << 5
                            | rd as u32,
                        format!(
                            "ands {}, {}, #0x{:x}",
                            rx(rd, sf, false),
                            rx(rn, sf, false),
                            v
                        ),
                    )
                } else {
                    let nb = self.r.u32(2);
                    let sh = self.r.u32(4);
                    let amt = if self.r.chance(2, 3) {
                        0
                    } else {
                        self.r.u32(size)
                    };
                    let rm = self.s();
                    i(
                        sfw | 3 << 29
                            | 0x0A00_0000
                            | sh << 22
                            | nb << 21
                            | (rm as u32) << 16
                            | amt << 10
                            | (rn as u32) << 5
                            | rd as u32,
                        format!(
                            "{} {}, {}, {}, {} #{}",
                            ["ands", "bics"][nb as usize],
                            rx(rd, sf, false),
                            rx(rn, sf, false),
                            rx(rm, sf, false),
                            ["lsl", "lsr", "asr", "ror"][sh as usize],
                            amt
                        ),
                    )
                }
            }
            4 => {
                // adc adcs sbc sbcs
                let op = self.r.u32(2);
                let s = self.r.u32(2);
                let rd = self.gz();
                let rn = self.s();
                let rm = self.s();
                i(
                    sfw | op << 30
                        | s << 29
                        | 0x1A00_0000
                        | (rm as u32) << 16
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{}{} {}, {}, {}",
                        ["adc", "sbc"][op as usize],
                        ["", "s"][s as usize],
                        rx(rd, sf, false),
                        rx(rn, sf, false),
                        rx(rm, sf, false)
                    ),
                )
            }
            5 => {
                // ccmn / ccmp register or immediate
                let op = self.r.u32(2);
                let c = self.cond();
                let nzcv = self.r.u32(16);
                let rn = self.s();
                if self.r.bool() {
                    let rm = self.s();
                    i(
                        sfw | op << 30
                            | 0x3A40_0000
                            | (rm as u32) << 16
                            | c << 12
                            | (rn as u32) << 5
                            | nzcv,
                        format!(
                            "{} {}, {}, #{}, {}",
                            ["ccmn", "ccmp"][op as usize],
                            rx(rn, sf, false),
                            rx(rm, sf, false),
                            nzcv,
                            COND[c as usize]
                        ),
                    )
                } else {
                    let imm = self.r.u32(32);
                    i(
                        sfw | op << 30
                            | 0x3A40_0800
                            | imm << 16
                            | c << 12
                            | (rn as u32) << 5
                            | nzcv,
                        format!(
                            "{} {}, #{}, #{}, {}",
                            ["ccmn", "ccmp"][op as usize],
                            rx(rn, sf, false),
                            imm,
                            nzcv,
                            COND[c as usize]
                        ),
                    )
                }
            }
            6 | 7 => {
                // csel csinc csinv csneg (including cset/csetm shapes with zr operands)
                let op = self.r.u32(2);
                let o2 = self.r.u32(2);
                let c = self.cond();
                let rd = self.gz();
                let (rn, rm) = if self.r.chance(1, 3) {
                    (31, 31)
                } else {
                    (self.s(), self.s())
                };
                i(
                    sfw | op << 30
                        | 0x1A80_0000
                        | (rm as u32) << 16
                        | c << 12
                        | o2 << 10
                        | (rn as u32) << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, {}, {}",
                        [["csel", "csinc"], ["csinv", "csneg"]][op as usize][o2 as usize],
                        rx(rd, sf, false),
                        rx(rn, sf, false),
                        rx(rm, sf, false),
                        COND[c as usize]
                    ),
                )
            }
            8 => {
                let rt = self.g();
                i(
                    0xD53B_4200 | rt as u32,
                    format!("mrs {}, nzcv", rx(rt, true, false)),
                )
            }
            _ => {
                // flag users that read single flags through compare-and-branch-free paths: cset on all conditions after a compare
                let c = self.cond();
                let rd = self.g();
                i(
                    sfw | 0x1A9F_07E0 | c << 12 | rd as u32,
                    format!(
                        "csinc {}, {}, {}, {}",
                        rx(rd, sf, false),
                        rx(31, sf, false),
                        rx(31, sf, false),
                        COND[c as usize]
                    ),
                )
            }
        }
    }

    // ------------------------------------------------------------------ forward branches inside the sequence
    fn branch(&mut self) -> Option<Insn> {
        let skip = self.r.pick(&[0usize, 1, 1, 2, 3, 5]);
        let (w, t, field) = match self.r.u32(4) {
            0 => {
                let c = self.r.u32(14);
                (
                    0x5400_0000 | c,
                    format!("b.{} ", COND[c as usize]),
                    Field::Imm19,
                )
            }
            1 => {
                let sf = self.r.bool();
                let op = self.r.u32(2);
                let rt = self.s();
                (
                    (sf as u32) << 31 | 0x3400_0000 | op << 24 | rt as u32,
                    format!("{} {}, ", ["cbz", "cbnz"][op as usize], rx(rt, sf, false)),
                    Field::Imm19,
                )
            }
            2 => {
                let b = self.r.u32(64);
                let op = self.r.u32(2);
                let rt = self.s();
                (
                    (b >> 5) << 31 | 0x3600_0000 | op << 24 | (b & 31) << 19 | rt as u32,
                    format!(
                        "{} {}, #{}, ",
                        ["tbz", "tbnz"][op as usize],
                        rx(rt, b >= 32, false),
                        b
                    ),
                    Field::Imm14,
                )
            }
            _ => (0x1400_0000, "b ".to_string(), Field::Imm26),
        };
        Some(Insn {
            word: w,
            text: t,
            fix: Fix::Br { field, skip },
            mem: None,
            class: "",
        })
    }

    // ------------------------------------------------------------------ integer and FP/SIMD register loads and stores
    fn ldst(&mut self) -> Option<Insn> {
        let rn = self.ptr();
        let off = self.off[rn as usize];
        // (size, v, opc): what kind of transfer. integer: opc 0 store 1 load 2 signed->x (size 3 = prfm) 3 signed->w
        let v = self.r.chance(1, 3);
        let (size, opc) = if v {
            let s = self.r.u32(5);
            if s == 4 {
                (0, 2 + self.r.u32(2))
            } else {
                (s, self.r.u32(2))
            }
        } else {
            let size = self.r.u32(4);
            let opc = match size {
                3 => self.r.pick(&[0u32, 1, 1, 2]),
                2 => self.r.u32(3),
                _ => self.r.u32(4),
            };
            (size, opc)
        };
        let nbytes: i64 = if v && opc >= 2 { 16 } else { 1 << size };
        let scale = nbytes.trailing_zeros();
        let load = if v { opc & 1 == 1 } else { opc != 0 };
        let prfm = !v && size == 3 && opc == 2;
        let rt: u32 = if v {
            self.v()
        } else if load && !prfm {
            self.gz() as u32
        } else if prfm {
            self.r.u32(32)
        } else {
            self.s() as u32
        };
        let vb = (v as u32) << 26;
        let rtt = if v {
            bsel(if nbytes == 16 { 4 } else { size }, rt)
        } else if prfm {
            format!("#{}", rt)
        } else {
            rx(rt as u8, size == 3 || opc == 2, false)
        };
        let (mn_l, mn_u) = if v {
            (
                if load { "ldr" } else { "str" },
                if load { "ldur" } else { "stur" },
            )
        } else if prfm {
            ("prfm", "prfum")
        } else {
            let sfx = ["b", "h", "", ""][size as usize];
            match opc {
                0 => (
                    ["strb", "strh", "str", "str"][size as usize],
                    ["sturb", "sturh", "stur", "stur"][size as usize],
                ),
                1 => (
                    ["ldrb", "ldrh", "ldr", "ldr"][size as usize],
                    ["ldurb", "ldurh", "ldur", "ldur"][size as usize],
                ),
                _ => {
                    let _ = sfx;
                    (
                        ["ldrsb", "ldrsh", "ldrsw", ""][size as usize],
                        ["ldursb", "ldursh", "ldursw", ""][size as usize],
                    )
                }
            }
        };
        let base = (size << 30) | vb | (opc << 22);
        let rnt = rx(rn, true, true);
        match self.r.u32(5) {
            0 => {
                // unsigned scaled offset
                let imm = self
                    .mult((-off).max(0), REGION - nbytes - off, nbytes)
                    .filter(|&x| x <= 4095 * nbytes)?;
                let m = self.mem(rn, imm, imm + nbytes, 0, 1);
                Some(Insn {
                    word: base
                        | 0x3900_0000
                        | ((imm / nbytes) as u32) << 10
                        | (rn as u32) << 5
                        | rt,
                    text: format!("{} {}, [{}, #{}]", mn_l, rtt, rnt, imm),
                    fix: Fix::None,
                    mem: m,
                    class: "",
                })
            }
            1 => {
                // unscaled
                let (lo, hi) = ((-off).max(-256), (REGION - nbytes - off).min(255));
                if lo > hi {
                    return None;
                }
                let imm = self.r.range(lo, hi);
                let m = self.mem(rn, imm, imm + nbytes, 0, 1);
                Some(Insn {
                    word: base | 0x3800_0000 | ((imm as u32) & 0x1FF) << 12 | (rn as u32) << 5 | rt,
                    text: format!("{} {}, [{}, #{}]", mn_u, rtt, rnt, imm),
                    fix: Fix::None,
                    mem: m,
                    class: "",
                })
            }
            2 | 3 => {
                // pre / post index (not for prfm; a stored or loaded rt may not be the base)
                if prfm || (!v && rt as u8 == rn) {
                    return None;
                }
                let pre = self.r.bool();
                let (lo, hi) = if pre {
                    ((-off).max(-256), (REGION - nbytes - off).min(255))
                } else {
                    if off < 0 || off + nbytes > REGION {
                        return None;
                    }
                    ((-off).max(-256), (REGION - 1 - off).min(255))
                };
                if lo > hi {
                    return None;
                }
                let imm = self.r.range(lo, hi);
                let m = if pre {
                    self.mem(rn, imm, imm + nbytes, imm, 1)
                } else {
                    self.mem(rn, 0, nbytes, imm, 1)
                };
                Some(Insn {
                    word: base
                        | 0x3800_0000
                        | ((imm as u32) & 0x1FF) << 12
                        | (if pre { 3 } else { 1 }) << 10
                        | (rn as u32) << 5
                        | rt,
                    text: if pre {
                        format!("{} {}, [{}, #{}]!", mn_l, rtt, rnt, imm)
                    } else {
                        format!("{} {}, [{}], #{}", mn_l, rtt, rnt, imm)
                    },
                    fix: Fix::None,
                    mem: m,
                    class: "",
                })
            }
            _ => {
                // register offset
                let (ir, iv) = self.idx[self.r.below(self.idx.len() as u64) as usize];
                let opt = self.r.pick(&[2u32, 3, 6, 7]);
                let s = self.r.u32(2);
                let sh = if s == 1 { scale } else { 0 };
                let e = match opt {
                    2 => (iv as u32) as i64,
                    6 => (iv as u32) as i32 as i64,
                    _ => iv as i64,
                };
                let eff = e.wrapping_shl(sh);
                if (e.unsigned_abs() >> 20) != 0 || off + eff < 0 || off + eff + nbytes > REGION {
                    return None;
                }
                let m = self.mem(rn, eff, eff + nbytes, 0, 1);
                let ext = match (opt, s) {
                    (3, 0) => String::new(),
                    (3, _) => format!(", lsl #{}", sh),
                    (o, 0) => format!(
                        ", {}",
                        ["", "", "uxtw", "", "", "", "sxtw", "sxtx"][o as usize]
                    ),
                    (o, _) => format!(
                        ", {} #{}",
                        ["", "", "uxtw", "", "", "", "sxtw", "sxtx"][o as usize],
                        sh
                    ),
                };
                Some(Insn {
                    word: base
                        | 0x3820_0800
                        | (ir as u32) << 16
                        | opt << 13
                        | s << 12
                        | (rn as u32) << 5
                        | rt,
                    text: format!(
                        "{} {}, [{}, {}{}]",
                        mn_l,
                        rtt,
                        rnt,
                        rx(ir, opt & 1 == 1, false),
                        ext
                    ),
                    fix: Fix::None,
                    mem: m,
                    class: "",
                })
            }
        }
    }

    // pairs, literals, exclusives, LSE atomics, compare-and-swap
    fn atomic(&mut self) -> Option<Insn> {
        match self.r.u32(6) {
            0 | 1 => {
                // ldp/stp/ldnp/stnp/ldpsw, integer and FP
                let v = self.r.chance(1, 3);
                let opc = if v {
                    self.r.u32(3)
                } else {
                    self.r.pick(&[0u32, 1, 2])
                };
                let l = if !v && opc == 1 { 1 } else { self.r.u32(2) };
                let ty = self.r.u32(4); // 0 non-temporal, 1 post, 2 offset, 3 pre
                if !v && opc == 1 && ty == 0 {
                    return None;
                } // ldpsw has no non-temporal form
                let scale: i64 = if v {
                    4 << opc
                } else if opc == 2 {
                    8
                } else {
                    4
                };
                let rn = self.ptr();
                let off = self.off[rn as usize];
                let (rt, rt2) = if v {
                    let a = self.v();
                    (
                        a,
                        if l == 1 {
                            (a + 1 + self.r.u32(31)) % 32
                        } else {
                            self.v()
                        },
                    )
                } else if l == 1 {
                    let a = self.gz() as u32;
                    let mut b = self.gz() as u32;
                    while b == a {
                        b = self.gz() as u32
                    }
                    (a, b)
                } else {
                    (self.s() as u32, self.s() as u32)
                };
                if !v && ty & 1 == 1 && (rt as u8 == rn || rt2 as u8 == rn) {
                    return None;
                }
                let n = 2 * scale;
                let (lo, hi) = match ty {
                    1 => {
                        if off < 0 || off + n > REGION {
                            return None;
                        }
                        ((-off).max(-64 * scale), (REGION - 1 - off).min(63 * scale))
                    }
                    _ => ((-off).max(-64 * scale), (REGION - n - off).min(63 * scale)),
                };
                let imm = self.mult(lo, hi, scale)?;
                let m = match ty {
                    1 => self.mem(rn, 0, n, imm, 1),
                    3 => self.mem(rn, imm, imm + n, imm, 1),
                    _ => self.mem(rn, imm, imm + n, 0, 1),
                };
                let mn = match (ty, l, v, opc) {
                    (0, 0, ..) => "stnp",
                    (0, ..) => "ldnp",
                    (_, 1, false, 1) => "ldpsw",
                    (_, 0, ..) => "stp",
                    _ => "ldp",
                };
                let rr = |x: u32| {
                    if v {
                        bsel(2 + opc, x)
                    } else {
                        rx(x as u8, opc != 0, false)
                    }
                };
                let addr = match ty {
                    1 => format!("[{}], #{}", rx(rn, true, true), imm),
                    3 => format!("[{}, #{}]!", rx(rn, true, true), imm),
                    _ => format!("[{}, #{}]", rx(rn, true, true), imm),
                };
                Some(Insn {
                    word: opc << 30
                        | 0x2800_0000
                        | (v as u32) << 26
                        | ty << 23
                        | l << 22
                        | (((imm / scale) as u32) & 0x7F) << 15
                        | rt2 << 10
                        | (rn as u32) << 5
                        | rt,
                    text: format!("{} {}, {}, {}", mn, rr(rt), rr(rt2), addr),
                    fix: Fix::None,
                    mem: m,
                    class: "",
                })
            }
            2 => {
                // load literal
                let v = self.r.chance(1, 3);
                let opc = self.r.u32(3);
                let rt = if v { self.v() } else { self.gz() as u32 };
                let slot = self.r.below(self.nlit as u64) as usize;
                let t = if v {
                    bsel(2 + opc, rt)
                } else {
                    rx(rt as u8, opc != 0, false)
                };
                Some(Insn {
                    word: opc << 30 | 0x1800_0000 | (v as u32) << 26 | rt,
                    text: format!("{} {}, ", if !v && opc == 2 { "ldrsw" } else { "ldr" }, t),
                    fix: Fix::Lit { slot },
                    mem: None,
                    class: "",
                })
            }
            3 => {
                // exclusives and acquire/release: ldxr/stxr pairs are emitted as one unit by the caller? no: single instructions
                let size = self.r.u32(4);
                let n = 1i64 << size;
                let rn = self.aligned_ptr(n, n)?;
                let sfx = ["b", "h", "", ""][size as usize];
                let sf = size == 3;
                match self.r.u32(4) {
                    0 => {
                        let rt = self.gz();
                        let o0 = self.r.u32(2);
                        let m = self.mem(rn, 0, n, 0, n);
                        Some(Insn {
                            word: size << 30
                                | 0x0840_0000
                                | 31 << 16
                                | o0 << 15
                                | 31 << 10
                                | (rn as u32) << 5
                                | rt as u32,
                            text: format!(
                                "{}{} {}, [{}]",
                                ["ldxr", "ldaxr"][o0 as usize],
                                sfx,
                                rx(rt, sf, false),
                                rx(rn, true, true)
                            ),
                            fix: Fix::None,
                            mem: m,
                            class: "",
                        })
                    }
                    1 => {
                        let rt = self.gz();
                        let m = self.mem(rn, 0, n, 0, n);
                        Some(Insn {
                            word: size << 30
                                | 0x08C0_0000
                                | 31 << 16
                                | 1 << 15
                                | 31 << 10
                                | (rn as u32) << 5
                                | rt as u32,
                            text: format!(
                                "ldar{} {}, [{}]",
                                sfx,
                                rx(rt, sf, false),
                                rx(rn, true, true)
                            ),
                            fix: Fix::None,
                            mem: m,
                            class: "",
                        })
                    }
                    2 => {
                        let rt = self.s();
                        let m = self.mem(rn, 0, n, 0, n);
                        Some(Insn {
                            word: size << 30
                                | 0x0880_0000
                                | 31 << 16
                                | 1 << 15
                                | 31 << 10
                                | (rn as u32) << 5
                                | rt as u32,
                            text: format!(
                                "stlr{} {}, [{}]",
                                sfx,
                                rx(rt, sf, false),
                                rx(rn, true, true)
                            ),
                            fix: Fix::None,
                            mem: m,
                            class: "",
                        })
                    }
                    _ => None, // stxr is generated together with its ldxr (see Ctx::excl_pair)
                }
            }
            4 => {
                // LSE: ldadd ldclr ldeor ldset swp (+a/al/l, b/h)
                let size = self.r.u32(4);
                let n = 1i64 << size;
                let rn = self.aligned_ptr(n, n)?;
                let a = self.r.u32(2);
                let rl = self.r.u32(2);
                let swp = self.r.chance(1, 5);
                let opc = if swp { 0 } else { self.r.u32(4) };
                let rs = self.s();
                let rt = self.gz();
                let m = self.mem(rn, 0, n, 0, n);
                let mn = format!(
                    "{}{}{}",
                    if swp {
                        "swp"
                    } else {
                        ["ldadd", "ldclr", "ldeor", "ldset"][opc as usize]
                    },
                    ["", "l", "a", "al"][(a * 2 + rl) as usize],
                    ["b", "h", "", ""][size as usize]
                );
                Some(Insn {
                    word: size << 30
                        | 0x3820_0000
                        | a << 23
                        | rl << 22
                        | (rs as u32) << 16
                        | (swp as u32) << 15
                        | opc << 12
                        | (rn as u32) << 5
                        | rt as u32,
                    text: format!(
                        "{} {}, {}, [{}]",
                        mn,
                        rx(rs, size == 3, false),
                        rx(rt, size == 3, false),
                        rx(rn, true, true)
                    ),
                    fix: Fix::None,
                    mem: m,
                    class: "",
                })
            }
            _ => {
                // cas
                let size = self.r.u32(4);
                let n = 1i64 << size;
                let rn = self.aligned_ptr(n, n)?;
                let l = self.r.u32(2);
                let o0 = self.r.u32(2);
                let rs = self.g();
                let rt = self.s();
                let m = self.mem(rn, 0, n, 0, n);
                let mn = format!(
                    "cas{}{}",
                    ["", "l", "a", "al"][(l * 2 + o0) as usize],
                    ["b", "h", "", ""][size as usize]
                );
                Some(Insn {
                    word: size << 30
                        | 0x08A0_7C00
                        | l << 22
                        | (rs as u32) << 16
                        | o0 << 15
                        | (rn as u32) << 5
                        | rt as u32,
                    text: format!(
                        "{} {}, {}, [{}]",
                        mn,
                        rx(rs, size == 3, false),
                        rx(rt, size == 3, false),
                        rx(rn, true, true)
                    ),
                    fix: Fix::None,
                    mem: m,
                    class: "",
                })
            }
        }
    }

    /// ldxr/ldaxr immediately followed by stxr/stlxr to the same address (a store-exclusive without a preceding
    /// load-exclusive fails natively; tiru models one thread where it always succeeds)
    pub fn excl_pair(&mut self) -> Option<[Insn; 2]> {
        let size = self.r.u32(4);
        let n = 1i64 << size;
        let rn = self.aligned_ptr(n, n)?;
        let sf = size == 3;
        let sfx = ["b", "h", "", ""][size as usize];
        let rt = self.g();
        let o0 = self.r.u32(2);
        let ld = Insn {
            word: size << 30
                | 0x0840_0000
                | 31 << 16
                | o0 << 15
                | 31 << 10
                | (rn as u32) << 5
                | rt as u32,
            text: format!(
                "{}{} {}, [{}]",
                ["ldxr", "ldaxr"][o0 as usize],
                sfx,
                rx(rt, sf, false),
                rx(rn, true, true)
            ),
            fix: Fix::None,
            mem: Some(Mem {
                base: rn,
                lo: 0,
                hi: n,
                wb: 0,
                align: n,
            }),
            class: "excl-load",
        };
        let mut rs = self.g();
        while rs == rn {
            rs = self.g()
        }
        let mut st = self.s();
        while st == rs {
            st = self.s()
        }
        let o1 = self.r.u32(2);
        let stx = Insn {
            word: size << 30
                | 0x0800_0000
                | (rs as u32) << 16
                | o1 << 15
                | 31 << 10
                | (rn as u32) << 5
                | st as u32,
            text: format!(
                "{}{} {}, {}, [{}]",
                ["stxr", "stlxr"][o1 as usize],
                sfx,
                rx(rs, false, false),
                rx(st, sf, false),
                rx(rn, true, true)
            ),
            fix: Fix::None,
            mem: Some(Mem {
                base: rn,
                lo: 0,
                hi: n,
                wb: 0,
                align: n,
            }),
            class: "excl-store",
        };
        Some([ld, stx])
    }

    // ------------------------------------------------------------------ scalar floating point
    fn fp(&mut self) -> Option<Insn> {
        let dbl = self.r.bool();
        let ft = dbl as u32;
        let (rd, rn, rm, ra) = (self.v(), self.v(), self.v(), self.v());
        let i = |w: u32, t: String| Some(Insn::new("", w, t));
        let f = |n: u32| fpr(dbl, n);
        match self.r.u32(9) {
            0 | 1 => {
                // two-source
                let opc = self.r.u32(9);
                i(
                    0x1E20_0800 | ft << 22 | rm << 16 | opc << 12 | rn << 5 | rd,
                    format!(
                        "{} {}, {}, {}",
                        [
                            "fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm",
                            "fnmul"
                        ][opc as usize],
                        f(rd),
                        f(rn),
                        f(rm)
                    ),
                )
            }
            2 => {
                // one-source
                let opc = self
                    .r
                    .pick(&[0u32, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 14, 15]);
                if opc == 4 && !dbl || opc == 5 && dbl {
                    return None;
                }
                let mn = [
                    "fmov", "fabs", "fneg", "fsqrt", "fcvt", "fcvt", "", "", "frintn", "frintp",
                    "frintm", "frintz", "frinta", "", "frintx", "frinti",
                ][opc as usize];
                let dt = match opc {
                    4 => fpr(false, rd),
                    5 => fpr(true, rd),
                    _ => f(rd),
                };
                i(
                    0x1E20_4000 | ft << 22 | opc << 15 | rn << 5 | rd,
                    format!("{} {}, {}", mn, dt, f(rn)),
                )
            }
            3 => {
                // fmadd fmsub fnmadd fnmsub
                let o1 = self.r.u32(2);
                let o0 = self.r.u32(2);
                i(
                    0x1F00_0000
                        | ft << 22
                        | o1 << 21
                        | rm << 16
                        | o0 << 15
                        | ra << 10
                        | rn << 5
                        | rd,
                    format!(
                        "{} {}, {}, {}, {}",
                        [["fmadd", "fmsub"], ["fnmadd", "fnmsub"]][o1 as usize][o0 as usize],
                        f(rd),
                        f(rn),
                        f(rm),
                        f(ra)
                    ),
                )
            }
            4 => {
                // fcmp / fcmpe, register or #0.0
                let e = self.r.u32(2);
                let z = self.r.u32(2);
                i(
                    0x1E20_2000
                        | ft << 22
                        | (if z == 1 { 0 } else { rm }) << 16
                        | rn << 5
                        | e << 4
                        | z << 3,
                    format!(
                        "{} {}, {}",
                        ["fcmp", "fcmpe"][e as usize],
                        f(rn),
                        if z == 1 { "#0.0".into() } else { f(rm) }
                    ),
                )
            }
            5 => {
                // fccmp / fccmpe
                let c = self.cond();
                let op = self.r.u32(2);
                let nzcv = self.r.u32(16);
                i(
                    0x1E20_0400 | ft << 22 | rm << 16 | c << 12 | rn << 5 | op << 4 | nzcv,
                    format!(
                        "{} {}, {}, #{}, {}",
                        ["fccmp", "fccmpe"][op as usize],
                        f(rn),
                        f(rm),
                        nzcv,
                        COND[c as usize]
                    ),
                )
            }
            6 => {
                let c = self.cond();
                i(
                    0x1E20_0C00 | ft << 22 | rm << 16 | c << 12 | rn << 5 | rd,
                    format!(
                        "fcsel {}, {}, {}, {}",
                        f(rd),
                        f(rn),
                        f(rm),
                        COND[c as usize]
                    ),
                )
            }
            7 => {
                let imm8 = self.r.u32(256);
                i(
                    0x1E20_1000 | ft << 22 | imm8 << 13 | rd,
                    format!("fmov {}, #{}", f(rd), fimm_text(imm8)),
                )
            }
            _ => {
                // fabd (scalar), faddp (scalar pair), fmul by element (scalar)
                match self.r.u32(3) {
                    0 => i(
                        0x7EA0_D400 | ft << 22 | rm << 16 | rn << 5 | rd,
                        format!("fabd {}, {}, {}", f(rd), f(rn), f(rm)),
                    ),
                    1 => i(
                        0x7E30_D800 | ft << 22 | rn << 5 | rd,
                        format!("faddp {}, {}", f(rd), vl(rn, if dbl { "2d" } else { "2s" })),
                    ),
                    _ => {
                        if dbl {
                            let h = self.r.u32(2);
                            i(
                                0x5FC0_9000 | rm << 16 | h << 11 | rn << 5 | rd,
                                format!("fmul {}, {}, v{}.d[{}]", f(rd), f(rn), rm, h),
                            )
                        } else {
                            let idx = self.r.u32(4);
                            i(
                                0x5F80_9000
                                    | (idx & 1) << 21
                                    | rm << 16
                                    | (idx >> 1) << 11
                                    | rn << 5
                                    | rd,
                                format!("fmul {}, {}, v{}.s[{}]", f(rd), f(rn), rm, idx),
                            )
                        }
                    }
                }
            }
        }
    }

    // FP <-> integer conversions and moves
    fn fpconv(&mut self) -> Option<Insn> {
        let dbl = self.r.bool();
        let ft = dbl as u32;
        let sf = self.r.bool();
        let sfw = (sf as u32) << 31;
        let i = |w: u32, t: String| Some(Insn::new("", w, t));
        match self.r.u32(7) {
            0 => {
                let rd = self.v();
                let rn = self.s();
                let u = self.r.u32(2); // scvtf ucvtf
                i(
                    sfw | 0x1E20_0000 | ft << 22 | (2 + u) << 16 | (rn as u32) << 5 | rd,
                    format!(
                        "{} {}, {}",
                        ["scvtf", "ucvtf"][u as usize],
                        fpr(dbl, rd),
                        rx(rn, sf, false)
                    ),
                )
            }
            1 | 2 => {
                let rd = self.gz();
                let rn = self.v(); // fcvt{n,p,m,z,a}{s,u}
                let (rmode, opc) = if self.r.chance(1, 5) {
                    (0, 4 + self.r.u32(2))
                } else {
                    (self.r.u32(4), self.r.u32(2))
                };
                let mn = format!(
                    "fcvt{}{}",
                    if opc >= 4 {
                        "a"
                    } else {
                        ["n", "p", "m", "z"][rmode as usize]
                    },
                    ["s", "u"][(opc & 1) as usize]
                );
                i(
                    sfw | 0x1E20_0000 | ft << 22 | rmode << 19 | opc << 16 | rn << 5 | rd as u32,
                    format!("{} {}, {}", mn, rx(rd, sf, false), fpr(dbl, rn)),
                )
            }
            3 => {
                // fmov gpr <-> fp (same width), fmov x <-> v.d[1]
                match self.r.u32(4) {
                    0 => {
                        let rd = self.gz();
                        let rn = self.v();
                        i(
                            (ft << 31) | 0x1E26_0000 | ft << 22 | rn << 5 | rd as u32,
                            format!("fmov {}, {}", rx(rd, dbl, false), fpr(dbl, rn)),
                        )
                    }
                    1 => {
                        let rd = self.v();
                        let rn = self.s();
                        i(
                            (ft << 31) | 0x1E27_0000 | ft << 22 | (rn as u32) << 5 | rd,
                            format!("fmov {}, {}", fpr(dbl, rd), rx(rn, dbl, false)),
                        )
                    }
                    2 => {
                        let rd = self.gz();
                        let rn = self.v();
                        i(
                            0x9EAE_0000 | rn << 5 | rd as u32,
                            format!("fmov {}, v{}.d[1]", rx(rd, true, false), rn),
                        )
                    }
                    _ => {
                        let rd = self.v();
                        let rn = self.s();
                        i(
                            0x9EAF_0000 | (rn as u32) << 5 | rd,
                            format!("fmov v{}.d[1], {}", rd, rx(rn, true, false)),
                        )
                    }
                }
            }
            4 => {
                // fixed point scvtf / ucvtf
                let rd = self.v();
                let rn = self.s();
                let u = self.r.u32(2);
                let fbits = 1 + self.r.u32(if sf { 64 } else { 32 });
                i(
                    sfw | 0x1E00_0000
                        | ft << 22
                        | (2 + u) << 16
                        | (64 - fbits) << 10
                        | (rn as u32) << 5
                        | rd,
                    format!(
                        "{} {}, {}, #{}",
                        ["scvtf", "ucvtf"][u as usize],
                        fpr(dbl, rd),
                        rx(rn, sf, false),
                        fbits
                    ),
                )
            }
            5 => {
                // fixed point fcvtzs / fcvtzu
                let rd = self.gz();
                let rn = self.v();
                let u = self.r.u32(2);
                let fbits = 1 + self.r.u32(if sf { 64 } else { 32 });
                i(
                    sfw | 0x1E18_0000
                        | ft << 22
                        | u << 16
                        | (64 - fbits) << 10
                        | rn << 5
                        | rd as u32,
                    format!(
                        "{} {}, {}, #{}",
                        ["fcvtzs", "fcvtzu"][u as usize],
                        rx(rd, sf, false),
                        fpr(dbl, rn),
                        fbits
                    ),
                )
            }
            _ => {
                // scalar int<->fp inside SIMD registers
                let (rd, rn) = (self.v(), self.v());
                let u = self.r.u32(2);
                if self.r.bool() {
                    i(
                        0x5E21_D800 | u << 29 | ft << 22 | rn << 5 | rd,
                        format!(
                            "{} {}, {}",
                            ["scvtf", "ucvtf"][u as usize],
                            fpr(dbl, rd),
                            fpr(dbl, rn)
                        ),
                    )
                } else {
                    i(
                        0x5EA1_B800 | u << 29 | ft << 22 | rn << 5 | rd,
                        format!(
                            "{} {}, {}",
                            ["fcvtzs", "fcvtzu"][u as usize],
                            fpr(dbl, rd),
                            fpr(dbl, rn)
                        ),
                    )
                }
            }
        }
    }

    // ------------------------------------------------------------------ Advanced SIMD (the subset tiru lifts)
    fn simd(&mut self) -> Option<Insn> {
        let (rd, rn, rm) = (self.v(), self.v(), self.v());
        let q = self.r.bool();
        let qw = (q as u32) << 30;
        let i = |w: u32, t: String| Some(Insn::new("", w, t));
        match self.r.u32(17) {
            0 | 1 => {
                // three same, integer/logic
                // (u, opcode, allowed sizes mask, mnemonic(s))
                let forms: &[(u32, u32, u32, &str)] = &[
                    (0, 3, 0xF, "logic0"),
                    (1, 3, 0xF, "logic1"),
                    (0, 16, 0xF, "add"),
                    (1, 16, 0xF, "sub"),
                    (1, 17, 0xF, "cmeq"),
                    (0, 17, 0xF, "cmtst"),
                    (1, 6, 0xF, "cmhi"),
                    (1, 7, 0xF, "cmhs"),
                    (0, 6, 0xF, "cmgt"),
                    (0, 7, 0xF, "cmge"),
                    (0, 19, 6, "mul"),
                    (0, 18, 6, "mla"),
                    (1, 18, 6, "mls"),
                    (1, 12, 7, "umax"),
                    (1, 13, 7, "umin"),
                    (0, 12, 7, "smax"),
                    (0, 13, 7, "smin"),
                    (1, 20, 7, "umaxp"),
                    (1, 21, 7, "uminp"),
                    (0, 20, 7, "smaxp"),
                    (0, 21, 7, "sminp"),
                    (0, 23, 0xF, "addp"),
                    (0, 8, 0xF, "sshl"),
                    (1, 8, 0xF, "ushl"),
                ];
                let (u, opc, sizes, mn) = self.r.pick(forms);
                let size = self.r.u32(4);
                if sizes >> size & 1 == 0 {
                    return None;
                }
                if size == 3 && !q && !mn.starts_with("logic") {
                    return None;
                }
                let (mn, a) = match mn {
                    "logic0" => (["and", "bic", "orr", "orn"][size as usize], arr(0, q)),
                    "logic1" => (["eor", "bsl", "bit", "bif"][size as usize], arr(0, q)),
                    m => (m, arr(size, q)),
                };
                i(
                    qw | u << 29 | 0x0E20_0400 | size << 22 | rm << 16 | opc << 11 | rn << 5 | rd,
                    format!("{} {}, {}, {}", mn, vl(rd, a), vl(rn, a), vl(rm, a)),
                )
            }
            2 => {
                // three same, FP
                let sz = self.r.u32(2);
                if sz == 1 && !q {
                    return None;
                }
                let forms: &[(u32, u32, u32, &str)] = if self.opts.extended_simd {
                    &[
                        (0u32, 26u32, 0u32, "fadd"),
                        (0, 26, 2, "fsub"),
                        (1, 27, 0, "fmul"),
                        (1, 31, 0, "fdiv"),
                        (0, 28, 0, "fcmeq"),
                        (1, 28, 0, "fcmge"),
                        (1, 28, 2, "fcmgt"),
                    ]
                } else {
                    &[
                        (0u32, 26u32, 0u32, "fadd"),
                        (0, 26, 2, "fsub"),
                        (1, 27, 0, "fmul"),
                        (1, 31, 0, "fdiv"),
                    ]
                };
                let (u, opc, hi, mn) = self.r.pick(forms);
                let a = if sz == 1 {
                    "2d"
                } else if q {
                    "4s"
                } else {
                    "2s"
                };
                i(
                    qw | u << 29
                        | 0x0E20_0400
                        | (hi | sz) << 22
                        | rm << 16
                        | opc << 11
                        | rn << 5
                        | rd,
                    format!("{} {}, {}, {}", mn, vl(rd, a), vl(rn, a), vl(rm, a)),
                )
            }
            3 => {
                // permutes
                let opc = self.r.pick(&[1u32, 2, 3, 5, 6, 7]);
                let size = self.r.u32(4);
                if size == 3 && !q {
                    return None;
                }
                let a = arr(size, q);
                i(
                    qw | 0x0E00_0800 | size << 22 | rm << 16 | opc << 12 | rn << 5 | rd,
                    format!(
                        "{} {}, {}, {}",
                        ["", "uzp1", "trn1", "zip1", "", "uzp2", "trn2", "zip2"][opc as usize],
                        vl(rd, a),
                        vl(rn, a),
                        vl(rm, a)
                    ),
                )
            }
            4 => {
                // tbl / tbx (1 to 4 table registers when extended_simd is set), ext
                if self.r.bool() {
                    let a = arr(0, q);
                    if self.opts.extended_simd {
                        let len = self.r.u32(4); // 0..=3 => 1..=4 consecutive table registers
                        let tbx = u32::from(self.r.chance(1, 3));
                        let regs: Vec<String> =
                            (0..=len).map(|k| vl((rn + k) % 32, "16b")).collect();
                        i(
                            qw | 0x0E00_0000 | rm << 16 | len << 13 | tbx << 12 | rn << 5 | rd,
                            format!(
                                "{} {}, {{ {} }}, {}",
                                if tbx == 1 { "tbx" } else { "tbl" },
                                vl(rd, a),
                                regs.join(", "),
                                vl(rm, a)
                            ),
                        )
                    } else {
                        i(
                            qw | 0x0E00_0000 | rm << 16 | rn << 5 | rd,
                            format!("tbl {}, {{ {} }}, {}", vl(rd, a), vl(rn, "16b"), vl(rm, a)),
                        )
                    }
                } else {
                    let imm4 = self.r.u32(16);
                    i(
                        1 << 30 | 0x2E00_0000 | rm << 16 | imm4 << 11 | rn << 5 | rd,
                        format!(
                            "ext {}, {}, {}, #{}",
                            vl(rd, "16b"),
                            vl(rn, "16b"),
                            vl(rm, "16b"),
                            imm4
                        ),
                    )
                }
            }
            5 | 6 => {
                // two-register misc
                let forms: &[(u32, u32, u32, &str)] = if self.opts.extended_simd {
                    &[
                        (0, 0, 7, "rev64"),
                        (1, 0, 3, "rev32"),
                        (0, 1, 1, "rev16"),
                        (0, 5, 1, "cnt"),
                        (1, 5, 1, "not"),
                        (1, 11, 0xF, "neg"),
                        (0, 11, 0xF, "abs"),
                        (0, 9, 0xF, "cmeq"),
                        (0, 10, 0xF, "cmlt"),
                        (1, 15, 0xC, "fneg"),
                        (0, 15, 0xC, "fabs"),
                        (1, 31, 0xC, "fsqrt"),
                        (0, 27, 0xC, "fcvtzs"),
                        (1, 27, 0xC, "fcvtzu"),
                        (0, 29, 0x3, "scvtf"),
                        (1, 29, 0x3, "ucvtf"),
                        (0, 18, 7, "xtn"),
                    ]
                } else {
                    &[
                        (0, 0, 7, "rev64"),
                        (1, 0, 3, "rev32"),
                        (0, 1, 1, "rev16"),
                        (0, 5, 1, "cnt"),
                        (1, 5, 1, "not"),
                        (1, 11, 0xF, "neg"),
                        (0, 11, 0xF, "abs"),
                        (0, 9, 0xF, "cmeq"),
                        (0, 10, 0xF, "cmlt"),
                        (1, 15, 0xC, "fneg"),
                        (0, 15, 0xC, "fabs"),
                        (0, 18, 7, "xtn"),
                    ]
                };
                let (u, opc, sizes, mn) = self.r.pick(forms);
                let size = self.r.u32(4);
                if sizes >> size & 1 == 0 {
                    return None;
                }
                if size == 3 && !q && mn != "xtn" {
                    return None;
                }
                if matches!(mn, "scvtf" | "ucvtf") && size == 1 && !q {
                    return None;
                }
                let w = qw | u << 29 | 0x0E20_0800 | size << 22 | opc << 12 | rn << 5 | rd;
                match mn {
                    "fneg" | "fabs" | "fsqrt" | "fcvtzs" | "fcvtzu" => {
                        let a = if size == 3 {
                            "2d"
                        } else if q {
                            "4s"
                        } else {
                            "2s"
                        };
                        i(w, format!("{} {}, {}", mn, vl(rd, a), vl(rn, a)))
                    }
                    "scvtf" | "ucvtf" => {
                        let a = if size == 1 {
                            "2d"
                        } else if q {
                            "4s"
                        } else {
                            "2s"
                        };
                        i(w, format!("{} {}, {}", mn, vl(rd, a), vl(rn, a)))
                    }
                    "xtn" => i(
                        w,
                        format!(
                            "xtn{} {}, {}",
                            if q { "2" } else { "" },
                            vl(rd, arr(size, q)),
                            vl(rn, arr(size + 1, true))
                        ),
                    ),
                    "cmeq" | "cmlt" => i(
                        w,
                        format!(
                            "{} {}, {}, #0",
                            mn,
                            vl(rd, arr(size, q)),
                            vl(rn, arr(size, q))
                        ),
                    ),
                    "cnt" | "not" => i(
                        w,
                        format!(
                            "{} {}, {}",
                            if mn == "not" { "mvn" } else { mn },
                            vl(rd, arr(0, q)),
                            vl(rn, arr(0, q))
                        ),
                    ),
                    _ => i(
                        w,
                        format!("{} {}, {}", mn, vl(rd, arr(size, q)), vl(rn, arr(size, q))),
                    ),
                }
            }
            7 => {
                // across lanes
                let (u, opc, mn) = self.r.pick(&[
                    (0u32, 27u32, "addv"),
                    (1, 10, "umaxv"),
                    (1, 26, "uminv"),
                    (0, 10, "smaxv"),
                    (0, 26, "sminv"),
                    (1, 3, "uaddlv"),
                ]);
                let size = self.r.u32(if mn == "uaddlv" { 2 } else { 3 });
                if size == 2 && !q {
                    return None;
                }
                let dst = if mn == "uaddlv" {
                    bsel(size + 1, rd)
                } else {
                    bsel(size, rd)
                };
                i(
                    qw | u << 29 | 0x0E30_0800 | size << 22 | opc << 12 | rn << 5 | rd,
                    format!("{} {}, {}", mn, dst, vl(rn, arr(size, q))),
                )
            }
            8 | 9 => {
                // three different
                let (opc, mn) = self.r.pick(&[
                    (0u32, "addl"),
                    (1, "addw"),
                    (2, "subl"),
                    (3, "subw"),
                    (12, "mull"),
                ]);
                let u = self.r.u32(2);
                let size = self.r.u32(3);
                let wide = arr(size + 1, true);
                let nar = arr(size, q);
                let n2 = if mn.ends_with('w') { wide } else { nar };
                i(
                    qw | u << 29 | 0x0E20_0000 | size << 22 | rm << 16 | opc << 12 | rn << 5 | rd,
                    format!(
                        "{}{}{} {}, {}, {}",
                        ["s", "u"][u as usize],
                        mn,
                        if q { "2" } else { "" },
                        vl(rd, wide),
                        vl(rn, n2),
                        vl(rm, nar)
                    ),
                )
            }
            10 | 11 => {
                // shift by immediate
                let sz = self.r.u32(4);
                let esize = 8u32 << sz;
                let (u, opc, mn) = self.r.pick(&[
                    (0u32, 0u32, "sshr"),
                    (1, 0, "ushr"),
                    (0, 2, "ssra"),
                    (1, 2, "usra"),
                    (0, 10, "shl"),
                    (0, 16, "shrn"),
                    (0, 20, "sshll"),
                    (1, 20, "ushll"),
                ]);
                if sz == 3 && (opc == 16 || opc == 20) {
                    return None;
                }
                if sz == 3 && !q && opc != 16 && opc != 20 {
                    return None;
                }
                let sh = match opc {
                    0 => 1 + self.r.u32(esize - 1),
                    2 => 1 + self.r.u32(if u == 1 { esize - 1 } else { esize }),
                    10 | 20 => self.r.u32(esize),
                    _ => 1 + self.r.u32(esize),
                };
                // immh:immb = esize + shift for left shifts, 2*esize - shift for right shifts (shrn: esize of the narrow lanes)
                let enc = if opc == 10 || opc == 20 {
                    esize + sh
                } else {
                    2 * esize - sh
                };
                let w = qw | u << 29 | 0x0F00_0400 | enc << 16 | opc << 11 | rn << 5 | rd;
                match opc {
                    16 => i(
                        w,
                        format!(
                            "shrn{} {}, {}, #{}",
                            if q { "2" } else { "" },
                            vl(rd, arr(sz, q)),
                            vl(rn, arr(sz + 1, true)),
                            sh
                        ),
                    ),
                    20 => i(
                        w,
                        format!(
                            "{}{} {}, {}, #{}",
                            mn,
                            if q { "2" } else { "" },
                            vl(rd, arr(sz + 1, true)),
                            vl(rn, arr(sz, q)),
                            sh
                        ),
                    ),
                    _ => i(
                        w,
                        format!(
                            "{} {}, {}, #{}",
                            mn,
                            vl(rd, arr(sz, q)),
                            vl(rn, arr(sz, q)),
                            sh
                        ),
                    ),
                }
            }
            12 => {
                // modified immediate: movi mvni orr bic fmov
                let op = self.r.u32(2);
                let cmode = self.r.u32(16);
                let imm8 = self.r.u32(256);
                if op == 1 && cmode == 15 && !q {
                    return None;
                }
                let w = qw
                    | op << 29
                    | 0x0F00_0400
                    | (imm8 >> 5) << 16
                    | cmode << 12
                    | (imm8 & 31) << 5
                    | rd;
                let t = match (op, cmode) {
                    (_, c) if c < 8 && c & 1 == 0 => format!(
                        "{} {}, #{}, lsl #{}",
                        ["movi", "mvni"][op as usize],
                        vl(rd, if q { "4s" } else { "2s" }),
                        imm8,
                        (c >> 1) * 8
                    ),
                    (_, c) if c < 8 => format!(
                        "{} {}, #{}, lsl #{}",
                        ["orr", "bic"][op as usize],
                        vl(rd, if q { "4s" } else { "2s" }),
                        imm8,
                        (c >> 1) * 8
                    ),
                    (_, c) if c < 12 && c & 1 == 0 => format!(
                        "{} {}, #{}, lsl #{}",
                        ["movi", "mvni"][op as usize],
                        vl(rd, if q { "8h" } else { "4h" }),
                        imm8,
                        ((c >> 1) & 1) * 8
                    ),
                    (_, c) if c < 12 => format!(
                        "{} {}, #{}, lsl #{}",
                        ["orr", "bic"][op as usize],
                        vl(rd, if q { "8h" } else { "4h" }),
                        imm8,
                        ((c >> 1) & 1) * 8
                    ),
                    (_, c) if c < 14 => format!(
                        "{} {}, #{}, msl #{}",
                        ["movi", "mvni"][op as usize],
                        vl(rd, if q { "4s" } else { "2s" }),
                        imm8,
                        (c & 1) * 8 + 8
                    ),
                    (0, 14) => format!("movi {}, #{}", vl(rd, if q { "16b" } else { "8b" }), imm8),
                    (1, 14) => {
                        let mut v = 0u64;
                        for k in 0..8 {
                            if imm8 >> k & 1 == 1 {
                                v |= 0xFF << (8 * k)
                            }
                        }
                        if q {
                            format!("movi {}, #0x{:x}", vl(rd, "2d"), v)
                        } else {
                            format!("movi d{}, #0x{:x}", rd, v)
                        }
                    }
                    (0, _) => format!(
                        "fmov {}, #{}",
                        vl(rd, if q { "4s" } else { "2s" }),
                        fimm_text(imm8)
                    ),
                    _ => format!("fmov {}, #{}", vl(rd, "2d"), fimm_text(imm8)),
                };
                i(w, t)
            }
            13 | 14 => {
                // copy: dup element/general, umov, smov, ins general/element
                let sz = self.r.u32(4);
                let lanes = 16 >> sz;
                let idx = self.r.u32(lanes);
                let imm5 = (idx << (sz + 1)) | (1 << sz);
                let e = ELT[sz as usize];
                match self.r.u32(6) {
                    0 => {
                        if sz == 3 && !q {
                            return None;
                        }
                        i(
                            qw | 0x0E00_0400 | imm5 << 16 | rn << 5 | rd,
                            format!("dup {}, v{}.{}[{}]", vl(rd, arr(sz, q)), rn, e, idx),
                        )
                    }
                    1 => {
                        if sz == 3 && !q {
                            return None;
                        }
                        let r = self.s();
                        i(
                            qw | 0x0E00_0C00 | (1 << sz) << 16 | (r as u32) << 5 | rd,
                            format!("dup {}, {}", vl(rd, arr(sz, q)), rx(r, sz == 3, false)),
                        )
                    }
                    2 => {
                        let r = self.gz();
                        i(
                            ((sz == 3) as u32) << 30
                                | 0x0E00_3C00
                                | imm5 << 16
                                | rn << 5
                                | r as u32,
                            format!("umov {}, v{}.{}[{}]", rx(r, sz == 3, false), rn, e, idx),
                        )
                    }
                    3 => {
                        if sz == 3 || (sz == 2 && !q) {
                            return None;
                        }
                        let r = self.gz();
                        i(
                            qw | 0x0E00_2C00 | imm5 << 16 | rn << 5 | r as u32,
                            format!("smov {}, v{}.{}[{}]", rx(r, q, false), rn, e, idx),
                        )
                    }
                    4 => {
                        let r = self.s();
                        i(
                            1 << 30 | 0x0E00_1C00 | imm5 << 16 | (r as u32) << 5 | rd,
                            format!("ins v{}.{}[{}], {}", rd, e, idx, rx(r, sz == 3, false)),
                        )
                    }
                    _ => {
                        let i2 = self.r.u32(lanes);
                        i(
                            1 << 30
                                | 1 << 29
                                | 0x0E00_0400
                                | imm5 << 16
                                | (i2 << sz) << 11
                                | rn << 5
                                | rd,
                            format!("ins v{}.{}[{}], v{}.{}[{}]", rd, e, idx, rn, e, i2),
                        )
                    }
                }
            }
            15 => {
                // fmul by element (vector), scalar copy (mov s/d from lane)
                if self.r.bool() {
                    let sz = self.r.u32(2);
                    if sz == 1 && !q {
                        return None;
                    }
                    let (idx, l, h) = if sz == 1 {
                        let h = self.r.u32(2);
                        (h, 0, h)
                    } else {
                        let x = self.r.u32(4);
                        (x, x & 1, x >> 1)
                    };
                    let a = if sz == 1 {
                        "2d"
                    } else if q {
                        "4s"
                    } else {
                        "2s"
                    };
                    i(
                        qw | 0x0F80_9000 | sz << 22 | l << 21 | rm << 16 | h << 11 | rn << 5 | rd,
                        format!(
                            "fmul {}, {}, v{}.{}[{}]",
                            vl(rd, a),
                            vl(rn, a),
                            rm,
                            if sz == 1 { "d" } else { "s" },
                            idx
                        ),
                    )
                } else {
                    let sz = self.r.pick(&[2u32, 3]);
                    let idx = self.r.u32(16 >> sz);
                    let imm5 = (idx << (sz + 1)) | (1 << sz);
                    i(
                        0x5E00_0400 | imm5 << 16 | rn << 5 | rd,
                        format!(
                            "mov {}{}, v{}.{}[{}]",
                            ELT[sz as usize], rd, rn, ELT[sz as usize], idx
                        ),
                    )
                }
            }
            _ => {
                // scalar d-register integer forms
                match self.r.u32(5) {
                    0 => {
                        let u = self.r.u32(2);
                        i(
                            0x5E20_8400 | u << 29 | 3 << 22 | rm << 16 | rn << 5 | rd,
                            format!("{} d{}, d{}, d{}", ["add", "sub"][u as usize], rd, rn, rm),
                        )
                    }
                    1 => i(
                        0x5EF1_B800 | rn << 5 | rd,
                        format!("addp d{}, v{}.2d", rd, rn),
                    ),
                    2 => {
                        let (u, opc, mn) = self.r.pick(&[
                            (0u32, 8u32, "cmgt"),
                            (1, 8, "cmge"),
                            (0, 9, "cmeq"),
                            (1, 9, "cmle"),
                            (0, 10, "cmlt"),
                        ]);
                        i(
                            0x5E20_0800 | u << 29 | 3 << 22 | opc << 12 | rn << 5 | rd,
                            format!("{} d{}, d{}, #0", mn, rd, rn),
                        )
                    }
                    _ => {
                        let (u, opc, mn) =
                            self.r
                                .pick(&[(0u32, 0u32, "sshr"), (1, 0, "ushr"), (0, 10, "shl")]);
                        let sh = if opc == 10 {
                            self.r.u32(64)
                        } else {
                            1 + self.r.u32(64)
                        };
                        let enc = if opc == 10 { 64 + sh } else { 128 - sh };
                        i(
                            0x5F00_0400 | u << 29 | enc << 16 | opc << 11 | rn << 5 | rd,
                            format!("{} d{}, d{}, #{}", mn, rd, rn, sh),
                        )
                    }
                }
            }
        }
    }

    // SIMD structure loads and stores
    fn simd_ldst(&mut self) -> Option<Insn> {
        let rn = self.ptr();
        let off = self.off[rn as usize];
        let q = self.r.bool();
        let l = self.r.u32(2);
        let rt = self.v();
        let post = self.r.chance(1, 2);
        let (word, nbytes, text): (u32, i64, String) = match self.r.u32(3) {
            0 => {
                // multiple structures
                let (opc, nregs, inter) = self.r.pick(&[
                    (7u32, 1u32, 1u32),
                    (10, 2, 1),
                    (6, 3, 1),
                    (2, 4, 1),
                    (8, 2, 2),
                    (4, 3, 3),
                    (0, 4, 4),
                ]);
                let size = self.r.u32(4);
                if inter > 1 && size == 3 && !q {
                    return None;
                }
                let a = arr(size, q);
                let regs: Vec<String> = (0..nregs).map(|k| vl((rt + k) % 32, a)).collect();
                (
                    (q as u32) << 30
                        | 0x0C00_0000
                        | l << 22
                        | opc << 12
                        | size << 10
                        | (rn as u32) << 5
                        | rt,
                    (nregs as i64) * if q { 16 } else { 8 },
                    format!(
                        "{}{} {{ {} }}",
                        ["st", "ld"][l as usize],
                        inter,
                        regs.join(", ")
                    ),
                )
            }
            1 => {
                // single lane
                let sz = self.r.u32(4);
                let idx = self.r.u32(16 >> sz);
                let (opc, s, size, qq) = match sz {
                    0 => (0u32, (idx >> 2) & 1, idx & 3, idx >> 3),
                    1 => (2, (idx >> 1) & 1, (idx & 1) << 1, idx >> 2),
                    2 => (4, idx & 1, 0, idx >> 1),
                    _ => (4, 0, 1, idx),
                };
                (
                    qq << 30
                        | 0x0D00_0000
                        | l << 22
                        | opc << 13
                        | s << 12
                        | size << 10
                        | (rn as u32) << 5
                        | rt,
                    1 << sz,
                    format!(
                        "{}1 {{ v{}.{} }}[{}]",
                        ["st", "ld"][l as usize],
                        rt,
                        ELT[sz as usize],
                        idx
                    ),
                )
            }
            _ => {
                // ld1r
                let size = self.r.u32(4);
                (
                    (q as u32) << 30 | 0x0D40_C000 | size << 10 | (rn as u32) << 5 | rt,
                    1 << size,
                    format!("ld1r {{ {} }}", vl(rt, arr(size, q))),
                )
            }
        };
        if off < 0 || off + nbytes > REGION {
            return None;
        }
        if !post {
            let m = self.mem(rn, 0, nbytes, 0, 1);
            return Some(Insn {
                word,
                text: format!("{}, [{}]", text, rx(rn, true, true)),
                fix: Fix::None,
                mem: m,
                class: "",
            });
        }
        // post-index by the transfer size (rm = 31) or by an index register
        if self.r.bool() {
            if off + nbytes >= REGION {
                return None;
            }
            let m = self.mem(rn, 0, nbytes, nbytes, 1);
            Some(Insn {
                word: word | 0x0080_0000 | 31 << 16,
                text: format!("{}, [{}], #{}", text, rx(rn, true, true), nbytes),
                fix: Fix::None,
                mem: m,
                class: "",
            })
        } else {
            let (ir, iv) = self.idx[self.r.below(self.idx.len() as u64) as usize];
            let d = iv as i64;
            if !(0..REGION).contains(&(off + d)) {
                return None;
            }
            let m = self.mem(rn, 0, nbytes, d, 1);
            Some(Insn {
                word: word | 0x0080_0000 | (ir as u32) << 16,
                text: format!(
                    "{}, [{}], {}",
                    text,
                    rx(rn, true, true),
                    rx(ir, true, false)
                ),
                fix: Fix::None,
                mem: m,
                class: "",
            })
        }
    }
}

/// simulate pointer offsets through a sequence: is every access inside the region and suitably aligned?
pub fn mem_ok(seq: &[Insn], off0: &[i64; 32]) -> bool {
    let mut off = *off0;
    for i in seq {
        if let Some(m) = &i.mem {
            let o = off[m.base as usize];
            if o + m.lo < 0 || o + m.hi > REGION || (o + m.lo) % m.align != 0 {
                return false;
            }
            off[m.base as usize] = o + m.wb;
            if !(0..=REGION).contains(&off[m.base as usize]) {
                return false;
            }
        }
    }
    true
}

/// the immr bits that matter for a logical immediate with this N:imms (the assembler zeroes the others)
fn canon(n: u32, imms: u32) -> u32 {
    let v = (n << 6) | (!imms & 0x3F);
    if v == 0 {
        0
    } else {
        (1u32 << (31 - v.leading_zeros())) - 1
    }
}
