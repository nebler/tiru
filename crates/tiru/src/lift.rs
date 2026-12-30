// AArch64 -> Wasm instruction lifter. One function, two modes: the same code path
// records register uses/defs (analysis) and emits Wasm bytes (emission).

pub const R_N: usize = 32;
pub const R_Z: usize = 33;
pub const R_C: usize = 34;
pub const R_V: usize = 35;
pub const R_VLO: usize = 36;
pub const R_VHI: usize = 68;
pub const NREG: usize = 100;
pub const G_PC: u32 = 100;
pub const G_TPIDR: u32 = 101;
pub const G_FPCR: u32 = 102;
pub const G_FPSR: u32 = 103;
pub const NGLOBAL: u32 = 104;
// position-independent (shared-object / PIE) modules import two more immutable globals after the register file:
// the load base (added to every pc-relative address) and the table offset of the module's first instruction word
pub const G_BASE: u32 = NGLOBAL;
pub const G_TOFF: u32 = NGLOBAL + 1;
pub const REGBASE: u32 = 0x200;
pub const FLAGS: u128 = 0xF << 32;

pub const I32: u8 = 0x7F;
pub const I64: u8 = 0x7E;
pub const F32: u8 = 0x7D;
pub const F64: u8 = 0x7C;
pub const V128: u8 = 0x7B;

// function indices of imports and helpers (fixed layout, see main.rs)
pub const F_SYS: u32 = 0;
pub const F_TRAP: u32 = 1;
pub const F_UMULH: u32 = 2;
pub const F_SMULH: u32 = 3;

pub fn regtype(r: usize) -> u8 {
    if r < 32 { I64 } else if r < 36 { I32 } else if r < 68 { F64 } else { I64 }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum FSrc { None, Sub64, Sub32, Add64, Add32, And64, Fcmp }

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Ctl { Next, Jump(u64), Cond(u64), Call(u64), CallReg(u8), JumpReg(u8), Ret(u8), Svc, Trap }

pub struct Em {
    pub c: Vec<u8>,
    pub uses: u128,
    pub defs: u128,
    pub cond_uses: u16,
    pub raw_flags: bool,
    pub konst: Option<(u8, u64)>,
    pub lmap: [u32; NREG],
    pub ltypes: Vec<u8>,
    tmps: [Vec<u32>; 5],
    tcur: [usize; 5],
    pub fsrc: FSrc,
    pub mat: bool,
    pub future_conds: u16,
    fa: u32, fb: u32, ffa: u32, ffb: u32,
    pub fuse: bool,
    pub regmem: bool,
    /// position-independent output: pc-relative values are link addresses plus the imported load base
    pub pic: bool,
    pub marks: Vec<(u64, u32)>,
    /// the last `local.set`: (end offset, local, opcode offset), for the set+get -> tee peephole
    last_set: (usize, u32, usize),
    /// final index of each local (creation order -> declaration order), and per local its number of accesses
    pub remap: Option<Vec<u32>>,
    pub lcount: Vec<u32>,
    /// address map: (start, end, kind) byte ranges of glue code; kind 1 register flush, 2 reload, 3 return-pc check, 4 entry load
    pub spans: Vec<(u32, u32, u8)>,
}

fn tyidx(t: u8) -> usize { (0x7F - t) as usize }

impl Em {
    pub fn new() -> Em {
        Em { c: Vec::new(), uses: 0, defs: 0, cond_uses: 0, raw_flags: false, konst: None, lmap: [u32::MAX; NREG], ltypes: Vec::new(),
             tmps: Default::default(), tcur: [0; 5], fsrc: FSrc::None, mat: true, future_conds: 0,
             fa: u32::MAX, fb: u32::MAX, ffa: u32::MAX, ffb: u32::MAX, fuse: true, regmem: false, pic: false, marks: Vec::new(), last_set: (usize::MAX, 0, 0), remap: None, lcount: Vec::new(), spans: Vec::new() }
    }
    pub fn mark(&mut self, a: u64) { self.marks.push((a, self.c.len() as u32)) }
    pub fn span(&mut self, start: usize, kind: u8) { if self.c.len() > start { self.spans.push((start as u32, self.c.len() as u32, kind)) } }
    pub fn begin_insn(&mut self) { self.uses = 0; self.defs = 0; self.cond_uses = 0; self.raw_flags = false; self.konst = None; self.tcur = [0; 5]; }
    pub fn u(&mut self, mut v: u64) { loop { let b = (v & 0x7F) as u8; v >>= 7; if v == 0 { self.c.push(b); break } else { self.c.push(b | 0x80) } } }
    pub fn s(&mut self, mut v: i64) { loop { let b = (v & 0x7F) as u8; v >>= 7; if (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0) { self.c.push(b); break } else { self.c.push(b | 0x80) } } }
    pub fn op(&mut self, b: u8) { self.c.push(b) }
    pub fn ops(&mut self, b: &[u8]) { self.c.extend_from_slice(b) }
    pub fn i64c(&mut self, v: i64) { self.op(0x42); self.s(v) }
    pub fn i32c(&mut self, v: i32) { self.op(0x41); self.s(v as i64) }
    fn lidx(&mut self, i: u32) { if let Some(c) = self.lcount.get_mut(i as usize) { *c += 1 } let j = self.remap.as_ref().map_or(i, |m| m[i as usize]); self.u(j as u64) }
    pub fn lget(&mut self, i: u32) {
        // `local.set i; local.get i` is `local.tee i`
        if self.last_set.0 == self.c.len() && self.last_set.1 == i { let o = self.last_set.2; self.c[o] = 0x22; self.last_set.0 = usize::MAX; return }
        self.op(0x20); self.lidx(i)
    }
    pub fn lset(&mut self, i: u32) { let o = self.c.len(); self.op(0x21); self.lidx(i); self.last_set = (self.c.len(), i, o) }
    pub fn ltee(&mut self, i: u32) { self.op(0x22); self.lidx(i) }
    pub fn gget(&mut self, i: u32) { self.op(0x23); self.u(i as u64) }
    pub fn gset(&mut self, i: u32) { self.op(0x24); self.u(i as u64) }
    // guest register file: Wasm globals, or fixed slots in linear memory (REGBASE + 8*n)
    pub fn sget(&mut self, g: u32) { if self.regmem { self.i32c((REGBASE + 8 * g) as i32); self.op(match regtype(g as usize) { I32 => 0x28, F64 => 0x2B, _ => 0x29 }); self.op(0); self.op(0) } else { self.gget(g) } }
    pub fn sset_pre(&mut self, g: u32) { if self.regmem { self.i32c((REGBASE + 8 * g) as i32) } }
    pub fn sset_post(&mut self, g: u32) { if self.regmem { self.op(match regtype(g as usize) { I32 => 0x36, F64 => 0x39, _ => 0x37 }); self.op(0); self.op(0) } else { self.gset(g) } }
    /// push the run-time value of link-time address `v` (i64)
    pub fn addr64(&mut self, v: i64) { self.i64c(v); if self.pic { self.gget(G_BASE); self.op(0x7C) } }
    /// push the run-time value of link-time address `v`, wrapped to a 32-bit memory address
    pub fn addr32(&mut self, v: i64) { self.i32c(v as i32); if self.pic { self.gget(G_BASE); self.op(0xA7); self.op(0x6A) } }
    pub fn call(&mut self, f: u32) { self.op(0x10); self.u(f as u64) }
    pub fn simd(&mut self, o: u32) { self.op(0xFD); self.u(o as u64) }
    pub fn new_local(&mut self, t: u8) -> u32 { self.ltypes.push(t); self.lcount.push(0); (self.ltypes.len() - 1) as u32 }
    pub fn local_of(&mut self, r: usize) -> u32 { if self.lmap[r] == u32::MAX { self.lmap[r] = self.new_local(regtype(r)); } self.lmap[r] }
    pub fn rget(&mut self, r: usize) { if (self.defs >> r) & 1 == 0 { self.uses |= 1 << r } let l = self.local_of(r); self.lget(l) }
    pub fn rset(&mut self, r: usize) { self.defs |= 1 << r; let l = self.local_of(r); self.lset(l) }
    pub fn tmp(&mut self, t: u8) -> u32 {
        let k = tyidx(t);
        if self.tcur[k] == self.tmps[k].len() { let l = self.new_local(t); self.tmps[k].push(l); }
        self.tcur[k] += 1; self.tmps[k][self.tcur[k] - 1]
    }
    fn fa(&mut self) -> u32 { if self.fa == u32::MAX { self.fa = self.new_local(I64) } self.fa }
    fn fb(&mut self) -> u32 { if self.fb == u32::MAX { self.fb = self.new_local(I64) } self.fb }
    fn ffa(&mut self) -> u32 { if self.ffa == u32::MAX { self.ffa = self.new_local(F64) } self.ffa }
    fn ffb(&mut self) -> u32 { if self.ffb == u32::MAX { self.ffb = self.new_local(F64) } self.ffb }

    // ---- integer register access ----
    pub fn x(&mut self, n: usize) { if n == 31 { self.i64c(0) } else { self.rget(n) } }
    pub fn xs(&mut self, n: usize) { self.rget(n) }
    pub fn w(&mut self, n: usize) { if n == 31 { self.i32c(0) } else { self.rget(n); self.op(0xA7) } }
    pub fn ws(&mut self, n: usize) { self.rget(n); self.op(0xA7) }
    pub fn setx(&mut self, n: usize) { if n == 31 { self.op(0x1A) } else { self.rset(n) } }
    pub fn setxs(&mut self, n: usize) { self.rset(n) }
    pub fn setw(&mut self, n: usize) { if n == 31 { self.op(0x1A) } else { self.op(0xAD); self.rset(n) } }
    pub fn setws(&mut self, n: usize) { self.op(0xAD); self.rset(n) }
    pub fn reg(&mut self, sf: bool, n: usize) { if sf { self.x(n) } else { self.w(n) } }
    pub fn regs(&mut self, sf: bool, n: usize) { if sf { self.xs(n) } else { self.ws(n) } }
    pub fn setreg(&mut self, sf: bool, n: usize) { if sf { self.setx(n) } else { self.setw(n) } }
    pub fn setregs(&mut self, sf: bool, n: usize) { if sf { self.setxs(n) } else { self.setws(n) } }
    pub fn kc(&mut self, sf: bool, v: u64) { if sf { self.i64c(v as i64) } else { self.i32c(v as u32 as i32) } }
    pub fn ar(&mut self, sf: bool, op32: u8) { self.op(if sf { op32 + 0x12 } else { op32 }) }
    pub fn cmp(&mut self, sf: bool, op32: u8) { self.op(if sf { op32 + 0x0B } else { op32 }) }
    fn ity(sf: bool) -> u8 { if sf { I64 } else { I32 } }
    fn setflag(&mut self, f: usize) { self.rset(f) }
    fn getflag(&mut self, f: usize) { self.raw_flags = true; self.rget(f) }

    // ---- vector/fp register access ----
    pub fn d(&mut self, n: usize) { self.rget(R_VLO + n) }
    pub fn dbits(&mut self, n: usize) { self.rget(R_VLO + n); self.op(0xBD) }
    pub fn f(&mut self, n: usize) { self.rget(R_VLO + n); self.op(0xBD); self.op(0xA7); self.op(0xBE) }
    pub fn fp(&mut self, dbl: bool, n: usize) { if dbl { self.d(n) } else { self.f(n) } }
    pub fn zero_hi(&mut self, n: usize) { self.i64c(0); self.rset(R_VHI + n) }
    pub fn setd(&mut self, n: usize) { self.rset(R_VLO + n); self.zero_hi(n) }
    pub fn setdbits(&mut self, n: usize) { self.op(0xBF); self.rset(R_VLO + n); self.zero_hi(n) }
    pub fn setf(&mut self, n: usize) { self.op(0xBC); self.op(0xAD); self.op(0xBF); self.rset(R_VLO + n); self.zero_hi(n) }
    pub fn setfp(&mut self, dbl: bool, n: usize) { if dbl { self.setd(n) } else { self.setf(n) } }
    pub fn fop(&mut self, dbl: bool, op32: u8) { self.op(if dbl { op32 + 0x0E } else { op32 }) }
    pub fn v(&mut self, n: usize) { self.rget(R_VLO + n); self.op(0xBD); self.simd(0x12); self.rget(R_VHI + n); self.simd(0x1E); self.op(1) }
    pub fn setv(&mut self, n: usize) {
        let t = self.tmp(V128); self.ltee(t); self.simd(0x1D); self.op(0); self.op(0xBF); self.rset(R_VLO + n);
        self.lget(t); self.simd(0x1D); self.op(1); self.rset(R_VHI + n);
    }
    // set from v128, zeroing the upper half when q == false
    pub fn setvq(&mut self, q: bool, n: usize) { if q { self.setv(n) } else { self.simd(0x1D); self.op(0); self.setdbits(n) } }

    // ---- memory ----
    fn ld(&mut self, opc: u8) { self.op(opc); self.op(0); self.op(0) }
    fn load_x(&mut self, size: u32, signed: bool, to64: bool) {
        match (size, signed, to64) {
            (0, false, _) => self.ld(0x31), (0, true, true) => self.ld(0x30), (0, true, false) => { self.ld(0x2C); self.op(0xAD) }
            (1, false, _) => self.ld(0x33), (1, true, true) => self.ld(0x32), (1, true, false) => { self.ld(0x2E); self.op(0xAD) }
            (2, false, _) => self.ld(0x35), (2, true, _) => self.ld(0x34),
            _ => self.ld(0x29),
        }
    }
    fn store_x(&mut self, size: u32) { self.ld(match size { 0 => 0x3C, 1 => 0x3D, 2 => 0x3E, _ => 0x37 }) }
    // load FP/SIMD register n of 2^size bytes from address in local ta
    fn load_v(&mut self, size: u32, ta: u32, off: i32, n: usize) {
        self.lget(ta); if off != 0 { self.i32c(off); self.op(0x6A) }
        match size {
            3 => { self.ld(0x2B); self.rset(R_VLO + n); self.zero_hi(n) }
            4 => { self.ld(0x2B); self.rset(R_VLO + n); self.lget(ta); self.i32c(off + 8); self.op(0x6A); self.ld(0x29); self.rset(R_VHI + n) }
            _ => { self.load_x(size, false, true); self.setdbits(n) }
        }
    }
    fn store_v(&mut self, size: u32, ta: u32, off: i32, n: usize) {
        self.lget(ta); if off != 0 { self.i32c(off); self.op(0x6A) }
        match size {
            3 => { self.d(n); self.ld(0x39) }
            4 => { self.d(n); self.ld(0x39); self.lget(ta); self.i32c(off + 8); self.op(0x6A); self.rget(R_VHI + n); self.ld(0x37) }
            _ => { self.dbits(n); self.store_x(size) }
        }
    }

    // ---- flags ----
    fn do_mat(&self, fusable: u16) -> bool { !self.fuse || self.mat || (self.future_conds & !fusable) != 0 }
    // stack: a b (natural width). Performs add/sub, sets dest, optionally flags.
    fn addsub(&mut self, sf: bool, sub: bool, s: bool, rd: usize, rd_sp: bool) {
        if !s { self.ar(sf, if sub { 0x6B } else { 0x6A }); if rd_sp { self.setregs(sf, rd) } else { self.setreg(sf, rd) } return; }
        let t = Self::ity(sf);
        let tb = self.tmp(t); let ta = self.tmp(t); let tr = self.tmp(t);
        self.lset(tb); self.lset(ta);
        self.lget(ta); self.lget(tb); self.ar(sf, if sub { 0x6B } else { 0x6A });
        if rd == 31 { self.lset(tr) } else { self.ltee(tr); self.setreg(sf, rd) } // cmp/cmn: no destination
        self.defs |= FLAGS;
        let (fa, fb) = (self.fa(), self.fb());
        if sub {
            self.lget(ta); if !sf { self.op(0xAD) } self.lset(fa);
            self.lget(tb); if !sf { self.op(0xAD) } self.lset(fb);
            self.fsrc = if sf { FSrc::Sub64 } else { FSrc::Sub32 };
        } else {
            self.lget(tr); if !sf { self.op(0xAD) } self.lset(fa);
            self.fsrc = if sf { FSrc::Add64 } else { FSrc::Add32 };
        }
        let fusable: u16 = if sub { 0xFF3F } else { 0xC033 };
        if self.do_mat(fusable) {
            self.lget(tr); self.kc(sf, 0); self.cmp(sf, 0x48); self.setflag(R_N);
            self.lget(tr); self.cmp(sf, 0x45); self.setflag(R_Z);
            if sub {
                self.lget(ta); self.lget(tb); self.cmp(sf, 0x4F); self.setflag(R_C);
                self.lget(ta); self.lget(tb); self.ar(sf, 0x73); self.lget(ta); self.lget(tr); self.ar(sf, 0x73); self.ar(sf, 0x71);
            } else {
                self.lget(tr); self.lget(ta); self.cmp(sf, 0x49); self.setflag(R_C);
                self.lget(ta); self.lget(tr); self.ar(sf, 0x73); self.lget(tb); self.lget(tr); self.ar(sf, 0x73); self.ar(sf, 0x71);
            }
            self.kc(sf, 0); self.cmp(sf, 0x48); self.setflag(R_V);
        }
    }
    // stack: res (natural) -> res ; sets flags for logical op
    fn flags_logic(&mut self, sf: bool) {
        let t = Self::ity(sf); let tr = self.tmp(t); self.ltee(tr);
        self.defs |= FLAGS;
        let fa = self.fa();
        self.lget(tr); if !sf { self.op(0xAC) } self.lset(fa);
        self.fsrc = FSrc::And64; // 32-bit result is sign-extended so 64-bit tests apply
        if self.do_mat(0xFFFF) {
            self.lget(tr); self.kc(sf, 0); self.cmp(sf, 0x48); self.setflag(R_N);
            self.lget(tr); self.cmp(sf, 0x45); self.setflag(R_Z);
            self.i32c(0); self.setflag(R_C); self.i32c(0); self.setflag(R_V);
        }
    }
    fn rawcond(&mut self, c: u32) {
        let base = c >> 1;
        match base {
            0 => self.rget(R_Z), 1 => self.rget(R_C), 2 => self.rget(R_N), 3 => self.rget(R_V),
            4 => { self.rget(R_C); self.rget(R_Z); self.op(0x45); self.op(0x71) }
            5 => { self.rget(R_N); self.rget(R_V); self.op(0x46) }
            6 => { self.rget(R_N); self.rget(R_V); self.op(0x46); self.rget(R_Z); self.op(0x45); self.op(0x71) }
            _ => self.i32c(1),
        }
        if c & 1 == 1 && base != 7 { self.op(0x45) }
    }
    /// push i32 truth value of condition c
    pub fn cond(&mut self, c: u32) {
        self.cond_uses |= 1 << c;
        if c >= 14 { self.i32c(1); return; }
        // record flag uses for liveness regardless of fusion
        let need: u128 = match c >> 1 { 0 => 1 << R_Z, 1 => 1 << R_C, 2 => 1 << R_N, 3 => 1 << R_V, 4 => (1 << R_C) | (1 << R_Z), 5 => (1 << R_N) | (1 << R_V), _ => (1 << R_N) | (1 << R_V) | (1 << R_Z) };
        self.uses |= need & !self.defs;
        let fs = if self.fuse { self.fsrc } else { FSrc::None };
        let (fa, fb) = (self.fa, self.fb);
        match fs {
            FSrc::Sub64 | FSrc::Sub32 if c != 6 && c != 7 => {
                let sf = fs == FSrc::Sub64;
                if c == 4 || c == 5 {
                    self.lget(fa); if !sf { self.op(0xA7) } self.lget(fb); if !sf { self.op(0xA7) } self.ar(sf, 0x6B); self.kc(sf, 0); self.cmp(sf, if c == 4 { 0x48 } else { 0x4E });
                } else {
                    self.lget(fa); if !sf { self.op(0xA7) } self.lget(fb); if !sf { self.op(0xA7) }
                    let o = match c { 0 => 0x46, 1 => 0x47, 2 => 0x4F, 3 => 0x49, 8 => 0x4B, 9 => 0x4D, 10 => 0x4E, 11 => 0x48, 12 => 0x4A, _ => 0x4C };
                    self.cmp(sf, o);
                }
            }
            FSrc::Add64 | FSrc::Add32 if c <= 1 || c == 4 || c == 5 => {
                let sf = fs == FSrc::Add64;
                self.lget(fa); if !sf { self.op(0xA7) }
                match c { 0 => self.cmp(sf, 0x45), 1 => { self.cmp(sf, 0x45); self.op(0x45) } 4 => { self.kc(sf, 0); self.cmp(sf, 0x48) } _ => { self.kc(sf, 0); self.cmp(sf, 0x4E) } }
            }
            FSrc::And64 => {
                match c {
                    0 => { self.lget(fa); self.op(0x50) } 1 => { self.lget(fa); self.op(0x50); self.op(0x45) }
                    3 | 7 | 9 => self.i32c(1), 2 | 6 | 8 => self.i32c(0),
                    4 | 11 => { self.lget(fa); self.i64c(0); self.op(0x53) } 5 | 10 => { self.lget(fa); self.i64c(0); self.op(0x59) }
                    12 => { self.lget(fa); self.i64c(0); self.op(0x55) } _ => { self.lget(fa); self.i64c(0); self.op(0x57) }
                }
            }
            FSrc::Fcmp => {
                let (a, b) = (self.ffa, self.ffb);
                // (op, negate)
                let (o, neg): (u8, bool) = match c {
                    0 => (0x61, false), 1 => (0x62, false), 2 => (0x63, true), 3 => (0x63, false), 4 => (0x63, false), 5 => (0x63, true),
                    8 => (0x65, true), 9 => (0x65, false), 10 => (0x66, false), 11 => (0x66, true), 12 => (0x64, false), 13 => (0x64, true),
                    _ => (0, false),
                };
                if c == 6 || c == 7 {
                    self.lget(a); self.lget(a); self.op(0x62); self.lget(b); self.lget(b); self.op(0x62); self.op(0x72); if c == 7 { self.op(0x45) }
                } else { self.lget(a); self.lget(b); self.op(o); if neg { self.op(0x45) } }
            }
            _ => self.rawcond(c),
        }
    }
    fn shifted(&mut self, sf: bool, rm: usize, sh: u32, amt: u32) {
        self.reg(sf, rm);
        if amt != 0 { self.kc(sf, amt as u64); self.ar(sf, match sh { 0 => 0x74, 1 => 0x76, 2 => 0x75, _ => 0x78 }) }
    }
    fn extended(&mut self, sf: bool, rm: usize, option: u32, sh: u32) {
        self.x(rm);
        match option { 0 => { self.i64c(0xFF); self.op(0x83) } 1 => { self.i64c(0xFFFF); self.op(0x83) } 2 => { self.i64c(0xFFFF_FFFF); self.op(0x83) }
            4 => self.op(0xC2), 5 => self.op(0xC3), 6 => self.op(0xC4), _ => {} }
        if sh != 0 { self.i64c(sh as i64); self.op(0x86) }
        if !sf { self.op(0xA7) }
    }
    fn fimm(imm8: u32) -> u64 {
        let sign = ((imm8 >> 7) & 1) as u64; let b6 = ((imm8 >> 6) & 1) as u64;
        let exp = ((b6 ^ 1) << 10) | (if b6 == 1 { 0xFF << 2 } else { 0 }) | ((imm8 as u64 >> 4) & 3);
        (sign << 63) | (exp << 52) | (((imm8 & 0xF) as u64) << 48)
    }
}

fn sext(v: u32, bits: u32) -> i64 { ((v as i64) << (64 - bits)) >> (64 - bits) }
fn ones(n: u32) -> u64 { if n >= 64 { !0 } else { (1u64 << n) - 1 } }

pub fn decode_bitmask(n: u32, imms: u32, immr: u32, size: u32) -> Option<u64> {
    let v = (n << 6) | (!imms & 0x3F);
    if v == 0 { return None }
    let len = 31 - v.leading_zeros();
    let esize = 1u32 << len;
    if esize > size { return None }
    let levels = esize - 1;
    let s = imms & levels; let r = immr & levels;
    if s == levels { return None }
    let welem = ones(s + 1);
    let rot = if r == 0 { welem } else { ((welem >> r) | (welem << (esize - r))) & ones(esize) };
    let mut out = 0u64; let mut i = 0;
    while i < size { out |= rot << i; i += esize; }
    Some(out)
}

pub fn lift(e: &mut Em, pc: u64, i: u32) -> Result<Ctl, String> {
    let rd = (i & 31) as usize; let rn = ((i >> 5) & 31) as usize; let rm = ((i >> 16) & 31) as usize; 
    let sf = (i >> 31) & 1 == 1;
    let bad = || Err(format!("unsupported {:08x}", i));
    match (i >> 25) & 0xF {
        8 | 9 => {
            match (i >> 23) & 7 {
                0 | 1 => {
                    let imm = sext((((i >> 5) & 0x7FFFF) << 2) | ((i >> 29) & 3), 21);
                    let v = if sf { ((pc & !0xFFF) as i64).wrapping_add(imm << 12) } else { (pc as i64).wrapping_add(imm) };
                    e.addr64(v); e.setx(rd); e.konst = Some((rd as u8, v as u64));
                }
                2 => {
                    let sub = (i >> 30) & 1 == 1; let s = (i >> 29) & 1 == 1;
                    let mut imm = ((i >> 10) & 0xFFF) as u64; if (i >> 22) & 1 == 1 { imm <<= 12 }
                    e.regs(sf, rn); e.kc(sf, imm); e.addsub(sf, sub, s, rd, !s);
                }
                4 => {
                    let opc = (i >> 29) & 3; let n = (i >> 22) & 1;
                    if !sf && n == 1 { return bad() }
                    let Some(mask) = decode_bitmask(n, (i >> 10) & 63, (i >> 16) & 63, if sf { 64 } else { 32 }) else { return bad() };
                    e.reg(sf, rn); e.kc(sf, mask); e.ar(sf, [0x71, 0x72, 0x73, 0x71][opc as usize]);
                    if opc == 3 { e.flags_logic(sf); e.setreg(sf, rd) } else { e.setregs(sf, rd) }
                }
                5 => {
                    let opc = (i >> 29) & 3; let hw = (i >> 21) & 3; let imm16 = ((i >> 5) & 0xFFFF) as u64; let sh = hw * 16;
                    if !sf && hw > 1 { return bad() }
                    match opc {
                        0 => { let mut v = !(imm16 << sh); if !sf { v &= 0xFFFF_FFFF } e.i64c(v as i64); e.setx(rd) }
                        2 => { e.i64c((imm16 << sh) as i64); e.setx(rd) }
                        3 => { let mut m = !(0xFFFFu64 << sh); if !sf { m &= 0xFFFF_FFFF } e.x(rd); e.i64c(m as i64); e.op(0x83); e.i64c((imm16 << sh) as i64); e.op(0x84); e.setx(rd) }
                        _ => return bad(),
                    }
                }
                6 => {
                    let opc = (i >> 29) & 3; let n = (i >> 22) & 1; let r = (i >> 16) & 63; let s = (i >> 10) & 63;
                    let size = if sf { 64 } else { 32 };
                    if (n == 1) != sf || r >= size || s >= size { return bad() }
                    match opc {
                        2 => {
                            e.reg(sf, rn);
                            if s >= r { if r != 0 { e.kc(sf, r as u64); e.ar(sf, 0x76) } if s - r + 1 < size { e.kc(sf, ones(s - r + 1)); e.ar(sf, 0x71) } }
                            else { e.kc(sf, ones(s + 1)); e.ar(sf, 0x71); e.kc(sf, (size - r) as u64); e.ar(sf, 0x74) }
                            e.setreg(sf, rd);
                        }
                        0 => {
                            e.reg(sf, rn); e.kc(sf, (size - 1 - s) as u64); e.ar(sf, 0x74);
                            let a = if s >= r { size - 1 - s + r } else { r - s - 1 };
                            e.kc(sf, a as u64); e.ar(sf, 0x75); e.setreg(sf, rd);
                        }
                        1 => {
                            if s >= r {
                                let m = ones(s - r + 1);
                                e.reg(sf, rd); e.kc(sf, !m); e.ar(sf, 0x71); e.reg(sf, rn); e.kc(sf, r as u64); e.ar(sf, 0x76); e.kc(sf, m); e.ar(sf, 0x71); e.ar(sf, 0x72);
                            } else {
                                let lsb = size - r; let m = ones(s + 1) << lsb;
                                e.reg(sf, rd); e.kc(sf, !m); e.ar(sf, 0x71); e.reg(sf, rn); e.kc(sf, lsb as u64); e.ar(sf, 0x74); e.kc(sf, m); e.ar(sf, 0x71); e.ar(sf, 0x72);
                            }
                            e.setreg(sf, rd);
                        }
                        _ => return bad(),
                    }
                }
                7 => {
                    let n = (i >> 22) & 1; let lsb = (i >> 10) & 63; let size = if sf { 64 } else { 32 };
                    if i & (1 << 21) != 0 || (i >> 29) & 3 != 0 || (n == 1) != sf || lsb >= size { return bad() }
                    if lsb == 0 { e.reg(sf, rm) }
                    else if rn == rm { e.reg(sf, rm); e.kc(sf, lsb as u64); e.ar(sf, 0x78) }
                    else { e.reg(sf, rn); e.kc(sf, (size - lsb) as u64); e.ar(sf, 0x74); e.reg(sf, rm); e.kc(sf, lsb as u64); e.ar(sf, 0x76); e.ar(sf, 0x72) }
                    e.setreg(sf, rd);
                }
                _ => return bad(),
            }
            Ok(Ctl::Next)
        }
        10 | 11 => {
            if i & 0x7C00_0000 == 0x1400_0000 {
                let t = (pc as i64).wrapping_add(sext(i & 0x3FF_FFFF, 26) << 2) as u64;
                return Ok(if sf { Ctl::Call(t) } else { Ctl::Jump(t) });
            }
            let t19 = (pc as i64).wrapping_add(sext((i >> 5) & 0x7FFFF, 19) << 2) as u64;
            if i & 0x7E00_0000 == 0x3400_0000 {
                if sf { e.x(rd); e.op(0x50); if (i >> 24) & 1 == 1 { e.op(0x45) } } else { e.w(rd); if (i >> 24) & 1 == 0 { e.op(0x45) } }
                return Ok(Ctl::Cond(t19));
            }
            if i & 0x7E00_0000 == 0x3600_0000 {
                let bit = ((i >> 31) << 5) | ((i >> 19) & 31);
                let t = (pc as i64).wrapping_add(sext((i >> 5) & 0x3FFF, 14) << 2) as u64;
                e.x(rd); e.i64c(bit as i64); e.op(0x88); e.op(0xA7); e.i32c(1); e.op(0x71);
                if (i >> 24) & 1 == 0 { e.op(0x45) }
                return Ok(Ctl::Cond(t));
            }
            if i & 0xFF00_0010 == 0x5400_0000 { e.cond(i & 15); return Ok(Ctl::Cond(t19)); }
            if i & 0xFFE0_001F == 0xD400_0001 { return Ok(Ctl::Svc) }
            if i & 0xFFE0_001F == 0xD420_0000 { return Ok(Ctl::Trap) }
            if i & 0xFFFF_F01F == 0xD503_201F || i & 0xFFFF_F01F == 0xD503_301F { return Ok(Ctl::Next) }
            if i & 0xFFF0_0000 == 0xD530_0000 {
                match (i >> 5) & 0x7FFF {
                    0x5E82 => e.gget(G_TPIDR), 0x5A20 => e.gget(G_FPCR), 0x5A21 => e.gget(G_FPSR), 0x5807 => e.i64c(0x10), 0x5801 => e.i64c(0x8444_C004), 0x4000 => e.i64c(0x610F_0000),
                    0x5A10 => { e.getflag(R_N); e.i32c(31); e.op(0x74); e.getflag(R_Z); e.i32c(30); e.op(0x74); e.op(0x72); e.getflag(R_C); e.i32c(29); e.op(0x74); e.op(0x72); e.getflag(R_V); e.i32c(28); e.op(0x74); e.op(0x72); e.op(0xAD) }
                    _ => return bad(),
                }
                e.setx(rd); return Ok(Ctl::Next);
            }
            if i & 0xFFFF_FFE0 == 0xD51B_4200 { // MSR NZCV, Xt
                e.fsrc = FSrc::None;
                for (j, f) in [R_N, R_Z, R_C, R_V].into_iter().enumerate() {
                    e.w(rd); e.i32c(31 - j as i32); e.op(0x76); e.i32c(1); e.op(0x71); e.setflag(f);
                }
                return Ok(Ctl::Next);
            }
            if i & 0xFFF0_0000 == 0xD510_0000 {
                e.x(rd);
                match (i >> 5) & 0x7FFF { 0x5E82 => e.gset(G_TPIDR), 0x5A20 => {
                    e.gset(G_FPCR); e.gget(G_FPCR); e.op(0x50); e.op(0x45);
                    e.op(0x04); e.op(0x40); e.i64c(-2); e.call(F_TRAP); e.op(0x00); e.op(0x0B);
                }, 0x5A21 => e.gset(G_FPSR), _ => return bad() }
                return Ok(Ctl::Next);
            }
            if i & 0xFFFF_FC1F == 0xD61F_0000 { return Ok(Ctl::JumpReg(rn as u8)) }
            if i & 0xFFFF_FC1F == 0xD63F_0000 { return Ok(Ctl::CallReg(rn as u8)) }
            if i & 0xFFFF_FC1F == 0xD65F_0000 { return Ok(Ctl::Ret(rn as u8)) }
            bad()
        }
        4 | 6 | 12 | 14 => { loadstore(e, pc, i)?; Ok(Ctl::Next) }
        5 | 13 => { dpreg(e, i)?; Ok(Ctl::Next) }
        7 | 15 => { fpsimd(e, i)?; Ok(Ctl::Next) }
        _ => bad(),
    }
}

fn loadstore(e: &mut Em, pc: u64, i: u32) -> Result<(), String> {
    let rt = (i & 31) as usize; let rn = ((i >> 5) & 31) as usize;
    let size = (i >> 30) & 3; let v = (i >> 26) & 1 == 1;
    let bad = || Err(format!("unsupported {:08x}", i));
    let ta = e.tmp(I32);
    if i & 0x3F00_0000 == 0x0800_0000 {
        let o2 = (i >> 23) & 1; let l = (i >> 22) & 1; let o1 = (i >> 21) & 1; let rs = ((i >> 16) & 31) as usize;
        e.xs(rn); e.op(0xA7); e.lset(ta);
        if o1 == 0 {
            if l == 1 { e.lget(ta); e.load_x(size, false, true); e.setx(rt) }
            else { e.lget(ta); e.x(rt); e.store_x(size); if o2 == 0 { e.i64c(0); e.setx(rs) } }
        } else if o2 == 0 && size >= 2 {
            // LDXP/STXP and acquire/release forms use the same single-thread
            // model as LDXR/STXR. Capture the address before writing either Rt.
            for (k, reg) in [rt, ((i >> 10) & 31) as usize].into_iter().enumerate() {
                e.lget(ta);
                if k != 0 { e.i32c(1 << size); e.op(0x6A) }
                if l == 1 { e.load_x(size, false, true); e.setx(reg) }
                else { e.x(reg); e.store_x(size) }
            }
            if l == 0 { e.i64c(0); e.setx(rs) }
        } else if o2 == 1 && (i >> 10) & 31 == 31 {
            // CAS family
            let told = e.tmp(I64);
            e.lget(ta); e.load_x(size, false, true); e.lset(told);
            e.lget(told); e.x(rs); if size < 3 { e.i64c(ones(8 << size) as i64); e.op(0x83) } e.op(0x51);
            e.op(0x04); e.op(0x40); e.lget(ta); e.x(rt); e.store_x(size); e.op(0x0B);
            e.lget(told); e.setx(rs);
        } else { return bad() }
        return Ok(());
    }
    if i & 0x3B00_0000 == 0x1800_0000 {
        let a = (pc as i64).wrapping_add(sext((i >> 5) & 0x7FFFF, 19) << 2);
        e.addr32(a); e.lset(ta);
        if v { if size > 2 { return bad() } e.load_v(size + 2, ta, 0, rt); }
        else { match size { 0 => { e.lget(ta); e.load_x(2, false, true); e.setx(rt) } 1 => { e.lget(ta); e.load_x(3, false, true); e.setx(rt) } 2 => { e.lget(ta); e.load_x(2, true, true); e.setx(rt) } _ => {} } }
        return Ok(());
    }
    if i & 0x3A00_0000 == 0x2800_0000 {
        let ty = (i >> 23) & 3; let l = (i >> 22) & 1 == 1; let rt2 = ((i >> 10) & 31) as usize;
        let scale = if v { 2 + size } else { 2 + (size >> 1) };
        if size == 3 || (!v && size == 1 && (!l || ty == 0)) { return bad() }
        let off = sext((i >> 15) & 0x7F, 7) << scale;
        let tn = e.tmp(I64);
        e.xs(rn); if ty != 1 && off != 0 { e.i64c(off); e.op(0x7C) } if ty == 1 || ty == 3 { e.ltee(tn) } e.op(0xA7); e.lset(ta);
        let step = 1i32 << scale;
        if v {
            if l { e.load_v(scale, ta, 0, rt); e.load_v(scale, ta, step, rt2) } else { e.store_v(scale, ta, 0, rt); e.store_v(scale, ta, step, rt2) }
        } else if l {
            let signed = size == 1;
            e.lget(ta); e.load_x(scale, signed, true); e.setx(rt);
            e.lget(ta); e.i32c(step); e.op(0x6A); e.load_x(scale, signed, true); e.setx(rt2);
        } else {
            e.lget(ta); e.x(rt); e.store_x(scale);
            e.lget(ta); e.i32c(step); e.op(0x6A); e.x(rt2); e.store_x(scale);
        }
        if ty == 1 { e.lget(tn); e.i64c(off); e.op(0x7C); e.setxs(rn) } else if ty == 3 { e.lget(tn); e.setxs(rn) }
        return Ok(());
    }
    if i & 0x3A00_0000 == 0x3800_0000 {
        let opc = (i >> 22) & 3;
        let scale = if v { if opc & 2 != 0 { if size != 0 { return bad() } 4 } else { size } } else { size };
        let tn = e.tmp(I64);
        let mut wb = 0; // 1 post 3 pre
        let mut off: i64 = 0;
        if (i >> 24) & 1 == 1 {
            off = (((i >> 10) & 0xFFF) as i64) << scale;
            e.xs(rn); if off != 0 { e.i64c(off); e.op(0x7C) }
        } else if (i >> 21) & 1 == 0 {
            off = sext((i >> 12) & 0x1FF, 9);
            match (i >> 10) & 3 { 0 => {} 2 if !v => {} /* LDTR/STTR */ 1 => wb = 1, 3 => wb = 3, _ => return bad() }
            e.xs(rn); if wb != 1 && off != 0 { e.i64c(off); e.op(0x7C) }
        } else if (i >> 10) & 3 == 2 {
            let option = (i >> 13) & 7; let s = (i >> 12) & 1; let rm = ((i >> 16) & 31) as usize;
            if option & 2 == 0 { return bad() }
            e.xs(rn); e.extended(true, rm, option, if s == 1 { scale } else { 0 }); e.op(0x7C);
        } else if (i >> 10) & 3 == 0 && !v {
            // LSE atomic memory operations
            let rs = ((i >> 16) & 31) as usize; let o3 = (i >> 15) & 1; let aop = (i >> 12) & 7;
            let told = e.tmp(I64);
            e.xs(rn); e.op(0xA7); e.lset(ta);
            e.lget(ta); e.load_x(size, false, true); e.lset(told);
            e.lget(ta);
            if o3 == 1 { if aop != 0 { return bad() } e.x(rs) }
            else { match aop { 0 => { e.lget(told); e.x(rs); e.op(0x7C) } 1 => { e.lget(told); e.x(rs); e.i64c(-1); e.op(0x85); e.op(0x83) } 2 => { e.lget(told); e.x(rs); e.op(0x85) } 3 => { e.lget(told); e.x(rs); e.op(0x84) } _ => return bad() } }
            e.store_x(size);
            e.lget(told); e.setx(rt);
            return Ok(());
        } else { return bad() }
        if wb != 0 { e.ltee(tn) }
        e.op(0xA7);
        if v {
            e.lset(ta);
            if opc & 1 == 1 { e.load_v(scale, ta, 0, rt) } else { e.store_v(scale, ta, 0, rt) }
        } else {
            // one access: the address stays on the operand stack
            match opc {
                0 => { e.x(rt); e.store_x(size) }
                1 => { e.load_x(size, false, true); e.setx(rt) }
                2 => { if size == 3 { e.op(0x1A) /* prfm */ } else { e.load_x(size, true, true); e.setx(rt) } }
                _ => { if size >= 2 { return bad() } e.load_x(size, true, false); e.setx(rt) }
            }
        }
        if wb == 1 { e.lget(tn); e.i64c(off); e.op(0x7C); e.setxs(rn) } else if wb == 3 { e.lget(tn); e.setxs(rn) }
        return Ok(());
    }
    if i & 0xBF00_0000 == 0x0D00_0000 || i & 0xBF00_0000 == 0x0C00_0000 { return simd_ldst(e, i) }
    bad()
}

fn simd_ldst(e: &mut Em, i: u32) -> Result<(), String> {
    let rt = (i & 31) as usize; let rn = ((i >> 5) & 31) as usize; let rm = ((i >> 16) & 31) as usize;
    let q = (i >> 30) & 1 == 1; let l = (i >> 22) & 1 == 1; let post = (i >> 23) & 1 == 1;
    let size = (i >> 10) & 3;
    let bad = || Err(format!("unsupported simd ld/st {:08x}", i));
    let ta = e.tmp(I32);
    e.xs(rn); e.op(0xA7); e.lset(ta);
    let nbytes: i64;
    // per-lane helpers (round 6): element load into a v128 lane / element store from a lane
    let lane_ld = [0x2Du8, 0x2F, 0x28, 0x29]; let lane_rep = [0x17u32, 0x1A, 0x1C, 0x1E];
    let lane_ext = [0x16u32, 0x19, 0x1B, 0x1D]; let lane_st = [0x3Au8, 0x3B, 0x36, 0x37];
    if (i >> 24) & 1 == 0 {
        // multiple structures. opcode: 0111/1010/0110/0010 = LD1/ST1 with 1-4 regs; 1000 LD2, 0100 LD3, 0000 LD4
        let opcode = (i >> 12) & 0xF;
        let (nregs, interleave) = match opcode { 7 => (1, 1), 10 => (2, 1), 6 => (3, 1), 2 => (4, 1), 8 => (2, 2), 4 => (3, 3), 0 => (4, 4), _ => return bad() };
        let rbytes: i64 = if q { 16 } else { 8 };
        nbytes = rbytes * nregs as i64;
        if interleave == 1 {
            for r in 0..nregs {
                let reg = (rt + r) % 32; let off = (r as i64 * rbytes) as i32;
                if l { e.load_v(if q { 4 } else { 3 }, ta, off, reg) } else { e.store_v(if q { 4 } else { 3 }, ta, off, reg) }
            }
        } else if l && nregs == 2 && std::env::var("TIRU_LD2_SCALAR").is_err() {
            // LD2 fast path: one or two v128 loads and one i8x16.shuffle per register (sqlite's balance() runs this ~3M times per 300k inserts)
            if !q && size == 3 { return bad() }
            let es = 1u32 << size; let nb = rbytes as u32;
            let a = e.tmp(V128); let b = e.tmp(V128);
            e.lget(ta); e.simd(0x00); e.op(0); e.op(0); e.lset(a);
            if q { e.lget(ta); e.i32c(16); e.op(0x6A); e.simd(0x00); e.op(0); e.op(0); e.lset(b) }
            for r in 0..2u32 {
                e.lget(a); e.lget(if q { b } else { a }); e.simd(0x0D);
                for j in 0..16u32 { if j < nb { let k = j / es; e.op(((k * 2 + r) * es + j % es) as u8) } else { e.op(0) } }
                e.setvq(q, (rt + r as usize) % 32);
            }
        } else {
            // LDn/STn: element k of register r lives at (k*n + r) * esize
            if !q && size == 3 { return bad() }
            let es = 1i32 << size; let nel = (rbytes as i32) / es;
            for r in 0..nregs {
                let reg = (rt + r) % 32;
                if l {
                    e.i64c(0); e.simd(0x12);
                    for k in 0..nel { e.lget(ta); e.i32c((k * nregs as i32 + r as i32) * es); e.op(0x6A); e.ld(lane_ld[size as usize]); e.simd(lane_rep[size as usize]); e.op(k as u8) }
                    e.setvq(q, reg);
                } else {
                    let t = e.tmp(V128); e.v(reg); e.lset(t);
                    for k in 0..nel { e.lget(ta); e.i32c((k * nregs as i32 + r as i32) * es); e.op(0x6A); e.lget(t); e.simd(lane_ext[size as usize]); e.op(k as u8); e.ld(lane_st[size as usize]) }
                }
            }
        }
    } else {
        let opcode = (i >> 13) & 7; let s = (i >> 12) & 1; let r = (i >> 21) & 1;
        if opcode >= 6 {
            // LD1R through LD4R: one element per consecutive register.
            if !l || s != 0 || (!post && rm != 0) { return bad() }
            let count = 1 + r + 2 * (opcode & 1);
            nbytes = (count as i64) << size;
            for k in 0..count {
                e.lget(ta);
                if k != 0 { e.i32c((k << size) as i32); e.op(0x6A) }
                e.ld(lane_ld[size as usize]); e.simd(0x0F + size);
                e.setvq(q, (rt + k as usize) & 31);
            }
        } else {
            // Single lane, one to four consecutive registers.
            let count = 1 + r + 2 * (opcode & 1);
            let qi = q as u32;
            let (scale, idx) = match opcode >> 1 {
                0 => (0u32, (qi << 3) | (s << 2) | size),
                1 => { if size & 1 != 0 { return bad() } (1, (qi << 2) | (s << 1) | (size >> 1)) }
                _ => { if size == 0 { (2, (qi << 1) | s) } else if size == 1 && s == 0 { (3, qi) } else { return bad() } }
            };
            nbytes = (count as i64) << scale;
            for k in 0..count {
                let reg = (rt + k as usize) & 31;
                if l { e.v(reg) }
                e.lget(ta);
                if k != 0 { e.i32c((k << scale) as i32); e.op(0x6A) }
                if l { e.ld(lane_ld[scale as usize]); e.simd(lane_rep[scale as usize]); e.op(idx as u8); e.setv(reg) }
                else { e.v(reg); e.simd(lane_ext[scale as usize]); e.op(idx as u8); e.ld(lane_st[scale as usize]) }
            }
        }
    }
    if post { e.xs(rn); if rm == 31 { e.i64c(nbytes) } else { e.x(rm) } e.op(0x7C); e.setxs(rn) }
    Ok(())
}

fn dpreg(e: &mut Em, i: u32) -> Result<(), String> {
    let rd = (i & 31) as usize; let rn = ((i >> 5) & 31) as usize; let rm = ((i >> 16) & 31) as usize; let ra = ((i >> 10) & 31) as usize;
    let sf = (i >> 31) & 1 == 1;
    let bad = || Err(format!("unsupported {:08x}", i));
    if (i >> 28) & 1 == 0 {
        let imm6 = (i >> 10) & 63; let sh = (i >> 22) & 3;
        if (i >> 24) & 1 == 0 {
            let opc = (i >> 29) & 3; let n = (i >> 21) & 1;
            if !sf && imm6 >= 32 { return bad() }
            if opc == 1 && rn == 31 && n == 0 { e.shifted(sf, rm, sh, imm6); e.setreg(sf, rd); return Ok(()) }
            e.reg(sf, rn); e.shifted(sf, rm, sh, imm6); if n == 1 { e.kc(sf, !0); e.ar(sf, 0x73) }
            e.ar(sf, [0x71, 0x72, 0x73, 0x71][opc as usize]);
            if opc == 3 { e.flags_logic(sf) }
            e.setreg(sf, rd);
        } else {
            let sub = (i >> 30) & 1 == 1; let s = (i >> 29) & 1 == 1;
            if (i >> 21) & 1 == 0 {
                if sh == 3 || !sf && imm6 >= 32 { return bad() }
                e.reg(sf, rn); e.shifted(sf, rm, sh, imm6); e.addsub(sf, sub, s, rd, false);
            } else {
                if sh != 0 || imm6 & 7 > 4 { return bad() }
                e.regs(sf, rn); e.extended(sf, rm, (i >> 13) & 7, (i >> 10) & 7); e.addsub(sf, sub, s, rd, !s);
            }
        }
        return Ok(());
    }
    let t = if sf { I64 } else { I32 };
    match (i >> 21) & 0xF {
        0 => {
            if (i >> 10) & 63 != 0 { return bad() }
            let sub = (i >> 30) & 1 == 1; let s = (i >> 29) & 1 == 1;
            if !s {
                e.reg(sf, rn); e.reg(sf, rm); if sub { e.kc(sf, !0); e.ar(sf, 0x73) } e.ar(sf, 0x6A);
                e.getflag(R_C); if sf { e.op(0xAD) } e.ar(sf, 0x6A); e.setreg(sf, rd);
            } else {
                let ta = e.tmp(I64); let tb = e.tmp(I64); let ts = e.tmp(I64); let tr = e.tmp(I64); let tc = e.tmp(I32);
                e.getflag(R_C); e.lset(tc);
                if sf {
                    e.x(rn); e.lset(ta); e.x(rm); if sub { e.i64c(-1); e.op(0x85) } e.lset(tb);
                    e.lget(ta); e.lget(tb); e.op(0x7C); e.ltee(ts); e.lget(tc); e.op(0xAD); e.op(0x7C); e.lset(tr);
                    e.lget(ts); e.lget(ta); e.op(0x54); e.lget(tr); e.lget(ts); e.op(0x54); e.op(0x72); e.setflag(R_C);
                    e.lget(ta); e.lget(tr); e.op(0x85); e.lget(tb); e.lget(tr); e.op(0x85); e.op(0x83); e.i64c(0); e.op(0x53); e.setflag(R_V);
                    e.lget(tr); e.i64c(0); e.op(0x53); e.setflag(R_N); e.lget(tr); e.op(0x50); e.setflag(R_Z);
                    e.lget(tr); e.setx(rd);
                } else {
                    e.x(rn); e.i64c(0xFFFF_FFFF); e.op(0x83); e.lset(ta);
                    e.x(rm); if sub { e.i64c(-1); e.op(0x85) } e.i64c(0xFFFF_FFFF); e.op(0x83); e.lset(tb);
                    e.lget(ta); e.lget(tb); e.op(0x7C); e.lget(tc); e.op(0xAD); e.op(0x7C); e.lset(ts);
                    e.lget(ts); e.i64c(32); e.op(0x88); e.op(0xA7); e.setflag(R_C);
                    e.lget(ts); e.i64c(0xFFFF_FFFF); e.op(0x83); e.lset(tr);
                    e.lget(ta); e.lget(tr); e.op(0x85); e.lget(tb); e.lget(tr); e.op(0x85); e.op(0x83); e.i64c(0x8000_0000); e.op(0x83); e.op(0x50); e.op(0x45); e.setflag(R_V);
                    e.lget(tr); e.i64c(31); e.op(0x88); e.op(0xA7); e.setflag(R_N); e.lget(tr); e.op(0x50); e.setflag(R_Z);
                    e.lget(tr); e.setx(rd);
                }
                e.fsrc = FSrc::None;
            }
        }
        2 => {
            if (i >> 29) & 1 == 0 || (i >> 10) & 1 != 0 || (i >> 4) & 1 != 0 { return bad() }
            let sub = (i >> 30) & 1 == 1; let c = (i >> 12) & 15; let nzcv = i & 15;
            let tc = e.tmp(I32); let ta = e.tmp(t); let tb = e.tmp(t); let tr = e.tmp(t);
            e.cond(c); e.lset(tc);
            e.reg(sf, rn); e.lset(ta);
            if (i >> 11) & 1 == 1 { e.kc(sf, rm as u64) } else { e.reg(sf, rm) } e.lset(tb);
            e.lget(ta); e.lget(tb); e.ar(sf, if sub { 0x6B } else { 0x6A }); e.lset(tr);
            // N
            e.lget(tr); e.kc(sf, 0); e.cmp(sf, 0x48); e.i32c(((nzcv >> 3) & 1) as i32); e.lget(tc); e.op(0x1B); e.setflag(R_N);
            e.lget(tr); e.cmp(sf, 0x45); e.i32c(((nzcv >> 2) & 1) as i32); e.lget(tc); e.op(0x1B); e.setflag(R_Z);
            if sub { e.lget(ta); e.lget(tb); e.cmp(sf, 0x4F) } else { e.lget(tr); e.lget(ta); e.cmp(sf, 0x49) }
            e.i32c(((nzcv >> 1) & 1) as i32); e.lget(tc); e.op(0x1B); e.setflag(R_C);
            if sub { e.lget(ta); e.lget(tb); e.ar(sf, 0x73); e.lget(ta); e.lget(tr); e.ar(sf, 0x73); e.ar(sf, 0x71) }
            else { e.lget(ta); e.lget(tr); e.ar(sf, 0x73); e.lget(tb); e.lget(tr); e.ar(sf, 0x73); e.ar(sf, 0x71) }
            e.kc(sf, 0); e.cmp(sf, 0x48); e.i32c((nzcv & 1) as i32); e.lget(tc); e.op(0x1B); e.setflag(R_V);
            e.fsrc = FSrc::None;
        }
        4 => {
            let op = (i >> 30) & 1; let op2 = (i >> 10) & 3; let c = (i >> 12) & 15;
            if (i >> 29) & 1 == 1 || op2 > 1 { return bad() }
            if rn == 31 && rm == 31 && (op2 == 1) != (op == 1) && c < 14 {
                // cset / csetm (AL and NV always select rn: the result is 0, handled by the general path)
                if op == 1 { e.kc(sf, 0) }
                e.cond(c ^ 1); if sf { e.op(0xAD) }
                if op == 1 { e.ar(sf, 0x6B) }
                e.setreg(sf, rd); return Ok(());
            }
            e.reg(sf, rn);
            match (op, op2) { (0, 0) => e.reg(sf, rm), (0, 1) => { e.reg(sf, rm); e.kc(sf, 1); e.ar(sf, 0x6A) } (1, 0) => { e.reg(sf, rm); e.kc(sf, !0); e.ar(sf, 0x73) } _ => { e.kc(sf, 0); e.reg(sf, rm); e.ar(sf, 0x6B) } }
            e.cond(c); e.op(0x1B); e.setreg(sf, rd);
        }
        6 => {
            if i & (1 << 29) != 0 { return bad() }
            let opcode = (i >> 10) & 63;
            if (i >> 30) & 1 == 0 {
                match opcode {
                    2 | 3 => {
                        let ta = e.tmp(t); let tb = e.tmp(t);
                        e.reg(sf, rn); e.lset(ta); e.reg(sf, rm); e.lset(tb);
                        e.lget(tb); e.cmp(sf, 0x45); e.op(0x04); e.op(t); e.kc(sf, 0); e.op(0x05);
                        if opcode == 3 {
                            e.lget(tb); e.kc(sf, !0); e.cmp(sf, 0x46); e.op(0x04); e.op(t); e.kc(sf, 0); e.lget(ta); e.ar(sf, 0x6B); e.op(0x05);
                            e.lget(ta); e.lget(tb); e.ar(sf, 0x6D); e.op(0x0B);
                        } else { e.lget(ta); e.lget(tb); e.ar(sf, 0x6E) }
                        e.op(0x0B); e.setreg(sf, rd);
                    }
                    8..=11 => { e.reg(sf, rn); e.reg(sf, rm); e.ar(sf, [0x74, 0x76, 0x75, 0x78][(opcode - 8) as usize]); e.setreg(sf, rd) }
                    _ => return bad(),
                }
            } else {
                if rm != 0 || (!sf && opcode == 3) { return bad() }
                let tx = e.tmp(I64);
                let swap = |e: &mut Em, m: u64, s: i64| { e.lget(tx); e.i64c(m as i64); e.op(0x83); e.i64c(s); e.op(0x86); e.lget(tx); e.i64c(s); e.op(0x88); e.i64c(m as i64); e.op(0x83); e.op(0x84); e.lset(tx); };
                match opcode {
                    0..=3 => {
                        e.x(rn); e.lset(tx);
                        if opcode == 0 { swap(e, 0x5555_5555_5555_5555, 1); swap(e, 0x3333_3333_3333_3333, 2); swap(e, 0x0F0F_0F0F_0F0F_0F0F, 4); }
                        swap(e, 0x00FF_00FF_00FF_00FF, 8);
                        let full = opcode == 0 || opcode == 3 || (opcode == 2 && !sf);
                        if opcode == 2 && sf || full { swap(e, 0x0000_FFFF_0000_FFFF, 16) }
                        // 64-bit rbit/rev: the halves are reversed too (rotate by 32). 32-bit: after the 8 and 16 swaps the low word is reversed
                        e.lget(tx); if sf && (opcode == 0 || opcode == 3) { e.i64c(32); e.op(0x89) }
                        if !sf { e.i64c(0xFFFF_FFFF); e.op(0x83) }
                        e.setx(rd);
                    }
                    4 => { e.reg(sf, rn); e.ar(sf, 0x67); e.setreg(sf, rd) }
                    5 => { e.reg(sf, rn); e.reg(sf, rn); e.kc(sf, 1); e.ar(sf, 0x75); e.ar(sf, 0x73); e.ar(sf, 0x67); e.kc(sf, 1); e.ar(sf, 0x6B); e.setreg(sf, rd) }
                    _ => return bad(),
                }
            }
        }
        8..=15 => {
            if (i >> 29) & 3 != 0 { return bad() }
            let op31 = (i >> 21) & 7; let o0 = (i >> 15) & 1;
            match op31 {
                0 => { e.reg(sf, ra); e.reg(sf, rn); e.reg(sf, rm); e.ar(sf, 0x6C); e.ar(sf, if o0 == 1 { 0x6B } else { 0x6A }); e.setreg(sf, rd) }
                1 => { e.x(ra); e.x(rn); e.op(0xC4); e.x(rm); e.op(0xC4); e.op(0x7E); e.op(if o0 == 1 { 0x7D } else { 0x7C }); e.setx(rd) }
                5 => { e.x(ra); e.x(rn); e.i64c(0xFFFF_FFFF); e.op(0x83); e.x(rm); e.i64c(0xFFFF_FFFF); e.op(0x83); e.op(0x7E); e.op(if o0 == 1 { 0x7D } else { 0x7C }); e.setx(rd) }
                2 => { e.x(rn); e.x(rm); e.call(F_SMULH); e.setx(rd) }
                6 => { e.x(rn); e.x(rm); e.call(F_UMULH); e.setx(rd) }
                _ => return bad(),
            }
        }
        _ => return bad(),
    }
    Ok(())
}

fn fpsimd(e: &mut Em, i: u32) -> Result<(), String> {
    let rd = (i & 31) as usize; let rn = ((i >> 5) & 31) as usize; let rm = ((i >> 16) & 31) as usize; let ra = ((i >> 10) & 31) as usize;
    let sf = (i >> 31) & 1 == 1;
    let bad = || Err(format!("unsupported fp/simd {:08x}", i));
    let ft = (i >> 22) & 3; let dbl = ft == 1;
    if i & 0x5F00_0000 == 0x1F00_0000 {
        if ft > 1 || sf { return bad() }
        let o1 = (i >> 21) & 1; let o0 = (i >> 15) & 1;
        // n*m + a with variations, via relaxed fused multiply-add on lane 0
        let sp = |e: &mut Em, r: usize, neg: bool| { e.fp(dbl, r); if neg { e.fop(dbl, 0x8C) } e.simd(if dbl { 0x14 } else { 0x13 }) };
        // fmadd a+n*m ; fmsub a-n*m (relaxed nmadd) ; fnmadd (-a)+(-n)*m ; fnmsub (-a)+n*m. The operands are negated, not
        // the result, as in the architecture: a default NaN (inf*0) stays positive and the sign of an exact zero sum is right
        sp(e, rn, o1 == 1 && o0 == 0); sp(e, rm, false); sp(e, ra, o1 == 1);
        let relaxed = match (o1, o0) { (0, 1) => if dbl { 0x108 } else { 0x106 }, _ => if dbl { 0x107 } else { 0x105 } };
        e.simd(relaxed); e.simd(if dbl { 0x21 } else { 0x1F }); e.op(0);
        e.setfp(dbl, rd); return Ok(());
    }
    if i & 0x5F20_0000 == 0x1E00_0000 {
        // fixed-point <-> fp
        if (i >> 29) & 1 == 1 || ft > 1 { return bad() }
        let rmode = (i >> 19) & 3; let opcode = (i >> 16) & 7; let fbits = 64 - ((i >> 10) & 63);
        let scale = |e: &mut Em, up: bool| { let v = if up { 2f64.powi(fbits as i32) } else { 2f64.powi(-(fbits as i32)) }; if dbl { e.op(0x44); e.ops(&v.to_le_bytes()) } else { e.op(0x43); e.ops(&(v as f32).to_le_bytes()) } e.fop(dbl, 0x94) };
        match (rmode, opcode) {
            (0, 2) | (0, 3) => { e.reg(sf, rn); let base = if dbl { 0xB7 } else { 0xB2 }; e.op(base + (if sf { 2 } else { 0 }) + (opcode - 2) as u8); scale(e, false); e.setfp(dbl, rd) }
            (3, 0) | (3, 1) => { e.fp(dbl, rn); scale(e, true); e.op(0xFC); e.op((if sf { 4 } else { 0 }) + (if dbl { 2 } else { 0 }) + (opcode & 1) as u8); e.setreg(sf, rd) }
            _ => return bad(),
        }
        return Ok(());
    }
    if i & 0x5F20_0000 == 0x1E20_0000 {
        if (i >> 29) & 1 == 1 { return bad() }
        if (i >> 10) & 63 == 0 {
            let rmode = (i >> 19) & 3; let opcode = (i >> 16) & 7;
            if ft == 2 && rmode == 1 && sf { // fmov x <-> v.d[1]
                if opcode == 6 { e.rget(R_VHI + rn); e.setx(rd) } else if opcode == 7 { e.x(rn); e.rset(R_VHI + rd) } else { return bad() }
                return Ok(());
            }
            if ft > 1 { return bad() }
            match (rmode, opcode) {
                (0, 2) | (0, 3) => { e.reg(sf, rn); let base = if dbl { 0xB7 } else { 0xB2 }; e.op(base + (if sf { 2 } else { 0 }) + (opcode - 2) as u8); e.setfp(dbl, rd) }
                (0, 6) => { if dbl != sf { return bad() } if sf { e.dbits(rn); e.setx(rd) } else { e.dbits(rn); e.i64c(0xFFFF_FFFF); e.op(0x83); e.setx(rd) } }
                (0, 7) => { if dbl != sf { return bad() } if sf { e.x(rn) } else { e.x(rn); e.i64c(0xFFFF_FFFF); e.op(0x83) } e.setdbits(rd) }
                (_, 0) | (_, 1) | (0, 4) | (0, 5) => {
                    e.fp(dbl, rn);
                    if opcode >= 4 { round_away(e, dbl) } else { match rmode { 0 => e.fop(dbl, 0x90), 1 => e.fop(dbl, 0x8D), 2 => e.fop(dbl, 0x8E), _ => {} } }
                    e.op(0xFC); e.op((if sf { 4 } else { 0 }) + (if dbl { 2 } else { 0 }) + (opcode & 1) as u8);
                    e.setreg(sf, rd);
                }
                _ => return bad(),
            }
            return Ok(());
        }
        if ft > 1 { return bad() }
        if (i >> 10) & 0x1F == 0x10 {
            let opcode = (i >> 15) & 63;
            match opcode {
                0 => { e.fp(dbl, rn); e.setfp(dbl, rd) }
                1 => { e.fp(dbl, rn); e.fop(dbl, 0x8B); e.setfp(dbl, rd) }
                2 => { e.fp(dbl, rn); e.fop(dbl, 0x8C); e.setfp(dbl, rd) }
                3 => { e.fp(dbl, rn); e.fop(dbl, 0x91); e.setfp(dbl, rd) }
                4 => { if !dbl { return bad() } e.d(rn); e.op(0xB6); e.setf(rd) }
                5 => { if dbl { return bad() } e.f(rn); e.op(0xBB); e.setd(rd) }
                8 | 14 | 15 => { e.fp(dbl, rn); e.fop(dbl, 0x90); e.setfp(dbl, rd) }
                9 => { e.fp(dbl, rn); e.fop(dbl, 0x8D); e.setfp(dbl, rd) }
                10 => { e.fp(dbl, rn); e.fop(dbl, 0x8E); e.setfp(dbl, rd) }
                11 => { e.fp(dbl, rn); e.fop(dbl, 0x8F); e.setfp(dbl, rd) }
                12 => { e.fp(dbl, rn); round_away(e, dbl); e.setfp(dbl, rd) }
                _ => return bad(),
            }
            return Ok(());
        }
        if (i >> 10) & 0xF == 8 {
            if (i >> 14) & 3 != 0 || i & 7 != 0 { return bad() }
            let zero = (i >> 3) & 1 == 1;
            fcmp_core(e, dbl, rn, if zero { None } else { Some(rm) });
            return Ok(());
        }
        if (i >> 10) & 7 == 4 {
            if (i >> 5) & 31 != 0 { return bad() }
            let bits = Em::fimm((i >> 13) & 0xFF);
            if dbl { e.i64c(bits as i64); e.setdbits(rd) } else { let f = f64::from_bits(bits) as f32; e.i64c(f.to_bits() as i64); e.setdbits(rd) }
            return Ok(());
        }
        match (i >> 10) & 3 {
            1 => {
                let c = (i >> 12) & 15; let nzcv = i & 15;
                let tc = e.tmp(I32); let s = [e.tmp(I32), e.tmp(I32), e.tmp(I32), e.tmp(I32)];
                e.cond(c); e.lset(tc);
                let save_mat = e.mat; e.mat = true;
                fcmp_core(e, dbl, rn, Some(rm));
                e.mat = save_mat;
                for (k, r) in [R_N, R_Z, R_C, R_V].iter().enumerate() {
                    let l = e.local_of(*r); e.lget(l); e.i32c(((nzcv >> (3 - k)) & 1) as i32); e.lget(tc); e.op(0x1B); e.lset(s[k]);
                }
                for (k, r) in [R_N, R_Z, R_C, R_V].iter().enumerate() { e.lget(s[k]); e.rset(*r) }
                e.fsrc = FSrc::None;
            }
            2 => {
                let opcode = (i >> 12) & 15;
                match opcode {
                    0 | 1 | 2 | 3 | 4 | 5 | 8 => {
                        e.fp(dbl, rn); e.fp(dbl, rm);
                        e.fop(dbl, match opcode { 0 | 8 => 0x94, 1 => 0x95, 2 => 0x92, 3 => 0x93, 4 => 0x97, _ => 0x96 });
                        if opcode == 8 { e.fop(dbl, 0x8C) }
                    }
                    6 | 7 => {
                        let t = if dbl { F64 } else { F32 }; let ta = e.tmp(t); let tb = e.tmp(t);
                        e.fp(dbl, rn); e.lset(ta); e.fp(dbl, rm); e.lset(tb);
                        // fmaxnm/fminnm: a quiet NaN facing a number is replaced by that number; otherwise (numbers,
                        // two NaNs, or a signalling NaN) the result is fmax/fmin's, which propagates the NaN quieted
                        let qnan = |e: &mut Em, l: u32| { e.lget(l); if dbl { e.op(0xBD); e.i64c(0x7FF8_0000_0000_0000); e.op(0x83); e.i64c(0x7FF8_0000_0000_0000); e.op(0x51) } else { e.op(0xBC); e.i32c(0x7FC0_0000); e.op(0x71); e.i32c(0x7FC0_0000); e.op(0x46) } };
                        let eq = if dbl { 0x61 } else { 0x5B };
                        let (na, nb) = (e.tmp(t), e.tmp(t));
                        e.lget(tb); e.lget(ta); qnan(e, ta); e.lget(tb); e.lget(tb); e.op(eq); e.op(0x71); e.op(0x1B); e.lset(na);
                        e.lget(ta); e.lget(tb); qnan(e, tb); e.lget(ta); e.lget(ta); e.op(eq); e.op(0x71); e.op(0x1B); e.lset(nb);
                        e.lget(na); e.lget(nb); e.fop(dbl, if opcode == 6 { 0x97 } else { 0x96 });
                    }
                    _ => return bad(),
                }
                e.setfp(dbl, rd);
            }
            3 => { e.fp(dbl, rn); e.fp(dbl, rm); e.cond((i >> 12) & 15); e.op(0x1B); e.setfp(dbl, rd) }
            _ => return bad(),
        }
        return Ok(());
    }
    simd(e, i)
}

// stack: x (fp) -> round-half-away(x)
fn round_away(e: &mut Em, dbl: bool) {
    let t = if dbl { F64 } else { F32 }; let tx = e.tmp(t); let tt = e.tmp(t);
    e.lset(tx); e.lget(tx); e.fop(dbl, 0x8F); e.lset(tt);
    e.lget(tt); if dbl { e.op(0x44); e.ops(&1.0f64.to_le_bytes()) } else { e.op(0x43); e.ops(&1.0f32.to_le_bytes()) } e.lget(tx); e.fop(dbl, 0x98); e.fop(dbl, 0x92);
    e.lget(tt);
    e.lget(tx); e.lget(tt); e.fop(dbl, 0x93); e.fop(dbl, 0x8B); if dbl { e.op(0x44); e.ops(&0.5f64.to_le_bytes()); e.op(0x66) } else { e.op(0x43); e.ops(&0.5f32.to_le_bytes()); e.op(0x60) }
    e.op(0x1B);
}

fn fcmp_core(e: &mut Em, dbl: bool, rn: usize, rm: Option<usize>) {
    let (a, b) = (e.ffa(), e.ffb());
    e.fp(dbl, rn); if !dbl { e.op(0xBB) } e.lset(a);
    match rm { Some(m) => { e.fp(dbl, m); if !dbl { e.op(0xBB) } } None => { e.op(0x44); e.ops(&0f64.to_le_bytes()) } }
    e.lset(b);
    e.defs |= FLAGS;
    e.fsrc = FSrc::Fcmp;
    if e.do_mat(0xFFFF) {
        e.lget(a); e.lget(b); e.op(0x63); e.rset(R_N);
        e.lget(a); e.lget(b); e.op(0x61); e.rset(R_Z);
        e.lget(a); e.lget(b); e.op(0x63); e.op(0x45); e.rset(R_C);
        e.lget(a); e.lget(a); e.op(0x62); e.lget(b); e.lget(b); e.op(0x62); e.op(0x72); e.rset(R_V);
    }
}

// expand MOVI/MVNI style 64-bit immediate for op/cmode
fn simd_imm(op: u32, cmode: u32, imm8: u64) -> Option<u64> {
    let rep = |v: u64, bits: u32| { let mut o = 0u64; let mut k = 0; while k < 64 { o |= (v & ones(bits)) << k; k += bits } o };
    let v = match cmode >> 1 {
        0 => rep(imm8, 32), 1 => rep(imm8 << 8, 32), 2 => rep(imm8 << 16, 32), 3 => rep(imm8 << 24, 32),
        4 => rep(imm8, 16), 5 => rep(imm8 << 8, 16),
        6 => if cmode & 1 == 0 { rep((imm8 << 8) | 0xFF, 32) } else { rep((imm8 << 16) | 0xFFFF, 32) },
        _ => {
            if cmode & 1 == 0 && op == 0 { rep(imm8, 8) }
            else if cmode & 1 == 0 && op == 1 { let mut o = 0u64; for k in 0..8 { if (imm8 >> k) & 1 == 1 { o |= 0xFF << (8 * k) } } return Some(o) }
            else if op == 0 { // fmov vector single
                let b = Em::fimm(imm8 as u32); let f = (f64::from_bits(b) as f32).to_bits() as u64; return Some(rep(f, 32)) }
            else { return Some(Em::fimm(imm8 as u32)) }
        }
    };
    Some(if op == 1 && cmode >> 1 != 7 { !v } else { v })
}

// SRI/SLI preserve destination bits outside the shifted source. Wasm
// reduces shifts modulo lane width, so handle a full-width SRI separately.
fn shift_insert(e: &mut Em, rd: usize, rn: usize, sz: u32, imm: u32, left: bool, q: bool) {
    let width = 8 << sz;
    let shift = if left { imm - width } else { 2 * width - imm };
    if shift == width { e.v(rd) } else {
        e.v(rn); e.i32c(shift as i32);
        e.simd(0x6B + sz * 32 + if left { 0 } else { 2 });
        e.v(rd);
        let mask = if left { u64::MAX << shift } else { u64::MAX >> (64 - width + shift) };
        if sz == 3 { e.i64c(mask as i64) } else { e.i32c(mask as i32) }
        e.simd(0x0F + sz); e.simd(0x52);
    }
    e.setvq(q, rd)
}

#[path = "lanes.rs"]
mod lanes;

fn simd(e: &mut Em, i: u32) -> Result<(), String> {
    let rd = (i & 31) as usize; let rn = ((i >> 5) & 31) as usize; let rm = ((i >> 16) & 31) as usize;
    let q = (i >> 30) & 1 == 1; let u = (i >> 29) & 1; let size = (i >> 22) & 3;
    let bad = || Err(format!("unsupported simd {:08x}", i));
    if lanes::emit(e, i) { return Ok(()) }
    // modified immediate: 0 Q op 0111100000 a b c cmode 0 1 d e f g h Rd
    if i & 0x9FF8_0C00 == 0x0F00_0400 {
        let cmode = (i >> 12) & 0xF; let imm8 = ((((i >> 16) & 7) << 5) | ((i >> 5) & 31)) as u64;
        // ORR/BIC immediate forms (cmode xxx1 for 32/16 bit) are not handled
        if (cmode & 1 == 1) && cmode < 12 {
            // round 6: ORR (op=0) / BIC (op=1) vector immediate, applied to each 64-bit half
            let Some(v) = simd_imm(0, cmode & !1, imm8) else { return bad() };
            let m = if u == 1 { !v } else { v };
            for half in 0..2 { if half == 1 && !q { break }
                e.rget(if half == 0 { R_VLO + rd } else { R_VHI + rd }); if half == 0 { e.op(0xBD) }
                e.i64c(m as i64); e.op(if u == 1 { 0x83 } else { 0x84 });
                if half == 0 { e.op(0xBF); e.rset(R_VLO + rd) } else { e.rset(R_VHI + rd) } }
            if !q { e.zero_hi(rd) }
            return Ok(());
        }
        let Some(v) = simd_imm(u, cmode, imm8) else { return bad() };
        e.i64c(v as i64); e.op(0xBF); e.rset(R_VLO + rd); e.i64c(if q { v as i64 } else { 0 }); e.rset(R_VHI + rd);
        return Ok(());
    }
    // copy: 0 Q op 01110000 imm5 0 imm4 1 Rn Rd
    if i & 0x9FE0_8400 == 0x0E00_0400 {
        let imm5 = (i >> 16) & 31; let imm4 = (i >> 11) & 15;
        let sz = imm5.trailing_zeros(); if sz > 3 { return bad() }
        let idx = imm5 >> (sz + 1);
        let splat = [0x0F, 0x10, 0x11, 0x12][sz as usize];
        let extract_u = [0x16, 0x19, 0x1B, 0x1D][sz as usize]; let extract_s = [0x15, 0x18, 0x1B, 0x1D][sz as usize];
        let replace = [0x17, 0x1A, 0x1C, 0x1E][sz as usize];
        if u == 0 {
            match imm4 {
                0 => { e.v(rn); e.simd(extract_u); e.op(idx as u8); e.simd(splat); e.setvq(q, rd) } // dup element
                1 => { if sz == 3 { e.x(rn) } else { e.w(rn) } e.simd(splat); e.setvq(q, rd) } // dup general
                7 => { // umov / mov to gpr
                    e.v(rn); e.simd(extract_u); e.op(idx as u8); if sz == 3 { e.setx(rd) } else { e.setw(rd) } }
                5 => { // smov
                    e.v(rn); e.simd(extract_s); e.op(idx as u8); if sz == 3 { return bad() } if q { e.op(0xAC); e.setx(rd) } else { e.setw(rd) } }
                3 => { // ins general
                    e.v(rd); if sz == 3 { e.x(rn) } else { e.w(rn) } e.simd(replace); e.op(idx as u8); e.setv(rd) }
                _ => return bad(),
            }
        } else {
            // ins element
            let idx2 = imm4 >> sz;
            e.v(rd); e.v(rn); e.simd(extract_u); e.op(idx2 as u8); e.simd(replace); e.op(idx as u8); e.setv(rd);
        }
        return Ok(());
    }
    // TBL with one table register: 0 Q 001110 000 Rm 0 00 0 00 Rn Rd ; out-of-range indices give 0, as i8x16.swizzle
    if i & 0xBFE0_FC00 == 0x0E00_0000 {
        e.v(rn); e.v(rm); e.simd(0x0E); e.setvq(q, rd);
        return Ok(());
    }
    // TBL with 2-4 consecutive table registers (len = bits 14:13): OR of swizzles of each table with the indices
    // moved down by 16 per table (an index below a table's range wraps to >= 240 and selects 0)
    if i & 0xBFE0_8C00 == 0x0E00_0000 {
        let len = ((i >> 13) & 3) as usize;
        for k in 0..=len {
            e.v((rn + k) % 32); e.v(rm); if k > 0 { e.i32c(16 * k as i32); e.simd(0x0F); e.simd(0x71) } e.simd(0x0E);
            if k > 0 { e.simd(0x50) }
        }
        if i & 0x1000 != 0 { // TBX keeps the old destination for out-of-range indices
            e.v(rd); e.v(rm); e.i32c(16 * (len as i32 + 1)); e.simd(0x0F); e.simd(0x26); e.simd(0x52);
        }
        e.setvq(q, rd);
        return Ok(());
    }
    // EXT: 0 Q 101110 00 0 Rm 0 imm4 0 Rn Rd
    if i & 0xBFE0_8400 == 0x2E00_0000 {
        let imm4 = (i >> 11) & 15;
        if !q && imm4 >= 8 { return bad() }
        e.v(rn); e.v(rm); e.simd(0x0D);
        for j in imm4..imm4 + 16 { e.op(if !q && j >= 8 { j + 8 } else { j } as u8) }
        e.setvq(q, rd);
        return Ok(());
    }
    // round 6: USHL / SSHL (three same, opcode 01000): per-lane shift by the signed low byte of rm's lane
    if i & 0x9F20_FC00 == 0x0E20_4400 {
        if size == 3 && !q { return bad() }
        let es = 8i64 << size; let nl = if q { 16 >> size } else { 8 >> size };
        let ext_u = [0x16u32, 0x19, 0x1B, 0x1D][size as usize]; let ext_s = [0x15u32, 0x18, 0x1B, 0x1D][size as usize];
        let rep = [0x17u32, 0x1A, 0x1C, 0x1E][size as usize];
        let tn = e.tmp(V128); let tm = e.tmp(V128); let acc = e.tmp(V128);
        let x = e.tmp(I64); let sh = e.tmp(I64);
        e.v(rn); e.lset(tn); e.v(rm); e.lset(tm); e.i64c(0); e.simd(0x12); e.lset(acc);
        for k in 0..nl {
            // x = lane (zero- or sign-extended to i64), sh = sext8(low byte of rm lane)
            e.lget(tn); e.simd(if u == 1 { ext_u } else { ext_s }); e.op(k as u8); if size < 3 { e.op(if u == 1 { 0xAD } else { 0xAC }) } e.lset(x);
            e.lget(tm); e.simd(ext_u); e.op(k as u8); if size < 3 { e.op(0xAD) } e.op(0xC2); e.lset(sh); // i64.extend8_s
            e.lget(acc);
            // left: sh >= 0 ? (sh >= es ? 0 : x << sh)
            e.lget(x); e.lget(sh); e.op(0x86); e.i64c(0); e.lget(sh); e.i64c(es); e.op(0x53); e.op(0x1B); // select(x<<sh, 0, sh < es)
            // right: -sh >= es ? (u ? 0 : x >> 63) : x >> -sh
            e.lget(x); e.i64c(0); e.lget(sh); e.op(0x7D); e.op(if u == 1 { 0x88 } else { 0x87 });
            if u == 1 { e.i64c(0) } else { e.lget(x); e.i64c(63); e.op(0x87) }
            e.i64c(0); e.lget(sh); e.op(0x7D); e.i64c(es); e.op(0x53); e.op(0x1B); // select(x>>-sh, fill, -sh < es)
            e.lget(sh); e.i64c(0); e.op(0x59); e.op(0x1B); // sh >= 0 ? left : right
            if size < 3 { e.op(0xA7) }
            e.simd(rep); e.op(k as u8); e.lset(acc);
        }
        e.lget(acc); e.setvq(q, rd);
        return Ok(());
    }
    // round 6: permutes UZP1/UZP2/TRN1/TRN2/ZIP1/ZIP2: 0 Q 001110 size 0 Rm 0 opc 10 Rn Rd
    if i & 0xBF20_8C00 == 0x0E00_0800 {
        let opc = (i >> 12) & 7; if opc == 0 || opc == 4 { return bad() }
        if size == 3 && !q { return bad() }
        let es = 1u32 << size; let n = if q { 16 / es } else { 8 / es };
        let byte_of = |c: u32| -> u32 { if c < n { c * es } else { 16 + (c - n) * es } };
        let mut idx = vec![0u8; 16];
        for k in 0..n {
            let c = match opc {
                1 => 2 * k, 5 => 2 * k + 1, // uzp1 / uzp2
                2 => if k % 2 == 0 { k } else { n + k - 1 }, 6 => if k % 2 == 0 { k + 1 } else { n + k }, // trn1 / trn2
                3 => if k % 2 == 0 { k / 2 } else { n + k / 2 }, _ => if k % 2 == 0 { n / 2 + k / 2 } else { n + n / 2 + k / 2 }, // zip1 / zip2
            };
            for b in 0..es { idx[(k * es + b) as usize] = (byte_of(c) + b) as u8 }
        }
        e.v(rn); e.v(rm); e.simd(0x0D); for b in idx { e.op(b) } e.setvq(q, rd);
        return Ok(());
    }
    // three same: 0 Q U 01110 size 1 Rm opcode 1 Rn Rd
    if i & 0x9F20_0400 == 0x0E20_0400 {
        let opcode = (i >> 11) & 31;
        let sh = |base8: u32, s: u32| -> Option<u32> { Some(match s { 0 => base8, 1 => base8 + 0x20, 2 => base8 + 0x40, _ => base8 + 0x60 }) };
        e.v(rn); e.v(rm);
        match (u, opcode) {
            (0, 3) => { match size { 0 => e.simd(0x4E), 1 => { e.simd(0x4D); e.simd(0x4E) } 2 => e.simd(0x50), _ => { e.simd(0x4D); e.simd(0x50) } } } // and bic orr orn
            (1, 3) => {
                match size {
                    0 => e.simd(0x51),
                    _ => { // bsl / bit / bif : need rd
                        e.op(0x1A); e.op(0x1A);
                        match size { 1 => { e.v(rn); e.v(rm); e.v(rd) } 2 => { e.v(rn); e.v(rd); e.v(rm) } _ => { e.v(rd); e.v(rn); e.v(rm) } }
                        e.simd(0x52);
                    }
                }
            }
            (0, 16) => e.simd(sh(0x6E, size).unwrap()), // add
            (1, 16) => e.simd(sh(0x71, size).unwrap()), // sub
            (1, 17) => { e.simd([0x23, 0x2D, 0x37, 0xD6][size as usize]) } // cmeq
            (0, 17) => { e.simd(0x4E); e.i64c(0); e.simd(0x12); e.simd([0x24, 0x2E, 0x38, 0xD7][size as usize]) } // round 6: cmtst
            (1, 6) | (1, 7) if size == 3 => {
                // cmhi / cmhs .2d: Wasm has no unsigned i64x2 compare; flip both sign bits and compare signed
                let tb = e.tmp(V128); e.lset(tb);
                e.i64c(i64::MIN); e.simd(0x12); e.simd(0x51);
                e.lget(tb); e.i64c(i64::MIN); e.simd(0x12); e.simd(0x51);
                e.simd(if opcode == 6 { 0xD9 } else { 0xDB });
            }
            (1, 6) => { e.simd([0x28, 0x32, 0x3C][size as usize]) } // cmhi
            (1, 7) => { e.simd([0x2C, 0x36, 0x40][size as usize]) } // cmhs
            (0, 6) => { e.simd([0x27, 0x31, 0x3B, 0xD9][size as usize]) } // cmgt
            (0, 7) => { e.simd([0x2B, 0x35, 0x3F, 0xDB][size as usize]) } // cmge
            (0, 19) => { if size == 0 || size == 3 { return bad() } e.simd(if size == 1 { 0x95 } else { 0xB5 }) } // mul
            (1, 18) | (0, 18) => { // mls / mla: rd -/+ rn*rm
                if size == 0 || size == 3 { return bad() }
                e.simd(if size == 1 { 0x95 } else { 0xB5 });
                let t = e.tmp(V128); e.lset(t); e.v(rd); e.lget(t);
                e.simd(sh(if u == 1 { 0x71 } else { 0x6E }, size).unwrap());
            }
            (1, 12) => { if size == 3 { return bad() } e.simd([0x79, 0x99, 0xB9][size as usize]) } // umax
            (1, 13) => { if size == 3 { return bad() } e.simd([0x77, 0x97, 0xB7][size as usize]) } // umin
            (0, 12) => { if size == 3 { return bad() } e.simd([0x78, 0x98, 0xB8][size as usize]) } // smax
            (0, 13) => { if size == 3 { return bad() } e.simd([0x76, 0x96, 0xB6][size as usize]) } // smin
            (0, 26) => { e.simd(if size & 1 == 1 { if size & 2 == 0 { 0xF0 } else { 0xF1 } } else if size & 2 == 0 { 0xE4 } else { 0xE5 }) } // fadd / fsub
            (1, 27) => { if size & 2 != 0 { return bad() } e.simd(if size & 1 == 1 { 0xF2 } else { 0xE6 }) } // fmul
            (0, 28) if size & 2 == 0 => { e.simd(if size & 1 == 1 { 0x47 } else { 0x41 }) } // fcmeq
            (1, 28) => { e.simd(match (size & 2 == 2, size & 1 == 1) { (false, false) => 0x46, (false, true) => 0x4C, (true, false) => 0x44, (true, true) => 0x4A }) } // fcmge / fcmgt
            (1, 31) => { if size & 2 != 0 { return bad() } e.simd(if size & 1 == 1 { 0xF3 } else { 0xE7 }) } // fdiv
            (1, 20) | (1, 21) | (0, 20) | (0, 21) | (0, 23) => { // umaxp uminp smaxp sminp addp
                if size == 3 && opcode != 23 { return bad() }
                let tb = e.tmp(V128); e.lset(tb); let ta = e.tmp(V128); e.lset(ta);
                let es = 1usize << size; let n = 16 / es; let m = 8 / es;
                for odd in 0..2usize {
                    e.lget(ta); e.lget(tb); e.simd(0x0D);
                    for k in 0..n { let s = if q || k < m / 2 { 2 * k + odd } else if k < m { n + 2 * (k - m / 2) + odd } else { 0 }; for bi in 0..es { e.op((s * es + bi) as u8) } }
                }
                e.simd(match (u, opcode) { (1, 20) => [0x79, 0x99, 0xB9, 0][size as usize], (1, 21) => [0x77, 0x97, 0xB7, 0][size as usize], (0, 20) => [0x78, 0x98, 0xB8, 0][size as usize], (0, 21) => [0x76, 0x96, 0xB6, 0][size as usize], _ => [0x6E, 0x8E, 0xAE, 0xCE][size as usize] });
            }
            _ => return bad(),
        }
        e.setvq(q, rd);
        return Ok(());
    }
    // two-reg misc: 0 Q U 01110 size 10000 opcode 10 Rn Rd
    if i & 0x9F3E_0C00 == 0x0E20_0800 {
        let opcode = (i >> 12) & 31;
        match (u, opcode) {
            (0, 0) | (1, 0) | (0, 1) => { // round 6: rev64 / rev32 / rev16 (reverse elements inside containers)
                let cont: u32 = match (u, opcode) { (0, 0) => 8, (1, 0) => 4, _ => 2 };
                let es = 1u32 << size; if es >= cont { return bad() }
                e.v(rn); e.v(rn); e.simd(0x0D);
                for j in 0..16u32 { let cb = j - j % cont; let p = j % cont; let el = p / es; let b = p % es; e.op((cb + (cont / es - 1 - el) * es + b) as u8) }
                e.setvq(q, rd);
            }
            (0, 5) => { if size != 0 { return bad() } e.v(rn); e.simd(0x62); e.setvq(q, rd) } // cnt
            (1, 5) => { if size != 0 { return bad() } e.v(rn); e.simd(0x4D); e.setvq(q, rd) } // not
            (1, 11) => { e.i64c(0); e.simd(0x12); e.v(rn); e.simd([0x71, 0x91, 0xB1, 0xD1][size as usize]); e.setvq(q, rd) } // neg
            (0, 11) => { e.v(rn); e.simd([0x60, 0x80, 0xA0, 0xC0][size as usize]); e.setvq(q, rd) } // abs
            (1, 15) | (0, 15) => { if size & 2 == 0 { return bad() } e.v(rn); e.simd(match (size & 1, u) { (1, 1) => 0xED, (1, _) => 0xEC, (_, 1) => 0xE1, _ => 0xE0 }); e.setvq(q, rd) } // fneg / fabs
            (0, 9) => { e.v(rn); e.i64c(0); e.simd(0x12); e.simd([0x23, 0x2D, 0x37, 0xD6][size as usize]); e.setvq(q, rd) } // cmeq #0
            (1, 31) if size & 2 == 2 => { if size & 1 == 1 && !q { return bad() } e.v(rn); e.simd(if size & 1 == 1 { 0xEF } else { 0xE3 }); e.setvq(q, rd) } // fsqrt (vector)
            (_, 27) if size & 2 == 2 => { // fcvtzs / fcvtzu (vector, integer): saturating like A64; 2d lane by lane
                if size & 1 == 0 { e.v(rn); e.simd(if u == 1 { 0xF9 } else { 0xF8 }); e.setvq(q, rd) }
                else {
                    if !q { return bad() }
                    let c = if u == 1 { 7 } else { 6 };
                    e.v(rn); e.simd(0x21); e.op(0); e.op(0xFC); e.op(c); e.simd(0x12);
                    e.v(rn); e.simd(0x21); e.op(1); e.op(0xFC); e.op(c); e.simd(0x1E); e.op(1);
                    e.setvq(q, rd);
                }
            }
            (_, 29) if size & 2 == 0 => { // scvtf / ucvtf (vector, integer): 4s/2s, or 2d lane by lane
                let cvt = if size & 1 == 0 { if u == 1 { 0xFB } else { 0xFA } } else { 0 };
                if size & 1 == 0 { e.v(rn); e.simd(cvt); e.setvq(q, rd) }
                else {
                    if !q { return bad() }
                    let c = if u == 1 { 0xBA } else { 0xB9 };
                    e.v(rn); e.simd(0x1D); e.op(0); e.op(c); e.simd(0x14);
                    e.v(rn); e.simd(0x1D); e.op(1); e.op(c); e.simd(0x22); e.op(1);
                    e.setvq(q, rd);
                }
            }
            (0, 10) => { e.v(rn); e.i64c(0); e.simd(0x12); e.simd([0x25, 0x2F, 0x39, 0xD8][size as usize]); e.setvq(q, rd) } // round 6: cmlt #0
            (0, 18) => { // xtn / xtn2
                if size == 3 { return bad() }
                e.v(rn); e.v(rn);
                e.simd(0x0D);
                let es = 1usize << size;
                let mut k = 0; for el in 0..(8 >> size) { for b in 0..es { e.op((el * es * 2 + b) as u8); k += 1 } }
                while k < 16 { e.op(0); k += 1 }
                if q { // xtn2: result goes to the high half, low half preserved
                    e.simd(0x1D); e.op(0); e.rset(R_VHI + rd);
                } else { e.simd(0x1D); e.op(0); e.setdbits(rd) }
            }
            _ => return bad(),
        }
        return Ok(());
    }
    // across lanes: 0 Q U 01110 size 11000 opcode 10 Rn Rd
    if i & 0x9F3E_0C00 == 0x0E30_0800 {
        let opcode = (i >> 12) & 31;
        let n = if q { 16usize >> size } else { 8 >> size };
        if size == 3 { return bad() }
        let ext = [0x16u32, 0x19, 0x1B][size as usize];
        let t = e.tmp(V128); e.v(rn); e.lset(t);
        let mask: i32 = match size { 0 => 0xFF, 1 => 0xFFFF, _ => -1 };
        match (u, opcode) {
            (0, 27) => { // addv
                for k in 0..n { e.lget(t); e.simd(ext); e.op(k as u8); if k > 0 { e.op(0x6A) } }
                if size < 2 { e.i32c(mask); e.op(0x71) }
            }
            (1, 10) | (1, 26) => { // umaxv / uminv
                let a = e.tmp(I32); let b = e.tmp(I32);
                e.lget(t); e.simd(ext); e.op(0); e.lset(a);
                for k in 1..n { e.lget(t); e.simd(ext); e.op(k as u8); e.lset(b); e.lget(a); e.lget(b); e.lget(a); e.lget(b); e.op(if opcode == 10 { 0x4B } else { 0x49 }); e.op(0x1B); e.lset(a); }
                e.lget(a);
            }
            (0, 10) | (0, 26) => { // round 6: smaxv / sminv (signed lanes, result masked to element width)
                let exs = [0x15u32, 0x18, 0x1B][size as usize];
                let a = e.tmp(I32); let b = e.tmp(I32);
                e.lget(t); e.simd(exs); e.op(0); e.lset(a);
                for k in 1..n { e.lget(t); e.simd(exs); e.op(k as u8); e.lset(b); e.lget(a); e.lget(b); e.lget(a); e.lget(b); e.op(if opcode == 10 { 0x4A } else { 0x48 }); e.op(0x1B); e.lset(a); }
                e.lget(a); if size < 2 { e.i32c(mask); e.op(0x71) }
            }
            (1, 3) => { // uaddlv: result wider; fits in i32 for 8/16-bit lanes
                if size == 2 { return bad() }
                for k in 0..n { e.lget(t); e.simd(ext); e.op(k as u8); if k > 0 { e.op(0x6A) } }
            }
            _ => return bad(),
        }
        e.op(0xAD); e.setdbits(rd);
        return Ok(());
    }
    // three different: 0 Q U 01110 size 1 Rm opcode 00 Rn Rd
    if i & 0x9F20_0C00 == 0x0E20_0000 {
        let opcode = (i >> 12) & 15;
        if size == 3 { return bad() }
        // extend ops: low (Q=0) or high (Q=1) half of source
        let extop = |signed: bool, hi: bool| -> u32 { let base = [0x87u32, 0xA7, 0xC7][size as usize]; base + (if hi { 1 } else { 0 }) + (if signed { 0 } else { 2 }) };
        let addop = [0x8Eu32, 0xAE, 0xCE][size as usize]; let subop = [0x91u32, 0xB1, 0xD1][size as usize];
        match opcode {
            1 | 3 => { e.v(rn); e.v(rm); e.simd(extop(u == 0, q)); e.simd(if opcode == 1 { addop } else { subop }); e.setv(rd) } // saddw/uaddw/ssubw/usubw
            12 => { e.v(rn); e.v(rm); e.simd([0x9Cu32, 0xBC, 0xDC][size as usize] + (if q { 1 } else { 0 }) + (if u == 1 { 2 } else { 0 })); e.setv(rd) } // smull/umull
            0 | 2 => { e.v(rn); e.simd(extop(u == 0, q)); e.v(rm); e.simd(extop(u == 0, q)); e.simd(if opcode == 0 { addop } else { subop }); e.setv(rd) } // saddl/uaddl/ssubl/usubl
            _ => return bad(),
        }
        return Ok(());
    }
    // shift by immediate: 0 Q U 011110 immh immb opcode 1 Rn Rd  (immh != 0)
    if i & 0x9F80_0400 == 0x0F00_0400 && (i >> 19) & 15 != 0 {
        let immh = (i >> 19) & 15; let immb = (i >> 16) & 7; let opcode = (i >> 11) & 31;
        let sz = 31 - immh.leading_zeros(); // 0..3
        let esize = 8u32 << sz; let imm = (immh << 3) | immb;
        match opcode {
            16 if u == 0 => { // round 6: shrn / shrn2 (shift right of the double-width lanes, then narrow)
                if sz == 3 { return bad() }
                let s = 2 * esize - imm; let es = 1usize << sz;
                e.v(rn); e.i32c(s as i32); e.simd([0x6D, 0x8D, 0xAD, 0xCD][sz as usize + 1]);
                let t = e.tmp(V128); e.lset(t); e.lget(t); e.lget(t); e.simd(0x0D);
                let mut k = 0; for el in 0..(8 >> sz) { for b in 0..es { e.op((el * es * 2 + b) as u8); k += 1 } }
                while k < 16 { e.op(0); k += 1 }
                if q { e.simd(0x1D); e.op(0); e.rset(R_VHI + rd) } else { e.simd(0x1D); e.op(0); e.setdbits(rd) }
            }
            8 | 10 if u == 1 => {
                if sz == 3 && !q { return bad() }
                shift_insert(e, rd, rn, sz, imm, opcode == 10, q);
            }
            10 => { let s = imm - esize; e.v(rn); e.i32c(s as i32); e.simd([0x6B, 0x8B, 0xAB, 0xCB][sz as usize]); e.setvq(q, rd) } // shl
            0 => { let s = 2 * esize - imm; if s >= esize { return bad() } e.v(rn); e.i32c(s as i32); e.simd(if u == 1 { [0x6D, 0x8D, 0xAD, 0xCD][sz as usize] } else { [0x6C, 0x8C, 0xAC, 0xCC][sz as usize] }); e.setvq(q, rd) } // sshr/ushr
            20 => { // sshll/ushll (sxtl/uxtl)
                if sz == 3 { return bad() }
                let s = imm - esize; let base = [0x87u32, 0xA7, 0xC7][sz as usize];
                e.v(rn); e.simd(base + (if q { 1 } else { 0 }) + (if u == 1 { 2 } else { 0 }));
                if s != 0 { e.i32c(s as i32); e.simd([0x8B, 0xAB, 0xCB][sz as usize]) }
                e.setv(rd);
            }
            2 => { // ssra / usra: rd += rn >> s
                let s = 2 * esize - imm; if s >= esize && u == 1 { return bad() } let s = s.min(esize - 1);
                e.v(rd); e.v(rn); e.i32c(s as i32); e.simd(if u == 1 { [0x6D, 0x8D, 0xAD, 0xCD][sz as usize] } else { [0x6C, 0x8C, 0xAC, 0xCC][sz as usize] });
                e.simd([0x6E, 0x8E, 0xAE, 0xCE][sz as usize]); e.setvq(q, rd)
            }
            _ => return bad(),
        }
        return Ok(());
    }
    // fmul by element: vector 0 Q 0 01111 1 sz L M Rm 1001 H 0 Rn Rd ; scalar 01 0 11111 1 sz ...
    if i & 0x8F80_F400 == 0x0F80_9000 && u == 0 {
        let scalar = (i >> 28) & 1 == 1; let sz = (i >> 22) & 1; let l = (i >> 21) & 1; let h = (i >> 11) & 1; let m = (i >> 20) & 1;
        if scalar != ((i >> 30) & 1 == 1) && !scalar { /* vector form, Q in bit 30 */ }
        if sz == 1 {
            if l != 0 { return bad() }
            let rmx = (rm & 15) | ((m as usize) << 4);
            if scalar { e.d(rn); if h == 0 { e.d(rmx) } else { e.rget(R_VHI + rmx); e.op(0xBF) } e.op(0xA2); e.setd(rd) }
            else { e.v(rn); if h == 0 { e.d(rmx) } else { e.rget(R_VHI + rmx); e.op(0xBF) } e.simd(0x14); e.simd(0xF2); e.setvq(q, rd) }
        } else {
            let rmx = (rm & 15) | ((m as usize) << 4); let idx = (h << 1) | l;
            if scalar { e.f(rn); e.v(rmx); e.simd(0x1F); e.op(idx as u8); e.op(0x94); e.setf(rd) }
            else { e.v(rn); e.v(rmx); e.simd(0x1F); e.op(idx as u8); e.simd(0x13); e.simd(0xE6); e.setvq(q, rd) }
        }
        return Ok(());
    }
    // scalar copy: mov d, v.d[i] / mov s, v.s[i]
    if i & 0xFFE0_FC00 == 0x5E00_0400 {
        let imm5 = (i >> 16) & 31; let sz = imm5.trailing_zeros(); let idx = imm5 >> (sz + 1);
        match sz { 3 => { if idx == 0 { e.dbits(rn) } else { e.rget(R_VHI + rn) } e.setdbits(rd) }
            0..=2 => { e.v(rn); e.simd([0x16, 0x19, 0x1B][sz as usize]); e.op(idx as u8); e.op(0xAD); e.setdbits(rd) } _ => return bad() }
        return Ok(());
    }
    // scalar pairwise: 01 U 11110 size 11000 opcode 10 Rn Rd  (faddp d, v.2d ; addp d, v.2d)
    if i & 0xDF3E_0C00 == 0x5E30_0800 {
        let opcode = (i >> 12) & 31;
        if u == 1 && opcode == 13 && size & 2 == 0 {
            if size & 1 == 1 { e.d(rn); e.rget(R_VHI + rn); e.op(0xBF); e.op(0xA0); e.setd(rd) }
            else { e.v(rn); e.simd(0x1F); e.op(0); e.v(rn); e.simd(0x1F); e.op(1); e.op(0x92); e.setf(rd) }
            return Ok(());
        }
        if u == 0 && opcode == 27 && size == 3 { e.dbits(rn); e.rget(R_VHI + rn); e.op(0x7C); e.setdbits(rd); return Ok(()) }
        return bad();
    }
    // scalar shift by immediate (64-bit lanes only): 01 U 111110 immh immb opcode 1 Rn Rd
    if i & 0xDF80_0400 == 0x5F00_0400 && (i >> 22) & 1 == 1 {
        let imm = (i >> 16) & 127; let opcode = (i >> 11) & 31;
        match (u, opcode) {
            (1, 8 | 10) => { shift_insert(e, rd, rn, 3, imm, opcode == 10, false); return Ok(()) }
            (0, 10) => { e.dbits(rn); e.i64c((imm - 64) as i64); e.op(0x86) }
            (_, 0) => { let s = 128 - imm; if s >= 64 { if u == 1 { e.i64c(0) } else { e.dbits(rn); e.i64c(63); e.op(0x87) } } else { e.dbits(rn); e.i64c(s as i64); e.op(if u == 1 { 0x88 } else { 0x87 }) } }
            _ => return bad(),
        }
        e.setdbits(rd); return Ok(());
    }
    // scalar compare against zero, 64-bit: 01 U 11110 11 10000 opcode 10 Rn Rd
    if i & 0xDF3E_0C00 == 0x5E20_0800 && size == 3 && matches!((u, (i >> 12) & 31), (0, 8) | (1, 8) | (0, 9) | (1, 9) | (0, 10)) {
        let opcode = (i >> 12) & 31;
        let cmp = match (u, opcode) { (0, 8) => 0x55, (1, 8) => 0x59, (0, 9) => 0x51, (1, 9) => 0x57, (0, 10) => 0x53, _ => return bad() };
        e.i64c(0); e.dbits(rn); e.i64c(0); e.op(cmp); e.op(0xAD); e.op(0x7D); e.setdbits(rd); return Ok(());
    }
    // fabd (scalar): 01 1 11110 1 sz 1 Rm 11010 1 Rn Rd
    if i & 0xFFA0_FC00 == 0x7EA0_D400 {
        let dbl = (i >> 22) & 1 == 1; e.fp(dbl, rn); e.fp(dbl, rm); e.fop(dbl, 0x93); e.fop(dbl, 0x8B); e.setfp(dbl, rd); return Ok(());
    }
    // scalar two-reg misc / three-same for d registers (a few integer forms)
    if i & 0xDF20_0400 == 0x5E20_0400 && size == 3 {
        let opcode = (i >> 11) & 31;
        match (u, opcode) {
            (_, 6 | 7 | 17) => {
                // Scalar comparisons produce a full 64-bit mask and clear the upper half.
                e.i64c(0); e.dbits(rn); e.dbits(rm);
                match opcode {
                    6 => e.op(0x55 + u as u8), // cmgt, cmhi
                    7 => e.op(0x59 + u as u8), // cmge, cmhs
                    _ if u == 1 => e.op(0x51), // cmeq
                    _ => { e.op(0x83); e.i64c(0); e.op(0x52) } // cmtst
                }
                e.op(0xAD); e.op(0x7D); e.setdbits(rd); return Ok(())
            }
            (0, 16) => { e.dbits(rn); e.dbits(rm); e.op(0x7C); e.setdbits(rd); return Ok(()) }
            (1, 16) => { e.dbits(rn); e.dbits(rm); e.op(0x7D); e.setdbits(rd); return Ok(()) }
            _ => return bad(),
        }
    }
    // scalar fp<->int in SIMD space: scvtf d,d (5E61D800) / ucvtf (7E61D800), fcvtzs d,d (5EE1B800)
    if i & 0xDFBF_FC00 == 0x5E21_D800 {
        let dbl = (i >> 22) & 1 == 1;
        if dbl { e.dbits(rn); e.op(if u == 1 { 0xBA } else { 0xB9 }); e.setd(rd) }
        else { e.dbits(rn); e.op(0xA7); e.op(if u == 1 { 0xB3 } else { 0xB2 }); e.setf(rd) }
        return Ok(());
    }
    if i & 0xDFBF_FC00 == 0x5EA1_B800 {
        let dbl = (i >> 22) & 1 == 1;
        if dbl { e.d(rn); e.op(0xFC); e.op(if u == 1 { 7 } else { 6 }); e.setdbits(rd) }
        else { e.f(rn); e.op(0xFC); e.op(if u == 1 { 1 } else { 0 }); e.op(0xAD); e.setdbits(rd) }
        return Ok(());
    }
    bad()
}
