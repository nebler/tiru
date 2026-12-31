// AArch64 -> Wasm instruction lifter. One function, two modes: the same code path
// records register uses/defs (analysis) and emits Wasm bytes (emission).

use crate::wasm::{op, simd, Emit, F32, F64, I32, I64, V128};

pub(crate) const R_N: usize = 32;
pub(crate) const R_Z: usize = 33;
pub(crate) const R_C: usize = 34;
pub(crate) const R_V: usize = 35;
pub(crate) const R_VLO: usize = 36;
pub(crate) const R_VHI: usize = 68;
pub(crate) const NREG: usize = 100;
pub(crate) const G_PC: u32 = 100;
pub(crate) const G_TPIDR: u32 = 101;
pub(crate) const G_FPCR: u32 = 102;
pub(crate) const G_FPSR: u32 = 103;
pub(crate) const NGLOBAL: u32 = 104;
// position-independent (shared-object / PIE) modules import two more immutable globals after the register file:
// the load base (added to every pc-relative address) and the table offset of the module's first instruction word
pub(crate) const G_BASE: u32 = NGLOBAL;
pub(crate) const G_TOFF: u32 = NGLOBAL + 1;
pub(crate) const REGBASE: u32 = 0x200;
pub(crate) const FLAGS: u128 = 0xF << 32;

// function indices of imports and helpers (fixed layout, see module.rs)
pub(crate) const F_SYS: u32 = 0;
pub(crate) const F_TRAP: u32 = 1;
pub(crate) const F_UMULH: u32 = 2;
pub(crate) const F_SMULH: u32 = 3;

pub(crate) fn regtype(r: usize) -> u8 {
    if r < 32 {
        I64
    } else if r < 36 {
        I32
    } else if r < 68 {
        F64
    } else {
        I64
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum FSrc {
    None,
    Sub64,
    Sub32,
    Add64,
    Add32,
    And64,
    Fcmp,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Ctl {
    Next,
    Jump(u64),
    Cond(u64),
    Call(u64),
    CallReg(u8),
    JumpReg(u8),
    Ret(u8),
    Svc,
    Trap,
}

/// where a `local.set` instruction is in the code
struct LocalSet {
    local: u32,
    start: usize,
    end: usize,
}

/// code that belongs to no guest instruction (the numbers are part of the address map format)
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Glue {
    Flush = 1,
    Reload = 2,
    ReturnCheck = 3,
    EntryLoad = 4,
}

pub(crate) struct Em {
    pub(crate) c: Vec<u8>,
    pub(crate) uses: u128,
    pub(crate) defs: u128,
    pub(crate) cond_uses: u16,
    pub(crate) raw_flags: bool,
    pub(crate) konst: Option<(u8, u64)>,
    pub(crate) lmap: [Option<u32>; NREG],
    pub(crate) ltypes: Vec<u8>,
    tmps: [Vec<u32>; 5],
    tcur: [usize; 5],
    pub(crate) fsrc: FSrc,
    pub(crate) mat: bool,
    pub(crate) future_conds: u16,
    operands: [Option<u32>; 4],
    pub(crate) fuse: bool,
    pub(crate) regmem: bool,
    /// load the registers of an LD2 with one shuffle each, not lane by lane
    pub(crate) ld2_shuffle: bool,
    /// position-independent output: pc-relative values are link addresses plus the imported load base
    pub(crate) pic: bool,
    pub(crate) marks: Vec<(u64, u32)>,
    /// the last `local.set`, for the set+get -> tee peephole
    last_set: Option<LocalSet>,
    /// final index of each local (creation order -> declaration order), and per local its number of accesses
    pub(crate) remap: Option<Vec<u32>>,
    pub(crate) lcount: Vec<u32>,
    /// byte ranges of glue code, for the address map
    pub(crate) spans: Vec<(u32, u32, Glue)>,
}

fn tyidx(t: u8) -> usize {
    (0x7F - t) as usize
}

impl Emit for Em {
    fn code(&mut self) -> &mut Vec<u8> {
        &mut self.c
    }
}

impl Em {
    pub(crate) fn new() -> Em {
        Em {
            c: Vec::new(),
            uses: 0,
            defs: 0,
            cond_uses: 0,
            raw_flags: false,
            konst: None,
            lmap: [None; NREG],
            ltypes: Vec::new(),
            tmps: Default::default(),
            tcur: [0; 5],
            fsrc: FSrc::None,
            mat: true,
            future_conds: 0,
            operands: [None; 4],
            fuse: true,
            regmem: false,
            ld2_shuffle: true,
            pic: false,
            marks: Vec::new(),
            last_set: None,
            remap: None,
            lcount: Vec::new(),
            spans: Vec::new(),
        }
    }
    pub(crate) fn mark(&mut self, a: u64) {
        self.marks.push((a, self.c.len() as u32))
    }
    pub(crate) fn span(&mut self, start: usize, kind: Glue) {
        if self.c.len() > start {
            self.spans.push((start as u32, self.c.len() as u32, kind))
        }
    }
    pub(crate) fn begin_insn(&mut self) {
        self.uses = 0;
        self.defs = 0;
        self.cond_uses = 0;
        self.raw_flags = false;
        self.konst = None;
        self.tcur = [0; 5];
    }
    fn lidx(&mut self, i: u32) {
        if let Some(c) = self.lcount.get_mut(i as usize) {
            *c += 1
        }
        let j = self.remap.as_ref().map_or(i, |m| m[i as usize]);
        self.u(j as u64)
    }
    pub(crate) fn lget(&mut self, i: u32) {
        // `local.set i; local.get i` is `local.tee i`
        if let Some(set) = self.last_set.take().filter(|set| set.end == self.c.len() && set.local == i) {
            self.c[set.start] = op::LOCAL_TEE;
            return;
        }
        self.op(op::LOCAL_GET);
        self.lidx(i)
    }
    pub(crate) fn lset(&mut self, i: u32) {
        let start = self.c.len();
        self.op(op::LOCAL_SET);
        self.lidx(i);
        self.last_set = Some(LocalSet { local: i, start, end: self.c.len() })
    }
    pub(crate) fn ltee(&mut self, i: u32) {
        self.op(op::LOCAL_TEE);
        self.lidx(i)
    }
    // guest register file: Wasm globals, or fixed slots in linear memory (REGBASE + 8*n)
    pub(crate) fn sget(&mut self, g: u32) {
        if self.regmem {
            self.i32c((REGBASE + 8 * g) as i32);
            self.mem(match regtype(g as usize) {
                I32 => op::I32_LOAD,
                F64 => op::F64_LOAD,
                _ => op::I64_LOAD,
            })
        } else {
            self.gget(g)
        }
    }
    pub(crate) fn sset_pre(&mut self, g: u32) {
        if self.regmem {
            self.i32c((REGBASE + 8 * g) as i32)
        }
    }
    pub(crate) fn sset_post(&mut self, g: u32) {
        if self.regmem {
            self.mem(match regtype(g as usize) {
                I32 => op::I32_STORE,
                F64 => op::F64_STORE,
                _ => op::I64_STORE,
            })
        } else {
            self.gset(g)
        }
    }
    /// push the run-time value of link-time address `v` (i64)
    pub(crate) fn addr64(&mut self, v: i64) {
        self.i64c(v);
        if self.pic {
            self.gget(G_BASE);
            self.op(op::I64_ADD)
        }
    }
    /// push the run-time value of link-time address `v`, wrapped to a 32-bit memory address
    pub(crate) fn addr32(&mut self, v: i64) {
        self.i32c(v as i32);
        if self.pic {
            self.gget(G_BASE);
            self.op(op::I32_WRAP_I64);
            self.op(op::I32_ADD)
        }
    }
    pub(crate) fn new_local(&mut self, t: u8) -> u32 {
        self.ltypes.push(t);
        self.lcount.push(0);
        (self.ltypes.len() - 1) as u32
    }
    pub(crate) fn local_of(&mut self, r: usize) -> u32 {
        if let Some(l) = self.lmap[r] {
            return l;
        }
        let l = self.new_local(regtype(r));
        self.lmap[r] = Some(l);
        l
    }
    pub(crate) fn rget(&mut self, r: usize) {
        if (self.defs >> r) & 1 == 0 {
            self.uses |= 1 << r
        }
        let l = self.local_of(r);
        self.lget(l)
    }
    pub(crate) fn rset(&mut self, r: usize) {
        self.defs |= 1 << r;
        let l = self.local_of(r);
        self.lset(l)
    }
    pub(crate) fn tmp(&mut self, t: u8) -> u32 {
        let k = tyidx(t);
        if self.tcur[k] == self.tmps[k].len() {
            let l = self.new_local(t);
            self.tmps[k].push(l);
        }
        self.tcur[k] += 1;
        self.tmps[k][self.tcur[k] - 1]
    }
    // the operands of the last flag setter, for conditions that are tested without materialising the flags
    fn fa(&mut self) -> u32 {
        self.operand(0, I64)
    }
    fn fb(&mut self) -> u32 {
        self.operand(1, I64)
    }
    fn ffa(&mut self) -> u32 {
        self.operand(2, F64)
    }
    fn ffb(&mut self) -> u32 {
        self.operand(3, F64)
    }
    fn operand(&mut self, k: usize, t: u8) -> u32 {
        if let Some(l) = self.operands[k] {
            return l;
        }
        let l = self.new_local(t);
        self.operands[k] = Some(l);
        l
    }

    // ---- integer register access ----
    pub(crate) fn x(&mut self, n: usize) {
        if n == 31 {
            self.i64c(0)
        } else {
            self.rget(n)
        }
    }
    pub(crate) fn xs(&mut self, n: usize) {
        self.rget(n)
    }
    pub(crate) fn w(&mut self, n: usize) {
        if n == 31 {
            self.i32c(0)
        } else {
            self.rget(n);
            self.op(op::I32_WRAP_I64)
        }
    }
    pub(crate) fn ws(&mut self, n: usize) {
        self.rget(n);
        self.op(op::I32_WRAP_I64)
    }
    pub(crate) fn setx(&mut self, n: usize) {
        if n == 31 {
            self.drop_()
        } else {
            self.rset(n)
        }
    }
    pub(crate) fn setxs(&mut self, n: usize) {
        self.rset(n)
    }
    pub(crate) fn setw(&mut self, n: usize) {
        if n == 31 {
            self.drop_()
        } else {
            self.op(op::I64_EXTEND_I32_U);
            self.rset(n)
        }
    }
    pub(crate) fn setws(&mut self, n: usize) {
        self.op(op::I64_EXTEND_I32_U);
        self.rset(n)
    }
    pub(crate) fn reg(&mut self, sf: bool, n: usize) {
        if sf {
            self.x(n)
        } else {
            self.w(n)
        }
    }
    pub(crate) fn regs(&mut self, sf: bool, n: usize) {
        if sf {
            self.xs(n)
        } else {
            self.ws(n)
        }
    }
    pub(crate) fn setreg(&mut self, sf: bool, n: usize) {
        if sf {
            self.setx(n)
        } else {
            self.setw(n)
        }
    }
    pub(crate) fn setregs(&mut self, sf: bool, n: usize) {
        if sf {
            self.setxs(n)
        } else {
            self.setws(n)
        }
    }
    pub(crate) fn kc(&mut self, sf: bool, v: u64) {
        if sf {
            self.i64c(v as i64)
        } else {
            self.i32c(v as u32 as i32)
        }
    }
    pub(crate) fn ar(&mut self, sf: bool, op32: u8) {
        self.op(if sf { op32 + (op::I64_ADD - op::I32_ADD) } else { op32 })
    }
    pub(crate) fn cmp(&mut self, sf: bool, op32: u8) {
        self.op(if sf { op32 + (op::I64_EQZ - op::I32_EQZ) } else { op32 })
    }
    fn ity(sf: bool) -> u8 {
        if sf {
            I64
        } else {
            I32
        }
    }
    fn setflag(&mut self, f: usize) {
        self.rset(f)
    }
    fn getflag(&mut self, f: usize) {
        self.raw_flags = true;
        self.rget(f)
    }

    // ---- vector/fp register access ----
    pub(crate) fn d(&mut self, n: usize) {
        self.rget(R_VLO + n)
    }
    pub(crate) fn dbits(&mut self, n: usize) {
        self.rget(R_VLO + n);
        self.op(op::I64_REINTERPRET_F64)
    }
    pub(crate) fn f(&mut self, n: usize) {
        self.rget(R_VLO + n);
        self.op(op::I64_REINTERPRET_F64);
        self.op(op::I32_WRAP_I64);
        self.op(op::F32_REINTERPRET_I32)
    }
    pub(crate) fn fp(&mut self, dbl: bool, n: usize) {
        if dbl {
            self.d(n)
        } else {
            self.f(n)
        }
    }
    pub(crate) fn zero_hi(&mut self, n: usize) {
        self.i64c(0);
        self.rset(R_VHI + n)
    }
    pub(crate) fn setd(&mut self, n: usize) {
        self.rset(R_VLO + n);
        self.zero_hi(n)
    }
    pub(crate) fn setdbits(&mut self, n: usize) {
        self.op(op::F64_REINTERPRET_I64);
        self.rset(R_VLO + n);
        self.zero_hi(n)
    }
    pub(crate) fn setf(&mut self, n: usize) {
        self.op(op::I32_REINTERPRET_F32);
        self.op(op::I64_EXTEND_I32_U);
        self.op(op::F64_REINTERPRET_I64);
        self.rset(R_VLO + n);
        self.zero_hi(n)
    }
    pub(crate) fn setfp(&mut self, dbl: bool, n: usize) {
        if dbl {
            self.setd(n)
        } else {
            self.setf(n)
        }
    }
    pub(crate) fn fop(&mut self, dbl: bool, op32: u8) {
        self.op(if dbl { op32 + (op::F64_ADD - op::F32_ADD) } else { op32 })
    }
    pub(crate) fn v(&mut self, n: usize) {
        self.rget(R_VLO + n);
        self.op(op::I64_REINTERPRET_F64);
        self.simd(simd::I64X2_SPLAT);
        self.rget(R_VHI + n);
        self.simd(simd::I64X2_REPLACE_LANE);
        self.op(1)
    }
    pub(crate) fn setv(&mut self, n: usize) {
        let t = self.tmp(V128);
        self.ltee(t);
        self.simd(simd::I64X2_EXTRACT_LANE);
        self.op(0);
        self.op(op::F64_REINTERPRET_I64);
        self.rset(R_VLO + n);
        self.lget(t);
        self.simd(simd::I64X2_EXTRACT_LANE);
        self.op(1);
        self.rset(R_VHI + n);
    }
    // set from v128, zeroing the upper half when q == false
    pub(crate) fn setvq(&mut self, q: bool, n: usize) {
        if q {
            self.setv(n)
        } else {
            self.simd(simd::I64X2_EXTRACT_LANE);
            self.op(0);
            self.setdbits(n)
        }
    }

    // ---- memory ----
    fn load_x(&mut self, size: u32, signed: bool, to64: bool) {
        match (size, signed, to64) {
            (0, false, _) => self.mem(op::I64_LOAD8_U),
            (0, true, true) => self.mem(op::I64_LOAD8_S),
            (0, true, false) => {
                self.mem(op::I32_LOAD8_S);
                self.op(op::I64_EXTEND_I32_U)
            }
            (1, false, _) => self.mem(op::I64_LOAD16_U),
            (1, true, true) => self.mem(op::I64_LOAD16_S),
            (1, true, false) => {
                self.mem(op::I32_LOAD16_S);
                self.op(op::I64_EXTEND_I32_U)
            }
            (2, false, _) => self.mem(op::I64_LOAD32_U),
            (2, true, _) => self.mem(op::I64_LOAD32_S),
            _ => self.mem(op::I64_LOAD),
        }
    }
    fn store_x(&mut self, size: u32) {
        self.mem(match size {
            0 => op::I64_STORE8,
            1 => op::I64_STORE16,
            2 => op::I64_STORE32,
            _ => op::I64_STORE,
        })
    }
    // load FP/SIMD register n of 2^size bytes from address in local ta
    fn load_v(&mut self, size: u32, ta: u32, off: i32, n: usize) {
        self.lget(ta);
        if off != 0 {
            self.i32c(off);
            self.op(op::I32_ADD)
        }
        match size {
            3 => {
                self.mem(op::F64_LOAD);
                self.rset(R_VLO + n);
                self.zero_hi(n)
            }
            4 => {
                self.mem(op::F64_LOAD);
                self.rset(R_VLO + n);
                self.lget(ta);
                self.i32c(off + 8);
                self.op(op::I32_ADD);
                self.mem(op::I64_LOAD);
                self.rset(R_VHI + n)
            }
            _ => {
                self.load_x(size, false, true);
                self.setdbits(n)
            }
        }
    }
    fn store_v(&mut self, size: u32, ta: u32, off: i32, n: usize) {
        self.lget(ta);
        if off != 0 {
            self.i32c(off);
            self.op(op::I32_ADD)
        }
        match size {
            3 => {
                self.d(n);
                self.mem(op::F64_STORE)
            }
            4 => {
                self.d(n);
                self.mem(op::F64_STORE);
                self.lget(ta);
                self.i32c(off + 8);
                self.op(op::I32_ADD);
                self.rget(R_VHI + n);
                self.mem(op::I64_STORE)
            }
            _ => {
                self.dbits(n);
                self.store_x(size)
            }
        }
    }

    // ---- flags ----
    fn do_mat(&self, fusable: u16) -> bool {
        !self.fuse || self.mat || (self.future_conds & !fusable) != 0
    }
    // stack: a b (natural width). Performs add/sub, sets dest, optionally flags.
    fn addsub(&mut self, sf: bool, sub: bool, s: bool, rd: usize, rd_sp: bool) {
        if !s {
            self.ar(sf, if sub { op::I32_SUB } else { op::I32_ADD });
            if rd_sp {
                self.setregs(sf, rd)
            } else {
                self.setreg(sf, rd)
            }
            return;
        }
        let t = Self::ity(sf);
        let tb = self.tmp(t);
        let ta = self.tmp(t);
        let tr = self.tmp(t);
        self.lset(tb);
        self.lset(ta);
        self.lget(ta);
        self.lget(tb);
        self.ar(sf, if sub { op::I32_SUB } else { op::I32_ADD });
        if rd == 31 {
            self.lset(tr)
        } else {
            self.ltee(tr);
            self.setreg(sf, rd)
        } // cmp/cmn: no destination
        self.defs |= FLAGS;
        let (fa, fb) = (self.fa(), self.fb());
        if sub {
            self.lget(ta);
            if !sf {
                self.op(op::I64_EXTEND_I32_U)
            }
            self.lset(fa);
            self.lget(tb);
            if !sf {
                self.op(op::I64_EXTEND_I32_U)
            }
            self.lset(fb);
            self.fsrc = if sf { FSrc::Sub64 } else { FSrc::Sub32 };
        } else {
            self.lget(tr);
            if !sf {
                self.op(op::I64_EXTEND_I32_U)
            }
            self.lset(fa);
            self.fsrc = if sf { FSrc::Add64 } else { FSrc::Add32 };
        }
        let fusable: u16 = if sub { 0xFF3F } else { 0xC033 };
        if self.do_mat(fusable) {
            self.lget(tr);
            self.kc(sf, 0);
            self.cmp(sf, op::I32_LT_S);
            self.setflag(R_N);
            self.lget(tr);
            self.cmp(sf, op::I32_EQZ);
            self.setflag(R_Z);
            if sub {
                self.lget(ta);
                self.lget(tb);
                self.cmp(sf, op::I32_GE_U);
                self.setflag(R_C);
                self.lget(ta);
                self.lget(tb);
                self.ar(sf, op::I32_XOR);
                self.lget(ta);
                self.lget(tr);
                self.ar(sf, op::I32_XOR);
                self.ar(sf, op::I32_AND);
            } else {
                self.lget(tr);
                self.lget(ta);
                self.cmp(sf, op::I32_LT_U);
                self.setflag(R_C);
                self.lget(ta);
                self.lget(tr);
                self.ar(sf, op::I32_XOR);
                self.lget(tb);
                self.lget(tr);
                self.ar(sf, op::I32_XOR);
                self.ar(sf, op::I32_AND);
            }
            self.kc(sf, 0);
            self.cmp(sf, op::I32_LT_S);
            self.setflag(R_V);
        }
    }
    // stack: res (natural) -> res ; sets flags for logical op
    fn flags_logic(&mut self, sf: bool) {
        let t = Self::ity(sf);
        let tr = self.tmp(t);
        self.ltee(tr);
        self.defs |= FLAGS;
        let fa = self.fa();
        self.lget(tr);
        if !sf {
            self.op(op::I64_EXTEND_I32_S)
        }
        self.lset(fa);
        self.fsrc = FSrc::And64; // 32-bit result is sign-extended so 64-bit tests apply
        if self.do_mat(0xFFFF) {
            self.lget(tr);
            self.kc(sf, 0);
            self.cmp(sf, op::I32_LT_S);
            self.setflag(R_N);
            self.lget(tr);
            self.cmp(sf, op::I32_EQZ);
            self.setflag(R_Z);
            self.i32c(0);
            self.setflag(R_C);
            self.i32c(0);
            self.setflag(R_V);
        }
    }
    fn rawcond(&mut self, c: u32) {
        let base = c >> 1;
        match base {
            0 => self.rget(R_Z),
            1 => self.rget(R_C),
            2 => self.rget(R_N),
            3 => self.rget(R_V),
            4 => {
                self.rget(R_C);
                self.rget(R_Z);
                self.op(op::I32_EQZ);
                self.op(op::I32_AND)
            }
            5 => {
                self.rget(R_N);
                self.rget(R_V);
                self.op(op::I32_EQ)
            }
            6 => {
                self.rget(R_N);
                self.rget(R_V);
                self.op(op::I32_EQ);
                self.rget(R_Z);
                self.op(op::I32_EQZ);
                self.op(op::I32_AND)
            }
            _ => self.i32c(1),
        }
        if c & 1 == 1 && base != 7 {
            self.op(op::I32_EQZ)
        }
    }
    /// push i32 truth value of condition c
    pub(crate) fn cond(&mut self, c: u32) {
        self.cond_uses |= 1 << c;
        if c >= 14 {
            self.i32c(1);
            return;
        }
        // record flag uses for liveness regardless of fusion
        let need: u128 = match c >> 1 {
            0 => 1 << R_Z,
            1 => 1 << R_C,
            2 => 1 << R_N,
            3 => 1 << R_V,
            4 => (1 << R_C) | (1 << R_Z),
            5 => (1 << R_N) | (1 << R_V),
            _ => (1 << R_N) | (1 << R_V) | (1 << R_Z),
        };
        self.uses |= need & !self.defs;
        let fs = if self.fuse { self.fsrc } else { FSrc::None };
        match fs {
            FSrc::Sub64 | FSrc::Sub32 if c != 6 && c != 7 => {
                let sf = fs == FSrc::Sub64;
                let (fa, fb) = (self.fa(), self.fb());
                if c == 4 || c == 5 {
                    self.lget(fa);
                    if !sf {
                        self.op(op::I32_WRAP_I64)
                    }
                    self.lget(fb);
                    if !sf {
                        self.op(op::I32_WRAP_I64)
                    }
                    self.ar(sf, op::I32_SUB);
                    self.kc(sf, 0);
                    self.cmp(sf, if c == 4 { op::I32_LT_S } else { op::I32_GE_S });
                } else {
                    self.lget(fa);
                    if !sf {
                        self.op(op::I32_WRAP_I64)
                    }
                    self.lget(fb);
                    if !sf {
                        self.op(op::I32_WRAP_I64)
                    }
                    let o = match c {
                        0 => op::I32_EQ,
                        1 => op::I32_NE,
                        2 => op::I32_GE_U,
                        3 => op::I32_LT_U,
                        8 => op::I32_GT_U,
                        9 => op::I32_LE_U,
                        10 => op::I32_GE_S,
                        11 => op::I32_LT_S,
                        12 => op::I32_GT_S,
                        _ => op::I32_LE_S,
                    };
                    self.cmp(sf, o);
                }
            }
            FSrc::Add64 | FSrc::Add32 if c <= 1 || c == 4 || c == 5 => {
                let sf = fs == FSrc::Add64;
                let fa = self.fa();
                self.lget(fa);
                if !sf {
                    self.op(op::I32_WRAP_I64)
                }
                match c {
                    0 => self.cmp(sf, op::I32_EQZ),
                    1 => {
                        self.cmp(sf, op::I32_EQZ);
                        self.op(op::I32_EQZ)
                    }
                    4 => {
                        self.kc(sf, 0);
                        self.cmp(sf, op::I32_LT_S)
                    }
                    _ => {
                        self.kc(sf, 0);
                        self.cmp(sf, op::I32_GE_S)
                    }
                }
            }
            FSrc::And64 => {
                let fa = self.fa();
                match c {
                    0 => {
                        self.lget(fa);
                        self.op(op::I64_EQZ)
                    }
                    1 => {
                        self.lget(fa);
                        self.op(op::I64_EQZ);
                        self.op(op::I32_EQZ)
                    }
                    3 | 7 | 9 => self.i32c(1),
                    2 | 6 | 8 => self.i32c(0),
                    4 | 11 => {
                        self.lget(fa);
                        self.i64c(0);
                        self.op(op::I64_LT_S)
                    }
                    5 | 10 => {
                        self.lget(fa);
                        self.i64c(0);
                        self.op(op::I64_GE_S)
                    }
                    12 => {
                        self.lget(fa);
                        self.i64c(0);
                        self.op(op::I64_GT_S)
                    }
                    _ => {
                        self.lget(fa);
                        self.i64c(0);
                        self.op(op::I64_LE_S)
                    }
                }
            }
            FSrc::Fcmp => {
                let (a, b) = (self.ffa(), self.ffb());
                // (op, negate)
                let (o, neg): (u8, bool) = match c {
                    0 => (op::F64_EQ, false),
                    1 => (op::F64_NE, false),
                    2 => (op::F64_LT, true),
                    3 => (op::F64_LT, false),
                    4 => (op::F64_LT, false),
                    5 => (op::F64_LT, true),
                    8 => (op::F64_LE, true),
                    9 => (op::F64_LE, false),
                    10 => (op::F64_GE, false),
                    11 => (op::F64_GE, true),
                    12 => (op::F64_GT, false),
                    13 => (op::F64_GT, true),
                    _ => (0, false),
                };
                if c == 6 || c == 7 {
                    self.lget(a);
                    self.lget(a);
                    self.op(op::F64_NE);
                    self.lget(b);
                    self.lget(b);
                    self.op(op::F64_NE);
                    self.op(op::I32_OR);
                    if c == 7 {
                        self.op(op::I32_EQZ)
                    }
                } else {
                    self.lget(a);
                    self.lget(b);
                    self.op(o);
                    if neg {
                        self.op(op::I32_EQZ)
                    }
                }
            }
            _ => self.rawcond(c),
        }
    }
    fn shifted(&mut self, sf: bool, rm: usize, sh: u32, amt: u32) {
        self.reg(sf, rm);
        if amt != 0 {
            self.kc(sf, amt as u64);
            self.ar(
                sf,
                match sh {
                    0 => op::I32_SHL,
                    1 => op::I32_SHR_U,
                    2 => op::I32_SHR_S,
                    _ => op::I32_ROTR,
                },
            )
        }
    }
    fn extended(&mut self, sf: bool, rm: usize, option: u32, sh: u32) {
        self.x(rm);
        match option {
            0 => {
                self.i64c(0xFF);
                self.op(op::I64_AND)
            }
            1 => {
                self.i64c(0xFFFF);
                self.op(op::I64_AND)
            }
            2 => {
                self.i64c(0xFFFF_FFFF);
                self.op(op::I64_AND)
            }
            4 => self.op(op::I64_EXTEND8_S),
            5 => self.op(op::I64_EXTEND16_S),
            6 => self.op(op::I64_EXTEND32_S),
            _ => {}
        }
        if sh != 0 {
            self.i64c(sh as i64);
            self.op(op::I64_SHL)
        }
        if !sf {
            self.op(op::I32_WRAP_I64)
        }
    }
    fn fimm(imm8: u32) -> u64 {
        let sign = ((imm8 >> 7) & 1) as u64;
        let b6 = ((imm8 >> 6) & 1) as u64;
        let exp = ((b6 ^ 1) << 10) | (if b6 == 1 { 0xFF << 2 } else { 0 }) | ((imm8 as u64 >> 4) & 3);
        (sign << 63) | (exp << 52) | (((imm8 & 0xF) as u64) << 48)
    }
}

fn sext(v: u32, bits: u32) -> i64 {
    ((v as i64) << (64 - bits)) >> (64 - bits)
}
fn ones(n: u32) -> u64 {
    if n >= 64 {
        !0
    } else {
        (1u64 << n) - 1
    }
}

pub(crate) fn decode_bitmask(n: u32, imms: u32, immr: u32, size: u32) -> Option<u64> {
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
    let rot = if r == 0 { welem } else { ((welem >> r) | (welem << (esize - r))) & ones(esize) };
    let mut out = 0u64;
    let mut i = 0;
    while i < size {
        out |= rot << i;
        i += esize;
    }
    Some(out)
}

pub(crate) fn lift(e: &mut Em, pc: u64, i: u32) -> Result<Ctl, String> {
    let rd = (i & 31) as usize;
    let rn = ((i >> 5) & 31) as usize;
    let rm = ((i >> 16) & 31) as usize;
    let sf = (i >> 31) & 1 == 1;
    let bad = || Err(format!("unsupported {:08x}", i));
    match (i >> 25) & 0xF {
        8 | 9 => {
            match (i >> 23) & 7 {
                0 | 1 => {
                    let imm = sext((((i >> 5) & 0x7FFFF) << 2) | ((i >> 29) & 3), 21);
                    let v =
                        if sf { ((pc & !0xFFF) as i64).wrapping_add(imm << 12) } else { (pc as i64).wrapping_add(imm) };
                    e.addr64(v);
                    e.setx(rd);
                    e.konst = Some((rd as u8, v as u64));
                }
                2 => {
                    let sub = (i >> 30) & 1 == 1;
                    let s = (i >> 29) & 1 == 1;
                    let mut imm = ((i >> 10) & 0xFFF) as u64;
                    if (i >> 22) & 1 == 1 {
                        imm <<= 12
                    }
                    e.regs(sf, rn);
                    e.kc(sf, imm);
                    e.addsub(sf, sub, s, rd, !s);
                }
                4 => {
                    let opc = (i >> 29) & 3;
                    let n = (i >> 22) & 1;
                    if !sf && n == 1 {
                        return bad();
                    }
                    let Some(mask) = decode_bitmask(n, (i >> 10) & 63, (i >> 16) & 63, if sf { 64 } else { 32 }) else {
                        return bad();
                    };
                    e.reg(sf, rn);
                    e.kc(sf, mask);
                    e.ar(sf, [op::I32_AND, op::I32_OR, op::I32_XOR, op::I32_AND][opc as usize]);
                    if opc == 3 {
                        e.flags_logic(sf);
                        e.setreg(sf, rd)
                    } else {
                        e.setregs(sf, rd)
                    }
                }
                5 => {
                    let opc = (i >> 29) & 3;
                    let hw = (i >> 21) & 3;
                    let imm16 = ((i >> 5) & 0xFFFF) as u64;
                    let sh = hw * 16;
                    if !sf && hw > 1 {
                        return bad();
                    }
                    match opc {
                        0 => {
                            let mut v = !(imm16 << sh);
                            if !sf {
                                v &= 0xFFFF_FFFF
                            }
                            e.i64c(v as i64);
                            e.setx(rd)
                        }
                        2 => {
                            e.i64c((imm16 << sh) as i64);
                            e.setx(rd)
                        }
                        3 => {
                            let mut m = !(0xFFFFu64 << sh);
                            if !sf {
                                m &= 0xFFFF_FFFF
                            }
                            e.x(rd);
                            e.i64c(m as i64);
                            e.op(op::I64_AND);
                            e.i64c((imm16 << sh) as i64);
                            e.op(op::I64_OR);
                            e.setx(rd)
                        }
                        _ => return bad(),
                    }
                }
                6 => {
                    let opc = (i >> 29) & 3;
                    let n = (i >> 22) & 1;
                    let r = (i >> 16) & 63;
                    let s = (i >> 10) & 63;
                    let size = if sf { 64 } else { 32 };
                    if (n == 1) != sf || r >= size || s >= size {
                        return bad();
                    }
                    match opc {
                        2 => {
                            e.reg(sf, rn);
                            if s >= r {
                                if r != 0 {
                                    e.kc(sf, r as u64);
                                    e.ar(sf, op::I32_SHR_U)
                                }
                                if s - r + 1 < size {
                                    e.kc(sf, ones(s - r + 1));
                                    e.ar(sf, op::I32_AND)
                                }
                            } else {
                                e.kc(sf, ones(s + 1));
                                e.ar(sf, op::I32_AND);
                                e.kc(sf, (size - r) as u64);
                                e.ar(sf, op::I32_SHL)
                            }
                            e.setreg(sf, rd);
                        }
                        0 => {
                            e.reg(sf, rn);
                            e.kc(sf, (size - 1 - s) as u64);
                            e.ar(sf, op::I32_SHL);
                            let a = if s >= r { size - 1 - s + r } else { r - s - 1 };
                            e.kc(sf, a as u64);
                            e.ar(sf, op::I32_SHR_S);
                            e.setreg(sf, rd);
                        }
                        1 => {
                            if s >= r {
                                let m = ones(s - r + 1);
                                e.reg(sf, rd);
                                e.kc(sf, !m);
                                e.ar(sf, op::I32_AND);
                                e.reg(sf, rn);
                                e.kc(sf, r as u64);
                                e.ar(sf, op::I32_SHR_U);
                                e.kc(sf, m);
                                e.ar(sf, op::I32_AND);
                                e.ar(sf, op::I32_OR);
                            } else {
                                let lsb = size - r;
                                let m = ones(s + 1) << lsb;
                                e.reg(sf, rd);
                                e.kc(sf, !m);
                                e.ar(sf, op::I32_AND);
                                e.reg(sf, rn);
                                e.kc(sf, lsb as u64);
                                e.ar(sf, op::I32_SHL);
                                e.kc(sf, m);
                                e.ar(sf, op::I32_AND);
                                e.ar(sf, op::I32_OR);
                            }
                            e.setreg(sf, rd);
                        }
                        _ => return bad(),
                    }
                }
                7 => {
                    let n = (i >> 22) & 1;
                    let lsb = (i >> 10) & 63;
                    let size = if sf { 64 } else { 32 };
                    if i & (1 << 21) != 0 || (i >> 29) & 3 != 0 || (n == 1) != sf || lsb >= size {
                        return bad();
                    }
                    if lsb == 0 {
                        e.reg(sf, rm)
                    } else if rn == rm {
                        e.reg(sf, rm);
                        e.kc(sf, lsb as u64);
                        e.ar(sf, op::I32_ROTR)
                    } else {
                        e.reg(sf, rn);
                        e.kc(sf, (size - lsb) as u64);
                        e.ar(sf, op::I32_SHL);
                        e.reg(sf, rm);
                        e.kc(sf, lsb as u64);
                        e.ar(sf, op::I32_SHR_U);
                        e.ar(sf, op::I32_OR)
                    }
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
                if sf {
                    e.x(rd);
                    e.op(op::I64_EQZ);
                    if (i >> 24) & 1 == 1 {
                        e.op(op::I32_EQZ)
                    }
                } else {
                    e.w(rd);
                    if (i >> 24) & 1 == 0 {
                        e.op(op::I32_EQZ)
                    }
                }
                return Ok(Ctl::Cond(t19));
            }
            if i & 0x7E00_0000 == 0x3600_0000 {
                let bit = ((i >> 31) << 5) | ((i >> 19) & 31);
                let t = (pc as i64).wrapping_add(sext((i >> 5) & 0x3FFF, 14) << 2) as u64;
                e.x(rd);
                e.i64c(bit as i64);
                e.op(op::I64_SHR_U);
                e.op(op::I32_WRAP_I64);
                e.i32c(1);
                e.op(op::I32_AND);
                if (i >> 24) & 1 == 0 {
                    e.op(op::I32_EQZ)
                }
                return Ok(Ctl::Cond(t));
            }
            if i & 0xFF00_0010 == 0x5400_0000 {
                e.cond(i & 15);
                return Ok(Ctl::Cond(t19));
            }
            if i & 0xFFE0_001F == 0xD400_0001 {
                return Ok(Ctl::Svc);
            }
            if i & 0xFFE0_001F == 0xD420_0000 {
                return Ok(Ctl::Trap);
            }
            if i & 0xFFFF_F01F == 0xD503_201F || i & 0xFFFF_F01F == 0xD503_301F {
                return Ok(Ctl::Next);
            }
            if i & 0xFFF0_0000 == 0xD530_0000 {
                match (i >> 5) & 0x7FFF {
                    0x5E82 => e.gget(G_TPIDR),
                    0x5A20 => e.gget(G_FPCR),
                    0x5A21 => e.gget(G_FPSR),
                    0x5807 => e.i64c(0x10),
                    0x5801 => e.i64c(0x8444_C004),
                    0x4000 => e.i64c(0x610F_0000),
                    0x5A10 => {
                        e.getflag(R_N);
                        e.i32c(31);
                        e.op(op::I32_SHL);
                        e.getflag(R_Z);
                        e.i32c(30);
                        e.op(op::I32_SHL);
                        e.op(op::I32_OR);
                        e.getflag(R_C);
                        e.i32c(29);
                        e.op(op::I32_SHL);
                        e.op(op::I32_OR);
                        e.getflag(R_V);
                        e.i32c(28);
                        e.op(op::I32_SHL);
                        e.op(op::I32_OR);
                        e.op(op::I64_EXTEND_I32_U)
                    }
                    _ => return bad(),
                }
                e.setx(rd);
                return Ok(Ctl::Next);
            }
            if i & 0xFFFF_FFE0 == 0xD51B_4200 {
                // MSR NZCV, Xt
                e.fsrc = FSrc::None;
                for (j, f) in [R_N, R_Z, R_C, R_V].into_iter().enumerate() {
                    e.w(rd);
                    e.i32c(31 - j as i32);
                    e.op(op::I32_SHR_U);
                    e.i32c(1);
                    e.op(op::I32_AND);
                    e.setflag(f);
                }
                return Ok(Ctl::Next);
            }
            if i & 0xFFF0_0000 == 0xD510_0000 {
                e.x(rd);
                match (i >> 5) & 0x7FFF {
                    0x5E82 => e.gset(G_TPIDR),
                    0x5A20 => e.gset(G_FPCR),
                    0x5A21 => e.gset(G_FPSR),
                    _ => return bad(),
                }
                return Ok(Ctl::Next);
            }
            if i & 0xFFFF_FC1F == 0xD61F_0000 {
                return Ok(Ctl::JumpReg(rn as u8));
            }
            if i & 0xFFFF_FC1F == 0xD63F_0000 {
                return Ok(Ctl::CallReg(rn as u8));
            }
            if i & 0xFFFF_FC1F == 0xD65F_0000 {
                return Ok(Ctl::Ret(rn as u8));
            }
            bad()
        }
        4 | 6 | 12 | 14 => {
            loadstore(e, pc, i)?;
            Ok(Ctl::Next)
        }
        5 | 13 => {
            dpreg(e, i)?;
            Ok(Ctl::Next)
        }
        7 | 15 => {
            fpsimd(e, i)?;
            Ok(Ctl::Next)
        }
        _ => bad(),
    }
}

fn loadstore(e: &mut Em, pc: u64, i: u32) -> Result<(), String> {
    let rt = (i & 31) as usize;
    let rn = ((i >> 5) & 31) as usize;
    let size = (i >> 30) & 3;
    let v = (i >> 26) & 1 == 1;
    let bad = || Err(format!("unsupported {:08x}", i));
    let ta = e.tmp(I32);
    if i & 0x3F00_0000 == 0x0800_0000 {
        let o2 = (i >> 23) & 1;
        let l = (i >> 22) & 1;
        let o1 = (i >> 21) & 1;
        let rs = ((i >> 16) & 31) as usize;
        e.xs(rn);
        e.op(op::I32_WRAP_I64);
        e.lset(ta);
        if o1 == 0 {
            if l == 1 {
                e.lget(ta);
                e.load_x(size, false, true);
                e.setx(rt)
            } else {
                e.lget(ta);
                e.x(rt);
                e.store_x(size);
                if o2 == 0 {
                    e.i64c(0);
                    e.setx(rs)
                }
            }
        } else if o2 == 0 && size >= 2 {
            // LDXP/STXP and acquire/release forms use the same single-thread
            // model as LDXR/STXR. Capture the address before writing either Rt.
            for (k, reg) in [rt, ((i >> 10) & 31) as usize].into_iter().enumerate() {
                e.lget(ta);
                if k != 0 {
                    e.i32c(1 << size);
                    e.op(op::I32_ADD)
                }
                if l == 1 {
                    e.load_x(size, false, true);
                    e.setx(reg)
                } else {
                    e.x(reg);
                    e.store_x(size)
                }
            }
            if l == 0 {
                e.i64c(0);
                e.setx(rs)
            }
        } else if o2 == 1 && (i >> 10) & 31 == 31 {
            // CAS family
            let told = e.tmp(I64);
            e.lget(ta);
            e.load_x(size, false, true);
            e.lset(told);
            e.lget(told);
            e.x(rs);
            if size < 3 {
                e.i64c(ones(8 << size) as i64);
                e.op(op::I64_AND)
            }
            e.op(op::I64_EQ);
            e.if_();
            e.lget(ta);
            e.x(rt);
            e.store_x(size);
            e.end();
            e.lget(told);
            e.setx(rs);
        } else {
            return bad();
        }
        return Ok(());
    }
    if i & 0x3B00_0000 == 0x1800_0000 {
        let a = (pc as i64).wrapping_add(sext((i >> 5) & 0x7FFFF, 19) << 2);
        e.addr32(a);
        e.lset(ta);
        if v {
            if size > 2 {
                return bad();
            }
            e.load_v(size + 2, ta, 0, rt);
        } else {
            match size {
                0 => {
                    e.lget(ta);
                    e.load_x(2, false, true);
                    e.setx(rt)
                }
                1 => {
                    e.lget(ta);
                    e.load_x(3, false, true);
                    e.setx(rt)
                }
                2 => {
                    e.lget(ta);
                    e.load_x(2, true, true);
                    e.setx(rt)
                }
                _ => {}
            }
        }
        return Ok(());
    }
    if i & 0x3A00_0000 == 0x2800_0000 {
        let ty = (i >> 23) & 3;
        let l = (i >> 22) & 1 == 1;
        let rt2 = ((i >> 10) & 31) as usize;
        let scale = if v { 2 + size } else { 2 + (size >> 1) };
        if size == 3 || (!v && size == 1 && (!l || ty == 0)) {
            return bad();
        }
        let off = sext((i >> 15) & 0x7F, 7) << scale;
        let tn = e.tmp(I64);
        e.xs(rn);
        if ty != 1 && off != 0 {
            e.i64c(off);
            e.op(op::I64_ADD)
        }
        if ty == 1 || ty == 3 {
            e.ltee(tn)
        }
        e.op(op::I32_WRAP_I64);
        e.lset(ta);
        let step = 1i32 << scale;
        if v {
            if l {
                e.load_v(scale, ta, 0, rt);
                e.load_v(scale, ta, step, rt2)
            } else {
                e.store_v(scale, ta, 0, rt);
                e.store_v(scale, ta, step, rt2)
            }
        } else if l {
            let signed = size == 1;
            e.lget(ta);
            e.load_x(scale, signed, true);
            e.setx(rt);
            e.lget(ta);
            e.i32c(step);
            e.op(op::I32_ADD);
            e.load_x(scale, signed, true);
            e.setx(rt2);
        } else {
            e.lget(ta);
            e.x(rt);
            e.store_x(scale);
            e.lget(ta);
            e.i32c(step);
            e.op(op::I32_ADD);
            e.x(rt2);
            e.store_x(scale);
        }
        if ty == 1 {
            e.lget(tn);
            e.i64c(off);
            e.op(op::I64_ADD);
            e.setxs(rn)
        } else if ty == 3 {
            e.lget(tn);
            e.setxs(rn)
        }
        return Ok(());
    }
    if i & 0x3A00_0000 == 0x3800_0000 {
        let opc = (i >> 22) & 3;
        let scale = if v {
            if opc & 2 != 0 {
                if size != 0 {
                    return bad();
                }
                4
            } else {
                size
            }
        } else {
            size
        };
        let tn = e.tmp(I64);
        let mut wb = 0; // 1 post 3 pre
        let mut off: i64 = 0;
        if (i >> 24) & 1 == 1 {
            off = (((i >> 10) & 0xFFF) as i64) << scale;
            e.xs(rn);
            if off != 0 {
                e.i64c(off);
                e.op(op::I64_ADD)
            }
        } else if (i >> 21) & 1 == 0 {
            off = sext((i >> 12) & 0x1FF, 9);
            match (i >> 10) & 3 {
                0 => {}
                2 if !v => {}
                /* LDTR/STTR */ 1 => wb = 1,
                3 => wb = 3,
                _ => return bad(),
            }
            e.xs(rn);
            if wb != 1 && off != 0 {
                e.i64c(off);
                e.op(op::I64_ADD)
            }
        } else if (i >> 10) & 3 == 2 {
            let option = (i >> 13) & 7;
            let s = (i >> 12) & 1;
            let rm = ((i >> 16) & 31) as usize;
            if option & 2 == 0 {
                return bad();
            }
            e.xs(rn);
            e.extended(true, rm, option, if s == 1 { scale } else { 0 });
            e.op(op::I64_ADD);
        } else if (i >> 10) & 3 == 0 && !v {
            // LSE atomic memory operations
            let rs = ((i >> 16) & 31) as usize;
            let o3 = (i >> 15) & 1;
            let aop = (i >> 12) & 7;
            let told = e.tmp(I64);
            e.xs(rn);
            e.op(op::I32_WRAP_I64);
            e.lset(ta);
            e.lget(ta);
            e.load_x(size, false, true);
            e.lset(told);
            e.lget(ta);
            if o3 == 1 {
                if aop != 0 {
                    return bad();
                }
                e.x(rs)
            } else {
                match aop {
                    0 => {
                        e.lget(told);
                        e.x(rs);
                        e.op(op::I64_ADD)
                    }
                    1 => {
                        e.lget(told);
                        e.x(rs);
                        e.i64c(-1);
                        e.op(op::I64_XOR);
                        e.op(op::I64_AND)
                    }
                    2 => {
                        e.lget(told);
                        e.x(rs);
                        e.op(op::I64_XOR)
                    }
                    3 => {
                        e.lget(told);
                        e.x(rs);
                        e.op(op::I64_OR)
                    }
                    _ => return bad(),
                }
            }
            e.store_x(size);
            e.lget(told);
            e.setx(rt);
            return Ok(());
        } else {
            return bad();
        }
        if wb != 0 {
            e.ltee(tn)
        }
        e.op(op::I32_WRAP_I64);
        if v {
            e.lset(ta);
            if opc & 1 == 1 {
                e.load_v(scale, ta, 0, rt)
            } else {
                e.store_v(scale, ta, 0, rt)
            }
        } else {
            // one access: the address stays on the operand stack
            match opc {
                0 => {
                    e.x(rt);
                    e.store_x(size)
                }
                1 => {
                    e.load_x(size, false, true);
                    e.setx(rt)
                }
                2 => {
                    if size == 3 {
                        e.drop_() /* prfm */
                    } else {
                        e.load_x(size, true, true);
                        e.setx(rt)
                    }
                }
                _ => {
                    if size >= 2 {
                        return bad();
                    }
                    e.load_x(size, true, false);
                    e.setx(rt)
                }
            }
        }
        if wb == 1 {
            e.lget(tn);
            e.i64c(off);
            e.op(op::I64_ADD);
            e.setxs(rn)
        } else if wb == 3 {
            e.lget(tn);
            e.setxs(rn)
        }
        return Ok(());
    }
    if i & 0xBF00_0000 == 0x0D00_0000 || i & 0xBF00_0000 == 0x0C00_0000 {
        return simd_ldst(e, i);
    }
    bad()
}

fn simd_ldst(e: &mut Em, i: u32) -> Result<(), String> {
    let rt = (i & 31) as usize;
    let rn = ((i >> 5) & 31) as usize;
    let rm = ((i >> 16) & 31) as usize;
    let q = (i >> 30) & 1 == 1;
    let l = (i >> 22) & 1 == 1;
    let post = (i >> 23) & 1 == 1;
    let size = (i >> 10) & 3;
    let bad = || Err(format!("unsupported simd ld/st {:08x}", i));
    let ta = e.tmp(I32);
    e.xs(rn);
    e.op(op::I32_WRAP_I64);
    e.lset(ta);
    let nbytes: i64;
    // per-lane helpers (round 6): element load into a v128 lane / element store from a lane
    let lane_ld = [op::I32_LOAD8_U, op::I32_LOAD16_U, op::I32_LOAD, op::I64_LOAD];
    let lane_st = [op::I32_STORE8, op::I32_STORE16, op::I32_STORE, op::I64_STORE];
    if (i >> 24) & 1 == 0 {
        // multiple structures. opcode: 0111/1010/0110/0010 = LD1/ST1 with 1-4 regs; 1000 LD2, 0100 LD3, 0000 LD4
        let opcode = (i >> 12) & 0xF;
        let (nregs, interleave) = match opcode {
            7 => (1, 1),
            10 => (2, 1),
            6 => (3, 1),
            2 => (4, 1),
            8 => (2, 2),
            4 => (3, 3),
            0 => (4, 4),
            _ => return bad(),
        };
        let rbytes: i64 = if q { 16 } else { 8 };
        nbytes = rbytes * nregs as i64;
        if interleave == 1 {
            for r in 0..nregs {
                let reg = (rt + r) % 32;
                let off = (r as i64 * rbytes) as i32;
                if l {
                    e.load_v(if q { 4 } else { 3 }, ta, off, reg)
                } else {
                    e.store_v(if q { 4 } else { 3 }, ta, off, reg)
                }
            }
        } else if l && nregs == 2 && e.ld2_shuffle {
            // LD2 fast path: one or two v128 loads and one i8x16.shuffle per register (sqlite's balance() runs this ~3M times per 300k inserts)
            if !q && size == 3 {
                return bad();
            }
            let es = 1u32 << size;
            let nb = rbytes as u32;
            let a = e.tmp(V128);
            let b = e.tmp(V128);
            e.lget(ta);
            e.simd(simd::V128_LOAD);
            e.op(0);
            e.op(0);
            e.lset(a);
            if q {
                e.lget(ta);
                e.i32c(16);
                e.op(op::I32_ADD);
                e.simd(simd::V128_LOAD);
                e.op(0);
                e.op(0);
                e.lset(b)
            }
            for r in 0..2u32 {
                e.lget(a);
                e.lget(if q { b } else { a });
                e.simd(simd::I8X16_SHUFFLE);
                for j in 0..16u32 {
                    if j < nb {
                        let k = j / es;
                        e.op(((k * 2 + r) * es + j % es) as u8)
                    } else {
                        e.op(0)
                    }
                }
                e.setvq(q, (rt + r as usize) % 32);
            }
        } else {
            // LDn/STn: element k of register r lives at (k*n + r) * esize
            if !q && size == 3 {
                return bad();
            }
            let es = 1i32 << size;
            let nel = (rbytes as i32) / es;
            for r in 0..nregs {
                let reg = (rt + r) % 32;
                if l {
                    e.i64c(0);
                    e.simd(simd::I64X2_SPLAT);
                    for k in 0..nel {
                        e.lget(ta);
                        e.i32c((k * nregs as i32 + r as i32) * es);
                        e.op(op::I32_ADD);
                        e.mem(lane_ld[size as usize]);
                        e.simd(simd::REPLACE_LANE[size as usize]);
                        e.op(k as u8)
                    }
                    e.setvq(q, reg);
                } else {
                    let t = e.tmp(V128);
                    e.v(reg);
                    e.lset(t);
                    for k in 0..nel {
                        e.lget(ta);
                        e.i32c((k * nregs as i32 + r as i32) * es);
                        e.op(op::I32_ADD);
                        e.lget(t);
                        e.simd(simd::EXTRACT_LANE_U[size as usize]);
                        e.op(k as u8);
                        e.mem(lane_st[size as usize])
                    }
                }
            }
        }
    } else {
        let opcode = (i >> 13) & 7;
        let s = (i >> 12) & 1;
        let r = (i >> 21) & 1;
        if opcode >= 6 {
            // LD1R through LD4R: one element per consecutive register.
            if !l || s != 0 || (!post && rm != 0) {
                return bad();
            }
            let count = 1 + r + 2 * (opcode & 1);
            nbytes = (count as i64) << size;
            for k in 0..count {
                e.lget(ta);
                if k != 0 {
                    e.i32c((k << size) as i32);
                    e.op(op::I32_ADD)
                }
                e.mem(lane_ld[size as usize]);
                e.simd(simd::I8X16_SPLAT + size);
                e.setvq(q, (rt + k as usize) & 31);
            }
        } else {
            // Single lane, one to four consecutive registers.
            let count = 1 + r + 2 * (opcode & 1);
            let qi = q as u32;
            let (scale, idx) = match opcode >> 1 {
                0 => (0u32, (qi << 3) | (s << 2) | size),
                1 => {
                    if size & 1 != 0 {
                        return bad();
                    }
                    (1, (qi << 2) | (s << 1) | (size >> 1))
                }
                _ => {
                    if size == 0 {
                        (2, (qi << 1) | s)
                    } else if size == 1 && s == 0 {
                        (3, qi)
                    } else {
                        return bad();
                    }
                }
            };
            nbytes = (count as i64) << scale;
            for k in 0..count {
                let reg = (rt + k as usize) & 31;
                if l {
                    e.v(reg)
                }
                e.lget(ta);
                if k != 0 {
                    e.i32c((k << scale) as i32);
                    e.op(op::I32_ADD)
                }
                if l {
                    e.mem(lane_ld[scale as usize]);
                    e.simd(simd::REPLACE_LANE[scale as usize]);
                    e.op(idx as u8);
                    e.setv(reg)
                } else {
                    e.v(reg);
                    e.simd(simd::EXTRACT_LANE_U[scale as usize]);
                    e.op(idx as u8);
                    e.mem(lane_st[scale as usize])
                }
            }
        }
    }
    if post {
        e.xs(rn);
        if rm == 31 {
            e.i64c(nbytes)
        } else {
            e.x(rm)
        }
        e.op(op::I64_ADD);
        e.setxs(rn)
    }
    Ok(())
}

fn dpreg(e: &mut Em, i: u32) -> Result<(), String> {
    let rd = (i & 31) as usize;
    let rn = ((i >> 5) & 31) as usize;
    let rm = ((i >> 16) & 31) as usize;
    let ra = ((i >> 10) & 31) as usize;
    let sf = (i >> 31) & 1 == 1;
    let bad = || Err(format!("unsupported {:08x}", i));
    if (i >> 28) & 1 == 0 {
        let imm6 = (i >> 10) & 63;
        let sh = (i >> 22) & 3;
        if (i >> 24) & 1 == 0 {
            let opc = (i >> 29) & 3;
            let n = (i >> 21) & 1;
            if !sf && imm6 >= 32 {
                return bad();
            }
            if opc == 1 && rn == 31 && n == 0 {
                e.shifted(sf, rm, sh, imm6);
                e.setreg(sf, rd);
                return Ok(());
            }
            e.reg(sf, rn);
            e.shifted(sf, rm, sh, imm6);
            if n == 1 {
                e.kc(sf, !0);
                e.ar(sf, op::I32_XOR)
            }
            e.ar(sf, [op::I32_AND, op::I32_OR, op::I32_XOR, op::I32_AND][opc as usize]);
            if opc == 3 {
                e.flags_logic(sf)
            }
            e.setreg(sf, rd);
        } else {
            let sub = (i >> 30) & 1 == 1;
            let s = (i >> 29) & 1 == 1;
            if (i >> 21) & 1 == 0 {
                if sh == 3 || !sf && imm6 >= 32 {
                    return bad();
                }
                e.reg(sf, rn);
                e.shifted(sf, rm, sh, imm6);
                e.addsub(sf, sub, s, rd, false);
            } else {
                if sh != 0 || imm6 & 7 > 4 {
                    return bad();
                }
                e.regs(sf, rn);
                e.extended(sf, rm, (i >> 13) & 7, (i >> 10) & 7);
                e.addsub(sf, sub, s, rd, !s);
            }
        }
        return Ok(());
    }
    let t = if sf { I64 } else { I32 };
    match (i >> 21) & 0xF {
        0 => {
            if (i >> 10) & 63 != 0 {
                return bad();
            }
            let sub = (i >> 30) & 1 == 1;
            let s = (i >> 29) & 1 == 1;
            if !s {
                e.reg(sf, rn);
                e.reg(sf, rm);
                if sub {
                    e.kc(sf, !0);
                    e.ar(sf, op::I32_XOR)
                }
                e.ar(sf, op::I32_ADD);
                e.getflag(R_C);
                if sf {
                    e.op(op::I64_EXTEND_I32_U)
                }
                e.ar(sf, op::I32_ADD);
                e.setreg(sf, rd);
            } else {
                let ta = e.tmp(I64);
                let tb = e.tmp(I64);
                let ts = e.tmp(I64);
                let tr = e.tmp(I64);
                let tc = e.tmp(I32);
                e.getflag(R_C);
                e.lset(tc);
                if sf {
                    e.x(rn);
                    e.lset(ta);
                    e.x(rm);
                    if sub {
                        e.i64c(-1);
                        e.op(op::I64_XOR)
                    }
                    e.lset(tb);
                    e.lget(ta);
                    e.lget(tb);
                    e.op(op::I64_ADD);
                    e.ltee(ts);
                    e.lget(tc);
                    e.op(op::I64_EXTEND_I32_U);
                    e.op(op::I64_ADD);
                    e.lset(tr);
                    e.lget(ts);
                    e.lget(ta);
                    e.op(op::I64_LT_U);
                    e.lget(tr);
                    e.lget(ts);
                    e.op(op::I64_LT_U);
                    e.op(op::I32_OR);
                    e.setflag(R_C);
                    e.lget(ta);
                    e.lget(tr);
                    e.op(op::I64_XOR);
                    e.lget(tb);
                    e.lget(tr);
                    e.op(op::I64_XOR);
                    e.op(op::I64_AND);
                    e.i64c(0);
                    e.op(op::I64_LT_S);
                    e.setflag(R_V);
                    e.lget(tr);
                    e.i64c(0);
                    e.op(op::I64_LT_S);
                    e.setflag(R_N);
                    e.lget(tr);
                    e.op(op::I64_EQZ);
                    e.setflag(R_Z);
                    e.lget(tr);
                    e.setx(rd);
                } else {
                    e.x(rn);
                    e.i64c(0xFFFF_FFFF);
                    e.op(op::I64_AND);
                    e.lset(ta);
                    e.x(rm);
                    if sub {
                        e.i64c(-1);
                        e.op(op::I64_XOR)
                    }
                    e.i64c(0xFFFF_FFFF);
                    e.op(op::I64_AND);
                    e.lset(tb);
                    e.lget(ta);
                    e.lget(tb);
                    e.op(op::I64_ADD);
                    e.lget(tc);
                    e.op(op::I64_EXTEND_I32_U);
                    e.op(op::I64_ADD);
                    e.lset(ts);
                    e.lget(ts);
                    e.i64c(32);
                    e.op(op::I64_SHR_U);
                    e.op(op::I32_WRAP_I64);
                    e.setflag(R_C);
                    e.lget(ts);
                    e.i64c(0xFFFF_FFFF);
                    e.op(op::I64_AND);
                    e.lset(tr);
                    e.lget(ta);
                    e.lget(tr);
                    e.op(op::I64_XOR);
                    e.lget(tb);
                    e.lget(tr);
                    e.op(op::I64_XOR);
                    e.op(op::I64_AND);
                    e.i64c(0x8000_0000);
                    e.op(op::I64_AND);
                    e.op(op::I64_EQZ);
                    e.op(op::I32_EQZ);
                    e.setflag(R_V);
                    e.lget(tr);
                    e.i64c(31);
                    e.op(op::I64_SHR_U);
                    e.op(op::I32_WRAP_I64);
                    e.setflag(R_N);
                    e.lget(tr);
                    e.op(op::I64_EQZ);
                    e.setflag(R_Z);
                    e.lget(tr);
                    e.setx(rd);
                }
                e.fsrc = FSrc::None;
            }
        }
        2 => {
            if (i >> 29) & 1 == 0 || (i >> 10) & 1 != 0 || (i >> 4) & 1 != 0 {
                return bad();
            }
            let sub = (i >> 30) & 1 == 1;
            let c = (i >> 12) & 15;
            let nzcv = i & 15;
            let tc = e.tmp(I32);
            let ta = e.tmp(t);
            let tb = e.tmp(t);
            let tr = e.tmp(t);
            e.cond(c);
            e.lset(tc);
            e.reg(sf, rn);
            e.lset(ta);
            if (i >> 11) & 1 == 1 {
                e.kc(sf, rm as u64)
            } else {
                e.reg(sf, rm)
            }
            e.lset(tb);
            e.lget(ta);
            e.lget(tb);
            e.ar(sf, if sub { op::I32_SUB } else { op::I32_ADD });
            e.lset(tr);
            // N
            e.lget(tr);
            e.kc(sf, 0);
            e.cmp(sf, op::I32_LT_S);
            e.i32c(((nzcv >> 3) & 1) as i32);
            e.lget(tc);
            e.select();
            e.setflag(R_N);
            e.lget(tr);
            e.cmp(sf, op::I32_EQZ);
            e.i32c(((nzcv >> 2) & 1) as i32);
            e.lget(tc);
            e.select();
            e.setflag(R_Z);
            if sub {
                e.lget(ta);
                e.lget(tb);
                e.cmp(sf, op::I32_GE_U)
            } else {
                e.lget(tr);
                e.lget(ta);
                e.cmp(sf, op::I32_LT_U)
            }
            e.i32c(((nzcv >> 1) & 1) as i32);
            e.lget(tc);
            e.select();
            e.setflag(R_C);
            if sub {
                e.lget(ta);
                e.lget(tb);
                e.ar(sf, op::I32_XOR);
                e.lget(ta);
                e.lget(tr);
                e.ar(sf, op::I32_XOR);
                e.ar(sf, op::I32_AND)
            } else {
                e.lget(ta);
                e.lget(tr);
                e.ar(sf, op::I32_XOR);
                e.lget(tb);
                e.lget(tr);
                e.ar(sf, op::I32_XOR);
                e.ar(sf, op::I32_AND)
            }
            e.kc(sf, 0);
            e.cmp(sf, op::I32_LT_S);
            e.i32c((nzcv & 1) as i32);
            e.lget(tc);
            e.select();
            e.setflag(R_V);
            e.fsrc = FSrc::None;
        }
        4 => {
            let op = (i >> 30) & 1;
            let op2 = (i >> 10) & 3;
            let c = (i >> 12) & 15;
            if (i >> 29) & 1 == 1 || op2 > 1 {
                return bad();
            }
            if rn == 31 && rm == 31 && (op2 == 1) != (op == 1) && c < 14 {
                // cset / csetm (AL and NV always select rn: the result is 0, handled by the general path)
                if op == 1 {
                    e.kc(sf, 0)
                }
                e.cond(c ^ 1);
                if sf {
                    e.op(op::I64_EXTEND_I32_U)
                }
                if op == 1 {
                    e.ar(sf, op::I32_SUB)
                }
                e.setreg(sf, rd);
                return Ok(());
            }
            e.reg(sf, rn);
            match (op, op2) {
                (0, 0) => e.reg(sf, rm),
                (0, 1) => {
                    e.reg(sf, rm);
                    e.kc(sf, 1);
                    e.ar(sf, op::I32_ADD)
                }
                (1, 0) => {
                    e.reg(sf, rm);
                    e.kc(sf, !0);
                    e.ar(sf, op::I32_XOR)
                }
                _ => {
                    e.kc(sf, 0);
                    e.reg(sf, rm);
                    e.ar(sf, op::I32_SUB)
                }
            }
            e.cond(c);
            e.select();
            e.setreg(sf, rd);
        }
        6 => {
            if i & (1 << 29) != 0 {
                return bad();
            }
            let opcode = (i >> 10) & 63;
            if (i >> 30) & 1 == 0 {
                match opcode {
                    2 | 3 => {
                        let ta = e.tmp(t);
                        let tb = e.tmp(t);
                        e.reg(sf, rn);
                        e.lset(ta);
                        e.reg(sf, rm);
                        e.lset(tb);
                        e.lget(tb);
                        e.cmp(sf, op::I32_EQZ);
                        e.if_ty(t);
                        e.kc(sf, 0);
                        e.else_();
                        if opcode == 3 {
                            e.lget(tb);
                            e.kc(sf, !0);
                            e.cmp(sf, op::I32_EQ);
                            e.if_ty(t);
                            e.kc(sf, 0);
                            e.lget(ta);
                            e.ar(sf, op::I32_SUB);
                            e.else_();
                            e.lget(ta);
                            e.lget(tb);
                            e.ar(sf, op::I32_DIV_S);
                            e.end();
                        } else {
                            e.lget(ta);
                            e.lget(tb);
                            e.ar(sf, op::I32_DIV_U)
                        }
                        e.end();
                        e.setreg(sf, rd);
                    }
                    8..=11 => {
                        e.reg(sf, rn);
                        e.reg(sf, rm);
                        e.ar(sf, [op::I32_SHL, op::I32_SHR_U, op::I32_SHR_S, op::I32_ROTR][(opcode - 8) as usize]);
                        e.setreg(sf, rd)
                    }
                    _ => return bad(),
                }
            } else {
                if rm != 0 || (!sf && opcode == 3) {
                    return bad();
                }
                let tx = e.tmp(I64);
                let swap = |e: &mut Em, m: u64, s: i64| {
                    e.lget(tx);
                    e.i64c(m as i64);
                    e.op(op::I64_AND);
                    e.i64c(s);
                    e.op(op::I64_SHL);
                    e.lget(tx);
                    e.i64c(s);
                    e.op(op::I64_SHR_U);
                    e.i64c(m as i64);
                    e.op(op::I64_AND);
                    e.op(op::I64_OR);
                    e.lset(tx);
                };
                match opcode {
                    0..=3 => {
                        e.x(rn);
                        e.lset(tx);
                        if opcode == 0 {
                            swap(e, 0x5555_5555_5555_5555, 1);
                            swap(e, 0x3333_3333_3333_3333, 2);
                            swap(e, 0x0F0F_0F0F_0F0F_0F0F, 4);
                        }
                        swap(e, 0x00FF_00FF_00FF_00FF, 8);
                        let full = opcode == 0 || opcode == 3 || (opcode == 2 && !sf);
                        if opcode == 2 && sf || full {
                            swap(e, 0x0000_FFFF_0000_FFFF, 16)
                        }
                        // 64-bit rbit/rev: the halves are reversed too (rotate by 32). 32-bit: after the 8 and 16 swaps the low word is reversed
                        e.lget(tx);
                        if sf && (opcode == 0 || opcode == 3) {
                            e.i64c(32);
                            e.op(op::I64_ROTL)
                        }
                        if !sf {
                            e.i64c(0xFFFF_FFFF);
                            e.op(op::I64_AND)
                        }
                        e.setx(rd);
                    }
                    4 => {
                        e.reg(sf, rn);
                        e.ar(sf, op::I32_CLZ);
                        e.setreg(sf, rd)
                    }
                    5 => {
                        e.reg(sf, rn);
                        e.reg(sf, rn);
                        e.kc(sf, 1);
                        e.ar(sf, op::I32_SHR_S);
                        e.ar(sf, op::I32_XOR);
                        e.ar(sf, op::I32_CLZ);
                        e.kc(sf, 1);
                        e.ar(sf, op::I32_SUB);
                        e.setreg(sf, rd)
                    }
                    _ => return bad(),
                }
            }
        }
        8..=15 => {
            if (i >> 29) & 3 != 0 {
                return bad();
            }
            let op31 = (i >> 21) & 7;
            let o0 = (i >> 15) & 1;
            match op31 {
                0 => {
                    e.reg(sf, ra);
                    e.reg(sf, rn);
                    e.reg(sf, rm);
                    e.ar(sf, op::I32_MUL);
                    e.ar(sf, if o0 == 1 { op::I32_SUB } else { op::I32_ADD });
                    e.setreg(sf, rd)
                }
                1 => {
                    e.x(ra);
                    e.x(rn);
                    e.op(op::I64_EXTEND32_S);
                    e.x(rm);
                    e.op(op::I64_EXTEND32_S);
                    e.op(op::I64_MUL);
                    e.op(if o0 == 1 { op::I64_SUB } else { op::I64_ADD });
                    e.setx(rd)
                }
                5 => {
                    e.x(ra);
                    e.x(rn);
                    e.i64c(0xFFFF_FFFF);
                    e.op(op::I64_AND);
                    e.x(rm);
                    e.i64c(0xFFFF_FFFF);
                    e.op(op::I64_AND);
                    e.op(op::I64_MUL);
                    e.op(if o0 == 1 { op::I64_SUB } else { op::I64_ADD });
                    e.setx(rd)
                }
                2 => {
                    e.x(rn);
                    e.x(rm);
                    e.call(F_SMULH);
                    e.setx(rd)
                }
                6 => {
                    e.x(rn);
                    e.x(rm);
                    e.call(F_UMULH);
                    e.setx(rd)
                }
                _ => return bad(),
            }
        }
        _ => return bad(),
    }
    Ok(())
}

fn fpsimd(e: &mut Em, i: u32) -> Result<(), String> {
    let rd = (i & 31) as usize;
    let rn = ((i >> 5) & 31) as usize;
    let rm = ((i >> 16) & 31) as usize;
    let ra = ((i >> 10) & 31) as usize;
    let sf = (i >> 31) & 1 == 1;
    let bad = || Err(format!("unsupported fp/simd {:08x}", i));
    let ft = (i >> 22) & 3;
    let dbl = ft == 1;
    if i & 0x5F00_0000 == 0x1F00_0000 {
        if ft > 1 || sf {
            return bad();
        }
        let o1 = (i >> 21) & 1;
        let o0 = (i >> 15) & 1;
        // n*m + a with variations, via relaxed fused multiply-add on lane 0
        let sp = |e: &mut Em, r: usize, neg: bool| {
            e.fp(dbl, r);
            if neg {
                e.fop(dbl, op::F32_NEG)
            }
            e.simd(if dbl { simd::F64X2_SPLAT } else { simd::F32X4_SPLAT })
        };
        // fmadd a+n*m ; fmsub a-n*m (relaxed nmadd) ; fnmadd (-a)+(-n)*m ; fnmsub (-a)+n*m. The operands are negated, not
        // the result, as in the architecture: a default NaN (inf*0) stays positive and the sign of an exact zero sum is right
        sp(e, rn, o1 == 1 && o0 == 0);
        sp(e, rm, false);
        sp(e, ra, o1 == 1);
        let relaxed = match (o1, o0) {
            (0, 1) => {
                if dbl {
                    simd::F64X2_RELAXED_NMADD
                } else {
                    simd::F32X4_RELAXED_NMADD
                }
            }
            _ => {
                if dbl {
                    simd::F64X2_RELAXED_MADD
                } else {
                    simd::F32X4_RELAXED_MADD
                }
            }
        };
        e.simd(relaxed);
        e.simd(if dbl { simd::F64X2_EXTRACT_LANE } else { simd::F32X4_EXTRACT_LANE });
        e.op(0);
        e.setfp(dbl, rd);
        return Ok(());
    }
    if i & 0x5F20_0000 == 0x1E00_0000 {
        // fixed-point <-> fp
        if (i >> 29) & 1 == 1 || ft > 1 {
            return bad();
        }
        let rmode = (i >> 19) & 3;
        let opcode = (i >> 16) & 7;
        let fbits = 64 - ((i >> 10) & 63);
        let scale = |e: &mut Em, up: bool| {
            let v = if up { 2f64.powi(fbits as i32) } else { 2f64.powi(-(fbits as i32)) };
            if dbl {
                e.f64c(v)
            } else {
                e.f32c(v as f32)
            }
            e.fop(dbl, op::F32_MUL)
        };
        match (rmode, opcode) {
            (0, 2) | (0, 3) => {
                e.reg(sf, rn);
                let base = if dbl { op::F64_CONVERT_I32_S } else { op::F32_CONVERT_I32_S };
                e.op(base + (if sf { 2 } else { 0 }) + (opcode - 2) as u8);
                scale(e, false);
                e.setfp(dbl, rd)
            }
            (3, 0) | (3, 1) => {
                e.fp(dbl, rn);
                scale(e, true);
                e.trunc_sat((if sf { 4 } else { 0 }) + (if dbl { 2 } else { 0 }) + (opcode & 1) as u8);
                e.setreg(sf, rd)
            }
            _ => return bad(),
        }
        return Ok(());
    }
    if i & 0x5F20_0000 == 0x1E20_0000 {
        if (i >> 29) & 1 == 1 {
            return bad();
        }
        if (i >> 10) & 63 == 0 {
            let rmode = (i >> 19) & 3;
            let opcode = (i >> 16) & 7;
            if ft == 2 && rmode == 1 && sf {
                // fmov x <-> v.d[1]
                if opcode == 6 {
                    e.rget(R_VHI + rn);
                    e.setx(rd)
                } else if opcode == 7 {
                    e.x(rn);
                    e.rset(R_VHI + rd)
                } else {
                    return bad();
                }
                return Ok(());
            }
            if ft > 1 {
                return bad();
            }
            match (rmode, opcode) {
                (0, 2) | (0, 3) => {
                    e.reg(sf, rn);
                    let base = if dbl { op::F64_CONVERT_I32_S } else { op::F32_CONVERT_I32_S };
                    e.op(base + (if sf { 2 } else { 0 }) + (opcode - 2) as u8);
                    e.setfp(dbl, rd)
                }
                (0, 6) => {
                    if dbl != sf {
                        return bad();
                    }
                    if sf {
                        e.dbits(rn);
                        e.setx(rd)
                    } else {
                        e.dbits(rn);
                        e.i64c(0xFFFF_FFFF);
                        e.op(op::I64_AND);
                        e.setx(rd)
                    }
                }
                (0, 7) => {
                    if dbl != sf {
                        return bad();
                    }
                    if sf {
                        e.x(rn)
                    } else {
                        e.x(rn);
                        e.i64c(0xFFFF_FFFF);
                        e.op(op::I64_AND)
                    }
                    e.setdbits(rd)
                }
                (_, 0) | (_, 1) | (0, 4) | (0, 5) => {
                    e.fp(dbl, rn);
                    if opcode >= 4 {
                        round_away(e, dbl)
                    } else {
                        match rmode {
                            0 => e.fop(dbl, op::F32_NEAREST),
                            1 => e.fop(dbl, op::F32_CEIL),
                            2 => e.fop(dbl, op::F32_FLOOR),
                            _ => {}
                        }
                    }
                    e.trunc_sat((if sf { 4 } else { 0 }) + (if dbl { 2 } else { 0 }) + (opcode & 1) as u8);
                    e.setreg(sf, rd);
                }
                _ => return bad(),
            }
            return Ok(());
        }
        if ft > 1 {
            return bad();
        }
        if (i >> 10) & 0x1F == 0x10 {
            let opcode = (i >> 15) & 63;
            match opcode {
                0 => {
                    e.fp(dbl, rn);
                    e.setfp(dbl, rd)
                }
                1 => {
                    e.fp(dbl, rn);
                    e.fop(dbl, op::F32_ABS);
                    e.setfp(dbl, rd)
                }
                2 => {
                    e.fp(dbl, rn);
                    e.fop(dbl, op::F32_NEG);
                    e.setfp(dbl, rd)
                }
                3 => {
                    e.fp(dbl, rn);
                    e.fop(dbl, op::F32_SQRT);
                    e.setfp(dbl, rd)
                }
                4 => {
                    if !dbl {
                        return bad();
                    }
                    e.d(rn);
                    e.op(op::F32_DEMOTE_F64);
                    e.setf(rd)
                }
                5 => {
                    if dbl {
                        return bad();
                    }
                    e.f(rn);
                    e.op(op::F64_PROMOTE_F32);
                    e.setd(rd)
                }
                8 | 14 | 15 => {
                    e.fp(dbl, rn);
                    e.fop(dbl, op::F32_NEAREST);
                    e.setfp(dbl, rd)
                }
                9 => {
                    e.fp(dbl, rn);
                    e.fop(dbl, op::F32_CEIL);
                    e.setfp(dbl, rd)
                }
                10 => {
                    e.fp(dbl, rn);
                    e.fop(dbl, op::F32_FLOOR);
                    e.setfp(dbl, rd)
                }
                11 => {
                    e.fp(dbl, rn);
                    e.fop(dbl, op::F32_TRUNC);
                    e.setfp(dbl, rd)
                }
                12 => {
                    e.fp(dbl, rn);
                    round_away(e, dbl);
                    e.setfp(dbl, rd)
                }
                _ => return bad(),
            }
            return Ok(());
        }
        if (i >> 10) & 0xF == 8 {
            if (i >> 14) & 3 != 0 || i & 7 != 0 {
                return bad();
            }
            let zero = (i >> 3) & 1 == 1;
            fcmp_core(e, dbl, rn, if zero { None } else { Some(rm) });
            return Ok(());
        }
        if (i >> 10) & 7 == 4 {
            if (i >> 5) & 31 != 0 {
                return bad();
            }
            let bits = Em::fimm((i >> 13) & 0xFF);
            if dbl {
                e.i64c(bits as i64);
                e.setdbits(rd)
            } else {
                let f = f64::from_bits(bits) as f32;
                e.i64c(f.to_bits() as i64);
                e.setdbits(rd)
            }
            return Ok(());
        }
        match (i >> 10) & 3 {
            1 => {
                let c = (i >> 12) & 15;
                let nzcv = i & 15;
                let tc = e.tmp(I32);
                let s = [e.tmp(I32), e.tmp(I32), e.tmp(I32), e.tmp(I32)];
                e.cond(c);
                e.lset(tc);
                let save_mat = e.mat;
                e.mat = true;
                fcmp_core(e, dbl, rn, Some(rm));
                e.mat = save_mat;
                for (k, r) in [R_N, R_Z, R_C, R_V].iter().enumerate() {
                    let l = e.local_of(*r);
                    e.lget(l);
                    e.i32c(((nzcv >> (3 - k)) & 1) as i32);
                    e.lget(tc);
                    e.select();
                    e.lset(s[k]);
                }
                for (k, r) in [R_N, R_Z, R_C, R_V].iter().enumerate() {
                    e.lget(s[k]);
                    e.rset(*r)
                }
                e.fsrc = FSrc::None;
            }
            2 => {
                let opcode = (i >> 12) & 15;
                match opcode {
                    0 | 1 | 2 | 3 | 4 | 5 | 8 => {
                        e.fp(dbl, rn);
                        e.fp(dbl, rm);
                        e.fop(
                            dbl,
                            match opcode {
                                0 | 8 => op::F32_MUL,
                                1 => op::F32_DIV,
                                2 => op::F32_ADD,
                                3 => op::F32_SUB,
                                4 => op::F32_MAX,
                                _ => op::F32_MIN,
                            },
                        );
                        if opcode == 8 {
                            e.fop(dbl, op::F32_NEG)
                        }
                    }
                    6 | 7 => {
                        let t = if dbl { F64 } else { F32 };
                        let ta = e.tmp(t);
                        let tb = e.tmp(t);
                        e.fp(dbl, rn);
                        e.lset(ta);
                        e.fp(dbl, rm);
                        e.lset(tb);
                        // fmaxnm/fminnm: a quiet NaN facing a number is replaced by that number; otherwise (numbers,
                        // two NaNs, or a signalling NaN) the result is fmax/fmin's, which propagates the NaN quieted
                        let qnan = |e: &mut Em, l: u32| {
                            e.lget(l);
                            if dbl {
                                e.op(op::I64_REINTERPRET_F64);
                                e.i64c(0x7FF8_0000_0000_0000);
                                e.op(op::I64_AND);
                                e.i64c(0x7FF8_0000_0000_0000);
                                e.op(op::I64_EQ)
                            } else {
                                e.op(op::I32_REINTERPRET_F32);
                                e.i32c(0x7FC0_0000);
                                e.op(op::I32_AND);
                                e.i32c(0x7FC0_0000);
                                e.op(op::I32_EQ)
                            }
                        };
                        let eq = if dbl { op::F64_EQ } else { op::F32_EQ };
                        let (na, nb) = (e.tmp(t), e.tmp(t));
                        e.lget(tb);
                        e.lget(ta);
                        qnan(e, ta);
                        e.lget(tb);
                        e.lget(tb);
                        e.op(eq);
                        e.op(op::I32_AND);
                        e.select();
                        e.lset(na);
                        e.lget(ta);
                        e.lget(tb);
                        qnan(e, tb);
                        e.lget(ta);
                        e.lget(ta);
                        e.op(eq);
                        e.op(op::I32_AND);
                        e.select();
                        e.lset(nb);
                        e.lget(na);
                        e.lget(nb);
                        e.fop(dbl, if opcode == 6 { op::F32_MAX } else { op::F32_MIN });
                    }
                    _ => return bad(),
                }
                e.setfp(dbl, rd);
            }
            3 => {
                e.fp(dbl, rn);
                e.fp(dbl, rm);
                e.cond((i >> 12) & 15);
                e.select();
                e.setfp(dbl, rd)
            }
            _ => return bad(),
        }
        return Ok(());
    }
    simd(e, i)
}

// stack: x (fp) -> round-half-away(x)
pub(crate) fn round_away(e: &mut Em, dbl: bool) {
    let t = if dbl { F64 } else { F32 };
    let tx = e.tmp(t);
    let tt = e.tmp(t);
    e.lset(tx);
    e.lget(tx);
    e.fop(dbl, op::F32_TRUNC);
    e.lset(tt);
    e.lget(tt);
    if dbl {
        e.f64c(1.0f64)
    } else {
        e.f32c(1.0f32)
    }
    e.lget(tx);
    e.fop(dbl, op::F32_COPYSIGN);
    e.fop(dbl, op::F32_ADD);
    e.lget(tt);
    e.lget(tx);
    e.lget(tt);
    e.fop(dbl, op::F32_SUB);
    e.fop(dbl, op::F32_ABS);
    if dbl {
        e.f64c(0.5f64);
        e.op(op::F64_GE)
    } else {
        e.f32c(0.5f32);
        e.op(op::F32_GE)
    }
    e.select();
}

fn fcmp_core(e: &mut Em, dbl: bool, rn: usize, rm: Option<usize>) {
    let (a, b) = (e.ffa(), e.ffb());
    e.fp(dbl, rn);
    if !dbl {
        e.op(op::F64_PROMOTE_F32)
    }
    e.lset(a);
    match rm {
        Some(m) => {
            e.fp(dbl, m);
            if !dbl {
                e.op(op::F64_PROMOTE_F32)
            }
        }
        None => e.f64c(0f64),
    }
    e.lset(b);
    e.defs |= FLAGS;
    e.fsrc = FSrc::Fcmp;
    if e.do_mat(0xFFFF) {
        e.lget(a);
        e.lget(b);
        e.op(op::F64_LT);
        e.rset(R_N);
        e.lget(a);
        e.lget(b);
        e.op(op::F64_EQ);
        e.rset(R_Z);
        e.lget(a);
        e.lget(b);
        e.op(op::F64_LT);
        e.op(op::I32_EQZ);
        e.rset(R_C);
        e.lget(a);
        e.lget(a);
        e.op(op::F64_NE);
        e.lget(b);
        e.lget(b);
        e.op(op::F64_NE);
        e.op(op::I32_OR);
        e.rset(R_V);
    }
}

// expand MOVI/MVNI style 64-bit immediate for op/cmode
fn simd_imm(op: u32, cmode: u32, imm8: u64) -> Option<u64> {
    let rep = |v: u64, bits: u32| {
        let mut o = 0u64;
        let mut k = 0;
        while k < 64 {
            o |= (v & ones(bits)) << k;
            k += bits
        }
        o
    };
    let v = match cmode >> 1 {
        0 => rep(imm8, 32),
        1 => rep(imm8 << 8, 32),
        2 => rep(imm8 << 16, 32),
        3 => rep(imm8 << 24, 32),
        4 => rep(imm8, 16),
        5 => rep(imm8 << 8, 16),
        6 => {
            if cmode & 1 == 0 {
                rep((imm8 << 8) | 0xFF, 32)
            } else {
                rep((imm8 << 16) | 0xFFFF, 32)
            }
        }
        _ => {
            if cmode & 1 == 0 && op == 0 {
                rep(imm8, 8)
            } else if cmode & 1 == 0 && op == 1 {
                let mut o = 0u64;
                for k in 0..8 {
                    if (imm8 >> k) & 1 == 1 {
                        o |= 0xFF << (8 * k)
                    }
                }
                return Some(o);
            } else if op == 0 {
                // fmov vector single
                let b = Em::fimm(imm8 as u32);
                let f = (f64::from_bits(b) as f32).to_bits() as u64;
                return Some(rep(f, 32));
            } else {
                return Some(Em::fimm(imm8 as u32));
            }
        }
    };
    Some(if op == 1 && cmode >> 1 != 7 { !v } else { v })
}

// SRI/SLI preserve destination bits outside the shifted source. Wasm
// reduces shifts modulo lane width, so handle a full-width SRI separately.
fn shift_insert(e: &mut Em, rd: usize, rn: usize, sz: u32, imm: u32, left: bool, q: bool) {
    let width = 8 << sz;
    let shift = if left { imm - width } else { 2 * width - imm };
    if shift == width {
        e.v(rd)
    } else {
        e.v(rn);
        e.i32c(shift as i32);
        e.simd(simd::I8X16_SHL + sz * 32 + if left { 0 } else { 2 });
        e.v(rd);
        let mask = if left { u64::MAX << shift } else { u64::MAX >> (64 - width + shift) };
        if sz == 3 {
            e.i64c(mask as i64)
        } else {
            e.i32c(mask as i32)
        }
        e.simd(simd::I8X16_SPLAT + sz);
        e.simd(simd::V128_BITSELECT);
    }
    e.setvq(q, rd)
}

fn simd(e: &mut Em, i: u32) -> Result<(), String> {
    let rd = (i & 31) as usize;
    let rn = ((i >> 5) & 31) as usize;
    let rm = ((i >> 16) & 31) as usize;
    let q = (i >> 30) & 1 == 1;
    let u = (i >> 29) & 1;
    let size = (i >> 22) & 3;
    let bad = || Err(format!("unsupported simd {:08x}", i));
    if crate::lanes::emit(e, i) {
        return Ok(());
    }
    // modified immediate: 0 Q op 0111100000 a b c cmode 0 1 d e f g h Rd
    if i & 0x9FF8_0C00 == 0x0F00_0400 {
        let cmode = (i >> 12) & 0xF;
        let imm8 = ((((i >> 16) & 7) << 5) | ((i >> 5) & 31)) as u64;
        // ORR/BIC immediate forms (cmode xxx1 for 32/16 bit) are not handled
        if (cmode & 1 == 1) && cmode < 12 {
            // round 6: ORR (op=0) / BIC (op=1) vector immediate, applied to each 64-bit half
            let Some(v) = simd_imm(0, cmode & !1, imm8) else { return bad() };
            let m = if u == 1 { !v } else { v };
            for half in 0..2 {
                if half == 1 && !q {
                    break;
                }
                e.rget(if half == 0 { R_VLO + rd } else { R_VHI + rd });
                if half == 0 {
                    e.op(op::I64_REINTERPRET_F64)
                }
                e.i64c(m as i64);
                e.op(if u == 1 { op::I64_AND } else { op::I64_OR });
                if half == 0 {
                    e.op(op::F64_REINTERPRET_I64);
                    e.rset(R_VLO + rd)
                } else {
                    e.rset(R_VHI + rd)
                }
            }
            if !q {
                e.zero_hi(rd)
            }
            return Ok(());
        }
        let Some(v) = simd_imm(u, cmode, imm8) else { return bad() };
        e.i64c(v as i64);
        e.op(op::F64_REINTERPRET_I64);
        e.rset(R_VLO + rd);
        e.i64c(if q { v as i64 } else { 0 });
        e.rset(R_VHI + rd);
        return Ok(());
    }
    // copy: 0 Q op 01110000 imm5 0 imm4 1 Rn Rd
    if i & 0x9FE0_8400 == 0x0E00_0400 {
        let imm5 = (i >> 16) & 31;
        let imm4 = (i >> 11) & 15;
        let sz = imm5.trailing_zeros();
        if sz > 3 {
            return bad();
        }
        let idx = imm5 >> (sz + 1);
        let splat = simd::SPLAT[sz as usize];
        let extract_u = simd::EXTRACT_LANE_U[sz as usize];
        let extract_s = simd::EXTRACT_LANE_S[sz as usize];
        let replace = simd::REPLACE_LANE[sz as usize];
        if u == 0 {
            match imm4 {
                0 => {
                    e.v(rn);
                    e.simd(extract_u);
                    e.op(idx as u8);
                    e.simd(splat);
                    e.setvq(q, rd)
                } // dup element
                1 => {
                    if sz == 3 {
                        e.x(rn)
                    } else {
                        e.w(rn)
                    }
                    e.simd(splat);
                    e.setvq(q, rd)
                } // dup general
                7 => {
                    // umov / mov to gpr
                    e.v(rn);
                    e.simd(extract_u);
                    e.op(idx as u8);
                    if sz == 3 {
                        e.setx(rd)
                    } else {
                        e.setw(rd)
                    }
                }
                5 => {
                    // smov
                    e.v(rn);
                    e.simd(extract_s);
                    e.op(idx as u8);
                    if sz == 3 {
                        return bad();
                    }
                    if q {
                        e.op(op::I64_EXTEND_I32_S);
                        e.setx(rd)
                    } else {
                        e.setw(rd)
                    }
                }
                3 => {
                    // ins general
                    e.v(rd);
                    if sz == 3 {
                        e.x(rn)
                    } else {
                        e.w(rn)
                    }
                    e.simd(replace);
                    e.op(idx as u8);
                    e.setv(rd)
                }
                _ => return bad(),
            }
        } else {
            // ins element
            let idx2 = imm4 >> sz;
            e.v(rd);
            e.v(rn);
            e.simd(extract_u);
            e.op(idx2 as u8);
            e.simd(replace);
            e.op(idx as u8);
            e.setv(rd);
        }
        return Ok(());
    }
    // TBL with one table register: 0 Q 001110 000 Rm 0 00 0 00 Rn Rd ; out-of-range indices give 0, as i8x16.swizzle
    if i & 0xBFE0_FC00 == 0x0E00_0000 {
        e.v(rn);
        e.v(rm);
        e.simd(simd::I8X16_SWIZZLE);
        e.setvq(q, rd);
        return Ok(());
    }
    // TBL with 2-4 consecutive table registers (len = bits 14:13): OR of swizzles of each table with the indices
    // moved down by 16 per table (an index below a table's range wraps to >= 240 and selects 0)
    if i & 0xBFE0_8C00 == 0x0E00_0000 {
        let len = ((i >> 13) & 3) as usize;
        for k in 0..=len {
            e.v((rn + k) % 32);
            e.v(rm);
            if k > 0 {
                e.i32c(16 * k as i32);
                e.simd(simd::I8X16_SPLAT);
                e.simd(simd::I8X16_SUB)
            }
            e.simd(simd::I8X16_SWIZZLE);
            if k > 0 {
                e.simd(simd::V128_OR)
            }
        }
        if i & 0x1000 != 0 {
            // TBX keeps the old destination for out-of-range indices
            e.v(rd);
            e.v(rm);
            e.i32c(16 * (len as i32 + 1));
            e.simd(simd::I8X16_SPLAT);
            e.simd(simd::I8X16_LT_U);
            e.simd(simd::V128_BITSELECT);
        }
        e.setvq(q, rd);
        return Ok(());
    }
    // EXT: 0 Q 101110 00 0 Rm 0 imm4 0 Rn Rd
    if i & 0xBFE0_8400 == 0x2E00_0000 {
        let imm4 = (i >> 11) & 15;
        if !q && imm4 >= 8 {
            return bad();
        }
        e.v(rn);
        e.v(rm);
        e.simd(simd::I8X16_SHUFFLE);
        for j in imm4..imm4 + 16 {
            e.op(if !q && j >= 8 { j + 8 } else { j } as u8)
        }
        e.setvq(q, rd);
        return Ok(());
    }
    // round 6: USHL / SSHL (three same, opcode 01000): per-lane shift by the signed low byte of rm's lane
    if i & 0x9F20_FC00 == 0x0E20_4400 {
        if size == 3 && !q {
            return bad();
        }
        let es = 8i64 << size;
        let nl = if q { 16 >> size } else { 8 >> size };
        let ext_u = simd::EXTRACT_LANE_U[size as usize];
        let ext_s = simd::EXTRACT_LANE_S[size as usize];
        let rep = simd::REPLACE_LANE[size as usize];
        let tn = e.tmp(V128);
        let tm = e.tmp(V128);
        let acc = e.tmp(V128);
        let x = e.tmp(I64);
        let sh = e.tmp(I64);
        e.v(rn);
        e.lset(tn);
        e.v(rm);
        e.lset(tm);
        e.i64c(0);
        e.simd(simd::I64X2_SPLAT);
        e.lset(acc);
        for k in 0..nl {
            // x = lane (zero- or sign-extended to i64), sh = sext8(low byte of rm lane)
            e.lget(tn);
            e.simd(if u == 1 { ext_u } else { ext_s });
            e.op(k as u8);
            if size < 3 {
                e.op(if u == 1 { op::I64_EXTEND_I32_U } else { op::I64_EXTEND_I32_S })
            }
            e.lset(x);
            e.lget(tm);
            e.simd(ext_u);
            e.op(k as u8);
            if size < 3 {
                e.op(op::I64_EXTEND_I32_U)
            }
            e.op(op::I64_EXTEND8_S);
            e.lset(sh); // i64.extend8_s
            e.lget(acc);
            // left: sh >= 0 ? (sh >= es ? 0 : x << sh)
            e.lget(x);
            e.lget(sh);
            e.op(op::I64_SHL);
            e.i64c(0);
            e.lget(sh);
            e.i64c(es);
            e.op(op::I64_LT_S);
            e.select(); // select(x<<sh, 0, sh < es)
                        // right: -sh >= es ? (u ? 0 : x >> 63) : x >> -sh
            e.lget(x);
            e.i64c(0);
            e.lget(sh);
            e.op(op::I64_SUB);
            e.op(if u == 1 { op::I64_SHR_U } else { op::I64_SHR_S });
            if u == 1 {
                e.i64c(0)
            } else {
                e.lget(x);
                e.i64c(63);
                e.op(op::I64_SHR_S)
            }
            e.i64c(0);
            e.lget(sh);
            e.op(op::I64_SUB);
            e.i64c(es);
            e.op(op::I64_LT_S);
            e.select(); // select(x>>-sh, fill, -sh < es)
            e.lget(sh);
            e.i64c(0);
            e.op(op::I64_GE_S);
            e.select(); // sh >= 0 ? left : right
            if size < 3 {
                e.op(op::I32_WRAP_I64)
            }
            e.simd(rep);
            e.op(k as u8);
            e.lset(acc);
        }
        e.lget(acc);
        e.setvq(q, rd);
        return Ok(());
    }
    // round 6: permutes UZP1/UZP2/TRN1/TRN2/ZIP1/ZIP2: 0 Q 001110 size 0 Rm 0 opc 10 Rn Rd
    if i & 0xBF20_8C00 == 0x0E00_0800 {
        let opc = (i >> 12) & 7;
        if opc == 0 || opc == 4 {
            return bad();
        }
        if size == 3 && !q {
            return bad();
        }
        let es = 1u32 << size;
        let n = if q { 16 / es } else { 8 / es };
        let byte_of = |c: u32| -> u32 {
            if c < n {
                c * es
            } else {
                16 + (c - n) * es
            }
        };
        let mut idx = vec![0u8; 16];
        for k in 0..n {
            let c = match opc {
                1 => 2 * k,
                5 => 2 * k + 1, // uzp1 / uzp2
                2 => {
                    if k % 2 == 0 {
                        k
                    } else {
                        n + k - 1
                    }
                }
                6 => {
                    if k % 2 == 0 {
                        k + 1
                    } else {
                        n + k
                    }
                } // trn1 / trn2
                3 => {
                    if k % 2 == 0 {
                        k / 2
                    } else {
                        n + k / 2
                    }
                }
                _ => {
                    if k % 2 == 0 {
                        n / 2 + k / 2
                    } else {
                        n + n / 2 + k / 2
                    }
                } // zip1 / zip2
            };
            for b in 0..es {
                idx[(k * es + b) as usize] = (byte_of(c) + b) as u8
            }
        }
        e.v(rn);
        e.v(rm);
        e.simd(simd::I8X16_SHUFFLE);
        for b in idx {
            e.op(b)
        }
        e.setvq(q, rd);
        return Ok(());
    }
    // three same: 0 Q U 01110 size 1 Rm opcode 1 Rn Rd
    if i & 0x9F20_0400 == 0x0E20_0400 {
        let opcode = (i >> 11) & 31;
        let sh = |base8: u32, s: u32| -> Option<u32> {
            Some(match s {
                0 => base8,
                1 => base8 + 0x20,
                2 => base8 + 0x40,
                _ => base8 + 0x60,
            })
        };
        e.v(rn);
        e.v(rm);
        match (u, opcode) {
            (0, 3) => match size {
                0 => e.simd(simd::V128_AND),
                1 => {
                    e.simd(simd::V128_NOT);
                    e.simd(simd::V128_AND)
                }
                2 => e.simd(simd::V128_OR),
                _ => {
                    e.simd(simd::V128_NOT);
                    e.simd(simd::V128_OR)
                }
            }, // and bic orr orn
            (1, 3) => {
                match size {
                    0 => e.simd(simd::V128_XOR),
                    _ => {
                        // bsl / bit / bif : need rd
                        e.drop_();
                        e.drop_();
                        match size {
                            1 => {
                                e.v(rn);
                                e.v(rm);
                                e.v(rd)
                            }
                            2 => {
                                e.v(rn);
                                e.v(rd);
                                e.v(rm)
                            }
                            _ => {
                                e.v(rd);
                                e.v(rn);
                                e.v(rm)
                            }
                        }
                        e.simd(simd::V128_BITSELECT);
                    }
                }
            }
            (0, 16) => e.simd(sh(simd::I8X16_ADD, size).unwrap()), // add
            (1, 16) => e.simd(sh(simd::I8X16_SUB, size).unwrap()), // sub
            (1, 17) => e.simd([simd::I8X16_EQ, simd::I16X8_EQ, simd::I32X4_EQ, simd::I64X2_EQ][size as usize]), // cmeq
            (0, 17) => {
                e.simd(simd::V128_AND);
                e.i64c(0);
                e.simd(simd::I64X2_SPLAT);
                e.simd([simd::I8X16_NE, simd::I16X8_NE, simd::I32X4_NE, simd::I64X2_NE][size as usize])
            } // round 6: cmtst
            (1, 6) | (1, 7) if size == 3 => {
                // cmhi / cmhs .2d: Wasm has no unsigned i64x2 compare; flip both sign bits and compare signed
                let tb = e.tmp(V128);
                e.lset(tb);
                e.i64c(i64::MIN);
                e.simd(simd::I64X2_SPLAT);
                e.simd(simd::V128_XOR);
                e.lget(tb);
                e.i64c(i64::MIN);
                e.simd(simd::I64X2_SPLAT);
                e.simd(simd::V128_XOR);
                e.simd(if opcode == 6 { simd::I64X2_GT_S } else { simd::I64X2_GE_S });
            }
            (1, 6) => e.simd([simd::I8X16_GT_U, simd::I16X8_GT_U, simd::I32X4_GT_U][size as usize]), // cmhi
            (1, 7) => e.simd([simd::I8X16_GE_U, simd::I16X8_GE_U, simd::I32X4_GE_U][size as usize]), // cmhs
            (0, 6) => e.simd([simd::I8X16_GT_S, simd::I16X8_GT_S, simd::I32X4_GT_S, simd::I64X2_GT_S][size as usize]), // cmgt
            (0, 7) => e.simd([simd::I8X16_GE_S, simd::I16X8_GE_S, simd::I32X4_GE_S, simd::I64X2_GE_S][size as usize]), // cmge
            (0, 19) => {
                if size == 0 || size == 3 {
                    return bad();
                }
                e.simd(if size == 1 { simd::I16X8_MUL } else { simd::I32X4_MUL })
            } // mul
            (1, 18) | (0, 18) => {
                // mls / mla: rd -/+ rn*rm
                if size == 0 || size == 3 {
                    return bad();
                }
                e.simd(if size == 1 { simd::I16X8_MUL } else { simd::I32X4_MUL });
                let t = e.tmp(V128);
                e.lset(t);
                e.v(rd);
                e.lget(t);
                e.simd(sh(if u == 1 { simd::I8X16_SUB } else { simd::I8X16_ADD }, size).unwrap());
            }
            (1, 12) => {
                if size == 3 {
                    return bad();
                }
                e.simd([simd::I8X16_MAX_U, simd::I16X8_MAX_U, simd::I32X4_MAX_U][size as usize])
            } // umax
            (1, 13) => {
                if size == 3 {
                    return bad();
                }
                e.simd([simd::I8X16_MIN_U, simd::I16X8_MIN_U, simd::I32X4_MIN_U][size as usize])
            } // umin
            (0, 12) => {
                if size == 3 {
                    return bad();
                }
                e.simd([simd::I8X16_MAX_S, simd::I16X8_MAX_S, simd::I32X4_MAX_S][size as usize])
            } // smax
            (0, 13) => {
                if size == 3 {
                    return bad();
                }
                e.simd([simd::I8X16_MIN_S, simd::I16X8_MIN_S, simd::I32X4_MIN_S][size as usize])
            } // smin
            (0, 26) => e.simd(if size & 1 == 1 {
                if size & 2 == 0 {
                    simd::F64X2_ADD
                } else {
                    simd::F64X2_SUB
                }
            } else if size & 2 == 0 {
                simd::F32X4_ADD
            } else {
                simd::F32X4_SUB
            }), // fadd / fsub
            (1, 27) => {
                if size & 2 != 0 {
                    return bad();
                }
                e.simd(if size & 1 == 1 { simd::F64X2_MUL } else { simd::F32X4_MUL })
            } // fmul
            (0, 28) if size & 2 == 0 => e.simd(if size & 1 == 1 { simd::F64X2_EQ } else { simd::F32X4_EQ }), // fcmeq
            (1, 28) => e.simd(match (size & 2 == 2, size & 1 == 1) {
                (false, false) => simd::F32X4_GE,
                (false, true) => simd::F64X2_GE,
                (true, false) => simd::F32X4_GT,
                (true, true) => simd::F64X2_GT,
            }), // fcmge / fcmgt
            (1, 31) => {
                if size & 2 != 0 {
                    return bad();
                }
                e.simd(if size & 1 == 1 { simd::F64X2_DIV } else { simd::F32X4_DIV })
            } // fdiv
            (1, 20) | (1, 21) | (0, 20) | (0, 21) | (0, 23) => {
                // umaxp uminp smaxp sminp addp
                if size == 3 && opcode != 23 {
                    return bad();
                }
                let tb = e.tmp(V128);
                e.lset(tb);
                let ta = e.tmp(V128);
                e.lset(ta);
                let es = 1usize << size;
                let n = 16 / es;
                let m = 8 / es;
                for odd in 0..2usize {
                    e.lget(ta);
                    e.lget(tb);
                    e.simd(simd::I8X16_SHUFFLE);
                    for k in 0..n {
                        let s = if q || k < m / 2 {
                            2 * k + odd
                        } else if k < m {
                            n + 2 * (k - m / 2) + odd
                        } else {
                            0
                        };
                        for bi in 0..es {
                            e.op((s * es + bi) as u8)
                        }
                    }
                }
                e.simd(match (u, opcode) {
                    (1, 20) => [simd::I8X16_MAX_U, simd::I16X8_MAX_U, simd::I32X4_MAX_U, 0][size as usize],
                    (1, 21) => [simd::I8X16_MIN_U, simd::I16X8_MIN_U, simd::I32X4_MIN_U, 0][size as usize],
                    (0, 20) => [simd::I8X16_MAX_S, simd::I16X8_MAX_S, simd::I32X4_MAX_S, 0][size as usize],
                    (0, 21) => [simd::I8X16_MIN_S, simd::I16X8_MIN_S, simd::I32X4_MIN_S, 0][size as usize],
                    _ => [simd::I8X16_ADD, simd::I16X8_ADD, simd::I32X4_ADD, simd::I64X2_ADD][size as usize],
                });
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
            (0, 0) | (1, 0) | (0, 1) => {
                // round 6: rev64 / rev32 / rev16 (reverse elements inside containers)
                let cont: u32 = match (u, opcode) {
                    (0, 0) => 8,
                    (1, 0) => 4,
                    _ => 2,
                };
                let es = 1u32 << size;
                if es >= cont {
                    return bad();
                }
                e.v(rn);
                e.v(rn);
                e.simd(simd::I8X16_SHUFFLE);
                for j in 0..16u32 {
                    let cb = j - j % cont;
                    let p = j % cont;
                    let el = p / es;
                    let b = p % es;
                    e.op((cb + (cont / es - 1 - el) * es + b) as u8)
                }
                e.setvq(q, rd);
            }
            (0, 5) => {
                if size != 0 {
                    return bad();
                }
                e.v(rn);
                e.simd(simd::I8X16_POPCNT);
                e.setvq(q, rd)
            } // cnt
            (1, 5) => {
                if size != 0 {
                    return bad();
                }
                e.v(rn);
                e.simd(simd::V128_NOT);
                e.setvq(q, rd)
            } // not
            (1, 11) => {
                e.i64c(0);
                e.simd(simd::I64X2_SPLAT);
                e.v(rn);
                e.simd([simd::I8X16_SUB, simd::I16X8_SUB, simd::I32X4_SUB, simd::I64X2_SUB][size as usize]);
                e.setvq(q, rd)
            } // neg
            (0, 11) => {
                e.v(rn);
                e.simd([simd::I8X16_ABS, simd::I16X8_ABS, simd::I32X4_ABS, simd::I64X2_ABS][size as usize]);
                e.setvq(q, rd)
            } // abs
            (1, 15) | (0, 15) => {
                if size & 2 == 0 {
                    return bad();
                }
                e.v(rn);
                e.simd(match (size & 1, u) {
                    (1, 1) => simd::F64X2_NEG,
                    (1, _) => simd::F64X2_ABS,
                    (_, 1) => simd::F32X4_NEG,
                    _ => simd::F32X4_ABS,
                });
                e.setvq(q, rd)
            } // fneg / fabs
            (0, 9) => {
                e.v(rn);
                e.i64c(0);
                e.simd(simd::I64X2_SPLAT);
                e.simd([simd::I8X16_EQ, simd::I16X8_EQ, simd::I32X4_EQ, simd::I64X2_EQ][size as usize]);
                e.setvq(q, rd)
            } // cmeq #0
            (1, 31) if size & 2 == 2 => {
                if size & 1 == 1 && !q {
                    return bad();
                }
                e.v(rn);
                e.simd(if size & 1 == 1 { simd::F64X2_SQRT } else { simd::F32X4_SQRT });
                e.setvq(q, rd)
            } // fsqrt (vector)
            (_, 27) if size & 2 == 2 => {
                // fcvtzs / fcvtzu (vector, integer): saturating like A64; 2d lane by lane
                if size & 1 == 0 {
                    e.v(rn);
                    e.simd(if u == 1 { simd::I32X4_TRUNC_SAT_F32X4_U } else { simd::I32X4_TRUNC_SAT_F32X4_S });
                    e.setvq(q, rd)
                } else {
                    if !q {
                        return bad();
                    }
                    let c = if u == 1 { 7 } else { 6 };
                    e.v(rn);
                    e.simd(simd::F64X2_EXTRACT_LANE);
                    e.op(0);
                    e.trunc_sat(c);
                    e.simd(simd::I64X2_SPLAT);
                    e.v(rn);
                    e.simd(simd::F64X2_EXTRACT_LANE);
                    e.op(1);
                    e.trunc_sat(c);
                    e.simd(simd::I64X2_REPLACE_LANE);
                    e.op(1);
                    e.setvq(q, rd);
                }
            }
            (_, 29) if size & 2 == 0 => {
                // scvtf / ucvtf (vector, integer): 4s/2s, or 2d lane by lane
                let cvt = if size & 1 == 0 {
                    if u == 1 {
                        simd::F32X4_CONVERT_I32X4_U
                    } else {
                        simd::F32X4_CONVERT_I32X4_S
                    }
                } else {
                    0
                };
                if size & 1 == 0 {
                    e.v(rn);
                    e.simd(cvt);
                    e.setvq(q, rd)
                } else {
                    if !q {
                        return bad();
                    }
                    let c = if u == 1 { op::F64_CONVERT_I64_U } else { op::F64_CONVERT_I64_S };
                    e.v(rn);
                    e.simd(simd::I64X2_EXTRACT_LANE);
                    e.op(0);
                    e.op(c);
                    e.simd(simd::F64X2_SPLAT);
                    e.v(rn);
                    e.simd(simd::I64X2_EXTRACT_LANE);
                    e.op(1);
                    e.op(c);
                    e.simd(simd::F64X2_REPLACE_LANE);
                    e.op(1);
                    e.setvq(q, rd);
                }
            }
            (0, 10) => {
                e.v(rn);
                e.i64c(0);
                e.simd(simd::I64X2_SPLAT);
                e.simd([simd::I8X16_LT_S, simd::I16X8_LT_S, simd::I32X4_LT_S, simd::I64X2_LT_S][size as usize]);
                e.setvq(q, rd)
            } // round 6: cmlt #0
            (0, 18) => {
                // xtn / xtn2
                if size == 3 {
                    return bad();
                }
                e.v(rn);
                e.v(rn);
                e.simd(simd::I8X16_SHUFFLE);
                let es = 1usize << size;
                let mut k = 0;
                for el in 0..(8 >> size) {
                    for b in 0..es {
                        e.op((el * es * 2 + b) as u8);
                        k += 1
                    }
                }
                while k < 16 {
                    e.op(0);
                    k += 1
                }
                if q {
                    // xtn2: result goes to the high half, low half preserved
                    e.simd(simd::I64X2_EXTRACT_LANE);
                    e.op(0);
                    e.rset(R_VHI + rd);
                } else {
                    e.simd(simd::I64X2_EXTRACT_LANE);
                    e.op(0);
                    e.setdbits(rd)
                }
            }
            _ => return bad(),
        }
        return Ok(());
    }
    // across lanes: 0 Q U 01110 size 11000 opcode 10 Rn Rd
    if i & 0x9F3E_0C00 == 0x0E30_0800 {
        let opcode = (i >> 12) & 31;
        let n = if q { 16usize >> size } else { 8 >> size };
        if size == 3 {
            return bad();
        }
        let ext = simd::EXTRACT_LANE_U[size as usize];
        let t = e.tmp(V128);
        e.v(rn);
        e.lset(t);
        let mask: i32 = match size {
            0 => 0xFF,
            1 => 0xFFFF,
            _ => -1,
        };
        match (u, opcode) {
            (0, 27) => {
                // addv
                for k in 0..n {
                    e.lget(t);
                    e.simd(ext);
                    e.op(k as u8);
                    if k > 0 {
                        e.op(op::I32_ADD)
                    }
                }
                if size < 2 {
                    e.i32c(mask);
                    e.op(op::I32_AND)
                }
            }
            (1, 10) | (1, 26) => {
                // umaxv / uminv
                let a = e.tmp(I32);
                let b = e.tmp(I32);
                e.lget(t);
                e.simd(ext);
                e.op(0);
                e.lset(a);
                for k in 1..n {
                    e.lget(t);
                    e.simd(ext);
                    e.op(k as u8);
                    e.lset(b);
                    e.lget(a);
                    e.lget(b);
                    e.lget(a);
                    e.lget(b);
                    e.op(if opcode == 10 { op::I32_GT_U } else { op::I32_LT_U });
                    e.select();
                    e.lset(a);
                }
                e.lget(a);
            }
            (0, 10) | (0, 26) => {
                // round 6: smaxv / sminv (signed lanes, result masked to element width)
                let exs = simd::EXTRACT_LANE_S[size as usize];
                let a = e.tmp(I32);
                let b = e.tmp(I32);
                e.lget(t);
                e.simd(exs);
                e.op(0);
                e.lset(a);
                for k in 1..n {
                    e.lget(t);
                    e.simd(exs);
                    e.op(k as u8);
                    e.lset(b);
                    e.lget(a);
                    e.lget(b);
                    e.lget(a);
                    e.lget(b);
                    e.op(if opcode == 10 { op::I32_GT_S } else { op::I32_LT_S });
                    e.select();
                    e.lset(a);
                }
                e.lget(a);
                if size < 2 {
                    e.i32c(mask);
                    e.op(op::I32_AND)
                }
            }
            (1, 3) => {
                // uaddlv: result wider; fits in i32 for 8/16-bit lanes
                if size == 2 {
                    return bad();
                }
                for k in 0..n {
                    e.lget(t);
                    e.simd(ext);
                    e.op(k as u8);
                    if k > 0 {
                        e.op(op::I32_ADD)
                    }
                }
            }
            _ => return bad(),
        }
        e.op(op::I64_EXTEND_I32_U);
        e.setdbits(rd);
        return Ok(());
    }
    // three different: 0 Q U 01110 size 1 Rm opcode 00 Rn Rd
    if i & 0x9F20_0C00 == 0x0E20_0000 {
        let opcode = (i >> 12) & 15;
        if size == 3 {
            return bad();
        }
        // extend ops: low (Q=0) or high (Q=1) half of source
        let extop = |signed: bool, hi: bool| -> u32 {
            let base = [simd::I16X8_EXTEND_LOW_I8X16_S, simd::I32X4_EXTEND_LOW_I16X8_S, simd::I64X2_EXTEND_LOW_I32X4_S]
                [size as usize];
            base + (if hi { 1 } else { 0 }) + (if signed { 0 } else { 2 })
        };
        let addop = [simd::I16X8_ADD, simd::I32X4_ADD, simd::I64X2_ADD][size as usize];
        let subop = [simd::I16X8_SUB, simd::I32X4_SUB, simd::I64X2_SUB][size as usize];
        match opcode {
            1 | 3 => {
                e.v(rn);
                e.v(rm);
                e.simd(extop(u == 0, q));
                e.simd(if opcode == 1 { addop } else { subop });
                e.setv(rd)
            } // saddw/uaddw/ssubw/usubw
            12 => {
                e.v(rn);
                e.v(rm);
                e.simd(
                    [simd::I16X8_EXTMUL_LOW_I8X16_S, simd::I32X4_EXTMUL_LOW_I16X8_S, simd::I64X2_EXTMUL_LOW_I32X4_S]
                        [size as usize]
                        + (if q { 1 } else { 0 })
                        + (if u == 1 { 2 } else { 0 }),
                );
                e.setv(rd)
            } // smull/umull
            0 | 2 => {
                e.v(rn);
                e.simd(extop(u == 0, q));
                e.v(rm);
                e.simd(extop(u == 0, q));
                e.simd(if opcode == 0 { addop } else { subop });
                e.setv(rd)
            } // saddl/uaddl/ssubl/usubl
            _ => return bad(),
        }
        return Ok(());
    }
    // shift by immediate: 0 Q U 011110 immh immb opcode 1 Rn Rd  (immh != 0)
    if i & 0x9F80_0400 == 0x0F00_0400 && (i >> 19) & 15 != 0 {
        let immh = (i >> 19) & 15;
        let immb = (i >> 16) & 7;
        let opcode = (i >> 11) & 31;
        let sz = 31 - immh.leading_zeros(); // 0..3
        let esize = 8u32 << sz;
        let imm = (immh << 3) | immb;
        match opcode {
            16 if u == 0 => {
                // round 6: shrn / shrn2 (shift right of the double-width lanes, then narrow)
                if sz == 3 {
                    return bad();
                }
                let s = 2 * esize - imm;
                let es = 1usize << sz;
                e.v(rn);
                e.i32c(s as i32);
                e.simd([simd::I8X16_SHR_U, simd::I16X8_SHR_U, simd::I32X4_SHR_U, simd::I64X2_SHR_U][sz as usize + 1]);
                let t = e.tmp(V128);
                e.lset(t);
                e.lget(t);
                e.lget(t);
                e.simd(simd::I8X16_SHUFFLE);
                let mut k = 0;
                for el in 0..(8 >> sz) {
                    for b in 0..es {
                        e.op((el * es * 2 + b) as u8);
                        k += 1
                    }
                }
                while k < 16 {
                    e.op(0);
                    k += 1
                }
                if q {
                    e.simd(simd::I64X2_EXTRACT_LANE);
                    e.op(0);
                    e.rset(R_VHI + rd)
                } else {
                    e.simd(simd::I64X2_EXTRACT_LANE);
                    e.op(0);
                    e.setdbits(rd)
                }
            }
            8 | 10 if u == 1 => {
                if sz == 3 && !q {
                    return bad();
                }
                shift_insert(e, rd, rn, sz, imm, opcode == 10, q);
            }
            10 => {
                let s = imm - esize;
                e.v(rn);
                e.i32c(s as i32);
                e.simd([simd::I8X16_SHL, simd::I16X8_SHL, simd::I32X4_SHL, simd::I64X2_SHL][sz as usize]);
                e.setvq(q, rd)
            } // shl
            0 => {
                let s = 2 * esize - imm;
                if s >= esize {
                    return bad();
                }
                e.v(rn);
                e.i32c(s as i32);
                e.simd(if u == 1 {
                    [simd::I8X16_SHR_U, simd::I16X8_SHR_U, simd::I32X4_SHR_U, simd::I64X2_SHR_U][sz as usize]
                } else {
                    [simd::I8X16_SHR_S, simd::I16X8_SHR_S, simd::I32X4_SHR_S, simd::I64X2_SHR_S][sz as usize]
                });
                e.setvq(q, rd)
            } // sshr/ushr
            20 => {
                // sshll/ushll (sxtl/uxtl)
                if sz == 3 {
                    return bad();
                }
                let s = imm - esize;
                let base =
                    [simd::I16X8_EXTEND_LOW_I8X16_S, simd::I32X4_EXTEND_LOW_I16X8_S, simd::I64X2_EXTEND_LOW_I32X4_S]
                        [sz as usize];
                e.v(rn);
                e.simd(base + (if q { 1 } else { 0 }) + (if u == 1 { 2 } else { 0 }));
                if s != 0 {
                    e.i32c(s as i32);
                    e.simd([simd::I16X8_SHL, simd::I32X4_SHL, simd::I64X2_SHL][sz as usize])
                }
                e.setv(rd);
            }
            2 => {
                // ssra / usra: rd += rn >> s
                let s = 2 * esize - imm;
                if s >= esize && u == 1 {
                    return bad();
                }
                let s = s.min(esize - 1);
                e.v(rd);
                e.v(rn);
                e.i32c(s as i32);
                e.simd(if u == 1 {
                    [simd::I8X16_SHR_U, simd::I16X8_SHR_U, simd::I32X4_SHR_U, simd::I64X2_SHR_U][sz as usize]
                } else {
                    [simd::I8X16_SHR_S, simd::I16X8_SHR_S, simd::I32X4_SHR_S, simd::I64X2_SHR_S][sz as usize]
                });
                e.simd([simd::I8X16_ADD, simd::I16X8_ADD, simd::I32X4_ADD, simd::I64X2_ADD][sz as usize]);
                e.setvq(q, rd)
            }
            _ => return bad(),
        }
        return Ok(());
    }
    // fmul by element: vector 0 Q 0 01111 1 sz L M Rm 1001 H 0 Rn Rd ; scalar 01 0 11111 1 sz ...
    if i & 0x8F80_F400 == 0x0F80_9000 && u == 0 {
        let scalar = (i >> 28) & 1 == 1;
        let sz = (i >> 22) & 1;
        let l = (i >> 21) & 1;
        let h = (i >> 11) & 1;
        let m = (i >> 20) & 1;
        if scalar != ((i >> 30) & 1 == 1) && !scalar { /* vector form, Q in bit 30 */ }
        if sz == 1 {
            if l != 0 {
                return bad();
            }
            let rmx = (rm & 15) | ((m as usize) << 4);
            if scalar {
                e.d(rn);
                if h == 0 {
                    e.d(rmx)
                } else {
                    e.rget(R_VHI + rmx);
                    e.op(op::F64_REINTERPRET_I64)
                }
                e.op(op::F64_MUL);
                e.setd(rd)
            } else {
                e.v(rn);
                if h == 0 {
                    e.d(rmx)
                } else {
                    e.rget(R_VHI + rmx);
                    e.op(op::F64_REINTERPRET_I64)
                }
                e.simd(simd::F64X2_SPLAT);
                e.simd(simd::F64X2_MUL);
                e.setvq(q, rd)
            }
        } else {
            let rmx = (rm & 15) | ((m as usize) << 4);
            let idx = (h << 1) | l;
            if scalar {
                e.f(rn);
                e.v(rmx);
                e.simd(simd::F32X4_EXTRACT_LANE);
                e.op(idx as u8);
                e.op(op::F32_MUL);
                e.setf(rd)
            } else {
                e.v(rn);
                e.v(rmx);
                e.simd(simd::F32X4_EXTRACT_LANE);
                e.op(idx as u8);
                e.simd(simd::F32X4_SPLAT);
                e.simd(simd::F32X4_MUL);
                e.setvq(q, rd)
            }
        }
        return Ok(());
    }
    // scalar copy: mov d, v.d[i] / mov s, v.s[i]
    if i & 0xFFE0_FC00 == 0x5E00_0400 {
        let imm5 = (i >> 16) & 31;
        let sz = imm5.trailing_zeros();
        let idx = imm5 >> (sz + 1);
        match sz {
            3 => {
                if idx == 0 {
                    e.dbits(rn)
                } else {
                    e.rget(R_VHI + rn)
                }
                e.setdbits(rd)
            }
            0..=2 => {
                e.v(rn);
                e.simd([simd::I8X16_EXTRACT_LANE_U, simd::I16X8_EXTRACT_LANE_U, simd::I32X4_EXTRACT_LANE][sz as usize]);
                e.op(idx as u8);
                e.op(op::I64_EXTEND_I32_U);
                e.setdbits(rd)
            }
            _ => return bad(),
        }
        return Ok(());
    }
    // scalar pairwise: 01 U 11110 size 11000 opcode 10 Rn Rd  (faddp d, v.2d ; addp d, v.2d)
    if i & 0xDF3E_0C00 == 0x5E30_0800 {
        let opcode = (i >> 12) & 31;
        if u == 1 && opcode == 13 && size & 2 == 0 {
            if size & 1 == 1 {
                e.d(rn);
                e.rget(R_VHI + rn);
                e.op(op::F64_REINTERPRET_I64);
                e.op(op::F64_ADD);
                e.setd(rd)
            } else {
                e.v(rn);
                e.simd(simd::F32X4_EXTRACT_LANE);
                e.op(0);
                e.v(rn);
                e.simd(simd::F32X4_EXTRACT_LANE);
                e.op(1);
                e.op(op::F32_ADD);
                e.setf(rd)
            }
            return Ok(());
        }
        if u == 0 && opcode == 27 && size == 3 {
            e.dbits(rn);
            e.rget(R_VHI + rn);
            e.op(op::I64_ADD);
            e.setdbits(rd);
            return Ok(());
        }
        return bad();
    }
    // scalar shift by immediate (64-bit lanes only): 01 U 111110 immh immb opcode 1 Rn Rd
    if i & 0xDF80_0400 == 0x5F00_0400 && (i >> 22) & 1 == 1 {
        let imm = (i >> 16) & 127;
        let opcode = (i >> 11) & 31;
        match (u, opcode) {
            (1, 8 | 10) => {
                shift_insert(e, rd, rn, 3, imm, opcode == 10, false);
                return Ok(());
            }
            (0, 10) => {
                e.dbits(rn);
                e.i64c((imm - 64) as i64);
                e.op(op::I64_SHL)
            }
            (_, 0) => {
                let s = 128 - imm;
                if s >= 64 {
                    if u == 1 {
                        e.i64c(0)
                    } else {
                        e.dbits(rn);
                        e.i64c(63);
                        e.op(op::I64_SHR_S)
                    }
                } else {
                    e.dbits(rn);
                    e.i64c(s as i64);
                    e.op(if u == 1 { op::I64_SHR_U } else { op::I64_SHR_S })
                }
            }
            _ => return bad(),
        }
        e.setdbits(rd);
        return Ok(());
    }
    // scalar compare against zero, 64-bit: 01 U 11110 11 10000 opcode 10 Rn Rd
    if i & 0xDF3E_0C00 == 0x5E20_0800
        && size == 3
        && matches!((u, (i >> 12) & 31), (0, 8) | (1, 8) | (0, 9) | (1, 9) | (0, 10))
    {
        let opcode = (i >> 12) & 31;
        let cmp = match (u, opcode) {
            (0, 8) => op::I64_GT_S,
            (1, 8) => op::I64_GE_S,
            (0, 9) => op::I64_EQ,
            (1, 9) => op::I64_LE_S,
            (0, 10) => op::I64_LT_S,
            _ => return bad(),
        };
        e.i64c(0);
        e.dbits(rn);
        e.i64c(0);
        e.op(cmp);
        e.op(op::I64_EXTEND_I32_U);
        e.op(op::I64_SUB);
        e.setdbits(rd);
        return Ok(());
    }
    // fabd (scalar): 01 1 11110 1 sz 1 Rm 11010 1 Rn Rd
    if i & 0xFFA0_FC00 == 0x7EA0_D400 {
        let dbl = (i >> 22) & 1 == 1;
        e.fp(dbl, rn);
        e.fp(dbl, rm);
        e.fop(dbl, op::F32_SUB);
        e.fop(dbl, op::F32_ABS);
        e.setfp(dbl, rd);
        return Ok(());
    }
    // scalar two-reg misc / three-same for d registers (a few integer forms)
    if i & 0xDF20_0400 == 0x5E20_0400 && size == 3 {
        let opcode = (i >> 11) & 31;
        match (u, opcode) {
            (_, 6 | 7 | 17) => {
                // Scalar comparisons produce a full 64-bit mask and clear the upper half.
                e.i64c(0);
                e.dbits(rn);
                e.dbits(rm);
                match opcode {
                    6 => e.op(op::I64_GT_S + u as u8), // cmgt, cmhi
                    7 => e.op(op::I64_GE_S + u as u8), // cmge, cmhs
                    _ if u == 1 => e.op(op::I64_EQ),   // cmeq
                    _ => {
                        e.op(op::I64_AND);
                        e.i64c(0);
                        e.op(op::I64_NE)
                    } // cmtst
                }
                e.op(op::I64_EXTEND_I32_U);
                e.op(op::I64_SUB);
                e.setdbits(rd);
                return Ok(());
            }
            (0, 16) => {
                e.dbits(rn);
                e.dbits(rm);
                e.op(op::I64_ADD);
                e.setdbits(rd);
                return Ok(());
            }
            (1, 16) => {
                e.dbits(rn);
                e.dbits(rm);
                e.op(op::I64_SUB);
                e.setdbits(rd);
                return Ok(());
            }
            _ => return bad(),
        }
    }
    // scalar fp<->int in SIMD space: scvtf d,d (5E61D800) / ucvtf (7E61D800), fcvtzs d,d (5EE1B800)
    if i & 0xDFBF_FC00 == 0x5E21_D800 {
        let dbl = (i >> 22) & 1 == 1;
        if dbl {
            e.dbits(rn);
            e.op(if u == 1 { op::F64_CONVERT_I64_U } else { op::F64_CONVERT_I64_S });
            e.setd(rd)
        } else {
            e.dbits(rn);
            e.op(op::I32_WRAP_I64);
            e.op(if u == 1 { op::F32_CONVERT_I32_U } else { op::F32_CONVERT_I32_S });
            e.setf(rd)
        }
        return Ok(());
    }
    if i & 0xDFBF_FC00 == 0x5EA1_B800 {
        let dbl = (i >> 22) & 1 == 1;
        if dbl {
            e.d(rn);
            e.trunc_sat(if u == 1 { 7 } else { 6 });
            e.setdbits(rd)
        } else {
            e.f(rn);
            e.trunc_sat(if u == 1 { 1 } else { 0 });
            e.op(op::I64_EXTEND_I32_U);
            e.setdbits(rd)
        }
        return Ok(());
    }
    bad()
}
