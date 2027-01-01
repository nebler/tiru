//! Wasm code for decoded instructions: the emitter with the guest's registers and flags (`Em`), and the integer, memory
//! and scalar floating-point instructions. The vector ones are in `lanes`.
use crate::arch::a64::{
    ones, Addr, AtomicOp, Bitfield, Cond, CselOp, Extend, FmaOp, FpOp1, FpOp2, Insn, LoadExt, Logic, PostIndex, Reg,
    Reverse, Round, Shift, SysReg,
};
pub(crate) use crate::arch::a64::{Ctl, FLAGS, NREG, R_C, R_N, R_V, R_VHI, R_VLO, R_Z};
use crate::wasm::{op, simd, Emit, F32, F64, I32, I64, V128};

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
    /// registers read before they were written, and registers written, since `begin_insn` (to test `effects`)
    #[cfg(test)]
    pub(crate) touched: (u128, u128),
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
            #[cfg(test)]
            touched: (0, 0),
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
        #[cfg(test)]
        (self.touched = (0, 0));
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
        #[cfg(test)]
        (self.touched.0 |= (1 << r) & !self.touched.1);
        let l = self.local_of(r);
        self.lget(l)
    }
    pub(crate) fn rset(&mut self, r: usize) {
        #[cfg(test)]
        (self.touched.1 |= 1 << r);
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
    pub(crate) fn x(&mut self, n: Reg) {
        if n == 31 {
            self.i64c(0)
        } else {
            self.rget(n.into())
        }
    }
    pub(crate) fn xs(&mut self, n: Reg) {
        self.rget(n.into())
    }
    pub(crate) fn w(&mut self, n: Reg) {
        if n == 31 {
            self.i32c(0)
        } else {
            self.rget(n.into());
            self.op(op::I32_WRAP_I64)
        }
    }
    pub(crate) fn ws(&mut self, n: Reg) {
        self.rget(n.into());
        self.op(op::I32_WRAP_I64)
    }
    pub(crate) fn setx(&mut self, n: Reg) {
        if n == 31 {
            self.drop_()
        } else {
            self.rset(n.into())
        }
    }
    pub(crate) fn setxs(&mut self, n: Reg) {
        self.rset(n.into())
    }
    pub(crate) fn setw(&mut self, n: Reg) {
        if n == 31 {
            self.drop_()
        } else {
            self.op(op::I64_EXTEND_I32_U);
            self.rset(n.into())
        }
    }
    pub(crate) fn setws(&mut self, n: Reg) {
        self.op(op::I64_EXTEND_I32_U);
        self.rset(n.into())
    }
    pub(crate) fn reg(&mut self, sf: bool, n: Reg) {
        if sf {
            self.x(n)
        } else {
            self.w(n)
        }
    }
    pub(crate) fn regs(&mut self, sf: bool, n: Reg) {
        if sf {
            self.xs(n)
        } else {
            self.ws(n)
        }
    }
    pub(crate) fn setreg(&mut self, sf: bool, n: Reg) {
        if sf {
            self.setx(n)
        } else {
            self.setw(n)
        }
    }
    pub(crate) fn setregs(&mut self, sf: bool, n: Reg) {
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

    // ---- vector/fp register access ----
    pub(crate) fn d(&mut self, n: Reg) {
        self.rget(R_VLO + usize::from(n))
    }
    pub(crate) fn dbits(&mut self, n: Reg) {
        self.rget(R_VLO + usize::from(n));
        self.op(op::I64_REINTERPRET_F64)
    }
    pub(crate) fn f(&mut self, n: Reg) {
        self.rget(R_VLO + usize::from(n));
        self.op(op::I64_REINTERPRET_F64);
        self.op(op::I32_WRAP_I64);
        self.op(op::F32_REINTERPRET_I32)
    }
    pub(crate) fn fp(&mut self, dbl: bool, n: Reg) {
        if dbl {
            self.d(n)
        } else {
            self.f(n)
        }
    }
    pub(crate) fn zero_hi(&mut self, n: Reg) {
        self.i64c(0);
        self.rset(R_VHI + usize::from(n))
    }
    pub(crate) fn setd(&mut self, n: Reg) {
        self.rset(R_VLO + usize::from(n));
        self.zero_hi(n)
    }
    pub(crate) fn setdbits(&mut self, n: Reg) {
        self.op(op::F64_REINTERPRET_I64);
        self.rset(R_VLO + usize::from(n));
        self.zero_hi(n)
    }
    pub(crate) fn setf(&mut self, n: Reg) {
        self.op(op::I32_REINTERPRET_F32);
        self.op(op::I64_EXTEND_I32_U);
        self.op(op::F64_REINTERPRET_I64);
        self.rset(R_VLO + usize::from(n));
        self.zero_hi(n)
    }
    pub(crate) fn setfp(&mut self, dbl: bool, n: Reg) {
        if dbl {
            self.setd(n)
        } else {
            self.setf(n)
        }
    }
    pub(crate) fn fop(&mut self, dbl: bool, op32: u8) {
        self.op(if dbl { op32 + (op::F64_ADD - op::F32_ADD) } else { op32 })
    }
    pub(crate) fn v(&mut self, n: Reg) {
        self.rget(R_VLO + usize::from(n));
        self.op(op::I64_REINTERPRET_F64);
        self.simd(simd::I64X2_SPLAT);
        self.rget(R_VHI + usize::from(n));
        self.simd(simd::I64X2_REPLACE_LANE);
        self.op(1)
    }
    pub(crate) fn setv(&mut self, n: Reg) {
        let t = self.tmp(V128);
        self.ltee(t);
        self.simd(simd::I64X2_EXTRACT_LANE);
        self.op(0);
        self.op(op::F64_REINTERPRET_I64);
        self.rset(R_VLO + usize::from(n));
        self.lget(t);
        self.simd(simd::I64X2_EXTRACT_LANE);
        self.op(1);
        self.rset(R_VHI + usize::from(n));
    }
    // set from v128, zeroing the upper half when q == false
    pub(crate) fn setvq(&mut self, q: bool, n: Reg) {
        if q {
            self.setv(n)
        } else {
            self.simd(simd::I64X2_EXTRACT_LANE);
            self.op(0);
            self.setdbits(n)
        }
    }

    /// both halves of a vector register, separately
    pub(crate) fn hi(&mut self, n: Reg) {
        self.rget(R_VHI + usize::from(n))
    }
    pub(crate) fn set_hi(&mut self, n: Reg) {
        self.rset(R_VHI + usize::from(n))
    }
    pub(crate) fn set_lo(&mut self, n: Reg) {
        self.rset(R_VLO + usize::from(n))
    }

    // ---- memory ----
    /// load 1 << `size` bytes as an i64, from the address on the stack
    fn load_x(&mut self, size: u8, ext: LoadExt) {
        match (size, ext) {
            (0, LoadExt::Zero) => self.mem(op::I64_LOAD8_U),
            (0, LoadExt::Sign64) => self.mem(op::I64_LOAD8_S),
            (0, LoadExt::Sign32) => {
                self.mem(op::I32_LOAD8_S);
                self.op(op::I64_EXTEND_I32_U)
            }
            (1, LoadExt::Zero) => self.mem(op::I64_LOAD16_U),
            (1, LoadExt::Sign64) => self.mem(op::I64_LOAD16_S),
            (1, LoadExt::Sign32) => {
                self.mem(op::I32_LOAD16_S);
                self.op(op::I64_EXTEND_I32_U)
            }
            (2, LoadExt::Zero) => self.mem(op::I64_LOAD32_U),
            (2, _) => self.mem(op::I64_LOAD32_S),
            _ => self.mem(op::I64_LOAD),
        }
    }
    fn store_x(&mut self, size: u8) {
        self.mem(match size {
            0 => op::I64_STORE8,
            1 => op::I64_STORE16,
            2 => op::I64_STORE32,
            _ => op::I64_STORE,
        })
    }
    /// push the address in local `ta`, plus an offset
    pub(crate) fn at(&mut self, ta: u32, offset: i32) {
        self.lget(ta);
        if offset != 0 {
            self.i32c(offset);
            self.op(op::I32_ADD)
        }
    }
    /// load FP/SIMD register `n` (1 << `size` bytes)
    fn load_v(&mut self, size: u8, ta: u32, offset: i32, n: Reg) {
        self.at(ta, offset);
        match size {
            3 => {
                self.mem(op::F64_LOAD);
                self.setd(n)
            }
            4 => {
                self.mem(op::F64_LOAD);
                self.rset(R_VLO + usize::from(n));
                self.at(ta, offset + 8);
                self.mem(op::I64_LOAD);
                self.set_hi(n)
            }
            _ => {
                self.load_x(size, LoadExt::Zero);
                self.setdbits(n)
            }
        }
    }
    fn store_v(&mut self, size: u8, ta: u32, offset: i32, n: Reg) {
        self.at(ta, offset);
        match size {
            3 => {
                self.d(n);
                self.mem(op::F64_STORE)
            }
            4 => {
                self.d(n);
                self.mem(op::F64_STORE);
                self.at(ta, offset + 8);
                self.hi(n);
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
    fn addsub(&mut self, sf: bool, sub: bool, s: bool, rd: Reg, rd_sp: bool) {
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
            self.rset(R_N);
            self.lget(tr);
            self.cmp(sf, op::I32_EQZ);
            self.rset(R_Z);
            if sub {
                self.lget(ta);
                self.lget(tb);
                self.cmp(sf, op::I32_GE_U);
                self.rset(R_C);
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
                self.rset(R_C);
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
            self.rset(R_V);
        }
    }
    // stack: res (natural) -> res ; sets flags for logical op
    fn flags_logic(&mut self, sf: bool) {
        let t = Self::ity(sf);
        let tr = self.tmp(t);
        self.ltee(tr);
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
            self.rset(R_N);
            self.lget(tr);
            self.cmp(sf, op::I32_EQZ);
            self.rset(R_Z);
            self.i32c(0);
            self.rset(R_C);
            self.i32c(0);
            self.rset(R_V);
        }
    }
    fn rawcond(&mut self, c: Cond) {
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
    pub(crate) fn cond(&mut self, c: Cond) {
        if c >= 14 {
            self.i32c(1);
            return;
        }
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
    fn shifted(&mut self, sf: bool, rm: Reg, shift: Shift, amount: u8) {
        self.reg(sf, rm);
        if amount != 0 {
            self.kc(sf, amount.into());
            self.ar(sf, shift_op(shift))
        }
    }
    fn extended(&mut self, sf: bool, rm: Reg, ext: Extend, shift: u8) {
        self.x(rm);
        match ext {
            Extend::Uxtb | Extend::Uxth | Extend::Uxtw => {
                self.i64c([0xFF, 0xFFFF, 0xFFFF_FFFF][ext as usize]);
                self.op(op::I64_AND)
            }
            Extend::Sxtb => self.op(op::I64_EXTEND8_S),
            Extend::Sxth => self.op(op::I64_EXTEND16_S),
            Extend::Sxtw => self.op(op::I64_EXTEND32_S),
            Extend::Uxtx | Extend::Sxtx => {}
        }
        if shift != 0 {
            self.i64c(shift.into());
            self.op(op::I64_SHL)
        }
        if !sf {
            self.op(op::I32_WRAP_I64)
        }
    }
}

fn shift_op(shift: Shift) -> u8 {
    match shift {
        Shift::Lsl => op::I32_SHL,
        Shift::Lsr => op::I32_SHR_U,
        Shift::Asr => op::I32_SHR_S,
        Shift::Ror => op::I32_ROTR,
    }
}
fn logic_op(logic: Logic) -> u8 {
    match logic {
        Logic::And | Logic::Ands => op::I32_AND,
        Logic::Orr => op::I32_OR,
        Logic::Eor => op::I32_XOR,
    }
}
fn add_op(sub: bool) -> u8 {
    if sub {
        op::I32_SUB
    } else {
        op::I32_ADD
    }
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

fn fcmp_core(e: &mut Em, dbl: bool, rn: Reg, rm: Option<Reg>) {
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

/// Emit the code of an instruction. That of a branch only pushes its condition: where control goes is up to the caller
/// (see `Effects::ctl`).
pub(crate) fn lift(i: &Insn, e: &mut Em) {
    match *i {
        Insn::Unsupported | Insn::Nop | Insn::Svc | Insn::Brk => {}
        Insn::B { .. } | Insn::Bl { .. } | Insn::Br { .. } | Insn::Blr { .. } | Insn::Ret { .. } => {}
        Insn::BCond { cond, .. } => e.cond(cond),
        Insn::Cbz { sf, nonzero, rt, .. } => {
            e.reg(sf, rt);
            if sf || !nonzero {
                e.cmp(sf, op::I32_EQZ)
            }
            if sf && nonzero {
                e.op(op::I32_EQZ)
            }
        }
        Insn::Tbz { bit, set, rt, .. } => {
            e.x(rt);
            e.i64c(bit.into());
            e.op(op::I64_SHR_U);
            e.op(op::I32_WRAP_I64);
            e.i32c(1);
            e.op(op::I32_AND);
            if !set {
                e.op(op::I32_EQZ)
            }
        }
        Insn::Mrs { rt, sys } => {
            match sys {
                SysReg::Tpidr => e.gget(G_TPIDR),
                SysReg::Fpcr => e.gget(G_FPCR),
                SysReg::Fpsr => e.gget(G_FPSR),
                SysReg::Dczid => e.i64c(0x10),
                SysReg::Ctr => e.i64c(0x8444_C004),
                SysReg::Midr => e.i64c(0x610F_0000),
                SysReg::Nzcv => {
                    for (f, bit) in [(R_N, 31), (R_Z, 30), (R_C, 29), (R_V, 28)] {
                        e.rget(f);
                        e.i32c(bit);
                        e.op(op::I32_SHL);
                        if f != R_N {
                            e.op(op::I32_OR)
                        }
                    }
                    e.op(op::I64_EXTEND_I32_U)
                }
            }
            e.setx(rt)
        }
        Insn::Msr { rt, sys } => match sys {
            SysReg::Nzcv => {
                e.fsrc = FSrc::None;
                for (f, bit) in [(R_N, 31), (R_Z, 30), (R_C, 29), (R_V, 28)] {
                    e.w(rt);
                    e.i32c(bit);
                    e.op(op::I32_SHR_U);
                    e.i32c(1);
                    e.op(op::I32_AND);
                    e.rset(f)
                }
            }
            SysReg::Tpidr | SysReg::Fpcr | SysReg::Fpsr => {
                e.x(rt);
                e.gset(match sys {
                    SysReg::Tpidr => G_TPIDR,
                    SysReg::Fpcr => G_FPCR,
                    _ => G_FPSR,
                })
            }
            // (read-only: not decoded)
            SysReg::Dczid | SysReg::Ctr | SysReg::Midr => {}
        },

        Insn::Adr { rd, target, .. } => {
            e.addr64(target as i64);
            e.setx(rd)
        }
        Insn::AddSubImm { sf, sub, s, rd, rn, imm } => {
            e.regs(sf, rn);
            e.kc(sf, imm.into());
            e.addsub(sf, sub, s, rd, !s)
        }
        Insn::AddSubReg { sf, sub, s, rd, rn, rm, shift, amount } => {
            e.reg(sf, rn);
            e.shifted(sf, rm, shift, amount);
            e.addsub(sf, sub, s, rd, false)
        }
        Insn::AddSubExt { sf, sub, s, rd, rn, rm, ext, amount } => {
            e.regs(sf, rn);
            e.extended(sf, rm, ext, amount);
            e.addsub(sf, sub, s, rd, !s)
        }
        Insn::AddSubCarry { sf, sub, s, rd, rn, rm } => add_carry(e, sf, sub, s, rd, rn, rm),
        Insn::LogicImm { sf, op, rd, rn, mask } => {
            e.reg(sf, rn);
            e.kc(sf, mask);
            e.ar(sf, logic_op(op));
            if op == Logic::Ands {
                e.flags_logic(sf);
                e.setreg(sf, rd)
            } else {
                e.setregs(sf, rd)
            }
        }
        // MOV
        Insn::LogicReg { sf, op: Logic::Orr, invert: false, rd, rn: 31, rm, shift, amount } => {
            e.shifted(sf, rm, shift, amount);
            e.setreg(sf, rd)
        }
        Insn::LogicReg { sf, op, invert, rd, rn, rm, shift, amount } => {
            e.reg(sf, rn);
            e.shifted(sf, rm, shift, amount);
            if invert {
                e.kc(sf, !0);
                e.ar(sf, op::I32_XOR)
            }
            e.ar(sf, logic_op(op));
            if op == Logic::Ands {
                e.flags_logic(sf)
            }
            e.setreg(sf, rd)
        }
        Insn::MovImm { rd, value } => {
            e.i64c(value as i64);
            e.setx(rd)
        }
        Insn::Movk { sf, rd, imm, shift } => {
            e.x(rd);
            e.i64c((!(0xFFFF << shift) & ones(if sf { 64 } else { 32 })) as i64);
            e.op(op::I64_AND);
            e.i64c((u64::from(imm) << shift) as i64);
            e.op(op::I64_OR);
            e.setx(rd)
        }
        Insn::Bitfield { sf, op, rd, rn, immr, imms } => bitfield(e, sf, op, rd, rn, immr.into(), imms.into()),
        Insn::Extr { sf, rd, rn, rm, lsb } => {
            if lsb == 0 {
                e.reg(sf, rm)
            } else if rn == rm {
                e.shifted(sf, rm, Shift::Ror, lsb)
            } else {
                e.shifted(sf, rn, Shift::Lsl, if sf { 64 } else { 32 } - lsb);
                e.shifted(sf, rm, Shift::Lsr, lsb);
                e.ar(sf, op::I32_OR)
            }
            e.setreg(sf, rd)
        }
        Insn::CondCmp { sf, sub, cond, nzcv, rn, rhs, imm } => cond_cmp(e, sf, sub, cond, nzcv, rn, rhs, imm),
        Insn::Cset { sf, mask, cond, rd } => {
            if mask {
                e.kc(sf, 0)
            }
            e.cond(cond);
            if sf {
                e.op(op::I64_EXTEND_I32_U)
            }
            if mask {
                e.ar(sf, op::I32_SUB)
            }
            e.setreg(sf, rd)
        }
        Insn::CondSel { sf, op, cond, rd, rn, rm } => {
            e.reg(sf, rn);
            if op == CselOp::Negate {
                e.kc(sf, 0)
            }
            e.reg(sf, rm);
            match op {
                CselOp::Keep => {}
                CselOp::Increment => {
                    e.kc(sf, 1);
                    e.ar(sf, op::I32_ADD)
                }
                CselOp::Invert => {
                    e.kc(sf, !0);
                    e.ar(sf, op::I32_XOR)
                }
                CselOp::Negate => e.ar(sf, op::I32_SUB),
            }
            e.cond(cond);
            e.select();
            e.setreg(sf, rd)
        }
        Insn::Div { sf, signed, rd, rn, rm } => divide(e, sf, signed, rd, rn, rm),
        Insn::ShiftReg { sf, op, rd, rn, rm } => {
            e.reg(sf, rn);
            e.reg(sf, rm);
            e.ar(sf, shift_op(op));
            e.setreg(sf, rd)
        }
        Insn::Reverse { sf, op, rd, rn } => reverse(e, sf, op, rd, rn),
        Insn::CountLeading { sf, sign, rd, rn } => {
            e.tmp(I64);
            e.reg(sf, rn);
            if sign {
                e.shifted(sf, rn, Shift::Asr, 1);
                e.ar(sf, op::I32_XOR)
            }
            e.ar(sf, op::I32_CLZ);
            if sign {
                e.kc(sf, 1);
                e.ar(sf, op::I32_SUB)
            }
            e.setreg(sf, rd)
        }
        Insn::MulAdd { sf, sub, rd, rn, rm, ra } => {
            e.reg(sf, ra);
            e.reg(sf, rn);
            e.reg(sf, rm);
            e.ar(sf, op::I32_MUL);
            e.ar(sf, add_op(sub));
            e.setreg(sf, rd)
        }
        Insn::MulAddLong { signed, sub, rd, rn, rm, ra } => {
            let ext = if signed { Extend::Sxtw } else { Extend::Uxtw };
            e.x(ra);
            e.extended(true, rn, ext, 0);
            e.extended(true, rm, ext, 0);
            e.op(op::I64_MUL);
            e.ar(true, add_op(sub));
            e.setx(rd)
        }
        Insn::MulHigh { signed, rd, rn, rm } => {
            e.x(rn);
            e.x(rm);
            e.call(if signed { F_SMULH } else { F_UMULH });
            e.setx(rd)
        }

        Insn::Load { size, ext, rt, rn, addr } => {
            e.tmp(I32);
            // one access: the address stays on the operand stack
            let base = address(e, rn, addr);
            e.load_x(size, ext);
            e.setx(rt);
            write_back(e, rn, addr, base)
        }
        Insn::Store { size, rt, rn, addr } => {
            e.tmp(I32);
            let base = address(e, rn, addr);
            e.x(rt);
            e.store_x(size);
            write_back(e, rn, addr, base)
        }
        Insn::Prefetch { rn, addr } => {
            e.tmp(I32);
            let base = address(e, rn, addr);
            e.drop_();
            write_back(e, rn, addr, base)
        }
        Insn::LoadLit { size, ext, rt, at } => {
            let ta = literal(e, at);
            e.lget(ta);
            e.load_x(size, ext);
            e.setx(rt)
        }
        Insn::PrefetchLit { at } => {
            literal(e, at);
        }
        Insn::LoadPair { size, signed, rt, rt2, rn, addr } => {
            let ta = e.tmp(I32);
            let base = address(e, rn, addr);
            e.lset(ta);
            let ext = if signed { LoadExt::Sign64 } else { LoadExt::Zero };
            load_two(e, size, ext, ta, rt, rt2);
            write_back(e, rn, addr, base)
        }
        Insn::StorePair { size, rt, rt2, rn, addr } => {
            let ta = e.tmp(I32);
            let base = address(e, rn, addr);
            e.lset(ta);
            store_two(e, size, ta, rt, rt2);
            write_back(e, rn, addr, base)
        }
        // The guest has one thread, so nothing can come between a load and a store: exclusive stores succeed.
        Insn::LoadExclusive { size, rt, rn } => {
            let ta = base_address(e, rn);
            e.lget(ta);
            e.load_x(size, LoadExt::Zero);
            e.setx(rt)
        }
        Insn::StoreExclusive { size, rt, rn, status } => {
            let ta = base_address(e, rn);
            e.lget(ta);
            e.x(rt);
            e.store_x(size);
            if let Some(rs) = status {
                e.i64c(0);
                e.setx(rs)
            }
        }
        Insn::LoadExclusivePair { size, rt, rt2, rn } => {
            let ta = base_address(e, rn);
            load_two(e, size, LoadExt::Zero, ta, rt, rt2)
        }
        Insn::StoreExclusivePair { size, rt, rt2, rn, status } => {
            let ta = base_address(e, rn);
            store_two(e, size, ta, rt, rt2);
            e.i64c(0);
            e.setx(status)
        }
        Insn::CompareSwap { size, rs, rt, rn } => {
            let ta = base_address(e, rn);
            let told = e.tmp(I64);
            e.lget(ta);
            e.load_x(size, LoadExt::Zero);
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
            e.setx(rs)
        }
        Insn::Atomic { size, op, rs, rt, rn } => atomic(e, size, op, rs, rt, rn),
        Insn::VLoad { size, rt, rn, addr } => {
            let ta = e.tmp(I32);
            let base = address(e, rn, addr);
            e.lset(ta);
            e.load_v(size, ta, 0, rt);
            write_back(e, rn, addr, base)
        }
        Insn::VStore { size, rt, rn, addr } => {
            let ta = e.tmp(I32);
            let base = address(e, rn, addr);
            e.lset(ta);
            e.store_v(size, ta, 0, rt);
            write_back(e, rn, addr, base)
        }
        Insn::VLoadLit { size, rt, at } => {
            let ta = literal(e, at);
            e.load_v(size, ta, 0, rt)
        }
        Insn::VLoadPair { size, rt, rt2, rn, addr } => {
            let ta = e.tmp(I32);
            let base = address(e, rn, addr);
            e.lset(ta);
            e.load_v(size, ta, 0, rt);
            e.load_v(size, ta, 1 << size, rt2);
            write_back(e, rn, addr, base)
        }
        Insn::VStorePair { size, rt, rt2, rn, addr } => {
            let ta = e.tmp(I32);
            let base = address(e, rn, addr);
            e.lset(ta);
            e.store_v(size, ta, 0, rt);
            e.store_v(size, ta, 1 << size, rt2);
            write_back(e, rn, addr, base)
        }
        Insn::Structs { load, q, size, count, interleaved, rt, rn, post } => {
            let ta = struct_address(e, rn);
            let regs = (0..count).map(|k| (rt + k) % 32);
            match (interleaved, load) {
                (false, _) => {
                    let (size, bytes) = if q { (4, 16) } else { (3, 8) };
                    for (r, offset) in regs.zip((0..).step_by(bytes)) {
                        if load {
                            e.load_v(size, ta, offset, r)
                        } else {
                            e.store_v(size, ta, offset, r)
                        }
                    }
                }
                (true, true) if count == 2 && e.ld2_shuffle => load_two_structs(e, q, size, ta, rt),
                (true, true) => load_structs(e, q, size, ta, regs),
                (true, false) => store_structs(e, q, size, ta, regs),
            }
            post_index(e, rn, post)
        }
        Insn::StructLane { load, size, lane, count, rt, rn, post } => {
            let ta = struct_address(e, rn);
            for k in 0..count {
                let r = (rt + k) % 32;
                if load {
                    e.v(r)
                }
                e.at(ta, i32::from(k) << size);
                if load {
                    e.mem(LANE_LOAD[usize::from(size)]);
                    e.simd(simd::REPLACE_LANE[usize::from(size)]);
                    e.op(lane);
                    e.setv(r)
                } else {
                    e.v(r);
                    e.simd(simd::EXTRACT_LANE_U[usize::from(size)]);
                    e.op(lane);
                    e.mem(LANE_STORE[usize::from(size)])
                }
            }
            post_index(e, rn, post)
        }
        Insn::StructRepeat { q, size, count, rt, rn, post } => {
            let ta = struct_address(e, rn);
            for k in 0..count {
                e.at(ta, i32::from(k) << size);
                e.mem(LANE_LOAD[usize::from(size)]);
                e.simd(simd::SPLAT[usize::from(size)]);
                e.setvq(q, (rt + k) % 32)
            }
            post_index(e, rn, post)
        }

        Insn::Fma { dbl, op, rd, rn, rm, ra } => {
            // Relaxed fused multiply-add on lane 0. The operands are negated, not the result, as in the architecture: a
            // default NaN (inf * 0) stays positive, and the sign of an exact zero sum is right.
            let negate_a = matches!(op, FmaOp::Nmadd | FmaOp::Nmsub);
            for (r, negate) in [(rn, op == FmaOp::Nmadd), (rm, false), (ra, negate_a)] {
                e.fp(dbl, r);
                if negate {
                    e.fop(dbl, op::F32_NEG)
                }
                e.simd(if dbl { simd::F64X2_SPLAT } else { simd::F32X4_SPLAT })
            }
            e.simd(match (op, dbl) {
                (FmaOp::Msub, false) => simd::F32X4_RELAXED_NMADD,
                (FmaOp::Msub, true) => simd::F64X2_RELAXED_NMADD,
                (_, false) => simd::F32X4_RELAXED_MADD,
                (_, true) => simd::F64X2_RELAXED_MADD,
            });
            e.simd(if dbl { simd::F64X2_EXTRACT_LANE } else { simd::F32X4_EXTRACT_LANE });
            e.op(0);
            e.setfp(dbl, rd)
        }
        Insn::Fp1 { dbl, op, rd, rn } => {
            e.fp(dbl, rn);
            match op {
                FpOp1::Mov => {}
                FpOp1::Abs => e.fop(dbl, op::F32_ABS),
                FpOp1::Neg => e.fop(dbl, op::F32_NEG),
                FpOp1::Sqrt => e.fop(dbl, op::F32_SQRT),
                FpOp1::Rint(mode) => round(e, dbl, mode),
                FpOp1::Convert => e.op(if dbl { op::F32_DEMOTE_F64 } else { op::F64_PROMOTE_F32 }),
            }
            e.setfp(dbl != (op == FpOp1::Convert), rd)
        }
        Insn::Fp2 { dbl, op, rd, rn, rm } => {
            if let FpOp2::MaxNum | FpOp2::MinNum = op {
                max_num(e, dbl, op == FpOp2::MinNum, rn, rm)
            } else {
                e.fp(dbl, rn);
                e.fp(dbl, rm);
                e.fop(
                    dbl,
                    match op {
                        FpOp2::Mul | FpOp2::NegMul => op::F32_MUL,
                        FpOp2::Div => op::F32_DIV,
                        FpOp2::Add => op::F32_ADD,
                        FpOp2::Sub => op::F32_SUB,
                        FpOp2::Max | FpOp2::MaxNum => op::F32_MAX,
                        FpOp2::Min | FpOp2::MinNum => op::F32_MIN,
                    },
                );
                if op == FpOp2::NegMul {
                    e.fop(dbl, op::F32_NEG)
                }
            }
            e.setfp(dbl, rd)
        }
        Insn::FmovImm { dbl, rd, imm } => {
            let bits = crate::arch::a64::fp_imm(imm);
            e.i64c(if dbl { bits as i64 } else { (f64::from_bits(bits) as f32).to_bits().into() });
            e.setdbits(rd)
        }
        Insn::Fcmp { dbl, rn, rm } => fcmp_core(e, dbl, rn, rm),
        Insn::Fccmp { dbl, cond, nzcv, rn, rm } => {
            let holds = e.tmp(I32);
            let result = [(); 4].map(|()| e.tmp(I32));
            e.cond(cond);
            e.lset(holds);
            let mat = std::mem::replace(&mut e.mat, true);
            fcmp_core(e, dbl, rn, Some(rm));
            e.mat = mat;
            for (k, t) in result.into_iter().enumerate() {
                let flag = e.local_of(R_N + k);
                e.lget(flag);
                e.i32c(((nzcv >> (3 - k)) & 1).into());
                e.lget(holds);
                e.select();
                e.lset(t)
            }
            for (k, t) in result.into_iter().enumerate() {
                e.lget(t);
                e.rset(R_N + k)
            }
            e.fsrc = FSrc::None
        }
        Insn::Fcsel { dbl, cond, rd, rn, rm } => {
            e.fp(dbl, rn);
            e.fp(dbl, rm);
            e.cond(cond);
            e.select();
            e.setfp(dbl, rd)
        }
        Insn::IntToFp { sf, dbl, unsigned, fbits, rd, rn } => {
            e.reg(sf, rn);
            let convert = if dbl { op::F64_CONVERT_I32_S } else { op::F32_CONVERT_I32_S };
            e.op(convert + if sf { 2 } else { 0 } + u8::from(unsigned));
            if fbits != 0 {
                scale(e, dbl, -i32::from(fbits))
            }
            e.setfp(dbl, rd)
        }
        Insn::FpToInt { sf, dbl, unsigned, round: mode, fbits, rd, rn } => {
            e.fp(dbl, rn);
            if fbits != 0 {
                scale(e, dbl, fbits.into())
            }
            // (the conversion itself rounds toward zero)
            if mode != Round::Zero {
                round(e, dbl, mode)
            }
            e.trunc_sat(if sf { 4 } else { 0 } + if dbl { 2 } else { 0 } + u8::from(unsigned));
            e.setreg(sf, rd)
        }
        Insn::FmovToGpr { sf, high, rd, rn } => {
            if high {
                e.hi(rn)
            } else {
                e.dbits(rn)
            }
            if !sf {
                e.i64c(0xFFFF_FFFF);
                e.op(op::I64_AND)
            }
            e.setx(rd)
        }
        Insn::FmovFromGpr { sf, high, rd, rn } => {
            e.x(rn);
            if !sf {
                e.i64c(0xFFFF_FFFF);
                e.op(op::I64_AND)
            }
            if high {
                e.set_hi(rd)
            } else {
                e.setdbits(rd)
            }
        }
        Insn::Simd(ref i) => crate::lanes::lift(i, e),
    }
}

// ---- integer ----

fn bitfield(e: &mut Em, sf: bool, op: Bitfield, rd: Reg, rn: Reg, r: u32, s: u32) {
    let size = if sf { 64 } else { 32 };
    let constant_op = |e: &mut Em, op: u8, v: u64| {
        e.kc(sf, v);
        e.ar(sf, op)
    };
    match op {
        Bitfield::Ubfm => {
            e.reg(sf, rn);
            if s >= r {
                if r != 0 {
                    constant_op(e, op::I32_SHR_U, r.into())
                }
                if s - r + 1 < size {
                    constant_op(e, op::I32_AND, ones(s - r + 1))
                }
            } else {
                constant_op(e, op::I32_AND, ones(s + 1));
                constant_op(e, op::I32_SHL, (size - r).into())
            }
        }
        Bitfield::Sbfm => {
            e.reg(sf, rn);
            constant_op(e, op::I32_SHL, (size - 1 - s).into());
            constant_op(e, op::I32_SHR_S, if s >= r { size - 1 - s + r } else { r - s - 1 }.into())
        }
        Bitfield::Bfm => {
            let (mask, shift, amount) = if s >= r {
                (ones(s - r + 1), op::I32_SHR_U, r)
            } else {
                (ones(s + 1) << (size - r), op::I32_SHL, size - r)
            };
            e.reg(sf, rd);
            constant_op(e, op::I32_AND, !mask);
            e.reg(sf, rn);
            constant_op(e, shift, amount.into());
            constant_op(e, op::I32_AND, mask);
            e.ar(sf, op::I32_OR)
        }
    }
    e.setreg(sf, rd)
}

/// ADC, ADCS, SBC and SBCS: subtraction adds the inverted operand
fn add_carry(e: &mut Em, sf: bool, sub: bool, s: bool, rd: Reg, rn: Reg, rm: Reg) {
    if !s {
        e.reg(sf, rn);
        e.reg(sf, rm);
        if sub {
            e.kc(sf, !0);
            e.ar(sf, op::I32_XOR)
        }
        e.ar(sf, op::I32_ADD);
        e.rget(R_C);
        if sf {
            e.op(op::I64_EXTEND_I32_U)
        }
        e.ar(sf, op::I32_ADD);
        e.setreg(sf, rd);
        return;
    }
    let ta = e.tmp(I64);
    let tb = e.tmp(I64);
    let ts = e.tmp(I64);
    let tr = e.tmp(I64);
    let tc = e.tmp(I32);
    // 32-bit operands are zero-extended, so that the carry ends up in bit 32
    let low_half = |e: &mut Em| {
        e.i64c(0xFFFF_FFFF);
        e.op(op::I64_AND)
    };
    e.rget(R_C);
    e.lset(tc);
    e.x(rn);
    if !sf {
        low_half(e)
    }
    e.lset(ta);
    e.x(rm);
    if sub {
        e.i64c(-1);
        e.op(op::I64_XOR)
    }
    if !sf {
        low_half(e)
    }
    e.lset(tb);
    e.lget(ta);
    e.lget(tb);
    e.op(op::I64_ADD);
    if sf {
        e.ltee(ts)
    }
    e.lget(tc);
    e.op(op::I64_EXTEND_I32_U);
    e.op(op::I64_ADD);
    if sf {
        e.lset(tr);
        // either addition wraps around
        e.lget(ts);
        e.lget(ta);
        e.op(op::I64_LT_U);
        e.lget(tr);
        e.lget(ts);
        e.op(op::I64_LT_U);
        e.op(op::I32_OR);
        e.rset(R_C)
    } else {
        e.lset(ts);
        e.lget(ts);
        e.i64c(32);
        e.op(op::I64_SHR_U);
        e.op(op::I32_WRAP_I64);
        e.rset(R_C);
        e.lget(ts);
        low_half(e);
        e.lset(tr)
    }
    // overflow: the result's sign differs from that of both operands
    e.lget(ta);
    e.lget(tr);
    e.op(op::I64_XOR);
    e.lget(tb);
    e.lget(tr);
    e.op(op::I64_XOR);
    e.op(op::I64_AND);
    if sf {
        e.i64c(0);
        e.op(op::I64_LT_S)
    } else {
        e.i64c(0x8000_0000);
        e.op(op::I64_AND);
        e.op(op::I64_EQZ);
        e.op(op::I32_EQZ)
    }
    e.rset(R_V);
    e.lget(tr);
    if sf {
        e.i64c(0);
        e.op(op::I64_LT_S)
    } else {
        e.i64c(31);
        e.op(op::I64_SHR_U);
        e.op(op::I32_WRAP_I64)
    }
    e.rset(R_N);
    e.lget(tr);
    e.op(op::I64_EQZ);
    e.rset(R_Z);
    e.lget(tr);
    e.setx(rd);
    e.fsrc = FSrc::None
}

/// CCMP and CCMN: the flags of a comparison if the condition holds, else `nzcv`
#[allow(clippy::too_many_arguments)]
fn cond_cmp(e: &mut Em, sf: bool, sub: bool, cond: Cond, nzcv: u8, rn: Reg, rhs: u8, imm: bool) {
    let t = Em::ity(sf);
    let tc = e.tmp(I32);
    let ta = e.tmp(t);
    let tb = e.tmp(t);
    let tr = e.tmp(t);
    e.cond(cond);
    e.lset(tc);
    e.reg(sf, rn);
    e.lset(ta);
    if imm {
        e.kc(sf, rhs.into())
    } else {
        e.reg(sf, rhs)
    }
    e.lset(tb);
    e.lget(ta);
    e.lget(tb);
    e.ar(sf, add_op(sub));
    e.lset(tr);
    // stack: the flag of the comparison
    let set = |e: &mut Em, flag: usize| {
        e.i32c(((nzcv >> (R_V - flag)) & 1).into());
        e.lget(tc);
        e.select();
        e.rset(flag)
    };
    e.lget(tr);
    e.kc(sf, 0);
    e.cmp(sf, op::I32_LT_S);
    set(e, R_N);
    e.lget(tr);
    e.cmp(sf, op::I32_EQZ);
    set(e, R_Z);
    if sub {
        e.lget(ta);
        e.lget(tb);
        e.cmp(sf, op::I32_GE_U)
    } else {
        e.lget(tr);
        e.lget(ta);
        e.cmp(sf, op::I32_LT_U)
    }
    set(e, R_C);
    for (x, y) in if sub { [(ta, tb), (ta, tr)] } else { [(ta, tr), (tb, tr)] } {
        e.lget(x);
        e.lget(y);
        e.ar(sf, op::I32_XOR)
    }
    e.ar(sf, op::I32_AND);
    e.kc(sf, 0);
    e.cmp(sf, op::I32_LT_S);
    set(e, R_V);
    e.fsrc = FSrc::None
}

/// Division by zero gives 0, and that of the lowest number by -1 wraps around; both trap in Wasm.
fn divide(e: &mut Em, sf: bool, signed: bool, rd: Reg, rn: Reg, rm: Reg) {
    let t = Em::ity(sf);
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
    if signed {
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
        e.end()
    } else {
        e.lget(ta);
        e.lget(tb);
        e.ar(sf, op::I32_DIV_U)
    }
    e.end();
    e.setreg(sf, rd)
}

/// RBIT, REV, REV16 and REV32: swap neighbouring groups of bits, in growing sizes
fn reverse(e: &mut Em, sf: bool, op: Reverse, rd: Reg, rn: Reg) {
    let tx = e.tmp(I64);
    e.x(rn);
    e.lset(tx);
    let swaps: &[(u64, i64)] = &[
        (0x5555_5555_5555_5555, 1),
        (0x3333_3333_3333_3333, 2),
        (0x0F0F_0F0F_0F0F_0F0F, 4),
        (0x00FF_00FF_00FF_00FF, 8),
        (0x0000_FFFF_0000_FFFF, 16),
    ];
    for &(mask, distance) in match op {
        Reverse::Rbit => swaps,
        Reverse::Rev16 => &swaps[3..4],
        Reverse::Rev32 | Reverse::Rev64 => &swaps[3..],
    } {
        e.lget(tx);
        e.i64c(mask as i64);
        e.op(op::I64_AND);
        e.i64c(distance);
        e.op(op::I64_SHL);
        e.lget(tx);
        e.i64c(distance);
        e.op(op::I64_SHR_U);
        e.i64c(mask as i64);
        e.op(op::I64_AND);
        e.op(op::I64_OR);
        e.lset(tx)
    }
    e.lget(tx);
    if sf && matches!(op, Reverse::Rbit | Reverse::Rev64) {
        // swap the halves
        e.i64c(32);
        e.op(op::I64_ROTL)
    }
    if !sf {
        e.i64c(0xFFFF_FFFF);
        e.op(op::I64_AND)
    }
    e.setx(rd)
}

// ---- memory ----

/// Push the 32-bit address of an access. If the base register changes, its new value (or for `Post`, the old one) is in
/// the local returned.
fn address(e: &mut Em, rn: Reg, addr: Addr) -> u32 {
    let base = e.tmp(I64);
    e.xs(rn);
    match addr {
        Addr::Offset(offset) | Addr::Pre(offset) if offset != 0 => {
            e.i64c(offset.into());
            e.op(op::I64_ADD)
        }
        Addr::Offset(_) | Addr::Pre(_) | Addr::Post(_) => {}
        Addr::Index { rm, ext, shift } => {
            e.extended(true, rm, ext, shift);
            e.op(op::I64_ADD)
        }
    }
    if addr.writes_back() {
        e.ltee(base)
    }
    e.op(op::I32_WRAP_I64);
    base
}

/// after an access: set the base register if it changes
fn write_back(e: &mut Em, rn: Reg, addr: Addr, base: u32) {
    if !addr.writes_back() {
        return;
    }
    e.lget(base);
    if let Addr::Post(offset) = addr {
        e.i64c(offset.into());
        e.op(op::I64_ADD)
    }
    e.setxs(rn)
}

/// the address in `rn`, in a local
fn base_address(e: &mut Em, rn: Reg) -> u32 {
    let ta = e.tmp(I32);
    e.xs(rn);
    e.op(op::I32_WRAP_I64);
    e.lset(ta);
    ta
}

/// the address of a literal, in a local
fn literal(e: &mut Em, at: u64) -> u32 {
    let ta = e.tmp(I32);
    e.addr32(at as i64);
    e.lset(ta);
    ta
}

fn load_two(e: &mut Em, size: u8, ext: LoadExt, ta: u32, rt: Reg, rt2: Reg) {
    for (r, offset) in [(rt, 0), (rt2, 1 << size)] {
        e.at(ta, offset);
        e.load_x(size, ext);
        e.setx(r)
    }
}

fn store_two(e: &mut Em, size: u8, ta: u32, rt: Reg, rt2: Reg) {
    for (r, offset) in [(rt, 0), (rt2, 1 << size)] {
        e.at(ta, offset);
        e.x(r);
        e.store_x(size)
    }
}

fn atomic(e: &mut Em, size: u8, op: AtomicOp, rs: Reg, rt: Reg, rn: Reg) {
    let ta = e.tmp(I32);
    e.tmp(I64);
    let told = e.tmp(I64);
    e.xs(rn);
    e.op(op::I32_WRAP_I64);
    e.lset(ta);
    e.lget(ta);
    e.load_x(size, LoadExt::Zero);
    e.lset(told);
    e.lget(ta);
    if op != AtomicOp::Swap {
        e.lget(told)
    }
    e.x(rs);
    match op {
        AtomicOp::Swap => {}
        AtomicOp::Add => e.op(op::I64_ADD),
        AtomicOp::Clear => {
            e.i64c(-1);
            e.op(op::I64_XOR);
            e.op(op::I64_AND)
        }
        AtomicOp::Xor => e.op(op::I64_XOR),
        AtomicOp::Set => e.op(op::I64_OR),
    }
    e.store_x(size);
    e.lget(told);
    e.setx(rt)
}

// loads and stores of a lane, by log2 of its size in bytes
const LANE_LOAD: [u8; 4] = [op::I32_LOAD8_U, op::I32_LOAD16_U, op::I32_LOAD, op::I64_LOAD];
const LANE_STORE: [u8; 4] = [op::I32_STORE8, op::I32_STORE16, op::I32_STORE, op::I64_STORE];

fn struct_address(e: &mut Em, rn: Reg) -> u32 {
    e.tmp(I32);
    base_address(e, rn)
}

fn post_index(e: &mut Em, rn: Reg, post: PostIndex) {
    if post == PostIndex::None {
        return;
    }
    e.xs(rn);
    match post {
        PostIndex::Reg(rm) => e.x(rm),
        PostIndex::Bytes(n) => e.i64c(n.into()),
        PostIndex::None => {}
    }
    e.op(op::I64_ADD);
    e.setxs(rn)
}

/// LD2 with one or two 128-bit loads and a shuffle per register. (sqlite's balance() runs this about 3 million times per
/// 300,000 inserts.)
fn load_two_structs(e: &mut Em, q: bool, size: u8, ta: u32, rt: Reg) {
    let a = e.tmp(V128);
    let b = e.tmp(V128);
    for (offset, t) in [(0, a), (16, b)].into_iter().take(if q { 2 } else { 1 }) {
        e.at(ta, offset);
        e.simd(simd::V128_LOAD);
        e.op(0);
        e.op(0);
        e.lset(t)
    }
    let (esize, bytes) = (1u8 << size, if q { 16 } else { 8 });
    for r in 0..2 {
        e.lget(a);
        e.lget(if q { b } else { a });
        e.simd(simd::I8X16_SHUFFLE);
        for j in 0..16 {
            e.op(if j < bytes { (j / esize * 2 + r) * esize + j % esize } else { 0 })
        }
        e.setvq(q, (rt + r) % 32)
    }
}

/// the offset of a structure's member, in bytes
fn member(lane: u8, count: usize, register: usize, size: u8) -> i32 {
    ((usize::from(lane) * count + register) << size) as i32
}

fn load_structs(e: &mut Em, q: bool, size: u8, ta: u32, regs: impl ExactSizeIterator<Item = Reg>) {
    let count = regs.len();
    for (k, r) in regs.enumerate() {
        e.i64c(0);
        e.simd(simd::I64X2_SPLAT);
        for lane in 0..if q { 16 } else { 8 } >> size {
            e.lget(ta);
            e.i32c(member(lane, count, k, size));
            e.op(op::I32_ADD);
            e.mem(LANE_LOAD[usize::from(size)]);
            e.simd(simd::REPLACE_LANE[usize::from(size)]);
            e.op(lane)
        }
        e.setvq(q, r)
    }
}

fn store_structs(e: &mut Em, q: bool, size: u8, ta: u32, regs: impl ExactSizeIterator<Item = Reg>) {
    let count = regs.len();
    for (k, r) in regs.enumerate() {
        let t = e.tmp(V128);
        e.v(r);
        e.lset(t);
        for lane in 0..if q { 16 } else { 8 } >> size {
            e.lget(ta);
            e.i32c(member(lane, count, k, size));
            e.op(op::I32_ADD);
            e.lget(t);
            e.simd(simd::EXTRACT_LANE_U[usize::from(size)]);
            e.op(lane);
            e.mem(LANE_STORE[usize::from(size)])
        }
    }
}

// ---- floating point ----

/// round the number on the stack to an integer
pub(crate) fn round(e: &mut Em, dbl: bool, mode: Round) {
    match mode {
        Round::Nearest => e.fop(dbl, op::F32_NEAREST),
        Round::Up => e.fop(dbl, op::F32_CEIL),
        Round::Down => e.fop(dbl, op::F32_FLOOR),
        Round::Zero => e.fop(dbl, op::F32_TRUNC),
        Round::Away => round_away(e, dbl),
    }
}

/// multiply the number on the stack by a power of two
pub(crate) fn scale(e: &mut Em, dbl: bool, exponent: i32) {
    let factor = 2f64.powi(exponent);
    if dbl {
        e.f64c(factor)
    } else {
        e.f32c(factor as f32)
    }
    e.fop(dbl, op::F32_MUL)
}

/// FMAXNM and FMINNM: a quiet NaN facing a number is replaced by that number. Otherwise (numbers, two NaNs, or a
/// signalling NaN) the result is that of FMAX and FMIN, which propagate the NaN quieted.
fn max_num(e: &mut Em, dbl: bool, min: bool, rn: Reg, rm: Reg) {
    let t = if dbl { F64 } else { F32 };
    let ta = e.tmp(t);
    let tb = e.tmp(t);
    e.fp(dbl, rn);
    e.lset(ta);
    e.fp(dbl, rm);
    e.lset(tb);
    let (na, nb) = (e.tmp(t), e.tmp(t));
    for (x, y, result) in [(ta, tb, na), (tb, ta, nb)] {
        e.lget(y);
        e.lget(x);
        e.lget(x);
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
        e.lget(y);
        e.lget(y);
        e.op(if dbl { op::F64_EQ } else { op::F32_EQ });
        e.op(op::I32_AND);
        e.select();
        e.lset(result)
    }
    e.lget(na);
    e.lget(nb);
    e.fop(dbl, if min { op::F32_MIN } else { op::F32_MAX })
}
