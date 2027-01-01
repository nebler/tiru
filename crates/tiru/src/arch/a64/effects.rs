//! What an instruction reads and writes, and where control goes after it.
use super::insn::*;
use super::{FLAGS, R_C, R_N, R_V, R_VHI, R_VLO, R_Z};

/// where control goes after an instruction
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

/// Register sets are bit masks (see `R_VLO` and the like). Calls, returns and system calls only list what the
/// instruction itself does; what crosses the boundary is a matter of calling conventions, and for `crate::dataflow`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct Effects {
    pub(crate) ctl: Ctl,
    /// registers read before they are written, and registers written
    pub(crate) uses: u128,
    pub(crate) defs: u128,
    /// conditions tested (a bit per code), and whether the flags are also read in another way
    pub(crate) cond_uses: u16,
    pub(crate) raw_flags: bool,
}

/// a general register where 31 is the zero register
fn x(r: Reg) -> u128 {
    if r == 31 {
        0
    } else {
        1 << r
    }
}
/// a general register where 31 is the stack pointer
fn xsp(r: Reg) -> u128 {
    1 << r
}
/// the lower and the upper half of a vector register
fn lo(r: Reg) -> u128 {
    1 << (R_VLO + usize::from(r))
}
fn hi(r: Reg) -> u128 {
    1 << (R_VHI + usize::from(r))
}
fn v(r: Reg) -> u128 {
    lo(r) | hi(r)
}
/// `count` vector registers from `r` on
fn vs(r: Reg, count: u8) -> u128 {
    (0..count).fold(0, |all, k| all | v((r + k) % 32))
}
/// a vector register accessed with 1 << `size` bytes
fn sized(r: Reg, size: u8) -> u128 {
    if size == 4 {
        v(r)
    } else {
        lo(r)
    }
}
fn flag_if(s: bool) -> u128 {
    if s {
        FLAGS
    } else {
        0
    }
}

/// the flags that a condition depends on
fn tested(cond: Cond) -> u128 {
    match cond >> 1 {
        0 => 1 << R_Z,
        1 => 1 << R_C,
        2 => 1 << R_N,
        3 => 1 << R_V,
        4 => (1 << R_C) | (1 << R_Z),
        5 => (1 << R_N) | (1 << R_V),
        6 => (1 << R_N) | (1 << R_V) | (1 << R_Z),
        _ => 0,
    }
}

impl Addr {
    fn uses(self) -> u128 {
        match self {
            Addr::Index { rm, .. } => x(rm),
            _ => 0,
        }
    }
    /// whether the access changes its base register
    pub(crate) fn writes_back(self) -> bool {
        matches!(self, Addr::Pre(_) | Addr::Post(_))
    }
}

impl VArg {
    fn uses(self) -> u128 {
        match self {
            VArg::Vector(r) | VArg::Lane(r, _) => v(r),
        }
    }
}

pub(crate) fn effects(i: &Insn) -> Effects {
    let ctl = match *i {
        Insn::B { target } => Ctl::Jump(target),
        Insn::Bl { target } => Ctl::Call(target),
        Insn::BCond { target, .. } | Insn::Cbz { target, .. } | Insn::Tbz { target, .. } => Ctl::Cond(target),
        Insn::Br { rn } => Ctl::JumpReg(rn),
        Insn::Blr { rn } => Ctl::CallReg(rn),
        Insn::Ret { rn } => Ctl::Ret(rn),
        Insn::Svc => Ctl::Svc,
        Insn::Brk | Insn::Unsupported => Ctl::Trap,
        _ => Ctl::Next,
    };
    let (uses, defs) = registers(i);
    let cond = match *i {
        Insn::BCond { cond, .. }
        | Insn::CondCmp { cond, .. }
        | Insn::CondSel { cond, .. }
        | Insn::Cset { cond, .. }
        | Insn::Fccmp { cond, .. }
        | Insn::Fcsel { cond, .. } => Some(cond),
        _ => None,
    };
    let raw_flags = matches!(i, Insn::AddSubCarry { .. } | Insn::Mrs { sys: SysReg::Nzcv, .. });
    Effects { ctl, uses: uses | cond.map_or(0, tested), defs, cond_uses: cond.map_or(0, |c| 1 << c), raw_flags }
}

/// registers read and written, except for flags read through a condition
fn registers(i: &Insn) -> (u128, u128) {
    // the address of an access, and the base register if it changes
    let access = |rn: Reg, addr: Addr| (xsp(rn) | addr.uses(), if addr.writes_back() { xsp(rn) } else { 0 });
    let post = |rn: Reg, post: PostIndex| match post {
        PostIndex::None => (xsp(rn), 0),
        PostIndex::Bytes(_) => (xsp(rn), xsp(rn)),
        PostIndex::Reg(rm) => (xsp(rn) | x(rm), xsp(rn)),
    };
    let fp = |uses: u128, rd: Reg| (uses, v(rd));
    match *i {
        Insn::Unsupported | Insn::Nop | Insn::Svc | Insn::Brk => (0, 0),
        Insn::B { .. } | Insn::Bl { .. } | Insn::BCond { .. } => (0, 0),
        Insn::Br { .. } | Insn::Blr { .. } | Insn::Ret { .. } => (0, 0),
        Insn::Cbz { rt, .. } | Insn::Tbz { rt, .. } => (x(rt), 0),
        Insn::Mrs { rt, sys } => (flag_if(sys == SysReg::Nzcv), x(rt)),
        Insn::Msr { rt, sys } => (x(rt), flag_if(sys == SysReg::Nzcv)),

        Insn::Adr { rd, .. } | Insn::MovImm { rd, .. } | Insn::Cset { rd, .. } => (0, x(rd)),
        Insn::AddSubImm { s: true, rd, rn, .. } => (xsp(rn), x(rd) | FLAGS),
        Insn::AddSubImm { rd, rn, .. } => (xsp(rn), xsp(rd)),
        Insn::AddSubReg { s, rd, rn, rm, .. } => (x(rn) | x(rm), x(rd) | flag_if(s)),
        Insn::AddSubExt { s: true, rd, rn, rm, .. } => (xsp(rn) | x(rm), x(rd) | FLAGS),
        Insn::AddSubExt { rd, rn, rm, .. } => (xsp(rn) | x(rm), xsp(rd)),
        Insn::AddSubCarry { s, rd, rn, rm, .. } => (x(rn) | x(rm) | (1 << R_C), x(rd) | flag_if(s)),
        Insn::LogicImm { op: Logic::Ands, rd, rn, .. } => (x(rn), x(rd) | FLAGS),
        Insn::LogicImm { rd, rn, .. } => (x(rn), xsp(rd)),
        Insn::LogicReg { op, rd, rn, rm, .. } => (x(rn) | x(rm), x(rd) | flag_if(op == Logic::Ands)),
        Insn::Movk { rd, .. } => (x(rd), x(rd)),
        Insn::Bitfield { op: Bitfield::Bfm, rd, rn, .. } => (x(rd) | x(rn), x(rd)),
        Insn::Bitfield { rd, rn, .. } | Insn::Reverse { rd, rn, .. } | Insn::CountLeading { rd, rn, .. } => {
            (x(rn), x(rd))
        }
        Insn::CondCmp { rn, rhs, imm, .. } => (x(rn) | if imm { 0 } else { x(rhs) }, FLAGS),
        // the low half of the register pair is rm
        Insn::Extr { rd, rm, lsb: 0, .. } => (x(rm), x(rd)),
        Insn::Extr { rd, rn, rm, .. }
        | Insn::CondSel { rd, rn, rm, .. }
        | Insn::Div { rd, rn, rm, .. }
        | Insn::ShiftReg { rd, rn, rm, .. }
        | Insn::MulHigh { rd, rn, rm, .. } => (x(rn) | x(rm), x(rd)),
        Insn::MulAdd { rd, rn, rm, ra, .. } | Insn::MulAddLong { rd, rn, rm, ra, .. } => (x(rn) | x(rm) | x(ra), x(rd)),

        Insn::Load { rt, rn, addr, .. } => {
            let (uses, defs) = access(rn, addr);
            (uses, defs | x(rt))
        }
        Insn::Store { rt, rn, addr, .. } => {
            let (uses, defs) = access(rn, addr);
            (uses | x(rt), defs)
        }
        Insn::Prefetch { rn, addr } => access(rn, addr),
        Insn::LoadLit { rt, .. } => (0, x(rt)),
        Insn::PrefetchLit { .. } => (0, 0),
        Insn::LoadPair { rt, rt2, rn, addr, .. } => {
            let (uses, defs) = access(rn, addr);
            (uses, defs | x(rt) | x(rt2))
        }
        Insn::StorePair { rt, rt2, rn, addr, .. } => {
            let (uses, defs) = access(rn, addr);
            (uses | x(rt) | x(rt2), defs)
        }
        Insn::LoadExclusive { rt, rn, .. } => (xsp(rn), x(rt)),
        Insn::StoreExclusive { rt, rn, status, .. } => (xsp(rn) | x(rt), status.map_or(0, x)),
        Insn::LoadExclusivePair { rt, rt2, rn, .. } => (xsp(rn), x(rt) | x(rt2)),
        Insn::StoreExclusivePair { rt, rt2, rn, status, .. } => (xsp(rn) | x(rt) | x(rt2), x(status)),
        Insn::CompareSwap { rs, rt, rn, .. } => (xsp(rn) | x(rs) | x(rt), x(rs)),
        Insn::Atomic { rs, rt, rn, .. } => (xsp(rn) | x(rs), x(rt)),
        Insn::VLoad { rt, rn, addr, .. } => {
            let (uses, defs) = access(rn, addr);
            (uses, defs | v(rt))
        }
        Insn::VStore { size, rt, rn, addr } => {
            let (uses, defs) = access(rn, addr);
            (uses | sized(rt, size), defs)
        }
        Insn::VLoadLit { rt, .. } => (0, v(rt)),
        Insn::VLoadPair { rt, rt2, rn, addr, .. } => {
            let (uses, defs) = access(rn, addr);
            (uses, defs | v(rt) | v(rt2))
        }
        Insn::VStorePair { size, rt, rt2, rn, addr } => {
            let (uses, defs) = access(rn, addr);
            (uses | sized(rt, size) | sized(rt2, size), defs)
        }
        Insn::Structs { load, q, count, interleaved, rt, rn, post: p, .. } => {
            let (uses, defs) = post(rn, p);
            if load {
                (uses, defs | vs(rt, count))
            } else {
                let stored = vs(rt, count);
                // ST1 stores the halves it needs, the others extract lanes from whole registers
                let halves = if q || interleaved { stored } else { stored & LOWER_HALVES };
                (uses | halves, defs)
            }
        }
        Insn::StructLane { load, count, rt, rn, post: p, .. } => {
            let (uses, defs) = post(rn, p);
            (uses | vs(rt, count), defs | if load { vs(rt, count) } else { 0 })
        }
        Insn::StructRepeat { count, rt, rn, post: p, .. } => {
            let (uses, defs) = post(rn, p);
            (uses, defs | vs(rt, count))
        }

        Insn::Fma { rd, rn, rm, ra, .. } => fp(lo(rn) | lo(rm) | lo(ra), rd),
        Insn::Fp1 { rd, rn, .. } => fp(lo(rn), rd),
        Insn::Fp2 { rd, rn, rm, .. } | Insn::Fcsel { rd, rn, rm, .. } => fp(lo(rn) | lo(rm), rd),
        Insn::FmovImm { rd, .. } => fp(0, rd),
        Insn::Fcmp { rn, rm, .. } => (lo(rn) | rm.map_or(0, lo), FLAGS),
        Insn::Fccmp { rn, rm, .. } => (lo(rn) | lo(rm), FLAGS),
        Insn::IntToFp { rd, rn, .. } | Insn::FmovFromGpr { high: false, rd, rn, .. } => fp(x(rn), rd),
        Insn::FmovFromGpr { rd, rn, .. } => (x(rn), hi(rd)),
        Insn::FpToInt { rd, rn, .. } | Insn::FmovToGpr { high: false, rd, rn, .. } => (lo(rn), x(rd)),
        Insn::FmovToGpr { rd, rn, .. } => (hi(rn), x(rd)),
        Insn::Simd(ref i) => vector_registers(i),
    }
}

const LOWER_HALVES: u128 = 0xFFFF_FFFF << R_VLO;

fn vector_registers(i: &Simd) -> (u128, u128) {
    // narrowing operations with Q set (XTN2 and so on) write the upper half and keep the lower one
    let narrow = |rd: Reg, lanes: Lanes| if lanes.q && !lanes.scalar { hi(rd) } else { v(rd) };
    match *i {
        Simd::MovImm { rd, .. } => (0, v(rd)),
        Simd::BitImm { q, rd, .. } => (if q { v(rd) } else { lo(rd) }, v(rd)),
        Simd::DupLane { lanes: Lanes { scalar: true, size: 3, .. }, rd, rn, lane } => {
            (if lane == 0 { lo(rn) } else { hi(rn) }, v(rd))
        }
        Simd::DupLane { rd, rn, .. } => (v(rn), v(rd)),
        Simd::DupGpr { rd, rn, .. } => (x(rn), v(rd)),
        Simd::LaneToGpr { rd, rn, .. } => (v(rn), x(rd)),
        Simd::GprToLane { rd, rn, .. } => (x(rn) | v(rd), v(rd)),
        Simd::LaneToLane { rd, rn, .. } => (v(rn) | v(rd), v(rd)),
        Simd::Tbl { keep, tables, rd, rn, rm, .. } => (vs(rn, tables) | v(rm) | if keep { v(rd) } else { 0 }, v(rd)),
        Simd::Ext { rd, rn, rm, .. } | Simd::Permute { rd, rn, rm, .. } => (v(rn) | v(rm), v(rd)),
        Simd::Logic { op, rd, rn, rm, .. } => {
            let keeps = matches!(op, VLogic::Bsl | VLogic::Bit | VLogic::Bif);
            (v(rn) | v(rm) | if keeps { v(rd) } else { 0 }, v(rd))
        }
        Simd::Int3 { op, lanes, rd, rn, rm, .. } => {
            let all = v(rn) | rm.uses();
            let uses = match op {
                IntOp3::Mla | IntOp3::Mls | IntOp3::Aba => all | v(rd),
                // scalar forms in general registers' style
                IntOp3::Add | IntOp3::Sub | IntOp3::Cmp(_) if lanes.scalar => all & LOWER_HALVES,
                _ => all,
            };
            (uses, v(rd))
        }
        Simd::Int2 { op, lanes, rd, rn, .. } => match op {
            IntOp2::Adalp | IntOp2::Suqadd => (v(rn) | v(rd), v(rd)),
            IntOp2::CmpZero(_) if lanes.scalar => (lo(rn), v(rd)),
            IntOp2::Xtn | IntOp2::Qxtn | IntOp2::Qxtun => (v(rn), narrow(rd, lanes)),
            _ => (v(rn), v(rd)),
        },
        Simd::Long { op, rd, rn, rm, .. } => {
            let accumulates =
                matches!(op, LongOp::Mlal | LongOp::Mlsl | LongOp::Abal | LongOp::Qdmlal | LongOp::Qdmlsl);
            (v(rn) | rm.uses() | if accumulates { v(rd) } else { 0 }, v(rd))
        }
        Simd::NarrowHigh { lanes, rd, rn, rm, .. } => (v(rn) | v(rm), narrow(rd, lanes)),
        Simd::Shift { op, unsigned, lanes, rd, rn, amount } => {
            let all_bits = usize::from(amount) == lanes.bits();
            match op {
                // these two do not depend on the source
                ShiftOp::Shr if lanes.scalar && unsigned && all_bits => (0, v(rd)),
                ShiftOp::Sri if all_bits => (v(rd), v(rd)),
                ShiftOp::Shr | ShiftOp::Shl if lanes.scalar => (lo(rn), v(rd)),
                ShiftOp::Sra | ShiftOp::Rsra | ShiftOp::Sri | ShiftOp::Sli => (v(rn) | v(rd), v(rd)),
                ShiftOp::Shrn
                | ShiftOp::Rshrn
                | ShiftOp::Qshrn
                | ShiftOp::Qrshrn
                | ShiftOp::Qshrun
                | ShiftOp::Qrshrun => (v(rn), narrow(rd, lanes)),
                _ => (v(rn), v(rd)),
            }
        }
        Simd::AddPair { rd, rn }
        | Simd::Addv { rd, rn, .. }
        | Simd::Addlv { rd, rn, .. }
        | Simd::MinMaxv { rd, rn, .. }
        | Simd::FpMinMaxv { rd, rn, .. }
        | Simd::FixedToFp { rd, rn, .. }
        | Simd::FpToFixed { rd, rn, .. } => (v(rn), v(rd)),
        Simd::Fp3 { op, lanes, rd, rn, rm } => {
            let uses = match (op, rm) {
                (FpLaneOp3::Mla | FpLaneOp3::Mls, _) => v(rn) | rm.uses() | v(rd),
                (FpLaneOp3::Abd, _) if lanes.scalar => (v(rn) | rm.uses()) & LOWER_HALVES,
                (FpLaneOp3::Mul, VArg::Lane(rm, lane)) => {
                    let factor = match lane {
                        _ if !lanes.dbl() => v(rm),
                        0 => lo(rm),
                        _ => hi(rm),
                    };
                    factor | if lanes.scalar { lo(rn) } else { v(rn) }
                }
                _ => v(rn) | rm.uses(),
            };
            (uses, v(rd))
        }
        Simd::FpPair { rd, rn, rm, .. } => (v(rn) | v(rm), v(rd)),
        Simd::Fp2 { op, lanes, rd, rn } => match op {
            FpLaneOp2::Narrow => (v(rn), narrow(rd, lanes)),
            FpLaneOp2::ToInt { round: Round::Zero, .. } | FpLaneOp2::FromInt { .. } if lanes.scalar => (lo(rn), v(rd)),
            _ => (v(rn), v(rd)),
        },
    }
}
