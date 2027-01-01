//! Instruction words to `Insn`. The layout follows the encoding index of the Arm manual: bits 28 to 25 select a group.
use super::insn::*;
use super::simd;

/// field: the `n` bits of `w` from bit `lsb` on
pub(super) fn bits(w: u32, lsb: u32, n: u32) -> u32 {
    (w >> lsb) & ((1 << n) - 1)
}
pub(super) fn bit(w: u32, k: u32) -> bool {
    (w >> k) & 1 == 1
}
/// the register field at bit `lsb`
pub(super) fn reg(w: u32, lsb: u32) -> Reg {
    bits(w, lsb, 5) as Reg
}
/// the same as `bits`, sign-extended
fn signed(w: u32, lsb: u32, n: u32) -> i32 {
    (w << (32 - lsb - n)) as i32 >> (32 - n)
}
fn pc_relative(pc: u64, offset: i32, scale: u32) -> u64 {
    pc.wrapping_add((i64::from(offset) << scale) as u64)
}
fn shift_kind(w: u32) -> Shift {
    [Shift::Lsl, Shift::Lsr, Shift::Asr, Shift::Ror][(w & 3) as usize]
}
fn extend_kind(w: u32) -> Extend {
    use super::Extend::*;
    [Uxtb, Uxth, Uxtw, Uxtx, Sxtb, Sxth, Sxtw, Sxtx][(w & 7) as usize]
}

/// the instruction `word` at address `pc`
pub(crate) fn decode(word: u32, pc: u64) -> Insn {
    let insn = match bits(word, 25, 4) {
        8 | 9 => immediate(word, pc),
        10 | 11 => system(word, pc),
        4 | 6 | 12 | 14 => memory(word, pc),
        5 | 13 => register(word),
        7 | 15 => float(word),
        _ => None,
    };
    insn.unwrap_or(Insn::Unsupported)
}

/// data processing with an immediate
fn immediate(w: u32, pc: u64) -> Option<Insn> {
    let (sf, rd, rn, opc) = (bit(w, 31), reg(w, 0), reg(w, 5), bits(w, 29, 2));
    let size = if sf { 64 } else { 32 };
    Some(match bits(w, 23, 3) {
        0 | 1 => {
            let offset = (signed(w, 5, 19) << 2) | bits(w, 29, 2) as i32;
            let (base, scale) = if sf { (pc & !0xFFF, 12) } else { (pc, 0) };
            Insn::Adr { page: sf, rd, target: pc_relative(base, offset, scale) }
        }
        2 => {
            let imm = bits(w, 10, 12) << if bit(w, 22) { 12 } else { 0 };
            Insn::AddSubImm { sf, sub: bit(w, 30), s: bit(w, 29), rd, rn, imm }
        }
        4 => {
            let n = bits(w, 22, 1);
            if !sf && n == 1 {
                return None;
            }
            let mask = bitmask(n, bits(w, 10, 6), bits(w, 16, 6), size)?;
            Insn::LogicImm { sf, op: logic(opc), rd, rn, mask }
        }
        5 => {
            let (imm, shift) = (bits(w, 5, 16) as u16, 16 * bits(w, 21, 2) as u8);
            if !sf && shift > 16 {
                return None;
            }
            let value = u64::from(imm) << shift;
            match opc {
                0 => Insn::MovImm { rd, value: !value & ones(size) },
                2 => Insn::MovImm { rd, value },
                3 => Insn::Movk { sf, rd, imm, shift },
                _ => return None,
            }
        }
        6 => {
            let (immr, imms) = (bits(w, 16, 6), bits(w, 10, 6));
            if bit(w, 22) != sf || immr >= size || imms >= size {
                return None;
            }
            let op = match opc {
                0 => Bitfield::Sbfm,
                1 => Bitfield::Bfm,
                2 => Bitfield::Ubfm,
                _ => return None,
            };
            Insn::Bitfield { sf, op, rd, rn, immr: immr as u8, imms: imms as u8 }
        }
        7 => {
            let lsb = bits(w, 10, 6);
            if bit(w, 21) || opc != 0 || bit(w, 22) != sf || lsb >= size {
                return None;
            }
            Insn::Extr { sf, rd, rn, rm: reg(w, 16), lsb: lsb as u8 }
        }
        _ => return None,
    })
}

fn logic(opc: u32) -> Logic {
    [Logic::And, Logic::Orr, Logic::Eor, Logic::Ands][opc as usize]
}

/// the immediate of AND and the like: a rotated run of ones, repeated
fn bitmask(n: u32, imms: u32, immr: u32, size: u32) -> Option<u64> {
    let len = ((n << 6) | (!imms & 0x3F)).checked_ilog2()?;
    let esize = 1u32 << len;
    let (s, r) = (imms & (esize - 1), immr & (esize - 1));
    if esize > size || s == esize - 1 {
        return None;
    }
    let run = ones(s + 1);
    let element = if r == 0 { run } else { ((run >> r) | (run << (esize - r))) & ones(esize) };
    Some((0..size).step_by(esize as usize).fold(0, |all, k| all | (element << k)))
}

/// branches and system instructions
fn system(w: u32, pc: u64) -> Option<Insn> {
    let (rt, rn) = (reg(w, 0), reg(w, 5));
    if w & 0x7C00_0000 == 0x1400_0000 {
        let target = pc_relative(pc, signed(w, 0, 26), 2);
        return Some(if bit(w, 31) { Insn::Bl { target } } else { Insn::B { target } });
    }
    let target = pc_relative(pc, signed(w, 5, 19), 2);
    if w & 0x7E00_0000 == 0x3400_0000 {
        return Some(Insn::Cbz { sf: bit(w, 31), nonzero: bit(w, 24), rt, target });
    }
    if w & 0x7E00_0000 == 0x3600_0000 {
        let bit_number = (bits(w, 31, 1) << 5) | bits(w, 19, 5);
        let target = pc_relative(pc, signed(w, 5, 14), 2);
        return Some(Insn::Tbz { bit: bit_number as u8, set: bit(w, 24), rt, target });
    }
    if w & 0xFF00_0010 == 0x5400_0000 {
        return Some(Insn::BCond { cond: bits(w, 0, 4) as Cond, target });
    }
    match w & 0xFFE0_001F {
        0xD400_0001 => return Some(Insn::Svc),
        0xD420_0000 => return Some(Insn::Brk),
        _ => {}
    }
    // hints; barriers
    if matches!(w & 0xFFFF_F01F, 0xD503_201F | 0xD503_301F) {
        return Some(Insn::Nop);
    }
    match w & 0xFFF0_0000 {
        0xD530_0000 => {
            let sys = match bits(w, 5, 15) {
                0x5E82 => SysReg::Tpidr,
                0x5A20 => SysReg::Fpcr,
                0x5A21 => SysReg::Fpsr,
                0x5A10 => SysReg::Nzcv,
                0x5807 => SysReg::Dczid,
                0x5801 => SysReg::Ctr,
                0x4000 => SysReg::Midr,
                _ => return None,
            };
            return Some(Insn::Mrs { rt, sys });
        }
        0xD510_0000 => {
            let sys = match bits(w, 5, 15) {
                0x5E82 => SysReg::Tpidr,
                0x5A20 => SysReg::Fpcr,
                0x5A21 => SysReg::Fpsr,
                0x5A10 => SysReg::Nzcv,
                _ => return None,
            };
            return Some(Insn::Msr { rt, sys });
        }
        _ => {}
    }
    match w & 0xFFFF_FC1F {
        0xD61F_0000 => Some(Insn::Br { rn }),
        0xD63F_0000 => Some(Insn::Blr { rn }),
        0xD65F_0000 => Some(Insn::Ret { rn }),
        _ => None,
    }
}

/// loads and stores
fn memory(w: u32, pc: u64) -> Option<Insn> {
    if w & 0x3F00_0000 == 0x0800_0000 {
        return exclusive(w);
    }
    let (rt, rt2, rn, size, v) = (reg(w, 0), reg(w, 10), reg(w, 5), bits(w, 30, 2), bit(w, 26));
    if w & 0x3B00_0000 == 0x1800_0000 {
        let at = pc_relative(pc, signed(w, 5, 19), 2);
        return Some(match (v, size) {
            (true, 3) => return None,
            (true, _) => Insn::VLoadLit { size: size as u8 + 2, rt, at },
            (false, 0) => Insn::LoadLit { size: 2, ext: LoadExt::Zero, rt, at },
            (false, 1) => Insn::LoadLit { size: 3, ext: LoadExt::Zero, rt, at },
            (false, 2) => Insn::LoadLit { size: 2, ext: LoadExt::Sign64, rt, at },
            (false, _) => Insn::PrefetchLit { at },
        });
    }
    match w & 0x3A00_0000 {
        0x2800_0000 => {
            let (mode, load) = (bits(w, 23, 2), bit(w, 22));
            // LDPSW has no non-temporal form and no store
            if size == 3 || !v && size == 1 && (!load || mode == 0) {
                return None;
            }
            let scale = 2 + if v { size } else { size >> 1 };
            let offset = signed(w, 15, 7) << scale;
            let addr = match mode {
                1 => Addr::Post(offset),
                3 => Addr::Pre(offset),
                _ => Addr::Offset(offset),
            };
            let scale = scale as u8;
            Some(match (v, load) {
                (false, true) => Insn::LoadPair { size: scale, signed: size == 1, rt, rt2, rn, addr },
                (false, false) => Insn::StorePair { size: scale, rt, rt2, rn, addr },
                (true, true) => Insn::VLoadPair { size: scale, rt, rt2, rn, addr },
                (true, false) => Insn::VStorePair { size: scale, rt, rt2, rn, addr },
            })
        }
        0x3800_0000 => single(w),
        _ if matches!(w & 0xBF00_0000, 0x0C00_0000 | 0x0D00_0000) => structures(w),
        _ => None,
    }
}

/// Exclusive, acquire and release accesses, and compare and swap.
fn exclusive(w: u32) -> Option<Insn> {
    let (rt, rt2, rn, rs, size) = (reg(w, 0), reg(w, 10), reg(w, 5), reg(w, 16), bits(w, 30, 2) as u8);
    let (ordered, load, pair) = (bit(w, 23), bit(w, 22), bit(w, 21));
    Some(match (pair, load) {
        (false, true) => Insn::LoadExclusive { size, rt, rn },
        (false, false) => Insn::StoreExclusive { size, rt, rn, status: (!ordered).then_some(rs) },
        (true, true) if !ordered && size >= 2 => Insn::LoadExclusivePair { size, rt, rt2, rn },
        (true, false) if !ordered && size >= 2 => Insn::StoreExclusivePair { size, rt, rt2, rn, status: rs },
        _ if ordered && rt2 == 31 => Insn::CompareSwap { size, rs, rt, rn },
        _ => return None,
    })
}

/// loads and stores of one register, and atomic operations
fn single(w: u32) -> Option<Insn> {
    let (rt, rn, rm, v) = (reg(w, 0), reg(w, 5), reg(w, 16), bit(w, 26));
    let (size, opc) = (bits(w, 30, 2), bits(w, 22, 2));
    let scale = match (v, opc & 2 != 0) {
        (true, true) if size != 0 => return None,
        (true, true) => 4,
        _ => size,
    };
    let addr = if bit(w, 24) {
        Addr::Offset((bits(w, 10, 12) << scale) as i32)
    } else if !bit(w, 21) {
        let offset = signed(w, 12, 9);
        match bits(w, 10, 2) {
            0 => Addr::Offset(offset),
            1 => Addr::Post(offset),
            // the unprivileged forms
            2 if !v => Addr::Offset(offset),
            3 => Addr::Pre(offset),
            _ => return None,
        }
    } else if bits(w, 10, 2) == 2 {
        if !bit(w, 14) {
            return None;
        }
        Addr::Index { rm, ext: extend_kind(w >> 13), shift: if bit(w, 12) { scale as u8 } else { 0 } }
    } else if bits(w, 10, 2) == 0 && !v {
        let op = match bits(w, 12, 4) {
            0 => AtomicOp::Add,
            1 => AtomicOp::Clear,
            2 => AtomicOp::Xor,
            3 => AtomicOp::Set,
            8 => AtomicOp::Swap,
            _ => return None,
        };
        return Some(Insn::Atomic { size: size as u8, op, rs: rm, rt, rn });
    } else {
        return None;
    };
    let size = scale as u8;
    Some(match opc {
        _ if v && opc & 1 == 1 => Insn::VLoad { size, rt, rn, addr },
        _ if v => Insn::VStore { size, rt, rn, addr },
        0 => Insn::Store { size, rt, rn, addr },
        1 => Insn::Load { size, ext: LoadExt::Zero, rt, rn, addr },
        2 if size == 3 => Insn::Prefetch { rn, addr },
        2 => Insn::Load { size, ext: LoadExt::Sign64, rt, rn, addr },
        _ if size >= 2 => return None,
        _ => Insn::Load { size, ext: LoadExt::Sign32, rt, rn, addr },
    })
}

/// LD1-LD4, ST1-ST4 and LD1R-LD4R
fn structures(w: u32) -> Option<Insn> {
    let (rt, rn, rm, size) = (reg(w, 0), reg(w, 5), reg(w, 16), bits(w, 10, 2));
    let (q, load, writeback) = (bit(w, 30), bit(w, 22), bit(w, 23));
    let post = |bytes: u32| match (writeback, rm) {
        (false, _) => PostIndex::None,
        (true, 31) => PostIndex::Bytes(bytes as u8),
        (true, _) => PostIndex::Reg(rm),
    };
    if !bit(w, 24) {
        let (count, interleaved) = match bits(w, 12, 4) {
            7 => (1, false),
            10 => (2, false),
            6 => (3, false),
            2 => (4, false),
            8 => (2, true),
            4 => (3, true),
            0 => (4, true),
            _ => return None,
        };
        if interleaved && !q && size == 3 {
            return None;
        }
        let post = post(count * if q { 16 } else { 8 });
        return Some(Insn::Structs { load, q, size: size as u8, count: count as u8, interleaved, rt, rn, post });
    }
    let (opcode, s) = (bits(w, 13, 3), bits(w, 12, 1));
    let count = 1 + bits(w, 21, 1) + 2 * (opcode & 1);
    if opcode >= 6 {
        if !load || s != 0 || !writeback && rm != 0 {
            return None;
        }
        return Some(Insn::StructRepeat { q, size: size as u8, count: count as u8, rt, rn, post: post(count << size) });
    }
    // the lane number takes the bits that the lane size leaves over
    let position = (u32::from(q) << 3) | (s << 2) | size;
    let (size, lane) = match (opcode >> 1, size) {
        (0, _) => (0, position),
        (1, 0 | 2) => (1, position >> 1),
        (2, 0) => (2, position >> 2),
        (2, 1) if s == 0 => (3, position >> 3),
        _ => return None,
    };
    let post = post(count << size);
    Some(Insn::StructLane { load, size, lane: lane as u8, count: count as u8, rt, rn, post })
}

/// data processing with registers
fn register(w: u32) -> Option<Insn> {
    let (sf, sub, s) = (bit(w, 31), bit(w, 30), bit(w, 29));
    let (rd, rn, rm, ra) = (reg(w, 0), reg(w, 5), reg(w, 16), reg(w, 10));
    let imm6 = bits(w, 10, 6);
    if !bit(w, 28) {
        let (shift, amount) = (shift_kind(w >> 22), imm6 as u8);
        let amount_ok = sf || amount < 32;
        return match (bit(w, 24), bit(w, 21)) {
            (false, invert) if amount_ok => {
                Some(Insn::LogicReg { sf, op: logic(bits(w, 29, 2)), invert, rd, rn, rm, shift, amount })
            }
            (true, false) if amount_ok && shift != Shift::Ror => {
                Some(Insn::AddSubReg { sf, sub, s, rd, rn, rm, shift, amount })
            }
            (true, true) if bits(w, 22, 2) == 0 && amount & 7 <= 4 => {
                Some(Insn::AddSubExt { sf, sub, s, rd, rn, rm, ext: extend_kind(w >> 13), amount: amount & 7 })
            }
            _ => None,
        };
    }
    Some(match bits(w, 21, 4) {
        0 if imm6 == 0 => Insn::AddSubCarry { sf, sub, s, rd, rn, rm },
        2 if s && !bit(w, 10) && !bit(w, 4) => Insn::CondCmp {
            sf,
            sub,
            cond: bits(w, 12, 4) as Cond,
            nzcv: bits(w, 0, 4) as u8,
            rn,
            rhs: rm,
            imm: bit(w, 11),
        },
        4 if !s && !bit(w, 11) => {
            let (cond, second) = (bits(w, 12, 4) as Cond, bit(w, 10));
            // (with the conditions that are always true, the result is rn: 0)
            if rn == 31 && rm == 31 && second != sub && cond < cond::AL {
                Insn::Cset { sf, mask: sub, cond: cond ^ 1, rd }
            } else {
                let op = match (sub, second) {
                    (false, false) => CselOp::Keep,
                    (false, true) => CselOp::Increment,
                    (true, false) => CselOp::Invert,
                    (true, true) => CselOp::Negate,
                };
                Insn::CondSel { sf, op, cond, rd, rn, rm }
            }
        }
        6 if s => return None,
        6 if !sub => match imm6 {
            2 | 3 => Insn::Div { sf, signed: imm6 == 3, rd, rn, rm },
            8..=11 => Insn::ShiftReg { sf, op: shift_kind(imm6), rd, rn, rm },
            _ => return None,
        },
        // one source
        6 if rm == 0 => match imm6 {
            0 => Insn::Reverse { sf, op: Reverse::Rbit, rd, rn },
            1 => Insn::Reverse { sf, op: Reverse::Rev16, rd, rn },
            2 => Insn::Reverse { sf, op: Reverse::Rev32, rd, rn },
            3 if sf => Insn::Reverse { sf, op: Reverse::Rev64, rd, rn },
            4 | 5 => Insn::CountLeading { sf, sign: imm6 == 5, rd, rn },
            _ => return None,
        },
        8..=15 if !sub && !s => {
            let (sub, unsigned) = (bit(w, 15), bit(w, 23));
            match bits(w, 21, 3) {
                0 => Insn::MulAdd { sf, sub, rd, rn, rm, ra },
                1 | 5 => Insn::MulAddLong { signed: !unsigned, sub, rd, rn, rm, ra },
                2 | 6 => Insn::MulHigh { signed: !unsigned, rd, rn, rm },
                _ => return None,
            }
        }
        _ => return None,
    })
}

/// floating point and SIMD
fn float(w: u32) -> Option<Insn> {
    let (rd, rn, rm, ra) = (reg(w, 0), reg(w, 5), reg(w, 16), reg(w, 10));
    let (sf, dbl, known_type) = (bit(w, 31), bit(w, 22), !bit(w, 23));
    if w & 0x5F00_0000 == 0x1F00_0000 {
        let op = match (bit(w, 21), bit(w, 15)) {
            (false, false) => FmaOp::Madd,
            (false, true) => FmaOp::Msub,
            (true, false) => FmaOp::Nmadd,
            (true, true) => FmaOp::Nmsub,
        };
        return (known_type && !sf).then_some(Insn::Fma { dbl, op, rd, rn, rm, ra });
    }
    if w & 0x5F00_0000 != 0x1E00_0000 {
        return simd::decode(w).map(Insn::Simd);
    }
    if bit(w, 29) {
        return None;
    }
    let (rmode, opcode) = (bits(w, 19, 2), bits(w, 16, 3));
    let unsigned = opcode & 1 == 1;
    if !bit(w, 21) {
        let fbits = 64 - bits(w, 10, 6) as u8;
        return match (rmode, opcode) {
            _ if !known_type => None,
            (0, 2 | 3) => Some(Insn::IntToFp { sf, dbl, unsigned, fbits, rd, rn }),
            (3, 0 | 1) => Some(Insn::FpToInt { sf, dbl, unsigned, round: Round::Zero, fbits, rd, rn }),
            _ => None,
        };
    }
    if bits(w, 10, 6) == 0 {
        return Some(match (rmode, opcode) {
            (1, 6) if sf && bits(w, 22, 2) == 2 => Insn::FmovToGpr { sf, high: true, rd, rn },
            (1, 7) if sf && bits(w, 22, 2) == 2 => Insn::FmovFromGpr { sf, high: true, rd, rn },
            _ if !known_type => return None,
            (0, 2 | 3) => Insn::IntToFp { sf, dbl, unsigned, fbits: 0, rd, rn },
            (0, 6) if dbl == sf => Insn::FmovToGpr { sf, high: false, rd, rn },
            (0, 7) if dbl == sf => Insn::FmovFromGpr { sf, high: false, rd, rn },
            (_, 0 | 1) | (0, 4 | 5) => {
                let round = match rmode {
                    _ if opcode >= 4 => Round::Away,
                    0 => Round::Nearest,
                    1 => Round::Up,
                    2 => Round::Down,
                    _ => Round::Zero,
                };
                Insn::FpToInt { sf, dbl, unsigned, round, fbits: 0, rd, rn }
            }
            _ => return None,
        });
    }
    if !known_type {
        return None;
    }
    if bits(w, 10, 5) == 0x10 {
        let op = match bits(w, 15, 6) {
            0 => FpOp1::Mov,
            1 => FpOp1::Abs,
            2 => FpOp1::Neg,
            3 => FpOp1::Sqrt,
            4 if dbl => FpOp1::Convert,
            5 if !dbl => FpOp1::Convert,
            8 | 14 | 15 => FpOp1::Rint(Round::Nearest),
            9 => FpOp1::Rint(Round::Up),
            10 => FpOp1::Rint(Round::Down),
            11 => FpOp1::Rint(Round::Zero),
            12 => FpOp1::Rint(Round::Away),
            _ => return None,
        };
        return Some(Insn::Fp1 { dbl, op, rd, rn });
    }
    if bits(w, 10, 4) == 8 {
        let valid = bits(w, 14, 2) == 0 && bits(w, 0, 3) == 0;
        return valid.then_some(Insn::Fcmp { dbl, rn, rm: (!bit(w, 3)).then_some(rm) });
    }
    if bits(w, 10, 3) == 4 {
        return (rn == 0).then_some(Insn::FmovImm { dbl, rd, imm: bits(w, 13, 8) as u8 });
    }
    let cond = bits(w, 12, 4) as Cond;
    Some(match bits(w, 10, 2) {
        1 => Insn::Fccmp { dbl, cond, nzcv: bits(w, 0, 4) as u8, rn, rm },
        2 => {
            use FpOp2::*;
            let ops = [Mul, Div, Add, Sub, Max, Min, MaxNum, MinNum, NegMul];
            Insn::Fp2 { dbl, op: *ops.get(usize::from(cond))?, rd, rn, rm }
        }
        3 => Insn::Fcsel { dbl, cond, rd, rn, rm },
        _ => return None,
    })
}
