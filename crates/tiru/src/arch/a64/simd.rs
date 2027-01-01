//! Decoding of Advanced SIMD instructions. Scalar forms share their opcodes with the vector forms and differ in bits 28
//! and 30, so most functions here decode both.
use super::decode::{bit, bits, reg};
use super::insn::*;

/// the fields that most encodings share
#[derive(Clone, Copy)]
struct Fields {
    w: u32,
    rd: Reg,
    rn: Reg,
    rm: Reg,
    /// U
    u: bool,
    lanes: Lanes,
}

pub(super) fn decode(w: u32) -> Option<Simd> {
    let lanes = Lanes { scalar: bit(w, 28), q: bit(w, 30), size: bits(w, 22, 2) as u8 };
    let f = Fields { w, rd: reg(w, 0), rn: reg(w, 5), rm: reg(w, 16), u: bit(w, 29), lanes };
    // (bit 30 is clear in the scalar floating-point instructions, which are decoded elsewhere)
    if bit(w, 31) || lanes.scalar && !lanes.q {
        return None;
    }
    match (bit(w, 24), bit(w, 21), bit(w, 10)) {
        (false, true, true) => three_same(f),
        (false, true, false) if !bit(w, 11) => three_different(f),
        (false, true, false) => match bits(w, 17, 4) {
            0 => two_registers(f),
            8 => across(f),
            _ => None,
        },
        (false, false, _) if lanes.scalar => scalar_copy(f),
        (false, false, _) => copy_or_permute(f),
        (true, _, false) => by_element(f),
        (true, _, true) => immediate(f),
    }
}

/// two operands and a result with lanes of the same size
fn three_same(f: Fields) -> Option<Simd> {
    let Fields { w, rd, rn, rm, u, lanes } = f;
    let Lanes { scalar, q, size } = lanes;
    let opcode = bits(w, 11, 5);
    if opcode >= 24 {
        return three_same_fp(f, opcode);
    }
    let vector = !scalar;
    let op = match opcode {
        // logic, with the size field as part of the opcode
        3 if vector => {
            use VLogic::*;
            let op = [[And, Bic, Orr, Orn], [Eor, Bsl, Bit, Bif]][usize::from(u)][usize::from(size)];
            return Some(Simd::Logic { op, q, rd, rn, rm });
        }
        1 => IntOp3::Qadd,
        5 => IntOp3::Qsub,
        9 => IntOp3::Qshl,
        10 => IntOp3::Rshl,
        11 => IntOp3::Qrshl,
        8 if scalar && size == 3 || vector && (q || size < 3) => IntOp3::Shl,
        22 if matches!(size, 1 | 2) => {
            if u {
                IntOp3::Qrdmulh
            } else {
                IntOp3::Qdmulh
            }
        }
        // the other scalar forms have 64-bit lanes
        6 | 7 | 16 | 17 if vector || size == 3 => match (opcode, u) {
            (6, _) => IntOp3::Cmp(VCmp::Gt),
            (7, _) => IntOp3::Cmp(VCmp::Ge),
            (16, false) => IntOp3::Add,
            (16, true) => IntOp3::Sub,
            (_, false) => IntOp3::Cmp(VCmp::Test),
            (_, true) => IntOp3::Cmp(VCmp::Eq),
        },
        _ if scalar => return None,
        23 if !u => IntOp3::Addp,
        // and the other vector forms do not
        _ if size == 3 => return None,
        0 => IntOp3::Hadd,
        2 => IntOp3::Rhadd,
        4 => IntOp3::Hsub,
        12 => IntOp3::Max,
        13 => IntOp3::Min,
        14 => IntOp3::Abd,
        15 => IntOp3::Aba,
        18 if u => IntOp3::Mls,
        18 => IntOp3::Mla,
        19 if !u => IntOp3::Mul,
        19 if size == 0 => IntOp3::Pmul,
        20 => IntOp3::Maxp,
        21 => IntOp3::Minp,
        _ => return None,
    };
    Some(Simd::Int3 { op, unsigned: u, lanes, rd, rn, rm: VArg::Vector(rm) })
}

/// bit 23 is part of the opcode here, and bit 22 selects double precision
fn three_same_fp(f: Fields, opcode: u32) -> Option<Simd> {
    let Fields { w, rd, rn, rm, u, lanes } = f;
    let hi = bit(w, 23);
    let lanes = Lanes { size: 2 + (lanes.size & 1), ..lanes };
    let vector = !lanes.scalar;
    let pair = |op| Some(Simd::FpPair { op, lanes, rd, rn, rm });
    let op = match (opcode, u, hi) {
        (24 | 30, _, _) if vector => {
            let op = FpLaneOp3::MinMax { min: hi, num: opcode == 24 };
            if u {
                return pair(op);
            }
            op
        }
        (25, false, _) if vector && hi => FpLaneOp3::Mls,
        (25, false, _) if vector => FpLaneOp3::Mla,
        (26, true, true) => FpLaneOp3::Abd,
        (26, true, false) if vector => return pair(FpLaneOp3::Add),
        (26, false, false) if vector => FpLaneOp3::Add,
        (26, false, true) if vector => FpLaneOp3::Sub,
        (27, true, false) if vector => FpLaneOp3::Mul,
        (28, false, false) => FpLaneOp3::Cmp(VCmp::Eq),
        (28, true, false) => FpLaneOp3::Cmp(VCmp::Ge),
        (28, true, true) => FpLaneOp3::Cmp(VCmp::Gt),
        (29, true, false) => FpLaneOp3::CmpAbs(VCmp::Ge),
        (29, true, true) => FpLaneOp3::CmpAbs(VCmp::Gt),
        (31, true, false) if vector => FpLaneOp3::Div,
        _ => return None,
    };
    Some(Simd::Fp3 { op, lanes, rd, rn, rm: VArg::Vector(rm) })
}

/// operands and results with lanes of different sizes
fn three_different(f: Fields) -> Option<Simd> {
    let Fields { w, rd, rn, rm, u, lanes } = f;
    let size = lanes.size;
    let opcode = bits(w, 12, 4);
    let doubling = !u && matches!(size, 1 | 2);
    let op = match opcode {
        9 if doubling => LongOp::Qdmlal,
        11 if doubling => LongOp::Qdmlsl,
        13 if doubling => LongOp::Qdmull,
        _ if size == 3 || lanes.scalar => return None,
        0 => LongOp::Addl,
        1 => LongOp::Addw,
        2 => LongOp::Subl,
        3 => LongOp::Subw,
        4 | 6 => return Some(Simd::NarrowHigh { sub: opcode == 6, round: u, lanes, rd, rn, rm }),
        5 => LongOp::Abal,
        7 => LongOp::Abdl,
        8 => LongOp::Mlal,
        10 => LongOp::Mlsl,
        12 => LongOp::Mull,
        14 if size == 0 && !u => LongOp::Pmull,
        _ => return None,
    };
    Some(Simd::Long { op, unsigned: u, lanes, rd, rn, rm: VArg::Vector(rm) })
}

/// one operand
fn two_registers(f: Fields) -> Option<Simd> {
    let Fields { w, rd, rn, u, lanes, .. } = f;
    let Lanes { scalar, q, size } = lanes;
    let opcode = bits(w, 12, 5);
    let vector = !scalar;
    let op = match opcode {
        3 => IntOp2::Suqadd,
        7 if u => IntOp2::Qneg,
        7 => IntOp2::Qabs,
        8..=10 if vector || size == 3 => IntOp2::CmpZero(match (opcode, u) {
            (8, false) => VCmp::Gt,
            (8, true) => VCmp::Ge,
            (9, false) => VCmp::Eq,
            (9, true) => VCmp::Le,
            (_, false) => VCmp::Lt,
            (_, true) => return None,
        }),
        11 if vector || size == 3 => {
            if u {
                IntOp2::Neg
            } else {
                IntOp2::Abs
            }
        }
        12..=15 | 22..=31 => return two_registers_fp(f, opcode),
        18 if size < 3 && u => IntOp2::Qxtun,
        20 if size < 3 => IntOp2::Qxtn,
        _ if scalar => return None,
        0 | 1 => {
            // REV64, REV32 and REV16
            let container = match (u, opcode) {
                (false, 0) => 3,
                (true, 0) => 2,
                (false, _) => 1,
                (true, _) => return None,
            };
            if size >= container {
                return None;
            }
            IntOp2::Rev(container)
        }
        5 if size == 0 && !u => IntOp2::Cnt,
        5 if size == 0 => IntOp2::Not,
        // (this one works on bytes, too)
        5 if size == 1 && u => {
            let lanes = Lanes { scalar, q, size: 0 };
            return Some(Simd::Int2 { op: IntOp2::Rbit, unsigned: u, lanes, rd, rn });
        }
        _ if size == 3 => return None,
        2 => IntOp2::Addlp,
        4 if u => IntOp2::Clz,
        4 => IntOp2::Cls,
        6 => IntOp2::Adalp,
        18 => IntOp2::Xtn,
        19 if u => IntOp2::Shll,
        _ => return None,
    };
    Some(Simd::Int2 { op, unsigned: u, lanes, rd, rn })
}

/// see `three_same_fp`
fn two_registers_fp(f: Fields, opcode: u32) -> Option<Simd> {
    let Fields { w, rd, rn, u, lanes, .. } = f;
    let hi = bit(w, 23);
    let lanes = Lanes { size: 2 + (lanes.size & 1), ..lanes };
    let Lanes { scalar, q, .. } = lanes;
    let vector = !scalar;
    let whole = q || !lanes.dbl();
    let op = match (opcode, u, hi) {
        (12, false, true) => FpLaneOp2::CmpZero(VCmp::Gt),
        (12, true, true) => FpLaneOp2::CmpZero(VCmp::Ge),
        (13, false, true) => FpLaneOp2::CmpZero(VCmp::Eq),
        (13, true, true) => FpLaneOp2::CmpZero(VCmp::Le),
        (14, false, true) => FpLaneOp2::CmpZero(VCmp::Lt),
        (15, false, true) if vector => FpLaneOp2::Abs,
        (15, true, true) if vector => FpLaneOp2::Neg,
        (22, false, false) if vector && lanes.dbl() => FpLaneOp2::Narrow,
        (23, false, false) if vector && lanes.dbl() => FpLaneOp2::Lengthen,
        (24, true, _) => FpLaneOp2::Rint(Round::Away),
        (24, false, false) | (25, true, _) => FpLaneOp2::Rint(Round::Nearest),
        (24, false, true) => FpLaneOp2::Rint(Round::Up),
        (25, false, false) => FpLaneOp2::Rint(Round::Down),
        (25, false, true) => FpLaneOp2::Rint(Round::Zero),
        (26, _, false) => FpLaneOp2::ToInt { round: Round::Nearest, unsigned: u },
        (26, _, true) => FpLaneOp2::ToInt { round: Round::Up, unsigned: u },
        (27, _, false) => FpLaneOp2::ToInt { round: Round::Down, unsigned: u },
        (27, _, true) if whole => FpLaneOp2::ToInt { round: Round::Zero, unsigned: u },
        (28, _, false) => FpLaneOp2::ToInt { round: Round::Away, unsigned: u },
        (28, _, true) if vector && !lanes.dbl() => {
            let op = if u { IntOp2::Rsqrte } else { IntOp2::Recpe };
            return Some(Simd::Int2 { op, unsigned: u, lanes, rd, rn });
        }
        (29, _, false) if whole => FpLaneOp2::FromInt { unsigned: u },
        (31, true, true) if vector && whole => FpLaneOp2::Sqrt,
        _ => return None,
    };
    Some(Simd::Fp2 { op, lanes, rd, rn })
}

/// reductions, and the scalar pairwise instructions
fn across(f: Fields) -> Option<Simd> {
    let Fields { w, rd, rn, u, lanes, .. } = f;
    let Lanes { scalar, q, size } = lanes;
    let opcode = bits(w, 12, 5);
    let hi = bit(w, 23);
    let fp = Lanes { size: 2 + (size & 1), ..lanes };
    if scalar {
        return match (opcode, u) {
            (27, false) if size == 3 => Some(Simd::AddPair { rd, rn }),
            (13, true) if !hi => Some(Simd::FpPair { op: FpLaneOp3::Add, lanes: fp, rd, rn, rm: rn }),
            (12 | 15, true) => {
                let op = FpLaneOp3::MinMax { min: hi, num: opcode == 12 };
                Some(Simd::FpPair { op, lanes: fp, rd, rn, rm: rn })
            }
            _ => None,
        };
    }
    match (opcode, u) {
        (12 | 15, true) if q && !fp.dbl() => Some(Simd::FpMinMaxv { min: hi, num: opcode == 12, rd, rn }),
        _ if size == 3 => None,
        (3, _) => Some(Simd::Addlv { unsigned: u, lanes, rd, rn }),
        (10 | 26, _) => Some(Simd::MinMaxv { min: opcode == 26, unsigned: u, lanes, rd, rn }),
        (27, false) => Some(Simd::Addv { lanes, rd, rn }),
        _ => None,
    }
}

/// the last operand is one lane of a register
fn by_element(f: Fields) -> Option<Simd> {
    let Fields { w, rd, rn, rm, u, lanes } = f;
    let (h, l) = (bits(w, 11, 1) as u8, bits(w, 21, 1) as u8);
    let opcode = bits(w, 12, 4);
    if matches!(opcode, 1 | 5 | 9) {
        if u || !bit(w, 23) {
            return None;
        }
        let lanes = Lanes { size: 2 + (lanes.size & 1), ..lanes };
        let op = match opcode {
            1 => FpLaneOp3::Mla,
            5 => FpLaneOp3::Mls,
            _ if lanes.dbl() && l != 0 => return None,
            _ => FpLaneOp3::Mul,
        };
        let lane = if lanes.dbl() { h } else { (h << 1) | l };
        return Some(Simd::Fp3 { op, lanes, rd, rn, rm: VArg::Lane(rm, lane) });
    }
    let rm = match lanes.size {
        1 => VArg::Lane(rm & 15, (h << 2) | (l << 1) | (rm >> 4)),
        2 => VArg::Lane(rm, (h << 1) | l),
        _ => return None,
    };
    let int3 = |op| Some(Simd::Int3 { op, unsigned: u, lanes, rd, rn, rm });
    let op = match (opcode, u) {
        (12, false) => return int3(IntOp3::Qdmulh),
        (13, false) => return int3(IntOp3::Qrdmulh),
        (3, false) => LongOp::Qdmlal,
        (7, false) => LongOp::Qdmlsl,
        (11, false) => LongOp::Qdmull,
        _ if lanes.scalar => return None,
        (0, true) => return int3(IntOp3::Mla),
        (4, true) => return int3(IntOp3::Mls),
        (8, false) => return int3(IntOp3::Mul),
        (2, _) => LongOp::Mlal,
        (6, _) => LongOp::Mlsl,
        (10, _) => LongOp::Mull,
        _ => return None,
    };
    Some(Simd::Long { op, unsigned: u, lanes, rd, rn, rm })
}

/// shifts by an immediate, and vector immediates
fn immediate(f: Fields) -> Option<Simd> {
    let Fields { w, rd, rn, u, lanes, .. } = f;
    let Lanes { scalar, q, .. } = lanes;
    // the highest set bit of the immediate gives the lane size
    let imm = bits(w, 16, 7);
    if bit(w, 23) {
        return None;
    }
    if imm < 8 {
        let (cmode, imm) = (bits(w, 12, 4) as u8, ((imm << 5) | bits(w, 5, 5)) as u8);
        return match (scalar || bit(w, 11), cmode & 1 == 1 && cmode < 12) {
            (true, _) => None,
            (_, true) => Some(Simd::BitImm { q, clear: u, cmode: cmode & !1, imm, rd }),
            (_, false) => Some(Simd::MovImm { q, op: u, cmode, imm, rd }),
        };
    }
    let size = imm.ilog2() as u8 - 3;
    let lanes = Lanes { scalar, q, size };
    let bits_per_lane = lanes.bits() as u32;
    let (left, right) = ((imm - bits_per_lane) as u8, (2 * bits_per_lane - imm) as u8);
    // scalar forms of these have 64-bit lanes
    let whole = !scalar || size == 3;
    let op = match bits(w, 11, 5) {
        0 if whole => ShiftOp::Shr,
        2 => ShiftOp::Sra,
        4 => ShiftOp::Rshr,
        6 => ShiftOp::Rsra,
        8 if whole && u && (q || size < 3) => ShiftOp::Sri,
        10 if whole && u && (q || size < 3) => ShiftOp::Sli,
        10 if whole && !u => ShiftOp::Shl,
        12 if u => ShiftOp::Qshlu,
        14 => ShiftOp::Qshl,
        28 if size >= 2 => return Some(Simd::FixedToFp { unsigned: u, lanes, rd, rn, fbits: right }),
        31 if size >= 2 => return Some(Simd::FpToFixed { unsigned: u, lanes, rd, rn, fbits: right }),
        _ if size == 3 => return None,
        16 if u => ShiftOp::Qshrun,
        16 if !scalar => ShiftOp::Shrn,
        17 if u => ShiftOp::Qrshrun,
        17 => ShiftOp::Rshrn,
        18 => ShiftOp::Qshrn,
        19 => ShiftOp::Qrshrn,
        20 if !scalar => ShiftOp::Shll,
        _ => return None,
    };
    let leftward = matches!(op, ShiftOp::Shl | ShiftOp::Sli | ShiftOp::Qshl | ShiftOp::Qshlu | ShiftOp::Shll);
    Some(Simd::Shift { op, unsigned: u, lanes, rd, rn, amount: if leftward { left } else { right } })
}

/// DUP (element), scalar
fn scalar_copy(f: Fields) -> Option<Simd> {
    let Fields { w, rd, rn, lanes, .. } = f;
    if w & 0xFFE0_FC00 != 0x5E00_0400 {
        return None;
    }
    let (size, lane) = lane(bits(w, 16, 5))?;
    Some(Simd::DupLane { lanes: Lanes { size, ..lanes }, rd, rn, lane })
}

/// lane size and number: the lowest set bit gives the size, the bits above it are the number
fn lane(imm5: u32) -> Option<(u8, u8)> {
    let size = imm5.trailing_zeros();
    (size <= 3).then(|| (size as u8, (imm5 >> (size + 1)) as u8))
}

fn copy_or_permute(f: Fields) -> Option<Simd> {
    let Fields { w, rd, rn, rm, u, lanes } = f;
    let q = lanes.q;
    if bit(w, 15) {
        return None;
    }
    let (imm4, narrow) = (bits(w, 11, 4), lanes.size == 0);
    if bit(w, 10) {
        let (size, lane) = lane(bits(w, 16, 5)).filter(|_| narrow)?;
        let lanes = Lanes { size, ..lanes };
        return Some(match imm4 {
            _ if u => Simd::LaneToLane { size, rd, rn, to: lane, from: (imm4 >> size) as u8 },
            0 => Simd::DupLane { lanes, rd, rn, lane },
            1 => Simd::DupGpr { lanes, rd, rn },
            3 => Simd::GprToLane { size, rd, rn, lane },
            5 if size < 3 => Simd::LaneToGpr { sf: q, signed: true, size, rd, rn, lane },
            7 => Simd::LaneToGpr { sf: size == 3, signed: false, size, rd, rn, lane },
            _ => return None,
        });
    }
    if u {
        return (narrow && (q || imm4 < 8)).then_some(Simd::Ext { q, rd, rn, rm, first: imm4 as u8 });
    }
    if !bit(w, 11) {
        let tables = 1 + bits(w, 13, 2) as u8;
        return narrow.then_some(Simd::Tbl { q, keep: bit(w, 12), tables, rd, rn, rm });
    }
    let op = match bits(w, 12, 3) {
        1 => Permute::Uzp1,
        2 => Permute::Trn1,
        3 => Permute::Zip1,
        5 => Permute::Uzp2,
        6 => Permute::Trn2,
        7 => Permute::Zip2,
        _ => return None,
    };
    (q || lanes.size < 3).then_some(Simd::Permute { op, lanes, rd, rn, rm })
}
