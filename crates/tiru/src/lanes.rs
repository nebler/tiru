//! Wasm code for the vector instructions. What has a 128-bit counterpart uses it; the rest goes lane by lane, in 64-bit
//! integers. Results stay on the operand stack until all sources have been read, as registers may coincide.
use crate::arch::a64::{
    vector_imm, FpLaneOp2, FpLaneOp3, IntOp2, IntOp3, Lanes, LongOp, Permute, Reg, Round, ShiftOp, Simd, VArg, VCmp,
    VLogic,
};
use crate::lift::{round, scale, Em};
use crate::wasm::{op, simd, Emit, F32, F64, I32, I64, V128};

// opcodes by log2 of the lane size in bytes
const ADD: [u32; 4] = [simd::I8X16_ADD, simd::I16X8_ADD, simd::I32X4_ADD, simd::I64X2_ADD];
const SUB: [u32; 4] = [simd::I8X16_SUB, simd::I16X8_SUB, simd::I32X4_SUB, simd::I64X2_SUB];
const ABS: [u32; 4] = [simd::I8X16_ABS, simd::I16X8_ABS, simd::I32X4_ABS, simd::I64X2_ABS];
const SHL: [u32; 4] = [simd::I8X16_SHL, simd::I16X8_SHL, simd::I32X4_SHL, simd::I64X2_SHL];
const SHR_S: [u32; 4] = [simd::I8X16_SHR_S, simd::I16X8_SHR_S, simd::I32X4_SHR_S, simd::I64X2_SHR_S];
const SHR_U: [u32; 4] = [simd::I8X16_SHR_U, simd::I16X8_SHR_U, simd::I32X4_SHR_U, simd::I64X2_SHR_U];
const EQ: [u32; 4] = [simd::I8X16_EQ, simd::I16X8_EQ, simd::I32X4_EQ, simd::I64X2_EQ];
const NE: [u32; 4] = [simd::I8X16_NE, simd::I16X8_NE, simd::I32X4_NE, simd::I64X2_NE];
const LT_S: [u32; 4] = [simd::I8X16_LT_S, simd::I16X8_LT_S, simd::I32X4_LT_S, simd::I64X2_LT_S];
const GT_S: [u32; 4] = [simd::I8X16_GT_S, simd::I16X8_GT_S, simd::I32X4_GT_S, simd::I64X2_GT_S];
const GE_S: [u32; 4] = [simd::I8X16_GE_S, simd::I16X8_GE_S, simd::I32X4_GE_S, simd::I64X2_GE_S];
// without 64-bit lanes
const GT_U: [u32; 3] = [simd::I8X16_GT_U, simd::I16X8_GT_U, simd::I32X4_GT_U];
const GE_U: [u32; 3] = [simd::I8X16_GE_U, simd::I16X8_GE_U, simd::I32X4_GE_U];
const MAX_S: [u32; 3] = [simd::I8X16_MAX_S, simd::I16X8_MAX_S, simd::I32X4_MAX_S];
const MAX_U: [u32; 3] = [simd::I8X16_MAX_U, simd::I16X8_MAX_U, simd::I32X4_MAX_U];
const MIN_S: [u32; 3] = [simd::I8X16_MIN_S, simd::I16X8_MIN_S, simd::I32X4_MIN_S];
const MIN_U: [u32; 3] = [simd::I8X16_MIN_U, simd::I16X8_MIN_U, simd::I32X4_MIN_U];
/// by the size of the narrow lanes: signed and from the low half; + 1: from the high half, + 2: unsigned
const EXTEND: [u32; 3] =
    [simd::I16X8_EXTEND_LOW_I8X16_S, simd::I32X4_EXTEND_LOW_I16X8_S, simd::I64X2_EXTEND_LOW_I32X4_S];
const EXTMUL: [u32; 3] =
    [simd::I16X8_EXTMUL_LOW_I8X16_S, simd::I32X4_EXTMUL_LOW_I16X8_S, simd::I64X2_EXTMUL_LOW_I32X4_S];

pub(crate) fn lift(i: &Simd, e: &mut Em) {
    match *i {
        Simd::MovImm { q, op, cmode, imm, rd } => {
            let v = vector_imm(op, cmode, imm) as i64;
            e.i64c(v);
            e.op(op::F64_REINTERPRET_I64);
            e.set_lo(rd);
            e.i64c(if q { v } else { 0 });
            e.set_hi(rd)
        }
        Simd::BitImm { q, clear, cmode, imm, rd } => {
            let bits = vector_imm(false, cmode, imm) as i64;
            let combine = |e: &mut Em| {
                e.i64c(if clear { !bits } else { bits });
                e.op(if clear { op::I64_AND } else { op::I64_OR })
            };
            e.dbits(rd);
            combine(e);
            e.op(op::F64_REINTERPRET_I64);
            e.set_lo(rd);
            if q {
                e.hi(rd);
                combine(e);
                e.set_hi(rd)
            } else {
                e.zero_hi(rd)
            }
        }
        Simd::DupLane { lanes: Lanes { scalar: true, size: 3, .. }, rd, rn, lane } => {
            if lane == 0 {
                e.dbits(rn)
            } else {
                e.hi(rn)
            }
            e.setdbits(rd)
        }
        Simd::DupLane { lanes, rd, rn, lane: k } => {
            if lanes.scalar {
                lane(e, rn, lanes.size, k, true);
                e.setdbits(rd)
            } else {
                raw_lane(e, rn, lanes.size, k, true);
                e.simd(simd::SPLAT[usize::from(lanes.size)]);
                e.setvq(lanes.q, rd)
            }
        }
        Simd::DupGpr { lanes, rd, rn } => {
            e.reg(lanes.size == 3, rn);
            e.simd(simd::SPLAT[usize::from(lanes.size)]);
            e.setvq(lanes.q, rd)
        }
        Simd::LaneToGpr { sf, signed, size, rd, rn, lane } => {
            raw_lane(e, rn, size, lane, !signed);
            if sf && size < 3 {
                e.op(op::I64_EXTEND_I32_S)
            }
            e.setreg(sf, rd)
        }
        Simd::GprToLane { size, rd, rn, lane } => {
            e.v(rd);
            e.reg(size == 3, rn);
            e.simd(simd::REPLACE_LANE[usize::from(size)]);
            e.op(lane);
            e.setv(rd)
        }
        Simd::LaneToLane { size, rd, rn, to, from } => {
            e.v(rd);
            raw_lane(e, rn, size, from, true);
            e.simd(simd::REPLACE_LANE[usize::from(size)]);
            e.op(to);
            e.setv(rd)
        }
        Simd::Tbl { q, keep, tables, rd, rn, rm } => {
            // `swizzle` gives 0 for indices above 15. Those into a later table are moved down by 16 per table, which
            // makes indices into an earlier one wrap around to at least 240.
            let limit = |e: &mut Em, k: u8| {
                e.i32c(16 * i32::from(k));
                e.simd(simd::I8X16_SPLAT)
            };
            for k in 0..tables {
                e.v((rn + k) % 32);
                e.v(rm);
                if k > 0 {
                    limit(e, k);
                    e.simd(simd::I8X16_SUB)
                }
                e.simd(simd::I8X16_SWIZZLE);
                if k > 0 {
                    e.simd(simd::V128_OR)
                }
            }
            if keep {
                e.v(rd);
                e.v(rm);
                limit(e, tables);
                e.simd(simd::I8X16_LT_U);
                e.simd(simd::V128_BITSELECT)
            }
            e.setvq(q, rd)
        }
        Simd::Ext { q, rd, rn, rm, first } => {
            e.v(rn);
            e.v(rm);
            shuffle(e, |j| if !q && first + j >= 8 { first + j + 8 } else { first + j });
            e.setvq(q, rd)
        }
        Simd::Permute { op, lanes, rd, rn, rm } => {
            e.v(rn);
            e.v(rm);
            let n = lanes.count();
            shuffle_lanes(e, lanes.size, n, |k| {
                // lane k of the result, in the lanes of both operands in a row
                let (pair, second) = (k / 2, k % 2 * n);
                let from = match op {
                    Permute::Uzp1 => 2 * k,
                    Permute::Uzp2 => 2 * k + 1,
                    Permute::Trn1 => 2 * pair + second,
                    Permute::Trn2 => 2 * pair + 1 + second,
                    Permute::Zip1 => pair + second,
                    Permute::Zip2 => n / 2 + pair + second,
                };
                if from < n {
                    from
                } else {
                    from - n + (16 >> lanes.size)
                }
            });
            e.setvq(lanes.q, rd)
        }
        Simd::Logic { op, q, rd, rn, rm } => {
            e.v(rn);
            e.v(rm);
            match op {
                VLogic::And => e.simd(simd::V128_AND),
                VLogic::Orr => e.simd(simd::V128_OR),
                VLogic::Eor => e.simd(simd::V128_XOR),
                VLogic::Bic => {
                    e.simd(simd::V128_NOT);
                    e.simd(simd::V128_AND)
                }
                VLogic::Orn => {
                    e.simd(simd::V128_NOT);
                    e.simd(simd::V128_OR)
                }
                VLogic::Bsl | VLogic::Bit | VLogic::Bif => {
                    e.drop_();
                    e.drop_();
                    // bits of the first where the third has ones, else of the second
                    for r in match op {
                        VLogic::Bsl => [rn, rm, rd],
                        VLogic::Bit => [rn, rd, rm],
                        _ => [rd, rn, rm],
                    } {
                        e.v(r)
                    }
                    e.simd(simd::V128_BITSELECT)
                }
            }
            e.setvq(q, rd)
        }
        Simd::Int3 { op, unsigned, lanes, rd, rn, rm } => int3(e, op, unsigned, lanes, rd, rn, rm),
        Simd::Int2 { op, unsigned, lanes, rd, rn } => int2(e, op, unsigned, lanes, rd, rn),
        Simd::Long { op, unsigned, lanes, rd, rn, rm } => long(e, op, unsigned, lanes, rd, rn, rm),
        Simd::NarrowHigh { sub, round, lanes, rd, rn, rm } => {
            let bits = lanes.bits() as i64;
            e.tmp(I64);
            zero(e);
            for k in 0..lanes.half().0 {
                lane(e, rn, lanes.size + 1, k, false);
                lane(e, rm, lanes.size + 1, k, true);
                e.op(if sub { op::I64_SUB } else { op::I64_ADD });
                if round {
                    e.i64c(1 << (bits - 1));
                    e.op(op::I64_ADD)
                }
                e.i64c(bits);
                e.op(op::I64_SHR_U);
                put(e, lanes.size, k)
            }
            set_narrow(e, lanes, rd)
        }
        Simd::Shift { op, unsigned, lanes, rd, rn, amount } => shift(e, op, unsigned, lanes, rd, rn, amount),
        Simd::AddPair { rd, rn } => {
            e.dbits(rn);
            e.hi(rn);
            e.op(op::I64_ADD);
            e.setdbits(rd)
        }
        Simd::Addv { lanes, rd, rn } => {
            let t = e.tmp(V128);
            e.v(rn);
            e.lset(t);
            sum(e, lanes, t);
            truncate(e, lanes.size);
            e.op(op::I64_EXTEND_I32_U);
            e.setdbits(rd)
        }
        Simd::Addlv { unsigned: true, lanes, rd, rn } if lanes.size < 2 => {
            let t = e.tmp(V128);
            e.v(rn);
            e.lset(t);
            // (fits in 32 bits)
            sum(e, lanes, t);
            e.op(op::I64_EXTEND_I32_U);
            e.setdbits(rd)
        }
        Simd::Addlv { unsigned, lanes, rd, rn } => {
            for k in 0..lanes.count() {
                lane(e, rn, lanes.size, k, unsigned);
                if k > 0 {
                    e.op(op::I64_ADD)
                }
            }
            if lanes.size < 2 {
                e.i64c((1 << (lanes.bits() * 2)) - 1);
                e.op(op::I64_AND)
            }
            e.setdbits(rd)
        }
        Simd::MinMaxv { min, unsigned, lanes, rd, rn } => {
            let extract = if unsigned { simd::EXTRACT_LANE_U } else { simd::EXTRACT_LANE_S }[usize::from(lanes.size)];
            let t = e.tmp(V128);
            e.v(rn);
            e.lset(t);
            let a = e.tmp(I32);
            let b = e.tmp(I32);
            for k in 0..lanes.count() {
                e.lget(t);
                e.simd(extract);
                e.op(k);
                if k > 0 {
                    e.lset(b);
                    e.lget(a);
                    e.lget(b);
                    e.lget(a);
                    e.lget(b);
                    e.op(match (min, unsigned) {
                        (false, false) => op::I32_GT_S,
                        (false, true) => op::I32_GT_U,
                        (true, false) => op::I32_LT_S,
                        (true, true) => op::I32_LT_U,
                    });
                    e.select()
                }
                e.lset(a)
            }
            e.lget(a);
            if !unsigned {
                truncate(e, lanes.size)
            }
            e.op(op::I64_EXTEND_I32_U);
            e.setdbits(rd)
        }
        Simd::Fp3 { op, lanes, rd, rn, rm } => fp3(e, op, lanes, rd, rn, rm),
        Simd::FpPair { op, lanes, rd, rn, rm } => fp_pair(e, op, lanes, rd, rn, rm),
        Simd::Fp2 { op, lanes, rd, rn } => fp2(e, op, lanes, rd, rn),
        Simd::FpMinMaxv { min, num, rd, rn } => {
            zero(e);
            // (adjacent pairs first)
            for k in [0, 2] {
                fp(e, rn, k, false);
                fp(e, rn, k + 1, false);
                minmax(e, false, num, min)
            }
            minmax(e, false, num, min);
            fp_put(e, 0, false);
            e.setvq(true, rd)
        }
        Simd::FixedToFp { unsigned, lanes, rd, rn, fbits } => {
            let dbl = lanes.dbl();
            zero(e);
            for k in 0..lanes.count() {
                lane(e, rn, lanes.size, k, unsigned);
                if !dbl {
                    e.op(op::I32_WRAP_I64)
                }
                e.op(if dbl { op::F64_CONVERT_I64_S } else { op::F32_CONVERT_I32_S } + u8::from(unsigned));
                scale(e, dbl, -i32::from(fbits));
                fp_put(e, k, dbl)
            }
            e.setvq(lanes.q, rd)
        }
        Simd::FpToFixed { unsigned, lanes, rd, rn, fbits } => {
            let dbl = lanes.dbl();
            zero(e);
            for k in 0..lanes.count() {
                fp(e, rn, k, dbl);
                scale(e, dbl, fbits.into());
                put_truncated(e, k, dbl, unsigned)
            }
            e.setvq(lanes.q, rd)
        }
    }
}

// ---- lanes ----

/// push lane `k` of a register, as i32 or (64-bit lanes) i64
fn raw_lane(e: &mut Em, r: Reg, size: u8, k: u8, unsigned: bool) {
    e.v(r);
    e.simd(if unsigned { simd::EXTRACT_LANE_U } else { simd::EXTRACT_LANE_S }[usize::from(size)]);
    e.op(k)
}

/// push lane `k` of a register, extended to an i64
fn lane(e: &mut Em, r: Reg, size: u8, k: u8, unsigned: bool) {
    raw_lane(e, r, size, k, unsigned);
    if size < 3 {
        e.op(if unsigned { op::I64_EXTEND_I32_U } else { op::I64_EXTEND_I32_S })
    }
}

/// the same of an operand that may be one lane for all
fn arg_lane(e: &mut Em, arg: VArg, size: u8, k: u8, unsigned: bool) {
    match arg {
        VArg::Vector(r) => lane(e, r, size, k, unsigned),
        VArg::Lane(r, k) => lane(e, r, size, k, unsigned),
    }
}

/// push a zero vector, to fill lane by lane
fn zero(e: &mut Em) {
    e.i64c(0);
    e.simd(simd::I64X2_SPLAT)
}

/// stack: vector, i64 -> the vector with the low bits of the number in lane `k`
fn put(e: &mut Em, size: u8, k: u8) {
    if size < 3 {
        e.op(op::I32_WRAP_I64)
    }
    e.simd(simd::REPLACE_LANE[usize::from(size)]);
    e.op(k)
}

fn fp(e: &mut Em, r: Reg, k: u8, dbl: bool) {
    e.v(r);
    e.simd(if dbl { simd::F64X2_EXTRACT_LANE } else { simd::F32X4_EXTRACT_LANE });
    e.op(k)
}

fn fp_put(e: &mut Em, k: u8, dbl: bool) {
    e.simd(if dbl { simd::F64X2_REPLACE_LANE } else { simd::F32X4_REPLACE_LANE });
    e.op(k)
}

/// convert the floating-point number on the stack to an integer of the same size, and put it into a lane
fn put_truncated(e: &mut Em, k: u8, dbl: bool, unsigned: bool) {
    e.trunc_sat(if dbl { 6 } else { 0 } + u8::from(unsigned));
    e.simd(if dbl { simd::I64X2_REPLACE_LANE } else { simd::I32X4_REPLACE_LANE });
    e.op(k)
}

/// stack: a b -> bytes of them, selected by number
fn shuffle(e: &mut Em, from: impl Fn(u8) -> u8) {
    e.simd(simd::I8X16_SHUFFLE);
    for j in 0..16 {
        e.op(from(j))
    }
}

/// the same for the first `n` lanes of the result; the others get byte 0
fn shuffle_lanes(e: &mut Em, size: u8, n: u8, from: impl Fn(u8) -> u8) {
    let bytes = 1 << size;
    shuffle(e, |j| if j / bytes < n { from(j / bytes) * bytes + j % bytes } else { 0 })
}

/// stack: a vector with the narrow lanes in its low half. Write them to the low half of `rd` and clear the upper one, or
/// (with q) write them to the upper half.
fn set_narrow(e: &mut Em, lanes: Lanes, rd: Reg) {
    e.simd(simd::I64X2_EXTRACT_LANE);
    e.op(0);
    if lanes.q && !lanes.scalar {
        e.set_hi(rd)
    } else {
        e.setdbits(rd)
    }
}

/// the sum of the lanes of the vector in local `t`, as an i32
fn sum(e: &mut Em, lanes: Lanes, t: u32) {
    for k in 0..lanes.count() {
        e.lget(t);
        e.simd(simd::EXTRACT_LANE_U[usize::from(lanes.size)]);
        e.op(k);
        if k > 0 {
            e.op(op::I32_ADD)
        }
    }
}

/// cut the i32 on the stack down to the lane size
fn truncate(e: &mut Em, size: u8) {
    if size < 2 {
        e.i32c(if size == 0 { 0xFF } else { 0xFFFF });
        e.op(op::I32_AND)
    }
}

// ---- arithmetic on 64-bit intermediates ----

/// Saturate the number on the stack to `bits` bits. A number that is unsigned itself needs an unsigned comparison with
/// the upper bound even when its high bit is set.
fn clamp(e: &mut Em, t: u32, bits: usize, unsigned: bool, input_unsigned: bool) {
    let max = if unsigned { (u64::MAX >> (64 - bits)) as i64 } else { i64::MAX >> (64 - bits) };
    if !input_unsigned {
        let min = if unsigned { 0 } else { !max };
        e.lset(t);
        e.i64c(min);
        e.lget(t);
        e.lget(t);
        e.i64c(min);
        e.op(op::I64_LT_S);
        e.select();
    }
    e.lset(t);
    e.i64c(max);
    e.lget(t);
    e.lget(t);
    e.i64c(max);
    e.op(if input_unsigned { op::I64_GT_U } else { op::I64_GT_S });
    e.select();
}

fn abs(e: &mut Em, t: u32) {
    e.lset(t);
    e.i64c(0);
    e.lget(t);
    e.op(op::I64_SUB);
    e.lget(t);
    e.lget(t);
    e.i64c(0);
    e.op(op::I64_LT_S);
    e.select()
}

/// the sign of the number in a local: 0 or -1
fn sign(e: &mut Em, x: u32) {
    e.lget(x);
    e.i64c(63);
    e.op(op::I64_SHR_S)
}

/// Saturating addition and subtraction of 64-bit numbers. Signed ones overflow if the result differs in sign from x and
/// from y (or for subtraction, !y).
fn sat64(e: &mut Em, x: u32, y: u32, t: u32, unsigned: bool, sub: bool) {
    e.lget(x);
    e.lget(y);
    e.op(if sub { op::I64_SUB } else { op::I64_ADD });
    e.lset(t);
    if unsigned {
        e.i64c(if sub { 0 } else { -1 });
        e.lget(t);
        e.lget(t);
        e.lget(x);
        e.op(if sub { op::I64_GT_U } else { op::I64_LT_U });
    } else {
        sign(e, x);
        e.i64c(i64::MAX);
        e.op(op::I64_XOR);
        e.lget(t);
        e.lget(x);
        e.lget(t);
        e.op(op::I64_XOR);
        e.lget(y);
        e.lget(if sub { x } else { t });
        e.op(op::I64_XOR);
        e.op(op::I64_AND);
        e.i64c(0);
        e.op(op::I64_LT_S);
    }
    e.select()
}

/// Shift right by a positive count, which may exceed the size. Rounding adds the last discarded bit after the shift, as
/// adding half before could overflow.
fn right(e: &mut Em, x: u32, count: u32, unsigned: bool, round: bool) {
    e.lget(x);
    e.lget(count);
    e.op(if unsigned { op::I64_SHR_U } else { op::I64_SHR_S });
    if unsigned {
        e.i64c(0)
    } else {
        sign(e, x)
    }
    e.lget(count);
    e.i64c(64);
    e.op(op::I64_LT_U);
    e.select();
    if round {
        e.lget(x);
        e.lget(count);
        e.i64c(1);
        e.op(op::I64_SUB);
        e.op(op::I64_SHR_U);
        e.i64c(1);
        e.op(op::I64_AND);
        if unsigned {
            e.i64c(0)
        } else {
            e.lget(x);
            e.i64c(63);
            e.op(op::I64_SHR_U)
        }
        e.lget(count);
        e.i64c(64);
        e.op(op::I64_LE_U);
        e.select();
        e.op(op::I64_ADD)
    }
}

/// Shift left by a count that is not negative. Saturating: if shifting back does not give the number again.
fn left(e: &mut Em, x: u32, count: u32, t: u32, bits: usize, unsigned: bool, saturate: bool) {
    let shr = if unsigned { op::I64_SHR_U } else { op::I64_SHR_S };
    e.lget(x);
    e.lget(count);
    e.op(op::I64_SHL);
    e.lset(t);
    e.lget(t);
    if saturate {
        if unsigned {
            e.i64c((u64::MAX >> (64 - bits)) as i64)
        } else {
            sign(e, x);
            e.i64c(i64::MAX >> (64 - bits));
            e.op(op::I64_XOR)
        }
        e.lget(t);
        if bits < 64 {
            e.i64c(64 - bits as i64);
            e.op(op::I64_SHL);
            e.i64c(64 - bits as i64);
            e.op(shr)
        }
        e.lget(count);
        e.op(shr);
        e.lget(x);
        e.op(op::I64_EQ)
    } else {
        e.i64c(0)
    }
    e.lget(count);
    e.i64c(64);
    e.op(op::I64_LT_U);
    if saturate {
        e.op(op::I32_AND);
        e.lget(x);
        e.op(op::I64_EQZ);
        e.op(op::I32_OR)
    }
    e.select()
}

// ---- integer operations ----

fn int3(e: &mut Em, op: IntOp3, unsigned: bool, lanes: Lanes, rd: Reg, rn: Reg, rm: VArg) {
    use IntOp3::*;
    let (q, size) = (lanes.q, lanes.size);
    let s = usize::from(size);
    match (op, rm) {
        (Add | Sub | Cmp(_), VArg::Vector(rm)) if lanes.scalar => {
            if let Cmp(_) = op {
                e.i64c(0)
            }
            e.dbits(rn);
            e.dbits(rm);
            match op {
                Add => e.op(op::I64_ADD),
                Cmp(cmp) => {
                    match cmp {
                        VCmp::Gt => e.op(op::I64_GT_S + u8::from(unsigned)),
                        VCmp::Ge => e.op(op::I64_GE_S + u8::from(unsigned)),
                        VCmp::Test => {
                            e.op(op::I64_AND);
                            e.i64c(0);
                            e.op(op::I64_NE)
                        }
                        _ => e.op(op::I64_EQ),
                    }
                    // all ones if true
                    e.op(op::I64_EXTEND_I32_U);
                    e.op(op::I64_SUB)
                }
                _ => e.op(op::I64_SUB),
            }
            e.setdbits(rd)
        }
        (Add | Sub | Cmp(_) | Max | Min, VArg::Vector(rm)) => {
            e.v(rn);
            e.v(rm);
            let opcode = match (op, unsigned) {
                (Add, _) => ADD[s],
                (Cmp(VCmp::Gt | VCmp::Ge), true) if size == 3 => {
                    // there is no unsigned comparison of 64-bit lanes: flip the sign bits
                    let t = e.tmp(V128);
                    let flip = |e: &mut Em| {
                        e.i64c(i64::MIN);
                        e.simd(simd::I64X2_SPLAT);
                        e.simd(simd::V128_XOR)
                    };
                    e.lset(t);
                    flip(e);
                    e.lget(t);
                    flip(e);
                    if op == Cmp(VCmp::Gt) {
                        GT_S[s]
                    } else {
                        GE_S[s]
                    }
                }
                (Cmp(VCmp::Gt), true) => GT_U[s],
                (Cmp(VCmp::Gt), false) => GT_S[s],
                (Cmp(VCmp::Ge), true) => GE_U[s],
                (Cmp(VCmp::Ge), false) => GE_S[s],
                (Cmp(VCmp::Test), _) => {
                    e.simd(simd::V128_AND);
                    zero(e);
                    NE[s]
                }
                (Cmp(_), _) => EQ[s],
                (Max, true) => MAX_U[s],
                (Max, false) => MAX_S[s],
                (Min, true) => MIN_U[s],
                (Min, false) => MIN_S[s],
                _ => SUB[s],
            };
            e.simd(opcode);
            e.setvq(q, rd)
        }
        (Addp | Maxp | Minp, VArg::Vector(rm)) => {
            e.v(rn);
            e.v(rm);
            let tb = e.tmp(V128);
            e.lset(tb);
            let ta = e.tmp(V128);
            e.lset(ta);
            // the even lanes of both operands, and the odd ones
            let n = lanes.count();
            for odd in 0..2 {
                e.lget(ta);
                e.lget(tb);
                shuffle_lanes(e, size, 16 >> size, |k| match k {
                    _ if k >= n => 0,
                    _ if k < n / 2 => 2 * k + odd,
                    _ => (16 >> size) + 2 * (k - n / 2) + odd,
                })
            }
            e.simd(match (op, unsigned) {
                (Maxp, true) => MAX_U[s],
                (Maxp, false) => MAX_S[s],
                (Minp, true) => MIN_U[s],
                (Minp, false) => MIN_S[s],
                _ => ADD[s],
            });
            e.setvq(q, rd)
        }
        (Mul | Mla | Mls, VArg::Vector(rm)) if size != 0 => {
            e.v(rn);
            e.v(rm);
            e.simd(if size == 1 { simd::I16X8_MUL } else { simd::I32X4_MUL });
            if op != Mul {
                let t = e.tmp(V128);
                e.lset(t);
                e.v(rd);
                e.lget(t);
                e.simd(if op == Mla { ADD[s] } else { SUB[s] })
            }
            e.setvq(q, rd)
        }
        (Mul | Mla | Mls | Qdmulh | Qrdmulh, _) => {
            let t = e.tmp(I64);
            zero(e);
            for k in 0..lanes.count() {
                if let Mla | Mls = op {
                    lane(e, rd, size, k, unsigned)
                }
                lane(e, rn, size, k, false);
                arg_lane(e, rm, size, k, false);
                e.op(op::I64_MUL);
                match op {
                    Mla => e.op(op::I64_ADD),
                    Mls => e.op(op::I64_SUB),
                    Mul => {}
                    _ => {
                        if op == Qrdmulh {
                            e.i64c(1 << (lanes.bits() - 2));
                            e.op(op::I64_ADD)
                        }
                        e.i64c(lanes.bits() as i64 - 1);
                        e.op(op::I64_SHR_S);
                        clamp(e, t, lanes.bits(), false, false)
                    }
                }
                put(e, size, k)
            }
            e.setvq(q, rd)
        }
        (Pmul, _) => {
            zero(e);
            for k in 0..lanes.count() {
                polynomial_product(e, rn, rm, k);
                put(e, size, k)
            }
            e.setvq(q, rd)
        }
        (Shl, _) if !lanes.scalar => {
            shift_by_lanes(e, unsigned, lanes, rn, rm);
            e.setvq(q, rd)
        }
        (Shl | Qshl | Rshl | Qrshl, _) => {
            // the count is a signed byte, even for unsigned 64-bit lanes
            let x = e.tmp(I64);
            let count = e.tmp(I64);
            let t = e.tmp(I64);
            zero(e);
            for k in 0..lanes.count() {
                lane(e, rn, size, k, unsigned);
                e.lset(x);
                arg_lane(e, rm, size, k, true);
                e.op(op::I64_EXTEND8_S);
                e.lset(count);
                e.lget(count);
                e.i64c(0);
                e.op(op::I64_GE_S);
                e.if_ty(I64);
                left(e, x, count, t, lanes.bits(), unsigned, matches!(op, Qshl | Qrshl));
                e.else_();
                e.i64c(0);
                e.lget(count);
                e.op(op::I64_SUB);
                e.lset(count);
                right(e, x, count, unsigned, matches!(op, Rshl | Qrshl));
                e.end();
                put(e, size, k)
            }
            e.setvq(q, rd)
        }
        (Hadd | Rhadd | Hsub | Qadd | Qsub | Abd | Aba, _)
        | (Add | Sub | Cmp(_) | Max | Min | Addp | Maxp | Minp, VArg::Lane(..)) => {
            let x = e.tmp(I64);
            let y = e.tmp(I64);
            let t = e.tmp(I64);
            zero(e);
            for k in 0..lanes.count() {
                lane(e, rn, size, k, unsigned);
                arg_lane(e, rm, size, k, unsigned);
                if size == 3 {
                    // (only Qadd and Qsub)
                    e.lset(y);
                    e.lset(x);
                    sat64(e, x, y, t, unsigned, op == Qsub);
                    put(e, size, k);
                    continue;
                }
                e.op(if matches!(op, Hsub | Qsub | Abd | Aba) { op::I64_SUB } else { op::I64_ADD });
                match op {
                    Qadd | Qsub => clamp(e, t, lanes.bits(), unsigned, false),
                    Abd => abs(e, t),
                    Aba => {
                        abs(e, t);
                        lane(e, rd, size, k, unsigned);
                        e.op(op::I64_ADD)
                    }
                    _ => {
                        if op == Rhadd {
                            e.i64c(1);
                            e.op(op::I64_ADD)
                        }
                        e.i64c(1);
                        e.op(op::I64_SHR_S)
                    }
                }
                put(e, size, k)
            }
            e.setvq(q, rd)
        }
    }
}

/// the product of two bytes as polynomials: with exclusive or for addition
fn polynomial_product(e: &mut Em, rn: Reg, rm: VArg, k: u8) {
    for b in 0..8 {
        lane(e, rn, 0, k, true);
        e.i64c(b);
        e.op(op::I64_SHL);
        e.i64c(0);
        arg_lane(e, rm, 0, k, true);
        e.i64c(1 << b);
        e.op(op::I64_AND);
        e.op(op::I32_WRAP_I64);
        e.select();
        if b != 0 {
            e.op(op::I64_XOR)
        }
    }
}

/// USHL and SSHL: shift each lane left by the signed low byte of rm's lane, without branches
fn shift_by_lanes(e: &mut Em, unsigned: bool, lanes: Lanes, rn: Reg, rm: VArg) {
    let (VArg::Vector(rm) | VArg::Lane(rm, _)) = rm;
    let size = usize::from(lanes.size);
    let bits = lanes.bits() as i64;
    let tn = e.tmp(V128);
    let tm = e.tmp(V128);
    let acc = e.tmp(V128);
    let x = e.tmp(I64);
    let count = e.tmp(I64);
    e.v(rn);
    e.lset(tn);
    e.v(rm);
    e.lset(tm);
    zero(e);
    e.lset(acc);
    for k in 0..lanes.count() {
        e.lget(tn);
        e.simd(if unsigned { simd::EXTRACT_LANE_U } else { simd::EXTRACT_LANE_S }[size]);
        e.op(k);
        if size < 3 {
            e.op(if unsigned { op::I64_EXTEND_I32_U } else { op::I64_EXTEND_I32_S })
        }
        e.lset(x);
        e.lget(tm);
        e.simd(simd::EXTRACT_LANE_U[size]);
        e.op(k);
        if size < 3 {
            e.op(op::I64_EXTEND_I32_U)
        }
        e.op(op::I64_EXTEND8_S);
        e.lset(count);
        e.lget(acc);
        // to the left: 0 from the lane size on
        e.lget(x);
        e.lget(count);
        e.op(op::I64_SHL);
        e.i64c(0);
        e.lget(count);
        e.i64c(bits);
        e.op(op::I64_LT_S);
        e.select();
        // to the right by the opposite count: only sign bits from the lane size on
        let opposite = |e: &mut Em| {
            e.i64c(0);
            e.lget(count);
            e.op(op::I64_SUB)
        };
        e.lget(x);
        opposite(e);
        e.op(if unsigned { op::I64_SHR_U } else { op::I64_SHR_S });
        if unsigned {
            e.i64c(0)
        } else {
            sign(e, x)
        }
        opposite(e);
        e.i64c(bits);
        e.op(op::I64_LT_S);
        e.select();
        e.lget(count);
        e.i64c(0);
        e.op(op::I64_GE_S);
        e.select();
        put(e, lanes.size, k);
        e.lset(acc)
    }
    e.lget(acc)
}

fn int2(e: &mut Em, op: IntOp2, unsigned: bool, lanes: Lanes, rd: Reg, rn: Reg) {
    let (q, size) = (lanes.q, lanes.size);
    let s = usize::from(size);
    match op {
        IntOp2::Addlp | IntOp2::Adalp => {
            if op == IntOp2::Adalp {
                e.v(rd)
            }
            if size < 2 {
                e.v(rn);
                e.simd(simd::I16X8_EXTADD_PAIRWISE_I8X16_S + 2 * u32::from(size) + u32::from(unsigned))
            } else {
                zero(e);
                for k in 0..lanes.count() / 2 {
                    lane(e, rn, size, 2 * k, unsigned);
                    lane(e, rn, size, 2 * k + 1, unsigned);
                    e.op(op::I64_ADD);
                    put(e, size + 1, k)
                }
            }
            if op == IntOp2::Adalp {
                e.simd(ADD[s + 1])
            }
            e.setvq(q, rd)
        }
        IntOp2::CmpZero(cmp) if lanes.scalar => {
            e.i64c(0);
            e.dbits(rn);
            e.i64c(0);
            e.op(match cmp {
                VCmp::Gt => op::I64_GT_S,
                VCmp::Ge => op::I64_GE_S,
                VCmp::Le => op::I64_LE_S,
                VCmp::Lt => op::I64_LT_S,
                VCmp::Eq | VCmp::Test => op::I64_EQ,
            });
            e.op(op::I64_EXTEND_I32_U);
            e.op(op::I64_SUB);
            e.setdbits(rd)
        }
        IntOp2::CmpZero(VCmp::Le) => {
            zero(e);
            e.v(rn);
            e.simd(GE_S[s]);
            e.setvq(q, rd)
        }
        IntOp2::CmpZero(cmp) => {
            e.v(rn);
            zero(e);
            e.simd(match cmp {
                VCmp::Gt => GT_S[s],
                VCmp::Ge => GE_S[s],
                VCmp::Lt => LT_S[s],
                _ => EQ[s],
            });
            e.setvq(q, rd)
        }
        IntOp2::Cls | IntOp2::Clz => {
            zero(e);
            for k in 0..lanes.count() {
                lane(e, rn, size, k, unsigned);
                if op == IntOp2::Cls {
                    lane(e, rn, size, k, false);
                    e.i64c(63);
                    e.op(op::I64_SHR_S);
                    e.op(op::I64_XOR)
                }
                e.op(op::I64_CLZ);
                e.i64c(64 - lanes.bits() as i64 + i64::from(op == IntOp2::Cls));
                e.op(op::I64_SUB);
                put(e, size, k)
            }
            e.setvq(q, rd)
        }
        IntOp2::Rbit => {
            zero(e);
            for k in 0..lanes.count() {
                lane(e, rn, 0, k, true);
                let t = e.tmp(I64);
                for (distance, mask) in [(1, 0x55), (2, 0x33), (4, 0x0F)] {
                    e.lset(t);
                    e.lget(t);
                    e.i64c(distance);
                    e.op(op::I64_SHR_U);
                    e.i64c(mask);
                    e.op(op::I64_AND);
                    e.lget(t);
                    e.i64c(mask);
                    e.op(op::I64_AND);
                    e.i64c(distance);
                    e.op(op::I64_SHL);
                    e.op(op::I64_OR)
                }
                put(e, 0, k)
            }
            e.setvq(q, rd)
        }
        IntOp2::Cnt => {
            e.v(rn);
            e.simd(simd::I8X16_POPCNT);
            e.setvq(q, rd)
        }
        IntOp2::Not => {
            e.v(rn);
            e.simd(simd::V128_NOT);
            e.setvq(q, rd)
        }
        IntOp2::Neg if !lanes.scalar => {
            zero(e);
            e.v(rn);
            e.simd(SUB[s]);
            e.setvq(q, rd)
        }
        IntOp2::Abs if !lanes.scalar => {
            e.v(rn);
            e.simd(ABS[s]);
            e.setvq(q, rd)
        }
        IntOp2::Neg | IntOp2::Abs | IntOp2::Qneg | IntOp2::Qabs => {
            let t = e.tmp(I64);
            zero(e);
            for k in 0..lanes.count() {
                if let IntOp2::Neg | IntOp2::Qneg = op {
                    e.i64c(0);
                    lane(e, rn, size, k, false);
                    e.op(op::I64_SUB)
                } else {
                    lane(e, rn, size, k, false);
                    abs(e, t)
                }
                match op {
                    IntOp2::Qneg | IntOp2::Qabs if size == 3 => {
                        // only the lowest number overflows, to itself
                        e.lset(t);
                        e.i64c(i64::MAX);
                        e.lget(t);
                        e.lget(t);
                        e.i64c(i64::MIN);
                        e.op(op::I64_EQ);
                        e.select()
                    }
                    IntOp2::Qneg | IntOp2::Qabs => clamp(e, t, lanes.bits(), false, false),
                    _ => {}
                }
                put(e, size, k)
            }
            e.setvq(q, rd)
        }
        IntOp2::Suqadd => {
            let t = e.tmp(I64);
            zero(e);
            for k in 0..lanes.count() {
                lane(e, rd, size, k, unsigned);
                lane(e, rn, size, k, !unsigned);
                e.op(op::I64_ADD);
                if size < 3 {
                    clamp(e, t, lanes.bits(), unsigned, false);
                    put(e, size, k);
                    continue;
                }
                e.lset(t);
                if unsigned {
                    // overflow if the sum wraps around for a positive operand, or does not for a negative one
                    lane(e, rn, size, k, false);
                    e.i64c(63);
                    e.op(op::I64_SHR_S);
                    e.i64c(-1);
                    e.op(op::I64_XOR);
                    e.lget(t);
                    e.lget(t);
                    lane(e, rd, size, k, true);
                    e.op(op::I64_LT_U);
                    lane(e, rn, size, k, false);
                    e.i64c(0);
                    e.op(op::I64_LT_S);
                    e.op(op::I32_XOR)
                } else {
                    e.i64c(i64::MAX);
                    e.lget(t);
                    e.lget(t);
                    lane(e, rd, size, k, false);
                    e.op(op::I64_LT_S)
                }
                e.select();
                put(e, size, k)
            }
            e.setvq(q, rd)
        }
        IntOp2::Recpe | IntOp2::Rsqrte => estimate(e, op == IntOp2::Rsqrte, lanes, rd, rn),
        IntOp2::Rev(container) => {
            e.v(rn);
            e.v(rn);
            // the lanes of a container: flip the low bits of the lane number
            let flip = (1 << (container - size)) - 1;
            shuffle_lanes(e, size, 16 >> size, |k| k ^ flip);
            e.setvq(q, rd)
        }
        IntOp2::Shll => {
            e.v(rn);
            e.simd(EXTEND[s] + 2 + u32::from(q));
            e.i32c(lanes.bits() as i32);
            e.simd(SHL[s + 1]);
            e.setv(rd)
        }
        IntOp2::Xtn => {
            e.v(rn);
            e.v(rn);
            shuffle_lanes(e, size, 8 >> size, |k| 2 * k);
            set_narrow(e, lanes, rd)
        }
        IntOp2::Qxtn | IntOp2::Qxtun => {
            let source_unsigned = op == IntOp2::Qxtn && unsigned;
            let t = e.tmp(I64);
            zero(e);
            for k in 0..lanes.half().0 {
                lane(e, rn, size + 1, k, source_unsigned);
                clamp(e, t, lanes.bits(), unsigned, source_unsigned);
                put(e, size, k)
            }
            set_narrow(e, lanes, rd)
        }
    }
}

/// URECPE and URSQRTE. A lane is a fraction of 2^32. Arm samples the midpoint of an interval with eight significant bits,
/// rounds the estimate to 1/256 and returns it as a fixed-point number with one integer bit.
fn estimate(e: &mut Em, sqrt: bool, lanes: Lanes, rd: Reg, rn: Reg) {
    let a = e.tmp(I32);
    zero(e);
    for k in 0..lanes.count() {
        raw_lane(e, rn, 2, k, true);
        e.i32c(23);
        e.op(op::I32_SHR_U);
        e.lset(a);
        e.i32c(-1);
        e.f64c(if sqrt { 8192f64 } else { 262144f64 });
        e.lget(a);
        e.i32c(1);
        e.op(op::I32_SHL);
        e.i32c(1);
        e.op(op::I32_OR);
        if sqrt {
            // intervals are twice as wide from 1/2 on
            e.lget(a);
            e.i32c(1);
            e.op(op::I32_OR);
            e.i32c(1);
            e.op(op::I32_SHL);
            e.lget(a);
            e.i32c(256);
            e.op(op::I32_LT_U);
            e.select()
        }
        e.op(op::F64_CONVERT_I32_U);
        if sqrt {
            e.op(op::F64_SQRT)
        }
        e.op(op::F64_DIV);
        e.f64c(0.5f64);
        e.op(op::F64_ADD);
        e.op(op::I32_TRUNC_F64_U);
        e.i32c(23);
        e.op(op::I32_SHL);
        e.lget(a);
        e.i32c(if sqrt { 128 } else { 256 });
        e.op(op::I32_LT_U);
        e.select();
        e.simd(simd::I32X4_REPLACE_LANE);
        e.op(k)
    }
    e.setvq(lanes.q, rd)
}

fn long(e: &mut Em, op: LongOp, unsigned: bool, lanes: Lanes, rd: Reg, rn: Reg, rm: VArg) {
    use LongOp::*;
    let size = lanes.size;
    let s = usize::from(size);
    let (count, first) = lanes.half();
    let form = u32::from(first != 0) + if unsigned { 2 } else { 0 };
    match (op, rm) {
        (Addl | Subl | Addw | Subw, VArg::Vector(rm)) => {
            e.v(rn);
            if let Addl | Subl = op {
                e.simd(EXTEND[s] + form)
            }
            e.v(rm);
            e.simd(EXTEND[s] + form);
            e.simd(if let Addl | Addw = op { ADD[s + 1] } else { SUB[s + 1] })
        }
        (Mull, VArg::Vector(rm)) => {
            e.v(rn);
            e.v(rm);
            e.simd(EXTMUL[s] + form)
        }
        (Pmull, _) => {
            zero(e);
            for k in 0..count {
                polynomial_product(e, rn, rm, k + first);
                put(e, size + 1, k)
            }
        }
        (Qdmull | Qdmlal | Qdmlsl, _) => {
            let t = e.tmp(I64);
            let x = e.tmp(I64);
            let y = e.tmp(I64);
            zero(e);
            for k in 0..count {
                lane(e, rn, size, k + first, false);
                arg_lane(e, rm, size, k + first, false);
                e.op(op::I64_MUL);
                e.lset(x);
                sat64(e, x, x, t, false, false);
                if size == 1 {
                    clamp(e, t, 32, false, false)
                }
                if op != Qdmull {
                    e.lset(y);
                    lane(e, rd, size + 1, k, false);
                    e.lset(x);
                    sat64(e, x, y, t, false, op == Qdmlsl);
                    if size == 1 {
                        clamp(e, t, 32, false, false)
                    }
                }
                put(e, size + 1, k)
            }
        }
        _ => {
            let accumulates = matches!(op, Mlal | Mlsl | Abal);
            let t = e.tmp(I64);
            zero(e);
            for k in 0..count {
                if accumulates {
                    lane(e, rd, size + 1, k, unsigned)
                }
                lane(e, rn, size, k + first, unsigned);
                arg_lane(e, rm, size, k + first, unsigned);
                if let Abdl | Abal = op {
                    e.op(op::I64_SUB);
                    abs(e, t)
                } else {
                    e.op(op::I64_MUL)
                }
                if accumulates {
                    e.op(if op == Mlsl { op::I64_SUB } else { op::I64_ADD })
                }
                put(e, size + 1, k)
            }
        }
    }
    e.setv(rd)
}

fn shift(e: &mut Em, op: ShiftOp, unsigned: bool, lanes: Lanes, rd: Reg, rn: Reg, amount: u8) {
    use ShiftOp::*;
    let Lanes { scalar, q, size } = lanes;
    let s = usize::from(size);
    let bits = lanes.bits();
    // Wasm shifts by the amount modulo the lane size
    let whole = usize::from(amount) == bits;
    let shr = if unsigned { SHR_U } else { SHR_S };
    match op {
        Shl | Shr if scalar => {
            if whole && unsigned {
                e.i64c(0)
            } else {
                e.dbits(rn);
                e.i64c(amount.min(63).into());
                e.op(match (op, unsigned) {
                    (Shl, _) => op::I64_SHL,
                    (_, true) => op::I64_SHR_U,
                    (_, false) => op::I64_SHR_S,
                })
            }
            e.setdbits(rd)
        }
        Shl | Shr if !whole => {
            e.v(rn);
            e.i32c(amount.into());
            e.simd(if op == Shl { SHL[s] } else { shr[s] });
            e.setvq(q, rd)
        }
        // (shifting out all bits leaves nothing to add)
        Sra if !(scalar || whole && unsigned) => {
            e.v(rd);
            e.v(rn);
            e.i32c(amount.min(bits as u8 - 1).into());
            e.simd(shr[s]);
            e.simd(ADD[s]);
            e.setvq(q, rd)
        }
        Sli | Sri => {
            if whole {
                e.v(rd)
            } else {
                e.v(rn);
                e.i32c(amount.into());
                e.simd(if op == Sli { SHL[s] } else { SHR_U[s] });
                e.v(rd);
                // the bits that come from the source
                let mask = if op == Sli { u64::MAX << amount } else { u64::MAX >> (64 - bits + usize::from(amount)) };
                e.kc(size == 3, mask);
                e.simd(simd::SPLAT[s]);
                e.simd(simd::V128_BITSELECT)
            }
            e.setvq(q && !scalar, rd)
        }
        Shll => {
            e.v(rn);
            e.simd(EXTEND[s] + u32::from(q) + if unsigned { 2 } else { 0 });
            if amount != 0 {
                e.i32c(amount.into());
                e.simd(SHL[s + 1])
            }
            e.setv(rd)
        }
        Shrn => {
            e.v(rn);
            e.i32c(amount.into());
            e.simd(SHR_U[s + 1]);
            let t = e.tmp(V128);
            e.lset(t);
            e.lget(t);
            e.lget(t);
            shuffle_lanes(e, size, 8 >> size, |k| 2 * k);
            set_narrow(e, lanes, rd)
        }
        _ => {
            let narrows = matches!(op, Rshrn | Qshrn | Qrshrn | Qshrun | Qrshrun);
            let source_unsigned = unsigned && !matches!(op, Qshlu | Qshrun | Qrshrun);
            let x = e.tmp(I64);
            let count = e.tmp(I64);
            let t = e.tmp(I64);
            e.i64c(amount.into());
            e.lset(count);
            zero(e);
            for k in 0..if narrows { lanes.half().0 } else { lanes.count() } {
                lane(e, rn, size + u8::from(narrows), k, source_unsigned);
                e.lset(x);
                if let Qshl | Qshlu = op {
                    if op == Qshlu {
                        // negative numbers saturate to 0
                        e.i64c(0);
                        e.lget(x);
                        e.lget(x);
                        e.i64c(0);
                        e.op(op::I64_LT_S);
                        e.select();
                        e.lset(x)
                    }
                    left(e, x, count, t, bits, unsigned, true)
                } else {
                    right(e, x, count, source_unsigned, matches!(op, Rshr | Rsra | Rshrn | Qrshrn | Qrshrun))
                }
                match op {
                    Qshrn | Qrshrn | Qshrun | Qrshrun => clamp(e, t, bits, unsigned, source_unsigned),
                    Sra | Rsra => {
                        lane(e, rd, size, k, true);
                        e.op(op::I64_ADD)
                    }
                    _ => {}
                }
                put(e, size, k)
            }
            if narrows {
                set_narrow(e, lanes, rd)
            } else {
                e.setvq(q, rd)
            }
        }
    }
}

// ---- floating-point operations ----

/// the opcode for 4 single-precision lanes or 2 double-precision ones; arithmetic is 12 opcodes apart, comparisons 6
fn arithmetic(dbl: bool, single: u32) -> u32 {
    single + if dbl { simd::F64X2_ADD - simd::F32X4_ADD } else { 0 }
}
fn comparison(dbl: bool, cmp: VCmp) -> u32 {
    let single = match cmp {
        VCmp::Gt => simd::F32X4_GT,
        VCmp::Ge => simd::F32X4_GE,
        VCmp::Le => simd::F32X4_LE,
        VCmp::Lt => simd::F32X4_LT,
        VCmp::Eq | VCmp::Test => simd::F32X4_EQ,
    };
    single + if dbl { simd::F64X2_EQ - simd::F32X4_EQ } else { 0 }
}

/// Number of lanes. (Two double-precision ones without q are a reserved encoding; then only the first matters.)
fn fp_count(lanes: Lanes) -> u8 {
    match lanes {
        Lanes { scalar: true, .. } => 1,
        Lanes { q: true, size: 2, .. } => 4,
        _ => 2,
    }
}

/// write a vector, or its first lane if the instruction is a scalar one
fn set_fp(e: &mut Em, lanes: Lanes, rd: Reg) {
    if lanes.scalar && !lanes.dbl() {
        e.simd(simd::I32X4_EXTRACT_LANE);
        e.op(0);
        e.op(op::I64_EXTEND_I32_U);
        e.setdbits(rd)
    } else {
        e.setvq(lanes.q && !lanes.scalar, rd)
    }
}

fn fp3(e: &mut Em, op: FpLaneOp3, lanes: Lanes, rd: Reg, rn: Reg, rm: VArg) {
    use FpLaneOp3::*;
    let dbl = lanes.dbl();
    // the last operand, with a single lane repeated
    let factor = |e: &mut Em| match rm {
        VArg::Vector(rm) => e.v(rm),
        VArg::Lane(rm, k) => {
            fp(e, rm, k, dbl);
            e.simd(if dbl { simd::F64X2_SPLAT } else { simd::F32X4_SPLAT })
        }
    };
    match (op, rm) {
        (Mul, VArg::Lane(rm, k)) => {
            if lanes.scalar {
                e.fp(dbl, rn)
            } else {
                e.v(rn)
            }
            match (dbl, k) {
                (false, _) => fp(e, rm, k, false),
                (true, 0) => e.d(rm),
                (true, _) => {
                    e.hi(rm);
                    e.op(op::F64_REINTERPRET_I64)
                }
            }
            if lanes.scalar {
                e.fop(dbl, op::F32_MUL);
                e.setfp(dbl, rd)
            } else {
                e.simd(if dbl { simd::F64X2_SPLAT } else { simd::F32X4_SPLAT });
                e.simd(arithmetic(dbl, simd::F32X4_MUL));
                e.setvq(lanes.q, rd)
            }
            return;
        }
        (Abd, VArg::Vector(rm)) if lanes.scalar => {
            e.fp(dbl, rn);
            e.fp(dbl, rm);
            e.fop(dbl, op::F32_SUB);
            e.fop(dbl, op::F32_ABS);
            e.setfp(dbl, rd);
            return;
        }
        (MinMax { min, num }, _) => {
            zero(e);
            for k in 0..fp_count(lanes) {
                fp(e, rn, k, dbl);
                match rm {
                    VArg::Vector(rm) => fp(e, rm, k, dbl),
                    VArg::Lane(rm, k) => fp(e, rm, k, dbl),
                }
                minmax(e, dbl, num, min);
                fp_put(e, k, dbl)
            }
        }
        (Mla | Mls, _) => {
            // relaxed, like the scalar ones
            e.v(rn);
            factor(e);
            e.v(rd);
            let madd = if dbl { simd::F64X2_RELAXED_MADD } else { simd::F32X4_RELAXED_MADD };
            e.simd(madd + u32::from(op == Mls))
        }
        (CmpAbs(cmp), _) => {
            e.v(rn);
            e.simd(arithmetic(dbl, simd::F32X4_ABS));
            factor(e);
            e.simd(arithmetic(dbl, simd::F32X4_ABS));
            e.simd(comparison(dbl, cmp))
        }
        (Add | Sub | Mul | Div | Cmp(_) | Abd, _) => {
            e.v(rn);
            factor(e);
            e.simd(match op {
                Add => arithmetic(dbl, simd::F32X4_ADD),
                Mul => arithmetic(dbl, simd::F32X4_MUL),
                Div => arithmetic(dbl, simd::F32X4_DIV),
                Cmp(cmp) => comparison(dbl, cmp),
                _ => arithmetic(dbl, simd::F32X4_SUB),
            });
            if op == Abd {
                e.simd(arithmetic(dbl, simd::F32X4_ABS))
            }
        }
    }
    set_fp(e, lanes, rd)
}

fn fp_pair(e: &mut Em, op: FpLaneOp3, lanes: Lanes, rd: Reg, rn: Reg, rm: Reg) {
    let dbl = lanes.dbl();
    let combine = |e: &mut Em| match op {
        FpLaneOp3::MinMax { min, num } => minmax(e, dbl, num, min),
        _ => e.fop(dbl, op::F32_ADD),
    };
    if lanes.scalar && op == FpLaneOp3::Add {
        if dbl {
            e.d(rn);
            e.hi(rn);
            e.op(op::F64_REINTERPRET_I64)
        } else {
            fp(e, rn, 0, false);
            fp(e, rn, 1, false)
        }
        combine(e);
        e.setfp(dbl, rd);
        return;
    }
    let n = fp_count(lanes);
    zero(e);
    for k in 0..n {
        let r = if lanes.scalar || k < n / 2 { rn } else { rm };
        fp(e, r, 2 * k % n, dbl);
        fp(e, r, 2 * k % n + 1, dbl);
        combine(e);
        fp_put(e, k, dbl)
    }
    set_fp(e, lanes, rd)
}

fn fp2(e: &mut Em, op: FpLaneOp2, lanes: Lanes, rd: Reg, rn: Reg) {
    let (dbl, q) = (lanes.dbl(), lanes.q);
    match op {
        FpLaneOp2::CmpZero(cmp) => {
            e.v(rn);
            zero(e);
            e.simd(comparison(dbl, cmp))
        }
        FpLaneOp2::Abs | FpLaneOp2::Neg | FpLaneOp2::Sqrt => {
            e.v(rn);
            e.simd(arithmetic(
                dbl,
                match op {
                    FpLaneOp2::Abs => simd::F32X4_ABS,
                    FpLaneOp2::Neg => simd::F32X4_NEG,
                    _ => simd::F32X4_SQRT,
                },
            ))
        }
        FpLaneOp2::Rint(mode) => {
            zero(e);
            for k in 0..fp_count(lanes) {
                fp(e, rn, k, dbl);
                round(e, dbl, mode);
                fp_put(e, k, dbl)
            }
        }
        FpLaneOp2::ToInt { round: Round::Zero, unsigned } => {
            let form = if dbl { 6 } else { 0 } + u8::from(unsigned);
            match (lanes.scalar, dbl) {
                (true, _) => {
                    e.fp(dbl, rn);
                    e.trunc_sat(form);
                    if !dbl {
                        e.op(op::I64_EXTEND_I32_U)
                    }
                    e.setdbits(rd);
                    return;
                }
                (false, false) => {
                    e.v(rn);
                    e.simd(simd::I32X4_TRUNC_SAT_F32X4_S + u32::from(unsigned))
                }
                (false, true) => {
                    fp(e, rn, 0, true);
                    e.trunc_sat(form);
                    e.simd(simd::I64X2_SPLAT);
                    fp(e, rn, 1, true);
                    put_truncated(e, 1, true, unsigned)
                }
            }
        }
        FpLaneOp2::ToInt { round: mode, unsigned } => {
            zero(e);
            for k in 0..fp_count(lanes) {
                fp(e, rn, k, dbl);
                round(e, dbl, mode);
                put_truncated(e, k, dbl, unsigned)
            }
        }
        FpLaneOp2::FromInt { unsigned } => {
            let convert = if dbl { op::F64_CONVERT_I64_S } else { op::F32_CONVERT_I32_S } + u8::from(unsigned);
            match (lanes.scalar, dbl) {
                (true, _) => {
                    e.dbits(rn);
                    if !dbl {
                        e.op(op::I32_WRAP_I64)
                    }
                    e.op(convert);
                    e.setfp(dbl, rd);
                    return;
                }
                (false, false) => {
                    e.v(rn);
                    e.simd(simd::F32X4_CONVERT_I32X4_S + u32::from(unsigned))
                }
                (false, true) => {
                    raw_lane(e, rn, 3, 0, unsigned);
                    e.op(convert);
                    e.simd(simd::F64X2_SPLAT);
                    raw_lane(e, rn, 3, 1, unsigned);
                    e.op(convert);
                    fp_put(e, 1, true)
                }
            }
        }
        FpLaneOp2::Lengthen | FpLaneOp2::Narrow => {
            let narrow = op == FpLaneOp2::Narrow;
            zero(e);
            for k in 0..2 {
                fp(e, rn, if !narrow && q { k + 2 } else { k }, narrow);
                e.op(if narrow { op::F32_DEMOTE_F64 } else { op::F64_PROMOTE_F32 });
                fp_put(e, k, !narrow)
            }
            if narrow {
                set_narrow(e, lanes, rd)
            } else {
                e.setv(rd)
            }
            return;
        }
    }
    set_fp(e, lanes, rd)
}

/// stack: a b -> the larger or smaller one. `num`: a quiet NaN counts as missing, but a signalling one still takes part
/// (and is quieted).
fn minmax(e: &mut Em, dbl: bool, num: bool, min: bool) {
    let op = if min { op::F32_MIN } else { op::F32_MAX };
    if !num {
        e.fop(dbl, op);
        return;
    }
    let ty = if dbl { F64 } else { F32 };
    let a = e.tmp(ty);
    let b = e.tmp(ty);
    e.lset(b);
    e.lset(a);
    for (x, y) in [(a, b), (b, a)] {
        e.lget(y);
        e.lget(x);
        e.lget(x);
        e.fop(dbl, op::F32_ABS);
        if dbl {
            e.op(op::I64_REINTERPRET_F64);
            e.i64c(0x7ff8_0000_0000_0000);
            e.op(op::I64_GE_U)
        } else {
            e.op(op::I32_REINTERPRET_F32);
            e.i32c(0x7fc0_0000);
            e.op(op::I32_GE_U)
        }
        e.select()
    }
    e.fop(dbl, op)
}
