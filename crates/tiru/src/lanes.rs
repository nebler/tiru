// Extra Advanced SIMD forms. Keep the result on the operand stack until every
// source lane has been read (including aliases of the destination).
use crate::lift::{round_away, Em, R_VHI};
use crate::wasm::{op, simd, Emit, F32, F64, I32, I64};

fn lane(e: &mut Em, r: usize, s: usize, k: u8, unsigned: bool) {
    e.v(r);
    e.simd(if unsigned { simd::EXTRACT_LANE_U } else { simd::EXTRACT_LANE_S }[s]);
    e.op(k);
    if s < 3 {
        e.op(if unsigned { op::I64_EXTEND_I32_U } else { op::I64_EXTEND_I32_S })
    }
}

fn zero(e: &mut Em) {
    e.i64c(0);
    e.simd(simd::I64X2_SPLAT)
}

fn put(e: &mut Em, s: usize, k: u8) {
    if s < 3 {
        e.op(op::I32_WRAP_I64)
    }
    e.simd(simd::REPLACE_LANE[s]);
    e.op(k)
}

// Clamp a sign-extended intermediate. An unsigned 64-bit source needs an
// unsigned upper-bound check even when its high bit is set.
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

// Saturating addition/subtraction at full width. For signed operations the
// result overflows if it differs in sign from x and (y for add, !y for sub).
fn sat64(e: &mut Em, x: u32, y: u32, t: u32, u: bool, sub: bool) {
    e.lget(x);
    e.lget(y);
    e.op(if sub { op::I64_SUB } else { op::I64_ADD });
    e.lset(t);
    if u {
        e.i64c(if sub { 0 } else { -1 });
        e.lget(t);
        e.lget(t);
        e.lget(x);
        e.op(if sub { op::I64_GT_U } else { op::I64_LT_U });
    } else {
        e.lget(x);
        e.i64c(63);
        e.op(op::I64_SHR_S);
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

pub(crate) fn emit(e: &mut Em, i: u32) -> bool {
    let d = (i & 31) as usize;
    let n = ((i >> 5) & 31) as usize;
    let m = ((i >> 16) & 31) as usize;
    let s = ((i >> 22) & 3) as usize;
    let bits = 8 << s;
    let q = (i >> 30) & 1 != 0;
    let u = (i >> 29) & 1 != 0;
    let scalar = (i >> 28) & 1 != 0;
    if scalar && !q {
        return false;
    }
    let count = if scalar {
        1
    } else if q {
        16 >> s
    } else {
        8 >> s
    };
    let op = (i >> 12) & 31;
    let misc = i & 0x8f3e_0c00 == 0x0e20_0800;
    let same = i & 0x8f20_0400 == 0x0e20_0400;
    let diff = i & 0x8f20_0c00 == 0x0e20_0000;
    let indexed = i & 0x8f00_0400 == 0x0f00_0000;
    let three = (i >> 11) & 31;
    let half = (q && !scalar) as u8 * (8 >> s);
    if misc && !scalar && matches!(op, 2 | 6) && s < 3 {
        // S/UADDLP, S/UADALP
        if op == 6 {
            e.v(d)
        }
        if s < 2 {
            e.v(n);
            e.simd(simd::I16X8_EXTADD_PAIRWISE_I8X16_S + 2 * s as u32 + u as u32)
        } else {
            zero(e);
            for k in 0..count / 2 {
                lane(e, n, s, 2 * k, u);
                lane(e, n, s, 2 * k + 1, u);
                e.op(op::I64_ADD);
                put(e, 3, k)
            }
        }
        if op == 6 {
            e.simd([simd::I16X8_ADD, simd::I32X4_ADD, simd::I64X2_ADD][s])
        }
        e.setvq(q, d);
    } else if !scalar && i & 0x9f3f_fc00 == 0x0e30_3800 && s < 3 && (!u || s == 2) {
        // SADDLV and word UADDLV widen before reducing.
        for k in 0..count {
            lane(e, n, s, k, u);
            if k > 0 {
                e.op(op::I64_ADD)
            }
        }
        if s < 2 {
            e.i64c((1 << (bits * 2)) - 1);
            e.op(op::I64_AND)
        }
        e.setdbits(d)
    } else if misc && !scalar && (op == 8 || op == 9 && u) {
        // CMGT, CMGE, CMLE against zero.
        if op == 9 {
            zero(e);
            e.v(n)
        } else {
            e.v(n);
            zero(e)
        }
        e.simd(
            if u {
                [simd::I8X16_GE_S, simd::I16X8_GE_S, simd::I32X4_GE_S, simd::I64X2_GE_S]
            } else {
                [simd::I8X16_GT_S, simd::I16X8_GT_S, simd::I32X4_GT_S, simd::I64X2_GT_S]
            }[s],
        );
        e.setvq(q, d)
    } else if misc && !scalar && op == 19 && u && s < 3 {
        // SHLL widens and shifts by exactly one element.
        e.v(n);
        e.simd(
            [simd::I16X8_EXTEND_LOW_I8X16_U, simd::I32X4_EXTEND_LOW_I16X8_U, simd::I64X2_EXTEND_LOW_I32X4_U][s]
                + q as u32,
        );
        e.i32c(bits as i32);
        e.simd([simd::I16X8_SHL, simd::I32X4_SHL, simd::I64X2_SHL][s]);
        e.setv(d)
    } else if misc && !scalar && (op == 4 && s < 3 || op == 5 && s == 1 && u) {
        zero(e);
        for k in 0..if op == 5 { count * 2 } else { count } {
            if op == 5 {
                // RBIT reverses bits within each byte.
                lane(e, n, 0, k, true);
                let t = e.tmp(I64);
                for (j, mask) in [(1, 0x55), (2, 0x33), (4, 0x0f)] {
                    e.lset(t);
                    e.lget(t);
                    e.i64c(j);
                    e.op(op::I64_SHR_U);
                    e.i64c(mask);
                    e.op(op::I64_AND);
                    e.lget(t);
                    e.i64c(mask);
                    e.op(op::I64_AND);
                    e.i64c(j);
                    e.op(op::I64_SHL);
                    e.op(op::I64_OR);
                }
                put(e, 0, k);
            } else {
                lane(e, n, s, k, u);
                if !u {
                    lane(e, n, s, k, false);
                    e.i64c(63);
                    e.op(op::I64_SHR_S);
                    e.op(op::I64_XOR)
                }
                e.op(op::I64_CLZ);
                e.i64c((64 - bits + usize::from(!u)) as i64);
                e.op(op::I64_SUB);
                put(e, s, k)
            }
        }
        e.setvq(q, d)
    } else if same && (matches!(three, 1 | 5) || !scalar && s < 3 && matches!(three, 0 | 2 | 4 | 14 | 15)) {
        // Halving, saturating and absolute-difference arithmetic.
        let x = e.tmp(I64);
        let y = e.tmp(I64);
        let t = e.tmp(I64);
        zero(e);
        for k in 0..count {
            lane(e, n, s, k, u);
            lane(e, m, s, k, u);
            if s == 3 {
                e.lset(y);
                e.lset(x);
                sat64(e, x, y, t, u, three == 5)
            } else {
                e.op(if matches!(three, 4 | 5 | 14 | 15) { op::I64_SUB } else { op::I64_ADD });
                match three {
                    1 | 5 => clamp(e, t, bits, u, false),
                    14 | 15 => {
                        abs(e, t);
                        if three == 15 {
                            lane(e, d, s, k, u);
                            e.op(op::I64_ADD)
                        }
                    }
                    _ => {
                        if three == 2 {
                            e.i64c(1);
                            e.op(op::I64_ADD)
                        }
                        e.i64c(1);
                        e.op(op::I64_SHR_S)
                    }
                }
            }
            put(e, s, k)
        }
        e.setvq(q, d)
    } else if diff && !scalar && s < 3 && matches!(op & 15, 5 | 7 | 8 | 10) {
        // S/UABDL, S/UABAL, S/UMLAL and S/UMLSL.
        let t = e.tmp(I64);
        zero(e);
        for k in 0..8 >> s {
            if op & 15 != 7 {
                lane(e, d, s + 1, k, u)
            }
            lane(e, n, s, k + half, u);
            lane(e, m, s, k + half, u);
            if op & 15 < 8 {
                e.op(op::I64_SUB);
                abs(e, t)
            } else {
                e.op(op::I64_MUL)
            }
            if op & 15 != 7 {
                e.op(if op & 15 == 10 { op::I64_SUB } else { op::I64_ADD })
            }
            put(e, s + 1, k)
        }
        e.setv(d)
    } else if indexed
        && matches!(s, 1 | 2)
        && matches!((u, op & 15), (true, 0 | 4) | (_, 2 | 6 | 10) | (false, 8 | 12 | 13))
        || same && (three == 22 && matches!(s, 1 | 2) || s == 0 && !scalar && (three == 18 || three == 19 && !u))
    {
        let op = if indexed {
            op & 15
        } else if three == 22 {
            12 + u as u32
        } else if three == 19 {
            8
        } else if u {
            4
        } else {
            0
        };
        if scalar && op < 12 {
            return false;
        }
        let wide = matches!(op, 2 | 6 | 10);
        let out = s + wide as usize;
        let t = e.tmp(I64);
        zero(e);
        for k in 0..if wide { 8 >> s } else { count } {
            if op < 8 {
                lane(e, d, out, k, u)
            }
            lane(e, n, s, k + if wide { half } else { 0 }, u && wide);
            let ix = ((((i >> 11) & 1) << 1) | ((i >> 21) & 1)) as u8;
            if !indexed {
                lane(e, m, s, k, false)
            } else if s == 1 {
                lane(e, m & 15, s, ix * 2 + ((m >> 4) as u8), u && wide)
            } else {
                lane(e, m, s, ix, u && wide)
            }
            e.op(op::I64_MUL);
            if op < 8 {
                e.op(if op >= 4 { op::I64_SUB } else { op::I64_ADD })
            }
            if op >= 12 {
                if op == 13 {
                    e.i64c(1 << (bits - 2));
                    e.op(op::I64_ADD)
                }
                e.i64c(bits as i64 - 1);
                e.op(op::I64_SHR_S);
                clamp(e, t, bits, false, false)
            }
            put(e, out, k)
        }
        e.setvq(q || wide, d)
    } else if misc && s == 2 && op == 28 && !scalar {
        // URECPE / URSQRTE. Interpret a lane as a fraction of 2^32.
        // ARM samples the midpoint of a bin with eight significant bits,
        // rounds the reciprocal estimate to 1/256 and returns it in Q1.31.
        let a = e.tmp(I32);
        zero(e);
        for k in 0..if q { 4 } else { 2 } {
            e.v(n);
            e.simd(simd::I32X4_EXTRACT_LANE);
            e.op(k);
            e.i32c(23);
            e.op(op::I32_SHR_U);
            e.lset(a);
            e.i32c(-1);
            e.f64c(if u { 8192f64 } else { 262144f64 });
            e.lget(a);
            e.i32c(1);
            e.op(op::I32_SHL);
            e.i32c(1);
            e.op(op::I32_OR);
            if u {
                // In [1/2,1) the square-root estimate uses double-width bins.
                e.lget(a);
                e.i32c(1);
                e.op(op::I32_OR);
                e.i32c(1);
                e.op(op::I32_SHL);
                e.lget(a);
                e.i32c(256);
                e.op(op::I32_LT_U);
                e.select();
            }
            e.op(op::F64_CONVERT_I32_U);
            if u {
                e.op(op::F64_SQRT)
            }
            e.op(op::F64_DIV);
            e.f64c(0.5f64);
            e.op(op::F64_ADD);
            e.op(op::I32_TRUNC_F64_U);
            e.i32c(23);
            e.op(op::I32_SHL);
            e.lget(a);
            e.i32c(if u { 128 } else { 256 });
            e.op(op::I32_LT_U);
            e.select();
            e.simd(simd::I32X4_REPLACE_LANE);
            e.op(k);
        }
        e.setvq(q, d)
    } else if misc && (matches!(op, 3 | 7) || scalar && op == 11 && s == 3) {
        let t = e.tmp(I64);
        zero(e);
        for k in 0..count {
            if op == 3 {
                // SUQADD / USQADD. At 64 bits compare the unsigned operand
                // with the distance from the signed operand to the bound.
                lane(e, d, s, k, u);
                lane(e, n, s, k, !u);
                if s < 3 {
                    e.op(op::I64_ADD);
                    clamp(e, t, bits, u, false)
                } else {
                    e.op(op::I64_ADD);
                    e.lset(t);
                    if u {
                        lane(e, n, s, k, false);
                        e.i64c(63);
                        e.op(op::I64_SHR_S);
                        e.i64c(-1);
                        e.op(op::I64_XOR);
                        e.lget(t);
                        e.lget(t);
                        lane(e, d, s, k, true);
                        e.op(op::I64_LT_U);
                        lane(e, n, s, k, false);
                        e.i64c(0);
                        e.op(op::I64_LT_S);
                        e.op(op::I32_XOR);
                    } else {
                        e.i64c(i64::MAX);
                        e.lget(t);
                        e.lget(t);
                        lane(e, d, s, k, false);
                        e.op(op::I64_LT_S);
                    }
                    e.select();
                }
            } else {
                if u {
                    e.i64c(0)
                }
                lane(e, n, s, k, false);
                if u {
                    e.op(op::I64_SUB)
                } else {
                    abs(e, t)
                }
                if op == 7 {
                    if s == 3 {
                        e.lset(t);
                        e.i64c(i64::MAX);
                        e.lget(t);
                        e.lget(t);
                        e.i64c(i64::MIN);
                        e.op(op::I64_EQ);
                        e.select()
                    } else {
                        clamp(e, t, bits, false, false)
                    }
                }
            }
            put(e, s, k)
        }
        e.setvq(q, d)
    } else if !scalar && s == 0 && (same && three == 19 && u || diff && op & 15 == 14 && !u) {
        // PMUL and the baseline 8-bit polynomial long multiply.
        zero(e);
        for k in 0..if diff { 8 } else { count } {
            let j = k + if diff { half } else { 0 };
            for b in 0..8 {
                lane(e, n, 0, j, true);
                e.i64c(b);
                e.op(op::I64_SHL);
                e.i64c(0);
                lane(e, m, 0, j, true);
                e.i64c(1 << b);
                e.op(op::I64_AND);
                e.op(op::I32_WRAP_I64);
                e.select();
                if b != 0 {
                    e.op(op::I64_XOR)
                }
            }
            put(e, diff as usize, k)
        }
        e.setvq(q || diff, d)
    } else if (diff && matches!(op & 15, 9 | 11 | 13) || indexed && matches!(op & 15, 3 | 7 | 11))
        && !u
        && matches!(s, 1 | 2)
    {
        let t = e.tmp(I64);
        let x = e.tmp(I64);
        let y = e.tmp(I64);
        let sub = if indexed { op & 15 == 7 } else { op & 15 == 11 };
        zero(e);
        for k in 0..if scalar { 1 } else { 8 >> s } {
            lane(e, n, s, k + half, false);
            if indexed {
                let ix = ((((i >> 11) & 1) << 1) | ((i >> 21) & 1)) as u8;
                if s == 1 {
                    lane(e, m & 15, s, ix * 2 + ((m >> 4) as u8), false)
                } else {
                    lane(e, m, s, ix, false)
                }
            } else {
                lane(e, m, s, k + half, false)
            }
            e.op(op::I64_MUL);
            e.lset(x);
            sat64(e, x, x, t, false, false);
            if s == 1 {
                clamp(e, t, 32, false, false)
            }
            if op & 15 != if indexed { 11 } else { 13 } {
                e.lset(y);
                lane(e, d, s + 1, k, false);
                e.lset(x);
                sat64(e, x, y, t, false, sub);
                if s == 1 {
                    clamp(e, t, 32, false, false)
                }
            }
            put(e, s + 1, k)
        }
        e.setv(d)
    } else if (diff && !scalar && matches!(op & 15, 4 | 6) || misc && (op == 20 || op == 18 && u)) && s < 3 {
        // ADDHN/SUBHN and saturating narrows, including the high half.
        let t = e.tmp(I64);
        zero(e);
        for k in 0..if scalar { 1 } else { 8 >> s } {
            lane(e, n, s + 1, k, u && op == 20);
            if diff {
                lane(e, m, s + 1, k, true);
                e.op(if op & 15 == 4 { op::I64_ADD } else { op::I64_SUB });
                if u {
                    e.i64c(1 << (bits - 1));
                    e.op(op::I64_ADD)
                }
                e.i64c(bits as i64);
                e.op(op::I64_SHR_U);
            } else {
                clamp(e, t, bits, u, u && op == 20)
            }
            put(e, s, k)
        }
        narrow(e, d, q && !scalar)
    } else if same && (matches!(three, 9..=11) || scalar && three == 8 && s == 3) {
        // Register shifts take a signed byte even for unsigned 64-bit lanes.
        let x = e.tmp(I64);
        let sh = e.tmp(I64);
        let t = e.tmp(I64);
        zero(e);
        for k in 0..count {
            lane(e, n, s, k, u);
            e.lset(x);
            lane(e, m, s, k, true);
            e.op(op::I64_EXTEND8_S);
            e.lset(sh);
            e.lget(sh);
            e.i64c(0);
            e.op(op::I64_GE_S);
            e.if_ty(I64);
            left(e, x, sh, t, bits, u, three & 1 != 0);
            e.else_();
            e.i64c(0);
            e.lget(sh);
            e.op(op::I64_SUB);
            e.lset(sh);
            right(e, x, sh, u, three >= 10);
            e.end();
            put(e, s, k)
        }
        e.setvq(q, d)
    } else if i & 0x8f80_0400 == 0x0f00_0400 && (i >> 19) & 15 != 0 {
        // Immediate shifts encode the element width in the highest set immediate bit.
        let imm = ((i >> 16) & 127) as usize;
        let s = imm.ilog2() as usize - 3;
        let bits = 8 << s;
        let shr = 2 * bits - imm;
        let small = matches!(three, 16..=19);
        if three == 28 || three == 31 {
            return fixed(e, i, s, shr);
        }
        if !(matches!(three, 4 | 6 | 14 | 17..=19)
            || three == 16 && u
            || three == 12 && u
            || three == 2 && (scalar || shr == bits && u)
            || three == 0 && shr == bits && !scalar)
            || small && s == 3
        {
            return false;
        }
        let x = e.tmp(I64);
        let sh = e.tmp(I64);
        let t = e.tmp(I64);
        let leftward = matches!(three, 12 | 14);
        e.i64c(if leftward { imm - bits } else { shr } as i64);
        e.lset(sh);
        zero(e);
        for k in 0..if scalar {
            1
        } else if small || !q {
            8 >> s
        } else {
            16 >> s
        } {
            let unsigned = u && (!small || three >= 18) && three != 12;
            lane(e, n, s + small as usize, k, unsigned);
            e.lset(x);
            if leftward {
                if three == 12 {
                    e.i64c(0);
                    e.lget(x);
                    e.lget(x);
                    e.i64c(0);
                    e.op(op::I64_LT_S);
                    e.select();
                    e.lset(x);
                }
                left(e, x, sh, t, bits, u, true)
            } else {
                right(e, x, sh, unsigned, if small { three & 1 != 0 } else { three >= 4 });
                if small && (u || three >= 18) {
                    clamp(e, t, bits, u, unsigned)
                }
                if matches!(three, 2 | 6) {
                    lane(e, d, s, k, true);
                    e.op(op::I64_ADD)
                }
            }
            put(e, s, k)
        }
        if small {
            narrow(e, d, q && !scalar)
        } else {
            e.setvq(q, d)
        }
    } else {
        return floating(e, i);
    }
    true
}

fn narrow(e: &mut Em, d: usize, high: bool) {
    e.simd(simd::I64X2_EXTRACT_LANE);
    e.op(0);
    if high {
        e.rset(R_VHI + d)
    } else {
        e.setdbits(d)
    }
}

// Right shift by a positive count. Add the last discarded bit after
// shifting, avoiding overflow even for rounding UINT64_MAX.
fn right(e: &mut Em, x: u32, sh: u32, u: bool, round: bool) {
    e.lget(x);
    e.lget(sh);
    e.op(if u { op::I64_SHR_U } else { op::I64_SHR_S });
    if u {
        e.i64c(0)
    } else {
        e.lget(x);
        e.i64c(63);
        e.op(op::I64_SHR_S)
    }
    e.lget(sh);
    e.i64c(64);
    e.op(op::I64_LT_U);
    e.select();
    if round {
        e.lget(x);
        e.lget(sh);
        e.i64c(1);
        e.op(op::I64_SUB);
        e.op(op::I64_SHR_U);
        e.i64c(1);
        e.op(op::I64_AND);
        if u {
            e.i64c(0)
        } else {
            e.lget(x);
            e.i64c(63);
            e.op(op::I64_SHR_U)
        }
        e.lget(sh);
        e.i64c(64);
        e.op(op::I64_LE_U);
        e.select();
        e.op(op::I64_ADD)
    }
}

fn left(e: &mut Em, x: u32, sh: u32, t: u32, bits: usize, u: bool, sat: bool) {
    e.lget(x);
    e.lget(sh);
    e.op(op::I64_SHL);
    e.lset(t);
    if sat {
        e.lget(t);
        if u {
            e.i64c((u64::MAX >> (64 - bits)) as i64)
        } else {
            e.lget(x);
            e.i64c(63);
            e.op(op::I64_SHR_S);
            e.i64c(i64::MAX >> (64 - bits));
            e.op(op::I64_XOR)
        }
        e.lget(t);
        if bits < 64 {
            e.i64c(64 - bits as i64);
            e.op(op::I64_SHL);
            e.i64c(64 - bits as i64);
            e.op(if u { op::I64_SHR_U } else { op::I64_SHR_S });
        }
        e.lget(sh);
        e.op(if u { op::I64_SHR_U } else { op::I64_SHR_S });
        e.lget(x);
        e.op(op::I64_EQ);
        e.lget(sh);
        e.i64c(64);
        e.op(op::I64_LT_U);
        e.op(op::I32_AND);
        e.lget(x);
        e.op(op::I64_EQZ);
        e.op(op::I32_OR);
        e.select()
    } else {
        e.lget(t);
        e.i64c(0);
        e.lget(sh);
        e.i64c(64);
        e.op(op::I64_LT_U);
        e.select()
    }
}

fn fp(e: &mut Em, r: usize, k: u8, dbl: bool) {
    e.v(r);
    e.simd(if dbl { simd::F64X2_EXTRACT_LANE } else { simd::F32X4_EXTRACT_LANE });
    e.op(k)
}
fn fp_put(e: &mut Em, k: u8, dbl: bool) {
    e.simd(if dbl { simd::F64X2_REPLACE_LANE } else { simd::F32X4_REPLACE_LANE });
    e.op(k)
}

fn fixed(e: &mut Em, i: u32, s: usize, shift: usize) -> bool {
    if s < 2 {
        return false;
    }
    let d = (i & 31) as usize;
    let n = ((i >> 5) & 31) as usize;
    let scalar = (i >> 28) & 1 != 0;
    let q = (i >> 30) & 1 != 0;
    let u = ((i >> 29) & 1) as u8;
    let dbl = s == 3;
    let to_fp = (i >> 11) & 31 == 28;
    let scale = 2f64.powi(if to_fp { -(shift as i32) } else { shift as i32 });
    zero(e);
    for k in 0..if scalar {
        1
    } else if q {
        16 >> s
    } else {
        8 >> s
    } {
        if to_fp {
            lane(e, n, s, k, u != 0);
            if !dbl {
                e.op(op::I32_WRAP_I64)
            }
            e.op(if dbl { op::F64_CONVERT_I64_S } else { op::F32_CONVERT_I32_S } + u);
        } else {
            fp(e, n, k, dbl)
        }
        if dbl {
            e.f64c(scale)
        } else {
            e.f32c(scale as f32)
        }
        e.fop(dbl, op::F32_MUL);
        if to_fp {
            fp_put(e, k, dbl)
        } else {
            e.trunc_sat(if dbl { 6 } else { 0 } + u);
            e.simd(if dbl { simd::I64X2_REPLACE_LANE } else { simd::I32X4_REPLACE_LANE });
            e.op(k);
        }
    }
    e.setvq(q, d);
    true
}

fn floating(e: &mut Em, i: u32) -> bool {
    let d = (i & 31) as usize;
    let n = ((i >> 5) & 31) as usize;
    let m = ((i >> 16) & 31) as usize;
    let scalar = (i >> 28) & 1 != 0;
    let q = (i >> 30) & 1 != 0;
    let u = (i >> 29) & 1 != 0;
    let dbl = (i >> 22) & 1 != 0;
    let hi = (i >> 23) & 1 != 0;
    let op = (i >> 12) & 31;
    let three = (i >> 11) & 31;
    let misc = i & 0x8f3e_0c00 == 0x0e20_0800;
    let same = i & 0x8f20_0400 == 0x0e20_0400;
    let indexed = i & 0xaf80_0400 == 0x0f80_0000 && matches!(op & 15, 1 | 5);
    let count = if scalar {
        1
    } else if dbl || !q {
        2
    } else {
        4
    };
    if misc && hi && matches!(op, 12 | 13) || misc && hi && op == 14 && !u {
        e.v(n);
        zero(e);
        let cmp = match (op, u) {
            (12, true) => simd::F32X4_GE,
            (12, false) => simd::F32X4_GT,
            (13, true) => simd::F32X4_LE,
            (13, false) => simd::F32X4_EQ,
            _ => simd::F32X4_LT,
        };
        e.simd(cmp + if dbl { 6 } else { 0 });
    } else if same && (three == 29 && u || scalar && three == 28 && (u || !hi)) {
        e.v(n);
        if three == 29 {
            e.simd(if dbl { simd::F64X2_ABS } else { simd::F32X4_ABS })
        }
        e.v(m);
        if three == 29 {
            e.simd(if dbl { simd::F64X2_ABS } else { simd::F32X4_ABS })
        }
        e.simd(
            if !u {
                simd::F32X4_EQ
            } else if hi {
                simd::F32X4_GT
            } else {
                simd::F32X4_GE
            } + if dbl { 6 } else { 0 },
        );
    } else if same && three == 26 && u && hi && !scalar {
        e.v(n);
        e.v(m);
        e.simd(if dbl { simd::F64X2_SUB } else { simd::F32X4_SUB });
        e.simd(if dbl { simd::F64X2_ABS } else { simd::F32X4_ABS });
    } else if same && three == 25 && !u && !scalar || indexed {
        // FMLA/FMLS use the same relaxed SIMD operations as scalar FMADD.
        e.v(n);
        if indexed {
            let k = ((i >> 11) & 1) as u8;
            fp(e, m, if dbl { k } else { 2 * k + (((i >> 21) & 1) as u8) }, dbl);
            e.simd(if dbl { simd::F64X2_SPLAT } else { simd::F32X4_SPLAT });
        } else {
            e.v(m)
        }
        e.v(d);
        e.simd(
            if dbl { simd::F64X2_RELAXED_MADD } else { simd::F32X4_RELAXED_MADD }
                + u32::from(if indexed { op & 15 == 5 } else { hi }),
        );
    } else if misc && (matches!(op, 24..=26) || op == 27 && !hi || op == 28 && !hi) {
        // FRINT and rounded FP-to-integer conversions.
        zero(e);
        for k in 0..count {
            fp(e, n, k, dbl);
            match (op, u, hi) {
                (24, true, _) | (28, _, _) => round_away(e, dbl),
                (24 | 26, _, false) | (25, true, _) => e.fop(dbl, op::F32_NEAREST),
                (24 | 26, _, true) => e.fop(dbl, op::F32_CEIL),
                (25 | 27, _, false) => e.fop(dbl, op::F32_FLOOR),
                _ => e.fop(dbl, op::F32_TRUNC),
            }
            if op >= 26 {
                e.trunc_sat(if dbl { 6 } else { 0 } + u as u8);
                e.simd(if dbl { simd::I64X2_REPLACE_LANE } else { simd::I32X4_REPLACE_LANE });
                e.op(k);
            } else {
                fp_put(e, k, dbl)
            }
        }
    } else if misc && !scalar && dbl && !hi && !u && matches!(op, 22 | 23) {
        // FCVTL and FCVTN between single and double precision.
        zero(e);
        for k in 0..2 {
            fp(e, n, k + if op == 23 && q { 2 } else { 0 }, op == 22);
            e.op(if op == 22 { op::F32_DEMOTE_F64 } else { op::F64_PROMOTE_F32 });
            fp_put(e, k, op == 23)
        }
        if op == 22 {
            narrow(e, d, q)
        } else {
            e.setv(d)
        }
        return true;
    } else if same && !scalar && (matches!(three, 24 | 30) || three == 26 && u && !hi)
        || i & 0xdf3e_0c00 == 0x5e30_0800 && u && matches!(op, 12 | 15)
        || i & 0xbf3e_0c00 == 0x2e30_0800 && q && !dbl && matches!(op, 12 | 15)
    {
        let reduce = !same && !scalar;
        let num = if same { three == 24 } else { op == 12 };
        zero(e);
        if reduce {
            // ARM reduces adjacent pairs before combining their results.
            for k in [0, 2] {
                fp(e, n, k, false);
                fp(e, n, k + 1, false);
                minmax(e, false, num, hi)
            }
            minmax(e, false, num, hi);
            fp_put(e, 0, false)
        } else {
            for k in 0..count {
                let r = if u && !scalar && k >= count / 2 { m } else { n };
                let j = if scalar {
                    0
                } else if u {
                    2 * k % count
                } else {
                    k
                };
                fp(e, r, j, dbl);
                if u {
                    fp(e, r, j + 1, dbl)
                } else {
                    fp(e, m, k, dbl)
                }
                if same && three == 26 {
                    e.fop(dbl, op::F32_ADD)
                } else {
                    minmax(e, dbl, num, hi)
                }
                fp_put(e, k, dbl)
            }
        }
    } else {
        return false;
    }
    if scalar && !dbl {
        e.simd(simd::I32X4_EXTRACT_LANE);
        e.op(0);
        e.op(op::I64_EXTEND_I32_U);
        e.setdbits(d)
    } else {
        e.setvq(q && !scalar, d)
    }
    true
}

fn minmax(e: &mut Em, dbl: bool, num: bool, min: bool) {
    let op = if min { op::F32_MIN } else { op::F32_MAX };
    if !num {
        e.fop(dbl, op);
        return;
    }
    // Numeric min/max ignores a quiet NaN. A signalling NaN must still
    // participate in the operation and be quieted.
    let ty = if dbl { F64 } else { F32 };
    let a = e.tmp(ty);
    let b = e.tmp(ty);
    e.lset(b);
    e.lset(a);
    let quiet = |e: &mut Em, r| {
        e.lget(r);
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
    };
    for (x, y) in [(a, b), (b, a)] {
        e.lget(y);
        e.lget(x);
        quiet(e, x);
        e.select()
    }
    e.fop(dbl, op)
}
