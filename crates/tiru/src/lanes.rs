// Extra Advanced SIMD forms. Keep the result on the operand stack until every
// source lane has been read (including aliases of the destination).
use super::{Em, I64};

fn lane(e: &mut Em, r: usize, s: usize, k: u8, unsigned: bool) {
    e.v(r);
    e.simd(
        if unsigned {
            [0x16, 0x19, 0x1b, 0x1d]
        } else {
            [0x15, 0x18, 0x1b, 0x1d]
        }[s],
    );
    e.op(k);
    if s < 3 {
        e.op(if unsigned { 0xad } else { 0xac })
    }
}

fn zero(e: &mut Em) {
    e.i64c(0);
    e.simd(0x12)
}

fn put(e: &mut Em, s: usize, k: u8) {
    if s < 3 {
        e.op(0xa7)
    }
    e.simd([0x17, 0x1a, 0x1c, 0x1e][s]);
    e.op(k)
}

// Clamp a sign-extended intermediate. An unsigned 64-bit source needs an
// unsigned upper-bound check even when its high bit is set.
fn clamp(e: &mut Em, t: u32, bits: usize, unsigned: bool, input_unsigned: bool) {
    let max = if unsigned {
        (u64::MAX >> (64 - bits)) as i64
    } else {
        i64::MAX >> (64 - bits)
    };
    if !input_unsigned {
        let min = if unsigned { 0 } else { !max };
        e.lset(t);
        e.i64c(min);
        e.lget(t);
        e.lget(t);
        e.i64c(min);
        e.op(0x53);
        e.op(0x1b);
    }
    e.lset(t);
    e.i64c(max);
    e.lget(t);
    e.lget(t);
    e.i64c(max);
    e.op(if input_unsigned { 0x56 } else { 0x55 });
    e.op(0x1b);
}

fn abs(e: &mut Em, t: u32) {
    e.lset(t);
    e.i64c(0);
    e.lget(t);
    e.op(0x7d);
    e.lget(t);
    e.lget(t);
    e.i64c(0);
    e.op(0x53);
    e.op(0x1b)
}

// Saturating addition/subtraction at full width. For signed operations the
// result overflows if it differs in sign from x and (y for add, !y for sub).
fn sat64(e: &mut Em, x: u32, y: u32, t: u32, u: bool, sub: bool) {
    e.lget(x);
    e.lget(y);
    e.op(if sub { 0x7d } else { 0x7c });
    e.lset(t);
    if u {
        e.i64c(if sub { 0 } else { -1 });
        e.lget(t);
        e.lget(t);
        e.lget(x);
        e.op(if sub { 0x56 } else { 0x54 });
    } else {
        e.lget(x);
        e.i64c(63);
        e.op(0x87);
        e.i64c(i64::MAX);
        e.op(0x85);
        e.lget(t);
        e.lget(x);
        e.lget(t);
        e.op(0x85);
        e.lget(y);
        e.lget(if sub { x } else { t });
        e.op(0x85);
        e.op(0x83);
        e.i64c(0);
        e.op(0x53);
    }
    e.op(0x1b)
}

pub(super) fn emit(e: &mut Em, i: u32) -> bool {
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
            e.simd(0x7c + 2 * s as u32 + u as u32)
        } else {
            zero(e);
            for k in 0..count / 2 {
                lane(e, n, s, 2 * k, u);
                lane(e, n, s, 2 * k + 1, u);
                e.op(0x7c);
                put(e, 3, k)
            }
        }
        if op == 6 {
            e.simd([0x8e, 0xae, 0xce][s])
        }
        e.setvq(q, d);
    } else if !scalar && i & 0x9f3f_fc00 == 0x0e30_3800 && s < 3 && (!u || s == 2) {
        // SADDLV and word UADDLV widen before reducing.
        for k in 0..count {
            lane(e, n, s, k, u);
            if k > 0 {
                e.op(0x7c)
            }
        }
        if s < 2 {
            e.i64c((1 << (bits * 2)) - 1);
            e.op(0x83)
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
                [0x2b, 0x35, 0x3f, 0xdb]
            } else {
                [0x27, 0x31, 0x3b, 0xd9]
            }[s],
        );
        e.setvq(q, d)
    } else if misc && !scalar && op == 19 && u && s < 3 {
        // SHLL widens and shifts by exactly one element.
        e.v(n);
        e.simd([0x89, 0xa9, 0xc9][s] + q as u32);
        e.i32c(bits as i32);
        e.simd([0x8b, 0xab, 0xcb][s]);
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
                    e.op(0x88);
                    e.i64c(mask);
                    e.op(0x83);
                    e.lget(t);
                    e.i64c(mask);
                    e.op(0x83);
                    e.i64c(j);
                    e.op(0x86);
                    e.op(0x84);
                }
                put(e, 0, k);
            } else {
                lane(e, n, s, k, u);
                if !u {
                    lane(e, n, s, k, false);
                    e.i64c(63);
                    e.op(0x87);
                    e.op(0x85)
                }
                e.op(0x79);
                e.i64c((64 - bits + usize::from(!u)) as i64);
                e.op(0x7d);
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
                e.op(if matches!(three, 4 | 5 | 14 | 15) { 0x7d } else { 0x7c });
                match three {
                    1 | 5 => clamp(e, t, bits, u, false),
                    14 | 15 => {
                        abs(e, t);
                        if three == 15 {
                            lane(e, d, s, k, u);
                            e.op(0x7c)
                        }
                    }
                    _ => {
                        if three == 2 {
                            e.i64c(1);
                            e.op(0x7c)
                        }
                        e.i64c(1);
                        e.op(0x87)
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
                e.op(0x7d);
                abs(e, t)
            } else {
                e.op(0x7e)
            }
            if op & 15 != 7 {
                e.op(if op & 15 == 10 { 0x7d } else { 0x7c })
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
            e.op(0x7e);
            if op < 8 {
                e.op(if op >= 4 { 0x7d } else { 0x7c })
            }
            if op >= 12 {
                if op == 13 {
                    e.i64c(1 << (bits - 2));
                    e.op(0x7c)
                }
                e.i64c(bits as i64 - 1);
                e.op(0x87);
                clamp(e, t, bits, false, false)
            }
            put(e, out, k)
        }
        e.setvq(q || wide, d)
    } else if misc && s == 2 && op == 28 && !scalar {
        // URECPE / URSQRTE. Interpret a lane as a fraction of 2^32.
        // ARM samples the midpoint of a bin with eight significant bits,
        // rounds the reciprocal estimate to 1/256 and returns it in Q1.31.
        let a = e.tmp(super::I32);
        zero(e);
        for k in 0..if q { 4 } else { 2 } {
            e.v(n);
            e.simd(0x1b);
            e.op(k);
            e.i32c(23);
            e.op(0x76);
            e.lset(a);
            e.i32c(-1);
            e.op(0x44);
            e.ops(&(if u { 8192f64 } else { 262144f64 }).to_le_bytes());
            e.lget(a);
            e.i32c(1);
            e.op(0x74);
            e.i32c(1);
            e.op(0x72);
            if u {
                // In [1/2,1) the square-root estimate uses double-width bins.
                e.lget(a);
                e.i32c(1);
                e.op(0x72);
                e.i32c(1);
                e.op(0x74);
                e.lget(a);
                e.i32c(256);
                e.op(0x49);
                e.op(0x1b);
            }
            e.op(0xb8);
            if u {
                e.op(0x9f)
            }
            e.op(0xa3);
            e.op(0x44);
            e.ops(&0.5f64.to_le_bytes());
            e.op(0xa0);
            e.op(0xab);
            e.i32c(23);
            e.op(0x74);
            e.lget(a);
            e.i32c(if u { 128 } else { 256 });
            e.op(0x49);
            e.op(0x1b);
            e.simd(0x1c);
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
                    e.op(0x7c);
                    clamp(e, t, bits, u, false)
                } else {
                    e.op(0x7c);
                    e.lset(t);
                    if u {
                        lane(e, n, s, k, false);
                        e.i64c(63);
                        e.op(0x87);
                        e.i64c(-1);
                        e.op(0x85);
                        e.lget(t);
                        e.lget(t);
                        lane(e, d, s, k, true);
                        e.op(0x54);
                        lane(e, n, s, k, false);
                        e.i64c(0);
                        e.op(0x53);
                        e.op(0x73);
                    } else {
                        e.i64c(i64::MAX);
                        e.lget(t);
                        e.lget(t);
                        lane(e, d, s, k, false);
                        e.op(0x53);
                    }
                    e.op(0x1b);
                }
            } else {
                if u {
                    e.i64c(0)
                }
                lane(e, n, s, k, false);
                if u {
                    e.op(0x7d)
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
                        e.op(0x51);
                        e.op(0x1b)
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
                e.op(0x86);
                e.i64c(0);
                lane(e, m, 0, j, true);
                e.i64c(1 << b);
                e.op(0x83);
                e.op(0xa7);
                e.op(0x1b);
                if b != 0 {
                    e.op(0x85)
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
            e.op(0x7e);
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
                e.op(if op & 15 == 4 { 0x7c } else { 0x7d });
                if u {
                    e.i64c(1 << (bits - 1));
                    e.op(0x7c)
                }
                e.i64c(bits as i64);
                e.op(0x88);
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
            e.op(0xc2);
            e.lset(sh);
            e.lget(sh);
            e.i64c(0);
            e.op(0x59);
            e.op(0x04);
            e.op(I64);
            left(e, x, sh, t, bits, u, three & 1 != 0);
            e.op(0x05);
            e.i64c(0);
            e.lget(sh);
            e.op(0x7d);
            e.lset(sh);
            right(e, x, sh, u, three >= 10);
            e.op(0x0b);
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
                    e.op(0x53);
                    e.op(0x1b);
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
                    e.op(0x7c)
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
    e.simd(0x1d);
    e.op(0);
    if high {
        e.rset(super::R_VHI + d)
    } else {
        e.setdbits(d)
    }
}

// Right shift by a positive count. Add the last discarded bit after
// shifting, avoiding overflow even for rounding UINT64_MAX.
fn right(e: &mut Em, x: u32, sh: u32, u: bool, round: bool) {
    e.lget(x);
    e.lget(sh);
    e.op(if u { 0x88 } else { 0x87 });
    if u {
        e.i64c(0)
    } else {
        e.lget(x);
        e.i64c(63);
        e.op(0x87)
    }
    e.lget(sh);
    e.i64c(64);
    e.op(0x54);
    e.op(0x1b);
    if round {
        e.lget(x);
        e.lget(sh);
        e.i64c(1);
        e.op(0x7d);
        e.op(0x88);
        e.i64c(1);
        e.op(0x83);
        if u {
            e.i64c(0)
        } else {
            e.lget(x);
            e.i64c(63);
            e.op(0x88)
        }
        e.lget(sh);
        e.i64c(64);
        e.op(0x58);
        e.op(0x1b);
        e.op(0x7c)
    }
}

fn left(e: &mut Em, x: u32, sh: u32, t: u32, bits: usize, u: bool, sat: bool) {
    e.lget(x);
    e.lget(sh);
    e.op(0x86);
    e.lset(t);
    if sat {
        e.lget(t);
        if u {
            e.i64c((u64::MAX >> (64 - bits)) as i64)
        } else {
            e.lget(x);
            e.i64c(63);
            e.op(0x87);
            e.i64c(i64::MAX >> (64 - bits));
            e.op(0x85)
        }
        e.lget(t);
        if bits < 64 {
            e.i64c(64 - bits as i64);
            e.op(0x86);
            e.i64c(64 - bits as i64);
            e.op(if u { 0x88 } else { 0x87 });
        }
        e.lget(sh);
        e.op(if u { 0x88 } else { 0x87 });
        e.lget(x);
        e.op(0x51);
        e.lget(sh);
        e.i64c(64);
        e.op(0x54);
        e.op(0x71);
        e.lget(x);
        e.op(0x50);
        e.op(0x72);
        e.op(0x1b)
    } else {
        e.lget(t);
        e.i64c(0);
        e.lget(sh);
        e.i64c(64);
        e.op(0x54);
        e.op(0x1b)
    }
}

fn fp(e: &mut Em, r: usize, k: u8, dbl: bool) {
    e.v(r);
    e.simd(if dbl { 0x21 } else { 0x1f });
    e.op(k)
}
fn fp_put(e: &mut Em, k: u8, dbl: bool) {
    e.simd(if dbl { 0x22 } else { 0x20 });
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
                e.op(0xa7)
            }
            e.op(if dbl { 0xb9 } else { 0xb2 } + u);
        } else {
            fp(e, n, k, dbl)
        }
        if dbl {
            e.op(0x44);
            e.ops(&scale.to_le_bytes())
        } else {
            e.op(0x43);
            e.ops(&(scale as f32).to_le_bytes())
        }
        e.fop(dbl, 0x94);
        if to_fp {
            fp_put(e, k, dbl)
        } else {
            e.op(0xfc);
            e.op(if dbl { 6 } else { 0 } + u);
            e.simd(if dbl { 0x1e } else { 0x1c });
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
            (12, true) => 0x46,
            (12, false) => 0x44,
            (13, true) => 0x45,
            (13, false) => 0x41,
            _ => 0x43,
        };
        e.simd(cmp + if dbl { 6 } else { 0 });
    } else if same && (three == 29 && u || scalar && three == 28 && (u || !hi)) {
        e.v(n);
        if three == 29 {
            e.simd(if dbl { 0xec } else { 0xe0 })
        }
        e.v(m);
        if three == 29 {
            e.simd(if dbl { 0xec } else { 0xe0 })
        }
        e.simd(
            if !u {
                0x41
            } else if hi {
                0x44
            } else {
                0x46
            } + if dbl { 6 } else { 0 },
        );
    } else if same && three == 26 && u && hi && !scalar {
        e.v(n);
        e.v(m);
        e.simd(if dbl { 0xf1 } else { 0xe5 });
        e.simd(if dbl { 0xec } else { 0xe0 });
    } else if same && three == 25 && !u && !scalar || indexed {
        // FMLA/FMLS use the same relaxed SIMD operations as scalar FMADD.
        e.v(n);
        if indexed {
            let k = ((i >> 11) & 1) as u8;
            fp(e, m, if dbl { k } else { 2 * k + (((i >> 21) & 1) as u8) }, dbl);
            e.simd(if dbl { 0x14 } else { 0x13 });
        } else {
            e.v(m)
        }
        e.v(d);
        e.simd(if dbl { 0x107 } else { 0x105 } + u32::from(if indexed { op & 15 == 5 } else { hi }));
    } else if misc && (matches!(op, 24..=26) || op == 27 && !hi || op == 28 && !hi) {
        // FRINT and rounded FP-to-integer conversions.
        zero(e);
        for k in 0..count {
            fp(e, n, k, dbl);
            match (op, u, hi) {
                (24, true, _) | (28, _, _) => super::round_away(e, dbl),
                (24 | 26, _, false) | (25, true, _) => e.fop(dbl, 0x90),
                (24 | 26, _, true) => e.fop(dbl, 0x8d),
                (25 | 27, _, false) => e.fop(dbl, 0x8e),
                _ => e.fop(dbl, 0x8f),
            }
            if op >= 26 {
                e.op(0xfc);
                e.op(if dbl { 6 } else { 0 } + u as u8);
                e.simd(if dbl { 0x1e } else { 0x1c });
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
            e.op(if op == 22 { 0xb6 } else { 0xbb });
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
                    e.fop(dbl, 0x92)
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
        e.simd(0x1b);
        e.op(0);
        e.op(0xad);
        e.setdbits(d)
    } else {
        e.setvq(q && !scalar, d)
    }
    true
}

fn minmax(e: &mut Em, dbl: bool, num: bool, min: bool) {
    let op = if min { 0x96 } else { 0x97 };
    if !num {
        e.fop(dbl, op);
        return;
    }
    // Numeric min/max ignores a quiet NaN. A signalling NaN must still
    // participate in the operation and be quieted.
    let ty = if dbl { super::F64 } else { super::F32 };
    let a = e.tmp(ty);
    let b = e.tmp(ty);
    e.lset(b);
    e.lset(a);
    let quiet = |e: &mut Em, r| {
        e.lget(r);
        e.fop(dbl, 0x8b);
        if dbl {
            e.op(0xbd);
            e.i64c(0x7ff8_0000_0000_0000);
            e.op(0x5a)
        } else {
            e.op(0xbc);
            e.i32c(0x7fc0_0000);
            e.op(0x4f)
        }
    };
    for (x, y) in [(a, b), (b, a)] {
        e.lget(y);
        e.lget(x);
        quiet(e, x);
        e.op(0x1b)
    }
    e.fop(dbl, op)
}
