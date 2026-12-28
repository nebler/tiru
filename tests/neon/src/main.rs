// Differential test for NEON instructions tiru lifts (added in rounds 6 and 7). Each case runs one instruction
// (inline asm) on deterministic inputs and prints the destination registers, the memory buffer and the
// address writeback. Run natively on the Mac (aarch64-apple-darwin) and as a static aarch64 Linux ELF
// translated by tiru; the outputs must be byte-identical.
use std::arch::asm;

struct In { a: [u8; 16], b: [u8; 16], d: [u8; 16], m: [u8; 64] }
struct Out { v: [u8; 64], m: [u8; 64], adv: isize }

macro_rules! case {
    ($insn:literal) => {
        (|i: &In| -> Out {
            let mut o = Out { v: [0; 64], m: i.m, adv: 0 };
            let mp = o.m.as_mut_ptr();
            let mut p = mp;
            unsafe {
                asm!(
                    "ld1 {{v0.16b}}, [{a}]", "ld1 {{v1.16b}}, [{b}]",
                    "ld1 {{v2.16b}}, [{d}]", "ld1 {{v3.16b}}, [{d}]", "ld1 {{v4.16b}}, [{d}]", "ld1 {{v5.16b}}, [{d}]",
                    "mov x9, #32", "mov w10, #0x1234", "mov x11, #-5", "/* {p} */",
                    $insn,
                    "st1 {{v2.16b}}, [{o}], #16", "st1 {{v3.16b}}, [{o}], #16", "st1 {{v4.16b}}, [{o}], #16", "st1 {{v5.16b}}, [{o}], #16",
                    a = in(reg) i.a.as_ptr(), b = in(reg) i.b.as_ptr(), d = in(reg) i.d.as_ptr(),
                    o = inout(reg) o.v.as_mut_ptr() => _, p = inout(reg) p,
                    out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _, out("v5") _,
                    out("x9") _, out("x10") _, out("x11") _,
                );
            }
            o.adv = unsafe { p.offset_from(mp) };
            o
        }, $insn)
    };
}

fn main() {
    let cases: Vec<(fn(&In) -> Out, &str)> = vec![
        // single-lane loads / stores
        case!("ld1 {{v2.b}}[1], [{p}]"), case!("ld1 {{v2.b}}[13], [{p}]"), case!("ld1 {{v2.h}}[1], [{p}]"), case!("ld1 {{v2.h}}[6], [{p}], #2"),
        case!("ld1 {{v2.s}}[1], [{p}]"), case!("ld1 {{v2.s}}[3], [{p}], #4"), case!("ld1 {{v2.d}}[1], [{p}]"), case!("ld1 {{v2.d}}[0], [{p}], x9"),
        case!("st1 {{v0.b}}[5], [{p}]"), case!("st1 {{v0.h}}[7], [{p}], #2"), case!("st1 {{v0.s}}[2], [{p}]"), case!("st1 {{v0.d}}[1], [{p}], #8"),
        // multiple structures
        case!("ld2 {{v2.16b, v3.16b}}, [{p}]"), case!("ld2 {{v2.16b, v3.16b}}, [{p}], #32"), case!("ld2 {{v2.8b, v3.8b}}, [{p}], #16"),
        case!("ld2 {{v2.8h, v3.8h}}, [{p}]"), case!("ld2 {{v2.4s, v3.4s}}, [{p}]"), case!("ld2 {{v2.2d, v3.2d}}, [{p}]"),
        case!("ld3 {{v2.4s, v3.4s, v4.4s}}, [{p}]"), case!("ld4 {{v2.4s, v3.4s, v4.4s, v5.4s}}, [{p}]"), case!("ld4 {{v2.16b, v3.16b, v4.16b, v5.16b}}, [{p}], #64"),
        case!("ld4 {{v2.8b, v3.8b, v4.8b, v5.8b}}, [{p}]"),
        case!("ld1 {{v2.16b, v3.16b}}, [{p}]"), case!("ld1 {{v2.16b, v3.16b, v4.16b}}, [{p}], #48"), case!("ld1 {{v2.2d, v3.2d, v4.2d, v5.2d}}, [{p}]"),
        case!("st2 {{v0.16b, v1.16b}}, [{p}]"), case!("st2 {{v0.4s, v1.4s}}, [{p}], #32"), case!("st1 {{v0.16b, v1.16b}}, [{p}]"),
        case!("st4 {{v0.8b, v1.8b, v2.8b, v3.8b}}, [{p}]"),
        // reversals
        case!("rev64 v2.16b, v0.16b"), case!("rev64 v2.8b, v0.8b"), case!("rev64 v2.2s, v0.2s"), case!("rev64 v2.4s, v0.4s"),
        case!("rev64 v2.8h, v0.8h"), case!("rev32 v2.16b, v0.16b"), case!("rev32 v2.4h, v0.4h"), case!("rev16 v2.16b, v0.16b"), case!("rev16 v2.8b, v0.8b"),
        // variable shifts
        case!("ushl v2.2d, v0.2d, v1.2d"), case!("ushl v2.4s, v0.4s, v1.4s"), case!("ushl v2.8h, v0.8h, v1.8h"), case!("ushl v2.16b, v0.16b, v1.16b"),
        case!("ushl v2.2s, v0.2s, v1.2s"), case!("sshl v2.2d, v0.2d, v1.2d"), case!("sshl v2.4s, v0.4s, v1.4s"), case!("sshl v2.8b, v0.8b, v1.8b"),
        // shift right narrow
        case!("shrn v2.2s, v0.2d, #32"), case!("shrn v2.2s, v0.2d, #7"), case!("shrn v2.4h, v0.4s, #16"), case!("shrn v2.8b, v0.8h, #3"),
        case!("shrn2 v2.4s, v0.2d, #1"), case!("shrn2 v2.16b, v0.8h, #8"),
        // permutes
        case!("uzp1 v2.8h, v0.8h, v1.8h"), case!("uzp1 v2.4s, v0.4s, v1.4s"), case!("uzp2 v2.16b, v0.16b, v1.16b"), case!("uzp1 v2.8b, v0.8b, v1.8b"),
        case!("zip1 v2.4s, v0.4s, v1.4s"), case!("zip2 v2.2s, v0.2s, v1.2s"), case!("zip2 v2.16b, v0.16b, v1.16b"), case!("zip1 v2.4h, v0.4h, v1.4h"),
        case!("trn1 v2.8h, v0.8h, v1.8h"), case!("trn2 v2.4s, v0.4s, v1.4s"), case!("trn2 v2.8b, v0.8b, v1.8b"), case!("zip1 v2.2d, v0.2d, v1.2d"),
        // vector immediates
        case!("orr v2.4h, #0x30"), case!("orr v2.8h, #0x30, lsl #8"), case!("orr v2.4s, #0x81, lsl #16"), case!("orr v2.2s, #0xff, lsl #24"),
        case!("bic v2.8h, #0x30"), case!("bic v2.2s, #0x7f, lsl #8"), case!("bic v2.4s, #0x1"),
        // compares
        case!("cmlt v2.8b, v0.8b, #0"), case!("cmlt v2.4h, v0.4h, #0"), case!("cmlt v2.4s, v0.4s, #0"), case!("cmlt v2.2d, v0.2d, #0"),
        case!("cmtst v2.4h, v0.4h, v1.4h"), case!("cmtst v2.8h, v0.8h, v1.8h"), case!("cmtst v2.16b, v0.16b, v1.16b"), case!("cmtst v2.2d, v0.2d, v1.2d"),
        // across lanes
        case!("smaxv s2, v0.4s"), case!("sminv s2, v0.4s"), case!("smaxv h2, v0.8h"), case!("sminv b2, v0.16b"), case!("smaxv b2, v0.8b"), case!("sminv h2, v0.4h"),
        // round 7: forms added by the jq and QuickJS rounds (not covered by the original 85 cases)
        case!("tbl v2.16b, {{v0.16b}}, v1.16b"), case!("tbl v2.8b, {{v0.16b}}, v1.8b"),
        // multi-register TBL (CPython's libpython); the index bytes are the random input v1
        case!("tbl v2.16b, {{v0.16b, v1.16b}}, v1.16b"), case!("tbl v3.16b, {{v0.16b, v1.16b, v2.16b}}, v1.16b"),
        case!("tbl v5.8b, {{v0.16b, v1.16b, v2.16b, v3.16b}}, v1.8b"), case!("tbl v4.16b, {{v1.16b, v2.16b}}, v0.16b"), case!("ext v2.16b, v0.16b, v1.16b, #3"),
        case!("ssra v2.4s, v0.4s, #5"), case!("usra v2.8h, v0.8h, #3"), case!("usra v2.2d, v0.2d, #63"), case!("ssra v2.16b, v0.16b, #8"), case!("ssra v2.2s, v0.2s, #31"),
        case!("umaxp v2.16b, v0.16b, v1.16b"), case!("uminp v2.8h, v0.8h, v1.8h"), case!("smaxp v2.4s, v0.4s, v1.4s"), case!("sminp v2.8b, v0.8b, v1.8b"),
        case!("addp v2.2d, v0.2d, v1.2d"), case!("addp v2.4s, v0.4s, v1.4s"), case!("addp v2.8b, v0.8b, v1.8b"), case!("umaxp v2.4h, v0.4h, v1.4h"),
        case!("shl d2, d0, #3"), case!("ushr d2, d0, #7"), case!("sshr d2, d0, #63"), case!("ushr d2, d0, #64"), case!("sshr d2, d0, #64"),
        case!("cmgt d2, d0, #0"), case!("cmge d2, d0, #0"), case!("cmeq d2, d0, #0"), case!("cmle d2, d0, #0"), case!("cmlt d2, d0, #0"),
        case!("fabd s2, s0, s1"), case!("fabd d2, d0, d1"),
        case!("ld1 {{v2.4s, v3.4s}}, [{p}], #32"), case!("ld1 {{v2.8b, v3.8b, v4.8b, v5.8b}}, [{p}]"), case!("st1 {{v0.2d, v1.2d}}, [{p}], #32"),
        case!("cmgt d2, d0, d1"),
        case!("cmge d2, d0, d1"),
        case!("cmhi d2, d0, d1"),
        case!("cmhs d2, d0, d1"),
        case!("cmeq d2, d0, d1"),
        case!("cmtst d2, d0, d1"),
        case!("cmeq d2, d0, d0"),
        case!("ld1r {{v2.8b}}, [{p}]"),
        case!("ld1r {{v2.8h}}, [{p}], x9"),
        case!("ld1r {{v2.2s}}, [{p}], #4"),
        case!("ld1r {{v2.2d}}, [{p}], #8"),
        case!("ld2r {{v2.8b, v3.8b}}, [{p}]"),
        case!("ld2r {{v2.8h, v3.8h}}, [{p}], x9"),
        case!("ld2r {{v2.2s, v3.2s}}, [{p}], #8"),
        case!("ld2r {{v2.2d, v3.2d}}, [{p}], #16"),
        case!("ld3r {{v2.8b, v3.8b, v4.8b}}, [{p}]"),
        case!("ld3r {{v2.8h, v3.8h, v4.8h}}, [{p}], x9"),
        case!("ld3r {{v2.2s, v3.2s, v4.2s}}, [{p}], #12"),
        case!("ld3r {{v2.2d, v3.2d, v4.2d}}, [{p}], #24"),
        case!("ld4r {{v2.8b, v3.8b, v4.8b, v5.8b}}, [{p}]"),
        case!("ld4r {{v2.8h, v3.8h, v4.8h, v5.8h}}, [{p}], x9"),
        case!("ld4r {{v2.2s, v3.2s, v4.2s, v5.2s}}, [{p}], #16"),
        case!("ld4r {{v2.2d, v3.2d, v4.2d, v5.2d}}, [{p}], #32"),
        case!("sri v2.4s, v0.4s, #20"), case!("sli v2.2s, v0.2s, #17"),
        case!("sri v2.8b, v0.8b, #8"), case!("sli v2.16b, v0.16b, #0"),
        case!("sri v2.8h, v0.8h, #7"), case!("sli v2.4h, v0.4h, #15"),
        case!("sri v2.2d, v0.2d, #32"), case!("sli v2.2d, v0.2d, #63"),
        case!("sri d2, d0, #64"), case!("sli d2, d0, #8"), case!("sri d2, d0, #3"),
    ];
    let mut seed: u64 = 0x9E3779B97F4A7C15;
    let mut rnd = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
    let mut inputs = Vec::new();
    for k in 0..6 {
        let mut i = In { a: [0; 16], b: [0; 16], d: [0; 16], m: [0; 64] };
        for j in 0..16 { i.a[j] = rnd() as u8; i.d[j] = rnd() as u8; }
        // shift amounts: mix of small positive, negative, and out-of-range values
        for j in 0..16 { let r = rnd(); i.b[j] = if k % 2 == 0 { ((r % 141) as i64 - 70) as i8 as u8 } else { r as u8 }; }
        for j in 0..64 { i.m[j] = rnd() as u8; }
        if k == 5 { i.a = [0x80; 16]; i.a[3] = 0; i.a[7] = 0x7f; }
        inputs.push(i);
    }
    let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
    for (f, name) in &cases {
        for (k, i) in inputs.iter().enumerate() {
            let o = f(i);
            println!("{:<42} #{} v={} m={} adv={}", name, k, hex(&o.v), hex(&o.m), o.adv);
        }
    }
    eprintln!("{} cases x {} inputs", cases.len(), inputs.len());
}
