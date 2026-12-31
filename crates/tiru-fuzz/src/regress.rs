// Minimised sequences of translator bugs the fuzzers found. The suite runs them (as `regress.elf`, next to the
// fixed-seed cases) on the initial state of the given case seed; tests/fuzz/expected.json holds the native results.
// Words were assembled with zig cc (LLVM) from the text in the comments.

/// (what it checks, case seed for the initial registers and memory, instruction words)
pub const INSN: &[(&str, u64, &[u32])] = &[
    // csinc x25, xzr, xzr, nv ; csinc w8, wzr, wzr, al ; csinv w26, wzr, wzr, al ; csinv x13, xzr, xzr, nv
    (
        "csinc/csinv zr, zr with AL/NV select the first operand (0), not the cset/csetm result",
        3,
        &[0x9a9f_f7f9, 0x1a9f_e7e8, 0x5a9f_e3fa, 0xda9f_f3ed],
    ),
    // movz x0, #0x7ff4, lsl #48 ; fmov d1, x0 (sNaN) ; fmov d2, #1.0 ; fminnm d3, d1, d2 ; fmaxnm d4, d2, d1 ;
    // movz x0, #0x7ff8, lsl #48 ; fmov d5, x0 (qNaN) ; fmaxnm d6, d5, d2 ; fminnm d7, d2, d5 ;
    // movz w0, #0x7fa0, lsl #16 ; fmov s8, w0 (sNaN) ; fmov s9, #1.0 ; fmaxnm s10, s8, s9 ; fminnm s11, s9, s8 ; fmaxnm d12, d1, d5
    (
        "fmaxnm/fminnm: a signalling NaN is propagated (quieted), only a quiet NaN gives way to a number",
        3,
        &[
            0xd2ef_fe80,
            0x9e67_0001,
            0x1e6e_1002,
            0x1e62_7823,
            0x1e61_6844,
            0xd2ef_ff00,
            0x9e67_0005,
            0x1e62_68a6,
            0x1e65_7847,
            0x52af_f400,
            0x1e27_0008,
            0x1e2e_1009,
            0x1e29_690a,
            0x1e28_792b,
            0x1e65_682c,
        ],
    ),
    // movz x0, #0x7ff0, lsl #48 ; fmov d13, x0 (inf) ; movi d14, #0 ; fmov d2, #1.0 ; fnmadd d15, d13, d14, d2 (default NaN, positive) ;
    // movz x0, #0x8000, lsl #48 ; fmov d16, x0 (-0) ; fnmadd d17, d14, d14, d16 (+0) ; fnmsub d18, d13, d14, d2 ; fmsub d19, d13, d14, d2 ;
    // fmov s9, #1.0 ; fnmadd s20, s9, s9, s9 ; fnmadd d21, d1, d2, d2
    (
        "fnmadd negates its operands, not the result (default NaN sign, sign of exact zero sums)",
        3,
        &[
            0xd2ef_fe00,
            0x9e67_000d,
            0x2f00_e40e,
            0x1e6e_1002,
            0x1f6e_09af,
            0xd2f0_0000,
            0x9e67_0010,
            0x1f6e_41d1,
            0x1f6e_89b2,
            0x1f4e_89b3,
            0x1e2e_1009,
            0x1f29_2534,
            0x1f62_0835,
        ],
    ),
    // adr x0, #12 (makes the cbz below a function entry: a split point) ; cmp x1, x2 ; nop ; cbz x3, #8 ; nop ; cset w4, lt
    (
        "condition flags survive a split point followed by a conditional branch before their use",
        5,
        &[0x1000_0060, 0xeb02_003f, 0xd503_201f, 0xb400_0043, 0xd503_201f, 0x1a9f_a7e4],
    ),
    // movz x0, #1 ; movn x1, #0 ; movz x2, #0x8000, lsl #48 ; dup v0.2d, x0 ; ins v0.d[1], x1 ; dup v1.2d, x2 ; ins v1.d[1], x0 ;
    // cmhi v2.2d, v0.2d, v1.2d ; cmhi v3.2d, v1.2d, v0.2d ; cmhs v4.2d, v0.2d, v1.2d ; cmhs v5.2d, v0.2d, v0.2d ; cmhi v6.2d, v0.2d, v0.2d
    (
        "cmhi/cmhs on 64-bit lanes (clang autovectorises unsigned 64-bit compares; Wasm has no unsigned i64x2 compare)",
        3,
        &[
            0xd280_0020,
            0x9280_0001,
            0xd2f0_0002,
            0x4e08_0c00,
            0x4e18_1c20,
            0x4e08_0c41,
            0x4e18_1c01,
            0x6ee1_3402,
            0x6ee0_3423,
            0x6ee1_3c04,
            0x6ee0_3c05,
            0x6ee0_3406,
        ],
    ),
    // movz x0, #1 ; movn x1, #0 ; dup v0.2d, x0 ; ins v0.d[1], x1 ; scvtf v2.2d, v0.2d ; ucvtf v3.2d, v0.2d ; scvtf v4.4s, v0.4s ;
    // ucvtf v5.4s, v0.4s ; fsqrt v6.2d, v3.2d ; fsqrt v7.4s, v5.4s ; fcmgt v8.2d, v2.2d, v3.2d ; fcmge v9.2d, v3.2d, v2.2d ;
    // fcmeq v10.2d, v2.2d, v2.2d ; fcmgt v11.4s, v4.4s, v5.4s ; fcvtzs v12.2d, v3.2d ; fcvtzu v13.2d, v2.2d ; fcvtzs v14.4s, v5.4s ;
    // fcvtzu v15.4s, v4.4s ; fcmeq v16.4s, v7.4s, v7.4s ; fcmge v17.4s, v4.4s, v4.4s
    (
        "vector scvtf/ucvtf, fsqrt, fcmeq/fcmge/fcmgt, fcvtzs/fcvtzu (2d and 4s; clang autovectorises fp loops)",
        3,
        &[
            0xd280_0020,
            0x9280_0001,
            0x4e08_0c00,
            0x4e18_1c20,
            0x4e61_d802,
            0x6e61_d803,
            0x4e21_d804,
            0x6e21_d805,
            0x6ee1_f866,
            0x6ea1_f8a7,
            0x6ee3_e448,
            0x6e62_e469,
            0x4e62_e44a,
            0x6ea5_e48b,
            0x4ee1_b86c,
            0x6ee1_b84d,
            0x4ea1_b8ae,
            0x6ea1_b88f,
            0x4e27_e4f0,
            0x6e24_e491,
        ],
    ),
];

/// seeds of generated C programs that found control-flow bugs (switch tables found through copies and far spills,
/// see docs/testing.md); the suite compiles them at -O1, where clang produced the shapes
pub const CFG_SEEDS: &[u64] = &[
    0xd325_1e7d_f084_c1ee,
    0xd656_c005_8cd9_a14a,
    0xd81c_d38f_bfc4_548d,
    0xe1eb_9bb6_6446_0c41,
    0xb415_6434_36aa_d023,
    0x33f0_9d6c_bd8e_f120,
    0x2856_39cf_26cb_1db4,
];
