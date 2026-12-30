// Unit tests for the lifter. The end-to-end checks (real programs, NEON differential test) are in tests/suite.ts;
// these catch a lost or shadowed decoder arm without needing any guest binary.
use crate::lift::{lift, Em};

/// every form the NEON differential test (tests/neon) exercises, plus a few older ones (encodings from llvm-mc)
const SUPPORTED: &[(u32, &str)] = &[
        (0x0d400402, "ld1 { v2.b }[1], [x0]"),
        (0x4d401402, "ld1 { v2.b }[13], [x0]"),
        (0x0d404802, "ld1 { v2.h }[1], [x0]"),
        (0x4ddf5002, "ld1 { v2.h }[6], [x0], #2"),
        (0x0d409002, "ld1 { v2.s }[1], [x0]"),
        (0x4ddf9002, "ld1 { v2.s }[3], [x0], #4"),
        (0x4d408402, "ld1 { v2.d }[1], [x0]"),
        (0x0dc98402, "ld1 { v2.d }[0], [x0], x9"),
        (0x0d001400, "st1 { v0.b }[5], [x0]"),
        (0x4d9f5800, "st1 { v0.h }[7], [x0], #2"),
        (0x4d008000, "st1 { v0.s }[2], [x0]"),
        (0x4d9f8400, "st1 { v0.d }[1], [x0], #8"),
        (0x4c408002, "ld2 { v2.16b, v3.16b }, [x0]"),
        (0x4cdf8002, "ld2 { v2.16b, v3.16b }, [x0], #32"),
        (0x0cdf8002, "ld2 { v2.8b, v3.8b }, [x0], #16"),
        (0x4c408402, "ld2 { v2.8h, v3.8h }, [x0]"),
        (0x4c408802, "ld2 { v2.4s, v3.4s }, [x0]"),
        (0x4c408c02, "ld2 { v2.2d, v3.2d }, [x0]"),
        (0x4c404802, "ld3 { v2.4s, v3.4s, v4.4s }, [x0]"),
        (0x4c400802, "ld4 { v2.4s, v3.4s, v4.4s, v5.4s }, [x0]"),
        (0x4cdf0002, "ld4 { v2.16b, v3.16b, v4.16b, v5.16b }, [x0], #64"),
        (0x0c400002, "ld4 { v2.8b, v3.8b, v4.8b, v5.8b }, [x0]"),
        (0x4c40a002, "ld1 { v2.16b, v3.16b }, [x0]"),
        (0x4cdf6002, "ld1 { v2.16b, v3.16b, v4.16b }, [x0], #48"),
        (0x4c402c02, "ld1 { v2.2d, v3.2d, v4.2d, v5.2d }, [x0]"),
        (0x4c008000, "st2 { v0.16b, v1.16b }, [x0]"),
        (0x4c9f8800, "st2 { v0.4s, v1.4s }, [x0], #32"),
        (0x4c00a000, "st1 { v0.16b, v1.16b }, [x0]"),
        (0x0c000000, "st4 { v0.8b, v1.8b, v2.8b, v3.8b }, [x0]"),
        (0x4e200802, "rev64 v2.16b, v0.16b"),
        (0x0e200802, "rev64 v2.8b, v0.8b"),
        (0x0ea00802, "rev64 v2.2s, v0.2s"),
        (0x4ea00802, "rev64 v2.4s, v0.4s"),
        (0x4e600802, "rev64 v2.8h, v0.8h"),
        (0x6e200802, "rev32 v2.16b, v0.16b"),
        (0x2e600802, "rev32 v2.4h, v0.4h"),
        (0x4e201802, "rev16 v2.16b, v0.16b"),
        (0x0e201802, "rev16 v2.8b, v0.8b"),
        (0x6ee14402, "ushl v2.2d, v0.2d, v1.2d"),
        (0x6ea14402, "ushl v2.4s, v0.4s, v1.4s"),
        (0x6e614402, "ushl v2.8h, v0.8h, v1.8h"),
        (0x6e214402, "ushl v2.16b, v0.16b, v1.16b"),
        (0x2ea14402, "ushl v2.2s, v0.2s, v1.2s"),
        (0x4ee14402, "sshl v2.2d, v0.2d, v1.2d"),
        (0x4ea14402, "sshl v2.4s, v0.4s, v1.4s"),
        (0x0e214402, "sshl v2.8b, v0.8b, v1.8b"),
        (0x0f208402, "shrn v2.2s, v0.2d, #32"),
        (0x0f398402, "shrn v2.2s, v0.2d, #7"),
        (0x0f108402, "shrn v2.4h, v0.4s, #16"),
        (0x0f0d8402, "shrn v2.8b, v0.8h, #3"),
        (0x4f3f8402, "shrn2 v2.4s, v0.2d, #1"),
        (0x4f088402, "shrn2 v2.16b, v0.8h, #8"),
        (0x4e411802, "uzp1 v2.8h, v0.8h, v1.8h"),
        (0x4e811802, "uzp1 v2.4s, v0.4s, v1.4s"),
        (0x4e015802, "uzp2 v2.16b, v0.16b, v1.16b"),
        (0x0e011802, "uzp1 v2.8b, v0.8b, v1.8b"),
        (0x4e813802, "zip1 v2.4s, v0.4s, v1.4s"),
        (0x0e817802, "zip2 v2.2s, v0.2s, v1.2s"),
        (0x4e017802, "zip2 v2.16b, v0.16b, v1.16b"),
        (0x0e413802, "zip1 v2.4h, v0.4h, v1.4h"),
        (0x4e412802, "trn1 v2.8h, v0.8h, v1.8h"),
        (0x4e816802, "trn2 v2.4s, v0.4s, v1.4s"),
        (0x0e016802, "trn2 v2.8b, v0.8b, v1.8b"),
        (0x4ec13802, "zip1 v2.2d, v0.2d, v1.2d"),
        (0x0f019602, "orr v2.4h, #48"),
        (0x4f01b602, "orr v2.8h, #48, lsl #8"),
        (0x4f045422, "orr v2.4s, #129, lsl #16"),
        (0x0f0777e2, "orr v2.2s, #255, lsl #24"),
        (0x6f019602, "bic v2.8h, #48"),
        (0x2f0337e2, "bic v2.2s, #127, lsl #8"),
        (0x6f001422, "bic v2.4s, #1"),
        (0x0e20a802, "cmlt v2.8b, v0.8b, #0"),
        (0x0e60a802, "cmlt v2.4h, v0.4h, #0"),
        (0x4ea0a802, "cmlt v2.4s, v0.4s, #0"),
        (0x4ee0a802, "cmlt v2.2d, v0.2d, #0"),
        (0x0e618c02, "cmtst v2.4h, v0.4h, v1.4h"),
        (0x4e618c02, "cmtst v2.8h, v0.8h, v1.8h"),
        (0x4e218c02, "cmtst v2.16b, v0.16b, v1.16b"),
        (0x4ee18c02, "cmtst v2.2d, v0.2d, v1.2d"),
        (0x4eb0a802, "smaxv s2, v0.4s"),
        (0x4eb1a802, "sminv s2, v0.4s"),
        (0x4e70a802, "smaxv h2, v0.8h"),
        (0x4e31a802, "sminv b2, v0.16b"),
        (0x0e30a802, "smaxv b2, v0.8b"),
        (0x0e71a802, "sminv h2, v0.4h"),
        (0x4e010002, "tbl v2.16b, { v0.16b }, v1.16b"),
        (0x0e010002, "tbl v2.8b, { v0.16b }, v1.8b"),
        (0x6e011802, "ext v2.16b, v0.16b, v1.16b, #3"),
        (0x4f3b1402, "ssra v2.4s, v0.4s, #5"),
        (0x6f1d1402, "usra v2.8h, v0.8h, #3"),
        (0x6f411402, "usra v2.2d, v0.2d, #63"),
        (0x4f081402, "ssra v2.16b, v0.16b, #8"),
        (0x0f211402, "ssra v2.2s, v0.2s, #31"),
        (0x6e21a402, "umaxp v2.16b, v0.16b, v1.16b"),
        (0x6e61ac02, "uminp v2.8h, v0.8h, v1.8h"),
        (0x4ea1a402, "smaxp v2.4s, v0.4s, v1.4s"),
        (0x0e21ac02, "sminp v2.8b, v0.8b, v1.8b"),
        (0x4ee1bc02, "addp v2.2d, v0.2d, v1.2d"),
        (0x6ee13402, "cmhi v2.2d, v0.2d, v1.2d"),
        (0x6ee13c04, "cmhs v4.2d, v0.2d, v1.2d"),
        (0x4ea1bc02, "addp v2.4s, v0.4s, v1.4s"),
        (0x0e21bc02, "addp v2.8b, v0.8b, v1.8b"),
        (0x2e61a402, "umaxp v2.4h, v0.4h, v1.4h"),
        (0x5f435402, "shl d2, d0, #3"),
        (0x7f790402, "ushr d2, d0, #7"),
        (0x5f410402, "sshr d2, d0, #63"),
        (0x7f400402, "ushr d2, d0, #64"),
        (0x5f400402, "sshr d2, d0, #64"),
        (0x5ee08802, "cmgt d2, d0, #0"),
        (0x7ee08802, "cmge d2, d0, #0"),
        (0x5ee09802, "cmeq d2, d0, #0"),
        (0x7ee09802, "cmle d2, d0, #0"),
        (0x5ee0a802, "cmlt d2, d0, #0"),
        (0x7ea1d402, "fabd s2, s0, s1"),
        (0x7ee1d402, "fabd d2, d0, d1"),
        (0x4cdfa802, "ld1 { v2.4s, v3.4s }, [x0], #32"),
        (0x0c402002, "ld1 { v2.8b, v3.8b, v4.8b, v5.8b }, [x0]"),
        (0x4c9fac00, "st1 { v0.2d, v1.2d }, [x0], #32"),
        (0x6e004001, "ext v1.16b, v0.16b, v0.16b, #8"),
        (0x4c407020, "ld1 { v0.16b }, [x1]"),
        (0x4d40c820, "ld1r { v0.4s }, [x1]"),
        (0x0e205820, "cnt v0.8b, v1.8b"),
        (0x2e303820, "uaddlv h0, v1.8b"),
        (0xd53bd040, "mrs x0, TPIDR_EL0"),
        (0xd53b0020, "mrs x0, CTR_EL0"),
        (0xd5380000, "mrs x0, MIDR_EL1"),
        (0xdac00c20, "rev x0, x1"),
        (0x5ac00020, "rbit w0, w1"),
        (0xdac00420, "rev16 x0, x1"),
];

/// forms glibc only selects through HWCAP/DCZID bits the host never advertises: must stay unsupported (a trap), not
/// be mis-decoded as something else
const UNSUPPORTED: &[(u32, &str)] = &[(0xd50b7423, "dc zva, x3"), (0xd9200800, "stg x0, [x0]")];

fn lifts(word: u32) -> Result<(), String> { let mut e = Em::new(); e.begin_insn(); lift(&mut e, 0x40_0000, word).map(|_| ()) }

#[test]
fn supported_forms_lift() {
    let bad: Vec<String> = SUPPORTED.iter().filter_map(|&(w, s)| lifts(w).err().map(|e| format!("{w:08x} {s}: {e}"))).collect();
    assert!(bad.is_empty(), "not lifted:\n{}", bad.join("\n"));
}

#[test]
fn unsupported_forms_are_rejected() {
    for &(w, s) in UNSUPPORTED { assert!(lifts(w).is_err(), "{w:08x} {s} should be unsupported"); }
}

#[test]
fn analysis_records_uses_and_defs() {
    // add x0, x1, x2: reads x1 and x2, writes x0
    let mut e = Em::new(); e.begin_insn();
    lift(&mut e, 0x40_0000, 0x8b02_0020).unwrap();
    assert_eq!(e.uses & 0b111, 0b110);
    assert_eq!(e.defs & 0b111, 0b001);
}

/// PIC mode: pc-relative forms add the imported load base (global.get G_BASE); static mode emits a bare constant
#[test]
fn pic_adds_load_base() {
    use crate::lift::G_BASE;
    let gget_base = { let mut e = Em::new(); e.gget(G_BASE); e.c };
    for (word, what) in [(0x9000_0001u32, "adrp x1, 0"), (0x1000_0001, "adr x1, 0"), (0x5800_0001, "ldr x1, #0")] {
        let has = |pic: bool| { let mut e = Em::new(); e.pic = pic; e.begin_insn(); lift(&mut e, 0x1000, word).unwrap(); e.c.windows(gget_base.len()).any(|w| w == gget_base.as_slice()) };
        assert!(has(true), "{what}: PIC output lacks the load base");
        assert!(!has(false), "{what}: static output reads the load base");
    }
}

#[test]
fn sparse_table_keeps_guest_order_and_remaps_both_target_lists() {
    use crate::{Block, Func, Ix, Term, recompute_succs, restrict};
    let block = |start, term| Block { start, end: start + 4, term, has_term_insn: true, succs: vec![] };
    let table = Term::Table {
        reg: 0,
        slots: [(0x40000000, 1), (12, 3)].into(),
        ix: Some(Ix { reg: 1, ext: 0, slots: vec![Some(1), None, Some(3), Some(1)] }),
    };
    let mut f = Func { entry: 4, blocks: vec![
        block(4, table), block(0x40000000, Term::Trap), block(8, Term::Trap), block(12, Term::Trap),
    ] };
    recompute_succs(&mut f);
    assert_eq!(f.blocks[0].succs, [3, 1]);
    let g = restrict(&f, 0, true);
    let Term::Table { slots, ix: Some(ix), .. } = &g.blocks[1].term else { panic!() };
    assert_eq!(*slots, [(12, 3), (0x40000000, 2)].into());
    assert_eq!(ix.slots, [Some(2), None, Some(3), Some(2)]);
}

// A caller and a leaf, each with a single block. Decode the actual words so the
// tests also exercise the lifter's use/def records for fused conditions.
fn call_flags(caller: &[u32], leaf: &[u32]) -> crate::FlagFlow {
    use crate::{Block, FlagFlow, Func, Info, Term};
    let mut infos = Vec::new();
    let mut funcs = Vec::new();
    for words in [caller, leaf] {
        let entry = 4 * infos.len() as u64;
        for &word in words {
            let mut e = Em::new();
            let ctl = lift(&mut e, 4 * infos.len() as u64, word).unwrap();
            infos.push(Info { ok: true, ctl, uses: e.uses, defs: e.defs, cond_uses: e.cond_uses, raw: e.raw_flags, konst: e.konst, word });
        }
        let block = Block { start: entry, end: 4 * infos.len() as u64, term: Term::Ret(30), has_term_insn: true, succs: vec![] };
        funcs.push(Func { entry, blocks: vec![block] });
    }
    FlagFlow::analyze(&funcs, &Default::default(), |a| &infos[a as usize / 4])
}

const CMP: u32 = 0xf100_001f; // cmp x0, #0
const CSET: u32 = 0x9a9f_17e0; // cset x0, eq
const RET: u32 = 0xd65f_03c0;

#[test]
fn flags_into_outlined_call() {
    let flow = call_flags(&[CMP, 0x9400_0002, RET], &[CSET, RET]);
    assert_eq!(flow.input(12), 1 << crate::R_Z);
    assert_eq!(flow.input(0), 0);
    assert!(flow.outputs.is_empty());
}

#[test]
fn flags_out_of_outlined_call() {
    let flow = call_flags(&[0x9400_0003, CSET, RET], &[CMP, RET]);
    assert_eq!(flow.outputs[&12], 1 << crate::R_Z);
    assert!(flow.inputs.is_empty());
}

#[test]
fn flags_pass_through_leaf_unless_overwritten() {
    let flow = call_flags(&[0x9400_0003, CSET, RET], &[RET]);
    assert_eq!(flow.input(0), 1 << crate::R_Z);
    assert_eq!(flow.input(12), 1 << crate::R_Z);
    let flow = call_flags(&[CMP, 0x9400_0004, CMP, CSET, RET], &[CMP, RET]);
    assert!(flow.inputs.is_empty() && flow.outputs.is_empty());
}

#[test]
fn reject_reserved_integer_fields_and_pac() {
    // Arm A64 encoding tables for EXTR, shifted/extended ADD, LDNP and DP register.
    for word in [0xdac10020, 0xdac11020, 0xfac00020, 0x5ac00c20, 0xbac00820,
                 0x93e00000, 0x8bc00000, 0x8b201400, 0xbb000000, 0x68400000] {
        assert!(lift(&mut Em::new(), 0, word).is_err(), "{word:08x}");
    }
}
