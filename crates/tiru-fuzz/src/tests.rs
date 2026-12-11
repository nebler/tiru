// Unit tests of the generators. The differential runs themselves need Docker and Node: `tiru-fuzz insn|cfg`, and
// the fixed-seed group `fuzz` of tests/suite.ts.
use crate::gen::{decode_bitmask, mem_ok, Fix, REGION};
use crate::harness::{build, Case, REC};
use std::collections::BTreeSet;

#[test]
fn cases_are_reproducible_from_their_seed() {
    for seed in 0..50u64 {
        let (a, b) = (Case::gen(seed, 24, &[]), Case::gen(seed, 24, &[]));
        assert_eq!(a.seq, b.seq);
        assert_eq!((a.x, a.v, a.nzcv, &a.mem), (b.x, b.v, b.nzcv, &b.mem));
    }
}

#[test]
fn memory_accesses_stay_in_the_region() {
    for seed in 0..2000u64 {
        let c = Case::gen(seed, 40, &[]);
        assert!(mem_ok(&c.seq, &c.off0), "case {seed:#x} leaves its region");
        for i in &c.seq { if let Some(m) = &i.mem { assert!(m.hi - m.lo <= 64 && m.hi <= REGION + 256) } }
    }
}

#[test]
fn branches_only_go_forward_and_skip_whole_exclusive_pairs() {
    for seed in 0..500u64 {
        let c = Case::gen(seed, 40, &["branch".into(), "atomic".into()]);
        for (i, ins) in c.seq.iter().enumerate() {
            if let Fix::Br { skip, .. } = ins.fix {
                let t = crate::harness::target(&c.seq, i, skip);
                assert!(t > i && t <= c.seq.len());
                assert!(t == c.seq.len() || c.seq[t].class != "excl-store");
            }
        }
    }
}

#[test]
fn only_restricts_classes() {
    let c = Case::gen(7, 200, &["fp".into()]);
    assert!(c.seq.iter().all(|i| i.class == "fp"));
}

#[test]
fn bitmask_immediates() {
    assert_eq!(decode_bitmask(0, 0b111100, 0, 64), Some(0x5555_5555_5555_5555));
    assert_eq!(decode_bitmask(1, 0b000111, 4, 64), Some(0xF000_0000_0000_000F));
    assert_eq!(decode_bitmask(0, 0b111111, 0, 32), None); // all-ones element: reserved
    assert_eq!(decode_bitmask(1, 0, 0, 32), None); // 64-bit element in a 32-bit operation
}

#[test]
fn batch_elf_layout() {
    let cases: Vec<Case> = (0..3).map(|s| Case::gen(s, 10, &[])).collect();
    let e = build(&cases);
    assert_eq!(&e[0..4], b"\x7fELF");
    let entry = u64::from_le_bytes(e[24..32].try_into().unwrap());
    assert!(entry > crate::elf::TEXT_VA && entry < crate::elf::DATA_VA);
    assert_eq!(REC, 1280);
}

#[test]
fn generated_encodings_match_the_llvm_assembler() {
    // needs zig (its LLVM assembler); skipped without it
    if crate::suite::zig().is_none() { return }
    assert_eq!(crate::suite::selfcheck(3000, 99), 0);
}

#[test]
fn c_programs_are_reproducible_and_reducible() {
    for seed in 0..20u64 {
        let (a, n) = crate::cgen::program_with(seed, &BTreeSet::new());
        assert_eq!(a, crate::cgen::program(seed));
        // leaving statements out keeps the program well-formed (balanced braces)
        let skip: BTreeSet<usize> = (0..n).filter(|k| k % 3 == 0).collect();
        let (b, _) = crate::cgen::program_with(seed, &skip);
        assert_eq!(b.matches('{').count(), b.matches('}').count());
        assert!(b.len() < a.len());
    }
}
