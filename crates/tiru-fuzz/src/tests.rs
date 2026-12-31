// Unit tests of the generators. The differential runs themselves need Docker and Node: `tiru-fuzz insn|cfg`, and
// the fixed-seed group `fuzz` of tests/suite.ts.
use crate::gen::{decode_bitmask, mem_ok, Fix, REGION};
use crate::harness::{
    build, build_marked, parse_marked, Case, RunState, END_MAGIC, REC, START_MAGIC,
};
use crate::insn::{
    fails, is_excl_status_only_diff, pick_confirmed_candidate, resolve_batches_with, CaseResult,
};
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
        for i in &c.seq {
            if let Some(m) = &i.mem {
                assert!(m.hi - m.lo <= 64 && m.hi <= REGION + 256)
            }
        }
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
    assert_eq!(
        decode_bitmask(0, 0b111100, 0, 64),
        Some(0x5555_5555_5555_5555)
    );
    assert_eq!(
        decode_bitmask(1, 0b000111, 4, 64),
        Some(0xF000_0000_0000_000F)
    );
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
    if crate::suite::zig().is_none() {
        return;
    }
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

#[test]
fn marked_elf_layout_and_parser() {
    let cases: Vec<Case> = (0..3).map(|s| Case::gen(s, 6, &[])).collect();
    let e = build_marked(&cases);
    assert_eq!(&e[0..4], b"\x7fELF");

    // Simulate case 0 done, case 1 trapped mid-execution, case 2 never run.
    let mut out = Vec::new();
    out.extend_from_slice(&START_MAGIC.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&END_MAGIC.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&vec![0xAAu8; REC]);
    // Case 1 starts but traps before writing END_MAGIC + record
    out.extend_from_slice(&START_MAGIC.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());

    let parsed = parse_marked(&out, 3);
    assert_eq!(parsed[0], RunState::Done(vec![0xAAu8; REC]));
    assert_eq!(parsed[1], RunState::Trapped);
    assert_eq!(parsed[2], RunState::NotRun);

    // Trapped fails; NotRun does not fail (prevents cascade into cases k+1..)
    let trap_res = CaseResult {
        native: RunState::Done(vec![0; REC]),
        tiru: RunState::Trapped,
        slot: 1,
    };
    let not_run_res = CaseResult {
        native: RunState::Done(vec![0; REC]),
        tiru: RunState::NotRun,
        slot: 2,
    };
    assert!(fails(&trap_res));
    assert!(!fails(&not_run_res));
}

#[test]
fn flaky_classification_requires_excl_store_status_only() {
    // Find a case containing an excl-store instruction
    let c = (0..500u64)
        .map(|s| Case::gen(s, 20, &["atomic".into()]))
        .find(|c| c.seq.iter().any(|i| i.class == "excl-store"))
        .expect("should generate an excl-store case");
    let status_reg = c
        .seq
        .iter()
        .find(|i| i.class == "excl-store")
        .map(|i| ((i.word >> 16) & 31) as usize)
        .unwrap();
    let other_reg = (0..31)
        .find(|&r| {
            !c.seq
                .iter()
                .filter(|i| i.class == "excl-store")
                .any(|i| ((i.word >> 16) & 31) as usize == r)
        })
        .unwrap();

    let base = vec![0u8; REC];
    // 1) Only status_reg differs (native == 1, tiru == 0) -> flaky
    let mut nat_status = base.clone();
    nat_status[8 * status_reg] = 1;
    let r_status = CaseResult {
        native: RunState::Done(nat_status),
        tiru: RunState::Done(base.clone()),
        slot: 0,
    };
    assert!(is_excl_status_only_diff(&c, &r_status));

    // 2) Status_reg (1 vs 0) + memory differs (spurious stxr leaves memory unwritten) -> flaky
    let mut nat_mem = base.clone();
    nat_mem[8 * status_reg] = 1;
    nat_mem[768] ^= 0xFF;
    let r_mem = CaseResult {
        native: RunState::Done(nat_mem),
        tiru: RunState::Done(base.clone()),
        slot: 0,
    };
    assert!(is_excl_status_only_diff(&c, &r_mem));

    // 3) Status_reg differs with non-1 value (not a failed stxr status) -> NOT flaky
    let mut nat_bad_val = base.clone();
    nat_bad_val[8 * status_reg] = 2;
    let r_bad_val = CaseResult {
        native: RunState::Done(nat_bad_val),
        tiru: RunState::Done(base.clone()),
        slot: 0,
    };
    assert!(!is_excl_status_only_diff(&c, &r_bad_val));

    // 4) Another GPR also differs -> NOT flaky
    let mut nat_other = base.clone();
    nat_other[8 * status_reg] = 1;
    nat_other[8 * other_reg] = 2;
    let r_other = CaseResult {
        native: RunState::Done(nat_other),
        tiru: RunState::Done(base.clone()),
        slot: 0,
    };
    assert!(!is_excl_status_only_diff(&c, &r_other));

    // 5) NZCV or vector register differs -> NOT flaky
    let mut nat_nzcv = base.clone();
    nat_nzcv[8 * status_reg] = 1;
    nat_nzcv[248] = 0x80;
    let r_nzcv = CaseResult {
        native: RunState::Done(nat_nzcv),
        tiru: RunState::Done(base.clone()),
        slot: 0,
    };
    assert!(!is_excl_status_only_diff(&c, &r_nzcv));

    // 6) Non-excl-store case -> NEVER flaky even if one register differs with 1 vs 0
    let non_excl = Case::gen(1, 20, &["int".into()]);
    let mut nat_int = base.clone();
    nat_int[0] = 1;
    let r_int = CaseResult {
        native: RunState::Done(nat_int),
        tiru: RunState::Done(base),
        slot: 0,
    };
    assert!(!is_excl_status_only_diff(&non_excl, &r_int));
}

#[test]
fn module_level_failure_bisects_and_minimize_confirms_winner() {
    let batch: Vec<Case> = (0..8u64)
        .map(|s| Case::gen(s, 4, &["int".into()]))
        .collect();
    let poison_seed = batch[5].seed;
    let ok_rec = vec![0x42u8; REC];

    // Simulate a module-level failure (empty tiru output -> all NotRun, no start marker)
    // whenever the slice contains case 5 (e.g. invalid Wasm emitted for case 5).
    let resolved = resolve_batches_with(&[batch.clone()], true, true, |_prefix, slices| {
        Ok(slices
            .iter()
            .map(|cases| {
                let poisoned = cases.iter().any(|c| c.seed == poison_seed);
                cases
                    .iter()
                    .enumerate()
                    .map(|(slot, _)| CaseResult {
                        native: RunState::Done(ok_rec.clone()),
                        tiru: if poisoned {
                            RunState::NotRun
                        } else {
                            RunState::Done(ok_rec.clone())
                        },
                        slot,
                    })
                    .collect()
            })
            .collect())
    })
    .unwrap();

    // Case 5 alone must be isolated as Trapped; cases 0..5 and 6..8 must all pass (no cascade).
    assert!(resolved.batch_failures.is_empty());
    for (k, cr) in resolved.cases[0].iter().enumerate() {
        if k == 5 {
            assert_eq!(cr.tiru, RunState::Trapped, "case 5 should be isolated");
            assert!(fails(cr));
        } else {
            assert_eq!(
                cr.tiru,
                RunState::Done(ok_rec.clone()),
                "case {k} should not be falsely blamed"
            );
            assert!(!fails(cr));
        }
    }

    // Verify minimize's confirmation rejects a shorter candidate that passes when rerun alone,
    // and picks the next shortest candidate that genuinely fails alone.
    let c_short_false = Case::gen(10, 2, &["int".into()]);
    let c_real = Case::gen(11, 3, &["int".into()]);
    let cands = vec![c_short_false.clone(), c_real.clone()];
    let batch_res = vec![
        CaseResult {
            native: RunState::Done(ok_rec.clone()),
            tiru: RunState::Trapped,
            slot: 0,
        },
        CaseResult {
            native: RunState::Done(ok_rec.clone()),
            tiru: RunState::Trapped,
            slot: 1,
        },
    ];
    let picked = pick_confirmed_candidate(&cands, &batch_res, |cand| {
        Ok(CaseResult {
            native: RunState::Done(ok_rec.clone()),
            tiru: if cand.seed == c_real.seed {
                RunState::Trapped
            } else {
                RunState::Done(ok_rec.clone())
            },
            slot: 0,
        })
    })
    .unwrap();
    assert_eq!(picked.map(|c| c.seed), Some(c_real.seed));
}

#[test]
fn batch_level_module_failure_is_not_dropped() {
    let batch: Vec<Case> = (0..8u64)
        .map(|s| Case::gen(s, 4, &["int".into()]))
        .collect();
    let ok_rec = vec![0x55u8; REC];

    // 1) Reproducible batch-level failure: full 8-case ELF produces no start marker (NotRun),
    //    while every smaller bisected slice passes. Must be reported in `batch_failures`.
    let resolved = resolve_batches_with(&[batch.clone()], true, true, |_prefix, slices| {
        Ok(slices
            .iter()
            .map(|cases| {
                let bad = cases.len() == 8;
                cases
                    .iter()
                    .enumerate()
                    .map(|(slot, _)| CaseResult {
                        native: RunState::Done(ok_rec.clone()),
                        tiru: if bad {
                            RunState::NotRun
                        } else {
                            RunState::Done(ok_rec.clone())
                        },
                        slot,
                    })
                    .collect()
            })
            .collect())
    })
    .unwrap();
    assert_eq!(resolved.batch_failures, vec![(0, 0, 8)]);
    assert!(resolved.cases[0].iter().all(|cr| !fails(cr)));

    // 2) Transient batch-level failure: fails once on the initial 8-case run, passes on recheck.
    let mut full_runs = 0usize;
    let transient = resolve_batches_with(&[batch], true, true, |_prefix, slices| {
        Ok(slices
            .iter()
            .map(|cases| {
                let bad = if cases.len() == 8 {
                    full_runs += 1;
                    full_runs == 1
                } else {
                    false
                };
                cases
                    .iter()
                    .enumerate()
                    .map(|(slot, _)| CaseResult {
                        native: RunState::Done(ok_rec.clone()),
                        tiru: if bad {
                            RunState::NotRun
                        } else {
                            RunState::Done(ok_rec.clone())
                        },
                        slot,
                    })
                    .collect()
            })
            .collect())
    })
    .unwrap();
    assert!(transient.batch_failures.is_empty());
}

#[test]
fn simd_generator_covers_vector_fp_and_multi_reg_tbl() {
    let mut seen = BTreeSet::new();
    for seed in 0..400u64 {
        let c = Case::gen(seed, 40, &["simd".into()]);
        for ins in &c.seq {
            let t = &ins.text;
            for key in ["fcmeq ", "fcmge ", "fcmgt "] {
                if t.starts_with(key) {
                    seen.insert(key.trim().to_string());
                }
            }
            for mn in ["fsqrt", "fcvtzs", "fcvtzu", "scvtf", "ucvtf"] {
                if t.starts_with(&format!("{mn} ")) {
                    if t.contains(".2d") {
                        seen.insert(format!("{mn}.2d"));
                    } else if t.contains(".4s") {
                        seen.insert(format!("{mn}.4s"));
                    }
                }
            }
            if t.starts_with("tbl ") {
                let nregs = t.matches(".16b").count();
                // target/index may also be .16b; count registers inside `{ ... }`
                if let (Some(a), Some(b)) = (t.find('{'), t.find('}')) {
                    let count = t[a..b].matches(".16b").count();
                    let _ = nregs;
                    if (2..=4).contains(&count) {
                        seen.insert(format!("tbl-{count}"));
                    }
                }
            }
        }
    }
    for req in [
        "fcmeq",
        "fcmge",
        "fcmgt",
        "fsqrt.4s",
        "fsqrt.2d",
        "fcvtzs.4s",
        "fcvtzs.2d",
        "fcvtzu.4s",
        "fcvtzu.2d",
        "scvtf.4s",
        "scvtf.2d",
        "ucvtf.4s",
        "ucvtf.2d",
        "tbl-2",
        "tbl-3",
        "tbl-4",
    ] {
        assert!(
            seen.contains(req),
            "generator did not cover {req}; seen: {seen:?}"
        );
    }
}
