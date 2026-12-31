// The instruction-level differential fuzzer: batches of random cases, run natively and translated, compared record by
// record; failing cases are minimised (delta debugging over the instruction sequence, one ELF per reduction round)
// and written to <out>/failures/.
use crate::exec::{run_native, run_tiru, translate};
use crate::harness::{build_marked, diff, listing, parse_marked, Case, RunState, REC};
use crate::rng::Rng;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct Opts {
    pub seed: u64,
    pub time: Duration,
    pub rounds: usize,
    pub elfs: usize,
    pub cases: usize,
    pub len: usize,
    pub only: Vec<String>,
    pub minimize: bool,
    pub out: PathBuf,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CaseResult {
    pub native: RunState,
    pub tiru: RunState,
    /// case slot index inside the ELF where this case executed (used for initial pointer register display)
    pub slot: usize,
}

pub fn fails(p: &CaseResult) -> bool {
    match (&p.native, &p.tiru) {
        (RunState::Done(a), RunState::Done(b)) => a != b,
        (RunState::Done(_), RunState::Trapped) => true,
        _ => false,
    }
}

/// True only when the case contains an `excl-store` instruction, ONLY that store-exclusive's
/// status register(s) differ among all registers (with native == 1 and tiru == 0, matching a
/// spurious hardware store-exclusive failure), and NZCV and all vector registers match.
/// Differing bytes in the case's memory region are permitted because a failed native `stxr`
/// leaves memory unwritten while tiru's single-threaded model writes it.
pub fn is_excl_status_only_diff(c: &Case, p: &CaseResult) -> bool {
    let (RunState::Done(a), RunState::Done(b)) = (&p.native, &p.tiru) else {
        return false;
    };
    if a.len() != REC || b.len() != REC {
        return false;
    }
    let status_regs: Vec<usize> = c
        .seq
        .iter()
        .filter(|i| i.class == "excl-store")
        .map(|i| ((i.word >> 16) & 31) as usize)
        .filter(|&r| r < 31)
        .collect();
    if status_regs.is_empty() {
        return false;
    }
    let mut status_differs = false;
    for r in 0..31 {
        let nat = u64::from_le_bytes(a[8 * r..8 * r + 8].try_into().unwrap());
        let tr = u64::from_le_bytes(b[8 * r..8 * r + 8].try_into().unwrap());
        if nat == tr {
            continue;
        }
        if status_regs.contains(&r) && nat == 1 && tr == 0 {
            status_differs = true;
        } else {
            return false;
        }
    }
    // NZCV (248..256) and v0..v31 (256..768) must be identical; memory (768..REC) may differ
    // because the spurious failed stxr did not store natively.
    if a[248..768] != b[248..768] {
        return false;
    }
    status_differs
}

/// Run one wave of marked batch ELFs on both native and tiru.
/// Returns `Err` if native fails or produces fewer records than expected.
/// Does NOT fabricate a trap on case 0 when tiru produces no start marker (leaving `t_states[0]`
/// as `RunState::NotRun` so the caller can recognize and bisect module-level failures).
fn run_marked_wave(
    dir: &Path,
    prefix: &str,
    batches: &[&[Case]],
) -> Result<Vec<Vec<CaseResult>>, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut elfs = Vec::with_capacity(batches.len());
    for (b, cases) in batches.iter().enumerate() {
        let p = dir.join(format!("{prefix}{b}.elf"));
        std::fs::write(&p, build_marked(cases)).map_err(|e| e.to_string())?;
        translate(&p)?;
        elfs.push(p);
    }
    let nat = run_native(dir, &elfs, 20)?;
    let tr = run_tiru(&elfs, Duration::from_secs(10));
    let mut out = Vec::with_capacity(batches.len());
    for (b, cases) in batches.iter().enumerate() {
        let n_states = parse_marked(&nat[b].out, cases.len());
        let done_count = n_states
            .iter()
            .filter(|s| matches!(s, RunState::Done(_)))
            .count();
        if nat[b].code != 0 || done_count < cases.len() {
            return Err(format!(
                "native produced {done_count}/{} records for {prefix}{b}.elf (exit {}): {}",
                cases.len(),
                nat[b].code,
                nat[b].err.trim()
            ));
        }
        let t_states = parse_marked(&tr[b].out, cases.len());
        out.push(
            n_states
                .into_iter()
                .zip(t_states)
                .enumerate()
                .map(|(slot, (native, tiru))| CaseResult { native, tiru, slot })
                .collect(),
        );
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq)]
pub struct BatchResolution {
    pub cases: Vec<Vec<CaseResult>>,
    /// Sub-ranges `(batch_idx, start, end)` whose combined ELF reproducibly failed at the module
    /// level (no start marker) even though all bisected sub-ranges passed.
    pub batch_failures: Vec<(usize, usize, usize)>,
}

/// Resolve a set of batches through one or more waves:
/// - If a wave returns no start marker at all (`row[0].tiru == RunState::NotRun`), that indicates a
///   module-level failure (invalid Wasm, Node crash, or timeout before case 0 started). Rather than
///   blaming case 0, bisect the range into halves until any offending single case is isolated.
/// - If all descendants of a bisected parent pass and `check_batch_failures` is true, rerun the
///   smallest such parent range once to rule out a transient fault; if it still produces no start
///   marker (or fails), record it in `batch_failures` so batch-level bugs are never dropped.
/// - If case `k` started and trapped (`RunState::Trapped`), leaving `k+1..` as `RunState::NotRun`,
///   and `resume_traps` is true, rerun `k+1..` in a continuation wave.
pub(crate) fn resolve_batches_with<F>(
    batches: &[Vec<Case>],
    resume_traps: bool,
    check_batch_failures: bool,
    mut run_wave: F,
) -> Result<BatchResolution, String>
where
    F: FnMut(&str, &[&[Case]]) -> Result<Vec<Vec<CaseResult>>, String>,
{
    let mut res: Vec<Vec<CaseResult>> = batches
        .iter()
        .map(|cases| {
            (0..cases.len())
                .map(|slot| CaseResult {
                    native: RunState::NotRun,
                    tiru: RunState::NotRun,
                    slot,
                })
                .collect()
        })
        .collect();
    let mut pending: Vec<(usize, usize, usize)> = batches
        .iter()
        .enumerate()
        .filter(|(_, cases)| !cases.is_empty())
        .map(|(b, cases)| (b, 0, cases.len()))
        .collect();
    let mut bisected: Vec<(usize, usize, usize)> = Vec::new();

    let mut wave = 0usize;
    while !pending.is_empty() {
        let prefix = if wave == 0 {
            "b".to_string()
        } else {
            format!("w{wave}_b")
        };
        let slices: Vec<&[Case]> = pending
            .iter()
            .map(|&(b, start, end)| &batches[b][start..end])
            .collect();
        let wave_res = run_wave(&prefix, &slices)?;
        let mut next_pending = Vec::new();
        for ((b, start, end), row) in pending.into_iter().zip(wave_res) {
            let len = end - start;
            if len == 0 {
                continue;
            }
            if row[0].tiru == RunState::NotRun {
                // Module-level failure: no case even wrote its start marker.
                if len == 1 {
                    res[b][start] = CaseResult {
                        native: row[0].native.clone(),
                        tiru: RunState::Trapped,
                        slot: row[0].slot,
                    };
                } else {
                    bisected.push((b, start, end));
                    let mid = start + len / 2;
                    next_pending.push((b, start, mid));
                    next_pending.push((b, mid, end));
                }
                continue;
            }
            let mut first_not_run = None;
            for (offset, cr) in row.into_iter().enumerate() {
                if cr.tiru == RunState::NotRun {
                    if first_not_run.is_none() {
                        first_not_run = Some(start + offset);
                    }
                    // Keep native record if not yet populated, with tiru=NotRun
                    if res[b][start + offset].native == RunState::NotRun {
                        res[b][start + offset] = cr;
                    }
                } else {
                    res[b][start + offset] = cr;
                }
            }
            if resume_traps {
                if let Some(next_start) = first_not_run {
                    next_pending.push((b, next_start, end));
                }
            }
        }
        pending = next_pending;
        wave += 1;
    }

    let mut batch_failures = Vec::new();
    if check_batch_failures && !bisected.is_empty() {
        // Inspect smallest bisected ranges first so a minimal failing sub-batch is reported
        // without redundantly re-checking its enclosing ancestors.
        bisected.sort_by_key(|&(b, start, end)| (end - start, b, start));
        for (idx, (b, start, end)) in bisected.into_iter().enumerate() {
            if res[b][start..end].iter().any(fails) {
                continue;
            }
            if batch_failures
                .iter()
                .any(|&(fb, fs, fe)| fb == b && fs >= start && fe <= end)
            {
                continue;
            }
            let rerun = run_wave(&format!("recheck{idx}_b"), &[&batches[b][start..end]])?;
            if let Some(row) = rerun.first() {
                if !row.is_empty() && (row[0].tiru == RunState::NotRun || row.iter().any(fails)) {
                    batch_failures.push((b, start, end));
                }
            }
        }
    }

    Ok(BatchResolution {
        cases: res,
        batch_failures,
    })
}

/// Run batches of cases (one ELF each) natively and translated.
fn run_batches_inner(
    dir: &Path,
    batches: &[Vec<Case>],
    resume_traps: bool,
    check_batch_failures: bool,
) -> Result<BatchResolution, String> {
    resolve_batches_with(
        batches,
        resume_traps,
        check_batch_failures,
        |prefix, slices| run_marked_wave(dir, prefix, slices),
    )
}

/// Run several batches of cases (one ELF each) natively and translated, resuming past tiru traps
/// and bisecting/recording module-level failures.
pub fn run_batches(dir: &Path, batches: &[Vec<Case>]) -> Result<BatchResolution, String> {
    run_batches_inner(dir, batches, true, true)
}

/// Select the shortest candidate from a round that both failed in the batch and is confirmed to
/// fail when rerun in isolation.
pub(crate) fn pick_confirmed_candidate<F>(
    cands: &[Case],
    results: &[CaseResult],
    mut confirm_one: F,
) -> Result<Option<Case>, String>
where
    F: FnMut(&Case) -> Result<CaseResult, String>,
{
    let mut failing: Vec<&Case> = cands
        .iter()
        .zip(results)
        .filter(|(_, p)| fails(p))
        .map(|(c, _)| c)
        .collect();
    failing.sort_by_key(|c| c.seq.len());
    for cand in failing {
        if fails(&confirm_one(cand)?) {
            return Ok(Some(cand.clone()));
        }
    }
    Ok(None)
}

/// The smallest sub-sequence that still fails (removing chunks of n/2 .. 1 instructions per round).
pub fn minimize(c: &Case, dir: &Path) -> Result<Case, String> {
    let mut cur = c.clone();
    for round in 0..40 {
        let n = cur.seq.len();
        if n <= 1 {
            break;
        }
        let mut cands: Vec<Case> = Vec::new();
        let mut chunk = n.div_ceil(2);
        loop {
            let mut s0 = 0;
            while s0 < n {
                let mut s = cur.seq.clone();
                s.drain(s0..(s0 + chunk).min(n));
                let s = keep_pairs(s);
                let cc = cur.with_seq(s);
                if !cc.seq.is_empty() && cc.valid() {
                    cands.push(cc);
                }
                s0 += chunk;
            }
            if chunk == 1 {
                break;
            }
            chunk = chunk.div_ceil(2);
        }
        // Sort shortest-first so if a candidate traps in tiru, later NotRun candidates are never shorter
        // and cannot falsely win (NotRun has fails() == false).
        cands.sort_by_key(|cc| cc.seq.len());
        cands.truncate(160);
        if cands.is_empty() {
            break;
        }
        let res = run_batches_inner(
            &dir.join(format!("min{round}")),
            &[cands.clone()],
            false,
            false,
        )?
        .cases;
        match pick_confirmed_candidate(&cands, &res[0], rerun_one)? {
            Some(b) => cur = b,
            None => break,
        }
    }
    Ok(cur)
}

pub fn report(c: &Case, min: Option<&Case>, p: &CaseResult) -> String {
    let mut s = format!(
        "case seed {:#x} (repro: tiru-fuzz insn --repro {:#x} --len {})\n",
        c.seed,
        c.seed,
        c.seq.len()
    );
    let show = |s: &mut String, c: &Case, p: &CaseResult| {
        s.push_str(&format!(
            "pointer regs {:?} (region offsets {:?}), index regs {:?}\n",
            c.ptrs.iter().map(|r| format!("x{r}")).collect::<Vec<_>>(),
            c.ptrs
                .iter()
                .map(|&r| c.off0[r as usize])
                .collect::<Vec<_>>(),
            c.idx
                .iter()
                .map(|(r, v)| format!("x{r}={v:#x}"))
                .collect::<Vec<_>>()
        ));
        for l in listing(c) {
            s.push_str("    ");
            s.push_str(&l);
            s.push('\n');
        }
        match (&p.native, &p.tiru) {
            (RunState::Done(a), RunState::Done(b)) => {
                for d in diff(c, p.slot, a, b) {
                    s.push_str("  ");
                    s.push_str(&d);
                    s.push('\n');
                }
            }
            (RunState::Done(_), RunState::Trapped) => {
                s.push_str("  tiru produced no record (trap or crash)\n")
            }
            (RunState::Done(_), RunState::NotRun) => s.push_str("  tiru did not reach this case\n"),
            (RunState::Trapped | RunState::NotRun, _) => {
                s.push_str("  native produced no record (generator error?)\n")
            }
        }
    };
    show(&mut s, c, p);
    if let Some(m) = min {
        s.push_str(&format!("minimised to {} instruction(s):\n", m.seq.len()));
        match rerun_one(m) {
            Ok(pm) => show(&mut s, m, &pm),
            Err(e) => s.push_str(&format!("  rerun of minimised case failed: {e}\n")),
        }
    }
    s
}

/// Rerun a single case in isolation; returns `Err` if native fails or produces no record.
pub fn rerun_one(c: &Case) -> Result<CaseResult, String> {
    let dir =
        std::env::temp_dir().join(format!("tiru-fuzz-one-{}-{:x}", std::process::id(), c.seed));
    let r = run_batches_inner(&dir, &[vec![c.clone()]], false, false)
        .map(|mut v| v.cases.remove(0).remove(0));
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Run a single case for `--repro`, returning the raw native/tiru `RunState` even if native
/// exited without producing a record (Docker / exit 126 / 127 still return `Err`).
pub fn repro_one(c: &Case) -> Result<CaseResult, String> {
    let dir = std::env::temp_dir().join(format!(
        "tiru-fuzz-repro-{}-{:x}",
        std::process::id(),
        c.seed
    ));
    let run = || -> Result<CaseResult, String> {
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let elf = dir.join("repro.elf");
        std::fs::write(&elf, build_marked(std::slice::from_ref(c))).map_err(|e| e.to_string())?;
        translate(&elf)?;
        let nat = run_native(&dir, std::slice::from_ref(&elf), 20)?;
        let tr = run_tiru(std::slice::from_ref(&elf), Duration::from_secs(10));
        let native = parse_marked(&nat[0].out, 1).remove(0);
        let mut tiru = parse_marked(&tr[0].out, 1).remove(0);
        if tiru == RunState::NotRun {
            tiru = RunState::Trapped;
        }
        Ok(CaseResult {
            native,
            tiru,
            slot: 0,
        })
    };
    let r = run();
    let _ = std::fs::remove_dir_all(&dir);
    r
}

pub fn fuzz(o: &Opts) -> Result<usize, String> {
    let mut r = Rng::new(o.seed);
    let t0 = Instant::now();
    let fdir = o.out.join("failures");
    std::fs::create_dir_all(&fdir).map_err(|e| e.to_string())?;
    let (mut ncases, mut nfail, mut ninsn, mut nflaky, mut total_expected) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut round = 0;
    while round < o.rounds && t0.elapsed() < o.time {
        let batches: Vec<Vec<Case>> = (0..o.elfs)
            .map(|_| {
                (0..o.cases)
                    .map(|_| {
                        let len = 1 + r.below(2 * o.len as u64) as usize;
                        Case::gen(r.fork(), len, &o.only)
                    })
                    .collect()
            })
            .collect();
        let expected_in_round: usize = batches.iter().map(Vec::len).sum();
        total_expected += expected_in_round;
        let dir = o.out.join(format!("round{round}"));
        let resolved = run_batches(&dir, &batches)?;
        let res = &resolved.cases;
        let mut round_fail = false;
        for &(b, start, end) in &resolved.batch_failures {
            nfail += 1;
            round_fail = true;
            let slice = &batches[b][start..end];
            let tag = format!("batch-{:016x}-{}..{}", slice[0].seed, start, end);
            let elf_path = fdir.join(format!("{tag}.elf"));
            let txt_path = fdir.join(format!("{tag}.txt"));
            std::fs::write(&elf_path, build_marked(slice)).map_err(|e| e.to_string())?;
            let mut txt = format!(
                "batch-level module failure in batch {b} cases {start}..{end} ({} cases)\n\
                 tiru produced no start marker when these cases were combined, even though smaller slices passed.\n\
                 saved ELF: {}\n",
                slice.len(),
                elf_path.display()
            );
            for (i, c) in slice.iter().enumerate() {
                txt.push_str(&format!(
                    "  case {} (seed {:#x}, len {}):\n",
                    start + i,
                    c.seed,
                    c.seq.len()
                ));
                for l in listing(c) {
                    txt.push_str("    ");
                    txt.push_str(&l);
                    txt.push('\n');
                }
            }
            std::fs::write(&txt_path, &txt).map_err(|e| e.to_string())?;
            println!(
                "FAIL (batch-level module failure) {}\n{}",
                txt_path.display(),
                txt
            );
        }
        for (b, cases) in batches.iter().enumerate() {
            for (k, c) in cases.iter().enumerate() {
                let p = &res[b][k];
                if !matches!(p.native, RunState::Done(_)) {
                    return Err(format!("native produced no record for batch {b} case {k}"));
                }
                if p.tiru == RunState::NotRun {
                    continue;
                }
                ncases += 1;
                ninsn += c.seq.len();
                if !fails(p) {
                    continue;
                }
                nfail += 1;
                round_fail = true;
                // Persist the unminimized report immediately so an error in rerun_one/minimize
                // never loses the failure.
                let f = fdir.join(format!("{:016x}.txt", c.seed));
                let unmin = report(c, None, p);
                std::fs::write(&f, &unmin).map_err(|e| e.to_string())?;
                if !fails(&rerun_one(c)?) {
                    // Not reproducible alone: rerun its whole batch. Only treat as flaky if the batch rerun
                    // passes AND the case contains an `excl-store` where ONLY that store-exclusive's status
                    // register (and optionally its memory) differed with native == 1, tiru == 0.
                    let again = run_batches(&dir.join(format!("again{b}")), &batches[b..b + 1])?;
                    if !fails(&again.cases[0][k])
                        && again.batch_failures.is_empty()
                        && is_excl_status_only_diff(c, p)
                    {
                        nfail -= 1;
                        nflaky += 1;
                        let _ = std::fs::remove_file(&f);
                        let ff = fdir.join(format!("flaky-{:016x}.txt", c.seed));
                        let _ = std::fs::write(&ff, &unmin);
                        println!(
                            "flaky case {:#x} (spurious store-exclusive failure; saved {})\n",
                            c.seed,
                            ff.display()
                        );
                        continue;
                    }
                    if !fails(&again.cases[0][k]) && again.batch_failures.is_empty() {
                        println!(
                            "FAIL (non-deterministic, NOT spurious store-exclusive) {}\n{}",
                            f.display(),
                            unmin
                        );
                    } else {
                        println!(
                            "FAIL case {:#x} (batch {b}, case {k}) fails only next to the other cases of its ELF ({}):\n{}",
                            c.seed,
                            f.display(),
                            unmin
                        );
                    }
                    continue;
                }
                let m = if o.minimize {
                    Some(minimize(c, &dir.join(format!("b{b}c{k}")))?)
                } else {
                    None
                };
                let txt = if m.is_some() {
                    let t = report(c, m.as_ref(), p);
                    std::fs::write(&f, &t).map_err(|e| e.to_string())?;
                    t
                } else {
                    unmin
                };
                println!("FAIL {}\n{}", f.display(), txt);
            }
        }
        if !round_fail {
            let _ = std::fs::remove_dir_all(&dir);
        }
        round += 1;
        println!(
            "round {round}: {ncases} cases ({ninsn} instructions) compared, {nfail} failing, {nflaky} flaky, {:.0} s",
            t0.elapsed().as_secs_f64()
        );
    }
    if ncases == 0 {
        return Err("no cases were compared".into());
    }
    if total_expected > 0 && ncases * 10 < total_expected * 9 {
        return Err(format!(
            "compared ratio too low: {ncases}/{total_expected} cases compared (< 90%)"
        ));
    }
    Ok(nfail)
}

/// a store-exclusive only stays in a reduced sequence together with the load-exclusive right before it (alone it
/// fails natively, while tiru models a single thread whose store-exclusives always succeed)
fn keep_pairs(s: Vec<crate::gen::Insn>) -> Vec<crate::gen::Insn> {
    let mut out: Vec<crate::gen::Insn> = Vec::new();
    for i in s {
        if i.class == "excl-store" && out.last().map(|p| p.class != "excl-load").unwrap_or(true) {
            continue;
        }
        out.push(i);
    }
    out
}
