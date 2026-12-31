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

/// True only when the case contains an `excl-store` instruction AND the ONLY differing bytes
/// between native and tiru are that store-exclusive's status register(s).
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
        let same = a[8 * r..8 * r + 8] == b[8 * r..8 * r + 8];
        if status_regs.contains(&r) {
            if !same {
                status_differs = true;
            }
        } else if !same {
            return false;
        }
    }
    if a[248..REC] != b[248..REC] {
        return false;
    }
    status_differs
}

/// Run one wave of marked batch ELFs on both native and tiru.
/// Returns `Err` if native fails or produces fewer records than expected.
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
        let mut t_states = parse_marked(&tr[b].out, cases.len());
        // If tiru crashed before case 0 even wrote its start marker, attribute the trap to case 0.
        if !cases.is_empty() && t_states[0] == RunState::NotRun {
            t_states[0] = RunState::Trapped;
        }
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

/// Run batches of cases (one ELF each) natively and translated.
/// When `resume_traps` is true, if tiru traps on case `k` leaving `k+1..` as `NotRun`,
/// those remaining cases are rerun in fresh continuation ELFs so a single trap cannot cascade
/// into bogus failures for subsequent cases.
fn run_batches_inner(
    dir: &Path,
    batches: &[Vec<Case>],
    resume_traps: bool,
) -> Result<Vec<Vec<CaseResult>>, String> {
    let slices: Vec<&[Case]> = batches.iter().map(|v| v.as_slice()).collect();
    let mut res = run_marked_wave(dir, "b", &slices)?;
    if !resume_traps {
        return Ok(res);
    }
    let mut wave = 0usize;
    loop {
        let pending: Vec<(usize, usize)> = res
            .iter()
            .enumerate()
            .filter_map(|(b, row)| {
                row.iter()
                    .position(|r| r.tiru == RunState::NotRun)
                    .map(|start| (b, start))
            })
            .collect();
        if pending.is_empty() {
            break;
        }
        wave += 1;
        let cont_slices: Vec<&[Case]> = pending
            .iter()
            .map(|&(b, start)| &batches[b][start..])
            .collect();
        let cont = run_marked_wave(dir, &format!("cont{wave}_b"), &cont_slices)?;
        for ((b, start), row) in pending.into_iter().zip(cont) {
            for (offset, cr) in row.into_iter().enumerate() {
                res[b][start + offset] = cr;
            }
        }
    }
    Ok(res)
}

/// Run several batches of cases (one ELF each) natively and translated, resuming past tiru traps.
pub fn run_batches(dir: &Path, batches: &[Vec<Case>]) -> Result<Vec<Vec<CaseResult>>, String> {
    run_batches_inner(dir, batches, true)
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
        let res = run_batches_inner(&dir.join(format!("min{round}")), &[cands.clone()], false)?;
        let best = cands
            .iter()
            .zip(&res[0])
            .filter(|(_, p)| fails(p))
            .min_by_key(|(c, _)| c.seq.len())
            .map(|(c, _)| c.clone());
        match best {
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
    let r = run_batches_inner(&dir, &[vec![c.clone()]], false).map(|mut v| v.remove(0).remove(0));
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
        let res = run_batches(&dir, &batches)?;
        let mut round_fail = false;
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
                if !fails(&rerun_one(c)?) {
                    // Not reproducible alone: rerun its whole batch. Only treat as flaky if the batch rerun
                    // passes AND the case contains an `excl-store` where ONLY that store-exclusive's status
                    // register differed.
                    let again = run_batches(&dir.join(format!("again{b}")), &batches[b..b + 1])?;
                    let txt = report(c, None, p);
                    if !fails(&again[0][k]) && is_excl_status_only_diff(c, p) {
                        nfail -= 1;
                        nflaky += 1;
                        let f = fdir.join(format!("flaky-{:016x}.txt", c.seed));
                        let _ = std::fs::write(&f, &txt);
                        println!(
                            "flaky case {:#x} (store-exclusive status register only; saved {})\n",
                            c.seed,
                            f.display()
                        );
                        continue;
                    }
                    let f = fdir.join(format!("{:016x}.txt", c.seed));
                    std::fs::write(&f, &txt).map_err(|e| e.to_string())?;
                    if !fails(&again[0][k]) {
                        println!(
                            "FAIL (non-deterministic, NOT store-exclusive status only) {}\n{}",
                            f.display(),
                            txt
                        );
                    } else {
                        println!(
                            "FAIL case {:#x} (batch {b}, case {k}) fails only next to the other cases of its ELF ({}):\n{}",
                            c.seed,
                            f.display(),
                            txt
                        );
                    }
                    continue;
                }
                let m = if o.minimize {
                    Some(minimize(c, &dir.join(format!("b{b}c{k}")))?)
                } else {
                    None
                };
                let txt = report(c, m.as_ref(), p);
                let f = fdir.join(format!("{:016x}.txt", c.seed));
                std::fs::write(&f, &txt).map_err(|e| e.to_string())?;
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
