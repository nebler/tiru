// The instruction-level differential fuzzer: batches of random cases, run natively and translated, compared record by
// record; failing cases are minimised (delta debugging over the instruction sequence, one ELF per reduction round)
// and written to <out>/failures/.
use crate::exec::{run_native, run_tiru, translate};
use crate::harness::{build, diff, listing, Case, REC};
use crate::rng::Rng;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct Opts { pub seed: u64, pub time: Duration, pub rounds: usize, pub elfs: usize, pub cases: usize, pub len: usize, pub only: Vec<String>, pub minimize: bool, pub out: PathBuf }

/// per case: (native record, tiru record); None when that side produced no record for the case
pub type Pair = (Option<Vec<u8>>, Option<Vec<u8>>);

fn records(o: &crate::exec::Outcome, n: usize) -> Vec<Option<Vec<u8>>> {
    (0..n).map(|k| o.out.get(k * REC..(k + 1) * REC).map(|s| s.to_vec())).collect()
}

/// run several batches of cases (one ELF each) natively and translated
pub fn run_batches(dir: &Path, batches: &[Vec<Case>]) -> Result<Vec<Vec<Pair>>, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut elfs = Vec::new();
    for (b, cases) in batches.iter().enumerate() {
        let p = dir.join(format!("b{b}.elf"));
        std::fs::write(&p, build(cases)).map_err(|e| e.to_string())?;
        translate(&p)?;
        elfs.push(p);
    }
    let nat = run_native(dir, &elfs, 20)?;
    let tr = run_tiru(&elfs, Duration::from_secs(10));
    Ok(batches.iter().enumerate().map(|(b, cases)| {
        let (n, t) = (records(&nat[b], cases.len()), records(&tr[b], cases.len()));
        n.into_iter().zip(t).collect()
    }).collect())
}

pub fn fails(p: &Pair) -> bool { match p { (Some(a), Some(b)) => a != b, (Some(_), None) => true, _ => false } }

/// the smallest sub-sequence that still fails (removing chunks of n/2 .. 1 instructions per round)
pub fn minimize(c: &Case, dir: &Path) -> Result<Case, String> {
    let mut cur = c.clone();
    for round in 0..40 {
        let n = cur.seq.len();
        if n <= 1 { break }
        let mut cands: Vec<Case> = Vec::new();
        let mut chunk = n.div_ceil(2);
        loop {
            let mut s0 = 0;
            while s0 < n { let mut s = cur.seq.clone(); s.drain(s0..(s0 + chunk).min(n)); let s = keep_pairs(s); let cc = cur.with_seq(s); if !cc.seq.is_empty() && cc.valid() { cands.push(cc) } s0 += chunk }
            if chunk == 1 { break } chunk = chunk.div_ceil(2);
        }
        cands.truncate(160);
        if cands.is_empty() { break }
        let res = run_batches(&dir.join(format!("min{round}")), &[cands.clone()])?;
        let best = cands.iter().zip(&res[0]).filter(|(_, p)| fails(p)).min_by_key(|(c, _)| c.seq.len()).map(|(c, _)| c.clone());
        match best { Some(b) => cur = b, None => break }
    }
    Ok(cur)
}

pub fn report(c: &Case, min: Option<&Case>, p: &Pair, k: usize) -> String {
    let mut s = format!("case seed {:#x} (repro: tiru-fuzz insn --repro {:#x} --len {})\n", c.seed, c.seed, c.seq.len());
    let show = |s: &mut String, c: &Case, p: &Pair, k: usize| {
        s.push_str(&format!("pointer regs {:?} (region offsets {:?}), index regs {:?}\n", c.ptrs.iter().map(|r| format!("x{r}")).collect::<Vec<_>>(), c.ptrs.iter().map(|&r| c.off0[r as usize]).collect::<Vec<_>>(), c.idx.iter().map(|(r, v)| format!("x{r}={v:#x}")).collect::<Vec<_>>()));
        for l in listing(c) { s.push_str("    "); s.push_str(&l); s.push('\n') }
        match p {
            (Some(a), Some(b)) => for d in diff(c, k, a, b) { s.push_str("  "); s.push_str(&d); s.push('\n') },
            (Some(_), None) => s.push_str("  tiru produced no record (trap or crash)\n"),
            (None, _) => s.push_str("  native produced no record (generator error?)\n"),
        }
    };
    show(&mut s, c, p, k);
    if let Some(m) = min { s.push_str(&format!("minimised to {} instruction(s):\n", m.seq.len())); let pm = rerun_one(m).unwrap_or((None, None)); show(&mut s, m, &pm, 0); }
    s
}

pub fn rerun_one(c: &Case) -> Result<Pair, String> {
    let dir = std::env::temp_dir().join(format!("tiru-fuzz-one-{}-{:x}", std::process::id(), c.seed));
    let r = run_batches(&dir, &[vec![c.clone()]]).map(|mut v| v.remove(0).remove(0));
    let _ = std::fs::remove_dir_all(&dir);
    r
}

pub fn fuzz(o: &Opts) -> Result<usize, String> {
    let mut r = Rng::new(o.seed);
    let t0 = Instant::now();
    let fdir = o.out.join("failures");
    std::fs::create_dir_all(&fdir).map_err(|e| e.to_string())?;
    let (mut ncases, mut nfail, mut ninsn, mut nflaky) = (0usize, 0usize, 0usize, 0usize);
    let mut round = 0;
    while round < o.rounds && t0.elapsed() < o.time {
        let batches: Vec<Vec<Case>> = (0..o.elfs).map(|_| (0..o.cases).map(|_| { let len = 1 + r.below(2 * o.len as u64) as usize; Case::gen(r.fork(), len, &o.only) }).collect()).collect();
        let dir = o.out.join(format!("round{round}"));
        let res = run_batches(&dir, &batches)?;
        let mut round_fail = false;
        for (b, cases) in batches.iter().enumerate() {
            for (k, c) in cases.iter().enumerate() {
                let p = &res[b][k];
                if p.0.is_none() {
                    // the native run stopped at this case: the generator produced something the CPU rejects
                    if k == 0 || res[b][k - 1].0.is_some() { eprintln!("native run of batch {b} stopped at case {k}:\n{}", report(c, None, p, k)); }
                    break;
                }
                ncases += 1; ninsn += c.seq.len();
                if !fails(p) { continue }
                nfail += 1; round_fail = true;
                if !fails(&rerun_one(c)?) {
                    // not reproducible alone: run its whole batch again; passing now means native nondeterminism (a
                    // store-exclusive may fail spuriously when the CPU is interrupted between ldxr and stxr)
                    let again = run_batches(&dir.join(format!("again{b}")), &batches[b..b + 1])?;
                    if !fails(&again[0][k]) { nfail -= 1; nflaky += 1; println!("flaky case {:#x} (passes when run again; spurious store-exclusive failure?)", c.seed); continue }
                    println!("case {:#x} (batch {b}, case {k}) fails only next to the other cases of its ELF:\n{}", c.seed, report(c, None, p, k)); continue
                }
                let m = if o.minimize { Some(minimize(c, &dir.join(format!("b{b}c{k}")))?) } else { None };
                let txt = report(c, m.as_ref(), p, k);
                let f = fdir.join(format!("{:016x}.txt", c.seed));
                std::fs::write(&f, &txt).map_err(|e| e.to_string())?;
                println!("FAIL {}\n{}", f.display(), txt);
            }
        }
        if !round_fail { let _ = std::fs::remove_dir_all(&dir); }
        round += 1;
        println!("round {round}: {ncases} cases ({ninsn} instructions) compared, {nfail} failing, {nflaky} flaky, {:.0} s", t0.elapsed().as_secs_f64());
    }
    Ok(nfail)
}

/// a store-exclusive only stays in a reduced sequence together with the load-exclusive right before it (alone it
/// fails natively, while tiru models a single thread whose store-exclusives always succeed)
fn keep_pairs(s: Vec<crate::gen::Insn>) -> Vec<crate::gen::Insn> {
    let mut out: Vec<crate::gen::Insn> = Vec::new();
    for i in s { if i.class == "excl-store" && out.last().map(|p| p.class != "excl-load").unwrap_or(true) { continue } out.push(i) }
    out
}
