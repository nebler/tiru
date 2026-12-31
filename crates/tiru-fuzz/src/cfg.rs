// Control-flow fuzzer: random C programs (cgen.rs) compiled with zig cc for aarch64-linux-musl at several
// optimisation levels, run natively (Docker) and translated; stdout and exit code must match.
use crate::exec::{run_native, run_tiru, translate};
use crate::rng::Rng;
use crate::suite::zig;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub struct Opts {
    pub seed: u64,
    pub time: Duration,
    pub progs: usize,
    pub rounds: usize,
    pub opts: Vec<String>,
    pub out: PathBuf,
    pub repro: Option<u64>,
}

pub fn compile(z: &str, c: &Path, elf: &Path, opt: &str) -> Result<(), String> {
    let o = Command::new(z)
        .args([
            "cc",
            "-target",
            "aarch64-linux-musl",
            &format!("-{opt}"),
            "-w",
            "-o",
        ])
        .arg(elf)
        .arg(c)
        .output()
        .map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&o.stderr)
            .lines()
            .take(12)
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

/// compile jobs (c, elf, opt) with at most `par` compilers at a time
fn compile_all(
    z: &str,
    jobs: &[(PathBuf, PathBuf, String)],
    par: usize,
) -> Vec<Result<(), String>> {
    let mut res: Vec<Option<Result<(), String>>> = vec![None; jobs.len()];
    for chunk in (0..jobs.len()).collect::<Vec<_>>().chunks(par) {
        let hs: Vec<_> = chunk
            .iter()
            .map(|&k| {
                let (c, e, o) = jobs[k].clone();
                let z = z.to_string();
                (k, std::thread::spawn(move || compile(&z, &c, &e, &o)))
            })
            .collect();
        for (k, h) in hs {
            res[k] = Some(h.join().unwrap())
        }
    }
    res.into_iter().map(|r| r.unwrap()).collect()
}

fn first_diff(a: &[u8], b: &[u8]) -> String {
    let (a, b) = (String::from_utf8_lossy(a), String::from_utf8_lossy(b));
    for (k, (x, y)) in a.lines().zip(b.lines()).enumerate() {
        if x != y {
            return format!("line {}: native {:?}, tiru {:?}", k + 1, x, y);
        }
    }
    format!(
        "native {} lines, tiru {} lines",
        a.lines().count(),
        b.lines().count()
    )
}

pub fn fuzz(o: &Opts) -> Result<usize, String> {
    let z = zig().ok_or("the control-flow fuzzer needs zig (set ZIG=...)")?;
    let mut r = Rng::new(o.seed);
    let t0 = Instant::now();
    let fdir = o.out.join("failures");
    std::fs::create_dir_all(&fdir).map_err(|e| e.to_string())?;
    let (mut nrun, mut nfail, mut ncompile_err, mut ngen, mut total_jobs) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut round = 0;
    println!(
        "control-flow fuzzer: seed {:#x}, budget {} s, levels {}",
        o.seed,
        o.time.as_secs(),
        o.opts.join(",")
    );
    while round < o.rounds && t0.elapsed() < o.time {
        let seeds: Vec<u64> = match o.repro {
            Some(s) => vec![s],
            None => (0..o.progs).map(|_| r.fork()).collect(),
        };
        let dir = o.out.join(format!("round{round}"));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let mut jobs = Vec::new();
        for &s in &seeds {
            let c = dir.join(format!("p{s:016x}.c"));
            std::fs::write(&c, crate::cgen::program(s)).map_err(|e| e.to_string())?;
            for opt in &o.opts {
                jobs.push((
                    c.clone(),
                    dir.join(format!("p{s:016x}-{opt}.elf")),
                    opt.clone(),
                ))
            }
        }
        total_jobs += jobs.len();
        let cres = compile_all(&z, &jobs, 4);
        let mut elfs = Vec::new();
        let mut round_fail = false;
        let mut first_opt: Option<String> = None;
        for (j, res) in jobs.iter().zip(&cres) {
            match res {
                Err(e) => {
                    println!(
                        "GENERATOR: {} does not compile at -{}:\n{e}",
                        j.0.display(),
                        j.2
                    );
                    ncompile_err += 1;
                    round_fail = true
                }
                Ok(()) => match translate(&j.1) {
                    Ok(()) => elfs.push(j.1.clone()),
                    Err(e) => {
                        println!("FAIL tiru could not translate {}: {e}", j.1.display());
                        nfail += 1;
                        round_fail = true
                    }
                },
            }
        }
        let nat = run_native(&dir, &elfs, 30)?;
        let tr = run_tiru(&elfs, Duration::from_secs(30));
        for (k, e) in elfs.iter().enumerate() {
            let (n, t) = (&nat[k], &tr[k]);
            if n.code == 124 || n.code < 0 || n.code >= 128 {
                println!("GENERATOR: {} timed out or died natively (code {}; zig's -O0 includes UBSan, which aborts on undefined behaviour): {}", e.display(), n.code, n.err.lines().next().unwrap_or(""));
                ngen += 1;
                round_fail = true;
                continue;
            }
            nrun += 1;
            if n.code == t.code && n.out == t.out {
                continue;
            }
            nfail += 1;
            round_fail = true;
            let name = e.file_stem().unwrap().to_string_lossy().to_string();
            if first_opt.is_none() {
                first_opt = name.rsplit_once('-').map(|x| x.1.to_string())
            }
            let msg = format!(
                "{name}: exit native {} tiru {}; {}\n{}",
                n.code,
                t.code,
                first_diff(&n.out, &t.out),
                t.err.lines().take(6).collect::<Vec<_>>().join("\n")
            );
            let c = e
                .to_string_lossy()
                .rsplit_once('-')
                .map(|x| x.0.to_string() + ".c")
                .unwrap();
            let _ = std::fs::copy(&c, fdir.join(Path::new(&c).file_name().unwrap()));
            std::fs::write(
                fdir.join(format!("{name}.txt")),
                format!(
                    "{msg}\n--- native stdout\n{}\n--- tiru stdout\n{}\n",
                    String::from_utf8_lossy(&n.out),
                    String::from_utf8_lossy(&t.out)
                ),
            )
            .map_err(|e| e.to_string())?;
            println!(
                "FAIL {msg}\n  (program: {}, repro: tiru-fuzz cfg --repro {:#x})",
                fdir.join(Path::new(&c).file_name().unwrap()).display(),
                u64::from_str_radix(&name[1..17], 16).unwrap_or(0)
            );
        }
        if !round_fail {
            let _ = std::fs::remove_dir_all(&dir);
        }
        round += 1;
        println!("round {round}: {nrun} programs compared, {nfail} failing, {ncompile_err} compile errors, {ngen} generator aborts, {:.0} s", t0.elapsed().as_secs_f64());
        if let (Some(s), Some(opt)) = (o.repro, first_opt.as_deref()) {
            let src = reduce(s, opt, &o.out.join("reduce"))?;
            println!(
                "reduced program at -{opt} ({}):\n{src}",
                o.out.join("reduce/reduced.c").display()
            );
        }
        if o.repro.is_some() {
            break;
        }
    }
    if nrun == 0 {
        return Err(format!("no programs were compared ({ncompile_err} compile errors, {ngen} generator aborts, {nfail} failing)"));
    }
    if total_jobs > 0 && nrun * 10 < total_jobs * 9 {
        return Err(format!(
            "compared ratio too low: {nrun}/{total_jobs} programs compared (< 90%; {ncompile_err} compile errors, {ngen} generator aborts, {nfail} failing)"
        ));
    }
    Ok(nfail)
}

/// delta debugging over statement ids: the smallest program (same seed, statements left out) that still differs
/// between native and tiru at optimisation level `opt`. Writes <dir>/reduced.c and returns its text.
pub fn reduce(seed: u64, opt: &str, dir: &Path) -> Result<String, String> {
    use std::collections::BTreeSet;
    let z = zig().ok_or("needs zig")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let (_, n) = crate::cgen::program_with(seed, &BTreeSet::new());
    let mut skip: BTreeSet<usize> = BTreeSet::new();
    for round in 0..60 {
        let live: Vec<usize> = (0..n).filter(|i| !skip.contains(i)).collect();
        let mut cands: Vec<BTreeSet<usize>> = Vec::new();
        let mut c = live.len().div_ceil(2).max(1);
        loop {
            let mut s = 0;
            while s < live.len() {
                let mut k = skip.clone();
                k.extend(&live[s..(s + c).min(live.len())]);
                cands.push(k);
                s += c
            }
            if c == 1 || cands.len() >= 64 {
                break;
            }
            c = c.div_ceil(2);
        }
        cands.truncate(64);
        let rd = dir.join(format!("r{round}"));
        std::fs::create_dir_all(&rd).map_err(|e| e.to_string())?;
        let mut jobs = Vec::new();
        for (k, cs) in cands.iter().enumerate() {
            let c = rd.join(format!("c{k}.c"));
            std::fs::write(&c, crate::cgen::program_with(seed, cs).0).map_err(|e| e.to_string())?;
            jobs.push((c, rd.join(format!("c{k}.elf")), opt.to_string()))
        }
        let cres = compile_all(&z, &jobs, 4);
        let ok: Vec<usize> = (0..jobs.len())
            .filter(|&k| cres[k].is_ok() && translate(&jobs[k].1).is_ok())
            .collect();
        let elfs: Vec<PathBuf> = ok.iter().map(|&k| jobs[k].1.clone()).collect();
        let nat = run_native(&rd, &elfs, 30)?;
        let tr = run_tiru(&elfs, Duration::from_secs(30));
        let hit = (0..elfs.len()).find(|&j| {
            (0..124).contains(&nat[j].code)
                && (nat[j].code != tr[j].code || nat[j].out != tr[j].out)
        });
        let _ = std::fs::remove_dir_all(&rd);
        match hit {
            Some(j) => {
                skip = cands[ok[j]].clone();
                println!(
                    "reduce round {round}: {} of {n} statements left",
                    n - skip.len()
                )
            }
            None => break,
        }
    }
    let src = crate::cgen::program_with(seed, &skip).0;
    std::fs::write(dir.join("reduced.c"), &src).map_err(|e| e.to_string())?;
    Ok(src)
}
