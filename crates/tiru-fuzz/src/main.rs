// tiru-fuzz: differential fuzzers for tiru (see docs/testing.md).
//
//   tiru-fuzz insn [--seed N] [--time S] [--rounds N] [--elfs N] [--cases N] [--len N] [--only class,..] [--no-min]
//   tiru-fuzz insn --repro <case seed> --len N [--only class,..]
//   tiru-fuzz cfg  [--seed N] [--time S] [--progs N] [--opt O0,O1,O2,O3,Os,Oz]
//   tiru-fuzz cfg  --repro <program seed>
//   tiru-fuzz all  [--seed N] [--time S]  both fuzzers, half the time budget each
//   tiru-fuzz selfcheck [--n N]            generated encodings vs. the text assembled by zig's LLVM assembler
//   tiru-fuzz suite-gen <dir>              the fixed-seed cases the differential suite runs (tests/suite.ts, group fuzz)
//
// Encodings are written as ORs of `field << shift` terms, in the order of the A64 encoding tables (hence
// clippy::precedence), and generators keep one decoded form per line like the lifter (suspicious_else_formatting).
#![allow(clippy::precedence, clippy::suspicious_else_formatting)]
mod cfg;
mod cgen;
mod elf;
mod exec;
mod gen;
mod harness;
mod insn;
mod regress;
mod rng;
mod suite;
#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::time::Duration;

struct Args {
    v: Vec<String>,
}
impl Args {
    fn flag(&self, f: &str) -> bool {
        self.v.iter().any(|a| a == f)
    }
    fn val(&self, f: &str) -> Option<String> {
        self.v
            .iter()
            .position(|a| a == f)
            .and_then(|i| self.v.get(i + 1).cloned())
    }
    fn num(&self, f: &str, d: u64) -> u64 {
        self.val(f).map(|s| parse_num(&s)).unwrap_or(d)
    }
    fn list(&self, f: &str) -> Vec<String> {
        self.val(f)
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    }
}
fn parse_num(s: &str) -> u64 {
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).expect("hex number")
    } else {
        s.parse().expect("number")
    }
}

fn default_levels() -> Vec<String> {
    ["O0", "O1", "O2", "O3", "Os", "Oz"]
        .map(String::from)
        .into()
}

fn main() {
    let v: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = v.first().cloned() else {
        eprintln!("{}", USAGE);
        std::process::exit(2)
    };
    let a = Args { v };
    let out = a
        .val("--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| exec::root().join("out/fuzz"));
    let code = match cmd.as_str() {
        "insn" => {
            for c in a.list("--only") {
                if !gen::CLASSES.contains(&c.as_str()) {
                    eprintln!("unknown class {c}; classes: {}", gen::CLASSES.join(","));
                    std::process::exit(2)
                }
            }
            need_docker();
            if let Some(s) = a.val("--repro") {
                let mut c = harness::Case::gen(
                    parse_num(&s),
                    a.num("--len", 24) as usize,
                    &a.list("--only"),
                );
                // --words w,w,..: replace the sequence by raw instruction words (pc-relative offsets as given)
                if let Some(ws) = a.val("--words") {
                    c.seq = ws
                        .split(',')
                        .map(|w| {
                            suite::raw(
                                u32::from_str_radix(w.trim_start_matches("0x"), 16)
                                    .expect("hex word"),
                            )
                        })
                        .collect()
                }
                let p = insn::repro_one(&c).unwrap_or_else(|e| die(&e));
                if !matches!(p.native, harness::RunState::Done(_)) {
                    println!("{}native produced no output", insn::report(&c, None, &p));
                    2
                } else {
                    let m = if insn::fails(&p) && !a.flag("--no-min") {
                        Some(insn::minimize(&c, &out.join("repro")).unwrap_or_else(|e| die(&e)))
                    } else {
                        None
                    };
                    println!(
                        "{}{}",
                        insn::report(&c, m.as_ref(), &p),
                        if insn::fails(&p) {
                            "FAIL"
                        } else {
                            "native and tiru agree"
                        }
                    );
                    i32::from(insn::fails(&p))
                }
            } else {
                let seed = a
                    .val("--seed")
                    .map(|s| parse_num(&s))
                    .unwrap_or_else(time_seed);
                let o = insn::Opts {
                    seed,
                    time: Duration::from_secs(a.num("--time", 60)),
                    rounds: a.num("--rounds", u64::MAX) as usize,
                    elfs: a.num("--elfs", 4) as usize,
                    cases: a.num("--cases", 64) as usize,
                    len: a.num("--len", 16) as usize,
                    only: a.list("--only"),
                    minimize: !a.flag("--no-min"),
                    out: out.join("insn"),
                };
                println!(
                    "instruction fuzzer: seed {seed:#x}, budget {} s",
                    o.time.as_secs()
                );
                let n = insn::fuzz(&o).unwrap_or_else(|e| die(&e));
                i32::from(n > 0)
            }
        }
        "cfg" => {
            need_docker();
            let o = cfg::Opts {
                seed: a
                    .val("--seed")
                    .map(|s| parse_num(&s))
                    .unwrap_or_else(time_seed),
                time: Duration::from_secs(a.num("--time", 60)),
                progs: a.num("--progs", 8) as usize,
                rounds: a.num("--rounds", u64::MAX) as usize,
                opts: {
                    let l = a.list("--opt");
                    if l.is_empty() {
                        default_levels()
                    } else {
                        l
                    }
                },
                out: out.join("cfg"),
                repro: a.val("--repro").map(|s| parse_num(&s)),
            };
            let n = cfg::fuzz(&o).unwrap_or_else(|e| die(&e));
            i32::from(n > 0)
        }
        "all" => {
            // both fuzzers, half the budget each
            need_docker();
            let t = a.num("--time", 600);
            let seed = a
                .val("--seed")
                .map(|s| parse_num(&s))
                .unwrap_or_else(time_seed);
            println!("instruction fuzzer: seed {seed:#x}, budget {} s", t / 2);
            let o = insn::Opts {
                seed,
                time: Duration::from_secs(t / 2),
                rounds: usize::MAX,
                elfs: 4,
                cases: 64,
                len: 16,
                only: Vec::new(),
                minimize: true,
                out: out.join("insn"),
            };
            let n1 = insn::fuzz(&o).unwrap_or_else(|e| die(&e));
            let o = cfg::Opts {
                seed,
                time: Duration::from_secs(t / 2),
                progs: 6,
                rounds: usize::MAX,
                opts: default_levels(),
                out: out.join("cfg"),
                repro: None,
            };
            let n2 = cfg::fuzz(&o).unwrap_or_else(|e| die(&e));
            println!("all: {n1} instruction-level and {n2} control-flow failures");
            i32::from(n1 + n2 > 0)
        }
        "selfcheck" => suite::selfcheck(a.num("--n", 4000) as usize, a.num("--seed", 1)),
        "suite-gen" => {
            let d = PathBuf::from(
                a.v.get(1)
                    .cloned()
                    .unwrap_or_else(|| die("suite-gen <dir>")),
            );
            suite::gen(&d);
            0
        }
        _ => {
            eprintln!("{}", USAGE);
            2
        }
    };
    std::process::exit(code)
}

const USAGE: &str =
    "usage: tiru-fuzz insn|cfg|all|selfcheck|suite-gen [options]  (see docs/testing.md)";
fn die(e: &str) -> ! {
    eprintln!("tiru-fuzz: {e}");
    std::process::exit(1)
}
fn time_seed() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
        & 0xFFFF_FFFF
}
fn need_docker() {
    if !exec::docker_ok() {
        die(&format!(
            "Docker with arm64 image {} is needed for native arm64 Linux reference runs",
            exec::IMAGE
        ))
    }
    if !exec::tiru_bin().exists() {
        die("build tiru first: cargo build --release")
    }
}
