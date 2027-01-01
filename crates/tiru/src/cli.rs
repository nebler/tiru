//! The command line: argument parsing and file access around `translate`.
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tiru::{translate, Config, Debug, Error};

const USAGE: &str = "usage: tiru <elf> [-o out.wasm] [--map map.json] [--no-names] [--no-pic] [--cooperative] [--stats-only] [--syms] [--count-calls] [--fntrace]
       ablations: [--trust-abi] [--lazy-flush] [--eager-flush] [--dispatch] [--no-irr-fix] [--no-share-tables] [--no-fuse] [--no-tailcalls] [--no-summaries] [--no-call-abi] [--no-reentry] [--reentry-period N] [--regmem] [--no-fde] [--no-noreturn] [--no-ld2-shuffle]
       debugging: [--coverage FILE] (hex instruction words to report to the host when they run)
                  [--debug LIST] (to stderr, comma-separated: tables, blocks=ENTRY, branches, unsupported, irreducible, reentry, summaries, functions)
       prints translation statistics as JSON on stdout (the host needs its entry and brk)";

#[derive(Debug)]
enum CliError {
    Usage(String),
    /// a file with invalid contents
    Contents {
        path: PathBuf,
        what: String,
    },
    Io {
        action: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    Translate {
        path: PathBuf,
        source: Error,
    },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(what) => write!(f, "{what}\n{USAGE}"),
            CliError::Contents { path, what } => write!(f, "{}: {what}", path.display()),
            CliError::Io { action, path, source } => write!(f, "cannot {action} {}: {source}", path.display()),
            CliError::Translate { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

struct Args {
    elf: PathBuf,
    out: Option<PathBuf>,
    map: Option<PathBuf>,
    /// `Config::coverage` comes from this file
    coverage: Option<PathBuf>,
    cfg: Config,
}

/// None: help was asked for
fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Args>, CliError> {
    let usage = |what: String| CliError::Usage(what);
    let mut elf = None;
    let (mut out, mut map) = (None, None);
    let mut coverage = None;
    let mut cfg = Config::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value =
            |what: &str| args.next().ok_or_else(|| usage(format!("{} needs {what}", arg.to_string_lossy())));
        match arg.to_str().unwrap_or_default() {
            "-h" | "--help" => return Ok(None),
            "-o" => out = Some(PathBuf::from(value("a file name")?)),
            "--map" => map = Some(PathBuf::from(value("a file name")?)),
            "--names" => cfg.names = true,
            "--no-names" => cfg.names = false,
            "--no-pic" => cfg.pic = false,
            "--cooperative" => cfg.cooperative = true,
            "--dispatch" => cfg.dispatch = true,
            "--trust-abi" => cfg.trust_abi = true,
            "--lazy-flush" => cfg.lazy_flush = true,
            "--eager-flush" => cfg.eager_flush = true,
            "--no-irr-fix" => cfg.repair_irreducible = false,
            "--no-share-tables" => cfg.share_tables = false,
            "--no-fuse" => cfg.fuse_flags = false,
            "--no-tailcalls" => cfg.tailcalls = false,
            "--no-reentry" => cfg.reentry = false,
            "--no-summaries" => cfg.summaries = false,
            "--no-call-abi" => cfg.call_abi = false,
            "--reentry-period" => cfg.reentry_period = period(&value("a number")?)?,
            "--regmem" => cfg.regmem = true,
            "--syms" => cfg.syms = true,
            "--fntrace" => cfg.fntrace = true,
            "--count-calls" => cfg.count_calls = true,
            "--stats-only" => cfg.stats_only = true,
            "--no-fde" => cfg.fdes = false,
            "--no-noreturn" => cfg.noreturn = false,
            "--no-ld2-shuffle" => cfg.ld2_shuffle = false,
            "--coverage" => coverage = Some(PathBuf::from(value("a file name")?)),
            "--debug" => cfg.debug = debug(&value("a list")?.to_string_lossy())?,
            flag if flag.starts_with('-') => return Err(usage(format!("unknown argument {flag}"))),
            _ if elf.is_none() => elf = Some(PathBuf::from(arg)),
            _ => return Err(usage(format!("unexpected argument {}", arg.to_string_lossy()))),
        }
    }
    let elf = elf.ok_or_else(|| usage("no ELF file given".into()))?;
    cfg.file = elf.to_string_lossy().into_owned();
    cfg.map = map.is_some();
    Ok(Some(Args { elf, out, map, coverage, cfg }))
}

fn period(value: &OsStr) -> Result<i32, CliError> {
    let n = value.to_str().and_then(|v| v.parse().ok()).filter(|&n| n >= 1);
    n.ok_or_else(|| {
        CliError::Usage(format!(
            "--reentry-period needs a number from 1 to {}, not {}",
            i32::MAX,
            value.to_string_lossy()
        ))
    })
}

fn debug(list: &str) -> Result<Debug, CliError> {
    let mut debug = Debug::default();
    for item in list.split(',') {
        match item {
            "tables" => debug.tables = true,
            "branches" => debug.branches = true,
            "unsupported" => debug.unsupported = true,
            "irreducible" => debug.irreducible = true,
            "reentry" => debug.reentry = true,
            "summaries" => debug.summaries = true,
            "functions" => debug.functions = true,
            _ => {
                let entry = item.strip_prefix("blocks=").map(|a| {
                    let digits = a.strip_prefix("0x").or_else(|| a.strip_prefix("0X")).unwrap_or(a);
                    u64::from_str_radix(digits, 16)
                });
                let entry = entry.and_then(Result::ok);
                let unknown = || CliError::Usage(format!("--debug does not know {item}"));
                debug.blocks = Some(entry.ok_or_else(unknown)?)
            }
        }
    }
    Ok(debug)
}

/// hex instruction words, one per line
fn coverage_words(path: &Path) -> Result<BTreeSet<u32>, CliError> {
    let read = std::fs::read_to_string(path);
    let text = read.map_err(|source| CliError::Io { action: "read", path: path.into(), source })?;
    let word = |w: &str| {
        let invalid = |_| CliError::Contents { path: path.into(), what: format!("{w} is not a hex word") };
        u32::from_str_radix(w, 16).map_err(invalid)
    };
    text.split_whitespace().map(word).collect()
}

/// time since the first call
fn clock() -> Duration {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed()
}

fn translate_file(args: Args) -> Result<(), CliError> {
    let Args { elf, out: wasm_path, map: map_path, coverage, mut cfg } = args;
    let write = |path: &Path, bytes: &[u8]| {
        std::fs::write(path, bytes).map_err(|source| CliError::Io { action: "write", path: path.into(), source })
    };
    // the coverage list can also come from the environment (host/node.ts)
    let from_env = || std::env::var_os("TIRU_COV").filter(|path| !path.is_empty()).map(PathBuf::from);
    if let Some(path) = coverage.or_else(from_env) {
        cfg.coverage = coverage_words(&path)?
    }
    cfg.clock = clock;
    let bytes = std::fs::read(&elf).map_err(|source| CliError::Io { action: "read", path: elf.clone(), source })?;
    let out = translate(&bytes, &cfg).map_err(|source| CliError::Translate { path: elf, source })?;
    eprint!("{}", out.debug);
    if let (Some(path), Some(map)) = (&map_path, &out.map) {
        write(path, map.as_bytes())?;
    }
    if let (Some(path), false) = (&wasm_path, cfg.stats_only) {
        write(path, &out.wasm)?;
    }
    std::io::stdout().write_all(out.stats.as_bytes()).map_err(|source| CliError::Io {
        action: "write",
        path: "standard output".into(),
        source,
    })
}

pub(crate) fn main(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let result = match parse(args) {
        Ok(Some(args)) => translate_file(args),
        Ok(None) => {
            println!("{USAGE}");
            Ok(())
        }
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tiru: {e}");
            ExitCode::from(if matches!(e, CliError::Usage(_)) { 2 } else { 1 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_strs(args: &[&str]) -> Result<Option<Args>, CliError> {
        parse(args.iter().map(OsString::from))
    }
    fn usage_error(args: &[&str]) -> String {
        match parse_strs(args) {
            Err(CliError::Usage(what)) => what,
            _ => panic!("{args:?} was accepted"),
        }
    }

    #[test]
    fn flags_reach_the_options() {
        let a = parse_strs(&[
            "a.elf",
            "-o",
            "a.wasm",
            "--map",
            "a.json",
            "--cooperative",
            "--no-fuse",
            "--reentry-period",
            "7",
        ]);
        let a = a.unwrap().unwrap();
        assert_eq!(a.elf, Path::new("a.elf"));
        assert_eq!(a.out.as_deref(), Some(Path::new("a.wasm")));
        assert_eq!(a.map.as_deref(), Some(Path::new("a.json")));
        assert!(a.cfg.cooperative && !a.cfg.fuse_flags && a.cfg.tailcalls && a.cfg.names && a.cfg.pic && a.cfg.map);
        assert_eq!(a.cfg.reentry_period, 7);
    }

    #[test]
    fn bad_command_lines_are_usage_errors() {
        assert_eq!(usage_error(&[]), "no ELF file given");
        assert_eq!(usage_error(&["a.elf", "-o"]), "-o needs a file name");
        assert_eq!(usage_error(&["a.elf", "--map"]), "--map needs a file name");
        assert_eq!(usage_error(&["a.elf", "--reentry-period"]), "--reentry-period needs a number");
        assert_eq!(usage_error(&["a.elf", "--bogus"]), "unknown argument --bogus");
        assert_eq!(usage_error(&["a.elf", "b.elf"]), "unexpected argument b.elf");
        for n in ["abc", "0", "-1", "2147483648", ""] {
            assert!(usage_error(&["a.elf", "--reentry-period", n]).contains("from 1 to 2147483647"), "{n:?}");
        }
    }

    #[test]
    fn debug_lists() {
        let a = parse_strs(&["a.elf", "--debug", "tables,blocks=0x4010,reentry"]).unwrap().unwrap();
        assert!(a.cfg.debug.tables && a.cfg.debug.reentry && !a.cfg.debug.branches);
        assert_eq!(a.cfg.debug.blocks, Some(0x4010));
        let blocks = |arg| parse_strs(&["a.elf", "--debug", arg]).map(|a| a.unwrap().cfg.debug.blocks);
        assert_eq!(blocks("blocks=0X4010").unwrap(), Some(0x4010));
        assert_eq!(blocks("blocks=4010").unwrap(), Some(0x4010));
        assert!(blocks("blocks=0x0x4010").is_err());
        assert_eq!(usage_error(&["a.elf", "--debug", "tables,blcoks=1"]), "--debug does not know blcoks=1");
    }

    #[test]
    fn a_bad_coverage_file_is_not_a_usage_error() {
        let path = std::env::temp_dir().join(format!("tiru-coverage-{}", std::process::id()));
        std::fs::write(&path, "d65f03c0\nxyz\n").unwrap();
        let error = coverage_words(&path).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(&error, CliError::Contents { what, .. } if what == "xyz is not a hex word"), "{error}");
    }

    #[test]
    fn help_wins_over_missing_arguments() {
        assert!(parse_strs(&["--help"]).unwrap().is_none());
        assert!(parse_strs(&["a.elf", "-h"]).unwrap().is_none());
    }
}
