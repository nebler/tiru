//! The command line: argument parsing and file access around `translate`.
use crate::error::Error;
use crate::{defaults, translate, Opts};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: tiru <elf> [-o out.wasm] [--map map.json] [--no-names] [--no-pic] [--cooperative] [--stats-only] [--syms] [--count-calls] [--fntrace]
       ablations: [--trust-abi] [--lazy-flush] [--eager-flush] [--dispatch] [--no-irr-fix] [--no-share-tables] [--no-fuse] [--no-tailcalls] [--no-summaries] [--no-reentry] [--reentry-period N] [--regmem]
       prints translation statistics as JSON on stdout (the host needs its entry and brk)";

#[derive(Debug)]
enum CliError {
    Usage(String),
    Io { action: &'static str, path: PathBuf, source: std::io::Error },
    Translate { path: PathBuf, source: Error },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(what) => write!(f, "{what}\n{USAGE}"),
            CliError::Io { action, path, source } => write!(f, "cannot {action} {}: {source}", path.display()),
            CliError::Translate { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

struct Args {
    elf: PathBuf,
    out: Option<PathBuf>,
    map: Option<PathBuf>,
    names: bool,
    no_pic: bool,
    opts: Opts,
}

/// None: help was asked for
fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Args>, CliError> {
    let usage = |what: String| CliError::Usage(what);
    let mut elf = None;
    let (mut out, mut map) = (None, None);
    let (mut names, mut no_pic) = (true, false);
    let mut opts = defaults();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = |what: &str| args.next().ok_or_else(|| usage(format!("{} needs {what}", arg.to_string_lossy())));
        match arg.to_str().unwrap_or_default() {
            "-h" | "--help" => return Ok(None),
            "-o" => out = Some(PathBuf::from(value("a file name")?)),
            "--map" => map = Some(PathBuf::from(value("a file name")?)),
            "--names" => names = true,
            "--no-names" => names = false,
            "--no-pic" => no_pic = true,
            "--cooperative" => opts.cooperative = true,
            "--dispatch" => opts.dispatch = true,
            "--trust-abi" => opts.trust = true,
            "--lazy-flush" => opts.lazy = true,
            "--eager-flush" => opts.eager_flush = true,
            "--no-irr-fix" => opts.no_irr_fix = true,
            "--no-share-tables" => opts.no_share_tables = true,
            "--no-fuse" => opts.fuse = false,
            "--no-tailcalls" => opts.tailcalls = false,
            "--no-reentry" => opts.reentry = false,
            "--no-summaries" => opts.summaries = false,
            "--reentry-period" => opts.reentry_period = period(&value("a number")?)?,
            "--regmem" => opts.regmem = true,
            "--syms" => opts.syms = true,
            "--fntrace" => opts.fntrace = true,
            "--count-calls" => opts.count_calls = true,
            "--stats-only" => opts.stats_only = true,
            flag if flag.starts_with('-') => return Err(usage(format!("unknown argument {flag}"))),
            _ if elf.is_none() => elf = Some(PathBuf::from(arg)),
            _ => return Err(usage(format!("unexpected argument {}", arg.to_string_lossy()))),
        }
    }
    let elf = elf.ok_or_else(|| usage("no ELF file given".into()))?;
    Ok(Some(Args { elf, out, map, names, no_pic, opts }))
}

fn period(value: &OsStr) -> Result<i32, CliError> {
    let n = value.to_str().and_then(|v| v.parse().ok()).filter(|&n| n >= 1);
    n.ok_or_else(|| CliError::Usage(format!("--reentry-period needs a number from 1 to {}, not {}", i32::MAX, value.to_string_lossy())))
}

fn translate_file(args: Args) -> Result<(), CliError> {
    let write = |path: &Path, bytes: &[u8]| {
        std::fs::write(path, bytes).map_err(|source| CliError::Io { action: "write", path: path.into(), source })
    };
    let bytes = std::fs::read(&args.elf).map_err(|source| CliError::Io { action: "read", path: args.elf.clone(), source })?;
    let stats_only = args.opts.stats_only;
    let file = args.elf.to_string_lossy();
    let out = translate(&bytes, args.opts, args.names, args.no_pic, args.map.is_some(), &file)
        .map_err(|source| CliError::Translate { path: args.elf.clone(), source })?;
    if let (Some(path), Some(map)) = (&args.map, &out.map) {
        write(path, map.as_bytes())?;
    }
    if let (Some(path), false) = (&args.out, stats_only) {
        write(path, &out.wasm)?;
    }
    std::io::stdout()
        .write_all(out.stats.as_bytes())
        .map_err(|source| CliError::Io { action: "write", path: "standard output".into(), source })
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
        let a = parse_strs(&["a.elf", "-o", "a.wasm", "--map", "a.json", "--cooperative", "--no-fuse", "--reentry-period", "7"]);
        let a = a.unwrap().unwrap();
        assert_eq!(a.elf, Path::new("a.elf"));
        assert_eq!(a.out.as_deref(), Some(Path::new("a.wasm")));
        assert_eq!(a.map.as_deref(), Some(Path::new("a.json")));
        assert!(a.opts.cooperative && !a.opts.fuse && a.opts.tailcalls && a.names && !a.no_pic);
        assert_eq!(a.opts.reentry_period, 7);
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
    fn help_wins_over_missing_arguments() {
        assert!(parse_strs(&["--help"]).unwrap().is_none());
        assert!(parse_strs(&["a.elf", "-h"]).unwrap().is_none());
    }
}
