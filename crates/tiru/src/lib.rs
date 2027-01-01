//! tiru: ahead-of-time arm64 Linux ELF -> WebAssembly translator.
//!
//! `translate` is a pure function: no file, environment or clock access. Its phases, in order:
//!
//! - `elf` (with `reader`, `eh_frame`) parses the file: segments, relocations, symbols, unwind tables.
//! - `scan` decodes every instruction word (`arch`), and collects the entry points (`Seeds`).
//! - `tables` resolves jump tables.
//! - `discover` finds the functions and their basic blocks (`types`).
//! - `cfg` and `reentry` restructure each function into one or two units that Wasm can express.
//! - `abi` decides which registers direct calls pass as Wasm parameters and results.
//! - `dataflow` decides where registers move between locals and the register file.
//! - `emit` generates the function bodies, with `lift` and `lanes` for the decoded instructions.
//! - `module` puts the Wasm module together (`wasm` has the encoding); `map` and `stats` describe the result.
#![warn(unreachable_pub)]
// see clippy.toml
#![deny(clippy::disallowed_methods, clippy::disallowed_macros)]
mod abi;
mod arch;
mod cfg;
mod config;
mod dataflow;
mod discover;
mod eh_frame;
mod elf;
mod emit;
mod error;
mod json;
mod lanes;
mod lift;
mod map;
mod module;
mod reader;
mod reentry;
mod scan;
mod stats;
mod tables;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;
mod types;
mod wasm;

pub use config::{Config, Debug, REENTRY_PERIOD};
pub use error::Error;

use abi::Abi;
use dataflow::{FlagFlow, Summaries};
use discover::{discover, Discovery};
use elf::Elf;
use emit::{Body, UnitPlan};
use reentry::Unit;
use scan::{Seeds, Text};
use stats::{CodeStats, EmitStats, Stats, Times};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use tables::Tables;
use types::Func;

/// the results of a translation
#[derive(Debug)]
pub struct Artifacts {
    /// the module (only a header, with `Config::stats_only`)
    pub wasm: Vec<u8>,
    /// the address map as JSON, if `Config::map` is set
    pub map: Option<String>,
    /// facts about the file and the translation, as JSON
    pub stats: String,
    /// what `Config::debug` asked for, as text
    pub debug: String,
}

/// everything known about the whole program, for the phases that work on one function at a time
pub(crate) struct Prog<'a> {
    pub(crate) cfg: &'a Config,
    pub(crate) text: Text<'a>,
    pub(crate) tables: Tables,
    pub(crate) seeds: Seeds,
    pub(crate) flags: FlagFlow,
    /// Wasm function index by guest entry address
    pub(crate) index: HashMap<u64, u32>,
}

impl Prog<'_> {
    /// guest address that slot 0 of the indirect-call table stands for
    pub(crate) fn table_origin(&self) -> u64 {
        if self.cfg.pic {
            module::TBASE
        } else {
            self.text.lo
        }
    }
    pub(crate) fn name_of(&self, unit: &Unit) -> String {
        let entry = unit.f.entry;
        let symbol = self.text.elf.symnames.get(&entry);
        let name = symbol.map_or_else(|| format!("sub_{entry:x}"), |name| name.to_string());
        if unit.is_loop {
            name + ".loop"
        } else {
            name
        }
    }
}

/// Translate an arm64 Linux ELF file. The output depends on nothing but the arguments (except for the times in the
/// statistics, if `Config::clock` is set).
pub fn translate(elf_bytes: &[u8], cfg: &Config) -> Result<Artifacts, Error> {
    let started = (cfg.clock)();
    let elapsed = || (cfg.clock)().saturating_sub(started);
    let elf = Elf::parse(elf_bytes)?;
    let cfg = &Config { pic: cfg.pic && elf.is_relocatable(), ..cfg.clone() };
    let mut debug = String::new();

    let (mut prog, funcs, discovery) = analyze(elf, cfg)?;
    let code = CodeStats::new(&prog, &funcs);
    describe_funcs(&prog, &funcs, &code, &mut debug);
    let analysis_done = elapsed();

    let (units, plan) = reentry::plan(&prog, funcs, module::FIRST_FUNC);
    let summarize = cfg.summaries && !cfg.eager_flush;
    let abi = if cfg.call_abi && summarize { Abi::new(&prog, &units) } else { Abi::plain(&units) };
    let summaries = summarize.then(|| Summaries::new(&prog, &units, &abi));
    if let Some(s) = summaries.as_ref().filter(|_| cfg.debug.summaries) {
        debug += &s.describe()
    }
    let mut emit = EmitStats::default();
    let mut bodies: Vec<Body> = Vec::with_capacity(units.len());
    for unit in &units {
        let plan = UnitPlan::new(&prog, unit, &abi, summaries.as_ref());
        emit.add_plan(&plan, !unit.is_loop && prog.seeds.true_entries.contains(&unit.f.entry));
        plan.describe(&mut debug);
        if !cfg.stats_only {
            let body = plan.emit();
            emit.add_body(&body);
            bodies.push(body)
        }
    }
    // the largest table, and no longer needed
    prog.text.infos = Vec::new();
    let emit_done = elapsed();

    let (wasm, map) = if cfg.stats_only {
        (wasm::Module::new().finish(), None)
    } else {
        let (wasm, offsets) = module::build(&prog, &units, &abi, &bodies);
        (wasm, cfg.map.then(|| map::render(&prog, &units, &bodies, &offsets)))
    };
    let times = Times { analysis: analysis_done, emit: emit_done.saturating_sub(analysis_done), total: elapsed() };
    let stats = Stats { discovery, code, plan, emit, wasm_bytes: wasm.len(), times }.json(&prog);
    Ok(Artifacts { wasm, map, stats, debug })
}

/// find the functions of a program, and what holds for all of them
fn analyze<'a>(elf: Elf<'a>, cfg: &'a Config) -> Result<(Prog<'a>, Vec<Func>, Discovery), Error> {
    let text = Text::scan(elf)?;
    let data_pointers = text.data_pointers();
    let tables = Tables::resolve(&text, &data_pointers, cfg);
    let seeds = Seeds::collect(&text, &tables, &data_pointers, cfg);
    let (funcs, discovery) = discover(&text, &tables, &seeds, cfg);
    let mut taken: HashSet<u64> = seeds.taken.clone();
    taken.extend(tables.sites.values().flat_map(|t| &t.targets));
    let flags = FlagFlow::analyze(&funcs, &taken, |a| text.info(a));
    let index = funcs.iter().zip(module::FIRST_FUNC..).map(|(f, i)| (f.entry, i)).collect();
    Ok((Prog { cfg, text, tables, seeds, flags, index }, funcs, discovery))
}

fn describe_funcs(prog: &Prog, funcs: &[Func], code: &CodeStats, out: &mut String) {
    let debug = &prog.cfg.debug;
    if debug.tables {
        prog.tables.describe(out)
    }
    if debug.unsupported {
        *out += &code.describe_unsupported()
    }
    if debug.branches {
        for a in &code.unknown_branches {
            let _ = writeln!(out, "BRU {a:x}");
        }
    }
    for f in funcs {
        if debug.functions {
            let _ = writeln!(out, "FUNC {} {:x} {}", prog.index[&f.entry], f.entry, f.blocks.len());
        }
        if debug.blocks == Some(f.entry) {
            for (k, b) in f.blocks.iter().enumerate() {
                let _ = writeln!(out, "BLK {k} {:x}..{:x} {:?} succs {:?}", b.start, b.end, b.term, b.succs);
            }
        }
    }
}
