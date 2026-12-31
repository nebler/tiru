//! What the translator prints about a file. The host needs some of it to run the program.
use crate::emit::{Body, Counts, UnitPlan};
use crate::json;
use crate::lift::Ctl;
use crate::module::TBASE;
use crate::reentry::PlanStats;
use crate::types::{Func, Term};
use crate::Prog;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::time::Duration;

/// the reachable code
#[derive(Default)]
pub(crate) struct CodeStats {
    funcs: usize,
    blocks: usize,
    max_blocks: usize,
    insns: u64,
    unsupported: BTreeMap<u32, u32>,
    br_total: u32,
    br_table: u32,
    br_plt: u32,
    br_tail: u32,
    br_unresolved_table: u32,
    tables_bounded: u32,
    tables_hoisted: u32,
    tables_absolute: u32,
    blr_total: u32,
    funcs_with_br: u32,
    funcs_with_table: u32,
    funcs_with_blr: u32,
    /// addresses of `br` instructions that are neither jump tables nor PLT stubs
    pub(crate) unknown_branches: Vec<u64>,
}

impl CodeStats {
    pub(crate) fn new(prog: &Prog, funcs: &[Func]) -> CodeStats {
        let mut s = CodeStats { funcs: funcs.len(), ..CodeStats::default() };
        for f in funcs {
            s.blocks += f.blocks.len();
            s.max_blocks = s.max_blocks.max(f.blocks.len());
            let is_plt = prog.seeds.plt.contains(&f.entry);
            let (mut has_br, mut has_table, mut has_blr) = (false, false, false);
            for b in &f.blocks {
                for i in b.insns().map(|a| prog.text.info(a)) {
                    s.insns += 1;
                    if !i.ok {
                        *s.unsupported.entry(i.word).or_insert(0) += 1
                    } else if matches!(i.ctl, Ctl::CallReg(_)) {
                        s.blr_total += 1;
                        has_blr = true
                    }
                }
                match &b.term {
                    Term::Table { .. } => {
                        let t = &prog.tables.sites[&b.last()];
                        s.br_total += 1;
                        s.br_table += 1;
                        s.tables_bounded += u32::from(t.bounded);
                        s.tables_hoisted += u32::from(t.hoisted);
                        s.tables_absolute += u32::from(t.absolute);
                        (has_br, has_table) = (true, true)
                    }
                    Term::IndTail(_) => {
                        s.br_total += 1;
                        s.br_unresolved_table += u32::from(prog.tables.unresolved.contains(&b.last()));
                        has_br = !is_plt;
                        if is_plt {
                            s.br_plt += 1
                        } else {
                            s.br_tail += 1;
                            s.unknown_branches.push(b.last())
                        }
                    }
                    _ => {}
                }
            }
            s.funcs_with_br += u32::from(has_br);
            s.funcs_with_table += u32::from(has_table);
            s.funcs_with_blr += u32::from(has_blr)
        }
        s
    }

    /// the most frequent unsupported instruction words, for `Debug::unsupported`
    pub(crate) fn describe_unsupported(&self) -> String {
        let mut words: Vec<_> = self.unsupported.iter().collect();
        words.sort_by_key(|&(_, &count)| std::cmp::Reverse(count));
        let lines = words.iter().take(400).map(|(word, count)| format!("BAD {word:08x} x{count}"));
        lines.collect::<Vec<_>>().join("\n") + "\n"
    }
}

/// the generated code
#[derive(Default)]
pub(crate) struct EmitStats {
    irreducible: u32,
    dispatch: u32,
    /// functions that read registers they did not set and that no caller passes
    temp_livein: u32,
    temp_livein_true_entries: u32,
    code_bytes: usize,
    max_body: usize,
    counts: Counts,
}

impl EmitStats {
    pub(crate) fn add_plan(&mut self, plan: &UnitPlan, is_true_entry: bool) {
        self.irreducible += u32::from(plan.structure.is_none());
        self.dispatch += u32::from(plan.dispatch);
        if plan.reads_temporaries() {
            self.temp_livein += 1;
            self.temp_livein_true_entries += u32::from(is_true_entry)
        }
    }
    pub(crate) fn add_body(&mut self, body: &Body) {
        self.code_bytes += body.code.len();
        self.max_body = self.max_body.max(body.code.len());
        self.counts += body.counts
    }
}

pub(crate) struct Discovered {
    pub(crate) rounds: u32,
    pub(crate) noreturn: u32,
    pub(crate) noreturn_rounds: u32,
}

#[derive(Default)]
pub(crate) struct Times {
    pub(crate) analysis: Duration,
    pub(crate) emit: Duration,
    pub(crate) total: Duration,
}

pub(crate) struct Stats {
    pub(crate) discovered: Discovered,
    pub(crate) code: CodeStats,
    pub(crate) plan: PlanStats,
    pub(crate) emit: EmitStats,
    pub(crate) wasm_bytes: usize,
    pub(crate) times: Times,
}

impl Stats {
    pub(crate) fn json(&self, prog: &Prog) -> String {
        let (cfg, elf, text, seeds, tables) = (prog.cfg, &prog.text.elf, &prog.text, &prog.seeds, &prog.tables);
        let Stats { discovered, code, plan, emit, wasm_bytes, times } = self;
        let counts = &emit.counts;
        let ms = |t: Duration| format!("{:.1}", t.as_secs_f64() * 1e3);
        let mut rows =
            vec![vec![("pic", cfg.pic.to_string()), ("tbase", TBASE.to_string()), ("interp", elf.interp.to_string())]];
        if cfg.cooperative {
            rows.push(vec![("cooperative", "true".into())])
        }
        rows.extend([
            vec![
                ("regmem", cfg.regmem.to_string()),
                ("file", json::string(&cfg.file)),
                ("etype", elf.etype.to_string()),
                ("text_lo", text.lo.to_string()),
                ("text_hi", text.hi.to_string()),
                ("entry", elf.entry.to_string()),
                ("brk", elf.brk().to_string()),
                ("phoff", elf.phoff.to_string()),
                ("phnum", elf.phnum.to_string()),
                ("phent", elf.phent.to_string()),
            ],
            vec![
                ("text_words", text.words.to_string()),
                ("undecodable_words_linear", text.bad_words.values().sum::<u32>().to_string()),
                ("reachable_insns", code.insns.to_string()),
                ("reachable_unsupported", code.unsupported.values().sum::<u32>().to_string()),
                ("reachable_unsupported_distinct", code.unsupported.len().to_string()),
            ],
            vec![
                ("funcs", code.funcs.to_string()),
                ("blocks", code.blocks.to_string()),
                ("max_blocks_in_func", code.max_blocks.to_string()),
                ("discovery_rounds", discovered.rounds.to_string()),
                ("seeds_code_taken", seeds.counts.code_taken.to_string()),
                ("seeds_data_taken", seeds.counts.data_taken.to_string()),
                ("direct_call_targets", text.calls.len().to_string()),
            ],
            vec![
                ("br_total", code.br_total.to_string()),
                ("br_jump_table", code.br_table.to_string()),
                ("tables_labelset", tables.labelset_sites.to_string()),
                ("fdes", elf.fdes.len().to_string()),
                ("fde_unreferenced", seeds.counts.fde_unreferenced.to_string()),
                ("landing_pads", seeds.counts.landing_pads.to_string()),
                ("halt_after_calls", seeds.halt_after.len().to_string()),
                ("br_plt", code.br_plt.to_string()),
                ("noreturn_funcs", discovered.noreturn.to_string()),
                ("br_tail_or_unknown", code.br_tail.to_string()),
                ("br_tablelike_unresolved", code.br_unresolved_table.to_string()),
                ("tables_bounded", code.tables_bounded.to_string()),
                ("tables_hoisted_base", code.tables_hoisted.to_string()),
                ("tables_absolute", code.tables_absolute.to_string()),
                ("funcs_with_br", code.funcs_with_br.to_string()),
                ("funcs_with_table", code.funcs_with_table.to_string()),
                ("blr_total", code.blr_total.to_string()),
                ("funcs_with_blr", code.funcs_with_blr.to_string()),
            ],
            vec![
                ("irreducible_funcs", (emit.irreducible + plan.repaired).to_string()),
                ("irreducible_repaired", plan.repaired.to_string()),
                ("irr_dispatch_blocks", plan.dispatch_blocks.to_string()),
                ("dispatch_funcs", emit.dispatch.to_string()),
                ("calls", counts.calls.to_string()),
                ("callregs", counts.callregs.to_string()),
                ("flush_regs", counts.flush_regs.to_string()),
                ("reload_regs", counts.reload_regs.to_string()),
                ("temp_livein_funcs", emit.temp_livein.to_string()),
                ("temp_livein_true_entries", emit.temp_livein_true_entries.to_string()),
                ("plt_stubs", seeds.plt.len().to_string()),
                ("noret_rounds", discovered.noreturn_rounds.to_string()),
                ("shared_table_funcs", plan.shared_tables.to_string()),
                ("reentry_funcs", plan.reentry.to_string()),
                ("max_table_slots", counts.max_table_slots.to_string()),
                ("max_body_bytes", emit.max_body.to_string()),
            ],
            vec![
                ("wasm_bytes", wasm_bytes.to_string()),
                ("code_bytes", emit.code_bytes.to_string()),
                ("text_bytes", (text.hi - text.lo).to_string()),
                ("ms_analysis", ms(times.analysis)),
                ("ms_emit", ms(times.emit)),
                ("ms_total", ms(times.total)),
            ],
        ]);
        let row = |members: &Vec<(&str, String)>| {
            let members: Vec<String> = members.iter().map(|(name, value)| format!("\"{name}\": {value}")).collect();
            format!("  {}", members.join(", "))
        };
        let rows: Vec<String> = rows.iter().map(row).collect();
        let mut out = String::new();
        let _ = writeln!(out, "{{\n{}\n}}", rows.join(",\n"));
        out
    }
}
