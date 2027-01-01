//! Wasm function bodies: structured control flow around the lifted instructions, and the traffic between locals and the
//! register file.
use crate::abi::{registers, Abi, Signature};
use crate::cfg::Structure;
use crate::dataflow::{Calls, Flow, Summaries, Summary, TEMPS};
use crate::lift::{lift, Ctl, Em, FSrc, Glue, FLAGS, F_SYS, F_TRAP, G_PC, G_TPIDR};
use crate::map::FuncMap;
use crate::module::OwnGlobals;
use crate::reentry::Unit;
use crate::types::{Block, Callee, Edge, Index, IndexExt, TableSrc, Term};
use crate::wasm::{op, Code, Emit, I32, I64};
use crate::Prog;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::ops::AddAssign;

/// A jump table spanning more instruction slots than this is dispatched by a chain of compares instead of a br_table:
/// engines cap br_table at about 64k entries (V8: 65520), and such a table is sparse anyway (computed-goto labels or
/// shared tables spread over a huge function).
const BR_TABLE_MAX: usize = 16384;
/// how many locals get the smallest one-byte indices, by number of uses
const HOT_LOCALS: usize = 127;

/// what a label that branches can target stands for
#[derive(Clone, Copy, PartialEq, Debug)]
enum Lab {
    /// the start of the loop with this header block
    Loop(usize),
    /// this merge block
    Blk(usize),
    /// the start of the loop around a function in dispatch form
    Dispatch,
    /// not a branch target by itself
    Anon,
}

/// Pending work. Emission keeps its own stack, because the dominator tree of a big function is thousands of levels deep.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// a block and everything it dominates
    Tree(usize),
    /// the block, inside the labels of its merge children from this one on
    Within(usize, usize),
    /// control goes along this edge from a block
    Edge(usize, Edge),
    Else,
    /// close the innermost label
    End,
}

/// for the statistics
#[derive(Clone, Copy, Default)]
pub(crate) struct Counts {
    pub(crate) calls: u32,
    pub(crate) callregs: u32,
    pub(crate) flush_regs: u64,
    pub(crate) reload_regs: u64,
    pub(crate) max_table_slots: u32,
}

impl AddAssign for Counts {
    fn add_assign(&mut self, other: Counts) {
        self.calls += other.calls;
        self.callregs += other.callregs;
        self.flush_regs += other.flush_regs;
        self.reload_regs += other.reload_regs;
        self.max_table_slots = self.max_table_slots.max(other.max_table_slots);
    }
}

/// the body of a Wasm function
#[derive(Default)]
pub(crate) struct Body {
    pub(crate) code: Vec<u8>,
    pub(crate) map: Option<FuncMap>,
    pub(crate) counts: Counts,
}

/// everything that is known about a unit before its code is generated
pub(crate) struct UnitPlan<'a> {
    prog: &'a Prog<'a>,
    unit: &'a Unit,
    abi: &'a Abi,
    calls: Option<Calls<'a>>,
    pub(crate) flow: Flow,
    /// None if the function is irreducible
    pub(crate) structure: Option<Structure>,
    /// emit as a loop around a br_table over all blocks
    pub(crate) dispatch: bool,
    /// the loop header whose back-edges count down to a re-entry
    header: Option<usize>,
    /// table loads (address -> index register) that save their index for the dispatch
    indexed_loads: HashMap<u64, u8>,
    globals: OwnGlobals,
}

impl<'a> UnitPlan<'a> {
    pub(crate) fn new(
        prog: &'a Prog<'a>,
        unit: &'a Unit,
        abi: &'a Abi,
        summaries: Option<&'a Summaries>,
    ) -> UnitPlan<'a> {
        let f = &unit.f;
        let calls = summaries.map(|s| s.calls(prog, unit));
        let mut flow = Flow::analyze(prog, f, unit.header, calls, 0);
        if prog.cfg.eager_flush {
            flow.flush_everything(prog, f)
        }
        let structure = Structure::new(f);
        let dispatch = prog.cfg.dispatch || structure.is_none();
        let header = unit.header.filter(|_| !dispatch && !flow.flags_at_header);
        let indexed_loads = indexed_loads(prog, unit);
        let globals = OwnGlobals::new(prog.cfg.pic);
        UnitPlan { prog, unit, abi, calls, flow, structure, dispatch, header, indexed_loads, globals }
    }

    fn signature(&self) -> Signature {
        self.abi.of(self.unit.idx)
    }

    /// what a direct call or tail call may do
    fn callee(&self, callee: Callee) -> Summary {
        self.calls.map_or(Summary::ALL, |c| c.callee(self.prog, callee))
    }

    pub(crate) fn reads_temporaries(&self) -> bool {
        self.flow.entry_load & TEMPS != 0
    }

    pub(crate) fn describe(&self, out: &mut String) {
        let (debug, f) = (&self.prog.cfg.debug, &self.unit.f);
        if debug.irreducible && self.structure.is_none() {
            let _ = writeln!(out, "IRR {:x} blocks={}", f.entry, f.blocks.len());
        }
        if debug.irreducible && self.reads_temporaries() {
            let _ = writeln!(out, "TEMPIN {:x} {:x}", f.entry, self.flow.entry_load & TEMPS);
        }
        if let Some(h) = self.unit.header.filter(|_| debug.reentry) {
            let _ = writeln!(out, "REENTRY {:x} blocks={} hdr={:x}", f.entry, f.blocks.len(), f.blocks[h].start);
        }
    }

    /// Generation runs twice: the first pass counts accesses per local, the second numbers the locals so that the most
    /// used ones get one-byte indices and the declarations group by type.
    pub(crate) fn emit(&self) -> Body {
        let first = self.pass(None);
        let params = self.signature().params.count_ones() as usize;
        let numbering = number_locals(&first.em.ltypes, &first.em.lcount, params);
        let Emitter { em, counts, .. } = self.pass(Some(numbering));
        let mut code = declare_locals(&em, params);
        let header = code.0.len() as u32;
        let map = self.prog.cfg.map.then(|| {
            let is_loop = |k: usize| self.structure.as_ref().is_some_and(|s| s.is_loop[k]);
            FuncMap::new(self.prog, self.unit, &em, header, is_loop, self.dispatch)
        });
        code.ops(&em.c);
        Body { code: code.0, map, counts }
    }

    fn pass(&self, numbering: Option<Vec<u32>>) -> Emitter<'_> {
        let cfg = self.prog.cfg;
        let mut em = Em::new();
        em.fuse = cfg.fuse_flags;
        em.regmem = cfg.regmem;
        em.pic = cfg.pic;
        em.ld2_shuffle = cfg.ld2_shuffle;
        em.remap = numbering;
        let mut e = Emitter {
            plan: self,
            em,
            labels: Vec::new(),
            steps: Vec::new(),
            fuel: None,
            block: None,
            target: None,
            index: None,
            selectors: HashMap::new(),
            results: 0,
            counts: Counts::default(),
        };
        e.function();
        e
    }
}

/// the table loads of blocks that end in an indexed table or jump to an indexed shared one
fn indexed_loads(prog: &Prog, unit: &Unit) -> HashMap<u64, u8> {
    let blocks = &unit.f.blocks;
    let is_indexed = |b: &Block| matches!(b.term, Term::Table { index: Some(_), .. });
    let wants_index = |b: &&Block| match b.term {
        Term::TableJump(_, Edge::Blk(k)) => is_indexed(&blocks[k]),
        Term::TableJump(..) => true,
        _ => is_indexed(b),
    };
    let sites = blocks.iter().filter(wants_index).filter(|b| !b.is_synthetic());
    let loads = sites.filter_map(|b| {
        let index = prog.tables.sites.get(&b.last())?.index?;
        (b.start..b.end).contains(&index.load).then_some((index.load, index.reg))
    });
    loads.collect()
}

/// new index of each local. The first `params` stay where they are.
fn number_locals(types: &[u8], uses: &[u32], params: usize) -> Vec<u32> {
    let mut order: Vec<usize> = (0..types.len()).collect();
    let others = &mut order[params..];
    others.sort_by_key(|&i| (Reverse(uses[i]), i));
    let (hot, cold) = others.split_at_mut(others.len().min(HOT_LOCALS - params));
    hot.sort_by_key(|&i| (types[i], i));
    cold.sort_by_key(|&i| (types[i], i));
    let mut numbering = vec![0; types.len()];
    for (&i, new) in order.iter().zip(0..) {
        numbering[i] = new
    }
    numbering
}

/// the local declarations at the start of a function body: runs of one type. The first `params` locals are parameters.
fn declare_locals(em: &Em, params: usize) -> Code {
    let mut types: Vec<u8> = em.ltypes.clone();
    if let Some(numbering) = &em.remap {
        for (&new, &t) in numbering.iter().zip(&em.ltypes) {
            types[new as usize] = t
        }
    }
    let runs: Vec<&[u8]> = types[params..].chunk_by(|a, b| a == b).collect();
    let mut c = Code::default();
    c.u(runs.len() as u64);
    for run in runs {
        c.u(run.len() as u64);
        c.op(run[0])
    }
    c
}

/// one pass over a function
struct Emitter<'a> {
    plan: &'a UnitPlan<'a>,
    em: Em,
    /// the labels around the current position, innermost last
    labels: Vec<Lab>,
    steps: Vec<Step>,
    // locals, made at their first use
    /// back-edges left until the next re-entry
    fuel: Option<u32>,
    /// the next block, in dispatch form
    block: Option<u32>,
    /// the jump target and index that `Term::TableJump` passes to a shared dispatch block (or a block to itself)
    target: Option<u32>,
    index: Option<u32>,
    /// per `Term::Switch` block, the target that an `Edge::Via` selected
    selectors: HashMap<usize, u32>,
    /// result registers of the last call, whose values are only in their locals if it did not return normally
    results: u128,
    counts: Counts,
}

impl<'a> Emitter<'a> {
    fn function(&mut self) {
        let plan = self.plan;
        let (cfg, entry) = (plan.prog.cfg, plan.unit.f.entry);
        // the first locals are the parameters
        for r in registers(plan.signature().params) {
            self.em.local_of(r);
        }
        if plan.prog.seeds.continuations.contains(&entry) && !plan.unit.is_loop {
            self.drive_continuations(entry)
        }
        if cfg.fntrace {
            self.trace_entry(entry)
        }
        if cfg.count_calls {
            let calls = plan.globals.calls;
            self.em.gget(calls);
            self.em.i64c(1);
            self.em.op(op::I64_ADD);
            self.em.gset(calls)
        }
        self.move_regs(plan.flow.entry_load, Glue::EntryLoad);
        self.flush(plan.flow.entry_store);
        if plan.header.is_some() {
            let fuel = self.em.new_local(I32);
            self.em.i32c(cfg.reentry_period);
            self.em.lset(fuel);
            self.fuel = Some(fuel)
        }
        if plan.dispatch {
            self.dispatch_loop()
        } else {
            self.steps.push(Step::Tree(0));
            self.run_steps()
        }
        if plan.signature().results != 0 {
            // control never gets here, but the validator wants results
            self.em.unreachable()
        }
        self.em.end();
        debug_assert!(self.labels.is_empty() && self.steps.is_empty());
    }

    /// record (entry, x30) in a ring buffer at 0x1000..0x21000, with its cursor at 0xFF8
    fn trace_entry(&mut self, entry: u64) {
        let params = self.plan.signature().params;
        let e = &mut self.em;
        let cursor = e.new_local(I32);
        e.i32c(0xFF8);
        e.mem_aligned(op::I32_LOAD, 2);
        e.ltee(cursor);
        e.i32c(4);
        e.op(op::I32_SHL);
        e.i32c(0x1000);
        e.op(op::I32_ADD);
        e.addr64(entry as i64);
        e.mem_aligned(op::I64_STORE, 3);
        e.lget(cursor);
        e.i32c(4);
        e.op(op::I32_SHL);
        e.i32c(0x1008);
        e.op(op::I32_ADD);
        if (params >> 30) & 1 == 1 {
            e.rget(30)
        } else {
            e.sget(30)
        }
        e.mem_aligned(op::I64_STORE, 3);
        e.i32c(0xFF8);
        e.lget(cursor);
        e.i32c(1);
        e.op(op::I32_ADD);
        e.i32c(0x1FFF);
        e.op(op::I32_AND);
        e.mem_aligned(op::I32_STORE, 2);
    }

    // ---- structured form ----
    fn run_steps(&mut self) {
        while let Some(step) = self.steps.pop() {
            match step {
                Step::Tree(x) => {
                    if self.structure().is_loop[x] {
                        self.em.loop_();
                        self.labels.push(Lab::Loop(x));
                        self.poll();
                        self.steps.push(Step::End)
                    }
                    self.steps.push(Step::Within(x, 0))
                }
                Step::Within(x, i) => match self.structure().kids[x].get(i) {
                    Some(&y) => {
                        self.open(Lab::Blk(y));
                        self.steps.extend([Step::Tree(y), Step::End, Step::Within(x, i + 1)])
                    }
                    None => self.block(x),
                },
                Step::Edge(x, e) => self.edge(x, e),
                Step::Else => self.em.else_(),
                Step::End => self.close(),
            }
        }
    }
    fn structure(&self) -> &'a Structure {
        self.plan.structure.as_ref().expect("a function in structured form is reducible")
    }

    // ---- dispatch form: `loop { br_table over all blocks, by number }` ----
    fn dispatch_loop(&mut self) {
        let n = self.plan.unit.f.blocks.len();
        let next = self.em.new_local(I32);
        self.block = Some(next);
        self.em.loop_();
        self.labels.push(Lab::Dispatch);
        self.poll();
        for _ in 0..n {
            self.open(Lab::Anon)
        }
        self.em.lget(next);
        self.em.br_table(0..n as u32 - 1, n as u32 - 1);
        for k in 0..n {
            self.close();
            self.block(k);
            self.run_steps()
        }
        self.close()
    }
    /// in dispatch form, continue at block `k`
    fn go_to(&mut self, k: usize) {
        self.em.i32c(k as i32);
        self.em.lset(self.block.expect("dispatch form"));
        let depth = self.depth_of(Lab::Dispatch);
        self.em.br(depth)
    }

    // ---- labels ----
    fn open(&mut self, lab: Lab) {
        self.em.block();
        self.labels.push(lab)
    }
    fn close(&mut self) {
        self.em.end();
        self.labels.pop();
    }
    fn depth_of(&self, lab: Lab) -> u32 {
        let depth = self.labels.iter().rev().position(|&l| l == lab);
        depth.unwrap_or_else(|| panic!("no {lab:?} around this branch")) as u32
    }
    /// the label to branch to for control to go from block `x` to block `t` (None: `t` is emitted right there)
    fn label(&self, x: usize, t: usize) -> Option<u32> {
        if self.plan.dispatch {
            None
        } else if self.structure().is_back_edge(x, t) {
            Some(self.depth_of(Lab::Loop(t)))
        } else if self.structure().is_merge[t] {
            Some(self.depth_of(Lab::Blk(t)))
        } else {
            None
        }
    }

    // ---- registers ----
    fn flush(&mut self, set: u128) {
        self.move_regs(set, Glue::Flush);
        self.counts.flush_regs += u64::from(set.count_ones())
    }
    fn reload(&mut self, set: u128) {
        self.move_regs(set, Glue::Reload);
        self.counts.reload_regs += u64::from(set.count_ones())
    }
    /// copy registers from their locals to the register file, or back
    fn move_regs(&mut self, set: u128, kind: Glue) {
        let start = self.em.c.len();
        if kind == Glue::Flush {
            self.store(set)
        } else {
            for r in registers(set) {
                let l = self.em.local_of(r);
                self.em.sget(r as u32);
                self.em.lset(l)
            }
        }
        self.em.span(start, kind)
    }
    fn store(&mut self, set: u128) {
        for r in registers(set) {
            let l = self.em.local_of(r);
            self.em.sset_pre(r as u32);
            self.em.lget(l);
            self.em.sset_post(r as u32)
        }
    }
    /// the pc in the register file becomes link-time address `a`
    fn set_pc(&mut self, a: u64) {
        self.em.sset_pre(G_PC);
        self.em.addr64(a as i64);
        self.em.sset_post(G_PC)
    }
    fn set_pc_to_local(&mut self, l: u32) {
        self.em.sset_pre(G_PC);
        self.em.lget(l);
        self.em.sset_post(G_PC)
    }
    /// push registers, from their locals or (if not in `dirty`) from the register file
    fn push(&mut self, set: u128, dirty: u128) {
        for r in registers(set) {
            if (dirty >> r) & 1 == 1 {
                self.em.rget(r)
            } else {
                self.em.sget(r as u32)
            }
        }
    }
    /// call function `f`; `dirty` has the parameters that are in locals
    fn call(&mut self, f: u32, callee: Summary, dirty: u128) {
        self.push(callee.signature.params, dirty);
        self.em.call(f);
        self.take_results(callee)
    }
    /// The results are on the operand stack. Those that the callee does not write are of no use.
    fn take_results(&mut self, callee: Summary) {
        let written = callee.results_written();
        for r in registers(callee.signature.results).rev() {
            if (written >> r) & 1 == 1 {
                self.em.rset(r)
            } else {
                self.em.op(op::DROP)
            }
        }
        // (wherever the callee went: if it did not return here, `leave` needs them)
        self.results = written
    }
    /// Return although control does not go on in the caller: an unwinder, longjmp or `run` continues at the guest pc. The
    /// results of the last call and the register file say how. Some caller up the stack can be the one that the pc belongs
    /// to, and then it takes this function's results.
    fn leave(&mut self) {
        let results = self.plan.signature().results;
        self.store(self.results & !results);
        self.push(results, self.results);
        self.em.return_()
    }
    fn target_local(&mut self) -> u32 {
        *self.target.get_or_insert_with(|| self.em.new_local(I64))
    }
    fn index_local(&mut self) -> u32 {
        *self.index.get_or_insert_with(|| self.em.new_local(I64))
    }
    fn selector(&mut self, switch: usize) -> u32 {
        *self.selectors.entry(switch).or_insert_with(|| self.em.new_local(I32))
    }

    // ---- control flow glue ----
    /// A longjmp or unwinder BR enters the ordinary indirect table, bypassing `check_return`. Drive continuations at this
    /// SP from one frame. A second entry returns a tagged PC through the usual mismatch path, unwinding even if the
    /// landing pad immediately follows the call. A64 PCs are word aligned.
    fn drive_continuations(&mut self, entry: u64) {
        let OwnGlobals { active_sp, active_thread, .. } = self.plan.globals;
        let origin = self.plan.prog.table_origin();
        let e = &mut self.em;
        let saved = e.new_local(I64);
        let tls = e.new_local(I64);
        e.sget(G_PC);
        e.i64c(1);
        e.op(op::I64_AND);
        e.op(op::I64_EQZ);
        // untagged: this is the first entry
        e.if_();
        e.gget(active_sp);
        e.lset(saved);
        e.gget(active_thread);
        e.lset(tls);
        e.sset_pre(G_PC);
        e.addr64(entry as i64 | 1);
        e.sset_post(G_PC);
        e.block();
        e.loop_();
        // On a downward-growing stack, unwind younger drivers before resuming. Otherwise a recursive caller can consume a
        // return to the same PC in an older activation. Zero means no driver. A nested clone runs with its own TLS and an
        // unrelated stack.
        e.lget(saved);
        e.i64c(1);
        e.op(op::I64_SUB);
        e.sget(31);
        e.op(op::I64_LT_U);
        e.lget(tls);
        e.gget(G_TPIDR);
        e.op(op::I64_EQ);
        e.op(op::I32_AND);
        e.br_if(1);
        e.sget(31);
        e.gset(active_sp);
        e.gget(G_TPIDR);
        e.gset(active_thread);
        e.sget(G_PC);
        e.i64c(origin as i64);
        e.op(op::I64_SUB);
        e.i64c(2);
        e.op(op::I64_SHR_U);
        e.op(op::I32_WRAP_I64);
        e.call_indirect();
        e.sget(G_PC);
        e.op(op::I32_WRAP_I64);
        e.i32c(1);
        e.op(op::I32_AND);
        e.br_if(0);
        e.end();
        e.end();
        e.lget(saved);
        e.gset(active_sp);
        e.lget(tls);
        e.gset(active_thread);
        e.return_();
        e.end();
        self.set_pc(entry)
    }

    /// After a call: if an unwinder returned to the landing pad of the call that ends at `ret`, continue there. (Some
    /// restore the context with RET instead of BR. This consumes that return at the protected call, including a pad at
    /// `ret` itself.)
    fn catch_unwinder(&mut self, ret: u64) {
        let prog = self.plan.prog;
        let Some(&pad) = prog.seeds.pads.get(&ret) else { return };
        let Some(&f) = prog.index.get(&pad) else { return };
        let f = self.plan.abi.plain_index(f);
        let e = &mut self.em;
        e.sget(G_PC);
        e.addr64(pad as i64);
        e.op(op::I64_EQ);
        e.if_();
        let results = std::mem::take(&mut self.results);
        self.store(results);
        self.em.call(f);
        self.leave();
        self.em.end();
        self.results = results
    }

    /// After a call: if the callee did not return to `ret` (a longjmp unwinds), return too. At a call the x30 local still
    /// holds the return address (base + ret in PIC mode), which is shorter to compare against than the constant.
    fn check_return(&mut self, ret: u64, x30_is_ret: bool) {
        let x30 = self.em.local_of(30);
        let e = &mut self.em;
        e.sget(G_PC);
        if x30_is_ret {
            e.lget(x30)
        } else {
            e.addr64(ret as i64)
        }
        e.op(op::I64_NE);
        e.if_();
        self.leave();
        self.em.end()
    }

    /// the indirect-call table slot of the guest address in local `l`
    fn table_index(&mut self, l: u32) {
        let origin = self.plan.prog.table_origin();
        let e = &mut self.em;
        e.lget(l);
        e.i64c(origin as i64);
        e.op(op::I64_SUB);
        e.i64c(2);
        e.op(op::I64_SHR_U);
        e.op(op::I32_WRAP_I64)
    }

    /// A worker pool can spin on ordinary shared loads, without a syscall. In cooperative mode poll the host periodically
    /// on a hot back edge. Wasm locals survive JSPI suspension. No guest register is changed.
    fn poll(&mut self) {
        if !self.plan.prog.cfg.cooperative {
            return;
        }
        let e = &mut self.em;
        let ticks = e.new_local(I32);
        e.lget(ticks);
        e.i32c(1);
        e.op(op::I32_ADD);
        e.ltee(ticks);
        e.i32c(4095);
        e.op(op::I32_AND);
        e.op(op::I32_EQZ);
        e.if_();
        e.i64c(-1);
        e.call(F_TRAP);
        e.end()
    }

    // ---- blocks ----
    fn block(&mut self, x: usize) {
        self.body(x);
        self.terminator(x)
    }

    fn body(&mut self, x: usize) {
        let UnitPlan { prog, flow, .. } = self.plan;
        let b = &self.plan.unit.f.blocks[x];
        self.em.fsrc = FSrc::None;
        for a in b.body() {
            let inf = prog.text.info(a);
            self.em.mark(a);
            self.em.begin_insn();
            if inf.defs & FLAGS != 0 {
                (self.em.mat, self.em.future_conds) = self.flag_uses(x, a)
            }
            if let Some(&r) = self.plan.indexed_loads.get(&a) {
                let l = self.em.local_of(r.into());
                let index = self.index_local();
                self.em.lget(l);
                self.em.lset(index)
            }
            match inf.ctl {
                Ctl::Call(t) => {
                    self.counts.calls += 1;
                    self.em.addr64((a + 4) as i64);
                    self.em.rset(30);
                    self.flush(flow.flush[&a]);
                    match prog.index.get(&t) {
                        Some(&f) => self.call(f, self.plan.callee(Callee::Guest(t)), flow.passed[&a]),
                        None => {
                            self.em.addr64(t as i64);
                            self.em.call(F_TRAP)
                        }
                    }
                    self.after_call(b, a, true)
                }
                Ctl::CallReg(r) => {
                    self.counts.callregs += 1;
                    let t = self.em.tmp(I64);
                    let l = self.em.local_of(r.into());
                    self.em.lget(l);
                    self.em.lset(t);
                    self.em.addr64((a + 4) as i64);
                    self.em.rset(30);
                    self.flush(flow.flush[&a]);
                    self.table_index(t);
                    self.em.call_indirect();
                    self.after_call(b, a, true)
                }
                Ctl::Svc => {
                    self.flush(flow.flush[&a]);
                    self.set_pc(a + 4);
                    self.em.sset_pre(0);
                    for r in [8, 0, 1, 2, 3, 4, 5] {
                        let l = self.em.local_of(r);
                        self.em.lget(l)
                    }
                    self.em.call(F_SYS);
                    self.em.sset_post(0);
                    self.after_call(b, a, false)
                }
                _ => {
                    if prog.cfg.coverage.contains(&inf.word) {
                        self.em.addr64((a | (1 << 62)) as i64);
                        self.em.call(F_TRAP)
                    }
                    lift(&inf.insn, &mut self.em)
                }
            }
        }
    }
    /// after the call or system call at `a` in `b`
    fn after_call(&mut self, b: &Block, a: u64, x30_is_ret: bool) {
        let start = self.em.c.len();
        self.catch_unwinder(a + 4);
        let ends = a == b.last() && matches!(b.term, Term::Halt);
        if !(ends && self.landing_pad_follows(b)) {
            self.check_return(a + 4, x30_is_ret)
        }
        self.em.span(start, Glue::ReturnCheck);
        if !ends {
            self.reload(self.plan.flow.reload[&a]);
            self.results = 0
        }
        self.em.fsrc = FSrc::None
    }

    /// for the instruction at `a` in block `x`, which sets the flags: whether they must be materialised, and which
    /// conditions are tested before the next setter
    fn flag_uses(&self, x: usize, a: u64) -> (bool, u16) {
        let UnitPlan { prog, flow, .. } = self.plan;
        let mut materialise = false;
        let mut conditions = 0;
        for next in (a + 4..self.plan.unit.f.blocks[x].end).step_by(4) {
            let i = prog.text.info(next);
            if !i.ok {
                break;
            }
            materialise |= i.raw_flags;
            conditions |= i.cond_uses;
            if matches!(i.ctl, Ctl::Call(_) | Ctl::CallReg(_) | Ctl::Svc) {
                return (materialise || flow.flush[&next] & FLAGS != 0, conditions);
            }
            if i.defs & FLAGS != 0 {
                return (materialise, conditions);
            }
        }
        (materialise || flow.live_out[x] & FLAGS != 0, conditions)
    }

    // ---- terminators ----
    fn terminator(&mut self, x: usize) {
        let b = &self.plan.unit.f.blocks[x];
        if b.has_term_insn {
            self.em.mark(b.last())
        }
        self.flush(self.plan.flow.end_flush[x]);
        match &b.term {
            &Term::Jump(e) => self.edge(x, e),
            &Term::Cond(taken, not_taken) => {
                self.em.begin_insn();
                lift(&self.plan.prog.text.info(b.last()).insn, &mut self.em);
                self.cond(x, taken, not_taken)
            }
            &Term::Resume(e) => {
                let (target, index) = e.block().map_or((false, false), |k| self.dispatch_state(k));
                if target {
                    let l = self.target_local();
                    self.em.gget(self.plan.globals.target);
                    self.em.lset(l)
                }
                if index {
                    let l = self.index_local();
                    self.em.gget(self.plan.globals.index);
                    self.em.lset(l)
                }
                self.edge(x, e)
            }
            &Term::Ret(r) => {
                let own = self.plan.calls.map_or(Summary::ALL, |c| c.own());
                self.flush(self.plan.flow.term_flush[x] & own.stores_at_return());
                let l = self.em.local_of(r.into());
                self.set_pc_to_local(l);
                self.push(self.plan.signature().results, self.plan.flow.dirty_at_end(x));
                self.em.return_()
            }
            &Term::IndTail(r) => {
                let l = self.em.local_of(r.into());
                self.indirect_tail(x, l)
            }
            &Term::TableJump(r, e) => {
                let l = self.em.local_of(r.into());
                let target = self.target_local();
                self.em.lget(l);
                self.em.lset(target);
                self.edge(x, e)
            }
            Term::Table { src, slots, index } => {
                let l = match *src {
                    TableSrc::Reg(r) => self.em.local_of(r.into()),
                    TableSrc::Shared => self.target_local(),
                };
                let offset = self.em.tmp(I64);
                match index.as_ref().filter(|i| !self.plan.dispatch && i.slots.len() <= BR_TABLE_MAX) {
                    Some(index) => self.table_by_index(x, l, slots, index),
                    None if self.plan.dispatch => self.table_in_dispatch_form(l, offset, slots),
                    None => {
                        self.open(Lab::Anon);
                        let label = |k| self.label(x, k).expect("a table target is a merge block or a loop");
                        let depths = slots.iter().map(|(&a, &k)| (a, label(k))).collect();
                        self.table_by_address(l, offset, &depths, 0);
                        self.close()
                    }
                }
                self.indirect_tail(x, l)
            }
            Term::Trap => self.trap(b.last()),
            // after a call that should not return; `body` left out the return check if a landing pad follows it
            Term::Halt if self.landing_pad_follows(b) => {
                self.leave();
                self.results = 0
            }
            Term::Halt => {
                self.results = 0;
                self.trap(b.last())
            }
            Term::Switch(targets) => self.switch(x, targets),
        }
    }

    /// Whether a landing pad follows the call that ends `b`, a `Term::Halt` block (`throw;` is often the last call before
    /// one). Then the guest pc after the call can be its return address without the call having returned: an unwinder that
    /// restores the context with RET goes to that pad for an older activation of the function, which may be recursive.
    /// This activation has to return, too. (A pad of this very call was already caught by `catch_unwinder`.)
    fn landing_pad_follows(&self, b: &Block) -> bool {
        self.plan.prog.seeds.landing_pads.contains(&b.end)
    }
    /// stop the program with an error at the instruction at `a`
    fn trap(&mut self, a: u64) {
        self.em.addr64(a as i64);
        self.em.call(F_TRAP);
        self.em.unreachable()
    }

    /// control goes along `e` from block `x`; nothing may be emitted after it before its steps have run
    fn edge(&mut self, x: usize, e: Edge) {
        match e {
            Edge::Tail(callee) => self.tail_call(x, callee),
            Edge::Via(..) => {
                self.select(e);
                self.jump(x, e)
            }
            Edge::Blk(_) => self.jump(x, e),
        }
    }
    fn jump(&mut self, x: usize, e: Edge) {
        let Some(t) = e.block() else { return };
        if self.plan.dispatch {
            self.go_to(t)
        } else if !self.branch(x, t) {
            self.steps.push(Step::Tree(t))
        }
    }
    /// branch from block `x` to block `t`, if that has a label
    fn branch(&mut self, x: usize, t: usize) -> bool {
        let Some(depth) = self.label(x, t) else { return false };
        if self.is_reentry(x, t) {
            self.count_down(x, t)
        }
        self.em.br(depth);
        true
    }
    /// tell the `Term::Switch` block that `e` goes to where to continue
    fn select(&mut self, e: Edge) {
        if let Edge::Via(switch, i) = e {
            let l = self.selector(switch);
            self.em.i32c(i as i32);
            self.em.lset(l)
        }
    }

    /// branch on the condition on the operand stack
    fn cond(&mut self, x: usize, taken: Edge, not_taken: Edge) {
        // the label of an edge that is a plain branch
        let label = |e: Edge| e.block().and_then(|t| self.label(x, t));
        let reenters = |e: Edge| matches!(e, Edge::Blk(t) if self.is_reentry(x, t));
        let plain = !reenters(taken) && !reenters(not_taken);
        let (first, second) = (label(taken).filter(|_| plain), label(not_taken).filter(|_| plain));
        if let Some(depth) = first {
            self.select(taken);
            self.em.br_if(depth);
            self.edge(x, not_taken)
        } else if let Some(depth) = second {
            self.em.op(op::I32_EQZ);
            self.select(not_taken);
            self.em.br_if(depth);
            self.edge(x, taken)
        } else {
            self.em.if_();
            self.labels.push(Lab::Anon);
            self.steps.extend([Step::End, Step::Edge(x, not_taken), Step::Else, Step::Edge(x, taken)])
        }
    }

    fn switch(&mut self, x: usize, targets: &[usize]) {
        let l = self.selector(x);
        let last = targets.len() - 1;
        if self.plan.dispatch {
            // whole-function dispatch form (repair gave up): route through the block-index local
            for _ in targets {
                self.open(Lab::Anon)
            }
            self.em.lget(l);
            self.em.br_table(0..targets.len() as u32, last as u32);
            for &t in targets {
                self.close();
                self.go_to(t)
            }
            return;
        }
        let label = |&t: &usize| self.label(x, t).expect("a switch target is a merge block or a loop");
        let depths: Vec<u32> = targets.iter().map(label).collect();
        self.em.lget(l);
        self.em.br_table(depths[..last].iter().copied(), depths[last])
    }

    // ---- jump tables: afterwards control continues in the code that follows, unless a target matched ----
    /// The index predicts a branch, but only the guest address authorizes it. Give each distinct destination a label and
    /// check it before branching.
    fn table_by_index(&mut self, x: usize, target: u32, slots: &BTreeMap<u64, usize>, index: &Index) {
        let n = index.slots.len();
        let m = slots.len();
        self.counts.max_table_slots = self.counts.max_table_slots.max(n as u32);
        let position: HashMap<usize, usize> = slots.values().enumerate().map(|(i, &k)| (k, i)).collect();
        for _ in 0..=m {
            self.open(Lab::Anon)
        }
        let l = self.index_local();
        let e = &mut self.em;
        e.lget(l);
        e.op(op::I32_WRAP_I64);
        if matches!(index.ext, IndexExt::U64 | IndexExt::I64) {
            e.i32c(n as i32);
            e.lget(l);
            e.i64c(n as i64);
            e.op(op::I64_LT_U);
            e.select()
        }
        let depth = |k: &Option<usize>| k.and_then(|k| position.get(&k).copied()).unwrap_or(m) as u32;
        e.br_table(index.slots.iter().map(depth), m as u32);
        for (i, (&a, &k)) in slots.iter().enumerate() {
            self.close();
            self.compare(target, a, op::I64_NE);
            self.em.br_if((m - i - 1) as u32);
            let has_label = self.branch(x, k);
            debug_assert!(has_label, "a table target is a merge block or a loop");
        }
        self.close();
        // mutable tables and alternate bases can send us to another local label
        for (&a, &k) in slots {
            let depth = self.label(x, k).expect("a table target is a merge block or a loop");
            self.compare(target, a, op::I64_EQ);
            self.em.br_if(depth)
        }
    }
    fn compare(&mut self, target: u32, a: u64, opcode: u8) {
        self.em.lget(target);
        self.em.addr64(a as i64);
        self.em.op(opcode)
    }

    fn table_in_dispatch_form(&mut self, target: u32, offset: u32, slots: &BTreeMap<u64, usize>) {
        let mut seen = HashSet::new();
        let distinct: Vec<usize> = slots.values().copied().filter(|&k| seen.insert(k)).collect();
        for _ in 0..=distinct.len() {
            self.open(Lab::Anon)
        }
        let position: HashMap<usize, u32> = distinct.iter().copied().zip(0..).collect();
        let depths = slots.iter().map(|(&a, k)| (a, position[k])).collect();
        let default = distinct.len() as u32;
        if !self.table_by_address(target, offset, &depths, default) {
            self.em.br(default)
        }
        for k in distinct {
            self.close();
            self.go_to(k)
        }
        self.close()
    }

    /// Branch to the label for the guest address in local `target`. `depths`: by address; `default`: the label for all
    /// others. Returns false if control continues after this code for them instead.
    fn table_by_address(&mut self, target: u32, offset: u32, depths: &BTreeMap<u64, u32>, default: u32) -> bool {
        let (Some((&lo, _)), Some((&hi, _))) = (depths.first_key_value(), depths.last_key_value()) else {
            return false;
        };
        let n = ((hi - lo) / 4 + 1) as usize;
        self.counts.max_table_slots = self.counts.max_table_slots.max(n as u32);
        if n > BR_TABLE_MAX {
            for (&a, &depth) in depths {
                self.compare(target, a, op::I64_EQ);
                self.em.br_if(depth)
            }
            return false;
        }
        let e = &mut self.em;
        e.lget(target);
        e.addr64(lo as i64);
        e.op(op::I64_SUB);
        e.ltee(offset);
        e.i64c(2);
        e.op(op::I64_SHR_U);
        e.op(op::I32_WRAP_I64);
        e.i32c(n as i32);
        e.lget(offset);
        e.i64c(4 * n as i64);
        e.op(op::I64_LT_U);
        e.select();
        e.br_table((0..n).map(|i| depths.get(&(lo + 4 * i as u64)).copied().unwrap_or(default)), default);
        true
    }

    // ---- leaving the function ----
    fn tail_call(&mut self, x: usize, callee: Callee) {
        let UnitPlan { prog, unit, globals, calls, .. } = self.plan;
        let summary = self.plan.callee(callee);
        let own = calls.map_or(Summary::ALL, |c| c.own());
        let results = self.plan.signature().results;
        self.flush(self.plan.flow.term_flush[x] & own.stores_at_tail_call(summary));
        let f = match callee {
            Callee::Guest(t) => match prog.index.get(&t) {
                Some(&f) => f,
                None => {
                    self.set_pc(t);
                    return self.leave();
                }
            },
            Callee::LoopFn => {
                if matches!(unit.f.blocks[x].term, Term::TableJump(..)) {
                    self.pass_dispatch_state(true, self.index.is_some())
                }
                unit.loop_fn.expect("a function that enters a loop function has one")
            }
        };
        self.push(summary.signature.params, self.plan.flow.dirty_at_end(x));
        if prog.cfg.tailcalls {
            return self.em.return_call(f);
        }
        if callee == Callee::LoopFn {
            // A loop body sets this private flag only immediately before returning to us. Nested drivers consume their own
            // requests and always leave it clear.
            let e = &mut self.em;
            e.loop_();
            e.i32c(0);
            e.gset(globals.again);
            e.call(f);
            self.take_results(summary);
            self.em.gget(globals.again);
            self.em.br_if(0);
            self.em.end();
            self.results = 0;
            // (both functions have the same results)
            self.push(results, summary.results_written());
            return self.em.return_();
        }
        self.em.call(f);
        self.em.return_()
    }

    /// leave to the guest address in local `target`
    fn indirect_tail(&mut self, x: usize, target: u32) {
        self.flush(self.plan.flow.term_flush[x]);
        self.set_pc_to_local(target);
        self.table_index(target);
        // (a function with results gets here only when a fallback is emitted that never runs: `abi::leaves_indirectly`)
        if self.plan.prog.cfg.tailcalls && self.plan.signature().results == 0 {
            self.em.return_call_indirect()
        } else {
            self.em.call_indirect();
            self.leave()
        }
    }

    // ---- loop functions ----
    fn is_reentry(&self, x: usize, t: usize) -> bool {
        self.plan.header == Some(t) && self.structure().is_back_edge(x, t)
    }
    /// On a back-edge to the header: every `Config::reentry_period` times, store the dirty registers (and the dispatch
    /// target), and re-enter this function (V8 runs the newest code it has for it).
    fn count_down(&mut self, x: usize, header: usize) {
        let UnitPlan { prog, unit, flow, globals, .. } = self.plan;
        let fuel = self.fuel.expect("a loop function counts its back-edges");
        let e = &mut self.em;
        e.lget(fuel);
        e.i32c(1);
        e.op(op::I32_SUB);
        e.ltee(fuel);
        e.op(op::I32_EQZ);
        e.if_();
        self.flush(flow.reentry_flush[x]);
        let (target, index) = self.dispatch_state(header);
        self.pass_dispatch_state(target, index);
        if prog.cfg.tailcalls {
            self.em.return_call(unit.idx)
        } else {
            self.em.i32c(1);
            self.em.gset(globals.again);
            self.leave()
        }
        self.em.end()
    }
    /// what a jump to block `k` carries besides registers: the jump target and, for an indexed shared dispatch, the index
    fn dispatch_state(&self, k: usize) -> (bool, bool) {
        match &self.plan.unit.f.blocks[k].term {
            Term::Table { src: TableSrc::Shared, index, .. } => (true, index.is_some()),
            _ => (false, false),
        }
    }
    fn pass_dispatch_state(&mut self, target: bool, index: bool) {
        if target {
            let l = self.target_local();
            self.em.lget(l);
            self.em.gset(self.plan.globals.target)
        }
        if index {
            let l = self.index_local();
            self.em.lget(l);
            self.em.gset(self.plan.globals.index)
        }
    }
}

/// The `() -> ()` function for function `f`: its parameters come from the register file, and its results go there.
pub(crate) fn thunk(prog: &Prog, signature: Signature, f: u32) -> Vec<u8> {
    let mut e = Em::new();
    e.regmem = prog.cfg.regmem;
    for r in registers(signature.params) {
        e.sget(r as u32)
    }
    if signature.results == 0 && prog.cfg.tailcalls {
        e.return_call(f)
    } else {
        e.call(f)
    }
    for r in registers(signature.results).rev() {
        e.rset(r)
    }
    for r in registers(signature.results) {
        e.sset_pre(r as u32);
        e.rget(r);
        e.sset_post(r as u32)
    }
    e.end();
    let mut code = declare_locals(&e, 0);
    code.ops(&e.c);
    code.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::lift::G_BASE;
    use crate::reentry;
    use crate::testutil::{asm::*, unwind_tables, with_prog, TestElf, DATA, TEXT};

    /// the code of the function at instruction `k`
    fn body(elf: &TestElf, cfg: &Config, k: u64) -> Vec<u8> {
        let cfg = Config { pic: false, ..cfg.clone() };
        body_as_given(elf, &cfg, k)
    }
    fn body_as_given(elf: &TestElf, cfg: &Config, k: u64) -> Vec<u8> {
        with_prog(&elf.build(), cfg, |prog, funcs| {
            let (units, _) = reentry::plan(prog, funcs, 5);
            let unit = units.iter().find(|u| u.f.entry == TEXT + 4 * k).unwrap();
            UnitPlan::new(prog, unit, &Abi::plain(&units), None).emit().code
        })
    }
    fn code(emit: impl FnOnce(&mut Code)) -> Vec<u8> {
        let mut c = Code::default();
        emit(&mut c);
        c.0
    }
    fn contains(code: &[u8], part: &[u8]) -> bool {
        code.windows(part.len()).any(|w| w == part)
    }
    fn trap_at(a: u64) -> Vec<u8> {
        code(|c| {
            c.i64c(a as i64);
            c.call(F_TRAP);
            c.unreachable()
        })
    }

    #[test]
    fn a_call_that_does_not_return_traps_with_its_address() {
        // the callee is `b .`; the word after the call is not code
        let elf = TestElf::new(&[bl(2), 0, b(0)]);
        assert!(contains(&body(&elf, &Config::default(), 0), &trap_at(TEXT)));
    }

    /// also if another function starts right after the call
    #[test]
    fn a_call_before_an_unrelated_function_traps_if_it_returns() {
        let elf = TestElf::new(&[bl(1), b(0)]);
        with_prog(&elf.build(), &Config::default(), |prog, _| assert!(prog.index.contains_key(&(TEXT + 4))));
        assert!(contains(&body(&elf, &Config::default(), 0), &trap_at(TEXT)));
    }

    /// An unwinder can go to the pad for an older activation of the function while this one is at the call, so this one
    /// returns whatever the pc is.
    #[test]
    fn a_call_before_a_landing_pad_returns() {
        // f(n): if n == 0, throw (1); otherwise call (3), which the pad (2) protects
        let code_words = [cbz(0, 3), bl(4), RET, bl(3), RET, b(0), RET];
        let lsda = [0xFF, 0xFF, 0x01, 4, 12, 4, 8, 0];
        let unwind = unwind_tables(&[(TEXT, TEXT + 20, Some(DATA))]);
        let elf = TestElf::new(&code_words).data(&lsda).unwind(unwind);
        with_prog(&elf.build(), &Config::default(), |prog, _| {
            assert_eq!(prog.seeds.landing_pads, [TEXT + 8].into());
            assert_eq!(prog.seeds.pads, [(TEXT + 16, TEXT + 8)].into());
        });
        for eager_flush in [false, true] {
            let body = body(&elf, &Config { eager_flush, ..Config::default() }, 0);
            assert!(!contains(&body, &trap_at(TEXT + 4)));
            // the call to the function at 5, and nothing but the return after it
            let throw = with_prog(&elf.build(), &Config::default(), |prog, _| prog.index[&(TEXT + 20)]);
            let call = code(|c| {
                c.call(throw);
                c.return_()
            });
            assert!(contains(&body, &call));
        }
    }

    /// The callee returns to another address. That may be one in a caller further up, which looks for x0 in the register
    /// file: this function has no results to pass it on with.
    #[test]
    fn leaving_stores_the_results_of_the_last_call() {
        let code_words = [movz(0, 1), bl(4), mov(19, 0), movz(0, 2), RET, add_imm(0, 0, 1), add_imm(30, 30, 4), RET];
        with_prog(&TestElf::new(&code_words).build(), &Config { pic: false, ..Config::default() }, |prog, funcs| {
            let (units, _) = reentry::plan(prog, funcs, 5);
            let abi = Abi::new(prog, &units);
            let summaries = Summaries::new(prog, &units, &abi);
            let at = |k: u64| units.iter().find(|u| u.f.entry == TEXT + 4 * k).unwrap();
            assert_eq!((abi.of(at(0).idx).results, abi.of(at(5).idx).results), (0, 1));
            let caller = UnitPlan::new(prog, at(0), &abi, Some(&summaries)).emit().code;
            let store_x0_and_return = |local| {
                let mut em = Em::new();
                em.sset_pre(0);
                em.lget(local);
                em.sset_post(0);
                em.return_();
                em.c
            };
            assert!((0..8).any(|l| contains(&caller, &store_x0_and_return(l))));
        })
    }

    #[test]
    fn instrumentation_reports_run_time_addresses() {
        let cfg = Config { fntrace: true, coverage: [movz(0, 1)].into(), ..Config::default() };
        let elf = TestElf::new(&[movz(0, 1), RET]).shared_object();
        let relocated = |a: u64| {
            code(|c| {
                c.i64c(a as i64);
                c.gget(G_BASE);
                c.op(op::I64_ADD)
            })
        };
        let pic = body_as_given(&elf, &cfg, 0);
        assert!(contains(&pic, &[relocated(TEXT), vec![op::I64_STORE]].concat()), "--fntrace");
        assert!(contains(&pic, &relocated(TEXT | (1 << 62))), "--coverage");
        let fixed = body(&elf, &cfg, 0);
        assert!(!contains(&fixed, &relocated(TEXT)) && !contains(&fixed, &relocated(TEXT | (1 << 62))));
    }

    /// every block is nested in the one before it
    #[test]
    fn deep_nesting_needs_no_deep_stack() {
        let skips = |n: usize| TestElf::new(&[vec![cbz(0, 2); n], vec![RET, RET]].concat());
        let elf = skips(3000);
        let small = std::thread::Builder::new().stack_size(256 << 10);
        let nested = small.spawn(move || body(&elf, &Config::default(), 0)).unwrap().join().unwrap();
        assert!(nested.len() > 3000);
        let dispatch = Config { dispatch: true, ..Config::default() };
        assert!(body(&skips(100), &dispatch, 0).len() > 100);
    }

    #[test]
    fn hot_locals_come_first_and_types_are_grouped() {
        assert_eq!(number_locals(&[I64, I32, I64, I32], &[1, 9, 5, 0], 0), [0, 2, 1, 3]);
        let types: Vec<u8> = (0..130).map(|k| if k % 2 == 0 { I64 } else { I32 }).collect();
        let uses: Vec<u32> = (0..130).collect();
        let numbers = number_locals(&types, &uses, 0);
        assert!(numbers[..3].iter().all(|&n| n >= 127), "the least used ones");
        assert!(numbers[3..].iter().all(|&n| n < 127));
    }
}
