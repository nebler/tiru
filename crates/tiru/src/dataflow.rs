//! Which registers must move between Wasm locals and the register file, and where.
//!
//! Inside a function, guest registers live in Wasm locals. At calls, returns and system calls, the callee or the host
//! sees them in globals (the register file). Register sets are bit masks, numbered as in `lift`.
use crate::abi::{is_entered_by_address, Abi, Signature};
use crate::lift::{Ctl, FLAGS, NREG, R_VHI, R_VLO};
use crate::reentry::Unit;
use crate::scan::Info;
use crate::types::{Callee, Edge, Func, TableSrc, Term};
use crate::Prog;
use std::collections::{HashMap, HashSet};

const X30: u128 = 1 << 30;
/// x0-x5 and x8
const SVC_ARGS: u128 = 0x13F;
const ALLREGS: u128 = ((1u128 << NREG) - 1) & !FLAGS;
/// caller-saved temporaries that the standard ABI never passes between functions: x9-x17, v16-v31 (both halves)
pub(crate) const TEMPS: u128 = (0x1FF << 9) | (0xFFFF << (R_VLO + 16)) | (0xFFFF << (R_VHI + 16));
/// registers a callee may legitimately change for its caller: x0-x8, x16, x17, v0-v7
const RET_REGS: u128 = 0x1FF | (3 << 16) | (0xFF << R_VLO) | (0xFF << R_VHI);

/// LLVM's machine outliner can pass NZCV in either direction across a BL. This is the demand for flags on the original
/// CFG, before loop splitting (which itself needs to know whether flags are live).
#[derive(Default)]
pub(crate) struct FlagFlow {
    /// flags that a function reads before it sets them, and flags that its callers read after it returns
    pub(crate) inputs: HashMap<u64, u128>,
    pub(crate) outputs: HashMap<u64, u128>,
    /// `inputs` of any function called indirectly
    pub(crate) indirect: u128,
}

impl FlagFlow {
    pub(crate) fn input(&self, t: u64) -> u128 {
        self.inputs.get(&t).copied().unwrap_or(0)
    }

    /// `taken`: the functions that indirect calls can reach
    pub(crate) fn analyze<'a>(funcs: &[Func], taken: &HashSet<u64>, info: impl Fn(u64) -> &'a Info) -> Self {
        // One node per function's return value, then one per block entry. The last two nodes join the inputs and
        // outputs of possible indirect targets. Edges point from a use back to its source. A setter cuts the chain,
        // even if it also reads flags (CCMP).
        let mut count = funcs.len();
        let mut nodes = HashMap::new();
        for (k, f) in funcs.iter().enumerate() {
            nodes.insert(f.entry, (count, k));
            count += f.blocks.len();
        }
        let indirect = (count, count + 1);
        let mut deps = vec![Vec::new(); count + 2];
        let mut live = vec![0u128; count + 2];
        for f in funcs {
            let (base, ret) = nodes[&f.entry];
            if taken.contains(&f.entry) {
                deps[base].push(indirect.0);
                deps[indirect.1].push(ret);
            }
            for (bi, b) in f.blocks.iter().enumerate() {
                let mut src = Some(base + bi);
                for a in b.insns() {
                    let i = info(a);
                    if let Some(s) = src {
                        live[s] |= i.uses & FLAGS
                    }
                    if i.defs & FLAGS != 0 {
                        src = None
                    }
                    let (entry, output) = match i.ctl {
                        Ctl::Call(t) => nodes.get(&t).copied().unwrap_or(indirect),
                        Ctl::CallReg(_) => indirect,
                        _ => continue,
                    };
                    deps[entry].extend(src);
                    src = Some(output);
                }
                for &j in &b.succs {
                    deps[base + j].extend(src)
                }
                // A tail call consumes the current flags and returns directly to our caller. Propagate return demand
                // even when the tail caller has set flags itself.
                let mut tail = |(entry, output): (usize, usize)| {
                    deps[entry].extend(src);
                    deps[ret].push(output);
                };
                match &b.term {
                    Term::Ret(_) => deps[ret].extend(src),
                    Term::IndTail(_) | Term::Table { .. } => tail(indirect),
                    term => {
                        let targets = term.edges().filter_map(Edge::tail_address);
                        targets.filter_map(|t| nodes.get(&t).copied()).for_each(tail)
                    }
                }
            }
        }
        let mut work: Vec<_> = (0..live.len()).filter(|&i| live[i] != 0).collect();
        while let Some(i) = work.pop() {
            for &j in &deps[i] {
                if live[i] & !live[j] != 0 {
                    live[j] |= live[i];
                    work.push(j)
                }
            }
        }
        let mut flow = Self { indirect: live[indirect.0], ..Self::default() };
        for (t, (entry, ret)) in nodes {
            if live[entry] != 0 {
                flow.inputs.insert(t, live[entry]);
            }
            if live[ret] != 0 {
                flow.outputs.insert(t, live[ret]);
            }
        }
        flow
    }
}

/// What a call to a function may do to the register globals. At a direct call the caller stores only dirty registers
/// the callee reads, reloads only registers it writes, and keeps the rest in locals across the call.
///
/// The registers of the signature take another way. Parameters are dirty when the function starts: only the local has the
/// value, until the function stores it. It has to store one before it returns only if it is in `writes`; otherwise the
/// caller goes on with its own local. Results are dirty after the call in the same way, if they are in `writes`; the
/// others are of no interest to the caller.
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Summary {
    /// registers whose values at the call it may observe (its live-ins, transitively through the functions it calls and
    /// tail-calls)
    reads: u128,
    /// registers it may store (its definitions, transitively)
    writes: u128,
    pub(crate) signature: Signature,
}

impl Summary {
    /// anything that can reach an indirect branch, a system call or an unknown target
    pub(crate) const ALL: Summary = Summary { reads: ALLREGS, writes: ALLREGS, signature: Signature::PLAIN };

    /// the registers that a caller has to store if they are dirty (the flags have rules of their own)
    fn globals_read(self) -> u128 {
        self.reads & !self.signature.params
    }
    /// the results that replace the caller's registers
    pub(crate) fn results_written(self) -> u128 {
        self.signature.results & self.writes
    }
    /// what is dirty after a call, if `dirty` was before it
    fn dirty_after(self, dirty: u128) -> u128 {
        dirty & !self.globals_read() & !self.writes | self.results_written()
    }
    /// the dirty registers that this function has to store when it returns
    pub(crate) fn stores_at_return(self) -> u128 {
        FLAGS | self.writes & !self.signature.results
    }
    /// the dirty registers that this function has to store before it tail-calls `callee`, which stores the parameters that
    /// it writes itself
    pub(crate) fn stores_at_tail_call(self, callee: Summary) -> u128 {
        FLAGS | callee.globals_read() | self.writes & !(callee.signature.params & callee.writes)
    }
}

/// the summaries of all units, by Wasm function index
pub(crate) struct Summaries {
    /// index of the first unit
    first: u32,
    of: Vec<Summary>,
}

/// the summaries, as the function that they are used for needs them
#[derive(Clone, Copy)]
pub(crate) struct Calls<'a> {
    summaries: &'a Summaries,
    own: Summary,
    loop_fn: Option<u32>,
}

/// where registers are stored to and loaded from the register file
#[derive(Default)]
pub(crate) struct Flow {
    /// per call or system call: stores before it, loads after it
    pub(crate) flush: HashMap<u64, u128>,
    /// per call: the parameters that are in locals (the register file has the current values of the others)
    pub(crate) passed: HashMap<u64, u128>,
    pub(crate) reload: HashMap<u64, u128>,
    /// per block: stores at its end on every path, and stores only before it leaves the function
    pub(crate) end_flush: Vec<u128>,
    pub(crate) term_flush: Vec<u128>,
    /// per block: registers live after its terminator (only the flags matter)
    pub(crate) live_out: Vec<u128>,
    /// loads at the function's entry, and stores of parameters there
    pub(crate) entry_load: u128,
    pub(crate) entry_store: u128,
    /// per block: what a re-entry from its back-edge to the loop header stores
    pub(crate) reentry_flush: Vec<u128>,
    /// flags are live at that header; a re-entry cannot pass them
    pub(crate) flags_at_header: bool,
}

/// the inputs of `Flow::analyze`, and what follows from them directly
struct Analysis<'a> {
    prog: &'a Prog<'a>,
    f: &'a Func,
    header: Option<usize>,
    calls: Option<Calls<'a>>,
    /// the function's own summary
    own: Summary,
    preds: Vec<Vec<usize>>,
    /// registers whose dirtiness is tracked (stored to globals at synchronisation points)
    tracked: u128,
}

/// iterate to the fixpoint
fn until_stable(mut round: impl FnMut() -> bool) {
    while round() {}
}
fn update(slot: &mut u128, value: u128) -> bool {
    std::mem::replace(slot, value) != value
}

impl Flow {
    /// `header`: the block whose back-edges re-enter the function, if it starts with `Term::Resume`.
    ///
    /// `calls`: None if nothing is known about the functions it calls.
    ///
    /// `outputs`: when computing a summary, treat every possible output as live at each exit. A register written only on
    /// some paths needs its old value in the globals for the other paths. Actual emission leaves those untouched
    /// globals alone.
    pub(crate) fn analyze(prog: &Prog, f: &Func, header: Option<usize>, calls: Option<Calls>, outputs: u128) -> Flow {
        let tracked = if prog.cfg.trust_abi { ALLREGS & !TEMPS } else { ALLREGS };
        let own = calls.map_or(Summary::ALL, |c| c.own);
        let analysis = Analysis { prog, f, header, calls, own, preds: f.preds(), tracked };
        let mut flow = Flow::default();
        analysis.stores(&mut flow);
        analysis.stores_at_exits(&mut flow);
        let live_in = analysis.loads(&mut flow, outputs);
        flow.entry_load = live_in[0] & !own.signature.params;
        if let Some(h) = header {
            let dirty = analysis.may_dirty(&flow);
            flow.reentry_flush =
                flow.term_flush.iter().zip(dirty).map(|(flush, dirty)| flush & (dirty | live_in[h])).collect();
            flow.flags_at_header = live_in[h] & FLAGS != 0
        }
        flow
    }

    /// the registers whose values are in locals when a block ends, and not (or only now) in the register file
    pub(crate) fn dirty_at_end(&self, block: usize) -> u128 {
        self.end_flush[block] | self.term_flush[block]
    }

    /// Ablation: store and reload every register the function touches at every call. The calls themselves set x30, so it
    /// is reloaded only where it is live (a callee may have changed it).
    pub(crate) fn flush_everything(&mut self, prog: &Prog, f: &Func) {
        let infos = f.blocks.iter().flat_map(|b| b.insns()).map(|a| prog.text.info(a));
        let all = infos.fold(X30, |all, i| all | (i.uses | i.defs) & !FLAGS);
        for set in self.flush.values_mut().chain(&mut self.term_flush).chain([&mut self.entry_load]) {
            *set = all | *set & FLAGS
        }
        for set in self.reload.values_mut() {
            *set |= all & !X30
        }
        self.end_flush.fill(0);
    }
}

impl Analysis<'_> {
    /// what a direct call to `t` may read and write
    fn callee(&self, t: u64) -> Summary {
        self.calls.map_or(Summary::ALL, |c| c.callee(self.prog, Callee::Guest(t)))
    }

    /// what is live at the end of a block that leaves the function along `e`, if it does. `flush` are the dirty
    /// registers, and `dirty` includes those that the end of the block has stored.
    fn live_at_exit(&self, e: Edge, flush: u128, dirty: u128, outputs: u128) -> u128 {
        let Edge::Tail(t) = e else { return 0 };
        let callee = self.calls.map_or(Summary::ALL, |c| c.callee(self.prog, t));
        flush & self.own.stores_at_tail_call(callee) | dirty & callee.signature.params | outputs
    }

    /// Forward: a register is dirty at a block's entry only if it is dirty on every incoming edge (or on any edge, with
    /// lazy flushing). Fills in `flush`, `end_flush` and `term_flush`.
    fn stores(&self, flow: &mut Flow) {
        let blocks = &self.f.blocks;
        let n = blocks.len();
        let lazy = self.prog.cfg.lazy_flush;
        let meet = |sets: &mut dyn Iterator<Item = u128>| {
            if lazy {
                sets.fold(0, |all, s| all | s)
            } else {
                sets.fold(ALLREGS, |all, s| all & s)
            }
        };
        let mut dirty_in = vec![if lazy { 0 } else { ALLREGS }; n];
        let params = self.own.signature.params;
        dirty_in[0] = params;
        let mut dirty_out = vec![0u128; n];
        until_stable(|| {
            for (bi, b) in blocks.iter().enumerate() {
                let mut dirty = dirty_in[bi] & self.tracked;
                for a in b.body() {
                    let inf = self.prog.text.info(a);
                    match inf.ctl {
                        // a direct call stores what the callee may read; what it neither reads nor writes stays dirty
                        Ctl::Call(t) => {
                            let callee = self.callee(t);
                            dirty |= X30;
                            flow.flush.insert(a, dirty & callee.globals_read() | self.prog.flags.input(t));
                            flow.passed.insert(a, dirty & callee.signature.params);
                            dirty = callee.dirty_after(dirty) & self.tracked
                        }
                        Ctl::CallReg(_) => {
                            flow.flush.insert(a, dirty | X30 | self.prog.flags.indirect);
                            dirty = 0
                        }
                        Ctl::Svc => {
                            flow.flush.insert(a, dirty | FLAGS);
                            dirty = 0
                        }
                        _ => dirty |= inf.defs & self.tracked,
                    }
                }
                dirty_out[bi] = dirty;
            }
            // the parameters are dirty at the entry, which may be a loop header, too
            let mut changed = false;
            if !lazy {
                let dirty = self.preds[0].iter().fold(params, |all, &p| all & dirty_out[p]);
                changed |= update(&mut dirty_in[0], dirty)
            }
            for (s, (dirty, preds)) in dirty_in.iter_mut().zip(&self.preds).enumerate().skip(1) {
                // The resume edge into the loop header counts as dirty-everything, so the header keeps the dirty set it
                // has without that edge (on the resume path these registers come freshly loaded from globals).
                let resumes = |p: usize| p == 0 && self.header == Some(s);
                let mut edges = preds.iter().filter(|&&p| !resumes(p)).map(|&p| dirty_out[p]);
                changed |= update(dirty, meet(&mut edges))
            }
            changed
        });
        flow.entry_store = params & !dirty_in[0];
        for (b, dirty) in blocks.iter().zip(dirty_out) {
            let kept = b.succs.iter().fold(ALLREGS, |kept, &s| kept & dirty_in[s]);
            flow.end_flush.push(dirty & !kept);
            flow.term_flush.push(dirty & kept)
        }
    }

    /// additional stores where control leaves the function
    fn stores_at_exits(&self, flow: &mut Flow) {
        let (f, flags) = (self.f, &self.prog.flags);
        if self.prog.cfg.trust_abi {
            // a jump into code shared with another function is not a call: temporaries may be live across it
            let shares_code = |e: Edge| match e {
                Edge::Tail(Callee::Guest(t)) => !self.prog.seeds.true_entries.contains(&t),
                Edge::Tail(Callee::LoopFn) => true,
                _ => false,
            };
            let defs = f.blocks.iter().flat_map(|b| b.insns()).fold(0, |all, a| all | self.prog.text.info(a).defs);
            for (b, flush) in f.blocks.iter().zip(&mut flow.term_flush) {
                if matches!(b.term, Term::Jump(_) | Term::Cond(..)) && b.term.edges().any(shares_code) {
                    *flush |= defs & TEMPS
                }
            }
        }
        // a flag crosses a boundary only if some path reads it before the next setter
        for (b, flush) in f.blocks.iter().zip(&mut flow.term_flush) {
            *flush |= match &b.term {
                Term::Ret(_) => flags.outputs.get(&f.entry).copied().unwrap_or(0),
                Term::IndTail(_) | Term::Table { .. } => flags.indirect,
                term => term.edges().filter_map(Edge::tail_address).fold(0, |all, t| all | flags.input(t)),
            }
        }
    }

    /// Backward: liveness. Fills in `reload` and `live_out`; returns the live registers at each block's entry.
    fn loads(&self, flow: &mut Flow, outputs: u128) -> Vec<u128> {
        let blocks = &self.f.blocks;
        let returned = if self.prog.cfg.trust_abi { RET_REGS } else { ALLREGS };
        let mut live_in = vec![0u128; blocks.len()];
        flow.live_out = vec![0; blocks.len()];
        until_stable(|| {
            let mut changed = false;
            for (bi, b) in blocks.iter().enumerate().rev() {
                let next = b.succs.iter().fold(0, |live, &s| live | live_in[s]);
                let (flush, dirty) = (flow.term_flush[bi], flow.dirty_at_end(bi));
                let exit = flush | outputs;
                flow.live_out[bi] = next | exit & FLAGS;
                let exit_by = |e: &Edge| self.live_at_exit(*e, flush, dirty, outputs);
                let mut live = flow.end_flush[bi]
                    | match &b.term {
                        Term::Ret(r) => {
                            let results = dirty & self.own.signature.results;
                            flush & self.own.stores_at_return() | results | outputs | (1 << r)
                        }
                        Term::IndTail(r) => exit | (1 << r),
                        Term::Table { src: TableSrc::Reg(r), .. } => next | exit | (1 << r),
                        Term::Table { src: TableSrc::Shared, .. } => next | exit,
                        Term::TableJump(r, e) => next | exit_by(e) | (1 << r),
                        Term::Jump(e) => next | exit_by(e),
                        Term::Cond(x, y) => next | exit_by(x) | exit_by(y) | self.prog.text.info(b.last()).uses,
                        Term::Resume(_) | Term::Switch(_) => next,
                        Term::Trap | Term::Halt => 0,
                    };
                for a in b.body().rev() {
                    let inf = self.prog.text.info(a);
                    match inf.ctl {
                        Ctl::Call(t) => {
                            let callee = self.callee(t);
                            let written = returned & callee.writes | FLAGS;
                            flow.reload.insert(a, live & written & !callee.signature.results);
                            live = live & !written | (flow.flush[&a] | flow.passed[&a]) & !X30
                        }
                        Ctl::CallReg(r) => {
                            let written = returned | FLAGS;
                            flow.reload.insert(a, live & written);
                            live = live & !written | flow.flush[&a] & !X30 | (1 << r)
                        }
                        Ctl::Svc => {
                            flow.reload.insert(a, live & 1);
                            live = live & !1 | flow.flush[&a] | SVC_ARGS
                        }
                        _ => live = inf.uses | live & !inf.defs,
                    }
                }
                changed |= update(&mut live_in[bi], live)
            }
            changed
        });
        live_in
    }

    /// Forward: per block, the registers really written since their last store when it ends (their locals are current).
    /// A re-entry stores these and the ones live at the header (current because live). Registers counted dirty only
    /// through the resume edge and dead at the header may hold stale values and are left alone.
    fn may_dirty(&self, flow: &Flow) -> Vec<u128> {
        let blocks = &self.f.blocks;
        let mut dirty_in = vec![0u128; blocks.len()];
        let mut dirty_out = vec![0u128; blocks.len()];
        until_stable(|| {
            let mut changed = false;
            for (bi, b) in blocks.iter().enumerate() {
                let mut dirty = dirty_in[bi];
                for a in b.body() {
                    let inf = self.prog.text.info(a);
                    match inf.ctl {
                        Ctl::Call(t) => {
                            let callee = self.callee(t);
                            dirty = callee.dirty_after(dirty | X30) & self.tracked
                        }
                        Ctl::CallReg(_) | Ctl::Svc => dirty = 0,
                        _ => dirty |= inf.defs & self.tracked,
                    }
                }
                changed |= update(&mut dirty_out[bi], dirty & !flow.end_flush[bi])
            }
            for (preds, dirty) in self.preds.iter().zip(&mut dirty_in) {
                changed |= update(dirty, preds.iter().fold(0, |all, &p| all | dirty_out[p]))
            }
            changed
        });
        dirty_out
    }
}

impl Calls<'_> {
    /// what a direct call or tail call may read and write
    pub(crate) fn callee(&self, prog: &Prog, callee: Callee) -> Summary {
        let idx = match callee {
            Callee::Guest(t) => prog.index.get(&t).copied(),
            Callee::LoopFn => self.loop_fn,
        };
        idx.map_or(Summary::ALL, |idx| self.summaries.get(idx))
    }
    pub(crate) fn own(&self) -> Summary {
        self.own
    }
}

/// what a unit does by itself: registers it writes, units it calls or tail-calls, and whether it can go anywhere else
struct Effects {
    defs: u128,
    callees: Vec<usize>,
    unknown: bool,
}

impl Effects {
    fn of(prog: &Prog, u: &Unit, first: u32) -> Effects {
        let unknown = prog.cfg.call_abi && is_entered_by_address(prog, u);
        let mut e = Effects { defs: 0, callees: Vec::new(), unknown };
        for b in &u.f.blocks {
            for a in b.insns() {
                let inf = prog.text.info(a);
                e.defs |= inf.defs;
                // a system call gets its arguments as Wasm parameters and returns x0; the host reads no register globals
                // (only for the message after a trap)
                match inf.ctl {
                    Ctl::Call(t) => {
                        e.defs |= X30;
                        e.call(prog.index.get(&t), first)
                    }
                    Ctl::Svc => e.defs |= 1,
                    Ctl::CallReg(_) => e.unknown = true,
                    _ => {}
                }
                e.unknown |= !inf.ok
            }
            match &b.term {
                // a resolved, bounded jump table falls back to an indirect jump only for its targets outside the
                // function (other functions' entries); anything else may go anywhere
                Term::Table { .. } => match prog.tables.sites.get(&b.last()).filter(|t| t.bounded && !b.is_synthetic())
                {
                    Some(t) => {
                        let outside = |t: &&u64| !u.f.blocks.iter().any(|b| b.start == **t);
                        for t in t.targets.iter().filter(outside) {
                            e.call(prog.index.get(t), first)
                        }
                    }
                    None => e.unknown = true,
                },
                Term::IndTail(_) | Term::Trap => e.unknown = true,
                // (to where it was called, one would think)
                Term::Ret(r) if prog.cfg.call_abi => e.unknown |= *r != 30,
                term => {
                    for edge in term.edges() {
                        match edge {
                            Edge::Tail(Callee::Guest(t)) => e.call(prog.index.get(&t), first),
                            Edge::Tail(Callee::LoopFn) => e.call(u.loop_fn.as_ref(), first),
                            Edge::Blk(_) | Edge::Via(..) => {}
                        }
                    }
                }
            }
        }
        e.callees.sort_unstable();
        e.callees.dedup();
        e.callees.retain(|&k| k != (u.idx - first) as usize);
        e.defs &= ALLREGS;
        e
    }
    fn call(&mut self, index: Option<&u32>, first: u32) {
        match index {
            Some(i) => self.callees.push((i - first) as usize),
            None => self.unknown = true,
        }
    }
}

impl Summaries {
    /// `writes` is a plain closure over the call graph; `reads` is the least fixpoint of "live-ins under the current
    /// summaries, plus the callees' reads", recomputing a unit's dataflow whenever a callee's summary grows
    pub(crate) fn new(prog: &Prog, units: &[Unit], abi: &Abi) -> Summaries {
        let n = units.len();
        let first = units.first().map_or(0, |u| u.idx);
        let effects: Vec<Effects> = units.iter().map(|u| Effects::of(prog, u, first)).collect();
        let mut callers: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (k, e) in effects.iter().enumerate() {
            for &c in &e.callees {
                callers[c].push(k)
            }
        }
        let own = |(e, u): (&Effects, &Unit)| {
            let Summary { reads, writes, .. } = Summary::ALL;
            let (reads, writes) = if e.unknown { (reads, writes) } else { (0, e.defs) };
            Summary { reads, writes, signature: abi.of(u.idx) }
        };
        let mut s = Summaries { first, of: effects.iter().zip(units).map(own).collect() };
        until_stable(|| {
            let mut changed = false;
            for (k, e) in effects.iter().enumerate() {
                let writes = e.callees.iter().fold(s.of[k].writes, |all, &c| all | s.of[c].writes);
                changed |= update(&mut s.of[k].writes, writes)
            }
            changed
        });
        let mut queued = vec![true; n];
        let mut work: Vec<usize> = (0..n).rev().collect();
        while let Some(k) = work.pop() {
            queued[k] = false;
            if s.of[k].reads == ALLREGS {
                continue;
            }
            let flow =
                Flow::analyze(prog, &units[k].f, units[k].header, Some(s.calls(prog, &units[k])), s.of[k].writes);
            // (where a parameter of a callee is not dirty, the callee's `reads` ask for it in the register file)
            let own = s.of[k].reads | flow.entry_load & ALLREGS | s.of[k].signature.params;
            let reads = effects[k].callees.iter().fold(own, |all, &c| all | s.of[c].reads);
            if update(&mut s.of[k].reads, reads) {
                for &c in &callers[k] {
                    if !std::mem::replace(&mut queued[c], true) {
                        work.push(c)
                    }
                }
            }
        }
        s
    }

    pub(crate) fn calls(&self, prog: &Prog, unit: &Unit) -> Calls<'_> {
        // (without signatures, every function stores all that is dirty when it returns)
        let own = if prog.cfg.call_abi { self.get(unit.idx) } else { Summary::ALL };
        Calls { summaries: self, own, loop_fn: unit.loop_fn }
    }

    fn get(&self, idx: u32) -> Summary {
        self.of[(idx - self.first) as usize]
    }

    /// how many functions have a precise summary, for `Debug::summaries`
    pub(crate) fn describe(&self) -> String {
        let all = self.of.iter().filter(|s| (s.reads, s.writes) == (ALLREGS, ALLREGS)).count();
        format!("SUMM units={} all={all}\n", self.of.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::lift::R_Z;
    use crate::reentry;
    use crate::testutil::{asm::*, with_prog, TestElf, TEXT};

    fn at(k: u64) -> u64 {
        TEXT + 4 * k
    }
    fn x(regs: &[u32]) -> u128 {
        regs.iter().fold(0, |set, r| set | (1 << r))
    }
    /// the dataflow of the function at `entry`, with call summaries
    fn flow(code: &[u32], entry: u64, cfg: &Config) -> (Func, Flow) {
        with_prog(&TestElf::new(code).build(), cfg, |prog, funcs| {
            let (units, _) = reentry::plan(prog, funcs, 5);
            let abi = if cfg.call_abi { Abi::new(prog, &units) } else { Abi::plain(&units) };
            let summaries = Summaries::new(prog, &units, &abi);
            let unit = units.iter().find(|u| u.f.entry == entry).unwrap();
            (unit.f.clone(), Flow::analyze(prog, &unit.f, unit.header, Some(summaries.calls(prog, unit)), 0))
        })
    }

    #[test]
    fn a_call_moves_only_what_the_callee_uses() {
        // the callee reads x1 and writes x0
        let code = [movz(1, 1), movz(2, 2), bl(3), add_lsl(0, 0, 2, 0), RET, add_imm(0, 1, 1), RET];
        let (_, f) = flow(&code, at(0), &Config { call_abi: false, ..Config::default() });
        assert_eq!(f.flush[&at(2)], x(&[1, 30]), "x2 stays in its local");
        assert_eq!(f.reload[&at(2)], x(&[0]));
        // the return stores what was written since: x0 by the add, and x2, which the callee does not touch
        assert_eq!(f.dirty_at_end(0), x(&[0, 2]));
        // as Wasm parameters and results, none of these pass through the register file
        let (_, f) = flow(&code, at(0), &Config::default());
        assert_eq!((f.passed[&at(2)], f.flush[&at(2)], f.reload[&at(2)]), (x(&[1, 30]), 0, 0));
        assert_eq!(f.dirty_at_end(0), x(&[0, 1, 2, 30]), "the callee changes neither x1 nor x30");
    }

    /// The function at 5 has the parameters x0, x1 and x30, and the result x0. It writes x1 on one path.
    #[test]
    fn a_function_stores_the_parameters_it_changes() {
        let code = [movz(0, 1), movz(1, 1), bl(3), mov(19, 0), RET, cbz(0, 2), add_imm(1, 1, 1), add_imm(0, 1, 1), RET];
        with_prog(&TestElf::new(&code).build(), &Config::default(), |prog, funcs| {
            let (units, _) = reentry::plan(prog, funcs, 5);
            let s = Summaries::new(prog, &units, &Abi::new(prog, &units));
            let unit = units.iter().find(|u| u.f.entry == at(5)).unwrap();
            let own = s.get(unit.idx);
            assert_eq!(own.signature, Signature { params: x(&[0, 1, 30]), results: x(&[0]) });
            assert_eq!(own.writes, x(&[0, 1]));
            assert_eq!(own.stores_at_return() & !FLAGS, x(&[1]), "not x30, which the caller still has");
            let f = Flow::analyze(prog, &unit.f, None, Some(s.calls(prog, unit)), 0);
            assert_eq!((f.entry_load, f.entry_store), (0, 0));
            assert_eq!(f.dirty_at_end(unit.f.blocks.len() - 1), x(&[0, 1, 30]));
        });
    }

    /// a function that is entered by address may run for another activation than its caller's
    #[test]
    fn continuations_may_do_anything() {
        let elf = TestElf::new(&[movz(0, 1), bl(2), RET, add_imm(0, 0, 1), RET]).build();
        let cfg = Config::default();
        let (mut prog, funcs, _) = crate::analyze(crate::elf::Elf::parse(&elf).unwrap(), &cfg).unwrap();
        let mut writes = || {
            let (units, _) = reentry::plan(&prog, funcs.clone(), 5);
            let unit = units.iter().find(|u| u.f.entry == at(3)).unwrap();
            let writes = Summaries::new(&prog, &units, &Abi::new(&prog, &units)).get(unit.idx).writes;
            prog.seeds.continuations.insert(at(3));
            writes
        };
        assert_eq!((writes(), writes()), (x(&[0]), ALLREGS));
    }

    /// a parameter that is not dirty on the way back to a loop at the entry has to be in the register file from the start
    #[test]
    fn a_loop_at_the_entry_stores_parameters() {
        // f(x1): loop { x0 = x1() (which may change anything); if x0 != 0 break }
        let blr = 0xD63F_0000 | (1 << 5);
        let code = [movz(0, 1), movz(1, 1), bl(2), b(0), blr, cbz(0, -1), RET];
        let (_, f) = flow(&code, at(4), &Config::default());
        assert_eq!((f.entry_store, f.entry_load & x(&[1])), (x(&[1]), 0));
        // (flushing lazily, this has to come to an end, too)
        let (_, f) = flow(&code, at(4), &Config { lazy_flush: true, ..Config::default() });
        assert_eq!(f.entry_store, 0);
    }

    #[test]
    fn tail_calls_store_what_the_target_does_not() {
        let signature = Signature { params: x(&[0, 1, 2]), results: x(&[0]) };
        let own = Summary { reads: x(&[0, 1, 2]), writes: x(&[0, 1, 2, 3]), signature };
        let callee = Summary { reads: x(&[0, 1, 2, 4]), writes: x(&[0, 1]), signature };
        // x0 and x1: the target stores or returns them; x2: it keeps it; x4: it reads it from the register file
        assert_eq!(own.stores_at_tail_call(callee) & !FLAGS, x(&[2, 3, 4]));
        assert_eq!(own.stores_at_tail_call(Summary::ALL), ALLREGS | FLAGS);
    }

    #[test]
    fn an_indirect_call_moves_everything() {
        let code = [movz(1, 1), movz(19, 2), 0xD63F_0000 | (3 << 5), mov(0, 19), RET];
        let (_, f) = flow(&code, at(0), &Config::default());
        assert_eq!(f.flush[&at(2)], x(&[1, 19, 30]));
        assert_eq!(f.reload[&at(2)] & x(&[0, 1, 19]), x(&[19]), "x0 is overwritten, x1 is not read again");
        assert_eq!(f.entry_load & x(&[1, 3, 19]), x(&[3]));
    }

    /// x1 is set on one of two paths: it cannot count as dirty after the join, so its path stores it
    #[test]
    fn a_register_set_on_one_path_is_stored_before_the_join() {
        let code = [cbz(0, 2), movz(1, 1), movz(2, 2), RET];
        let (f, eager) = flow(&code, at(0), &Config::default());
        assert_eq!(f.blocks.iter().map(|b| b.start).collect::<Vec<_>>(), [at(0), at(1), at(2)]);
        assert_eq!(eager.end_flush, [0, x(&[1]), 0]);
        assert_eq!(eager.term_flush, [0, 0, x(&[2])]);
        assert_eq!(eager.entry_load, x(&[0, 30]));
        // lazily, the return stores it on both paths, so the function has to load it
        let (_, lazy) = flow(&code, at(0), &Config { lazy_flush: true, ..Config::default() });
        assert_eq!(lazy.end_flush, [0, 0, 0]);
        assert_eq!(lazy.term_flush[2], x(&[1, 2]));
        assert_eq!(lazy.entry_load, x(&[0, 1, 30]));
    }

    #[test]
    fn liveness_goes_around_loops() {
        // loop { x3 += x4; if x0 == 0 continue } return
        let code = [add_lsl(3, 3, 4, 0), cbz(0, -1), RET];
        let (_, f) = flow(&code, at(0), &Config::default());
        assert_eq!(f.entry_load, x(&[0, 3, 4, 30]));
    }

    #[test]
    fn summaries_include_what_callees_do() {
        // 0 calls 3, which tail-calls 5; that writes x7
        let code = [mov(8, 7), bl(2), RET, movz(6, 1), b(1), movz(7, 1), RET];
        with_prog(&TestElf::new(&code).build(), &Config::default(), |prog, funcs| {
            let (units, _) = reentry::plan(prog, funcs, 5);
            let s = Summaries::new(prog, &units, &Abi::plain(&units));
            let of = |entry: u64| s.of[units.iter().position(|u| u.f.entry == entry).unwrap()];
            assert_eq!(of(at(3)).writes, x(&[6, 7]));
            assert_eq!(of(at(3)).reads, x(&[30]));
            assert_eq!(of(at(0)).writes, x(&[6, 7, 8, 30]));
            assert_eq!(of(at(0)).reads, x(&[7, 30]));
        });
    }

    /// ablation: flags still pass through calls that need them, and x30 is not loaded just because it was stored
    #[test]
    fn flushing_everything_keeps_the_flags() {
        const CSET: u32 = 0x9A9F_17E0; // cset x0, eq
        let code = [mov(19, 30), bl(4), CSET, mov(30, 19), RET, cmp_imm(0, 1), RET];
        let cfg = Config { eager_flush: true, ..Config::default() };
        with_prog(&TestElf::new(&code).build(), &cfg, |prog, funcs| {
            let mut f = Flow::analyze(prog, &funcs[0], None, None, 0);
            f.flush_everything(prog, &funcs[0]);
            assert_eq!(f.flush[&at(1)], x(&[0, 19, 30]));
            assert_eq!(f.reload[&at(1)], x(&[0, 19]) | (1 << R_Z));
            let mut callee = Flow::analyze(prog, &funcs[1], None, None, 0);
            callee.flush_everything(prog, &funcs[1]);
            assert_eq!(callee.term_flush[0], x(&[0, 30]) | (1 << R_Z));
        });
    }

    /// a callee may change x30: it is reloaded where the caller reads it after the call
    #[test]
    fn flushing_everything_reloads_a_live_x30() {
        let code = [bl(2), RET, RET];
        let cfg = Config { eager_flush: true, ..Config::default() };
        with_prog(&TestElf::new(&code).build(), &cfg, |prog, funcs| {
            let mut f = Flow::analyze(prog, &funcs[0], None, None, 0);
            assert_eq!(f.reload[&at(0)] & x(&[30]), x(&[30]));
            f.flush_everything(prog, &funcs[0]);
            assert_eq!(f.reload[&at(0)] & x(&[30]), x(&[30]));
        });
    }
}
