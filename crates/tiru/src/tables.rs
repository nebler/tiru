//! Jump-table recovery: what each `br` can jump to.
//!
//! The code around every `br` is run on abstract values (`crate::arch::a64::values`), forward from the entries of
//! functions and through loops until nothing changes. A `br` that turns out to go through a table adds edges to the
//! graph, which may lead to code with further tables. A base address that was computed long before its use, copied,
//! spilled to the stack, or that arrives along several paths, needs no special treatment in this.
//!
//! Where that does not tell the targets, a `br` gets all labels of its function that it could go to. Either way, the
//! code that `emit` generates compares the actual target address, so a wrong entry costs speed and not correctness, and
//! so does a missed one that is found as a function or label in another way.
//!
//! `Table::bounded` is different: it must be right. `dataflow` and `abi` take it as proof that the `br` only goes to the
//! targets of the table, and keep registers in locals that other code would look for in their globals. So it needs more
//! than finding the table: a limit of the index from a range check or the number of its bits, entries that cannot change,
//! no assumption on the way to the table's address (`State::is_assumed`), and a function in which every way to the `br`
//! was followed (`Flow::incomplete`).
use crate::arch::a64::values::{read_slot, EntryExt, Limit, Shape, Shapes, State, Value};
use crate::arch::a64::{Ctl, Extend, Insn};
use crate::config::Config;
use crate::scan::Text;
use crate::types::IndexExt;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

/// a resolved `br`
#[derive(Clone, Debug)]
pub(crate) struct Table {
    /// the targets are (or include) all address-taken labels or all switch targets of the function, not one table
    pub(crate) labelset: bool,
    pub(crate) targets: Vec<u64>,
    /// address and entry size of the table
    pub(crate) tbl: u64,
    pub(crate) esize: u8,
    /// the entries are addresses, not offsets
    pub(crate) absolute: bool,
    /// these are all targets: the number of entries is known, and the program cannot change them
    pub(crate) bounded: bool,
    /// the table address was computed before the straight-line code that ends in the `br`
    pub(crate) hoisted: bool,
    /// the instruction that computed the address which relative entries are added to (0: not known)
    pub(crate) anchor_insn: u64,
    pub(crate) index: Option<TableIndex>,
}

/// the index of a table load
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct TableIndex {
    pub(crate) reg: u8,
    pub(crate) ext: IndexExt,
    /// address of the load
    pub(crate) load: u64,
}

/// all jump tables of a file
#[derive(Default)]
pub(crate) struct Tables {
    /// by the address of the `br`
    pub(crate) sites: HashMap<u64, Table>,
    /// `br`s that load their target from a table that could not be read
    pub(crate) unresolved: HashSet<u64>,
    /// what relative entries are added to: labels, too
    pub(crate) anchors: HashSet<u64>,
    /// code addresses in data that are labels of a function and not functions
    pub(crate) label_targets: HashSet<u64>,
    /// how many sites got the label set of their function
    pub(crate) labelset_sites: u32,
}

impl Tables {
    /// `data_pointers`: see `Text::data_pointers`
    pub(crate) fn resolve(text: &Text, data_pointers: &[(u64, u64)], cfg: &Config) -> Tables {
        let mut flow = Flow::new(text);
        let labels = if cfg.fdes { Labels::new(text, data_pointers) } else { Labels::default() };
        flow.run(&labels);
        flow.tables(&labels)
    }

    pub(crate) fn describe(&self, out: &mut String) {
        let mut sites: Vec<_> = self.sites.iter().collect();
        sites.sort_by_key(|x| *x.0);
        for (a, t) in sites {
            let (first, last) = (t.targets[0], t.targets[t.targets.len() - 1]);
            let _ = writeln!(
                out,
                "TABLE site={a:x} labelset={} tbl={:x} esize={} n={} bounded={} abs={} hoisted={} first={first:x} last={last:x} index={:?}",
                t.labelset, t.tbl, t.esize, t.targets.len(), t.bounded, t.absolute, t.hoisted, t.index
            );
        }
    }
}

impl Table {
    fn label_set(targets: Vec<u64>, esize: u8) -> Table {
        Table {
            labelset: true,
            targets,
            tbl: 0,
            esize,
            absolute: false,
            bounded: false,
            hoisted: false,
            anchor_insn: 0,
            index: None,
        }
    }
}

/// The address-taken labels: code addresses in data that are inside a function, so that they can only be the targets of a
/// computed goto.
#[derive(Default)]
struct Labels {
    functions: HashSet<u64>,
    taken: BTreeSet<u64>,
}

impl Labels {
    fn new(text: &Text, data_pointers: &[(u64, u64)]) -> Labels {
        Labels {
            functions: text.elf.fdes.iter().map(|f| f.0).collect(),
            taken: data_pointers.iter().map(|x| x.1).collect(),
        }
    }
    fn of<'s>(&'s self, text: &'s Text, (start, end): (u64, u64)) -> impl Iterator<Item = u64> + 's {
        let inside = self.taken.range(start + 1..end.max(start + 1)).copied();
        inside.filter(|t| !self.functions.contains(t) && !text.calls.contains(t))
    }
}

/// a table as its entries give it
struct Entries {
    targets: Vec<u64>,
    bounded: bool,
    /// The number of entries is not known, so the last ones may not belong to the table.
    unsure: bool,
}

/// Read the table that a `br` to `value` goes through (None if it is not a table or does not read as one).
fn read_table(text: &Text, shapes: &Shapes, value: Value, starts: &BTreeSet<u64>) -> Option<Entries> {
    let shape = match value {
        Value::Slot(at) => {
            let target = read_slot(&text.elf, at).filter(|&t| text.is_code(t))?;
            return Some(Entries { targets: vec![target], bounded: true, unsure: false });
        }
        Value::TableLoad(id) if shapes.get(id).esize == 8 => shapes.get(id),
        Value::TableTarget(id) => shapes.get(id),
        _ => return None,
    };
    let &Shape { tbl, esize, ext, limit, anchor, .. } = shape;
    let entry = |k: u64| {
        let at = tbl.wrapping_add(k * u64::from(esize));
        let signed = ext != EntryExt::Zero;
        let raw = match esize {
            1 => text.elf.u8at(at)?,
            2 => text.elf.u16at(at)?,
            4 => text.elf.u32at(at)?,
            _ => read_slot(&text.elf, at)?,
        };
        let entry = match esize {
            1 if signed => raw as i8 as u64,
            2 if signed => raw as i16 as u64,
            4 if signed => raw as i32 as u64,
            _ => raw,
        };
        let target = anchor.map_or(entry, |anchor| anchor.address.wrapping_add(entry << anchor.shift));
        text.is_code(target).then_some(target)
    };
    let next_table = starts.range(tbl.saturating_add(1)..).next().copied().unwrap_or(u64::MAX);
    let room = (next_table.saturating_sub(tbl) / u64::from(esize)).min(MAX_ENTRIES);
    // after a range check, every entry must be valid
    let (count, checked) = match limit {
        Some(limit) if limit.is_proof() && limit.count > MAX_CHECKED_ENTRIES => return None,
        Some(limit) if limit.is_proof() => (limit.count, true),
        Some(limit) => (limit.count.min(room), false),
        None => (room, false),
    };
    let targets: Vec<u64> = (0..count).map_while(entry).collect();
    let complete = targets.len() as u64 == count;
    if targets.is_empty() || checked && !complete {
        return None;
    }
    let all = limit.is_some_and(|limit| !limit.assumed && limit.count == targets.len() as u64);
    let bounded = all && count.checked_mul(u64::from(esize)).is_some_and(|bytes| text.elf.readonly(tbl, bytes));
    Some(Entries { targets, bounded, unsure: !all })
}

// what is known about an instruction
/// it is called, or the program starts there
const CALLED: u8 = 1;
/// the unwind tables have a function that starts there: a real one, or the cold part of another one
const START: u8 = 2;
/// paths may meet before it, so it has a state
const LEADER: u8 = 4;
/// it can lead to a `br` in the same function
const RELEVANT: u8 = 8;
const VISITED: u8 = 16;
/// it can lead to a return
const RETURNS: u8 = 32;

/// Nodes for the names of values are instruction numbers, or hubs.
const HUB: u32 = 1 << 30;
/// the most entries that are read of a table of unknown size
const MAX_ENTRIES: u64 = 1024;
/// Nor is a table read that a range check says is larger. (The constant is from the program, so it can be anything.)
const MAX_CHECKED_ENTRIES: u64 = 1 << 16;
/// After so many changes, a state is given up. (States only change in one direction, so this should not happen; the
/// largest functions need some hundreds.)
const MAX_CHANGES: u32 = 5000;

/// what paths have brought to a node
#[derive(Default)]
struct Node {
    state: Option<Box<State>>,
    changes: u32,
}

impl Node {
    /// add a path; whether that changed the state
    fn join(&mut self, state: &State, node: u32, shapes: &mut Shapes) -> bool {
        let Some(old) = &mut self.state else {
            let mut state = Box::new(state.clone());
            state.tidy();
            self.state = Some(state);
            return true;
        };
        if self.changes == MAX_CHANGES {
            return false;
        }
        let changed = old.join(state, node, shapes);
        self.changes += u32::from(changed);
        if self.changes == MAX_CHANGES {
            **old = State::unknown(node)
        }
        changed
    }
}

/// All `br`s through the same table, or with the label set of the same function, go through one node. It keeps the
/// number of edges low: an interpreter can have hundreds of `br`s that share hundreds of targets.
#[derive(Default)]
struct Hub {
    node: Node,
    targets: BTreeSet<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum HubKey {
    /// table address, entry size, anchor
    Table(u64, u8, Option<(u64, u8)>),
    Slot(u64),
    /// by the start of the function
    LabelSet(u64),
}

/// a `br`, or the computation of a switch target, when it was last passed
struct Site {
    value: Value,
    /// see `State::is_assumed`
    assumed: bool,
    /// see `State::frame`
    depth: Option<i64>,
    /// The targets of its table if it had one, but another path then brought something else. These remain possible.
    past: BTreeSet<u64>,
}

/// where the unresolved `br`s of a function can go
#[derive(Default, PartialEq)]
struct LabelSet {
    labels: BTreeSet<u64>,
    /// from switch tables
    switches: BTreeSet<u64>,
    /// The function makes its jumps with a stack frame. A `br` without one is a tail call.
    framed: bool,
}

impl LabelSet {
    fn is_for(&self, depth: Option<i64>) -> bool {
        let is_tail_call = self.framed && depth == Some(0);
        !(self.is_empty() || is_tail_call)
    }
    fn is_empty(&self) -> bool {
        self.labels.is_empty() && self.switches.is_empty()
    }
}

/// the abstract interpretation of the code around `br`s
struct Flow<'t, 'a> {
    text: &'t Text<'a>,
    shapes: Shapes,
    /// per instruction
    marks: Vec<u8>,
    /// the states before leaders
    nodes: HashMap<u32, Node>,
    /// the leaders whose state changed since they were last passed
    queue: BTreeSet<u32>,
    hubs: Vec<Hub>,
    hub_numbers: HashMap<HubKey, usize>,
    /// `br`s by number
    sites: BTreeMap<u32, Site>,
    /// the additions that compute a target from a relative table entry
    switches: BTreeMap<u32, Site>,
    /// the addresses of all tables: where one starts, the one before it ends
    starts: BTreeSet<u64>,
    /// The `br`s whose index passes no range check. Their table is only read when nothing changes any more: a path with
    /// the check may still come, and the next table may not be known yet.
    unchecked: HashSet<u32>,
    /// by the start of the function
    label_sets: HashMap<u64, LabelSet>,
    /// Functions with code that may be reached in a way that was not followed. No table there counts as bounded. All code
    /// that the unwind tables do not have is one function here (None), as nothing tells where its functions end.
    incomplete: HashSet<Option<(u64, u64)>>,
}

impl<'t, 'a> Flow<'t, 'a> {
    fn new(text: &'t Text<'a>) -> Self {
        let mut marks = vec![0; text.infos.len()];
        for &a in text.calls.iter().chain([&text.elf.entry]).filter(|&&a| text.intext(a)) {
            marks[text.index(a)] |= CALLED | LEADER
        }
        for &(a, _) in text.elf.fdes.iter().filter(|f| text.intext(f.0)) {
            marks[text.index(a)] |= START | LEADER
        }
        let mut flow = Flow {
            text,
            shapes: Shapes::default(),
            marks,
            nodes: HashMap::new(),
            queue: BTreeSet::new(),
            hubs: Vec::new(),
            hub_numbers: HashMap::new(),
            sites: BTreeMap::new(),
            switches: BTreeMap::new(),
            starts: BTreeSet::new(),
            unchecked: HashSet::new(),
            label_sets: HashMap::new(),
            incomplete: HashSet::new(),
        };
        flow.mark_branches();
        flow
    }

    fn is(&self, k: usize, mark: u8) -> bool {
        self.marks[k] & mark != 0
    }
    /// whether control can go from instruction `k` to the next one
    fn falls_through(&self, k: usize) -> bool {
        let inf = &self.text.infos[k];
        match inf.ctl {
            Ctl::Jump(_) | Ctl::Ret(_) | Ctl::JumpReg(_) | Ctl::Trap => false,
            Ctl::Call(t) if self.text.intext(t) => inf.ok && self.is(self.text.index(t), RETURNS),
            _ => inf.ok,
        }
    }
    /// whether instruction `k` is reached from the one above it, in the same function
    fn continues(&self, k: usize) -> bool {
        k > 0 && !self.is(k, CALLED | START) && self.falls_through(k - 1)
    }
    /// the first instruction of the straight-line code that `k` belongs to
    fn leader_of(&self, mut k: usize) -> usize {
        while !self.is(k, LEADER) && self.continues(k) {
            k -= 1
        }
        k
    }

    /// whether the code before instruction `k`, apart from padding, does not lead to it
    fn starts_block(&self, mut k: usize) -> bool {
        while self.continues(k) {
            k -= 1;
            if self.text.infos[k].insn != Insn::Nop {
                return false;
            }
        }
        true
    }

    /// Mark the targets of direct branches, the code that can return, and the code that can lead to a `br` (everything
    /// else is left out).
    fn mark_branches(&mut self) {
        let text = self.text;
        let mut sources: Vec<(u32, u32)> = Vec::new();
        let (mut jumps, mut returns) = (Vec::new(), Vec::new());
        for (k, inf) in text.infos.iter().enumerate().filter(|(_, i)| i.ok) {
            match inf.ctl {
                Ctl::Jump(t) | Ctl::Cond(t) | Ctl::Call(t) if text.intext(t) => {
                    sources.push((text.index(t) as u32, k as u32));
                    if !matches!(inf.ctl, Ctl::Call(_)) {
                        self.marks[text.index(t)] |= LEADER
                    }
                }
                Ctl::Jump(_) | Ctl::Ret(_) => returns.push(k),
                Ctl::JumpReg(_) => {
                    jumps.push(k);
                    if k < 3 || !text.is_noreturn_stub(text.addr(k - 3)) {
                        returns.push(k)
                    }
                }
                _ => {}
            }
        }
        sources.sort_unstable();
        let sources_of = |k: usize| {
            let first = sources.partition_point(|s| (s.0 as usize) < k);
            sources[first..].iter().take_while(move |s| s.0 as usize == k).map(|s| s.1 as usize)
        };
        while let Some(k) = returns.pop() {
            if self.is(k, RETURNS) {
                continue;
            }
            self.marks[k] |= RETURNS;
            if k > 0 && self.falls_through(k - 1) {
                returns.push(k - 1)
            }
            for source in sources_of(k) {
                // after a call, the code there counts
                if !matches!(text.infos[source].ctl, Ctl::Call(_))
                    || self.marks.get(source + 1).is_some_and(|m| m & RETURNS != 0)
                {
                    returns.push(source)
                }
            }
        }
        while let Some(k) = jumps.pop() {
            if self.is(k, RELEVANT) {
                continue;
            }
            self.marks[k] |= RELEVANT;
            if self.continues(k) {
                jumps.push(k - 1)
            }
            if !self.is(k, CALLED) {
                jumps.extend(sources_of(k))
            }
        }
    }

    fn run(&mut self, labels: &Labels) {
        for k in 0..self.marks.len() {
            if self.is(k, CALLED) {
                self.enter(k, &State::entry(true))
            }
        }
        self.pass();
        // What nothing leads to yet: functions that are only called by pointer, what an unwinder resumes, and the targets
        // of jumps that are not resolved. Going by address reaches most of the latter through what comes first.
        for only_heads in [true, false] {
            loop {
                while self.read_unchecked() || self.update_label_sets(labels) {
                    self.pass()
                }
                let mut found = false;
                for k in 0..self.marks.len() {
                    let new = self.marks[k] & (RELEVANT | VISITED) == RELEVANT && self.starts_block(k);
                    let is_padding = self.text.infos[k].insn == Insn::Nop;
                    if !new || is_padding || only_heads && self.is(k, LEADER) && !self.is(k, START) {
                        continue;
                    }
                    found = true;
                    let f = self.text.elf.fde_of(self.text.addr(k));
                    let inside = f.is_some() && !self.is(k, START);
                    if inside || f.is_none() {
                        self.incomplete.insert(f);
                    }
                    self.enter(k, &State::entry(!inside));
                    self.pass()
                }
                if !found {
                    break;
                }
            }
        }
    }

    /// pass code until no state changes
    fn pass(&mut self) {
        while let Some(k) = self.queue.pop_first() {
            self.pass_from(k as usize)
        }
    }

    /// A path leads to instruction `k`.
    fn enter(&mut self, k: usize, state: &State) {
        if !self.is(k, RELEVANT) {
            return;
        }
        if !self.is(k, LEADER) {
            // it ends the straight-line code above it
            let above = self.leader_of(k);
            self.marks[k] |= LEADER;
            if self.nodes.contains_key(&(above as u32)) {
                self.queue.insert(above as u32);
            }
        }
        if self.nodes.entry(k as u32).or_default().join(state, k as u32, &mut self.shapes) {
            self.queue.insert(k as u32);
        }
    }

    /// a jump to an address
    fn branch(&mut self, target: u64, state: &State) {
        if !self.text.is_code(target) {
            return;
        }
        let k = self.text.index(target);
        if self.is(k, CALLED) {
            return;
        }
        match state.frame() {
            // a tail call
            Some(0) | None if self.is(k, START) => self.enter(k, &State::entry(true)),
            _ => self.enter(k, state),
        }
    }

    /// Run the code from leader `k` to where the next one starts or control goes elsewhere.
    fn pass_from(&mut self, mut k: usize) {
        let text = self.text;
        let Some(mut state) = self.nodes[&(k as u32)].state.as_deref().cloned() else { return };
        loop {
            let again = self.is(k, VISITED);
            self.marks[k] |= VISITED;
            let inf = &text.infos[k];
            if !inf.ok {
                return;
            }
            match inf.ctl {
                Ctl::Ret(_) | Ctl::Trap => return,
                Ctl::Jump(t) => return self.branch(t, &state),
                Ctl::JumpReg(r) => return self.jump(k, r, &state),
                _ => {}
            }
            state.step((k as u32, again), &inf.insn, inf.effects(), &text.elf, &mut self.shapes);
            if let Insn::AddSubReg { rd, .. } | Insn::AddSubExt { rd, .. } = inf.insn {
                // (31 is not always sp, but never a target)
                let value = if rd == 31 { Value::Const(0, None) } else { state.reg(rd) };
                if matches!(value, Value::TableTarget(_)) || self.switches.contains_key(&(k as u32)) {
                    self.note(k, rd, value, &state)
                }
            }
            if let Ctl::Cond(t) = inf.ctl {
                let mut taken = state.clone();
                if taken.assume(&inf.insn, true) {
                    self.branch(t, &taken)
                }
                if !state.assume(&inf.insn, false) {
                    return;
                }
            }
            k += 1;
            if k == text.infos.len() || !self.is(k, RELEVANT) || !self.continues(k) {
                return;
            }
            if self.is(k, LEADER) {
                return self.enter(k, &state);
            }
        }
    }

    /// what a `br` or the computation of a switch target has in its register `r` now
    fn note(&mut self, k: usize, r: u8, value: Value, state: &State) {
        if let Value::TableLoad(id) | Value::TableTarget(id) = value {
            self.starts.insert(self.shapes.get(id).tbl);
        }
        let is_jump = matches!(self.text.infos[k].ctl, Ctl::JumpReg(_));
        let sites = if is_jump { &mut self.sites } else { &mut self.switches };
        let (depth, assumed) = (state.frame(), state.is_assumed(r));
        let old = match sites.get_mut(&(k as u32)) {
            Some(site) => {
                site.depth = depth;
                site.assumed |= assumed;
                std::mem::replace(&mut site.value, value)
            }
            None => {
                sites.insert(k as u32, Site { value, assumed, depth, past: BTreeSet::new() });
                return;
            }
        };
        if old == value || self.read(value).is_some() || self.is_early(k, old) {
            return;
        }
        if let Some(table) = self.read(old) {
            let sites = if is_jump { &mut self.sites } else { &mut self.switches };
            sites.entry(k as u32).and_modify(|site| site.past.extend(table.targets));
        }
    }

    /// `br` to register `r`
    fn jump(&mut self, k: usize, r: u8, state: &State) {
        let value = if r == 31 { Value::Const(0, None) } else { state.reg(r) };
        self.note(k, r, value, state);
        if self.is_early(k, value) {
            return;
        }
        if let Some(table) = self.read(value) {
            let key = match value {
                Value::TableLoad(id) | Value::TableTarget(id) => {
                    let shape = self.shapes.get(id);
                    HubKey::Table(shape.tbl, shape.esize, shape.anchor.map(|a| (a.address, a.shift)))
                }
                Value::Slot(at) => HubKey::Slot(at),
                _ => return,
            };
            let (sure, unsure): (&[u64], &[u64]) =
                if table.unsure { (&[], &table.targets) } else { (&table.targets, &[]) };
            return self.jump_through(key, sure, unsure, state);
        }
        let Some((start, _)) = self.text.elf.fde_of(self.text.addr(k)) else { return };
        let Some(set) = self.label_sets.get(&start).filter(|set| set.is_for(state.frame())) else { return };
        let labels: Vec<u64> = set.labels.iter().copied().collect();
        let switches: Vec<u64> = set.switches.iter().copied().collect();
        self.jump_through(HubKey::LabelSet(start), &labels, &switches, state)
    }

    /// An `unsure` target is only followed if nothing else leads there, and not into the middle of a block. What this path
    /// brings could hide what the real one brings, and with it other tables.
    fn jump_through(&mut self, key: HubKey, sure: &[u64], unsure: &[u64], state: &State) {
        let next = self.hubs.len();
        let n = *self.hub_numbers.entry(key).or_insert(next);
        if n == next {
            self.hubs.push(Hub::default())
        }
        let is_new = |t: &&u64| {
            let k = self.text.index(**t);
            self.starts_block(k) && !self.nodes.contains_key(&(k as u32))
        };
        let targets: Vec<u64> = sure.iter().chain(unsure.iter().filter(is_new)).copied().collect();
        let hub = &mut self.hubs[n];
        let changed = hub.node.join(state, HUB | n as u32, &mut self.shapes);
        let mut to: Vec<u64> = targets.into_iter().filter(|&t| hub.targets.insert(t)).collect();
        if changed {
            to = hub.targets.iter().copied().collect()
        }
        let Some(state) = hub.node.state.clone() else { return };
        for t in to {
            self.branch(t, &state)
        }
    }

    fn read(&self, value: Value) -> Option<Entries> {
        read_table(self.text, &self.shapes, value, &self.starts)
    }

    /// whether instruction `k` has a table without a range check, and it is too early to read that
    fn is_early(&self, k: usize, value: Value) -> bool {
        match value {
            Value::TableLoad(id) | Value::TableTarget(id) => {
                let checked = self.shapes.get(id).limit.is_some_and(Limit::is_proof);
                !checked && !self.unchecked.contains(&(k as u32))
            }
            _ => false,
        }
    }
    fn read_unchecked(&mut self) -> bool {
        let sites = self.sites.iter().filter(|(&k, site)| self.is_early(k as usize, site.value));
        let new: Vec<u32> = sites.map(|(&k, _)| k).collect();
        for &k in &new {
            self.unchecked.insert(k);
            self.queue.insert(self.leader_of(k as usize) as u32);
        }
        !new.is_empty()
    }

    /// An unresolved `br` may go to any address-taken label of its function, and to any target that the function computes
    /// from a switch table: the value is lost where it is kept in memory that other code can write, or in a register
    /// across code that is not understood. A target outside the set still leaves through the indirect-jump fallback (a
    /// real tail call).
    fn update_label_sets(&mut self, labels: &Labels) -> bool {
        let text = self.text;
        if labels.functions.is_empty() {
            return false;
        }
        let mut sets: BTreeMap<(u64, u64), LabelSet> = BTreeMap::new();
        let mut unresolved = Vec::new();
        for (&k, site) in &self.sites {
            let Some(f) = text.elf.fde_of(text.addr(k as usize)) else { continue };
            if self.read(site.value).is_none() {
                sets.entry(f).or_default();
                unresolved.push((k, f.0))
            }
        }
        for (&f, set) in &mut sets {
            let range = text.range(f);
            let range = range.start as u32..range.end as u32;
            for (_, site) in self.switches.range(range.clone()).chain(self.sites.range(range.clone())) {
                set.switches.extend(&site.past);
                set.framed |= site.depth.is_some_and(|d| d != 0);
            }
            for (_, switch) in self.switches.range(range) {
                set.switches.extend(self.read(switch.value).into_iter().flat_map(|t| t.targets))
            }
            set.labels.extend(labels.of(text, f));
        }
        let mut changed = HashSet::new();
        for ((start, _), mut set) in sets {
            if let Some(old) = self.label_sets.get(&start) {
                set.switches.extend(&old.switches);
                set.framed |= old.framed
            }
            if !set.is_empty() && self.label_sets.get(&start) != Some(&set) {
                changed.insert(start);
                self.label_sets.insert(start, set);
            }
        }
        for (k, _) in unresolved.iter().filter(|u| changed.contains(&u.1)) {
            self.queue.insert(self.leader_of(*k as usize) as u32);
        }
        !changed.is_empty()
    }

    /// the result
    fn tables(&self, labels: &Labels) -> Tables {
        let text = self.text;
        let mut tables = Tables::default();
        let mut incomplete = self.incomplete.clone();
        for (&k, site) in &self.sites {
            let a = text.addr(k as usize);
            let f = text.elf.fde_of(a);
            if let Some(table) = self.table(k as usize, site) {
                if !table.bounded {
                    incomplete.insert(f);
                }
                if let Some(f) = f.filter(|_| table.absolute) {
                    tables.label_targets.extend(labels.of(text, f))
                }
                tables.sites.insert(a, table);
                continue;
            }
            // it may go anywhere, also to other code of the function
            incomplete.insert(f);
            if match site.value {
                Value::Slot(_) | Value::TableTarget(_) => true,
                Value::TableLoad(id) => self.shapes.get(id).esize == 8,
                _ => false,
            } {
                tables.unresolved.insert(a);
            }
            let set = f.and_then(|f| self.label_sets.get(&f.0)).filter(|set| set.is_for(site.depth));
            if let (Some(set), Some(f)) = (set, f) {
                tables.label_targets.extend(labels.of(text, f));
                tables.labelset_sites += 1;
                let targets = set.switches.union(&set.labels).copied().collect();
                tables.sites.insert(a, Table::label_set(targets, if set.switches.is_empty() { 8 } else { 4 }));
            } else if !site.past.is_empty() {
                tables.sites.insert(a, Table::label_set(site.past.iter().copied().collect(), 4));
            }
        }
        for (&a, table) in &mut tables.sites {
            table.bounded &= !incomplete.contains(&text.elf.fde_of(a))
        }
        for value in self.sites.values().chain(self.switches.values()).map(|s| s.value) {
            if let Value::TableTarget(id) = value {
                let at = self.shapes.get(id).anchor.and_then(|anchor| anchor.at);
                tables.anchors.extend(at.map(|k| text.addr(k as usize)))
            }
        }
        tables
    }

    /// the table of the `br` with number `k` (`bounded` is about the table alone: all ways to the `br` must be known, too)
    fn table(&self, k: usize, site: &Site) -> Option<Table> {
        let text = self.text;
        let Entries { targets, bounded, .. } = self.read(site.value)?;
        let shape = match site.value {
            Value::TableLoad(id) | Value::TableTarget(id) => *self.shapes.get(id),
            Value::Slot(tbl) => {
                Shape { tbl, tbl_at: None, esize: 8, ext: EntryExt::Zero, index: None, limit: None, anchor: None }
            }
            _ => return None,
        };
        let start = self.leader_of(k);
        let index = shape.index.filter(|i| (start..k).contains(&(i.0 as usize))).and_then(|(load, reg, ext)| {
            let ext = match ext {
                Extend::Uxtw => IndexExt::U32,
                Extend::Sxtw => IndexExt::I32,
                Extend::Uxtx => IndexExt::U64,
                Extend::Sxtx => IndexExt::I64,
                _ => return None,
            };
            Some(TableIndex { reg, ext, load: text.addr(load as usize) })
        });
        Some(Table {
            labelset: false,
            targets,
            tbl: shape.tbl,
            esize: shape.esize,
            absolute: shape.anchor.is_none(),
            bounded: bounded && !site.assumed,
            hoisted: !shape.tbl_at.is_some_and(|at| (start..k).contains(&(at as usize))),
            anchor_insn: shape.anchor.and_then(|anchor| anchor.at).map_or(0, |at| text.addr(at as usize)),
            index,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::Elf;
    use crate::testutil::{asm::*, unwind_tables, Rng, TestElf, DATA, TEXT};

    /// the tables of a program with `code` at TEXT and `data` at DATA
    fn resolve(code: &[u32], data: &[u8]) -> Tables {
        resolve_elf(&TestElf::new(code).data(data).build())
    }
    fn resolve_elf(elf: &[u8]) -> Tables {
        let text = Text::scan(Elf::parse(elf).unwrap()).unwrap();
        let pointers = text.data_pointers();
        Tables::resolve(&text, &pointers, &Config::default())
    }
    /// addresses of instructions by index
    fn at(k: u64) -> u64 {
        TEXT + 4 * k
    }
    fn pointers(targets: &[u64]) -> Vec<u8> {
        targets.iter().flat_map(|t| t.to_le_bytes()).collect()
    }

    #[test]
    fn absolute_table_with_a_range_check() {
        let code = [
            cmp_imm(0, 2),
            b_cond(HI, 7),
            adrp(1, at(2), DATA),
            add_imm(1, 1, 0),
            ldr_uxtw(2, 1, 0),
            br(2),
            RET,
            RET,
            RET, // default
        ];
        let tables = resolve(&code, &pointers(&[at(6), at(7), at(6), at(8)]));
        let t = &tables.sites[&at(5)];
        assert_eq!(t.targets, [at(6), at(7), at(6)], "the entry after the bound is not read");
        assert!(t.bounded && t.absolute && !t.hoisted && !t.labelset);
        assert_eq!(t.index, Some(TableIndex { reg: 0, ext: IndexExt::U32, load: at(4) }));
        assert_eq!((t.tbl, t.esize), (DATA, 8));
    }

    #[test]
    fn a_bounded_table_with_a_bad_entry_is_not_resolved() {
        let code = [cmp_imm(0, 1), b_cond(HI, 6), adrp(1, at(2), DATA), ldr_uxtw(2, 1, 0), br(2), RET, RET, RET];
        let tables = resolve(&code, &pointers(&[at(5), 0x1234]));
        assert!(tables.sites.is_empty());
        assert!(tables.unresolved.contains(&at(4)));
    }

    #[test]
    fn unbounded_tables_end_at_the_first_invalid_entry() {
        let code = [adrp(1, at(0), DATA), ldr_uxtw(2, 1, 0), br(2), RET, RET];
        let t = &resolve(&code, &pointers(&[at(3), at(4), 7, at(3)])).sites[&at(2)];
        assert_eq!(t.targets, [at(3), at(4)]);
        assert!(!t.bounded);
    }

    /// clang: byte offsets from an anchor in the code, in units of 4 bytes
    #[test]
    fn relative_byte_table() {
        let code = [
            cmp_imm(8, 3),
            b_cond(HI, 9),
            adrp(9, at(2), DATA),
            add_imm(9, 9, 16),
            adr(10, at(4), at(8)),
            ldrb_reg(11, 9, 8),
            add_lsl(10, 10, 11, 2),
            br(10),
            RET,
            RET,
            RET,
        ];
        let mut data = vec![0xFF; 16];
        data.extend([0, 1, 2, 1]);
        let t = &resolve(&code, &data).sites[&at(7)];
        assert_eq!(t.targets, [at(8), at(9), at(10), at(9)]);
        assert!(t.bounded && !t.absolute);
        assert_eq!(t.anchor_insn, at(4));
        assert_eq!(t.index, Some(TableIndex { reg: 8, ext: IndexExt::U64, load: at(5) }));
    }

    /// GCC: `ldrh w1, [x1, w0, uxtw #1]; adr x2, anchor; add x1, x2, w1, sxth #2`: the add extends the entries, which can be
    /// negative
    #[test]
    fn relative_halfword_table_with_signed_entries() {
        let code = [
            RET,
            cmp_imm(0, 1),
            b_cond(HI, 7),
            adrp(1, at(3), DATA),
            ldrh_uxtw(1, 1, 0),
            adr(2, at(5), at(8)),
            add_sxth(1, 2, 1, 2),
            br(1),
            RET,
            RET,
        ];
        let data = [1i16, -8].map(i16::to_le_bytes).concat();
        assert_eq!(resolve(&code, &data).sites[&at(7)].targets, [at(9), at(0)]);
    }

    /// GCC places the range check away from the table code, which is entered by a branch
    #[test]
    fn range_check_that_branches_to_the_table_code() {
        let code = |cc| [cmp_imm(0, 1), b_cond(cc, 2), RET, adrp(1, at(3), DATA), ldr_uxtw(2, 1, 0), br(2), RET, RET];
        let data = pointers(&[at(6), at(7), at(6)]);
        let targets = |cc| resolve(&code(cc), &data).sites[&at(5)].targets.len();
        assert_eq!((targets(LS), targets(LO)), (2, 1));
    }

    /// the compare tests the index of the first of two loads: its bound is a hint for the second table
    #[test]
    fn bound_of_a_two_level_dispatch_is_uncertain() {
        let code = [
            cmp_imm(0, 0),
            b_cond(HI, 8),
            adrp(1, at(2), DATA),
            add_imm(3, 1, 64),
            ldrb_reg(0, 3, 0),
            ldr_uxtw(2, 1, 0),
            br(2),
            RET,
            RET,
            RET,
        ];
        let mut data = pointers(&[at(7), at(8)]);
        data.resize(72, 0);
        let t = &resolve(&code, &data).sites[&at(6)];
        assert!(!t.bounded);
        assert_eq!(t.targets, [at(7), at(8)]);
    }

    #[test]
    fn constant_slot_of_a_label_table() {
        let code = [adrp(1, at(0), DATA), ldr_imm(2, 1, 8), br(2), RET, RET];
        let t = &resolve(&code, &pointers(&[at(3), at(4)])).sites[&at(2)];
        assert_eq!(t.targets, [at(4)]);
        assert!(t.bounded);
    }

    /// a base that both paths into a join define alike is known after it; one that they define differently is not
    #[test]
    fn hoisted_bases_need_agreement_on_all_paths() {
        let code = |other: u64| {
            [
                adrp(1, at(0), DATA),
                b_cond(LS, 2),
                add_imm(1, 1, other as u32),
                ldrh_uxtw(4, 1, 0), // join
                adr(2, at(4), at(7)),
                add_sxth(3, 2, 4, 2),
                br(3),
                RET,
                RET,
            ]
        };
        let data = [0i16, 1, 1000].map(i16::to_le_bytes).concat();
        let same = resolve(&code(0), &data);
        assert_eq!(same.sites[&at(6)].targets, [at(7), at(8)]);
        assert!(same.sites[&at(6)].hoisted);
        assert!(resolve(&code(2), &data).sites.is_empty());
    }

    /// the target is computed in one block, spilled, and reloaded by the `br`'s block
    #[test]
    fn spilled_target() {
        let code = [
            cmp_imm(0, 1),
            b_cond(HI, 8),
            adrp(1, at(2), DATA),
            ldr_uxtw(2, 1, 0),
            str_sp(2, 8),
            b(1),
            ldr_sp(3, 8), // a join point
            br(3),
            RET,
            RET,
        ];
        let data = pointers(&[at(8), at(9)]);
        let unwind = unwind_tables(&[(at(0), at(10), None)]);
        let elf = |code: &[u32]| TestElf::new(code).data(&data).unwind(unwind.clone()).build();
        let tables = resolve_elf(&elf(&code));
        assert_eq!(tables.sites[&at(7)].targets, [at(8), at(9)]);
        assert_eq!(tables.sites[&at(7)].index, None, "the index is not in the block of the br");
        // another store to the slot could hold anything
        let mut unknown = code;
        unknown[5] = str_sp(7, 8);
        assert_ne!(resolve_elf(&elf(&unknown)).sites.get(&at(7)).map(|t| t.bounded), Some(true));
    }

    /// an unresolved `br` can reach the labels of its function that are in data, but not other functions
    #[test]
    fn label_sets() {
        let code = [ldr_imm(2, 5, 0), br(2), RET, RET, RET];
        let data = pointers(&[at(2), at(3), at(4)]);
        let unwind = unwind_tables(&[(at(0), at(4), None), (at(4), at(5), None)]);
        let tables = resolve_elf(&TestElf::new(&code).data(&data).unwind(unwind).build());
        let t = &tables.sites[&at(1)];
        assert!(t.labelset && !t.bounded);
        assert_eq!(t.targets, [at(2), at(3)]);
        assert_eq!(tables.label_targets, [at(2), at(3)].into());
    }

    /// the base takes different ways to its use, and the index is checked before them
    #[test]
    fn joins_of_equal_values() {
        let code = |other: u32| {
            [
                cmp_imm(0, 1),
                b_cond(HI, 11),
                cbz(5, 4),
                adrp(1, at(3), DATA),
                mov(3, 1),
                b(3),
                adrp(2, at(6), DATA),
                add_imm(3, 2, other),
                ldr_uxtw(4, 3, 0), // both ways meet here
                br(4),
                RET,
                RET,
                RET,
            ]
        };
        let data = pointers(&[at(10), at(11), at(12)]);
        let tables = resolve(&code(0), &data);
        let t = &tables.sites[&at(9)];
        assert_eq!(t.targets, [at(10), at(11)]);
        assert!(t.bounded && t.hoisted);
        assert!(resolve(&code(8), &data).sites.is_empty());
    }

    /// A base is computed once before a loop around the switch, in a register that survives the call in the loop; the
    /// cases lead back to the loop.
    #[test]
    fn base_hoisted_out_of_a_loop() {
        let code = |base: u32| {
            [
                adrp(base, at(0), DATA),
                bl(10), // loop
                cmp_imm(0, 2),
                b_cond(HI, 7),
                ldr_uxtw(2, base, 0),
                br(2),
                b(-5),
                add_imm(6, 6, 1),
                b(-7),
                cbz(6, -8),
                RET,
                RET, // the callee
            ]
        };
        let data = pointers(&[at(6), at(7), at(9), at(8)]);
        let tables = resolve(&code(19), &data);
        let t = &tables.sites[&at(5)];
        assert_eq!(t.targets, [at(6), at(7), at(9)]);
        assert!(t.bounded && t.hoisted);
        assert!(resolve(&code(9), &data).sites.is_empty(), "x9 does not survive the call");
    }

    #[test]
    fn base_spilled_to_the_stack() {
        let code = |argument: u32| {
            [
                sub_sp(32),
                adrp(1, at(1), DATA),
                str_sp(1, 8),
                argument,
                bl(8),
                cmp_imm(0, 1),
                b_cond(HI, 4),
                ldr_sp(3, 8),
                ldr_uxtw(2, 3, 0),
                br(2),
                RET,
                RET,
                RET, // the callee
            ]
        };
        let data = pointers(&[at(10), at(11), at(10)]);
        let table = |argument| resolve(&code(argument), &data).sites[&at(9)].clone();
        let t = table(movz(0, 0));
        assert_eq!((&t.targets[..], t.bounded), (&[at(10), at(11)][..], true));
        // The callee gets the address of something above the slot. It could write below that.
        let t = table(add_imm(0, 31, 16));
        assert_eq!((&t.targets[..], t.bounded), (&[at(10), at(11)][..], false));
        // or the address of the slot itself, which it is likely to write
        assert!(resolve(&code(add_imm(0, 31, 8)), &data).sites.is_empty());
    }

    /// two checks of the same index: the weaker one holds after the paths meet, and none if one path has none
    #[test]
    fn limits_where_paths_meet() {
        let code = |check: u32| {
            [
                adrp(1, at(0), DATA),
                cbz(5, 4),
                cmp_imm(0, 0),
                b_cond(HI, 7),
                b(3),
                cmp_imm(0, 1),
                check,
                ldr_uxtw(2, 1, 0),
                br(2),
                RET,
                RET,
            ]
        };
        let data = pointers(&[at(9), at(10), at(9)]);
        let table = |check| resolve(&code(check), &data).sites[&at(8)].clone();
        let checked = table(b_cond(HI, 4));
        assert_eq!((checked.targets.len(), checked.bounded), (2, true));
        let unchecked = table(mov(7, 7));
        assert_eq!((unchecked.targets.len(), unchecked.bounded), (3, false));
    }

    #[test]
    fn limits_belong_to_values() {
        let table = |index: &[u32], used: u32| {
            let mut code = vec![adrp(1, at(0), DATA)];
            code.extend(index);
            let k = code.len() as u64;
            code.extend([b_cond(HI, 4), ldr_uxtw(2, 1, used), br(2), RET, RET]);
            resolve(&code, &pointers(&[at(k + 3), at(k + 4), at(k + 3)])).sites[&at(k + 2)].clone()
        };
        // a copy made before the check
        assert!(table(&[mov(4, 0), cmp_imm(0, 1)], 4).bounded);
        // the same bits of a register, taken twice
        assert!(table(&[and_ff(3, 0), and_ff(4, 0), cmp_imm(3, 1)], 4).bounded);
        // another register, or a value from before
        assert!(!table(&[cmp_imm(0, 1)], 4).bounded);
        assert!(!table(&[cmp_imm(0, 1), movz(4, 0), mov(0, 4)], 3).bounded);
    }

    /// A check that skips a call which does not return: what comes after the call in memory is no way to get there.
    #[test]
    fn calls_that_do_not_return() {
        let code = |callee_end: u32| {
            [
                adrp(1, at(0), DATA),
                cmp_imm(0, 1),
                b_cond(LS, 2),
                bl(5),
                ldr_uxtw(2, 1, 0),
                br(2),
                RET,
                RET,
                add_imm(0, 0, 1), // the callee
                callee_end,
            ]
        };
        let data = pointers(&[at(6), at(7), at(6)]);
        assert!(resolve(&code(b(-1)), &data).sites[&at(5)].bounded);
        assert!(!resolve(&code(RET), &data).sites.get(&at(5)).is_some_and(|t| t.bounded));
    }

    /// The entries after the end of an unchecked table look like targets in the middle of other code. That must not
    /// disturb what is known there. (But if these are targets, the other table can be reached with any index.)
    #[test]
    fn entries_after_the_end_of_a_table() {
        let code = [
            cbz(5, 6),
            adrp(1, at(1), DATA),
            ldrh_uxtw(1, 1, 0),
            adr(2, at(3), at(5)),
            add_sxth(1, 2, 1, 2),
            br(1),
            cmp_imm(0, 1),
            b_cond(HI, 6),
            adrp(3, at(8), DATA),
            add_imm(3, 3, 16),
            ldr_uxtw(4, 3, 0),
            br(4),
            RET,
            RET,
        ];
        let mut data = [7i16, 7, 6, 7, 99].map(i16::to_le_bytes).concat();
        data.resize(16, 0xFF);
        data.extend(pointers(&[at(12), at(13)]));
        let tables = resolve(&code, &data);
        assert_eq!(tables.sites[&at(5)].targets, [at(12), at(12), at(11), at(12)]);
        let t = &tables.sites[&at(11)];
        assert_eq!((&t.targets[..], t.bounded), (&[at(12), at(13)][..], false));
    }

    /// the same with addresses in the table
    #[test]
    fn addresses_after_the_end_of_a_table() {
        let code = [
            cbz(5, 4),
            adrp(1, at(1), DATA),
            ldr_uxtw(1, 1, 0),
            br(1),
            cmp_imm(0, 1),
            b_cond(HI, 5),
            adrp(3, at(6), DATA),
            add_imm(3, 3, 32),
            ldr_uxtw(4, 3, 0), // the third entry
            br(4),
            RET,
            RET,
        ];
        let tables = resolve(&code, &pointers(&[at(10), at(11), at(8), 99, at(10), at(11)]));
        assert_eq!(tables.sites[&at(3)].targets, [at(10), at(11), at(8)]);
        let t = &tables.sites[&at(9)];
        assert_eq!((&t.targets[..], t.labelset), (&[at(10), at(11)][..], false));
    }

    /// Where x9 is what the caller left in it, no correct program gets to the `br`. That tells the table, but it is no
    /// proof.
    #[test]
    fn a_base_that_is_junk_on_one_path() {
        let code = |skip: u32, copy: u32| {
            [skip, adrp(9, at(1), DATA), copy, cmp_imm(0, 1), b_cond(HI, 4), ldr_uxtw(2, 9, 0), br(2), RET, RET]
        };
        let data = pointers(&[at(7), at(8), at(7)]);
        let table = |skip, copy| resolve(&code(skip, copy), &data).sites[&at(6)].clone();
        let all_paths = table(mov(7, 7), mov(7, 7));
        assert_eq!((&all_paths.targets[..], all_paths.bounded), (&[at(7), at(8)][..], true));
        for copy in [mov(7, 7), add_imm(9, 9, 0), mov(9, 9)] {
            let skipped = table(cbz(5, 2), copy);
            assert_eq!((&skipped.targets[..], skipped.bounded), (&[at(7), at(8)][..], false));
        }
    }

    /// the program masks the index, and the table has an entry for each value
    #[test]
    fn masked_index() {
        // and w0, w0, #1
        const AND_1: u32 = 0x1200_0000;
        let code = [
            AND_1,
            adrp(1, at(1), DATA),
            ldrh_uxtw(1, 1, 0),
            adr(2, at(3), at(6)),
            add_sxth(1, 2, 1, 2),
            br(1),
            RET,
            RET,
        ];
        let data = [0i16, 1, 1, 0].map(i16::to_le_bytes).concat();
        let t = &resolve(&code, &data).sites[&at(5)];
        assert_eq!((&t.targets[..], t.bounded), (&[at(6), at(7)][..], true));
        // not if an entry is bad
        let t = &resolve(&code, &[0i16, 999].map(i16::to_le_bytes).concat()).sites[&at(5)];
        assert_eq!((&t.targets[..], t.bounded), (&[at(6)][..], false));
    }

    /// The code at 8 is only reached by address. Without unwind tables, it may be a part of the function before it: then
    /// the switch has an entry that was not seen.
    #[test]
    fn code_that_nothing_leads_to() {
        let code = [
            cmp_imm(0, 1),
            b_cond(HI, 6),
            adrp(1, at(2), DATA),
            ldr_uxtw(2, 1, 0),
            br(2),
            RET,
            RET,
            RET,
            adrp(3, at(8), DATA),
            ldr_imm(3, 3, 0),
            br(3),
        ];
        let data = pointers(&[at(5), at(6)]);
        let bounded = |functions: &[(u64, u64, Option<u64>)]| {
            let elf = TestElf::new(&code).data(&data);
            let elf = if functions.is_empty() { elf } else { elf.unwind(unwind_tables(functions)) };
            resolve_elf(&elf.build()).sites[&at(4)].bounded
        };
        assert!(!bounded(&[]));
        assert!(!bounded(&[(at(0), at(11), None)]));
        assert!(bounded(&[(at(0), at(8), None), (at(8), at(11), None)]));
    }

    /// the program compares with any constant it likes
    #[test]
    fn tables_have_a_reasonable_size() {
        let code = |high: u32| {
            [
                movz(3, 0xFF),
                movk(3, high, 1),
                sub(31, 0, 3) | (1 << 29), // cmp x0, x3
                b_cond(HI, 6),
                adrp(1, at(4), DATA),
                ldrb_reg(2, 1, 0),
                adr(4, at(6), at(9)),
                add_lsl(2, 4, 2, 2),
                br(2),
                RET,
            ]
        };
        let data = vec![0; 0x3_0000];
        assert_eq!(resolve(&code(0), &data).sites[&at(8)].targets.len(), 0x100);
        assert!(resolve(&code(2), &data).sites.is_empty());
    }

    /// a `br` after the frame is gone leaves the function: it does not get the labels
    #[test]
    fn tail_calls_have_no_label_set() {
        let code = [sub_sp(32), ldr_imm(2, 5, 0), cbz(4, 2), br(2), add_imm(31, 31, 32), br(2), RET, RET];
        let data = pointers(&[at(6), at(7)]);
        let unwind = unwind_tables(&[(at(0), at(8), None)]);
        let tables = resolve_elf(&TestElf::new(&code).data(&data).unwind(unwind).build());
        assert_eq!(tables.sites.keys().collect::<Vec<_>>(), [&at(3)]);
        assert_eq!(tables.sites[&at(3)].targets, [at(6), at(7)]);
    }

    /// states only change in one direction, so the analysis ends by itself
    #[test]
    fn random_code_settles() {
        let mut rng = Rng(42);
        for _ in 0..100 {
            let n = 60;
            let code: Vec<u32> = (0..n)
                .map(|k| {
                    let [x, y, z] = [(); 3].map(|()| rng.below(6) as u32);
                    let to = rng.below(n) as i32 - k as i32;
                    let imm = 8 * rng.below(4) as u32;
                    match rng.below(20) {
                        0 | 1 => b_cond([HI, LS, LO, 0][rng.below(4)], to),
                        2 => cbz(x, to),
                        3 => b(to),
                        4 => bl(to),
                        5 => br(x),
                        6 => adrp(x, at(k as u64), DATA),
                        7 => add_imm(x, y, imm),
                        8 => mov(x, y),
                        9 => and_ff(x, y),
                        10 | 11 => cmp_imm(x, rng.below(5) as u32),
                        12 => str_sp(x, imm),
                        13 => ldr_sp(x, imm),
                        14 => ldr_uxtw(x, y, z),
                        15 => ldrb_reg(x, y, z),
                        16 => add_sxth(x, y, z, 2),
                        17 => movz(x, rng.below(300) as u32),
                        18 => [sub_sp(16), add_imm(31, 31, 16), add_imm(x, 31, imm)][rng.below(3)],
                        _ => adr(x, at(k as u64), at(rng.below(n) as u64)),
                    }
                })
                .collect();
            let data: Vec<u8> = pointers(&std::array::from_fn::<_, 64, _>(|_| at(rng.below(n) as u64)));
            let unwind = unwind_tables(&[(at(0), at(n as u64), None)]);
            let elf = TestElf::new(&code).data(&data).unwind(unwind).build();
            let text = Text::scan(Elf::parse(&elf).unwrap()).unwrap();
            let mut flow = Flow::new(&text);
            flow.run(&Labels::new(&text, &text.data_pointers()));
            assert!(flow.nodes.values().all(|node| node.changes < 500));
        }
    }

    #[test]
    fn a_plain_indirect_jump_is_not_a_table() {
        let tables = resolve(&[ldr_imm(16, 0, 0), br(16), RET], &[]);
        assert!(tables.sites.is_empty() && tables.unresolved.is_empty());
    }
}
