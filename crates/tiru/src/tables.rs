//! Jump-table recovery: what each `br` can jump to, found by following registers backwards from it.
//!
//! A table is only trusted as far as its evidence goes (see `Bound`), and the dispatch code that `emit` generates
//! always compares the actual target address, so a missed entry costs speed and not correctness.
use crate::config::Config;
use crate::lift::{Ctl, FLAGS};
use crate::scan::{Info, Text};
use crate::types::IndexExt;
use std::collections::{BTreeSet, HashMap, HashSet};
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
    /// a range check gave the number of entries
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
    /// code addresses in data that are labels of a function and not functions
    pub(crate) label_targets: HashSet<u64>,
    /// how many sites got the label set of their function
    pub(crate) labelset_sites: u32,
}

/// The number of entries of a table.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Bound {
    value: u64,
    /// Whether the compare tested the register that indexes the table. If not (a two-level dispatch `ldrb w0, [map,
    /// w1]; ldr x1, [labels, x0, lsl #3]`, or an unrelated compare), `read_table` reads up to the larger of the
    /// bound and the next known table, and stops at an invalid entry instead of failing.
    certain: bool,
}

/// where the entries of a table are, and how they become a target
#[derive(Clone, Copy, PartialEq, Debug)]
struct Load {
    tbl: u64,
    esize: u8,
    signed: bool,
    hoisted: bool,
    index: Option<TableIndex>,
    /// the number of entries, if a compare tested this load's index register (see `Bound::certain`)
    limit: Option<u64>,
}

/// the symbolic value of a register
#[derive(Clone, Copy, PartialEq, Debug)]
enum Sym {
    Unknown,
    /// a constant, and the instruction that computed it (0: before the window)
    Const(u64, u64),
    /// a code address loaded from one fixed slot of a read-only table
    Slot {
        addr: u64,
        hoisted: bool,
    },
    Load(Load),
    /// anchor + (entry << shift)
    Target {
        load: Load,
        anchor: u64,
        shift: u8,
        anchor_insn: u64,
    },
}

/// result of the backwards search for a constant
#[derive(Clone, Copy, PartialEq)]
enum Reaching {
    Value(u64),
    Conflict,
    /// no path reached a definition
    Nothing,
}

// instruction fields and forms
fn rd(w: u32) -> usize {
    (w & 31) as usize
}
fn rn(w: u32) -> usize {
    ((w >> 5) & 31) as usize
}
fn rt2(w: u32) -> usize {
    ((w >> 10) & 31) as usize
}
fn rm(w: u32) -> usize {
    ((w >> 16) & 31) as usize
}
fn imm12(w: u32) -> u64 {
    ((w >> 10) & 0xFFF).into()
}
/// the byte offset of a 64-bit ldp or stp
fn pair_offset(w: u32) -> u64 {
    (i64::from((w >> 15) & 0x7F) << 57 >> 54) as u64
}
/// add xd, xn, #imm (imm not shifted)
fn is_add_imm(w: u32) -> bool {
    w & 0xFFC0_0000 == 0x9100_0000
}
/// mov xd, xm
fn is_mov(w: u32) -> bool {
    w & 0xFFE0_FFE0 == 0xAA00_03E0
}
/// add xd, xn, xm with a shift or an extension
fn is_add_reg(w: u32) -> bool {
    w & 0xFF20_0000 == 0x8B00_0000 || w & 0xFFE0_0000 == 0x8B20_0000
}
/// cmp wn or xn, #imm
fn is_cmp_imm(w: u32) -> bool {
    w & 0x7F80_001F == 0x7100_001F
}
/// b.cond
fn is_cond_branch(w: u32) -> bool {
    w & 0xFF00_0010 == 0x5400_0000
}
const HS: u32 = 2;
const LO: u32 = 3;
const HI: u32 = 8;
const LS: u32 = 9;

/// an integer load with the stack pointer as its base: a spill reload or the restore of a callee-saved register
fn is_stack_load(w: u32) -> bool {
    (w & 0x3A00_0000 == 0x2800_0000 || w & 0x3A00_0000 == 0x3800_0000) && rn(w) == 31 && (w >> 26) & 1 == 0
}

/// a 64-bit store of one or two registers at sp + offset
struct StackStore {
    offset: u64,
    regs: [Option<usize>; 2],
    writeback: bool,
}

impl StackStore {
    fn decode(w: u32) -> Option<StackStore> {
        if rn(w) != 31 {
            return None;
        }
        let pair = |writeback| StackStore { offset: pair_offset(w), regs: [Some(rd(w)), Some(rt2(w))], writeback };
        match w & 0xFFC0_0000 {
            0xF900_0000 => Some(StackStore { offset: imm12(w) * 8, regs: [Some(rd(w)), None], writeback: false }),
            0xA900_0000 => Some(pair(false)),
            0xA980_0000 | 0xA880_0000 => Some(pair(true)),
            _ => None,
        }
    }
    /// the register stored in the slot at sp + `offset`
    fn to_slot(&self, offset: u64) -> Option<usize> {
        if self.offset == offset {
            self.regs[0]
        } else if self.offset.wrapping_add(8) == offset {
            self.regs[1]
        } else {
            None
        }
    }
}

/// whether control continues at the next instruction
fn falls_through(inf: &Info) -> bool {
    inf.ok && !matches!(inf.ctl, Ctl::Jump(_) | Ctl::Ret(_) | Ctl::JumpReg(_) | Ctl::Trap)
}

impl Info {
    fn sets(&self, reg: usize) -> bool {
        (self.defs >> reg) & 1 == 1
    }
}

impl Tables {
    /// `data_pointers`: see `Text::data_pointers`
    pub(crate) fn resolve(text: &Text, data_pointers: &[(u64, u64)], cfg: &Config) -> Tables {
        let labelsets = cfg.fdes && !text.elf.fdes.is_empty();
        let mut tables = Tables::default();
        let search = Search::new(text);
        let found = search.all_sites();
        let starts: BTreeSet<u64> = found
            .iter()
            .filter_map(|(_, sym, _)| match sym {
                Sym::Load(l) | Sym::Target { load: l, .. } => Some(l.tbl),
                _ => None,
            })
            .collect();
        tables.read_sites(text, found, &starts, labelsets);
        if labelsets {
            tables.add_switch_targets(&search, &starts);
            tables.add_labels(text, data_pointers);
        }
        tables
    }

    /// `labelsets`: unresolved `br`s will get the label set of their function, so label tables whose base register
    /// comes from outside the straight-line window are left to that: clang tail-merges the dispatch code of computed
    /// gotos, and the blocks that reach such a merged dispatch can be entered through other tables, where the
    /// backward search cannot see
    fn read_sites(
        &mut self,
        text: &Text,
        found: Vec<(u64, Sym, Option<Bound>)>,
        starts: &BTreeSet<u64>,
        labelsets: bool,
    ) {
        let mut failed: HashSet<u64> = HashSet::new();
        for (a, sym, bound) in found {
            let hoisted_labels =
                matches!(sym, Sym::Load(Load { hoisted: true, esize: 8, .. }) | Sym::Slot { hoisted: true, .. });
            if hoisted_labels && labelsets {
                self.unresolved.insert(a);
                continue;
            }
            let Some(table) = read_table(text, sym, bound, starts) else {
                if matches!(sym, Sym::Load(Load { esize: 8, .. }) | Sym::Slot { .. } | Sym::Target { .. }) {
                    failed.insert(a);
                    self.unresolved.insert(a);
                }
                continue;
            };
            // several entries for one site (a reloaded spill slot written from several tables): the union
            match self.sites.get_mut(&a) {
                Some(t) => {
                    t.index = None;
                    t.add_targets(table.targets)
                }
                None => {
                    self.sites.insert(a, table);
                }
            }
        }
        for a in failed {
            self.sites.remove(&a);
        }
    }

    /// An unresolved `br` in a function that computes switch targets elsewhere (kept in a register or a spill slot
    /// across a long stretch of code) may go to any of them: it gets the union of the switch tables computed in its
    /// function. A real tail call through such a `br` still leaves through the indirect-jump fallback.
    fn add_switch_targets(&mut self, search: &Search, starts: &BTreeSet<u64>) {
        let mut per_function: HashMap<(u64, u64), Vec<u64>> = HashMap::new();
        for a in search.text.indirect_branches() {
            let Some(f) = search.text.elf.fde_of(a).filter(|_| !self.sites.contains_key(&a)) else { continue };
            let targets = per_function.entry(f).or_insert_with(|| search.switch_targets(f, starts));
            if !targets.is_empty() {
                self.sites.insert(a, Table::label_set(targets.clone(), 4, true));
            }
        }
    }

    /// An unresolved `br` may go to any address-taken label inside its own function. Typically it is fed by a scaled
    /// 8-byte table load nearby, but the load of a computed-goto target can also be far from the `br` (hoisted, or
    /// kept in a register across a long handler), so every unresolved `br` in a function with address-taken labels
    /// gets the label set; a target outside the set still leaves through the indirect-jump fallback (a real tail
    /// call).
    fn add_labels(&mut self, text: &Text, data_pointers: &[(u64, u64)]) {
        let functions: HashSet<u64> = text.elf.fdes.iter().map(|f| f.0).collect();
        let taken: BTreeSet<u64> = data_pointers.iter().map(|x| x.1).collect();
        for a in text.indirect_branches() {
            if self.sites.get(&a).is_some_and(|t| !t.labelset) {
                continue;
            }
            let Some((start, end)) = text.elf.fde_of(a) else { continue };
            let labels = taken.range(start + 1..end.max(start + 1)).copied();
            let targets: Vec<u64> = labels.filter(|t| !functions.contains(t) && !text.calls.contains(t)).collect();
            self.label_targets.extend(&targets);
            match self.sites.get_mut(&a) {
                Some(t) => t.add_targets(targets),
                None if targets.is_empty() => continue,
                None => {
                    self.sites.insert(a, Table::label_set(targets, 8, false));
                }
            }
            self.labelset_sites += 1
        }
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
    fn label_set(targets: Vec<u64>, esize: u8, hoisted: bool) -> Table {
        Table {
            labelset: true,
            targets,
            tbl: 0,
            esize,
            absolute: false,
            bounded: false,
            hoisted,
            anchor_insn: 0,
            index: None,
        }
    }
    fn add_targets(&mut self, targets: Vec<u64>) {
        for t in targets {
            if !self.targets.contains(&t) {
                self.targets.push(t)
            }
        }
    }
}

/// the table a symbolic value describes (None if it is not a table or does not read as one)
fn read_table(text: &Text, sym: Sym, bound: Option<Bound>, starts: &BTreeSet<u64>) -> Option<Table> {
    let (load, anchor, shift, anchor_insn) = match sym {
        Sym::Load(load) if load.esize == 8 => (Load { signed: false, ..load }, None, 0, 0),
        Sym::Slot { addr, hoisted } => {
            (Load { tbl: addr, esize: 8, signed: false, hoisted, index: None, limit: None }, None, 0, 0)
        }
        Sym::Target { load, anchor, shift, anchor_insn } => (load, Some(anchor), shift, anchor_insn),
        _ => return None,
    };
    let Load { tbl, esize, signed, hoisted, index, .. } = load;
    let next_table = starts.range(tbl.saturating_add(1)..).next().copied().unwrap_or(u64::MAX);
    let room = next_table.saturating_sub(tbl) / u64::from(esize);
    let bound = if matches!(sym, Sym::Slot { .. }) { Some(Bound { value: 1, certain: true }) } else { bound };
    // `exact`: every entry must be valid
    let (exact, count) = match bound {
        Some(Bound { value, certain: true }) => (true, value),
        Some(Bound { value, certain: false }) => (false, value.max(room).min(1024)),
        None => (false, room.min(1024)),
    };
    let mut targets = Vec::new();
    for k in 0..count {
        let at = tbl.wrapping_add(k * u64::from(esize));
        let raw = match esize {
            1 => text.elf.u8at(at),
            2 => text.elf.u16at(at),
            4 => text.elf.u32at(at),
            _ => text.elf.relmap.get(&at).copied().or(text.elf.u64at(at)),
        };
        let target = raw.map(|raw| {
            let entry = match esize {
                1 if signed => raw as i8 as u64,
                2 if signed => raw as i16 as u64,
                4 if signed => raw as i32 as u64,
                _ => raw,
            };
            anchor.map_or(raw, |anchor| anchor.wrapping_add(entry << shift))
        });
        match target.filter(|&t| text.is_code(t)) {
            Some(t) => targets.push(t),
            None if exact => return None,
            None => break,
        }
    }
    if targets.is_empty() {
        return None;
    }
    let absolute = anchor.is_none();
    Some(Table { labelset: false, targets, tbl, esize, absolute, bounded: exact, hoisted, anchor_insn, index })
}

/// the backwards search
struct Search<'t, 'a> {
    text: &'t Text<'a>,
    /// direct branches by target: join points
    preds: HashMap<u64, Vec<u64>>,
}

impl<'t, 'a> Search<'t, 'a> {
    fn new(text: &'t Text<'a>) -> Self {
        let mut preds: HashMap<u64, Vec<u64>> = HashMap::new();
        for (k, inf) in text.infos.iter().enumerate() {
            if let (true, Ctl::Jump(t) | Ctl::Cond(t)) = (inf.ok, inf.ctl) {
                preds.entry(t).or_default().push(text.addr(k))
            }
        }
        Search { text, preds }
    }

    fn at(&self, k: usize) -> &'t Info {
        &self.text.infos[k]
    }
    fn is_join(&self, k: usize) -> bool {
        self.preds.contains_key(&self.text.addr(k))
    }

    /// what every indirect branch jumps to; a site can appear several times
    fn all_sites(&self) -> Vec<(u64, Sym, Option<Bound>)> {
        let mut found = Vec::new();
        for (k, inf) in self.text.infos.iter().enumerate() {
            let (true, Ctl::JumpReg(reg)) = (inf.ok, inf.ctl) else { continue };
            let reg = usize::from(reg);
            let a = self.text.addr(k);
            let w = self.window(k, 40);
            let slot = || w.reloaded[reg].or_else(|| self.reload_above(k, reg));
            match w.regs[reg] {
                Sym::Unknown => {
                    let parts = slot().and_then(|slot| self.spilled_targets(a, slot)).unwrap_or_default();
                    found.extend(parts.into_iter().map(|(sym, bound)| (a, sym, bound)))
                }
                sym => {
                    // no range check in the window: look for one in a predecessor that branches to its start (GCC)
                    let early = || w.index_at_start.and_then(|reg| self.pred_bound(w.start, reg));
                    found.push((a, sym, w.bound(sym).or_else(early)))
                }
            }
        }
        found
    }

    /// The target of the `br` at `a` was reloaded from a stack slot written outside the window (a switch target
    /// computed in one block and kept in a spill slot): every store to that slot in the function must hold a table
    /// target, and the `br` gets the union of their tables.
    fn spilled_targets(&self, a: u64, slot: u64) -> Option<Vec<(Sym, Option<Bound>)>> {
        let mut parts = Vec::new();
        for k in self.text.range(self.text.elf.fde_of(a)?) {
            let Some(store) = StackStore::decode(self.at(k).word).filter(|_| self.at(k).ok) else { continue };
            if store.writeback && store.offset != 0 {
                return None;
            }
            let Some(reg) = store.to_slot(slot) else { continue };
            // a long window: the target may be computed well before it is spilled
            let w = self.window(k, 400);
            // (the table load is in another block: no dispatch by index)
            let sym = match w.regs[reg] {
                Sym::Target { load, anchor, shift, anchor_insn } => {
                    Sym::Target { load: Load { index: None, ..load }, anchor, shift, anchor_insn }
                }
                Sym::Load(load) if load.esize == 8 => Sym::Load(Load { index: None, ..load }),
                _ => return None,
            };
            parts.push((sym, w.bound(sym)))
        }
        Some(parts)
    }

    /// every relative switch-table target computed (adr, table load and add) inside a function
    fn switch_targets(&self, function: (u64, u64), starts: &BTreeSet<u64>) -> Vec<u64> {
        let mut out: Vec<u64> = Vec::new();
        for k in self.text.range(function) {
            let w = self.at(k).word;
            if !self.at(k).ok || rd(w) == 31 || !is_add_reg(w) {
                continue;
            }
            let window = self.window(k + 1, 40);
            let sym = window.regs[rd(w)];
            if !matches!(sym, Sym::Target { .. }) {
                continue;
            }
            for t in read_table(self.text, sym, window.bound(sym), starts).map_or(Vec::new(), |t| t.targets) {
                if !out.contains(&t) {
                    out.push(t)
                }
            }
        }
        out
    }

    /// The constant `reg` holds when control reaches `from`, if every path into it (fall-through and direct
    /// branches, followed backwards) defines it as the same constant. A join point can merge different values: clang
    /// tail-merges the identical dispatch code of two computed gotos (`ldr x8, [x9, x8, lsl #3]; br x8` reached with
    /// x9 = either label table). None also when only paths from a function entry reach `from`, or the search gets too
    /// long.
    fn constant_at(&self, from: u64, reg: usize) -> Option<u64> {
        match self.reaching(from, reg) {
            Reaching::Value(v) => Some(v),
            Reaching::Conflict => None,
            // all paths start at jump-table targets, e.g. inside a computed-goto interpreter: fall back to the
            // nearest definition in the code above
            Reaching::Nothing => self.constant_above(from, reg),
        }
    }

    /// The search state is (position, register, addend): `add xd, xn, #imm` and `mov xd, xn` continue the path with xn
    /// (adrp and add are often scheduled apart; a hoisted base may be copied back and forth between registers in a
    /// loop, which a bounded recursion would give up on)
    fn reaching(&self, from: u64, reg: usize) -> Reaching {
        let text = self.text;
        let mut value: Option<u64> = None;
        // A path that reaches the function's entry without a definition: the register holds the caller's value there,
        // which no correct program uses as a table base, so such paths only count when no path has a value (GCC hoists
        // the adrp/add of a jump-table base into the block before a loop that some other path from the entry
        // bypasses).
        let mut from_entry = false;
        let mut work = vec![(from, reg, 0u64)];
        let mut seen: HashSet<(u64, usize, u64)> = HashSet::new();
        let mut budget = 16384;
        while let Some((pos, reg, add)) = work.pop() {
            if !seen.insert((pos, reg, add)) {
                continue;
            }
            if pos <= text.lo || text.calls.contains(&pos) {
                from_entry = true;
                continue;
            }
            // The instructions that can execute right before `pos`: every direct branch to it, and the one before it if
            // it falls through. A position reached only through indirect jumps (a jump-table case) ends the path
            // without a value.
            let branches = self.preds.get(&pos).into_iter().flatten().copied();
            let above = falls_through(text.info(pos - 4)).then_some(pos - 4);
            for a in branches.chain(above) {
                budget -= 1;
                let inf = text.info(a);
                if budget == 0 || !inf.ok {
                    return Reaching::Conflict;
                }
                let w = inf.word;
                if !inf.sets(reg) {
                    work.push((a, reg, add));
                } else if is_stack_load(w) {
                    // ends this path without a value: assume it restores what the other paths establish
                } else if let Some((_, v)) = inf.konst {
                    let v = v.wrapping_add(add);
                    if value.is_some_and(|x| x != v) {
                        return Reaching::Conflict;
                    }
                    value = Some(v);
                } else if w & 0xFF80_0000 == 0x9100_0000 && rn(w) != 31 {
                    let imm = imm12(w) << if (w >> 22) & 1 == 1 { 12 } else { 0 };
                    work.push((a, rn(w), add.wrapping_add(imm)))
                } else if is_mov(w) && rm(w) != 31 {
                    work.push((a, rm(w), add))
                } else {
                    return Reaching::Conflict;
                }
            }
        }
        match value {
            Some(v) => Reaching::Value(v),
            None if from_entry => Reaching::Conflict,
            None => Reaching::Nothing,
        }
    }

    /// the nearest definition of `reg` above `from`, in address order, if it is a constant
    fn constant_above(&self, from: u64, reg: usize) -> Option<u64> {
        let text = self.text;
        let mut a = from;
        for _ in 0..8192 {
            if a <= text.lo || text.calls.contains(&a) {
                return None;
            }
            a -= 4;
            let inf = text.info(a);
            if !inf.ok {
                return None;
            }
            let w = inf.word;
            if !inf.sets(reg) || is_stack_load(w) {
                continue;
            }
            if let Some((_, v)) = inf.konst {
                return Some(v);
            }
            if is_add_imm(w) && rn(w) == reg {
                return self.adrp_above(a, reg).map(|page| page.wrapping_add(imm12(w)));
            }
            return None;
        }
        None
    }

    /// the page `reg` holds at `from` if the nearest definition above is an adrp
    fn adrp_above(&self, from: u64, reg: usize) -> Option<u64> {
        let text = self.text;
        let mut a = from;
        for _ in 0..64 {
            if a <= text.lo || text.calls.contains(&a) {
                return None;
            }
            a -= 4;
            let inf = text.info(a);
            if !inf.ok {
                return None;
            }
            if inf.sets(reg) {
                return inf.konst.filter(|&(r, _)| usize::from(r) == reg && inf.word >> 31 == 1).map(|(_, v)| v);
            }
        }
        None
    }

    /// if `reg` was last set, in straight-line code above `k` (no join point, no branch), by a 64-bit reload from the
    /// stack `ldr reg, [sp, #offset]`, that offset
    fn reload_above(&self, k: usize, reg: usize) -> Option<u64> {
        for j in (k.saturating_sub(4096)..k).rev() {
            let inf = self.at(j);
            if self.is_join(j + 1) || !inf.ok || inf.ctl != Ctl::Next {
                return None;
            }
            if inf.sets(reg) {
                return (inf.word & 0xFFC0_03E0 == 0xF940_03E0).then(|| imm12(inf.word) * 8);
            }
        }
        None
    }

    /// a constant spilled to a stack slot: the nearest `str xS, [sp, #slot]` above `from`, and xS's constant there (GCC
    /// keeps jump-table bases in the frame across a switch inside a loop)
    fn slot_constant(&self, from: u64, slot: u64) -> Option<u64> {
        let text = self.text;
        let mut a = from;
        for _ in 0..512 {
            if a <= text.lo || text.calls.contains(&a) {
                return None;
            }
            a -= 4;
            let inf = text.info(a);
            if !inf.ok || inf.sets(31) {
                return None;
            }
            // a branch ends the straight-line search: then every store to the slot in the function decides
            if !falls_through(inf) {
                return self.slot_constant_in_function(from, slot);
            }
            let w = inf.word;
            if w & 0xFFC0_03E0 == 0xF900_03E0 && imm12(w) * 8 == slot {
                return if rd(w) == 31 { None } else { self.constant_at(a, rd(w)) };
            }
        }
        None
    }

    /// The constant in the stack slot at sp + `slot` if every 64-bit store to it in the function (FDE) around `from`
    /// stores that same constant (GCC spills a jump-table base once, before a loop, and reloads it in the loop far
    /// away). None if the function adjusts sp by a register (alloca: offsets would not name one slot) or stores
    /// anything else there.
    fn slot_constant_in_function(&self, from: u64, slot: u64) -> Option<u64> {
        let mut value: Option<u64> = None;
        for k in self.text.range(self.text.elf.fde_of(from)?) {
            let inf = self.at(k);
            if !inf.ok {
                continue;
            }
            // sub sp, sp, xN (extended register)
            if inf.word & 0xFFE0_03FF == 0xCB20_03FF {
                return None;
            }
            let Some(store) = StackStore::decode(inf.word) else { continue };
            if store.writeback && store.offset == 0 {
                continue;
            }
            let Some(reg) = store.to_slot(slot) else { continue };
            if store.writeback || reg == 31 {
                return None;
            }
            let v = self.constant_at(self.text.addr(k), reg)?;
            if value.is_some_and(|x| x != v) {
                return None;
            }
            value = Some(v);
        }
        value
    }

    /// Range check in a predecessor that branches to the table code (window start `s`) only when the index register is
    /// in range: `cmp wI, #m ; b.ls` (bound m+1), `cmp wI, #m ; b.lo` (m), or GCC's biased form `adds wI, wI, #m ; b.hs`
    /// (index = old + m, in range when it carried: bound m). The largest bound over all such branches wins; any other
    /// kind of predecessor is ignored, so this only ever replaces the 1024-entry guess.
    fn pred_bound(&self, s: usize, index: usize) -> Option<Bound> {
        let checked = |branch: &u64| {
            let b = self.text.index(*branch);
            if !is_cond_branch(self.at(b).word) {
                return None;
            }
            let cc = self.at(b).word & 15;
            for inf in self.text.infos[b.saturating_sub(12)..b].iter().rev() {
                if !inf.ok || inf.ctl != Ctl::Next {
                    return None;
                }
                let w = inf.word;
                if w & 0x7FC0_001F == 0x7100_001F && rn(w) == index && matches!(cc, LO | LS) {
                    return Some(imm12(w) + u64::from(cc == LS));
                }
                if w & 0xFFC0_0000 == 0x3100_0000 && rn(w) == index && rd(w) == index && cc == HS {
                    return Some(imm12(w));
                }
                if inf.defs & (FLAGS | (1 << index)) != 0 {
                    return None;
                }
            }
            None
        };
        let value = self.preds.get(&self.text.addr(s))?.iter().filter_map(checked).max()?;
        Some(Bound { value, certain: true })
    }

    /// The symbolic register state right before instruction `end`, from at most `max` instructions of straight-line code
    /// above it.
    fn window(&self, end: usize, max: usize) -> Window<'_, 't, 'a> {
        let mut start = end;
        // a join point ends the window: values computed before it may differ by path (`constant_at` handles them)
        while start > 0 && end - start < max && !self.is_join(start) && falls_through(self.at(start - 1)) {
            start -= 1
        }
        let mut w = Window {
            search: self,
            start,
            end,
            regs: [Sym::Unknown; 32],
            reloaded: [None; 32],
            index_at_start: None,
            slots: HashMap::new(),
            constants: [None; 32],
            limit: None,
            compared: 0,
            last_cmp: None,
        };
        w.guard_of_start();
        for k in start..end {
            w.step(k)
        }
        w
    }
}

/// see `Search::window`
struct Window<'s, 't, 'a> {
    search: &'s Search<'t, 'a>,
    start: usize,
    end: usize,
    regs: [Sym; 32],
    /// the offset from sp, for a register reloaded from a stack slot that the window did not write
    reloaded: [Option<u64>; 32],
    /// the table load's index register, if it still holds its value from the window start (for `pred_bound`)
    index_at_start: Option<usize>,

    /// 64-bit stack slots written in the window: clang may spill a computed switch target and reload it right before
    /// the br (`str x11, [sp, #8]; ... ldp x8, x26, [sp]; br x26`)
    slots: HashMap<u64, Sym>,
    /// the results of `constant_at_start` so far
    constants: [Option<Option<u64>>; 32],
    /// The number of table entries from a compare and branch. It is certain for the next table load if that indexes with
    /// a register in `compared`: the register the compare tested, or a copy of it.
    limit: Option<u64>,
    compared: u32,
    /// the last compare: its index, immediate and register
    last_cmp: Option<(usize, u64, usize)>,
}

impl Window<'_, '_, '_> {
    /// the size of the table that `sym` was loaded from
    fn bound(&self, sym: Sym) -> Option<Bound> {
        let tested = match sym {
            Sym::Load(load) | Sym::Target { load, .. } => load.limit,
            _ => None,
        };
        let certain = tested.map(|value| Bound { value, certain: true });
        certain.or(self.limit.map(|value| Bound { value, certain: false }))
    }
    fn set_limit(&mut self, value: u64, reg: usize) {
        self.limit = Some(value);
        self.compared = 1 << reg;
    }

    /// a window that starts at a join point reached only by one conditional branch (`cmp wN, #imm; b.ls table_code`)
    /// takes its bound from that compare
    fn guard_of_start(&mut self) {
        let (search, s) = (self.search, self.start);
        let Some([branch]) = search.preds.get(&search.text.addr(s)).map(Vec::as_slice) else { return };
        if s > 0 && falls_through(search.at(s - 1)) {
            return;
        }
        let b = search.text.index(*branch);
        let w = search.at(b).word;
        if !is_cond_branch(w) {
            return;
        }
        let Some(cmp) = (b.saturating_sub(4)..b).rev().map(|j| search.at(j).word).find(|&w| is_cmp_imm(w)) else {
            return;
        };
        self.compared = 1 << rn(cmp);
        match w & 15 {
            LS => self.limit = Some(imm12(cmp) + 1),
            LO => self.limit = Some(imm12(cmp)),
            _ => {}
        }
    }

    /// the constant in `reg` before instruction `k`, if it was set before the window
    fn constant_at_start(&mut self, k: usize, reg: usize) -> Option<u64> {
        let (search, start) = (self.search, self.start);
        if reg == 31 || search.text.infos[start..k].iter().any(|i| i.sets(reg)) {
            return None;
        }
        *self.constants[reg].get_or_insert_with(|| search.constant_at(search.text.addr(start), reg))
    }
    /// the constant in `reg` before instruction `k`, and the instruction that computed it (0: before the window)
    fn constant(&mut self, k: usize, reg: usize) -> Option<(u64, u64)> {
        match self.regs[reg] {
            Sym::Const(v, at) => Some((v, at)),
            _ => self.constant_at_start(k, reg).map(|v| (v, 0)),
        }
    }

    fn step(&mut self, k: usize) {
        let inf = self.search.at(k);
        let w = inf.word;
        for r in (0..31).filter(|&r| inf.sets(r)) {
            self.reloaded[r] = None
        }
        // before this instruction: a table load may overwrite its own index (`ldrh w1, [x23, w1, uxtw #1]`)
        let compared = self.compared;
        // `mov wd, ws` and `mov xd, xs` copy the register; any other definition removes it
        let copy = w & 0x7FE0_FFE0 == 0x2A00_03E0 && (compared >> rm(w)) & 1 == 1;
        self.compared = if copy { compared | (1 << rd(w)) } else { compared & !(inf.defs as u32) };

        if is_cmp_imm(w) {
            self.last_cmp = Some((k, imm12(w), rn(w)))
        } else if is_cond_branch(w) {
            self.range_check(k)
        } else if let Some((r, v)) = inf.konst {
            self.regs[usize::from(r)] = Sym::Const(v, self.search.text.addr(k))
        } else if is_add_imm(w) && rd(w) != 31 {
            let base = self.constant(k, rn(w));
            self.regs[rd(w)] = base.map_or(Sym::Unknown, |(c, at)| Sym::Const(c.wrapping_add(imm12(w)), at))
        } else if is_mov(w) && rd(w) != 31 {
            let zero = rm(w) == 31;
            self.regs[rd(w)] = if zero { Sym::Unknown } else { self.regs[rm(w)] };
            self.reloaded[rd(w)] = if zero { None } else { self.reloaded[rm(w)] }
        } else if !self.stack_access(k) {
            if inf.sets(31) || matches!(inf.ctl, Ctl::Call(_) | Ctl::CallReg(_)) {
                self.slots.clear()
            }
            if w & 0xFFC0_0000 == 0xF940_0000 && rd(w) != 31 {
                self.load_slot(k)
            } else if w & 0x3F20_0C00 == 0x3820_0800 && (w >> 26) & 1 == 0 && rd(w) != 31 {
                self.load_entry(k, compared)
            } else if is_add_reg(w) && rd(w) != 31 {
                self.regs[rd(w)] = self.add(k)
            } else {
                let call = matches!(inf.ctl, Ctl::Call(_) | Ctl::CallReg(_));
                // x0-x18 and x30 do not survive a call
                let clobbered = inf.defs as u32 | if call { 0x4007_FFFF } else { 0 };
                for r in (0..31).filter(|r| (clobbered >> r) & 1 == 1) {
                    self.regs[r] = Sym::Unknown;
                    self.reloaded[r] = None
                }
            }
        }
    }

    /// b.cond after a compare
    fn range_check(&mut self, k: usize) {
        let inf = self.search.at(k);
        let Some((_, imm, reg)) = self.last_cmp.filter(|c| k - c.0 <= 4) else { return };
        // b.hi and b.hs skip the table code when out of range; b.ls and b.lo jump forward to it when in range
        let text = self.search.text;
        let forward = matches!(inf.ctl, Ctl::Cond(t) if t > text.addr(k) && t <= text.addr(self.end));
        match inf.word & 15 {
            HI => self.set_limit(imm + 1, reg),
            HS => self.set_limit(imm, reg),
            LS if forward => self.set_limit(imm + 1, reg),
            LO if forward => self.set_limit(imm, reg),
            _ => {}
        }
    }

    /// loads and stores of 64-bit stack slots; false if instruction `k` is not one
    fn stack_access(&mut self, k: usize) -> bool {
        let w = self.search.at(k).word;
        if rn(w) != 31 || (w >> 25) & 5 != 4 {
            return false;
        }
        let (single, pair) = (imm12(w) * 8, pair_offset(w));
        match w & 0xFFC0_0000 {
            0xF900_0000 => self.store(single, rd(w)),
            0xA900_0000 => {
                self.store(pair, rd(w));
                self.store(pair.wrapping_add(8), rt2(w))
            }
            0xF940_0000 => {
                self.reload(single, rd(w));
                // a constant spilled before the window
                if rd(w) != 31 && !self.slots.contains_key(&single) {
                    if let Some(c) = self.search.slot_constant(self.search.text.addr(k), single) {
                        self.regs[rd(w)] = Sym::Const(c, 0)
                    }
                }
            }
            0xA940_0000 => {
                self.reload(pair, rd(w));
                self.reload(pair.wrapping_add(8), rt2(w))
            }
            // any other access through sp (or writeback): forget the slots
            _ => {
                self.slots.clear();
                return false;
            }
        }
        true
    }
    fn store(&mut self, slot: u64, reg: usize) {
        self.slots.insert(slot, if reg == 31 { Sym::Unknown } else { self.regs[reg] });
    }
    fn reload(&mut self, slot: u64, reg: usize) {
        if reg == 31 {
            return;
        }
        let known = self.slots.get(&slot).copied();
        self.regs[reg] = known.unwrap_or(Sym::Unknown);
        if known.is_none() {
            self.reloaded[reg] = Some(slot)
        }
    }

    /// ldr xd, [xn, #imm]: `goto *tbl[k]` with a constant k loads one slot of a label table
    fn load_slot(&mut self, k: usize) {
        let w = self.search.at(k).word;
        self.regs[rd(w)] = match self.constant(k, rn(w)).map(|(c, at)| (c.wrapping_add(imm12(w) * 8), at == 0)) {
            Some((addr, hoisted)) if self.search.text.elf.readonly(addr, 8) => Sym::Slot { addr, hoisted },
            _ => Sym::Unknown,
        }
    }

    /// a load with a register index; `compared`: `self.compared` before this instruction
    fn load_entry(&mut self, k: usize, compared: u32) {
        let w = self.search.at(k).word;
        let index = rm(w);
        let (size, opc) = (w >> 30, (w >> 22) & 3);
        let scaled = (w >> 12) & 1 == 1 || size == 0;
        let base = self.constant(k, rn(w));
        let guarded = if base.is_none() && size < 3 && scaled { self.guarded_base(k) } else { None };
        // the compare says nothing about later loads (their index may be what this one loads)
        let tested = if compared == 0 { guarded.is_some() } else { (compared >> index) & 1 == 1 };
        let limit = self.limit.filter(|_| tested);
        self.compared = 0;
        let ext = match (w >> 13) & 7 {
            2 => Some(IndexExt::U32),
            6 => Some(IndexExt::I32),
            3 => Some(IndexExt::U64),
            7 => Some(IndexExt::I64),
            _ => None,
        };
        let load = self.search.text.addr(k);
        let table_index =
            ext.filter(|_| index != 31 && guarded.is_none()).map(|ext| TableIndex { reg: index as u8, ext, load });
        let Some((tbl, at)) = base.or(guarded).filter(|_| scaled && matches!(opc, 1 | 2)) else {
            self.regs[rd(w)] = Sym::Unknown;
            return;
        };
        self.regs[rd(w)] =
            Sym::Load(Load { tbl, esize: 1 << size, signed: opc == 2, hoisted: at == 0, index: table_index, limit });
        let from_start = !self.search.text.infos[self.start..k].iter().any(|i| i.sets(index));
        self.index_at_start = from_start.then_some(index)
    }

    /// The table base for a load at the start of the window. A range check may branch over a non-returning error call,
    /// whose apparent fall-through can hide a constant on the guarded edge. Use that edge only for discovering relative
    /// targets, never for dispatch by index.
    fn guarded_base(&mut self, k: usize) -> Option<(u64, u64)> {
        let (search, w) = (self.search, self.search.at(k).word);
        if k != self.start || rn(w) == 31 || rm(w) == 31 {
            return None;
        }
        let [branch] = search.preds.get(&search.text.addr(k))?.as_slice() else { return None };
        let j = search.text.index(*branch);
        let cc = search.at(j).word;
        if j == 0 || !is_cond_branch(cc) || !matches!(cc & 15, LO | LS) {
            return None;
        }
        let cmp = search.at(j - 1).word;
        if cmp & 0x7FC0_03FF != 0x7100_001F | ((rm(w) as u32) << 5) {
            return None;
        }
        let count = imm12(cmp) + u64::from(cc & 15 == LS);
        let base = search.constant_above(*branch, rn(w))?;
        if count == 0 || !search.text.elf.readonly(base, count << (w >> 30)) {
            return None;
        }
        self.limit = Some(count);
        Some((base, 0))
    }

    /// add xd, xn, xm: a table entry plus its anchor
    fn add(&mut self, k: usize) -> Sym {
        let w = self.search.at(k).word;
        let extended = w & 0x0020_0000 != 0;
        let option = (w >> 13) & 7;
        // sxtb, sxth and sxtw (4..6) and their unsigned forms (0..2) override how the entry was loaded
        let signed = (extended && option & 3 != 3).then_some(option >= 4);
        if !extended && (w >> 22) & 3 != 0 {
            return Sym::Unknown;
        }
        let shift = (if extended { (w >> 10) & 7 } else { (w >> 10) & 63 }) as u8;
        match (self.regs[rn(w)], self.regs[rm(w)]) {
            (_, Sym::Load(load)) => {
                let load = Load { signed: signed.unwrap_or(load.signed), ..load };
                let anchor = self.constant(k, rn(w));
                anchor.map_or(Sym::Unknown, |(anchor, at)| Sym::Target { load, anchor, shift, anchor_insn: at })
            }
            (Sym::Load(load), Sym::Const(anchor, at)) if shift == 0 && !extended => {
                Sym::Target { load, anchor, shift, anchor_insn: at }
            }
            _ => Sym::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::Elf;
    use crate::testutil::{asm::*, unwind_tables, TestElf, DATA, TEXT};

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

    #[test]
    fn a_plain_indirect_jump_is_not_a_table() {
        let tables = resolve(&[ldr_imm(16, 0, 0), br(16), RET], &[]);
        assert!(tables.sites.is_empty() && tables.unresolved.is_empty());
    }
}
