//! The control-flow graph every phase after the scan works on.
use std::collections::{BTreeMap, HashSet};

/// the target of a tail call
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Callee {
    /// the code at a guest address
    Guest(u64),
    /// the loop function split off this function (see `reentry`)
    LoopFn,
}

/// where control goes when it leaves a block. Block numbers are indices into `Func::blocks`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Edge {
    Blk(usize),
    Tail(Callee),
    /// to the `Term::Switch` block with this number, which continues at its n-th target
    Via(usize, u32),
}

impl Edge {
    /// the block it leads to
    pub(crate) fn block(self) -> Option<usize> {
        match self {
            Edge::Blk(k) | Edge::Via(k, _) => Some(k),
            Edge::Tail(_) => None,
        }
    }
    pub(crate) fn is_tail(self) -> bool {
        matches!(self, Edge::Tail(_))
    }
    /// the guest address it tail-calls
    pub(crate) fn tail_address(self) -> Option<u64> {
        match self {
            Edge::Tail(Callee::Guest(t)) => Some(t),
            _ => None,
        }
    }
}

/// where a jump-table dispatch finds the guest address to jump to
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TableSrc {
    Reg(u8),
    /// a local that every `Term::TableJump` to this shared dispatch block sets
    Shared,
}

/// how a table load extends its index register to 64 bits
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IndexExt {
    U32,
    I32,
    U64,
    I64,
}

/// A jump table's guest index. The table load, which is in the same block, saves its index register to a local, and
/// the dispatch switches on that, so the br_table has one entry per table entry instead of one per 4 bytes of the
/// code the targets span (V8's compile time grows faster than linearly in that).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Index {
    pub(crate) ext: IndexExt,
    /// target block per index (None: a target outside the function)
    pub(crate) slots: Vec<Option<usize>>,
}

/// how a block ends
#[derive(Clone, Debug)]
pub(crate) enum Term {
    Jump(Edge),
    /// taken, not taken
    Cond(Edge, Edge),
    /// the entry of a loop function: load the state passed by `reentry`, then continue
    Resume(Edge),
    /// a resolved jump table: target blocks by guest address
    Table {
        src: TableSrc,
        slots: BTreeMap<u64, usize>,
        index: Option<Index>,
    },
    /// an indirect branch to anywhere
    IndTail(u8),
    Ret(u8),
    Trap,
    /// after a call that does not return
    Halt,
    /// a dispatch block that the translator added: continue at the target an `Edge::Via` selected
    Switch(Vec<usize>),
    /// an indirect branch through a shared dispatch block: pass on the target in this register
    TableJump(u8, Edge),
}

impl Term {
    /// its edges, except for the targets of tables and switches
    pub(crate) fn edges(&self) -> impl Iterator<Item = Edge> {
        let (a, b) = match *self {
            Term::Jump(e) | Term::TableJump(_, e) | Term::Resume(e) => (Some(e), None),
            Term::Cond(x, y) => (Some(x), Some(y)),
            _ => (None, None),
        };
        a.into_iter().chain(b)
    }
    pub(crate) fn edges_mut(&mut self) -> impl Iterator<Item = &mut Edge> {
        let (a, b) = match self {
            Term::Jump(e) | Term::TableJump(_, e) | Term::Resume(e) => (Some(e), None),
            Term::Cond(x, y) => (Some(x), Some(y)),
            _ => (None, None),
        };
        a.into_iter().chain(b)
    }
    /// the block numbers in tables and switches
    pub(crate) fn slots_mut(&mut self) -> Box<dyn Iterator<Item = &mut usize> + '_> {
        match self {
            Term::Table { slots, index, .. } => {
                let indexed = index.iter_mut().flat_map(|x| x.slots.iter_mut().flatten());
                Box::new(slots.values_mut().chain(indexed))
            }
            Term::Switch(targets) => Box::new(targets.iter_mut()),
            _ => Box::new(std::iter::empty()),
        }
    }
    /// successor blocks, each once
    pub(crate) fn succs(&self) -> Vec<usize> {
        let mut seen = HashSet::new();
        match self {
            Term::Table { slots, .. } => slots.values().copied().filter(|&k| seen.insert(k)).collect(),
            Term::Switch(targets) => targets.iter().copied().filter(|&k| seen.insert(k)).collect(),
            _ => self.edges().filter_map(Edge::block).collect(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Block {
    /// guest addresses; both are 0 in blocks that the translator added
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) term: Term,
    /// the last instruction is the branch that `term` stands for (not a fall-through or a call)
    pub(crate) has_term_insn: bool,
    /// `term.succs()`, kept up to date by `Func::link`
    pub(crate) succs: Vec<usize>,
}

/// the addresses of the instruction words in [start, end)
fn words(start: u64, end: u64) -> impl DoubleEndedIterator<Item = u64> {
    (0..((end - start) / 4) as usize).map(move |k| start + 4 * k as u64)
}

impl Block {
    pub(crate) fn synthetic(term: Term) -> Block {
        let succs = term.succs();
        Block { start: 0, end: 0, term, has_term_insn: false, succs }
    }
    pub(crate) fn is_synthetic(&self) -> bool {
        self.start == self.end
    }
    /// the address of the last instruction
    pub(crate) fn last(&self) -> u64 {
        self.end.wrapping_sub(4)
    }
    /// addresses of all instructions
    pub(crate) fn insns(&self) -> impl DoubleEndedIterator<Item = u64> {
        words(self.start, self.end)
    }
    /// addresses of the instructions before the terminator
    pub(crate) fn body(&self) -> impl DoubleEndedIterator<Item = u64> {
        words(self.start, if self.has_term_insn { self.last() } else { self.end })
    }
}

/// a function: `blocks[0]` is its entry, and all blocks are reachable from there
#[derive(Clone, Debug)]
pub(crate) struct Func {
    pub(crate) entry: u64,
    pub(crate) blocks: Vec<Block>,
}

impl Func {
    /// recompute the successor lists from the terminators
    pub(crate) fn link(&mut self) {
        for b in &mut self.blocks {
            b.succs = b.term.succs()
        }
    }
    pub(crate) fn preds(&self) -> Vec<Vec<usize>> {
        let mut preds = vec![Vec::new(); self.blocks.len()];
        for (x, b) in self.blocks.iter().enumerate() {
            for &s in &b.succs {
                preds[s].push(x)
            }
        }
        preds
    }
}
