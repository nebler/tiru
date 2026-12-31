//! Loop functions.
//!
//! A long-running loop inside one activation never leaves V8's baseline code: Wasm has no on-stack replacement, so an
//! interpreter's dispatch loop (luaV_execute, sqlite3VdbeExec, jq_next, ...) keeps running Liftoff code for the whole
//! activation even after TurboFan has compiled the function. So the dispatch loop of a big function becomes a Wasm
//! function of its own (a "loop function": a new entry block, then everything reachable from the loop header), and the
//! rest of the function tail-calls it where it entered the loop. The loop counts its back-edges, and every
//! `Config::reentry_period` of them stores its dirty registers and tail-calls itself, which runs whatever code V8 has
//! installed for it by then. A shared dispatch block's jump target and index are passed through globals (see
//! `module::OwnGlobals`).
use crate::cfg::{fix_irreducible, share_tables, Dominators, Structure};
use crate::dataflow::Flow;
use crate::types::{Block, Callee, Edge, Func, Term};
use crate::Prog;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// loops with fewer blocks stay in their function
const MIN_BLOCKS: usize = 40;

/// one Wasm function to emit: a guest function (minus its loop function, if split) or a loop function
pub(crate) struct Unit {
    pub(crate) f: Func,
    /// Wasm function index
    pub(crate) idx: u32,
    /// The function starts with a `Term::Resume` block, and re-enters itself from the back-edges to this loop header.
    pub(crate) header: Option<usize>,
    /// Wasm function index of the loop function that `Callee::LoopFn` stands for
    pub(crate) loop_fn: Option<u32>,
    pub(crate) is_loop: bool,
    /// an irreducible region was repaired
    pub(crate) repaired: bool,
    /// number of blocks: in a guest function, as discovered
    pub(crate) blocks: usize,
}

#[derive(Default)]
pub(crate) struct PlanStats {
    pub(crate) shared_tables: u32,
    pub(crate) repaired: u32,
    pub(crate) dispatch_blocks: u32,
    pub(crate) reentry: u32,
}

/// Restructure all guest functions (shared jump tables, irreducible regions, loop function split) into the units to
/// emit. Unit k has Wasm function index `first` + k; the loop functions come after the guest functions.
pub(crate) fn plan(prog: &Prog, funcs: Vec<Func>, first: u32) -> (Vec<Unit>, PlanStats) {
    let mut stats = PlanStats::default();
    let mut units: Vec<Unit> = Vec::with_capacity(funcs.len());
    let mut loops: Vec<Unit> = Vec::new();
    let loop_base = first + funcs.len() as u32;
    for (f, idx) in funcs.into_iter().zip(first..) {
        let blocks = f.blocks.len();
        let (f, repaired) = restructure(prog, f, &mut stats);
        let loop_idx = loop_base + loops.len() as u32;
        let whole = |f| Unit { f, idx, header: None, loop_fn: None, is_loop: false, repaired, blocks };
        match split(prog, &f) {
            Split::None => units.push(whole(f)),
            Split::SelfLoop(f) => {
                stats.reentry += 1;
                units.push(Unit { header: Some(1), ..whole(f) })
            }
            Split::Loop { outer, body } => {
                stats.reentry += 1;
                units.push(Unit { loop_fn: Some(loop_idx), ..whole(outer) });
                let blocks = body.blocks.len();
                loops.push(Unit { idx: loop_idx, header: Some(1), is_loop: true, blocks, ..whole(body) })
            }
        }
    }
    units.extend(loops);
    (units, stats)
}

/// share jump-table dispatch and make the function reducible; returns whether it was not
fn restructure(prog: &Prog, mut f: Func, stats: &mut PlanStats) -> (Func, bool) {
    if prog.cfg.share_tables {
        if let Some(shared) = share_tables(&f, &prog.tables) {
            stats.shared_tables += 1;
            f = shared
        }
    }
    let repair = !prog.cfg.dispatch && prog.cfg.repair_irreducible && Structure::new(&f).is_none();
    if repair {
        stats.repaired += 1;
        stats.dispatch_blocks += fix_irreducible(&mut f);
        f.link()
    }
    (f, repair)
}

enum Split {
    None,
    /// the function is its own loop function
    SelfLoop(Func),
    Loop {
        outer: Func,
        body: Func,
    },
}

fn split(prog: &Prog, f: &Func) -> Split {
    let cfg = prog.cfg;
    if !cfg.reentry || cfg.dispatch || cfg.eager_flush || prog.seeds.continuations.contains(&f.entry) {
        return Split::None;
    }
    let Some(header) = big_loop_header(f, MIN_BLOCKS) else { return Split::None };
    let body = loop_body(f, header);
    if !viable(prog, &body) {
        Split::None
    } else if header == 0 && cfg.tailcalls {
        Split::SelfLoop(body)
    } else {
        // (without tail calls, a loop at the entry still needs a caller to drive it)
        cut_loop(f, header).map_or(Split::None, |outer| Split::Loop { outer, body })
    }
}

/// whether a loop function (with header block 1) can be emitted: no flags are live at the header, and it is reducible
/// with the header as a loop header. None of this depends on the call summaries.
fn viable(prog: &Prog, body: &Func) -> bool {
    !Flow::analyze(prog, body, Some(1), None, 0).flags_at_header
        && Structure::new(body).is_some_and(|structure| structure.is_loop[1])
}

/// the header of the dispatch loop among the natural loops of at least `min` blocks: the innermost one around the
/// widest jump table, else the largest one that contains no other such loop's header (an interpreter's
/// per-instruction loop, not the call/return loop around it)
pub(crate) fn big_loop_header(f: &Func, min: usize) -> Option<usize> {
    if f.blocks.len() < min {
        return None;
    }
    let dom = Dominators::new(f);
    // natural loop of each header: blocks that reach a back-edge source without passing the header
    let mut loops: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (x, b) in f.blocks.iter().enumerate().filter(|&(x, _)| dom.is_reachable(x)) {
        for &h in b.succs.iter().filter(|&&h| dom.dominates(h, x)) {
            let body = loops.entry(h).or_insert_with(|| BTreeSet::from([h]));
            let mut work = vec![x];
            while let Some(y) = work.pop() {
                if body.insert(y) {
                    work.extend(dom.preds[y].iter().copied().filter(|&p| dom.is_reachable(p)))
                }
            }
        }
    }
    loops.retain(|_, body| body.len() >= min);
    // an interpreter's loop is the innermost one around its biggest jump table (the opcode switch)
    let width = |body: &BTreeSet<usize>| {
        let tables = body.iter().map(|&x| &f.blocks[x]).filter(|b| matches!(b.term, Term::Table { .. }));
        tables.map(|b| b.succs.len()).max().unwrap_or(0)
    };
    let widest = loops.values().map(width).max().unwrap_or(0);
    let header = if widest >= 8 {
        loops.iter().filter(|(_, body)| width(body) == widest).min_by_key(|(&h, body)| (body.len(), h))
    } else {
        let innermost =
            |h: usize, body: &BTreeSet<usize>| !loops.keys().any(|&other| other != h && body.contains(&other));
        loops.iter().filter(|(&h, body)| innermost(h, body)).max_by_key(|(&h, body)| (body.len(), Reverse(h)))
    };
    header.map(|(&h, _)| h)
}

/// the loop function for the loop with this header: a new entry block, then everything reachable from the header
/// (block 1)
pub(crate) fn loop_body(f: &Func, header: usize) -> Func {
    restrict(f, header, vec![Block::synthetic(Term::Resume(Edge::Blk(1)))])
}

/// `prefix`, followed by the blocks of `f` reachable from `root` (`root` first), renumbered
fn restrict(f: &Func, root: usize, prefix: Vec<Block>) -> Func {
    let mut reachable = vec![false; f.blocks.len()];
    reachable[root] = true;
    let mut work = vec![root];
    while let Some(x) = work.pop() {
        for &y in &f.blocks[x].succs {
            if !reachable[y] {
                reachable[y] = true;
                work.push(y)
            }
        }
    }
    let others = (0..f.blocks.len()).filter(|&k| reachable[k] && k != root);
    let order: Vec<usize> = std::iter::once(root).chain(others).collect();
    let mut number = vec![0; f.blocks.len()];
    for (&k, new) in order.iter().zip(prefix.len()..) {
        number[k] = new
    }
    let mut blocks = prefix;
    for k in order {
        let mut b = f.blocks[k].clone();
        for e in b.term.edges_mut() {
            if let Edge::Blk(k) | Edge::Via(k, _) = e {
                *k = number[*k]
            }
        }
        for slot in b.term.slots_mut() {
            *slot = number[*slot]
        }
        blocks.push(b)
    }
    let mut g = Func { entry: f.entry, blocks };
    g.link();
    g
}

/// `f` with every edge into block `header` turned into a tail call of the loop function, minus the blocks only the loop
/// reaches; None if a jump table or a dispatch switch targets the header directly
pub(crate) fn cut_loop(f: &Func, header: usize) -> Option<Func> {
    let enter = Edge::Tail(Callee::LoopFn);
    // only the call is left (at the guest function's index, for direct calls and the indirect-call table)
    if header == 0 {
        return Some(Func { entry: f.entry, blocks: vec![Block::synthetic(Term::Jump(enter))] });
    }
    let mut g = f.clone();
    for b in &mut g.blocks {
        for e in b.term.edges_mut().filter(|e| **e == Edge::Blk(header)) {
            *e = enter
        }
        if b.term.slots_mut().any(|slot| *slot == header) {
            return None;
        }
    }
    g.link();
    Some(restrict(&g, 0, Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{block_addr, cond, func, jump, table, trace};
    use crate::types::TableSrc;

    /// an interpreter: entry 0, call/return loop 1..n-1 around the dispatch loop 2..n-2, whose block 2 is a table
    fn interpreter(n: usize) -> Func {
        let handlers: Vec<usize> = (3..n - 2).collect();
        let mut terms = vec![jump(1), jump(2), table(&handlers)];
        terms.extend(handlers.iter().map(|_| jump(2)));
        terms[n - 3] = jump(n - 2);
        terms.push(cond(1, n - 1));
        terms.push(Term::Ret(30));
        assert_eq!(terms.len(), n);
        func(terms)
    }

    #[test]
    fn the_header_is_the_loop_around_the_widest_table() {
        let f = interpreter(50);
        assert_eq!(big_loop_header(&f, 40), Some(2));
        assert_eq!(big_loop_header(&f, 60), None, "the function is too small");
        assert_eq!(big_loop_header(&func(vec![cond(0, 1), Term::Ret(30)]), 1), Some(0));
    }

    #[test]
    fn without_a_wide_table_the_largest_innermost_loop_counts() {
        // 1 { 2 { 3 } 4 { 5 6 } } 7
        let f =
            func(vec![jump(1), jump(2), jump(3), cond(2, 4), jump(5), jump(6), cond(4, 7), cond(1, 8), Term::Ret(30)]);
        assert_eq!(big_loop_header(&f, 2), Some(4));
        assert_eq!(big_loop_header(&f, 4), Some(1), "only the outer loop is big enough");
    }

    #[test]
    fn outlining_a_loop_keeps_the_behaviour() {
        let f = interpreter(50);
        let outer = cut_loop(&f, 2).unwrap();
        let body = loop_body(&f, 2);
        // the entry and block 1, whose edge to the loop is a tail call now
        assert_eq!(outer.blocks.len(), 2);
        assert!(matches!(outer.blocks[1].term, Term::Jump(Edge::Tail(Callee::LoopFn))));
        assert!(body.blocks[0].is_synthetic() && matches!(body.blocks[0].term, Term::Resume(Edge::Blk(1))));
        assert_eq!(body.blocks[1].start, block_addr(2));
        assert!(Structure::new(&body).unwrap().is_loop[1]);
        for seed in 1..=20 {
            assert_eq!(trace(&f, &f, None, seed), trace(&f, &outer, Some(&body), seed));
        }
    }

    #[test]
    fn a_loop_that_a_table_enters_is_not_cut() {
        let mut f = interpreter(50);
        f.blocks[0].term = table(&[1, 2]);
        f.link();
        assert!(cut_loop(&f, 2).is_none());
        assert!(cut_loop(&f, 1).is_none());
        assert!(cut_loop(&f, 3).is_none(), "a handler");
    }

    #[test]
    fn a_loop_at_the_entry_leaves_only_the_call() {
        let f = func(vec![cond(0, 1), Term::Ret(30)]);
        let outer = cut_loop(&f, 0).unwrap();
        assert_eq!(outer.blocks.len(), 1);
        assert!(matches!(outer.blocks[0].term, Term::Jump(Edge::Tail(Callee::LoopFn))));
    }

    #[test]
    fn numbering_follows_the_kept_blocks() {
        let f = func(vec![jump(3), Term::Ret(30), Term::Ret(29), table(&[4, 2]), jump(3)]);
        let g = loop_body(&f, 3);
        let starts: Vec<u64> = g.blocks.iter().map(|b| b.start).collect();
        assert_eq!(starts, [0, block_addr(3), block_addr(2), block_addr(4)]);
        let Term::Table { src: TableSrc::Reg(9), slots, .. } = &g.blocks[1].term else { panic!() };
        assert_eq!(*slots, [(block_addr(2), 2), (block_addr(4), 3)].into());
    }
}
