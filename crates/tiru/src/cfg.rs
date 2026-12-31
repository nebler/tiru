//! Control-flow graph analysis and repair: dominators, the block structure that Wasm needs, shared jump-table
//! dispatch and irreducible regions.
use crate::tables::Tables;
use crate::types::{Block, Edge, Func, Index, TableSrc, Term};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};

/// dominator tree of the blocks reachable from block 0
pub(crate) struct Dominators {
    /// position in reverse postorder (None: not reachable)
    pub(crate) rpo: Vec<Option<usize>>,
    pub(crate) preds: Vec<Vec<usize>>,
    /// immediate dominator; block 0 has itself
    idom: Vec<Option<usize>>,
}

impl Dominators {
    pub(crate) fn new(f: &Func) -> Dominators {
        let n = f.blocks.len();
        let mut postorder: Vec<usize> = Vec::with_capacity(n);
        let mut seen = vec![false; n];
        seen[0] = true;
        let mut path: Vec<(usize, usize)> = vec![(0, 0)];
        while let Some((x, next)) = path.last_mut() {
            match f.blocks[*x].succs.get(*next) {
                Some(&y) => {
                    *next += 1;
                    if !seen[y] {
                        seen[y] = true;
                        path.push((y, 0))
                    }
                }
                None => {
                    postorder.push(*x);
                    path.pop();
                }
            }
        }
        let order: Vec<usize> = postorder.into_iter().rev().collect();
        let mut rpo = vec![None; n];
        for (i, &b) in order.iter().enumerate() {
            rpo[b] = Some(i)
        }
        let preds = f.preds();
        // Cooper, Harvey and Kennedy: walk up to the common dominator of all predecessors until nothing changes
        let mut idom: Vec<Option<usize>> = vec![None; n];
        idom[0] = Some(0);
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &order[1..] {
                let up = |x: usize| idom[x].expect("processed block");
                let new = preds[b].iter().copied().filter(|&p| idom[p].is_some()).reduce(|mut y, mut x| {
                    while x != y {
                        while rpo[x] > rpo[y] {
                            x = up(x)
                        }
                        while rpo[y] > rpo[x] {
                            y = up(y)
                        }
                    }
                    x
                });
                if idom[b] != new {
                    idom[b] = new;
                    changed = true
                }
            }
        }
        Dominators { rpo, preds, idom }
    }

    pub(crate) fn is_reachable(&self, x: usize) -> bool {
        self.rpo[x].is_some()
    }
    pub(crate) fn dominates(&self, a: usize, mut b: usize) -> bool {
        while a != b {
            match self.idom[b] {
                Some(up) if up != b => b = up,
                _ => return false,
            }
        }
        true
    }
}

/// How the blocks of a reducible function nest: every block is emitted inside its immediate dominator, a loop header
/// opens a Wasm loop, and a block that several forward edges reach follows a Wasm block that they branch out of
/// (Ramsey, "Beyond Relooper").
pub(crate) struct Structure {
    rpo: Vec<Option<usize>>,
    /// the merge blocks that a block immediately dominates, outermost first
    pub(crate) kids: Vec<Vec<usize>>,
    pub(crate) is_merge: Vec<bool>,
    pub(crate) is_loop: Vec<bool>,
}

impl Structure {
    /// None if the function is irreducible
    pub(crate) fn new(f: &Func) -> Option<Structure> {
        let n = f.blocks.len();
        let dom = Dominators::new(f);
        let mut is_loop = vec![false; n];
        let mut is_merge = vec![false; n];
        let mut entered = vec![false; n];
        for (x, b) in f.blocks.iter().enumerate().filter(|&(x, _)| dom.is_reachable(x)) {
            let multiway = matches!(b.term, Term::Table { .. } | Term::Switch(_));
            for &s in &b.succs {
                if dom.rpo[s] <= dom.rpo[x] {
                    if !dom.dominates(s, x) {
                        return None;
                    }
                    is_loop[s] = true
                } else {
                    is_merge[s] |= multiway || entered[s];
                    entered[s] = true
                }
            }
        }
        let mut kids: Vec<Vec<usize>> = vec![Vec::new(); n];
        for b in (1..n).filter(|&b| is_merge[b]) {
            if let Some(d) = dom.idom[b] {
                kids[d].push(b)
            }
        }
        for k in &mut kids {
            k.sort_by_key(|&b| Reverse(dom.rpo[b]))
        }
        Some(Structure { rpo: dom.rpo, kids, is_merge, is_loop })
    }

    pub(crate) fn is_back_edge(&self, from: usize, to: usize) -> bool {
        self.rpo[to] <= self.rpo[from]
    }
}

/// the strongly connected components (Tarjan) of the subgraph induced by `nodes`, ignoring edges into `cut`
fn components(f: &Func, nodes: &[usize], inside: &[bool], cut: &[bool]) -> Vec<Vec<usize>> {
    let n = f.blocks.len();
    let mut index: Vec<Option<usize>> = vec![None; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut out = Vec::new();
    let mut next = 0;
    for &root in nodes {
        if index[root].is_some() {
            continue;
        }
        let mut path: Vec<(usize, usize)> = Vec::new();
        let mut enter = Some(root);
        loop {
            if let Some(v) = enter.take() {
                index[v] = Some(next);
                low[v] = next;
                next += 1;
                stack.push(v);
                on_stack[v] = true;
                path.push((v, 0));
            }
            let Some((v, i)) = path.last_mut() else { break };
            let v = *v;
            if let Some(&w) = f.blocks[v].succs.get(*i) {
                *i += 1;
                if !inside[w] || cut[w] {
                    continue;
                }
                match index[w] {
                    None => enter = Some(w),
                    Some(iw) if on_stack[w] => low[v] = low[v].min(iw),
                    Some(_) => {}
                }
                continue;
            }
            path.pop();
            if let Some(&(u, _)) = path.last() {
                low[u] = low[u].min(low[v])
            }
            if index[v] == Some(low[v]) {
                let start = stack.iter().rposition(|&w| w == v).expect("component root is on the stack");
                let component: Vec<usize> = stack.drain(start..).rev().collect();
                for &w in &component {
                    on_stack[w] = false
                }
                out.push(component);
            }
        }
    }
    out
}

/// a strongly connected region and the blocks where control enters it
struct Region {
    blocks: Vec<usize>,
    entries: Vec<usize>,
}

/// the loops among `nodes`; `top`: `nodes` is the whole function, which control enters at block 0
fn regions(f: &Func, nodes: &[usize], cut: &[bool], top: bool) -> Vec<Region> {
    let mask = |blocks: &[usize]| {
        let mut set = vec![false; f.blocks.len()];
        for &x in blocks {
            set[x] = true
        }
        set
    };
    let mut out = Vec::new();
    for blocks in components(f, nodes, &mask(nodes), cut) {
        if let [x] = blocks[..] {
            if cut[x] || !f.blocks[x].succs.contains(&x) {
                continue;
            }
        }
        let inside = mask(&blocks);
        let mut entries: Vec<usize> = Vec::new();
        for &u in nodes.iter().filter(|&&u| !inside[u]) {
            for &v in &f.blocks[u].succs {
                if inside[v] && !cut[v] && !entries.contains(&v) {
                    entries.push(v)
                }
            }
        }
        if top && inside[0] && !entries.contains(&0) {
            entries.push(0)
        }
        out.push(Region { blocks, entries })
    }
    out
}

/// the entries of an outermost strongly connected region that has more than one
fn find_multi_entry(f: &Func) -> Option<Vec<usize>> {
    let all: Vec<usize> = (0..f.blocks.len()).collect();
    let mut cut = vec![false; all.len()];
    let mut work = regions(f, &all, &cut, true);
    work.reverse();
    while let Some(Region { blocks, mut entries }) = work.pop() {
        if entries.len() > 1 {
            entries.sort_unstable();
            return Some(entries);
        }
        // a loop with one header: without the edges to the header, only the loops nested in it remain
        if let Some(&header) = entries.first() {
            cut[header] = true;
            work.extend(regions(f, &blocks, &cut, false).into_iter().rev())
        }
    }
    None
}

/// how many regions `fix_irreducible` repairs before it gives up on a function
const MAX_REPAIRS: u32 = 200;

/// Make the CFG reducible: route every edge into a multi-entry region through one dispatch block. Returns the number
/// of dispatch blocks.
pub(crate) fn fix_irreducible(f: &mut Func) -> u32 {
    let mut rounds = 0;
    loop {
        f.link();
        let Some(entries) = find_multi_entry(f) else { return rounds };
        rounds += 1;
        if rounds > MAX_REPAIRS {
            return rounds;
        }
        // (block 0 stays the function's entry, also if it is one of the region's)
        let dispatch = f.blocks.len();
        f.blocks.push(Block::synthetic(Term::Switch(entries.clone())));
        let via = |k: usize| entries.iter().position(|&e| e == k).map(|i| Edge::Via(dispatch, i as u32));
        for x in 0..dispatch {
            for e in f.blocks[x].term.edges_mut() {
                if let Edge::Blk(k) = *e {
                    *e = via(k).unwrap_or(*e)
                }
            }
            // Tables and switches hold block numbers, so their edges go through a block that jumps to the dispatch
            // block. One shared by blocks inside and outside the region would itself become a second entry.
            let first = f.blocks.len();
            let mut added: Vec<Block> = Vec::new();
            let mut trampolines: HashMap<usize, usize> = HashMap::new();
            for slot in f.blocks[x].term.slots_mut() {
                if let Some(e) = via(*slot) {
                    *slot = *trampolines.entry(*slot).or_insert_with(|| {
                        added.push(Block::synthetic(Term::Jump(e)));
                        first + added.len() - 1
                    })
                }
            }
            f.blocks.extend(added);
        }
    }
}

/// a block that ends in a table dispatch, and its targets
type Site<'a> = (usize, &'a BTreeMap<u64, usize>);

struct UnionFind(Vec<usize>);

impl UnionFind {
    fn new(n: usize) -> UnionFind {
        UnionFind((0..n).collect())
    }
    fn find(&mut self, mut x: usize) -> usize {
        while self.0[x] != x {
            self.0[x] = self.0[self.0[x]];
            x = self.0[x]
        }
        x
    }
    /// the set of `a` joins the set of `b`
    fn join(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        self.0[a] = b
    }
}

/// Computed-goto interpreters (`goto *tbl[op]` at the end of every handler) give one indirect jump per handler, all
/// through the same table: an all-to-all mesh with one entry per handler, which is irreducible. Route every such site
/// through one shared dispatch block (copy the target into a local, jump to the block, br_table there). The block then
/// dominates every handler and becomes the single loop header. None if no two sites share a target.
pub(crate) fn share_tables(f: &Func, tables: &Tables) -> Option<Func> {
    let sites: Vec<Site> = f
        .blocks
        .iter()
        .enumerate()
        .filter_map(|(k, b)| match &b.term {
            Term::Table { slots, .. } => Some((k, slots)),
            _ => None,
        })
        .collect();
    // Group sites whose target blocks overlap. A merged dispatch block covers the union of the address -> block maps,
    // which is sound because the br_table selects by the actual target address.
    let mut sets = UnionFind::new(sites.len());
    let mut owner: HashMap<usize, usize> = HashMap::new();
    for (i, (_, slots)) in sites.iter().enumerate() {
        for &target in slots.values() {
            let other = *owner.entry(target).or_insert(i);
            sets.join(i, other)
        }
    }
    let mut groups: BTreeMap<usize, Vec<Site>> = BTreeMap::new();
    for (i, &site) in sites.iter().enumerate() {
        groups.entry(sets.find(i)).or_default().push(site)
    }
    groups.retain(|_, members| members.len() >= 2);
    if groups.is_empty() {
        return None;
    }
    let mut g = f.clone();
    for members in groups.into_values() {
        let slots = members.iter().flat_map(|(_, slots)| slots.iter().map(|(&a, &k)| (a, k))).collect();
        // indexed when every member indexes the same table (the usual computed goto: `goto *tbl[op]` everywhere)
        let indexed = |k: usize| -> Option<(&Index, u64)> {
            let Term::Table { index: Some(index), .. } = &f.blocks[k].term else { return None };
            Some((index, tables.sites.get(&f.blocks[k].last())?.tbl))
        };
        let first = indexed(members[0].0);
        let index = first.filter(|_| members.iter().all(|m| indexed(m.0) == first)).map(|(index, _)| index.clone());
        let shared = Edge::Blk(g.blocks.len());
        g.blocks.push(Block::synthetic(Term::Table { src: TableSrc::Shared, slots, index }));
        for (k, _) in members {
            if let Term::Table { src: TableSrc::Reg(reg), .. } = g.blocks[k].term {
                g.blocks[k].term = Term::TableJump(reg, shared)
            }
        }
    }
    g.link();
    Some(g)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{block_addr, cond, func, jump, table, trace, Rng};
    use crate::types::IndexExt;

    fn same_traces(f: &Func, g: &Func) {
        for seed in 1..=20 {
            assert_eq!(trace(f, f, None, seed), trace(f, g, None, seed), "seed {seed}\n{f:#?}\n{g:#?}");
        }
    }
    fn switches(f: &Func) -> usize {
        f.blocks.iter().filter(|b| matches!(b.term, Term::Switch(_))).count()
    }

    #[test]
    fn structure_of_nested_loops_and_merges() {
        // 0 -> 1 { 2 { 3 | 4 } 5 } 6
        let f = func(vec![jump(1), jump(2), cond(3, 4), jump(5), jump(5), cond(2, 6), cond(1, 7), Term::Ret(30)]);
        let s = Structure::new(&f).unwrap();
        let blocks = |flags: &[bool]| (0..flags.len()).filter(|&k| flags[k]).collect::<Vec<_>>();
        assert_eq!(blocks(&s.is_loop), [1, 2]);
        assert_eq!(blocks(&s.is_merge), [5]);
        assert_eq!(s.kids[2], [5]);
        assert!(s.is_back_edge(5, 2) && s.is_back_edge(2, 2) && !s.is_back_edge(2, 5));
    }

    #[test]
    fn dominators_skip_unreachable_blocks() {
        let f = func(vec![cond(1, 2), jump(3), jump(3), Term::Ret(30), jump(3)]);
        let d = Dominators::new(&f);
        assert!(d.dominates(0, 3) && !d.dominates(1, 3) && !d.dominates(4, 3) && !d.dominates(0, 4));
        assert!(!d.is_reachable(4));
        assert!(Structure::new(&f).is_some());
    }

    #[test]
    fn a_loop_with_two_entries_gets_a_dispatch_block() {
        let mut f = func(vec![cond(1, 2), cond(2, 3), jump(1), Term::Ret(30)]);
        let original = f.clone();
        assert!(Structure::new(&f).is_none());
        assert_eq!(fix_irreducible(&mut f), 1);
        assert!(matches!(&f.blocks[4].term, Term::Switch(targets) if *targets == [1, 2]));
        assert!(Structure::new(&f).is_some());
        same_traces(&original, &f);
    }

    /// a table outside the region and one inside need a trampoline each: a shared one would be a second entry
    #[test]
    fn tables_enter_a_region_through_their_own_trampolines() {
        let mut f = func(vec![table(&[1, 2, 3]), cond(2, 3), table(&[1, 3]), Term::Ret(30)]);
        let Term::Table { index, .. } = &mut f.blocks[0].term else { panic!() };
        *index = Some(Index { ext: IndexExt::U32, slots: vec![Some(3), None, Some(1), Some(2)] });
        let original = f.clone();
        assert_eq!(fix_irreducible(&mut f), 1);
        assert!(Structure::new(&f).is_some());
        let Term::Table { slots, index: Some(index), .. } = &f.blocks[0].term else { panic!() };
        assert_eq!(index.slots, [Some(3), None, Some(slots[&block_addr(1)]), Some(slots[&block_addr(2)])]);
        same_traces(&original, &f);
    }

    #[test]
    fn regions_nested_in_a_loop_are_found() {
        // the loop 1..=4 is fine, but the one of 2 and 3 in it has two entries
        let mut f = func(vec![jump(1), cond(2, 3), cond(3, 4), jump(2), cond(1, 5), Term::Ret(30)]);
        let original = f.clone();
        assert_eq!(find_multi_entry(&f), Some(vec![2, 3]));
        assert_eq!(fix_irreducible(&mut f), 1);
        assert!(Structure::new(&f).is_some());
        same_traces(&original, &f);
    }

    fn random_func(rng: &mut Rng) -> Func {
        let n = 3 + rng.below(10);
        let target = |rng: &mut Rng| 1 + rng.below(n - 1);
        let mut term = |_| match rng.below(8) {
            0 => Term::Ret(30),
            1 | 2 => jump(target(rng)),
            3 => table(&(0..1 + rng.below(4)).map(|_| target(rng)).collect::<Vec<_>>()),
            _ => cond(target(rng), target(rng)),
        };
        func((0..n).map(&mut term).collect())
    }

    #[test]
    fn repair_and_table_sharing_keep_the_behaviour_of_random_graphs() {
        let mut rng = Rng(1);
        let (mut repaired, mut shared) = (0, 0);
        for _ in 0..600 {
            let f = random_func(&mut rng);
            let mut g = f.clone();
            if let Some(merged) = share_tables(&f, &Tables::default()) {
                shared += 1;
                same_traces(&f, &merged);
                g = merged
            }
            if Structure::new(&g).is_none() {
                repaired += 1;
                assert!(fix_irreducible(&mut g) > 0);
                assert!(switches(&g) > 0);
                same_traces(&f, &g);
                assert!(Structure::new(&g).is_some(), "still irreducible: {f:#?}");
            }
        }
        assert!(repaired > 100 && shared > 30, "{repaired} {shared}");
    }

    /// sites 1 and 2 have a target in common, and so do 2 and 3: all three share one dispatch block. Site 4 does not.
    #[test]
    fn table_sharing_is_transitive() {
        let mut terms = vec![table(&[1, 5]), table(&[5, 6]), table(&[6, 7]), table(&[7, 8]), table(&[9, 10])];
        terms.extend([jump(2), jump(3), jump(4), jump(4), Term::Ret(30), Term::Ret(30)]);
        let f = func(terms);
        let g = share_tables(&f, &Tables::default()).unwrap();
        assert_eq!(g.blocks.len(), f.blocks.len() + 1);
        let shared = Edge::Blk(11);
        for k in 0..4 {
            assert!(matches!(g.blocks[k].term, Term::TableJump(9, e) if e == shared), "{k}");
        }
        assert!(matches!(g.blocks[4].term, Term::Table { src: TableSrc::Reg(9), .. }));
        let Term::Table { src: TableSrc::Shared, slots, index: None } = &g.blocks[11].term else { panic!() };
        assert!(slots.keys().copied().eq([1, 5, 6, 7, 8].map(block_addr)));
        same_traces(&f, &g);
    }

    #[test]
    fn single_tables_are_not_shared() {
        let f = func(vec![table(&[2, 3]), table(&[4, 5]), jump(1), jump(1), Term::Ret(30), Term::Ret(30)]);
        assert!(share_tables(&f, &Tables::default()).is_none());
    }

    #[test]
    fn deep_graphs_need_no_deep_stack() {
        // each loop contains the next one
        let n = 1000;
        let mut terms: Vec<Term> = (1..n).map(jump).collect();
        terms.push(cond(n - 1, n));
        terms.extend((n..2 * n - 1).map(|k| cond(2 * n - 1 - k, k + 1)));
        terms.push(Term::Ret(30));
        let f = func(terms);
        assert!(find_multi_entry(&f).is_none());
        assert!(Structure::new(&f).is_some());
    }
}
