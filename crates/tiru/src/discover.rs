//! Function discovery: follows control flow from the known entry points, and cuts the code into functions and basic
//! blocks.
use crate::config::Config;
use crate::lift::Ctl;
use crate::scan::{Seeds, Text};
use crate::tables::{Table, Tables};
use crate::types::{Block, Callee, Edge, Func, Index, TableSrc, Term};
use std::collections::{BTreeSet, HashMap, HashSet};

/// for the statistics
pub(crate) struct Discovery {
    /// functions that do not return
    pub(crate) noreturn: u32,
    /// how often new functions, and new functions that do not return, were found
    pub(crate) rounds: u32,
    pub(crate) noreturn_rounds: u32,
}

/// All functions, in address order. Which functions do not return decides where code ends, and that in turn decides which
/// functions return: repeat until no more are found.
pub(crate) fn discover(text: &Text, tables: &Tables, seeds: &Seeds, cfg: &Config) -> (Vec<Func>, Discovery) {
    let mut noreturn = seeds.noreturn.clone();
    let (mut rounds, mut noreturn_rounds) = (0, 0);
    loop {
        let finder = Finder { text, tables, seeds, noreturn: &noreturn };
        let layout = finder.assign_owners(&mut rounds);
        let funcs = finder.build(layout);
        let returns = returning(&funcs, text, seeds);
        let before = noreturn.len();
        noreturn.extend(funcs.iter().map(|f| f.entry).filter(|entry| !returns.contains(entry)));
        if noreturn.len() == before || !cfg.noreturn {
            return (funcs, Discovery { noreturn: noreturn.len() as u32, rounds, noreturn_rounds });
        }
        noreturn_rounds += 1;
    }
}

/// the functions that may return (least fixpoint)
fn returning(funcs: &[Func], text: &Text, seeds: &Seeds) -> HashSet<u64> {
    let known: HashSet<u64> = funcs.iter().map(|f| f.entry).collect();
    // Go runtime context-switch/stack-split helpers (`morestack*`, `mcall`, `gopanic`, etc.) resume callers
    // at `a + 4` via `runtime.gogo`, so they must be treated as returning during noreturn propagation.
    let mut returns: HashSet<u64> = if text.elf.is_go { text.elf.go_returning.clone() } else { HashSet::new() };
    loop {
        let before = returns.len();
        for f in funcs.iter().rev() {
            if returns.contains(&f.entry) || seeds.noreturn.contains(&f.entry) {
                continue;
            }
            let block_returns = |b: &Block| {
                // an exception can return through a landing pad outside the normal CFG
                seeds.pads.contains_key(&b.end)
                    || match &b.term {
                        Term::Ret(_) | Term::IndTail(_) | Term::Table { .. } => true,
                        Term::Trap => !text.info(b.last()).ok,
                        term => term
                            .edges()
                            .filter_map(Edge::tail_address)
                            .any(|t| !known.contains(&t) || returns.contains(&t)),
                    }
            };
            if f.blocks.iter().any(block_returns) {
                returns.insert(f.entry);
            }
        }
        if returns.len() == before {
            return returns;
        }
    }
}

/// which function every instruction belongs to
struct Layout {
    entries: Vec<u64>,
    is_entry: Vec<bool>,
    /// per instruction word: 1 + the number of its function in `entries` (0: none)
    owner: Vec<u32>,
    /// first instruction of a basic block
    leader: Vec<bool>,
}

struct Finder<'t, 'a> {
    text: &'t Text<'a>,
    tables: &'t Tables,
    seeds: &'t Seeds,
    noreturn: &'t HashSet<u64>,
}

impl Finder<'_, '_> {
    /// whether nothing follows the call at `a` (to `target`, if direct)
    fn ends_at_call(&self, a: u64, target: Option<u64>) -> bool {
        self.seeds.halt_after.contains(&a) || target.is_some_and(|t| self.noreturn.contains(&t))
    }

    /// Follow each function from its entry. Call targets become entries, and so does code that two functions reach; that
    /// changes the extent of functions, so start over with the new entries until there are none.
    fn assign_owners(&self, rounds: &mut u32) -> Layout {
        let text = self.text;
        let n = text.infos.len();
        let mut entries: BTreeSet<u64> = self.seeds.entries.clone();
        if text.elf.is_go {
            entries.extend(text.elf.go_entries.iter().copied().filter(|&a| text.is_code(a)));
        }
        let mut is_entry = vec![false; n];
        for &a in entries.iter().filter(|&&a| text.intext(a)) {
            is_entry[text.index(a)] = true
        }
        let mut owner: Vec<u32> = vec![0; n];
        let mut leader: Vec<bool> = vec![false; n];
        let mut work: Vec<u64> = Vec::new();
        loop {
            owner.fill(0);
            leader.fill(false);
            let mut new: BTreeSet<u64> = BTreeSet::new();
            for (&entry, id) in entries.iter().zip(1..) {
                if text.intext(entry) {
                    leader[text.index(entry)] = true
                }
                work.push(entry);
                while let Some(mut a) = work.pop() {
                    // control goes to `t`, which starts a block if it belongs to this function
                    let mut branch = |t: u64| {
                        if text.intext(t) && (t == entry || !is_entry[text.index(t)]) {
                            leader[text.index(t)] = true;
                            work.push(t)
                        }
                    };
                    while text.intext(a) {
                        let k = text.index(a);
                        if owner[k] == id || a != entry && is_entry[k] {
                            break;
                        }
                        if owner[k] != 0 {
                            new.insert(a);
                            break;
                        }
                        owner[k] = id;
                        let inf = &text.infos[k];
                        if !inf.ok {
                            break;
                        }
                        match inf.ctl {
                            Ctl::Next | Ctl::Svc => {}
                            Ctl::CallReg(_) if self.ends_at_call(a, None) => break,
                            Ctl::CallReg(_) => {
                                // In Go binaries, goroutines yield/migrate/grow stacks via `gogo`, so any call
                                // return address may be resumed from the trampoline without its caller on the Wasm stack.
                                if text.elf.is_go && text.intext(a + 4) && !is_entry[text.index(a + 4)] {
                                    new.insert(a + 4);
                                }
                            }
                            Ctl::Call(t) => {
                                if text.intext(t) && !is_entry[text.index(t)] {
                                    new.insert(t);
                                }
                                // Go's `runtime.recovery` jumps via `gogo` directly to `bl runtime.deferreturn`.
                                if text.elf.is_go && text.elf.go_deferreturn.contains(&t) && !is_entry[k] {
                                    new.insert(a);
                                }
                                if self.ends_at_call(a, Some(t)) {
                                    break;
                                }
                                if text.elf.is_go && text.intext(a + 4) && !is_entry[text.index(a + 4)] {
                                    new.insert(a + 4);
                                }
                            }
                            Ctl::Jump(t) => {
                                branch(t);
                                break;
                            }
                            Ctl::Cond(t) => {
                                branch(t);
                                branch(a + 4);
                                break;
                            }
                            Ctl::JumpReg(_) => {
                                let table = self.tables.sites.get(&a);
                                table.into_iter().flat_map(|t| &t.targets).copied().for_each(branch);
                                break;
                            }
                            Ctl::Ret(_) | Ctl::Trap => break,
                        }
                        a += 4;
                    }
                }
            }
            if new.is_empty() {
                return Layout { entries: entries.into_iter().collect(), is_entry, owner, leader };
            }
            *rounds += 1;
            for &a in new.iter().filter(|&&a| text.intext(a)) {
                is_entry[text.index(a)] = true
            }
            entries.extend(new);
        }
    }

    fn build(&self, layout: Layout) -> Vec<Func> {
        let text = self.text;
        let mut blocks: Vec<Vec<Block>> = vec![Vec::new(); layout.entries.len()];
        let mut k = 0;
        while k < layout.owner.len() {
            let owner = layout.owner[k];
            if owner == 0 {
                k += 1;
                continue;
            }
            let start = k;
            while !self.ends_block(k) && layout.owner.get(k + 1) == Some(&owner) && !layout.leader[k + 1] {
                k += 1
            }
            k += 1;
            let mut b = Block::synthetic(Term::Trap);
            (b.start, b.end) = (text.addr(start), text.addr(k));
            blocks[owner as usize - 1].push(b);
        }
        let mut funcs = Vec::with_capacity(layout.entries.len());
        for (&entry, mut blocks) in layout.entries.iter().zip(blocks) {
            // the entry must be block 0; the others stay in address order
            if let Some(e) = blocks.iter().position(|b| b.start == entry) {
                blocks[..=e].rotate_right(1)
            }
            let numbers: HashMap<u64, usize> = blocks.iter().enumerate().map(|(k, b)| (b.start, k)).collect();
            let local = |t: u64| numbers.get(&t).copied().filter(|_| t == entry || !layout.is_entry[text.index(t)]);
            for b in &mut blocks {
                (b.term, b.has_term_insn) = self.terminator(b, local);
                b.succs = b.term.succs()
            }
            funcs.push(Func { entry, blocks })
        }
        funcs
    }

    /// whether the instruction with index `k` ends its block
    fn ends_block(&self, k: usize) -> bool {
        let inf = &self.text.infos[k];
        match inf.ctl {
            _ if !inf.ok => true,
            Ctl::Next | Ctl::Svc => false,
            Ctl::Call(t) => self.ends_at_call(self.text.addr(k), Some(t)),
            Ctl::CallReg(_) => self.ends_at_call(self.text.addr(k), None),
            _ => true,
        }
    }

    /// How a block ends, and whether its last instruction is that branch. `local`: the number of the block of this
    /// function that starts at an address.
    fn terminator(&self, b: &Block, local: impl Fn(u64) -> Option<usize>) -> (Term, bool) {
        let edge = |t: u64| local(t).map_or(Edge::Tail(Callee::Guest(t)), Edge::Blk);
        let last = b.last();
        let inf = self.text.info(last);
        if !inf.ok {
            return (Term::Trap, true);
        }
        match inf.ctl {
            Ctl::Jump(t) => (Term::Jump(edge(t)), true),
            Ctl::Cond(t) => (Term::Cond(edge(t), edge(b.end)), true),
            Ctl::JumpReg(r) => match self.tables.sites.get(&last) {
                Some(t) if t.targets.iter().any(|&t| local(t).is_some()) => (dispatch(t, r, b, local), true),
                _ => (Term::IndTail(r), true),
            },
            Ctl::Ret(r) => (Term::Ret(r), true),
            Ctl::Trap => (Term::Trap, true),
            Ctl::Call(t) if self.ends_at_call(last, Some(t)) => (Term::Halt, false),
            Ctl::CallReg(_) if self.ends_at_call(last, None) => (Term::Halt, false),
            Ctl::Next | Ctl::Svc | Ctl::Call(_) | Ctl::CallReg(_) => (Term::Jump(edge(b.end)), false),
        }
    }
}

/// the jump through table `t` at the end of block `b`
fn dispatch(t: &Table, reg: u8, b: &Block, local: impl Fn(u64) -> Option<usize>) -> Term {
    // Keep only populated addresses, in guest order. Computed gotos may repeat the same widely spaced targets at
    // hundreds of branch sites.
    let slots = t.targets.iter().filter_map(|&t| Some((t, local(t)?))).collect();
    let index = t.index.filter(|i| (b.start..b.last()).contains(&i.load));
    let index = index.map(|i| Index { ext: i.ext, slots: t.targets.iter().map(|&t| local(t)).collect() });
    Term::Table { src: TableSrc::Reg(reg), slots, index }
}
