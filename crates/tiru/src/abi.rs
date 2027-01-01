//! The Wasm signature of each function: which argument registers it takes as parameters, and which result registers it
//! returns on the operand stack. All other registers pass through the register file (see `dataflow`).
//!
//! A signature is only a convention between a function and its direct callers and tail callers. Nothing depends on the
//! guest following AAPCS64: a register outside the signature is found in the register file, and one inside it that turns
//! out not to hold an argument is passed all the same. So the choice made here is a matter of speed.
//!
//! The indirect-call table, and everything else that knows a function only by its address, needs one type for all
//! functions. That is `() -> ()`, with every register in the register file. A function with another signature gets a
//! thunk of this type.
use crate::arch::a64::Insn;
use crate::lift::{Ctl, R_VLO};
use crate::reentry::Unit;
use crate::types::{Callee, Edge, Term};
use crate::Prog;

const SP: u8 = 31;
const FP: u8 = 29;
/// x0-x8, x30 and the low halves of v0-v7
const PARAMS: u128 = 0x1FF | (1 << 30) | VECTOR_PARAMS;
const VECTOR_PARAMS: u128 = 0xFF << R_VLO;
/// x0, x1 and the low half of v0
const RESULTS: u128 = 0b11 | (1 << R_VLO);

/// register sets, as in `dataflow`; parameters and results are in the order of the register numbers
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub(crate) struct Signature {
    pub(crate) params: u128,
    pub(crate) results: u128,
}

impl Signature {
    pub(crate) const PLAIN: Signature = Signature { params: 0, results: 0 };
}

/// the registers in a set
pub(crate) fn registers(set: u128) -> impl DoubleEndedIterator<Item = usize> {
    (0..crate::lift::NREG).filter(move |r| (set >> r) & 1 == 1)
}

/// the signatures of all units, and the thunks
pub(crate) struct Abi {
    /// Wasm function index of the first unit
    first: u32,
    signatures: Vec<Signature>,
    /// per unit: the Wasm function index of its thunk, or its own if its signature is plain
    plain: Vec<u32>,
    /// Wasm function indices of the functions that need a thunk. The thunks follow the units, in this order.
    pub(crate) thunks: Vec<u32>,
}

impl Abi {
    /// every function is `() -> ()`
    pub(crate) fn plain(units: &[Unit]) -> Abi {
        Abi::with(units, vec![Signature::PLAIN; units.len()])
    }

    pub(crate) fn new(prog: &Prog, units: &[Unit]) -> Abi {
        Abi::with(units, infer(prog, units))
    }

    fn with(units: &[Unit], signatures: Vec<Signature>) -> Abi {
        let first = units.first().map_or(0, |u| u.idx);
        let mut next = first + units.len() as u32;
        let mut thunks = Vec::new();
        let mut plain = Vec::with_capacity(units.len());
        for (u, signature) in units.iter().zip(&signatures) {
            // (nothing knows a loop function by an address)
            if *signature == Signature::PLAIN || u.is_loop {
                plain.push(u.idx)
            } else {
                thunks.push(u.idx);
                plain.push(next);
                next += 1
            }
        }
        Abi { first, signatures, plain, thunks }
    }

    pub(crate) fn of(&self, idx: u32) -> Signature {
        self.signatures[(idx - self.first) as usize]
    }
    /// the `() -> ()` function for the function `idx`
    pub(crate) fn plain_index(&self, idx: u32) -> u32 {
        self.plain[(idx - self.first) as usize]
    }
}

/// Liveness of the argument and result registers in the whole program. One node per block stands for the registers that
/// are read from its start on, and one per unit for those that are read after it returns.
struct Liveness {
    live: Vec<u128>,
    /// per node: the nodes where its registers are live too, unless they are set in between (not in the mask)
    sources: Vec<Vec<(u32, u128)>>,
}

impl Liveness {
    fn solve(&mut self) {
        let mut work: Vec<usize> = (0..self.live.len()).filter(|&n| self.live[n] != 0).collect();
        while let Some(n) = work.pop() {
            for &(source, mask) in &self.sources[n] {
                let source = source as usize;
                let live = self.live[source] | self.live[n] & mask;
                if live != self.live[source] {
                    self.live[source] = live;
                    work.push(source)
                }
            }
        }
    }
}

/// union-find
struct Groups(Vec<usize>);

impl Groups {
    fn find(&mut self, mut k: usize) -> usize {
        while self.0[k] != k {
            self.0[k] = self.0[self.0[k]];
            k = self.0[k]
        }
        k
    }
    fn join(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        self.0[a] = b
    }
}

/// a direct call or tail call
struct Site {
    caller: usize,
    callee: usize,
    /// where the registers at the call come from, and which were not set since (see `infer`)
    source: Option<usize>,
    kept: u128,
    /// registers set since the start of the block or the last call in it
    set: u128,
}

/// whether the function with this entry node reads all argument registers, which variadic ones do to store them
fn is_variadic(liveness: &Liveness, entry: usize) -> bool {
    VECTOR_PARAMS & !liveness.live[entry] == 0
}

/// Per function: the possible parameters for which at least half of the callers have a value (none if nothing calls it).
/// For a variadic function, the caller has to set the register right before the call.
fn supplied_by_callers(sites: &[Site], defs: &[u128], liveness: &Liveness, entry: &[usize]) -> Vec<u128> {
    let candidates: Vec<usize> = registers(PARAMS).collect();
    let mut calls = vec![0u32; defs.len()];
    let mut counts = vec![[0u32; PARAMS.count_ones() as usize]; defs.len()];
    for &Site { caller, callee, set, .. } in sites {
        calls[callee] += 1;
        let has = if is_variadic(liveness, entry[callee]) { set } else { defs[caller] | liveness.live[entry[caller]] }
            | (1 << 30);
        for (n, r) in counts[callee].iter_mut().zip(&candidates) {
            *n += (has >> r) as u32 & 1
        }
    }
    let most = |(&calls, counts): (&u32, &[u32; PARAMS.count_ones() as usize])| {
        let supplied = candidates.iter().zip(counts).filter(|(_, &n)| calls > 0 && 2 * n >= calls);
        supplied.fold(0, |set, (r, _)| set | (1 << r))
    };
    calls.iter().zip(&counts).map(most).collect()
}

fn infer(prog: &Prog, units: &[Unit]) -> Vec<Signature> {
    let n = units.len();
    let first = units.first().map_or(0, |u| u.idx);
    let unit_at = |t: u64| prog.index.get(&t).map(|i| (i - first) as usize);
    let loop_of = |u: &Unit| u.loop_fn.map(|i| (i - first) as usize);

    // nodes 0..n: after the return of a unit; then the blocks
    let mut count = n;
    let mut entry = Vec::with_capacity(n);
    for u in units {
        entry.push(count);
        count += u.f.blocks.len()
    }
    let mut liveness = Liveness { live: vec![0; count], sources: vec![Vec::new(); count] };
    // a tail call needs the same results on both sides
    let mut groups = Groups((0..n).collect());
    let mut sites: Vec<Site> = Vec::new();
    let mut defs = vec![0u128; n];
    let mut leaves: Vec<bool> = units.iter().map(|u| leaves_indirectly(prog, u)).collect();
    for (k, u) in units.iter().enumerate() {
        for (bi, b) in u.f.blocks.iter().enumerate() {
            // where the registers live at this point come from, and which of them were not set since
            let (mut source, mut kept) = (Some(entry[k] + bi), PARAMS);
            let mut set = 0;
            for a in b.insns() {
                let inf = prog.text.info(a);
                let uses = match inf.ctl {
                    Ctl::CallReg(r) => inf.uses | (1 << r),
                    _ => inf.uses,
                };
                if let Some(s) = source {
                    liveness.live[s] |= uses & kept
                }
                kept &= !inf.defs;
                set |= inf.defs;
                let callee = match inf.ctl {
                    Ctl::Call(t) => unit_at(t),
                    Ctl::CallReg(_) => None,
                    _ => continue,
                };
                if let Some(t) = callee {
                    sites.push(Site { caller: k, callee: t, source, kept: kept & !(1 << 30), set })
                }
                // what a callee leaves alone is not followed
                (source, kept) = (callee, RESULTS);
                defs[k] |= set;
                set = 0
            }
            defs[k] |= set;
            if let Some(s) = source {
                if let Term::Ret(r) | Term::IndTail(r) = b.term {
                    liveness.live[s] |= (1 << r) & kept
                }
                for &j in &b.succs {
                    liveness.sources[entry[k] + j].push((s as u32, kept))
                }
            }
            for edge in b.term.edges() {
                match edge {
                    Edge::Tail(Callee::Guest(t)) => {
                        let Some(t) = unit_at(t) else {
                            // an indirect jump
                            leaves[k] = true;
                            continue;
                        };
                        sites.push(Site { caller: k, callee: t, source, kept, set });
                        groups.join(k, t);
                        liveness.sources[k].push((t as u32, RESULTS))
                    }
                    // loop functions take no parameters, so the demand for them is not worth passing on
                    Edge::Tail(Callee::LoopFn) => {
                        let Some(t) = loop_of(u) else { continue };
                        groups.join(k, t);
                        liveness.sources[k].push((t as u32, RESULTS))
                    }
                    Edge::Blk(_) | Edge::Via(..) => {}
                }
            }
        }
    }
    // First what the functions read themselves. A register is worth a parameter if most callers have a value for it. What
    // a variadic function stores without that, its callers do not need to have.
    liveness.solve();
    let supplied = supplied_by_callers(&sites, &defs, &liveness, &entry);
    for &Site { callee, source, kept, .. } in &sites {
        if let Some(s) = source {
            let wanted = if is_variadic(&liveness, entry[callee]) { supplied[callee] } else { PARAMS };
            liveness.sources[entry[callee]].push((s as u32, kept & wanted))
        }
    }
    liveness.solve();
    let supplied = supplied_by_callers(&sites, &defs, &liveness, &entry);
    let mut results = vec![0u128; n];
    let mut fixed = vec![false; n];
    let by_address: Vec<bool> = units.iter().map(|u| is_entered_by_address(prog, u)).collect();
    for k in 0..n {
        let group = groups.find(k);
        results[group] |= liveness.live[k] & RESULTS;
        fixed[group] |= by_address[k] || leaves[k]
    }
    let signature = |(k, u): (usize, &Unit)| {
        let group = groups.find(k);
        let results = if fixed[group] { 0 } else { results[group] };
        let no_params = u.header.is_some() || by_address[k];
        let params = if no_params { 0 } else { liveness.live[entry[k]] & supplied[k] };
        Signature { params, results }
    };
    units.iter().enumerate().map(signature).collect()
}

/// Whether the registers at the function's entry or exit can belong to another activation than its caller's:
/// continuations, which drive themselves through the table (see `Emitter::drive_continuations`), and functions that
/// switch stacks.
pub(crate) fn is_entered_by_address(prog: &Prog, u: &Unit) -> bool {
    prog.seeds.continuations.contains(&u.f.entry) || switches_stacks(prog, u)
}

/// Whether the function sets the stack pointer to anything but a constant distance from itself or the frame pointer.
/// Unwinders and context switches do, and so may return to other places than where they were called. (So does `alloca`.)
fn switches_stacks(prog: &Prog, u: &Unit) -> bool {
    let sets_sp = |a: u64| {
        let inf = prog.text.info(a);
        let plain = match inf.insn {
            Insn::AddSubImm { rn, .. } => rn == SP || rn == FP,
            // accesses with write-back
            _ => (inf.uses >> SP) & 1 == 1 && !matches!(inf.insn, Insn::AddSubExt { .. }),
        };
        (inf.defs >> SP) & 1 == 1 && !plain
    };
    u.f.blocks.iter().flat_map(|b| b.insns()).any(sets_sp)
}

/// Whether control can leave by a jump through the table, where the target returns nothing. For a jump table that is
/// known completely this does not count: the jump is only a fallback that never runs (and could do without a tail call).
fn leaves_indirectly(prog: &Prog, u: &Unit) -> bool {
    u.f.blocks.iter().any(|b| match b.term {
        Term::IndTail(_) => true,
        Term::Table { .. } | Term::TableJump(..) if !b.is_synthetic() => {
            let site = prog.tables.sites.get(&b.last());
            !site.is_some_and(|t| t.bounded && !t.targets.iter().any(|t| prog.index.contains_key(t)))
        }
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::reentry;
    use crate::testutil::{asm::*, with_prog, TestElf, TEXT};

    const LR: u128 = 1 << 30;
    /// br x1
    const BR: u32 = 0xD61F_0000 | (1 << 5);
    /// stp dN, dN+1, [sp]
    const STP_D: u32 = 0x6D00_03E0;

    fn signature(code: &[u32], k: u64) -> Signature {
        with_prog(&TestElf::new(code).build(), &Config::default(), |prog, funcs| {
            let (units, _) = reentry::plan(prog, funcs, 5);
            let abi = Abi::new(prog, &units);
            let unit = units.iter().find(|u| u.f.entry == TEXT + 4 * k).unwrap();
            let signature = abi.of(unit.idx);
            assert_eq!(abi.plain_index(unit.idx) != unit.idx, signature != Signature::PLAIN);
            signature
        })
    }

    #[test]
    fn signatures_follow_the_use_of_registers() {
        // x0 = f(x0, x1), and the caller reads x0
        let code = [movz(0, 1), movz(1, 1), bl(3), mov(19, 0), RET, add_lsl(0, 0, 1, 0), RET];
        assert_eq!(signature(&code, 5), Signature { params: 0b11 | LR, results: 1 });
        // nothing calls the entry point
        assert_eq!(signature(&code, 0), Signature::PLAIN);
        // the caller does not read the result
        let code = [movz(0, 1), movz(1, 1), bl(3), movz(0, 0), RET, add_lsl(0, 0, 1, 0), RET];
        assert_eq!(signature(&code, 5), Signature { params: 0b11 | LR, results: 0 });
    }

    #[test]
    fn a_function_takes_what_it_passes_on() {
        // f(x0) { g(x0, 1) }, g(x0, x1)
        let code = [movz(0, 1), bl(2), RET, mov(19, 30), movz(1, 1), bl(3), mov(30, 19), RET, add_lsl(0, 0, 1, 0), RET];
        assert_eq!(signature(&code, 8).params, 0b11 | LR);
        assert_eq!(signature(&code, 3).params, 0b01 | LR);
    }

    /// a variadic function stores all argument registers; that is no reason to pass them, nor for its callers to take them
    #[test]
    fn variadic_functions() {
        let store = |k: u32| STP_D | ((2 * k + 1) << 10) | (2 * k);
        let code = [
            bl(2),
            RET,
            mov(19, 30),
            movz(0, 1),
            bl(3),
            mov(30, 19),
            RET,
            mov(9, 0),
            mov(9, 3),
            store(0),
            store(1),
            store(2),
            store(3),
            RET,
        ];
        assert_eq!(signature(&code, 7).params, 0b1 | LR);
        assert_eq!(signature(&code, 2).params, LR);
    }

    /// the target of an indirect tail call returns nothing on the stack, so neither do the functions before it
    #[test]
    fn tail_calls_share_their_results() {
        // calls 7 and 6
        let caller = [movz(0, 1), movz(1, 1), bl(5), bl(3), mov(19, 0), RET];
        let returns = [&caller[..], &[b(1), movz(0, 1), RET]].concat();
        assert_eq!(signature(&returns, 7).results, 1);
        let jumps = [&caller[..], &[b(1), BR]].concat();
        assert_eq!(signature(&jumps, 7), Signature { params: 0b10, results: 0 });
        assert_eq!(signature(&jumps, 6).results, 0);
    }

    /// a jump to something that is not in the file, or not a function, also goes through the table
    #[test]
    fn tail_calls_to_unknown_functions() {
        let caller = [movz(0, 1), bl(3), mov(19, 0), RET];
        let signature = |jump: u32| signature(&[&caller[..], &[jump, add_imm(0, 0, 1), RET]].concat(), 4);
        assert_eq!(signature(b(1)).results, 1);
        assert_eq!(signature(b(100_000)).results, 0);
    }

    #[test]
    fn functions_that_switch_stacks_are_plain() {
        let body = |set_sp: u32| [movz(0, 1), bl(3), mov(19, 0), RET, set_sp, add_imm(0, 0, 1), RET];
        assert_eq!(signature(&body(add_imm(31, 31, 16)), 4).results, 1);
        assert_eq!(signature(&body(add_imm(31, 29, 16)), 4).results, 1);
        assert_eq!(signature(&body(add_imm(31, 2, 0)), 4), Signature::PLAIN);
    }
}
