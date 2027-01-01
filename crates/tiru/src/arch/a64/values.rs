//! Abstract values of registers and stack slots, for the jump-table recovery in `crate::tables`: what one instruction
//! does to them, and what remains of them where paths meet.
//!
//! The lattice, from the bottom:
//!
//! - `Any { junk: true }`: whatever the caller or a callee left in a register. No correct program uses that as an
//!   address, so an address on another path wins over it where they meet (numbers that may be an index do not). That
//!   finds tables, but proves nothing: such an address, and what is computed from it, is only assumed (`State::assumed`);
//! - `Const` (the address of a table, too), `Frame` (sp at the function's entry, plus an offset), `Slot` (the contents of
//!   fixed read-only memory), `TableLoad` and `TableTarget`;
//! - `Any { junk: false }`: not known.
//!
//! What is stored on the stack is known while nothing can have changed it. So no address in the frame may get out of
//! sight: wherever one is not followed any further, `State::escaped` notes it. Who has such an address mostly writes to
//! what is there and above, but it could compute any other. What is below is therefore only assumed after that.
//!
//! Values that are not known still have names, by where they come from. That is what ties the range check to the index:
//! a compare and branch tells something about the name in the register, and so about its copies.
use super::effects::Ctl;
use super::insn::*;
use super::{Effects, FLAGS};
use crate::elf::Elf;
use std::cmp::Ordering;
use std::collections::HashMap;

/// where a value is kept
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub(crate) enum Loc {
    Reg(u8),
    /// offset from sp at the function's entry
    Cell(i32),
}

/// A value by its origin: what an instruction, or the meeting of paths at some node of the graph, last put into a
/// location. Running the same instruction again gives a new value, see `State::forget`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub(crate) struct Name {
    at: u32,
    loc: Loc,
}

/// instruction and node numbers in names
const JOIN: u32 = 1 << 31;
const ENTRY: u32 = u32::MAX;

/// Smaller constants are taken for numbers. (Nothing maps the first page.)
const FIRST_ADDRESS: u64 = 0x1000;
/// the stack depths that are tracked
const MAX_DEPTH: u64 = 1 << 30;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Value {
    Any {
        name: Name,
        /// only the name's low bits, this many, zero-extended
        bits: u8,
        junk: bool,
    },
    /// a constant, and the instruction that computed it if there is only one
    Const(u64, Option<u32>),
    Frame(i64),
    /// the 64-bit word at this address, which is read-only
    Slot(u64),
    TableLoad(ShapeId),
    TableTarget(ShapeId),
}

/// a table load, or a target computed from one (`Shapes` keeps them, which makes values small)
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct ShapeId(u32);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Shape {
    pub(crate) tbl: u64,
    /// the instruction that computed the table's address
    pub(crate) tbl_at: Option<u32>,
    /// entry size in bytes, and how the register was filled from it
    pub(crate) esize: u8,
    pub(crate) ext: EntryExt,
    /// the load, its index register and how that is extended (None: not the same on all paths)
    pub(crate) index: Option<(u32, Reg, Extend)>,
    /// the number of entries the index can select
    pub(crate) limit: Option<Limit>,
    /// targets are anchor + (entry << shift)
    pub(crate) anchor: Option<Anchor>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Anchor {
    pub(crate) address: u64,
    pub(crate) at: Option<u32>,
    pub(crate) shift: u8,
}

/// how a table entry is extended to 64 bits
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum EntryExt {
    Zero,
    Sign,
    /// to 32 bits, the upper half cleared
    Sign32,
}

/// The index is less than `count`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Limit {
    pub(crate) count: u64,
    /// From a range check: the table must have that many entries. Otherwise, the index just has no more bits, or only
    /// takes values that are not greater.
    pub(crate) checked: bool,
    /// The check was on a value that may have changed since.
    pub(crate) assumed: bool,
}

impl Limit {
    fn is_better_than(self, other: Limit) -> bool {
        if self.checked && other.checked && self.assumed != other.assumed {
            return other.assumed;
        }
        self.count < other.count || self.count == other.count && self.checked && !other.checked
    }
    /// the number is certain, and so is that the table has that many entries
    pub(crate) fn is_proof(self) -> bool {
        self.checked && !self.assumed
    }
    /// what holds if one of them does
    fn or(self, other: Limit) -> Limit {
        let assumed = self.assumed || other.assumed;
        match self.count.cmp(&other.count) {
            Ordering::Equal => Limit { assumed, checked: self.checked && other.checked, ..self },
            Ordering::Greater => Limit { assumed, ..self },
            Ordering::Less => Limit { assumed, ..other },
        }
    }
    /// what follows from the possible values
    fn range(count: u64) -> Limit {
        Limit { count, checked: false, assumed: false }
    }
}

/// name < limit, for its low `bits` bits
#[derive(Clone, Copy, PartialEq, Debug)]
struct Fact {
    name: Name,
    bits: u8,
    limit: Limit,
}

/// what the flags say about a value
#[derive(Clone, Copy, PartialEq, Debug)]
enum Test {
    /// its comparison with a constant
    Compare { name: Name, bits: u8, with: u64 },
    /// it is a sum with a constant: with a carry, it is less than that
    Carry { name: Name, bits: u8, addend: u64 },
    /// two numbers were compared
    Known(u64, u64),
}

/// all table loads and targets seen so far
#[derive(Default)]
pub(crate) struct Shapes {
    list: Vec<Shape>,
    ids: HashMap<Shape, ShapeId>,
}

impl Value {
    fn is_any(self) -> bool {
        matches!(self, Value::Any { .. })
    }
}

impl Shapes {
    fn add(&mut self, shape: Shape) -> ShapeId {
        *self.ids.entry(shape).or_insert_with(|| {
            self.list.push(shape);
            ShapeId(self.list.len() as u32 - 1)
        })
    }
    pub(crate) fn get(&self, id: ShapeId) -> &Shape {
        &self.list[id.0 as usize]
    }
    /// what two table loads or targets have in common: the same table may be read by two loads
    fn join(&mut self, a: ShapeId, b: ShapeId) -> Option<ShapeId> {
        if a == b {
            return Some(a);
        }
        let (a, b) = (*self.get(a), *self.get(b));
        let same = |a: Option<u32>, b: Option<u32>| a.filter(|_| a == b);
        let anchor = match (a.anchor, b.anchor) {
            (Some(x), Some(y)) if (x.address, x.shift) == (y.address, y.shift) => {
                Some(Anchor { at: same(x.at, y.at), ..x })
            }
            (None, None) => None,
            _ => return None,
        };
        if (a.tbl, a.esize, a.ext) != (b.tbl, b.esize, b.ext) {
            return None;
        }
        Some(self.add(Shape {
            anchor,
            tbl_at: same(a.tbl_at, b.tbl_at),
            index: a.index.filter(|_| a.index == b.index),
            limit: a.limit.zip(b.limit).map(|(a, b)| a.or(b)),
            ..a
        }))
    }
}

/// the content of read-only memory, where it is known
pub(crate) fn read_slot(elf: &Elf, address: u64) -> Option<u64> {
    elf.relmap.get(&address).copied().or_else(|| elf.u64at(address))
}

/// a stack slot that was written or read with 4 or 8 bytes
#[derive(Clone, Copy, PartialEq, Debug)]
struct Cell {
    offset: i64,
    /// (log2)
    size: u8,
    value: Value,
    /// as for registers, see `State::assumed`
    assumed: bool,
}

impl Cell {
    fn end(&self) -> i64 {
        self.offset + (1 << self.size)
    }
    /// the address in the frame that it contains
    fn address(&self) -> Option<i64> {
        match self.value {
            Value::Frame(offset) => Some(offset),
            _ => None,
        }
    }
    /// whether an access touches it (see `State::escaped`)
    fn hit(&self, place: Place, bytes: i64, escaped: i64) -> Hit {
        let (from, maybe_below) = match place {
            Place::Stack(offset) if offset + bytes <= self.offset => return Hit::No,
            Place::Stack(offset) => (offset, false),
            Place::Indexed { base, positive } => (base, !positive),
            Place::Static => return Hit::No,
            // (the caller's part of the stack is not this function's alone)
            Place::Unknown => (escaped.min(0), escaped != i64::MAX),
        };
        match self.end() > from {
            true => Hit::Likely,
            false if maybe_below => Hit::Possible,
            false => Hit::No,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Hit {
    No,
    /// it would need an odd address computation
    Possible,
    Likely,
}

/// what a memory access can reach
#[derive(Clone, Copy)]
enum Place {
    /// this stack offset
    Stack(i64),
    /// an array at this stack offset, if the index is positive
    Indexed { base: i64, positive: bool },
    /// not the stack
    Static,
    /// where an unknown pointer leads
    Unknown,
}

/// the abstract state between two instructions
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct State {
    /// x0-x30 and sp
    regs: [Value; 32],
    /// sorted by offset
    cells: Vec<Cell>,
    /// The registers whose value is not certain: on some path it is junk, or a store that should not touch its stack slot
    /// could have done so. It finds targets of a `br`, but does not prove that these are all. (For `Any` this has no
    /// meaning: that is just a name for what is there.)
    assumed: u32,
    facts: Vec<Fact>,
    test: Option<Test>,
    /// the lowest stack offset that unknown pointers may point to
    escaped: i64,
}

impl State {
    /// at the entry of a function, or (if not `frame`) somewhere inside one
    pub(crate) fn entry(frame: bool) -> State {
        // (x0-x8 can be arguments)
        let caller = |r| Value::Any { name: Name { at: ENTRY, loc: Loc::Reg(r) }, bits: 64, junk: !frame || r > 8 };
        let mut regs: [Value; 32] = std::array::from_fn(|r| caller(r as u8));
        if frame {
            regs[31] = Value::Frame(0)
        }
        State { regs, cells: Vec::new(), assumed: 0, facts: Vec::new(), test: None, escaped: i64::MAX }
    }

    /// nothing is known at `node`; this does not change in joins
    pub(crate) fn unknown(node: u32) -> State {
        let any = |r| Value::Any { name: Name { at: node | JOIN, loc: Loc::Reg(r) }, bits: 64, junk: false };
        let regs = std::array::from_fn(|r| any(r as u8));
        State { regs, cells: Vec::new(), assumed: 0, facts: Vec::new(), test: None, escaped: i64::MIN }
    }

    pub(crate) fn reg(&self, r: Reg) -> Value {
        self.regs[usize::from(r)]
    }
    /// whether the value of a register is only assumed
    pub(crate) fn is_assumed(&self, r: Reg) -> bool {
        (self.assumed >> r) & 1 == 1
    }
    /// the depth of the stack, if it is known
    pub(crate) fn frame(&self) -> Option<i64> {
        match self.regs[31] {
            Value::Frame(offset) => Some(offset),
            _ => None,
        }
    }

    // ---- operands ----
    /// a register where 31 is the zero register
    fn x(&self, r: Reg) -> Value {
        if r == 31 {
            Value::Const(0, None)
        } else {
            self.reg(r)
        }
    }
    /// the low bits of a value, zero-extended, if that can be told
    fn low(value: Value, bits: u8, shapes: &Shapes) -> Option<Value> {
        if bits == 64 {
            return Some(value);
        }
        match value {
            Value::Any { name, bits: old, junk } => Some(Value::Any { name, bits: old.min(bits), junk }),
            Value::Const(v, at) => Some(Value::Const(v & mask(bits), at)),
            Value::TableLoad(id) => {
                let load = shapes.get(id);
                let fits = 8 * load.esize <= bits;
                let same = fits && load.ext == EntryExt::Zero || bits == 32 && load.ext == EntryExt::Sign32;
                same.then_some(value)
            }
            _ => None,
        }
    }

    // ---- facts ----
    fn learn(&mut self, name: Name, bits: u8, limit: Limit) {
        match self.facts.iter_mut().find(|f| f.name == name && f.bits == bits) {
            Some(f) if limit.is_better_than(f.limit) => f.limit = limit,
            Some(_) => {}
            None => self.facts.push(Fact { name, bits, limit }),
        }
    }
    /// the limit of the low bits of a value
    fn limit(&self, value: Value, bits: u8, shapes: &Shapes) -> Option<Limit> {
        match value {
            Value::Any { name, bits: has, .. } => {
                let bits = bits.min(has);
                let mut best = (bits <= 16).then(|| Limit::range(1 << bits));
                for f in self.facts.iter().filter(|f| f.name == name) {
                    // what holds for more bits also holds for fewer if the others are zero
                    let holds = f.bits == bits || f.bits > bits && f.limit.count <= 1 << bits;
                    if holds && best.is_none_or(|best| f.limit.is_better_than(best)) {
                        best = Some(f.limit)
                    }
                }
                best
            }
            Value::Const(v, _) if v < FIRST_ADDRESS => Some(Limit::range(v + 1)),
            // a table of indices
            Value::TableLoad(id) => match shapes.get(id) {
                Shape { esize: esize @ (1 | 2), ext: EntryExt::Zero, .. } => Some(Limit::range(1 << (8 * esize))),
                _ => None,
            },
            _ => None,
        }
    }
    /// A conditional branch goes one way: note what that tells, or return false if it cannot go there.
    pub(crate) fn assume(&mut self, branch: &Insn, taken: bool) -> bool {
        let cond = match *branch {
            Insn::BCond { cond, .. } if cond < cond::AL => cond ^ u8::from(!taken),
            Insn::Cbz { sf, nonzero, rt, .. } => {
                return match self.x(rt) {
                    Value::Const(v, _) if rt == 31 || !self.is_assumed(rt) => {
                        (v & mask(if sf { 64 } else { 32 }) == 0) == (taken != nonzero)
                    }
                    _ => true,
                }
            }
            _ => return true,
        };
        let (name, bits, count) = match (self.test, cond) {
            (Some(Test::Compare { name, bits, with }), cond::LS | cond::EQ) => match with.checked_add(1) {
                Some(count) => (name, bits, count),
                None => return true,
            },
            (Some(Test::Compare { name, bits, with }), cond::LO) => (name, bits, with),
            (Some(Test::Carry { name, bits, addend }), cond::HS) => (name, bits, addend),
            (Some(Test::Known(a, b)), _) => {
                return match cond {
                    cond::EQ => a == b,
                    cond::NE => a != b,
                    cond::HS => a >= b,
                    cond::LO => a < b,
                    cond::HI => a > b,
                    cond::LS => a <= b,
                    _ => true,
                }
            }
            _ => return true,
        };
        self.learn(name, bits, Limit { count, checked: true, assumed: false });
        true
    }

    // ---- instructions ----
    /// Run the instruction with number `at`. `again`: it may have run before on the way here.
    pub(crate) fn step(
        &mut self,
        (at, again): (u32, bool),
        insn: &Insn,
        effects: Effects,
        elf: &Elf,
        shapes: &mut Shapes,
    ) {
        if again {
            self.forget(at, shapes)
        }
        let fresh = |r: Reg, bits: u8| Value::Any { name: Name { at, loc: Loc::Reg(r) }, bits, junk: false };
        let mut out: [Option<(Reg, Value)>; 3] = [None; 3];
        let mut test = None;
        // a table entry that is compared is an index itself
        let mut renamed = None;
        let mut assumed = u128::from(self.assumed) & effects.uses != 0;
        for r in registers(untracked(insn, effects.uses)) {
            self.expose(self.reg(r))
        }
        match *insn {
            Insn::Adr { rd, target, .. } => out[0] = Some((rd, Value::Const(target, Some(at)))),
            Insn::MovImm { rd, value } => out[0] = Some((rd, Value::Const(value, Some(at)))),
            Insn::Movk { sf, rd, imm, shift } => {
                if let Value::Const(v, _) = self.x(rd) {
                    let v = (v & !(0xFFFF << shift)) | (u64::from(imm) << shift);
                    let v = v & mask(if sf { 64 } else { 32 });
                    out[0] = Some((rd, Value::Const(v, Some(at))))
                }
            }
            Insn::AddSubImm { sf, sub, s, rd, rn, imm } => {
                let (imm, size) = (u64::from(imm), if sf { 64 } else { 32 });
                let add = if sub { imm.wrapping_neg() } else { imm };
                let value = match self.reg(rn) {
                    Value::Const(v, by) if sf => Some(Value::Const(v.wrapping_add(add), by)),
                    Value::Const(v, by) => Some(Value::Const(v.wrapping_add(add) & mask(32), by)),
                    Value::Frame(offset) if sf => self.frame_address(offset, add as i64),
                    v if imm == 0 && sf => Some(v),
                    _ => None,
                };
                out[0] = value.map(|v| (rd, v));
                if let (Value::TableLoad(id), true) = (self.reg(rn), s && sub && rd == 31) {
                    let load = shapes.get(id);
                    renamed = Some((rn, fresh(rn, if load.ext == EntryExt::Zero { 8 * load.esize } else { 64 })))
                }
                test = match renamed.map_or(self.reg(rn), |r| r.1) {
                    Value::Any { name, bits, .. } if s && sub => {
                        Some(Test::Compare { name, bits: bits.min(size), with: imm })
                    }
                    Value::Const(v, _) if s && sub => Some(Test::Known(v & mask(size), imm)),
                    _ if s && !sub && rd != 31 => {
                        Some(Test::Carry { name: Name { at, loc: Loc::Reg(rd) }, bits: size, addend: imm })
                    }
                    _ => None,
                };
            }
            Insn::AddSubReg { sf, sub, s, rd, rn, rm, shift: Shift::Lsl, amount } => {
                let (a, b) = (self.x(rn), self.x(rm));
                if let (Value::Any { name, bits, .. }, Value::Const(v, _), true) = (a, b, s && sub) {
                    let size = if sf { 64 } else { 32 };
                    test = Some(Test::Compare { name, bits: bits.min(size), with: (v << amount) & mask(size) })
                }
                if sf && !sub {
                    let sum = self.add(a, b, Extend::Uxtx, amount, shapes);
                    // (the entry may be either operand)
                    let swapped = if amount == 0 { self.add(b, a, Extend::Uxtx, 0, shapes) } else { None };
                    out[0] = sum.or(swapped).map(|v| (rd, v))
                }
            }
            Insn::AddSubExt { sf: true, sub, rd, rn, rm, ext, amount, s: false } => {
                let (a, b) = (self.reg(rn), self.x(rm));
                if !sub {
                    out[0] = self.add(a, b, ext, amount, shapes).map(|v| (rd, v))
                }
            }
            // MOV
            Insn::LogicReg { sf, op: Logic::Orr, invert: false, rd, rn: 31, rm, amount: 0, .. } => {
                out[0] = State::low(self.x(rm), if sf { 64 } else { 32 }, shapes).map(|v| (rd, v))
            }
            Insn::LogicImm { op: Logic::And | Logic::Ands, rd, rn, mask: m, .. } if m & m.wrapping_add(1) == 0 => {
                out[0] = State::low(self.x(rn), width(m), shapes).map(|v| (rd, v))
            }
            Insn::Bitfield { op: Bitfield::Ubfm, rd, rn, immr: 0, imms, .. } => {
                out[0] = State::low(self.x(rn), imms + 1, shapes).map(|v| (rd, v))
            }
            Insn::Bitfield { sf, op: Bitfield::Sbfm, rd, rn, immr: 0, imms: imms @ (7 | 15 | 31) } => {
                let ext = match imms {
                    7 => Extend::Sxtb,
                    15 => Extend::Sxth,
                    _ => Extend::Sxtw,
                };
                if let Value::TableLoad(id) = self.x(rn) {
                    let load = *shapes.get(id);
                    if let Some(signed) = extended(load, ext) {
                        let ext = match (signed, sf) {
                            (false, _) => EntryExt::Zero,
                            (true, true) => EntryExt::Sign,
                            (true, false) => EntryExt::Sign32,
                        };
                        out[0] = Some((rd, Value::TableLoad(shapes.add(Shape { ext, ..load }))))
                    }
                }
            }
            Insn::Load { size, ext, rt, rn, addr } => {
                let place = self.place(rn, addr);
                assumed |= self.reach(place, 1 << size).any(|c| c.assumed);
                let value = self.load(at, size, ext, addr, rt, rn, elf, shapes);
                let bits = match ext {
                    LoadExt::Zero => 8 << size,
                    LoadExt::Sign32 => 32,
                    LoadExt::Sign64 => 64,
                };
                out[0] = Some((rt, value.unwrap_or(fresh(rt, bits)))).filter(|_| rt != 31);
                out[2] = self.write_back(rn, addr)
            }
            Insn::LoadLit { size: 3, rt, at: address, .. } if elf.readonly(address, 8) => {
                out[0] = Some((rt, Value::Slot(address)))
            }
            Insn::LoadPair { size, signed: false, rt, rt2, rn, addr } => {
                let place = self.place(rn, addr);
                assumed |= self.reach(place, 2 << size).any(|c| c.assumed);
                if let Place::Stack(offset) = place {
                    let base_assumed = self.is_assumed(rn);
                    for (k, r, offset) in [(0, rt, offset), (1, rt2, offset + (1 << size))] {
                        let value = self.cell(at, offset, size, base_assumed).unwrap_or(fresh(r, 8 << size));
                        out[k] = Some((r, value)).filter(|_| r != 31)
                    }
                } else {
                    self.load_untracked(place, 2 << size)
                }
                out[2] = self.write_back(rn, addr)
            }
            Insn::Store { size, rt, rn, addr } => {
                self.store(at, size, rt, rn, addr, 0, shapes);
                out[2] = self.write_back(rn, addr)
            }
            Insn::StorePair { size, rt, rt2, rn, addr } => {
                self.store(at, size, rt, rn, addr, 0, shapes);
                self.store(at, size, rt2, rn, addr, 1 << size, shapes);
                out[2] = self.write_back(rn, addr)
            }
            Insn::VStore { size, rn, addr, .. } => {
                self.overwrite_at(at, rn, self.place(rn, addr), 1 << size);
                out[2] = self.write_back(rn, addr)
            }
            Insn::VStorePair { size, rn, addr, .. } => {
                self.overwrite_at(at, rn, self.place(rn, addr), 2 << size);
                out[2] = self.write_back(rn, addr)
            }
            Insn::LoadPair { size, rn, addr, .. } | Insn::VLoadPair { size, rn, addr, .. } => {
                self.load_untracked(self.place(rn, addr), 2 << size);
                out[2] = self.write_back(rn, addr)
            }
            Insn::VLoad { size, rn, addr, .. } => {
                self.load_untracked(self.place(rn, addr), 1 << size);
                out[2] = self.write_back(rn, addr)
            }
            Insn::StoreExclusive { rn, .. }
            | Insn::StoreExclusivePair { rn, .. }
            | Insn::CompareSwap { rn, .. }
            | Insn::Atomic { rn, .. }
            | Insn::Structs { load: false, rn, .. }
            | Insn::StructLane { load: false, rn, .. } => {
                self.overwrite_at(at, rn, self.place(rn, Addr::Offset(0)), 64)
            }
            _ => {}
        }

        if let Some((r, value)) = renamed {
            self.regs[usize::from(r)] = value
        }
        if effects.defs & FLAGS != 0 {
            self.test = test.filter(|_| !assumed)
        }
        let bits = result_bits(insn);
        for r in registers(effects.defs) {
            let value = out.iter().flatten().find(|o| o.0 == r).map(|o| o.1);
            let value = value.unwrap_or(fresh(r, if r == 31 { 64 } else { bits }));
            self.regs[usize::from(r)] = value;
            self.assumed &= !(1 << r);
            self.assumed |= u32::from(assumed && !value.is_any()) << r;
            if r == 31 {
                self.forget_below_sp(at)
            }
        }
        if let Ctl::Call(_) | Ctl::CallReg(_) = effects.ctl {
            self.call(at)
        } else if effects.ctl == Ctl::Svc {
            self.run_other_code(at);
            self.regs[0] = fresh(0, 64)
        }
    }

    /// Other code runs. It may write through x0-x18 (most of them are no arguments, but x18 can be the frame of a nested
    /// function) and whatever it learned earlier, and below sp.
    fn run_other_code(&mut self, at: u32) {
        for r in 0..19 {
            self.expose(self.reg(r))
        }
        self.overwrite(at, Place::Unknown, 0);
        self.forget_below_sp(at)
    }
    /// Registers x0-x18 and x30 do not survive a call. Only x0 and x1 can hold a result.
    fn call(&mut self, at: u32) {
        self.run_other_code(at);
        self.assumed &= !(0x7_FFFF | (1 << 30));
        for r in (0..19).chain([30]) {
            self.regs[usize::from(r)] = Value::Any { name: Name { at, loc: Loc::Reg(r) }, bits: 64, junk: r > 1 }
        }
    }

    /// Instruction `at` runs again: values that it made before get other names, as they are not what it makes now.
    fn forget(&mut self, at: u32, shapes: &mut Shapes) {
        let mut rename = |loc: Loc, value: &mut Value| match value {
            Value::Any { name, .. } if name.at == at => name.loc = loc,
            Value::TableLoad(id) | Value::TableTarget(id) => {
                let shape = *shapes.get(*id);
                if shape.index.is_some_and(|i| i.0 == at) {
                    *id = shapes.add(Shape { index: None, ..shape })
                }
            }
            _ => {}
        };
        for (r, value) in self.regs.iter_mut().enumerate() {
            rename(Loc::Reg(r as u8), value)
        }
        for cell in &mut self.cells {
            rename(Loc::Cell(cell.offset as i32), &mut cell.value)
        }
        self.facts.retain(|f| f.name.at != at);
        if let Some(Test::Compare { name, .. } | Test::Carry { name, .. }) = self.test {
            if name.at == at {
                self.test = None
            }
        }
    }

    /// a + (b extended and shifted)
    fn add(&self, a: Value, b: Value, ext: Extend, shift: u8, shapes: &mut Shapes) -> Option<Value> {
        let (Value::Const(a, at), true) = (a, shift < 64) else { return None };
        match b {
            Value::Const(b, _) => Some(Value::Const(a.wrapping_add(extend(b, ext) << shift), at)),
            Value::TableLoad(id) => {
                let load = *shapes.get(id);
                let ext = if extended(load, ext)? { EntryExt::Sign } else { EntryExt::Zero };
                let anchor = Some(Anchor { address: a, at, shift });
                Some(Value::TableTarget(shapes.add(Shape { ext, anchor, ..load })))
            }
            _ => None,
        }
    }

    // ---- memory ----
    /// the address at an offset from another one in the frame, unless it is too far away
    fn frame_address(&mut self, base: i64, offset: i64) -> Option<Value> {
        let sum = base.wrapping_add(offset);
        if sum.unsigned_abs() < MAX_DEPTH {
            return Some(Value::Frame(sum));
        }
        self.expose(Value::Frame(base));
        None
    }
    fn place(&self, rn: Reg, addr: Addr) -> Place {
        match (self.reg(rn), addr) {
            (Value::Frame(base), Addr::Offset(offset) | Addr::Pre(offset)) => Place::Stack(base + i64::from(offset)),
            (Value::Frame(base), Addr::Post(_)) => Place::Stack(base),
            (Value::Frame(base), Addr::Index { rm, ext, .. }) => {
                // an index with the upper half cleared is not negative
                let positive = match (ext, self.x(rm)) {
                    (Extend::Uxtb | Extend::Uxth | Extend::Uxtw, _) => true,
                    (Extend::Uxtx | Extend::Sxtx, Value::Any { bits, .. }) => bits < 64,
                    _ => false,
                };
                Place::Indexed { base, positive }
            }
            (_, Addr::Index { .. }) => Place::Unknown,
            (Value::Const(v, _), _) if v >= FIRST_ADDRESS && !self.is_assumed(rn) => Place::Static,
            (Value::Slot(_), _) if !self.is_assumed(rn) => Place::Static,
            _ => Place::Unknown,
        }
    }
    /// the slots that an access can touch
    fn reach(&self, place: Place, bytes: i64) -> impl Iterator<Item = &Cell> {
        self.cells.iter().filter(move |c| c.hit(place, bytes, self.escaped) != Hit::No)
    }
    fn write_back(&mut self, rn: Reg, addr: Addr) -> Option<(Reg, Value)> {
        let (Addr::Pre(offset) | Addr::Post(offset)) = addr else { return None };
        let value = match self.reg(rn) {
            Value::Const(v, at) => Value::Const(v.wrapping_add(offset as u64), at),
            Value::Frame(base) => self.frame_address(base, i64::from(offset))?,
            _ => return None,
        };
        Some((rn, value))
    }

    #[allow(clippy::too_many_arguments)]
    fn load(
        &mut self,
        at: u32,
        size: u8,
        ext: LoadExt,
        addr: Addr,
        rt: Reg,
        rn: Reg,
        elf: &Elf,
        shapes: &mut Shapes,
    ) -> Option<Value> {
        let place = self.place(rn, addr);
        if let (Place::Stack(offset), LoadExt::Zero, true) = (place, ext, rt != 31) {
            return self.cell(at, offset, size, self.is_assumed(rn));
        }
        self.load_untracked(place, 1 << size);
        // the address of a table may be in read-only memory itself (the global offset table)
        let base = match self.reg(rn) {
            Value::Const(v, by) => (v, by),
            Value::Slot(address) => (read_slot(elf, address)?, None),
            _ => return None,
        };
        match addr {
            Addr::Offset(offset) | Addr::Pre(offset) if size == 3 => {
                let address = base.0.wrapping_add(offset as u64);
                elf.readonly(address, 8).then_some(Value::Slot(address))
            }
            Addr::Index { rm, ext: index_ext, shift } if shift == size && rm != 31 => {
                let index = self.reg(rm);
                let limit = match index_ext {
                    Extend::Uxtw => self.limit(index, 32, shapes),
                    // the same if it is not negative
                    Extend::Sxtw => self.limit(index, 32, shapes).filter(|l| l.count <= 1 << 31),
                    // A 32-bit check is enough for a compiler that knows the upper half to be zero (it may have been
                    // cleared where this analysis did not see it). If it were not, the check would be a bug.
                    Extend::Uxtx | Extend::Sxtx => {
                        self.limit(index, 64, shapes).or_else(|| self.limit(index, 32, shapes))
                    }
                    _ => return None,
                };
                let ext = match ext {
                    LoadExt::Zero => EntryExt::Zero,
                    LoadExt::Sign64 => EntryExt::Sign,
                    LoadExt::Sign32 => EntryExt::Sign32,
                };
                let index = Some((at, rm, index_ext));
                let shape = Shape { tbl: base.0, tbl_at: base.1, esize: 1 << size, ext, index, limit, anchor: None };
                Some(Value::TableLoad(shapes.add(shape)))
            }
            _ => None,
        }
    }

    /// The contents of a stack slot, which gets a name if it has none. (None: this does not work, as it is stored in parts
    /// or its address is only `assumed`.)
    fn cell(&mut self, at: u32, offset: i64, size: u8, assumed: bool) -> Option<Value> {
        let k = self.cells.partition_point(|c| c.offset < offset);
        if let Some(c) = self.cells.get(k).filter(|c| (c.offset, c.size) == (offset, size)) {
            return Some(c.value);
        }
        let place = Place::Stack(offset);
        if self.reach(place, 1 << size).next().is_some() {
            self.load_untracked(place, 1 << size);
            return None;
        }
        if assumed {
            return None;
        }
        let value = Value::Any { name: Name { at, loc: Loc::Cell(offset as i32) }, bits: 8 << size, junk: false };
        self.cells.insert(k, Cell { offset, size, value, assumed: false });
        Some(value)
    }
    /// something is loaded, and what becomes of it is not followed
    fn load_untracked(&mut self, place: Place, bytes: i64) {
        let lowest = self.reach(place, bytes).filter_map(Cell::address).min();
        self.escaped = self.escaped.min(lowest.unwrap_or(i64::MAX))
    }
    /// Nothing is known any more about some slots. (They may still have what was there.)
    fn forget_cells(&mut self, which: impl Fn(&Cell) -> bool) {
        let escaped = &mut self.escaped;
        self.cells.retain(|c| {
            let gone = which(c);
            if gone {
                *escaped = c.address().map_or(*escaped, |a| a.min(*escaped))
            }
            !gone
        })
    }
    /// What is below sp can change at any time. If sp is not known, that may be everything.
    fn forget_below_sp(&mut self, at: u32) {
        match self.frame() {
            Some(sp) => self.forget_cells(|c| c.offset < sp),
            None => self.distrust(at, |_| true),
        }
    }
    /// something unknown is stored
    fn overwrite(&mut self, at: u32, place: Place, bytes: i64) {
        if let Place::Stack(offset) = place {
            self.cells.retain(|c| !(offset <= c.offset && c.end() <= offset + bytes))
        }
        let escaped = self.escaped;
        self.distrust(at, |c| c.hit(place, bytes, escaped) == Hit::Possible);
        self.forget_cells(|c| c.hit(place, bytes, escaped) == Hit::Likely)
    }
    fn overwrite_at(&mut self, at: u32, rn: Reg, place: Place, bytes: i64) {
        self.overwrite(at, place, bytes);
        if self.is_assumed(rn) {
            // it may have been another address
            self.distrust(at, |_| true)
        }
    }
    /// Some slots may have changed, at instruction `at`. What is in them is a new value then, but it is likely that what
    /// was known still holds.
    fn distrust(&mut self, at: u32, which: impl Fn(&Cell) -> bool) {
        for c in self.cells.iter_mut().filter(|c| which(c)) {
            let Value::Any { name: old, .. } = &mut c.value else {
                c.assumed = true;
                continue;
            };
            let name = Name { at, loc: Loc::Cell(c.offset as i32) };
            for k in 0..self.facts.len() {
                let Fact { name: of, bits, limit } = self.facts[k];
                if of == *old && name != of {
                    self.facts.push(Fact { name, bits, limit: Limit { assumed: true, ..limit } })
                }
            }
            *old = name
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn store(&mut self, at: u32, size: u8, rt: Reg, rn: Reg, addr: Addr, offset: i64, shapes: &Shapes) {
        let bits = 8 << size;
        let value = self.x(rt);
        let place = match self.place(rn, addr) {
            Place::Stack(base) => Place::Stack(base + offset),
            place => place,
        };
        self.overwrite_at(at, rn, place, 1 << size);
        let Place::Stack(offset) = place else { return self.expose(value) };
        if offset + (1 << size) > self.escaped {
            return self.expose(value);
        }
        let value = State::low(value, bits, shapes).unwrap_or_else(|| {
            self.expose(value);
            Value::Any { name: Name { at, loc: Loc::Cell(offset as i32) }, bits, junk: false }
        });
        let base_assumed = self.is_assumed(rn);
        if base_assumed && value.is_any() {
            return;
        }
        let assumed = base_assumed || rt != 31 && self.is_assumed(rt);
        let k = self.cells.partition_point(|c| c.offset < offset);
        self.cells.insert(k, Cell { offset, size, value, assumed })
    }
    /// This value is not followed any further. If it is an address in the frame, any pointer may point there now.
    fn expose(&mut self, value: Value) {
        if let Value::Frame(offset) = value {
            self.escaped = self.escaped.min(offset)
        }
    }

    // ---- joins ----
    /// Another path with the state `other` leads to `node`, whose state this is. Returns whether that changed it.
    pub(crate) fn join(&mut self, other: &State, node: u32, shapes: &mut Shapes) -> bool {
        let mut joined = State {
            regs: self.regs,
            cells: Vec::with_capacity(self.cells.len()),
            facts: Vec::new(),
            test: self.test.filter(|_| self.test == other.test),
            escaped: self.escaped.min(other.escaped),
            assumed: 0,
        };
        let mut meeting = Meeting { node: node | JOIN, a: self, b: other, shapes, facts: Vec::new() };
        for (r, value) in joined.regs.iter_mut().enumerate() {
            let (joint, assumed) = meeting.value(Loc::Reg(r as u8), *value, other.regs[r]);
            *value = joint;
            let r = r as u8;
            let assumed = !joint.is_any() && (assumed || self.is_assumed(r) || other.is_assumed(r));
            joined.assumed |= u32::from(assumed) << r
        }
        for a in &self.cells {
            let found = other.cells.binary_search_by_key(&a.offset, |c| c.offset);
            if let Some(b) = found.ok().map(|k| other.cells[k]).filter(|b| b.size == a.size) {
                let (value, assumed) = meeting.value(Loc::Cell(a.offset as i32), a.value, b.value);
                let assumed = !value.is_any() && (assumed || a.assumed || b.assumed);
                joined.cells.push(Cell { value, assumed, ..*a })
            }
        }
        let node = node | JOIN;
        joined.facts = std::mem::take(&mut meeting.facts);
        for f in self.facts.iter().filter(|f| f.name.at != node) {
            if let Some(g) = other.facts.iter().find(|g| (g.name, g.bits) == (f.name, f.bits)) {
                joined.facts.push(Fact { limit: f.limit.or(g.limit), ..*f })
            }
        }
        for side in [&*self, other] {
            joined.expose_lost(side)
        }
        joined.tidy();
        let changed = joined != *self;
        *self = joined;
        changed
    }
    /// expose the addresses that `side`, a part of this joined state, has in registers and slots where this one does not
    fn expose_lost(&mut self, side: &State) {
        for (r, &value) in side.regs.iter().enumerate() {
            if self.regs[r] != value {
                self.expose(value)
            }
        }
        for c in side.cells.iter().filter(|c| c.address().is_some()) {
            let k = self.cells.binary_search_by_key(&c.offset, |c| c.offset);
            if k.ok().is_none_or(|k| self.cells[k].value != c.value) {
                self.expose(c.value)
            }
        }
    }
    /// make states comparable: only facts about values that are still there, sorted
    pub(crate) fn tidy(&mut self) {
        let mut facts = std::mem::take(&mut self.facts);
        facts.retain(|f| self.holds(f.name));
        facts.sort_unstable_by_key(|f| (f.name, f.bits));
        self.facts = facts
    }
    fn holds(&self, wanted: Name) -> bool {
        let is = |v: &Value| matches!(v, Value::Any { name, .. } if *name == wanted);
        self.regs.iter().any(is) || self.cells.iter().any(|c| is(&c.value))
    }
}

/// two states that meet at a node
struct Meeting<'s> {
    node: u32,
    a: &'s State,
    b: &'s State,
    shapes: &'s mut Shapes,
    /// about the names made here
    facts: Vec<Fact>,
}

impl Meeting<'_> {
    /// the value at `loc`, `a` on one side and `b` on the other, and whether it is only assumed
    fn value(&mut self, loc: Loc, a: Value, b: Value) -> (Value, bool) {
        let name = Name { at: self.node, loc };
        // what was made here before and is in another place now is not what will be made here
        let stale = |v: Value| matches!(v, Value::Any { name: n, .. } if n.at == self.node && n != name);
        let is_junk = |v: Value| matches!(v, Value::Any { junk: true, .. });
        let is_address = |v: Value| match v {
            Value::Any { .. } | Value::TableLoad(_) => false,
            Value::Const(v, _) => v >= FIRST_ADDRESS,
            Value::Frame(_) | Value::Slot(_) | Value::TableTarget(_) => true,
        };
        let own = |v: Value| matches!(v, Value::Any { name: n, .. } if n == name);
        if !stale(a) && !stale(b) && !own(a) {
            match (a, b) {
                _ if a == b => return (a, false),
                (Value::Const(v, _), Value::Const(w, _)) if v == w => return (Value::Const(v, None), false),
                (Value::TableLoad(x), Value::TableLoad(y)) => {
                    if let Some(id) = self.shapes.join(x, y) {
                        return (Value::TableLoad(id), false);
                    }
                }
                (Value::TableTarget(x), Value::TableTarget(y)) => {
                    if let Some(id) = self.shapes.join(x, y) {
                        return (Value::TableTarget(id), false);
                    }
                }
                _ if is_junk(a) && is_address(b) => return (b, true),
                _ if is_junk(b) && is_address(a) => return (a, true),
                _ => {}
            }
        } else if own(a) && is_junk(a) && is_address(b) {
            return (b, true);
        }
        let bits_of = |v: Value| match v {
            Value::Any { bits, .. } => bits,
            Value::Const(v, _) => width(v),
            _ => 64,
        };
        let bits = bits_of(a).max(bits_of(b));
        // (a limit for all bits is one for fewer, too)
        for bits in [bits, 32, 16, 8].into_iter().filter(|&n| n <= bits) {
            let limits = self.a.limit(a, bits, self.shapes).zip(self.b.limit(b, bits, self.shapes));
            // (not what follows from the number of bits: it would come and go with other paths)
            if let Some(limit) = limits.map(|(x, y)| x.or(y)).filter(|limit| limit.count <= mask(bits)) {
                self.facts.push(Fact { name, bits, limit });
                break;
            }
        }
        (Value::Any { name, bits, junk: is_junk(a) && is_junk(b) }, false)
    }
}

/// how many bits a number has
fn width(v: u64) -> u8 {
    64 - v.leading_zeros() as u8
}
/// this many low bits
fn mask(bits: u8) -> u64 {
    u64::MAX.checked_shr(64 - u32::from(bits)).unwrap_or(0)
}

fn extend(v: u64, ext: Extend) -> u64 {
    match ext {
        Extend::Uxtb => u64::from(v as u8),
        Extend::Uxth => u64::from(v as u16),
        Extend::Uxtw => u64::from(v as u32),
        Extend::Sxtb => v as i8 as u64,
        Extend::Sxth => v as i16 as u64,
        Extend::Sxtw => v as i32 as u64,
        Extend::Uxtx | Extend::Sxtx => v,
    }
}

/// Whether extending a loaded entry once more gives the sign-extended entry (or the zero-extended one; None: neither).
fn extended(load: Shape, ext: Extend) -> Option<bool> {
    let (bytes, signed) = match ext {
        Extend::Uxtb => (1, false),
        Extend::Uxth => (2, false),
        Extend::Uxtw => (4, false),
        Extend::Sxtb => (1, true),
        Extend::Sxth => (2, true),
        Extend::Sxtw => (4, true),
        Extend::Uxtx | Extend::Sxtx => (8, false),
    };
    match load.ext {
        _ if bytes < load.esize => None,
        EntryExt::Zero | EntryExt::Sign32 | EntryExt::Sign if bytes == load.esize && bytes < 8 => Some(signed),
        EntryExt::Zero => Some(false),
        EntryExt::Sign if bytes == 8 || signed => Some(true),
        EntryExt::Sign32 if bytes == 4 && signed => Some(true),
        EntryExt::Sign | EntryExt::Sign32 => None,
    }
}

/// Of the registers that an instruction uses, those where `State::step` does not keep track of a stack address: one that
/// is computed from it may be used without notice.
fn untracked(insn: &Insn, uses: u128) -> u128 {
    match *insn {
        Insn::Load { addr, .. } | Insn::Store { addr, .. } | Insn::VLoad { addr, .. } | Insn::VStore { addr, .. } => {
            match addr {
                Addr::Index { rm, .. } if rm != 31 => 1 << rm,
                _ => 0,
            }
        }
        Insn::AddSubImm { sf: true, .. }
        | Insn::LogicReg { sf: true, op: Logic::Orr, invert: false, rn: 31, amount: 0, .. }
        | Insn::LoadPair { .. }
        | Insn::StorePair { .. }
        | Insn::VLoadPair { .. }
        | Insn::VStorePair { .. }
        | Insn::Prefetch { .. } => 0,
        _ => uses,
    }
}

/// the registers in a set that have a place in `State`
fn registers(set: u128) -> impl Iterator<Item = Reg> {
    (0..32).filter(move |r| (set >> r) & 1 == 1)
}

/// the number of bits that an instruction's results have; the others are zero
fn result_bits(insn: &Insn) -> u8 {
    match *insn {
        Insn::Cset { mask: false, .. } => 1,
        Insn::LogicImm { op: Logic::And | Logic::Ands, mask, .. } => width(mask),
        Insn::Bitfield { op: Bitfield::Ubfm, immr, imms, .. } if imms >= immr => imms - immr + 1,
        Insn::LoadLit { size, ext: LoadExt::Zero, .. } => 8 << size,
        Insn::LoadExclusive { size, .. } | Insn::LoadExclusivePair { size, .. } | Insn::Atomic { size, .. } => {
            8 << size
        }
        Insn::AddSubImm { sf, .. }
        | Insn::AddSubReg { sf, .. }
        | Insn::AddSubExt { sf, .. }
        | Insn::AddSubCarry { sf, .. }
        | Insn::LogicImm { sf, .. }
        | Insn::LogicReg { sf, .. }
        | Insn::Movk { sf, .. }
        | Insn::Bitfield { sf, .. }
        | Insn::Extr { sf, .. }
        | Insn::CondSel { sf, .. }
        | Insn::Cset { sf, .. }
        | Insn::Div { sf, .. }
        | Insn::ShiftReg { sf, .. }
        | Insn::Reverse { sf, .. }
        | Insn::CountLeading { sf, .. }
        | Insn::MulAdd { sf, .. }
        | Insn::FpToInt { sf, .. }
        | Insn::FmovToGpr { sf, .. }
        | Insn::Simd(Simd::LaneToGpr { sf, .. }) => {
            if sf {
                64
            } else {
                32
            }
        }
        _ => 64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::a64::{decode, effects};
    use crate::testutil::{asm::*, TestElf, DATA, TEXT};

    fn steps(state: &mut State, code: &[u32]) {
        let elf = TestElf::new(code).build();
        let elf = Elf::parse(&elf).unwrap();
        let mut shapes = Shapes::default();
        for (k, &word) in code.iter().enumerate() {
            let insn = decode(word, TEXT + 4 * k as u64);
            state.step((k as u32, false), &insn, effects(&insn), &elf, &mut shapes)
        }
    }
    /// the state after straight-line code at the start of a function
    fn run(code: &[u32]) -> State {
        let mut state = State::entry(true);
        steps(&mut state, code);
        state
    }
    /// what is in x3 after `code`, which starts with 32 bytes of stack and an address in the slot 8 bytes above sp, and
    /// then a load of that slot
    fn slot_after(code: &[u32]) -> (Option<u64>, bool) {
        let start = [sub_sp(32), adrp(1, TEXT + 4, DATA), str_sp(1, 8)];
        let state = run(&[&start[..], code, &[ldr_sp(3, 8)]].concat());
        let value = match state.reg(3) {
            Value::Const(v, _) => Some(v),
            _ => None,
        };
        (value, state.is_assumed(3))
    }
    const KNOWN: (Option<u64>, bool) = (Some(DATA), false);
    const ASSUMED: (Option<u64>, bool) = (Some(DATA), true);
    const LOST: (Option<u64>, bool) = (None, false);

    #[test]
    fn stack_addresses_are_followed_through_copies_and_slots() {
        let state = run(&[sub_sp(32), add_imm(1, 31, 16), mov(2, 1), stp(2, 0, 31, 0), ldr_sp(3, 0)]);
        assert_eq!([2, 3].map(|r| state.reg(r)), [Value::Frame(-16); 2]);
        assert_eq!(state.escaped, i64::MAX);
        // so a store through the copy is known to be one to the slot
        assert_eq!(slot_after(&[add_imm(4, 31, 8), mov(5, 4), str_imm(9, 5, 0)]), LOST);
        assert_eq!(slot_after(&[add_imm(4, 31, 16), mov(5, 4), str_imm(9, 5, 0)]), KNOWN);
    }

    /// wherever an address in the frame is not followed any further, it counts as known to others
    #[test]
    fn stack_addresses_do_not_get_lost() {
        let escaped = |code: &[u32]| run(&[&[sub_sp(32), add_imm(1, 31, 16)], code].concat()).escaped;
        assert_eq!(escaped(&[mov(2, 1)]), i64::MAX);
        for code in [
            &[w(mov(2, 1))][..],                            // a part of it
            &[add_lsl(2, 1, 3, 0)],                         // computed from it
            &[str_imm(1, 2, 0)],                            // stored
            &[str_reg(4, 2, 1)],                            // the index of a store
            &[ldr_uxtw(4, 2, 1)],                           // or load
            &[stp(1, 2, 31, 0), ldr_sp(4, 0) & !(1 << 30)], // loaded in part (ldr w4, [sp])
            &[bl(1)],                                       // an argument
        ] {
            assert_eq!(escaped(code), -16, "{code:x?}")
        }
        // more than MAX_DEPTH away: add x1, x1, #0xfff, lsl #12
        assert!(escaped(&[0x917F_FC21; 70]) < i64::MAX);

        let mut one = run(&[sub_sp(32), add_imm(1, 31, 16)]);
        let other = run(&[sub_sp(32), movz(1, 7)]);
        assert!(one.join(&other, 5, &mut Shapes::default()));
        assert_eq!(one.escaped, -16, "the register can have it after the paths meet");
    }

    #[test]
    fn negative_offsets_from_a_frame_pointer() {
        let fp = add_imm(29, 31, 16);
        assert_eq!(slot_after(&[fp, str_reg(9, 29, 2)]), ASSUMED);
        assert_eq!(slot_after(&[fp, sub(8, 29, 2), str_imm(9, 8, 0)]), ASSUMED);
        assert_eq!(slot_after(&[fp, str_uxtw(9, 29, 2)]), KNOWN, "the index is not negative");
        assert_eq!(slot_after(&[fp, w(mov(2, 2)), str_reg(9, 29, 2)]), KNOWN, "nor is this one");
        assert_eq!(slot_after(&[add_imm(0, 31, 16), bl(1)]), ASSUMED);
        assert_eq!(slot_after(&[bl(1), str_imm(9, 2, 0)]), KNOWN, "nothing has an address in the frame");
        // upwards, a store is likely to hit the slot
        assert_eq!(slot_after(&[add_imm(29, 31, 0), str_uxtw(9, 29, 2)]), LOST);
        assert_eq!(slot_after(&[add_imm(0, 31, 8), bl(1)]), LOST);
    }

    #[test]
    fn slots_below_sp_do_not_last() {
        assert_eq!(slot_after(&[add_imm(31, 31, 32), bl(1), sub_sp(32)]), LOST);
        assert_eq!(slot_after(&[add_imm(31, 31, 32), sub_sp(32)]), LOST);
        assert_eq!(slot_after(&[sub_sp(16), bl(1), add_imm(31, 31, 16)]), KNOWN);
        // written below sp
        let state =
            run(&[adrp(1, TEXT, DATA), add_imm(2, 31, 0), sub_sp(32), str_sp(1, 0), add_imm(31, 31, 16), bl(1)]);
        assert!(state.cells.is_empty());
    }

    /// a slot of which only the end is above an address that others have
    #[test]
    fn slots_that_overlap_what_others_can_write() {
        let store_after = |code: &[u32]| {
            let state = run(&[&[sub_sp(32), adrp(1, TEXT + 4, DATA)], code, &[str_sp(1, 8), ldr_sp(3, 8)]].concat());
            matches!(state.reg(3), Value::Const(..))
        };
        assert!(!store_after(&[add_imm(0, 31, 12), w(mov(2, 0))]));
        assert!(!store_after(&[add_imm(0, 31, 8), w(mov(2, 0))]));
        assert!(store_after(&[add_imm(0, 31, 16), w(mov(2, 0))]));
    }

    /// a store through an address that is junk on one path may have gone anywhere
    #[test]
    fn stores_through_assumed_addresses() {
        let start = [sub_sp(32), adrp(1, TEXT + 4, DATA), str_sp(1, 8)];
        let mut state = run(&[&start[..], &[add_imm(9, 31, 16)]].concat());
        state.join(&run(&start), 50, &mut Shapes::default());
        assert_eq!((state.reg(9), state.is_assumed(9), state.is_assumed(1)), (Value::Frame(-16), true, false));
        steps(&mut state, &[str_imm(7, 9, 0), ldr_sp(3, 8)]);
        assert!(matches!(state.reg(3), Value::Const(DATA, _)) && state.is_assumed(3));
        // what is computed from it is no better, but a new value is
        steps(&mut state, &[add_imm(4, 3, 8), ldr_imm(5, 3, 0), movz(3, 1)]);
        assert_eq!([3, 4, 5].map(|r| state.is_assumed(r)), [false, true, false]);
    }

    #[test]
    fn movk_of_the_lower_half() {
        let value = |last: u32| match run(&[movz(1, 5), movk(1, 1, 2), last]).reg(1) {
            Value::Const(v, _) => v,
            v => panic!("{v:?}"),
        };
        assert_eq!(value(movk(1, 7, 1)), 0x1_0007_0005);
        assert_eq!(value(w(movk(1, 7, 1))), 0x7_0005, "the upper half is cleared");
    }

    #[test]
    fn comparison_with_the_largest_number() {
        let facts = |first: u32| {
            let cmp = sub(31, 0, 1) | (1 << 29);
            let all = [1, 2, 3].map(|part| movk(1, 0xFFFF, part));
            let mut state = run(&[&[first][..], &all, &[cmp]].concat());
            assert!(state.assume(&Insn::BCond { cond: cond::LS, target: TEXT }, true));
            state.facts.iter().map(|f| f.limit.count).collect::<Vec<_>>()
        };
        assert_eq!(facts(movz(1, 0xFFFE)), [u64::MAX]);
        assert_eq!(facts(movz(1, 0xFFFF)), [0; 0], "no limit at all");
    }
}
