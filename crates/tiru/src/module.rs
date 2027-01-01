//! The Wasm module around the function bodies: types, imports, tables, globals, exports, helper functions and names.
//!
//! A statically linked program is a self-contained module that exports its memory, indirect-call table and register file.
//! In PIC mode these are shared by every module of the process, so they are imports, and `base` and `toff` say where the
//! loader placed this file.
use crate::abi::{registers, Abi, Signature};
use crate::emit::{thunk, Body};
use crate::lift::{regtype, F_SMULH, F_UMULH, G_PC, G_TOFF, NGLOBAL, NREG};
use crate::reentry::Unit;
use crate::wasm::{kind, op, sec, Code, Emit, Module, CONST, F64, FUNC, FUNCREF, I32, I64, VAR};
use crate::Prog;
use std::collections::HashMap;

/// PIC modules: table slot k stands for guest address TBASE + 4k (one table shared by every loaded module; the host
/// places position-independent files in a code arena starting here)
pub(crate) const TBASE: u64 = 0x0010_0000;

/// `run`, the trampoline: calls the function for the guest pc in the register file until the host stops it
const F_RUN: u32 = 4;
/// Wasm function index of the first guest function
pub(crate) const FIRST_FUNC: u32 = 5;
const HELPERS: u32 = FIRST_FUNC - F_UMULH;

/// function types
const T_VOID: u64 = 0;
const T_SYS: u64 = 1;
const T_TRAP: u64 = 2;
const T_MULH: u64 = 3;
/// the first type for a function with a `Signature` that is not plain
const T_FIRST: u64 = 4;

/// Indices of the module's own globals, which follow the register file (and in PIC modules the other imported globals).
#[derive(Clone, Copy)]
pub(crate) struct OwnGlobals {
    /// guest call counter (`Config::count_calls`)
    pub(crate) calls: u32,
    /// the jump target and index for a loop function that starts in a shared dispatch block
    pub(crate) target: u32,
    pub(crate) index: u32,
    /// the stack pointer and thread of the running continuation driver
    pub(crate) active_sp: u32,
    pub(crate) active_thread: u32,
    /// a loop function asks its caller to call it again (without tail calls)
    pub(crate) again: u32,
}

impl OwnGlobals {
    pub(crate) fn new(pic: bool) -> OwnGlobals {
        let calls = if pic { NGLOBAL + 2 } else { NGLOBAL };
        OwnGlobals {
            calls,
            target: calls + 1,
            index: calls + 2,
            active_sp: calls + 3,
            active_thread: calls + 4,
            again: calls + 5,
        }
    }
}

fn global_type(g: u32) -> u8 {
    if (g as usize) < NREG {
        regtype(g as usize)
    } else {
        I64
    }
}

/// the module, and the offset of each function body in it
pub(crate) fn build(prog: &Prog, units: &[Unit], abi: &Abi, bodies: &[Body]) -> (Vec<u8>, Vec<usize>) {
    let pic = prog.cfg.pic;
    let mut m = Module::new();
    let mut signatures = vec![Signature::PLAIN];
    let mut type_of = HashMap::from([(Signature::PLAIN, T_VOID)]);
    for u in units {
        type_of.entry(abi.of(u.idx)).or_insert_with_key(|&signature| {
            signatures.push(signature);
            T_FIRST + signatures.len() as u64 - 2
        });
    }
    m.section(sec::TYPE, &types(&signatures[1..]));
    m.section(sec::IMPORT, &imports(pic));

    let mut c = Code::default();
    let functions = u64::from(HELPERS) + (units.len() + abi.thunks.len()) as u64;
    c.u(functions);
    for t in [T_MULH, T_MULH, T_VOID] {
        c.u(t)
    }
    for u in units {
        c.u(type_of[&abi.of(u.idx)])
    }
    for _ in &abi.thunks {
        c.u(T_VOID)
    }
    m.section(sec::FUNCTION, &c);

    if !pic {
        let mut c = Code::default();
        c.u(1);
        c.op(FUNCREF);
        c.op(0);
        c.u((prog.text.hi - prog.text.lo) / 4);
        m.section(sec::TABLE, &c);
        let mut c = Code::default();
        c.u(1);
        c.op(1);
        c.u(4096);
        c.u(65536);
        m.section(sec::MEMORY, &c);
    }
    let has_loops = units.iter().any(|u| u.is_loop);
    m.section(sec::GLOBAL, &globals(prog, !prog.cfg.tailcalls && has_loops));
    m.section(sec::EXPORT, &exports(pic));
    m.section(sec::ELEMENT, &elements(prog, units, abi));

    let mut c = Code::default();
    c.u(functions);
    for body in [mulh(false), mulh(true), run(prog)] {
        c.sized(&body.0)
    }
    let mut offsets = Vec::with_capacity(units.len());
    for body in bodies {
        c.u(body.code.len() as u64);
        offsets.push(c.0.len());
        c.ops(&body.code)
    }
    for &f in &abi.thunks {
        c.sized(&thunk(prog, abi.of(f), f))
    }
    let start = m.section(sec::CODE, &c);
    for offset in &mut offsets {
        *offset += start
    }
    if prog.cfg.names {
        m.section(sec::CUSTOM, &names(prog, units, abi));
    }
    (m.finish(), offsets)
}

/// `of_units`: the signatures that are not plain
fn types(of_units: &[Signature]) -> Code {
    let mut c = Code::default();
    let signatures: [(usize, usize); 4] = [(0, 0), (7, 1), (1, 0), (2, 1)];
    c.u((signatures.len() + of_units.len()) as u64);
    for (params, results) in signatures {
        c.op(FUNC);
        for n in [params, results] {
            c.u(n as u64);
            c.ops(&vec![I64; n])
        }
    }
    for signature in of_units {
        c.op(FUNC);
        for set in [signature.params, signature.results] {
            c.u(set.count_ones().into());
            registers(set).for_each(|r| c.op(regtype(r)))
        }
    }
    c
}

fn imports(pic: bool) -> Code {
    let mut c = Code::default();
    let functions = [("sys", T_SYS), ("trap", T_TRAP)];
    // PIC: memory, table, register file, base and toff
    c.u(functions.len() as u64 + if pic { 2 + u64::from(NGLOBAL) + 2 } else { 0 });
    for (name, t) in functions {
        c.import(name, kind::FUNC);
        c.u(t)
    }
    if pic {
        c.import("mem", kind::MEMORY);
        c.op(0);
        c.u(0);
        c.import("tbl", kind::TABLE);
        c.op(FUNCREF);
        c.op(0);
        c.u(0);
        let registers = (0..NGLOBAL).map(|g| (format!("g{g}"), global_type(g), VAR));
        for (name, t, mutable) in registers.chain([("base".into(), I64, CONST), ("toff".into(), I32, CONST)]) {
            c.import(&name, kind::GLOBAL);
            c.op(t);
            c.op(mutable)
        }
    }
    c
}

/// `driven`: loop functions are called in a loop, not by tail calls
fn globals(prog: &Prog, driven: bool) -> Code {
    let registers = if prog.cfg.pic { 0 } else { NGLOBAL };
    // the later ones of `OwnGlobals` only exist if something uses them
    let own = if driven || !prog.seeds.continuations.is_empty() { 5 } else { 3 };
    let own = std::iter::repeat_n(I64, own).chain(driven.then_some(I32));
    let all: Vec<u8> = (0..registers).map(global_type).chain(own).collect();
    let mut c = Code::default();
    c.u(all.len() as u64);
    for t in all {
        c.op(t);
        c.op(VAR);
        match t {
            I32 => c.i32c(0),
            F64 => c.f64c(0.0),
            _ => c.i64c(0),
        }
        c.end()
    }
    c
}

fn exports(pic: bool) -> Code {
    let calls = OwnGlobals::new(pic).calls;
    let mut c = Code::default();
    if pic {
        c.u(2);
        c.export("run", kind::FUNC, F_RUN)
    } else {
        c.u(4 + u64::from(NGLOBAL));
        c.export("mem", kind::MEMORY, 0);
        c.export("tbl", kind::TABLE, 0);
        c.export("run", kind::FUNC, F_RUN);
        for g in 0..NGLOBAL {
            c.export(&format!("g{g}"), kind::GLOBAL, g)
        }
    }
    c.export("calls", kind::GLOBAL, calls);
    c
}

/// one active segment per guest function: the table slot for its address
fn elements(prog: &Prog, units: &[Unit], abi: &Abi) -> Code {
    let guest = units.iter().filter(|u| !u.is_loop);
    let mut c = Code::default();
    c.u(guest.clone().count() as u64);
    for u in guest {
        c.op(0);
        if prog.cfg.pic {
            // toff + entry / 4 (an extended constant expression)
            c.gget(G_TOFF);
            c.i32c((u.f.entry / 4) as i32);
            c.op(op::I32_ADD)
        } else {
            c.i32c(((u.f.entry - prog.text.lo) / 4) as i32)
        }
        c.end();
        c.u(1);
        c.u(abi.plain_index(u.idx).into())
    }
    c
}

/// the standard "name" custom section, subsection 1 (function names): devtools and stack traces show guest symbols
fn names(prog: &Prog, units: &[Unit], abi: &Abi) -> Code {
    let mut c = Code::default();
    c.u(u64::from(HELPERS) + (units.len() + abi.thunks.len()) as u64);
    for (i, name) in [(F_UMULH, "umulh"), (F_SMULH, "smulh"), (F_RUN, "run")] {
        c.u(i.into());
        c.name(name)
    }
    for u in units {
        c.u(u.idx.into());
        c.name(&prog.name_of(u))
    }
    for u in units.iter().filter(|u| abi.plain_index(u.idx) != u.idx) {
        c.u(abi.plain_index(u.idx).into());
        c.name(&(prog.name_of(u) + ".thunk"))
    }
    let mut section = Code::default();
    section.name("name");
    section.op(1);
    section.sized(&c.0);
    section
}

fn run(prog: &Prog) -> Code {
    // through an emitter, which knows where the register file is
    let mut e = crate::lift::Em::new();
    e.regmem = prog.cfg.regmem;
    e.u(0);
    e.loop_();
    e.sget(G_PC);
    e.i64c(prog.table_origin() as i64);
    e.op(op::I64_SUB);
    e.i64c(2);
    e.op(op::I64_SHR_U);
    e.op(op::I32_WRAP_I64);
    e.call_indirect();
    e.br(0);
    e.end();
    e.end();
    Code(e.c)
}

/// the high half of a 64 x 64 bit product, from four 32 x 32 bit ones
fn mulh(signed: bool) -> Code {
    const LOW: i64 = 0xFFFF_FFFF;
    let mut c = Code::default();
    let (a, b) = (0, 1);
    let [a_lo, a_hi, b_lo, b_hi, t, u, v] = [2, 3, 4, 5, 6, 7, 8];
    c.u(1);
    c.u(7);
    c.op(I64);
    let low = |c: &mut Code, l: u32| {
        c.lget(l);
        c.i64c(LOW);
        c.op(op::I64_AND)
    };
    let high = |c: &mut Code, l: u32| {
        c.lget(l);
        c.i64c(32);
        c.op(op::I64_SHR_U)
    };
    let mul = |c: &mut Code, x: u32, y: u32| {
        c.lget(x);
        c.lget(y);
        c.op(op::I64_MUL)
    };
    for (x, lo, hi) in [(a, a_lo, a_hi), (b, b_lo, b_hi)] {
        low(&mut c, x);
        c.lset(lo);
        high(&mut c, x);
        c.lset(hi)
    }
    mul(&mut c, a_lo, b_lo);
    c.lset(t);
    mul(&mut c, a_hi, b_lo);
    high(&mut c, t);
    c.op(op::I64_ADD);
    c.lset(u);
    mul(&mut c, a_lo, b_hi);
    low(&mut c, u);
    c.op(op::I64_ADD);
    c.lset(v);
    mul(&mut c, a_hi, b_hi);
    high(&mut c, u);
    c.op(op::I64_ADD);
    high(&mut c, v);
    c.op(op::I64_ADD);
    if signed {
        // minus the other factor for each negative one
        for (x, y) in [(a, b), (b, a)] {
            c.lget(x);
            c.i64c(63);
            c.op(op::I64_SHR_S);
            c.lget(y);
            c.op(op::I64_AND);
            c.op(op::I64_SUB)
        }
    }
    c.end();
    c
}
