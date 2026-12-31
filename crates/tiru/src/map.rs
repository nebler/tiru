//! The address map (`--map`): JSON that relates guest addresses to offsets in the module, and describes the recovered
//! control flow.
use crate::emit::Body;
use crate::json;
use crate::lift::{Em, Glue};
use crate::reentry::Unit;
use crate::types::Term;
use crate::Prog;
use std::fmt::Write;

/// the map of one function body
pub(crate) struct FuncMap {
    /// guest address -> offset in the body, in emission order
    marks: Vec<(u64, u32)>,
    /// byte ranges of glue code
    spans: Vec<(u32, u32, Glue)>,
    /// the control-flow part, as JSON members
    flow: String,
}

impl FuncMap {
    /// `header`: the size of the local declarations before the code in `em`
    pub(crate) fn new(
        prog: &Prog,
        unit: &Unit,
        em: &Em,
        header: u32,
        is_loop: impl Fn(usize) -> bool,
        dispatch: bool,
    ) -> FuncMap {
        FuncMap {
            marks: em.marks.iter().map(|&(a, offset)| (a, offset + header)).collect(),
            spans: em.spans.iter().map(|&(start, end, kind)| (start + header, end + header, kind)).collect(),
            flow: control_flow(prog, unit, is_loop, dispatch),
        }
    }
}

/// `a` relative to `entry`
fn relative(a: u64, entry: u64) -> i64 {
    a.wrapping_sub(entry) as i64
}
fn join(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(",")
}

/// "bb": blocks [start, end, terminator kind, is loop header, successors], with addresses relative to the entry (null for
/// blocks the translator added); "jt": jump tables [br, anchor, number of targets, flags]
fn control_flow(prog: &Prog, unit: &Unit, is_loop: impl Fn(usize) -> bool, dispatch: bool) -> String {
    let entry = unit.f.entry;
    let blocks = join(unit.f.blocks.iter().enumerate().map(|(k, b)| {
        let kind = match &b.term {
            Term::Jump(_) => "j",
            Term::Cond(..) => "c",
            Term::Table { .. } => "t",
            Term::IndTail(_) => "i",
            Term::Ret(_) => "r",
            Term::Trap => "x",
            Term::Halt => "h",
            Term::Switch(_) => "s",
            Term::TableJump(..) => "tj",
            Term::Resume(_) => "re",
        };
        let at = |a| if b.is_synthetic() { "null".to_string() } else { relative(a, entry).to_string() };
        let succs = join(b.succs.iter().map(usize::to_string));
        format!("[{},{},\"{kind}\",{},[{succs}]]", at(b.start), at(b.end), u8::from(is_loop(k)))
    }));
    let tables = join(unit.f.blocks.iter().filter(|b| b.has_term_insn).filter_map(|b| {
        let shared = match b.term {
            Term::Table { .. } => false,
            Term::TableJump(..) => true,
            _ => return None,
        };
        let t = prog.tables.sites.get(&b.last())?;
        let flags = [t.labelset, t.bounded, t.hoisted, t.absolute, shared];
        let flags = flags.iter().rev().fold(0, |bits, &flag| (bits << 1) | u8::from(flag));
        let (br, anchor) = (relative(b.last(), entry), relative(t.anchor_insn, entry));
        Some(format!("[{br},{anchor},{},{flags}]", t.targets.len()))
    }));
    format!(
        "\"bb\":[{blocks}],\"jt\":[{tables}],\"irr\":{},\"dispatch\":{}",
        u8::from(unit.repaired),
        u8::from(dispatch)
    )
}

/// Per function: Wasm index, guest entry, symbol, start and end of the body in the module, number of blocks, and "pairs" of
/// guest pc - entry, offset in the body. A loop function (see `reentry`) has the entry of the function it was split off,
/// and `"loop":1`.
pub(crate) fn render(prog: &Prog, units: &[Unit], bodies: &[Body], offsets: &[usize]) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{{\"version\":2,\"text_lo\":{},\"text_hi\":{},\"funcs\":[", prog.text.lo, prog.text.hi);
    let maps = bodies.iter().filter_map(|b| Some((b.code.len(), b.map.as_ref()?)));
    for (k, ((u, (len, map)), start)) in units.iter().zip(maps).zip(offsets).enumerate() {
        let entry = u.f.entry;
        if k > 0 {
            o.push_str(",\n")
        }
        let _ = write!(
            o,
            "{{\"idx\":{},\"entry\":{entry},\"name\":{},\"start\":{start},\"end\":{},\"blocks\":{},",
            u.idx,
            json::string(&prog.name_of(u)),
            start + len,
            u.blocks
        );
        if u.is_loop {
            o.push_str("\"loop\":1,")
        }
        let pairs = join(map.marks.iter().map(|&(a, offset)| format!("{},{offset}", relative(a, entry))));
        let spans = join(map.spans.iter().map(|&(start, end, kind)| format!("{start},{end},{}", kind as u8)));
        let _ = write!(o, "\"pairs\":[{pairs}],\"spans\":[{spans}],{}}}", map.flow);
    }
    if !units.is_empty() {
        o.push('\n')
    }
    o.push_str("]}\n");
    o
}
