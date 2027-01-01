//! For unit tests: ELF files made in memory, an assembler for a few instructions, and runs through a control-flow graph.
use crate::config::Config;
use crate::elf::{Elf, ET_DYN, ET_EXEC, PF_X};
use crate::types::{Block, Callee, Edge, Func, TableSrc, Term};
use crate::Prog;
use std::collections::HashMap;

/// link addresses of the parts of a `TestElf`
pub(crate) const TEXT: u64 = 0x40_0000;
pub(crate) const DATA: u64 = 0x50_0000;
pub(crate) const UNWIND: u64 = 0x60_0000;

const PF_R: u32 = 4;
const PT_LOAD: u32 = 1;
const PT_GNU_EH_FRAME: u32 = 0x6474_E550;

/// a program with its entry at the first instruction
pub(crate) struct TestElf {
    etype: u16,
    text: Vec<u8>,
    data: Vec<u8>,
    unwind: Vec<u8>,
}

impl TestElf {
    pub(crate) fn new(code: &[u32]) -> TestElf {
        let text = code.iter().flat_map(|w| w.to_le_bytes()).collect();
        TestElf { etype: ET_EXEC, text, data: Vec::new(), unwind: Vec::new() }
    }
    /// read-only data at DATA
    pub(crate) fn data(mut self, data: &[u8]) -> TestElf {
        self.data = data.to_vec();
        self
    }
    /// contents at UNWIND, starting with .eh_frame_hdr (see `unwind_tables`)
    pub(crate) fn unwind(mut self, unwind: Vec<u8>) -> TestElf {
        self.unwind = unwind;
        self
    }
    pub(crate) fn shared_object(mut self) -> TestElf {
        self.etype = ET_DYN;
        self
    }
    /// without section headers
    pub(crate) fn build(&self) -> Vec<u8> {
        let parts = [(TEXT, PF_R | PF_X, &self.text), (DATA, PF_R, &self.data), (UNWIND, PF_R, &self.unwind)];
        let mut headers: Vec<(u32, u32, u64, usize, usize)> = Vec::new();
        let mut contents = Vec::new();
        for (addr, flags, bytes) in parts.into_iter().filter(|p| !p.2.is_empty()) {
            headers.push((PT_LOAD, flags, addr, contents.len(), bytes.len()));
            contents.extend_from_slice(bytes);
        }
        if let Some(&(_, flags, addr, off, size)) = headers.iter().find(|h| h.2 == UNWIND) {
            headers.push((PT_GNU_EH_FRAME, flags, addr, off, size))
        }
        let start = 64 + 56 * headers.len();
        let mut out = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
        for v in [self.etype, 183] {
            out.extend(v.to_le_bytes())
        }
        out.extend(1u32.to_le_bytes());
        for v in [TEXT, 64, 0] {
            out.extend(v.to_le_bytes())
        }
        out.extend(0u32.to_le_bytes());
        for v in [64, 56, headers.len() as u16, 64, 0, 0] {
            out.extend(v.to_le_bytes())
        }
        for (ty, flags, addr, off, size) in headers {
            out.extend(ty.to_le_bytes());
            out.extend(flags.to_le_bytes());
            for v in [(start + off) as u64, addr, addr, size as u64, size as u64, 8] {
                out.extend(v.to_le_bytes())
            }
        }
        out.extend(contents);
        out
    }
}

/// .eh_frame_hdr and then .eh_frame for functions (start, end, address of the language-specific data area), sorted. The
/// .eh_frame has no terminator.
pub(crate) fn unwind_tables(functions: &[(u64, u64, Option<u64>)]) -> Vec<u8> {
    let frame = UNWIND + 12 + 8 * functions.len() as u64;
    let rel = |to: u64, from: u64| (to.wrapping_sub(from) as i32).to_le_bytes();
    // version 1, "zLR", both pointer encodings pcrel sdata4
    let cie = [&[0; 4][..], &[1], b"zLR\0", &[4, 0x78, 30, 2, 0x1B, 0x1B, 0]].concat();
    let mut eh_frame = [&(cie.len() as u32).to_le_bytes()[..], &cie].concat();
    let mut table = Vec::new();
    for &(start, end, lsda) in functions {
        let at = frame + eh_frame.len() as u64;
        table.extend(rel(start, UNWIND));
        table.extend(rel(at, UNWIND));
        eh_frame.extend(20u32.to_le_bytes());
        eh_frame.extend(((at + 4 - frame) as u32).to_le_bytes());
        eh_frame.extend(rel(start, at + 8));
        eh_frame.extend(((end - start) as u32).to_le_bytes());
        eh_frame.push(4);
        // a null pointer is encoded as zero
        eh_frame.extend(lsda.map_or([0; 4], |lsda| rel(lsda, at + 17)));
        eh_frame.extend([0; 3])
    }
    let mut out = vec![1, 0x1B, 0x03, 0x3B];
    out.extend(rel(frame, UNWIND + 4));
    out.extend((functions.len() as u32).to_le_bytes());
    out.extend(table);
    out.extend(eh_frame);
    out
}

/// run `test` on the analysis of a program
pub(crate) fn with_prog<T>(elf: &[u8], cfg: &Config, test: impl FnOnce(&Prog, Vec<Func>) -> T) -> T {
    let (prog, funcs, _) = crate::analyze(Elf::parse(elf).unwrap(), cfg).unwrap();
    test(&prog, funcs)
}

/// instruction words; branch offsets count instructions
pub(crate) mod asm {
    pub(crate) const RET: u32 = 0xD65F_03C0;
    /// conditions: unsigned comparisons
    pub(crate) const LO: u32 = 3;
    pub(crate) const HI: u32 = 8;
    pub(crate) const LS: u32 = 9;

    pub(crate) fn movz(rd: u32, imm: u32) -> u32 {
        0xD280_0000 | (imm << 5) | rd
    }
    /// movk xd, #imm, lsl #(16 * part)
    pub(crate) fn movk(rd: u32, imm: u32, part: u32) -> u32 {
        0xF280_0000 | (part << 21) | (imm << 5) | rd
    }
    /// the variant of an instruction with w registers, for those where bit 31 is `sf`
    pub(crate) fn w(insn: u32) -> u32 {
        insn & !(1 << 31)
    }
    pub(crate) fn mov(rd: u32, rm: u32) -> u32 {
        0xAA00_03E0 | (rm << 16) | rd
    }
    pub(crate) fn add_imm(rd: u32, rn: u32, imm: u32) -> u32 {
        0x9100_0000 | (imm << 10) | (rn << 5) | rd
    }
    /// add xd, xn, xm, lsl #shift
    pub(crate) fn add_lsl(rd: u32, rn: u32, rm: u32, shift: u32) -> u32 {
        0x8B00_0000 | (rm << 16) | (shift << 10) | (rn << 5) | rd
    }
    /// sub xd, xn, xm
    pub(crate) fn sub(rd: u32, rn: u32, rm: u32) -> u32 {
        add_lsl(rd, rn, rm, 0) | (1 << 30)
    }
    /// add xd, xn, wm, sxth #shift
    pub(crate) fn add_sxth(rd: u32, rn: u32, rm: u32, shift: u32) -> u32 {
        0x8B20_0000 | (rm << 16) | (5 << 13) | (shift << 10) | (rn << 5) | rd
    }
    /// cmp wn, #imm
    pub(crate) fn cmp_imm(rn: u32, imm: u32) -> u32 {
        0x7100_001F | (imm << 10) | (rn << 5)
    }
    /// and wd, wn, #0xff
    pub(crate) fn and_ff(rd: u32, rn: u32) -> u32 {
        0x1200_1C00 | (rn << 5) | rd
    }
    /// sub sp, sp, #imm
    pub(crate) fn sub_sp(imm: u32) -> u32 {
        0xD100_03FF | (imm << 10)
    }
    pub(crate) fn b(offset: i32) -> u32 {
        0x1400_0000 | offset as u32 & 0x3FF_FFFF
    }
    pub(crate) fn bl(offset: i32) -> u32 {
        0x9400_0000 | offset as u32 & 0x3FF_FFFF
    }
    pub(crate) fn b_cond(cond: u32, offset: i32) -> u32 {
        0x5400_0000 | ((offset as u32 & 0x7_FFFF) << 5) | cond
    }
    pub(crate) fn cbz(rt: u32, offset: i32) -> u32 {
        0xB400_0000 | ((offset as u32 & 0x7_FFFF) << 5) | rt
    }
    pub(crate) fn br(rn: u32) -> u32 {
        0xD61F_0000 | (rn << 5)
    }
    fn pc_relative(rd: u32, imm: u64) -> u32 {
        (1 << 28) | ((imm as u32 & 3) << 29) | (((imm >> 2) as u32 & 0x7_FFFF) << 5) | rd
    }
    /// at address `pc`
    pub(crate) fn adr(rd: u32, pc: u64, target: u64) -> u32 {
        pc_relative(rd, target.wrapping_sub(pc))
    }
    pub(crate) fn adrp(rd: u32, pc: u64, target: u64) -> u32 {
        (1 << 31) | pc_relative(rd, (target >> 12).wrapping_sub(pc >> 12))
    }
    fn load(size: u32, option: u32, rt: u32, rn: u32, rm: u32) -> u32 {
        // scaled, except for bytes
        let scaled = u32::from(size != 0);
        0x3860_0800 | (size << 30) | (rm << 16) | (option << 13) | (scaled << 12) | (rn << 5) | rt
    }
    /// ldr xt, [xn, wm, uxtw #3]
    pub(crate) fn ldr_uxtw(rt: u32, rn: u32, rm: u32) -> u32 {
        load(3, 2, rt, rn, rm)
    }
    /// ldrh wt, [xn, wm, uxtw #1]
    pub(crate) fn ldrh_uxtw(rt: u32, rn: u32, rm: u32) -> u32 {
        load(1, 2, rt, rn, rm)
    }
    /// ldrb wt, [xn, xm]
    pub(crate) fn ldrb_reg(rt: u32, rn: u32, rm: u32) -> u32 {
        load(0, 3, rt, rn, rm)
    }
    /// ldr xt, [xn, #offset]
    pub(crate) fn ldr_imm(rt: u32, rn: u32, offset: u32) -> u32 {
        0xF940_0000 | ((offset / 8) << 10) | (rn << 5) | rt
    }
    pub(crate) fn ldr_sp(rt: u32, offset: u32) -> u32 {
        ldr_imm(rt, 31, offset)
    }
    /// str xt, [xn, #offset]
    pub(crate) fn str_imm(rt: u32, rn: u32, offset: u32) -> u32 {
        0xF900_0000 | ((offset / 8) << 10) | (rn << 5) | rt
    }
    pub(crate) fn str_sp(rt: u32, offset: u32) -> u32 {
        str_imm(rt, 31, offset)
    }
    /// str xt, [xn, xm]
    pub(crate) fn str_reg(rt: u32, rn: u32, rm: u32) -> u32 {
        0xF820_6800 | (rm << 16) | (rn << 5) | rt
    }
    /// str xt, [xn, wm, uxtw]
    pub(crate) fn str_uxtw(rt: u32, rn: u32, rm: u32) -> u32 {
        0xF820_4800 | (rm << 16) | (rn << 5) | rt
    }
    /// stp xt, xu, [xn, #offset]
    pub(crate) fn stp(rt: u32, ru: u32, rn: u32, offset: u32) -> u32 {
        0xA900_0000 | ((offset / 8) << 15) | (ru << 10) | (rn << 5) | rt
    }
}

/// xorshift: the same numbers in every run
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }
    fn pick<'a>(&mut self, items: impl ExactSizeIterator<Item = &'a u64>) -> u64 {
        let k = self.below(items.len());
        items.copied().nth(k).unwrap()
    }
}

/// guest address of block k in a hand-made function
pub(crate) fn block_addr(k: usize) -> u64 {
    0x1000 + 0x10 * k as u64
}

/// a function whose block k is one instruction at `block_addr(k)`
pub(crate) fn func(terms: Vec<Term>) -> Func {
    let block = |(k, term): (usize, Term)| Block {
        start: block_addr(k),
        end: block_addr(k) + 4,
        succs: term.succs(),
        term,
        has_term_insn: true,
    };
    Func { entry: block_addr(0), blocks: terms.into_iter().enumerate().map(block).collect() }
}
pub(crate) fn jump(to: usize) -> Term {
    Term::Jump(Edge::Blk(to))
}
pub(crate) fn cond(a: usize, b: usize) -> Term {
    Term::Cond(Edge::Blk(a), Edge::Blk(b))
}
/// a jump table in a register, with these blocks as its targets
pub(crate) fn table(targets: &[usize]) -> Term {
    let slots = targets.iter().map(|&k| (block_addr(k), k)).collect();
    Term::Table { src: TableSrc::Reg(9), slots, index: None }
}

/// Where a run through a function goes: the guest blocks it visits, and how it leaves. `choices` decides the branches; a
/// graph that was restructured correctly gives the same trace as the original for the same choices. `original` tells which
/// targets the site of a `Term::TableJump` had.
pub(crate) fn trace(original: &Func, f: &Func, loop_fn: Option<&Func>, seed: u64) -> (Vec<u64>, String) {
    let mut choices = Rng(seed);
    let mut f = f;
    let mut visited = Vec::new();
    let mut selected: HashMap<usize, usize> = HashMap::new();
    // the address an indirect branch goes to, while it passes through a shared dispatch block
    let mut target: Option<u64> = None;
    let mut x = 0;
    while visited.len() < 100 {
        let b = &f.blocks[x];
        if !b.is_synthetic() {
            visited.push(b.start)
        }
        let edge = match &b.term {
            Term::Jump(e) | Term::Resume(e) => *e,
            Term::Cond(taken, not_taken) => [*taken, *not_taken][choices.below(2)],
            Term::Switch(targets) => Edge::Blk(targets[selected[&x]]),
            Term::Table { slots, .. } => {
                let t = target.take().unwrap_or_else(|| choices.pick(slots.keys()));
                Edge::Blk(slots[&t])
            }
            Term::TableJump(_, e) => {
                let site = original.blocks.iter().find(|o| o.start == b.start).unwrap();
                let Term::Table { slots, .. } = &site.term else { panic!("{:x} is not a table", b.start) };
                target = Some(choices.pick(slots.keys()));
                *e
            }
            term => return (visited, format!("{term:?}")),
        };
        x = match edge {
            Edge::Blk(k) => k,
            Edge::Via(k, i) => {
                selected.insert(k, i as usize);
                k
            }
            Edge::Tail(Callee::LoopFn) if loop_fn.is_some() => {
                f = loop_fn.unwrap();
                0
            }
            Edge::Tail(callee) => return (visited, format!("{callee:?}")),
        }
    }
    (visited, "running".into())
}
