// tiru: ahead-of-time arm64 Linux ELF -> WebAssembly translator.
// The code is written densely on purpose (one decoded form per line), which trips two style lints:
// `if a { .. } if b { .. }` on one line is intended, not a missing `else`; and index loops walk several parallel
// per-block arrays (blocks, live sets, flush masks) by block number.
#![allow(clippy::suspicious_else_formatting, clippy::needless_range_loop)]
mod lift;
use lift::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

// ------------------------------------------------------------------ ELF
struct Seg { vaddr: u64, off: u64, filesz: u64, memsz: u64, flags: u32 }
struct Elf { d: Vec<u8>, segs: Vec<Seg>, entry: u64, etype: u16, relative: Vec<(u64, u64)>, funcsyms: Vec<u64>, dynfuncs: Vec<u64>, jmpslots: HashMap<u64, String>, xsecs: Vec<(u64, u64)>, fdes: Vec<(u64, u64)>, relmap: HashMap<u64, u64>, setjmp_syms: Vec<u64>, symnames: HashMap<u64, String>, phoff: u64, phnum: u16, phent: u16, has_dynamic: bool, irel: Vec<u64> }
fn r16(d: &[u8], o: usize) -> u16 { u16::from_le_bytes(d[o..o + 2].try_into().unwrap()) }
fn r32(d: &[u8], o: usize) -> u32 { u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) }
fn r64(d: &[u8], o: usize) -> u64 { u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) }
impl Elf {
    fn parse(d: Vec<u8>) -> Result<Elf, String> {
        if d.len() < 64 || &d[0..4] != b"\x7fELF" || d[4] != 2 || r16(&d, 18) != 183 { return Err("not an aarch64 ELF64".into()) }
        let etype = r16(&d, 16); let entry = r64(&d, 24); let phoff = r64(&d, 32); let shoff = r64(&d, 40) as usize;
        let phent = r16(&d, 54); let phnum = r16(&d, 56); let shent = r16(&d, 58) as usize; let shnum = r16(&d, 60) as usize;
        let mut segs = Vec::new(); let mut dynamic = None; let mut ehhdr = None;
        for k in 0..phnum as usize {
            let o = phoff as usize + k * phent as usize;
            let ty = r32(&d, o);
            if ty == 1 { segs.push(Seg { flags: r32(&d, o + 4), off: r64(&d, o + 8), vaddr: r64(&d, o + 16), filesz: r64(&d, o + 32), memsz: r64(&d, o + 40) }) }
            if ty == 2 { dynamic = Some((r64(&d, o + 16), r64(&d, o + 40))) }
            if ty == 0x6474_e550 { ehhdr = Some(r64(&d, o + 16)) }
        }
        let mut e = Elf { d, segs, entry, etype, relative: Vec::new(), funcsyms: Vec::new(), dynfuncs: Vec::new(), jmpslots: HashMap::new(), xsecs: Vec::new(), fdes: Vec::new(), relmap: HashMap::new(), setjmp_syms: Vec::new(), symnames: HashMap::new(), phoff, phnum, phent, has_dynamic: dynamic.is_some(), irel: Vec::new() };
        if let Some((dv, dsz)) = dynamic {
            let mut tags: HashMap<u64, u64> = HashMap::new();
            let mut a = dv;
            while a < dv + dsz { let (Some(t), Some(v)) = (e.u64at(a), e.u64at(a + 8)) else { break }; if t == 0 { break } tags.insert(t, v); a += 16; }
            if let (Some(&jr), Some(&js), Some(&symtab), Some(&strtab)) = (tags.get(&23), tags.get(&2), tags.get(&6), tags.get(&5)) {
                let mut a = jr;
                while a < jr + js {
                    let (Some(off), Some(info)) = (e.u64at(a), e.u64at(a + 8)) else { break };
                    if info & 0xFFFF_FFFF == 1026 {
                        if let Some(nm) = e.u32at(symtab + 24 * (info >> 32)) { let mut q = strtab + nm; let mut name = String::new(); while let Some(c) = e.u8at(q) { if c == 0 { break } name.push(c as u8 as char); q += 1 } e.jmpslots.insert(off, name); }
                    }
                    a += 24;
                }
            }
            for (tab, sz) in [(7u64, 8u64), (23, 2)] {
                if let (Some(&ra), Some(&rs)) = (tags.get(&tab), tags.get(&sz)) {
                    let mut a = ra;
                    while a < ra + rs {
                        let (Some(off), Some(info), Some(add)) = (e.u64at(a), e.u64at(a + 8), e.u64at(a + 16)) else { break };
                        if info & 0xFFFF_FFFF == 1027 { e.relative.push((off, add)) }
                        a += 24;
                    }
                }
            }
            if let (Some(&ra), Some(&rs)) = (tags.get(&36), tags.get(&35)) {
                // DT_RELR
                let mut a = ra; let mut wher = 0u64;
                while a < ra + rs {
                    let Some(ent) = e.u64at(a) else { break }; a += 8;
                    if ent & 1 == 0 { if let Some(v) = e.u64at(ent) { e.relative.push((ent, v)) } wher = ent + 8; }
                    else { let mut bits = ent >> 1; let mut w = wher; while bits != 0 { if bits & 1 == 1 { if let Some(v) = e.u64at(w) { e.relative.push((w, v)) } } bits >>= 1; w += 8; } wher += 63 * 8; }
                }
            }
        }
        for &(w, a) in &e.relative { e.relmap.insert(w, a); }
        if let Some(v) = ehhdr {
            // .eh_frame_hdr binary search table: (initial_loc, fde) pairs, datarel sdata4
            if e.u8at(v + 3) == Some(0x3b) && e.u8at(v + 2) == Some(0x03) {
                let n = e.u32at(v + 8).unwrap_or(0);
                for k in 0..n {
                    let (Some(loc), Some(fde)) = (e.u32at(v + 12 + 8 * k), e.u32at(v + 16 + 8 * k)) else { break };
                    let start = v.wrapping_add(loc as u32 as i32 as i64 as u64); let fa = v.wrapping_add(fde as u32 as i32 as i64 as u64);
                    let mut end = 0;
                    if let (Some(pb), Some(pr)) = (e.u32at(fa + 8), e.u32at(fa + 12)) { if (fa + 8).wrapping_add(pb as u32 as i32 as i64 as u64) == start { end = start + pr } }
                    e.fdes.push((start, end));
                }
                e.fdes.sort();
                for k in 0..e.fdes.len() { if e.fdes[k].1 == 0 { e.fdes[k].1 = if k + 1 < e.fdes.len() { e.fdes[k + 1].0 } else { u64::MAX } } }
            }
        }
        // symbols from section headers (if any)
        if shoff != 0 && shoff + shnum * shent <= e.d.len() {
            for k in 0..shnum {
                let o = shoff + k * shent; let ty = r32(&e.d, o + 4);
                if ty == 1 && r64(&e.d, o + 8) & 4 != 0 { let a = r64(&e.d, o + 16); e.xsecs.push((a, a + r64(&e.d, o + 32))) }
                if ty == 4 {
                    // SHT_RELA in a static binary: IRELATIVE (ifunc resolvers, called from apply_irel through blr)
                    let off = r64(&e.d, o + 24) as usize; let size = r64(&e.d, o + 32) as usize; let mut p = off;
                    while p + 24 <= off + size && p + 24 <= e.d.len() { if r64(&e.d, p + 8) & 0xFFFF_FFFF == 1032 { e.irel.push(r64(&e.d, p + 16)) } p += 24; }
                }
                if ty == 2 || ty == 11 {
                    let off = r64(&e.d, o + 24) as usize; let size = r64(&e.d, o + 32) as usize;
                    let link = r32(&e.d, o + 40) as usize; let stroff = if link < shnum { r64(&e.d, shoff + link * shent + 24) as usize } else { 0 };
                    let mut p = off;
                    while p + 24 <= off + size && p + 24 <= e.d.len() {
                        let info = e.d[p + 4]; let shndx = r16(&e.d, p + 6); let val = r64(&e.d, p + 8);
                        if (info & 0xF == 2 || info & 0xF == 10) && shndx != 0 { if ty == 2 { e.funcsyms.push(val) } else { e.dynfuncs.push(val) }
                            let mut q = stroff + r32(&e.d, p) as usize; let mut nm = String::new(); while q < e.d.len() && e.d[q] != 0 { nm.push(e.d[q] as char); q += 1 }
                            if matches!(nm.as_str(), "setjmp" | "_setjmp" | "__setjmp" | "sigsetjmp" | "__sigsetjmp") { e.setjmp_syms.push(val) }
                            if !nm.is_empty() { e.symnames.entry(val).or_insert(nm); } }
                        p += 24;
                    }
                }
            }
        }
        // no .eh_frame_hdr (static glibc binaries): walk .eh_frame itself
        if e.fdes.is_empty() && shoff != 0 && shoff + shnum * shent <= e.d.len() {
            let shstr = r16(&e.d, 62) as usize;
            let stro = if shstr < shnum { r64(&e.d, shoff + shstr * shent + 24) as usize } else { 0 };
            for k in 0..shnum {
                let o = shoff + k * shent;
                let mut q = stro + r32(&e.d, o) as usize; let mut nm = String::new(); while q < e.d.len() && e.d[q] != 0 { nm.push(e.d[q] as char); q += 1 }
                if nm == ".eh_frame" { let a = r64(&e.d, o + 16); let sz = r64(&e.d, o + 32); e.parse_eh_frame(a, a + sz); }
            }
            e.fdes.sort();
        }
        Ok(e)
    }
    fn uleb(&self, a: &mut u64) -> u64 { let mut v = 0u64; let mut s = 0; loop { let b = self.u8at(*a).unwrap_or(0); *a += 1; v |= (b & 0x7F) << s; s += 7; if b & 0x80 == 0 || s > 63 { return v } } }
    fn enc_ptr(&self, a: &mut u64, enc: u8, pcrel_ok: bool) -> Option<u64> {
        let at = *a;
        let raw = match enc & 0x0F { 0x0 | 0x4 | 0xC => { *a += 8; self.u64at(at)? } 0x3 => { *a += 4; self.u32at(at)? } 0xB => { *a += 4; self.u32at(at)? as u32 as i32 as i64 as u64 } 0x2 => { *a += 2; self.u16at(at)? } 0xA => { *a += 2; self.u16at(at)? as u16 as i16 as i64 as u64 } _ => return None };
        Some(if pcrel_ok && enc & 0x70 == 0x10 { at.wrapping_add(raw) } else { raw })
    }
    fn parse_eh_frame(&mut self, start: u64, end: u64) {
        let mut cie_enc: HashMap<u64, u8> = HashMap::new();
        let mut a = start;
        while a + 8 <= end {
            let Some(len) = self.u32at(a) else { break };
            if len == 0 { break }
            if len == 0xFFFF_FFFF { break }
            let idpos = a + 4; let next = idpos + len;
            let id = self.u32at(idpos).unwrap_or(0);
            if id == 0 {
                let mut q = idpos + 4; let ver = self.u8at(q).unwrap_or(1); q += 1;
                let mut aug = String::new(); while let Some(c) = self.u8at(q) { q += 1; if c == 0 { break } aug.push(c as u8 as char) }
                self.uleb(&mut q); self.uleb(&mut q); if ver == 1 { q += 1 } else { self.uleb(&mut q); }
                let mut enc = 0u8;
                if aug.starts_with('z') {
                    self.uleb(&mut q);
                    for ch in aug.chars().skip(1) { match ch { 'R' => { enc = self.u8at(q).unwrap_or(0) as u8; q += 1 } 'P' => { let pe = self.u8at(q).unwrap_or(0) as u8; q += 1; let _ = self.enc_ptr(&mut q, pe, false); } 'L' => q += 1, _ => {} } }
                }
                cie_enc.insert(a, enc);
            } else {
                let cie = idpos - id; let enc = *cie_enc.get(&cie).unwrap_or(&0);
                let mut q = idpos + 4;
                if let Some(b) = self.enc_ptr(&mut q, enc, true) { if let Some(r) = self.enc_ptr(&mut q, enc & 0x0F, false) { if r > 0 { self.fdes.push((b, b + r)) } } }
            }
            a = next;
        }
    }
    fn readonly(&self, a: u64, n: u64) -> bool { self.segs.iter().any(|s| a >= s.vaddr && a + n <= s.vaddr + s.filesz && s.flags & 2 == 0) }
    fn file_off(&self, a: u64, n: u64) -> Option<usize> {
        for s in &self.segs { if a >= s.vaddr && a + n <= s.vaddr + s.filesz { return Some((s.off + a - s.vaddr) as usize) } }
        None
    }
    fn fde_of(&self, a: u64) -> Option<(u64, u64)> {
        let i = self.fdes.partition_point(|f| f.0 <= a);
        if i == 0 { return None }
        let f = self.fdes[i - 1]; if a < f.1 { Some(f) } else { None }
    }
    fn u8at(&self, a: u64) -> Option<u64> { self.file_off(a, 1).map(|o| self.d[o] as u64) }
    fn u16at(&self, a: u64) -> Option<u64> { self.file_off(a, 2).map(|o| r16(&self.d, o) as u64) }
    fn u32at(&self, a: u64) -> Option<u64> { self.file_off(a, 4).map(|o| r32(&self.d, o) as u64) }
    fn u64at(&self, a: u64) -> Option<u64> { self.file_off(a, 8).map(|o| r64(&self.d, o)) }
}

// ------------------------------------------------------------------ whole-text instruction info
#[derive(Clone)]
struct Info { ok: bool, ctl: Ctl, uses: u128, defs: u128, cond_uses: u16, raw: bool, konst: Option<(u8, u64)>, word: u32 }

struct Table { labelset: bool, targets: Vec<u64>, tbl: u64, esize: u8, absolute: bool, bounded: bool, hoisted: bool, anchor_insn: u64 }

struct Prog {
    elf: Elf,
    lo: u64, hi: u64,
    infos: Vec<Info>,
    tables: HashMap<u64, Table>,
    unresolved_tablelike: Vec<u64>,
    true_entries: HashSet<u64>,
    halt_after: HashSet<u64>,
    setjmp_sites: HashSet<u64>,
}
impl Prog {
    fn intext(&self, a: u64) -> bool { a >= self.lo && a < self.hi && a & 3 == 0 && (self.elf.xsecs.is_empty() || self.elf.xsecs.iter().any(|r| a >= r.0 && a < r.1)) }
    fn info(&self, a: u64) -> &Info { &self.infos[((a - self.lo) / 4) as usize] }
}

#[derive(Clone, Copy)]
enum Sym { Unk, Const(u64, u64), /// a code address loaded from one fixed slot of a read-only table
    Slot { addr: u64, hoisted: bool }, Load { tbl: u64, esize: u8, signed: bool, hoisted: bool }, Target { anchor: u64, tbl: u64, esize: u8, signed: bool, shift: u8, hoisted: bool, anchor_insn: u64 } }

/// the constant `reg` holds when control reaches `from`, if every path into it (fall-through and direct branches,
/// followed backwards) defines it as the same constant. A join point can merge different values: clang tail-merges
/// the identical dispatch code of two computed gotos (`ldr x8, [x9, x8, lsl #3]; br x8` reached with x9 = either
/// label table). None also when a path reaches a function entry or the search gets too long.
fn nearest_const_def(p: &Prog, from: u64, reg: usize, calls: &HashSet<u64>, preds: &HashMap<u64, Vec<u64>>) -> Option<u64> {
    match const_at(p, from, reg, calls, preds) {
        Cv::Val(v) => Some(v),
        Cv::Conflict => None,
        // no path reached a definition (they all start at jump-table targets, e.g. inside a computed-goto interpreter):
        // fall back to the nearest definition in straight-line code above, as before
        Cv::NoInfo => linear_const_def(p, from, reg, calls),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Cv { Val(u64), Conflict, NoInfo }

// The search state is (position, register, addend): `add xd, xn, #imm` and `mov xd, xn` definitions continue the path
// with xn (adrp and add are often scheduled apart; a hoisted base may be copied back and forth between registers in
// a loop, which a bounded recursion would give up on)
fn const_at(p: &Prog, from: u64, reg: usize, calls: &HashSet<u64>, preds: &HashMap<u64, Vec<u64>>) -> Cv {
    let mut val: Option<u64> = None;
    let mut work = vec![(from, reg, 0u64)]; let mut seen: HashSet<(u64, usize, u64)> = HashSet::new(); let mut budget = 16384;
    while let Some((pos, reg, add)) = work.pop() {
        if !seen.insert((pos, reg, add)) { continue }
        if pos <= p.lo || calls.contains(&pos) { return Cv::Conflict }
        // the instructions that can execute right before `pos`: the one before it if it falls through, and every
        // direct branch to it. A position reached only through indirect jumps (a jump-table case) ends the path
        // without a value
        let prev = p.info(pos - 4);
        let falls = prev.ok && !matches!(prev.ctl, Ctl::Jump(_) | Ctl::Ret(_) | Ctl::JumpReg(_) | Ctl::Trap);
        let mut cands: Vec<u64> = preds.get(&pos).cloned().unwrap_or_default();
        if falls { cands.push(pos - 4) }
        for a in cands {
            budget -= 1; if budget == 0 { return Cv::Conflict }
            if a < p.lo { return Cv::Conflict }
            let inf = p.info(a);
            if !inf.ok { return Cv::Conflict }
            let w = inf.word;
            if (inf.defs >> reg) & 1 == 0 { work.push((a, reg, add)); continue }
            // a load from the stack (a spill reload or callee-save restore) ends this path without a value: assume it restores
            // what the other paths establish
            let is_load_sp = ((w & 0x3A00_0000 == 0x2800_0000) || (w & 0x3A00_0000 == 0x3800_0000)) && (w >> 5) & 31 == 31 && (w >> 26) & 1 == 0;
            if is_load_sp { continue }
            let v = if let Some((_, v)) = inf.konst { v.wrapping_add(add) }
                else if w & 0xFF80_0000 == 0x9100_0000 && (w >> 5) & 31 != 31 { let imm = (((w >> 10) & 0xFFF) as u64) << (if (w >> 22) & 1 == 1 { 12 } else { 0 }); work.push((a, ((w >> 5) & 31) as usize, add.wrapping_add(imm))); continue }
                else if w & 0xFFE0_FFE0 == 0xAA00_03E0 && (w >> 16) & 31 != 31 { work.push((a, ((w >> 16) & 31) as usize, add)); continue } // mov xd, xm
                else { return Cv::Conflict };
            if val.is_some_and(|x| x != v) { return Cv::Conflict }
            val = Some(v);
        }
    }
    match val { Some(v) => Cv::Val(v), None => Cv::NoInfo }
}

fn linear_const_def(p: &Prog, from: u64, reg: usize, calls: &HashSet<u64>) -> Option<u64> {
    let mut a = from;
    for _ in 0..8192 {
        if a <= p.lo || calls.contains(&a) { return None }
        a -= 4;
        let inf = p.info(a);
        if !inf.ok { return None }
        if (inf.defs >> reg) & 1 == 1 {
            let w = inf.word;
            // skip callee-save restores from the stack
            let is_load_sp = ((w & 0x3A00_0000 == 0x2800_0000) || (w & 0x3A00_0000 == 0x3800_0000)) && (w >> 5) & 31 == 31 && (w >> 26) & 1 == 0;
            if is_load_sp { continue }
            if let Some((_, v)) = inf.konst { return Some(v) }
            if w & 0xFFC0_0000 == 0x9100_0000 && ((w >> 5) & 31) as usize == reg && a >= p.lo + 4 {
                let prev = p.info(a - 4);
                if let Some((r, v)) = prev.konst { if r as usize == reg && prev.word >> 31 == 1 { return Some(v + ((w >> 10) & 0xFFF) as u64) } }
            }
            return None;
        }
    }
    None
}

// `labelsets`: unresolved brs will get the label-set fallback (FDEs known), so label tables whose base register comes from
// outside the straight-line window are left to it: clang tail-merges the dispatch code of computed gotos, and the
// blocks that reach such a merged dispatch can be entered through other tables, where the backward search cannot see
/// if `reg` was last set, in straight-line code above `idx` (no join point, no branch), by a 64-bit reload from the
/// stack `ldr reg, [sp, #off]`, that offset
fn spill_reload_above(p: &Prog, idx: usize, reg: usize, preds: &HashMap<u64, Vec<u64>>) -> Option<u64> {
    let mut k = idx;
    for _ in 0..4096 {
        if k == 0 || preds.contains_key(&(p.lo + 4 * k as u64)) { return None }
        k -= 1;
        let inf = p.info(p.lo + 4 * k as u64);
        if !inf.ok || !matches!(inf.ctl, Ctl::Next) { return None }
        if (inf.defs >> reg) & 1 == 1 {
            let w = inf.word;
            return if w & 0xFFC0_03E0 == 0xF940_03E0 { Some(((w >> 10) & 0xFFF) as u64 * 8) } else { None };
        }
    }
    None
}

/// symbolic register state right before instruction `idx`, from a straight-line window above it: register values
/// (constants, table loads, table targets), the bound from a preceding `cmp #imm; b.hi/b.hs/b.ls/b.lo`, and for a
/// register reloaded from a stack slot the window did not write, that slot's offset from sp
fn window_state(p: &Prog, idx: usize, calls: &HashSet<u64>, preds: &HashMap<u64, Vec<u64>>, max: usize) -> ([Sym; 32], Option<u64>, [Option<u64>; 32]) {
    let mut origin: [Option<u64>; 32] = [None; 32];
    // window start
    let mut s = idx;
    while s > 0 && idx - s < max {
        // a join point ends the window: values computed before it may differ by path (nearest_const_def handles them)
        if preds.contains_key(&(p.lo + 4 * s as u64)) { break }
        let pi = &p.infos[s - 1];
        if !pi.ok || matches!(pi.ctl, Ctl::Jump(_) | Ctl::Ret(_) | Ctl::JumpReg(_) | Ctl::Trap) { break }
        s -= 1;
    }
    let mut st = [Sym::Unk; 32];
    // 64-bit stack slots [sp + off] written in the window: clang may spill a computed switch target and reload it right
    // before the br (`str x11, [sp, #8]; ... ldp x8, x26, [sp]; br x26`)
    let mut slots: HashMap<u64, Sym> = HashMap::new();
    let memo: std::cell::RefCell<[Option<Option<u64>>; 32]> = std::cell::RefCell::new([None; 32]);
    let ncd = |p: &Prog, from: u64, reg: usize, calls: &HashSet<u64>| -> Option<u64> { let mut m = memo.borrow_mut(); if m[reg].is_none() { m[reg] = Some(nearest_const_def(p, from, reg, calls, preds)) } m[reg].unwrap() };
    // the bound is `certain` when the table load indexes with the register the compare tested (`bound_reg`) and that
    // register was not redefined in between; otherwise it is only a hint (see read_table)
    // (bound_reg is a mask: copies of the compared register count)
    let mut bound: Option<u64> = None; let mut bound_reg: Option<u32> = None; let mut certain = false; let mut last_cmp: Option<(usize, u64, usize)> = None;
    // a window that starts at a join point reached only by one conditional branch (`cmp wN, #imm; b.ls table_code`)
    // takes its bound from that compare
    if let Some(ps) = preds.get(&(p.lo + 4 * s as u64)) {
        let fall = s > 0 && p.infos[s - 1].ok && !matches!(p.infos[s - 1].ctl, Ctl::Jump(_) | Ctl::Ret(_) | Ctl::JumpReg(_) | Ctl::Trap);
        if let ([b], false) = (ps.as_slice(), fall) {
            let bk = ((b - p.lo) / 4) as usize; let bw = p.infos[bk].word;
            if bw & 0xFF00_0010 == 0x5400_0000 {
                if let Some(ck) = (bk.saturating_sub(4)..bk).rev().find(|&j| p.infos[j].word & 0x7F80_001F == 0x7100_001F) {
                    let imm = ((p.infos[ck].word >> 10) & 0xFFF) as u64;
                    match bw & 15 { 9 => bound = Some(imm + 1), 3 => bound = Some(imm), _ => {} }
                    bound_reg = Some(1 << ((p.infos[ck].word >> 5) & 31));
                }
            }
        }
    }
    for k in s..idx {
        let inf = &p.infos[k]; let w = inf.word; let a = p.lo + 4 * k as u64;
        for r in 0..31 { if (inf.defs >> r) & 1 == 1 { origin[r] = None } }
        let rd = (w & 31) as usize; let rn = ((w >> 5) & 31) as usize; let rm = ((w >> 16) & 31) as usize;
        if let Some(m) = bound_reg {
            // `mov wd, ws` / `mov xd, xs` of a compared register adds a copy; any other definition removes the register
            let cp = (w & 0x7FE0_FFE0 == 0x2A00_03E0) && (m >> ((w >> 16) & 31)) & 1 == 1;
            let m = if cp { m | (1 << (w & 31)) } else { m & !(inf.defs as u32) };
            bound_reg = if m == 0 { None } else { Some(m) };
        }
        if w & 0x7F80_001F == 0x7100_001F { last_cmp = Some((k, ((w >> 10) & 0xFFF) as u64, rn)); continue }
        if w & 0xFF00_0010 == 0x5400_0000 { if let Some((ck, imm, cr)) = last_cmp { if k - ck <= 4 { match w & 15 { 8 => { bound = Some(imm + 1); bound_reg = Some(1 << cr) } 2 => { bound = Some(imm); bound_reg = Some(1 << cr) } _ => {} } } } continue }
        if let Some((r, v)) = inf.konst { st[r as usize] = Sym::Const(v, a); continue }
        if w & 0xFFC0_0000 == 0x9100_0000 && rd != 31 {
            let imm = ((w >> 10) & 0xFFF) as u64;
            st[rd] = match st[rn] { Sym::Const(c, ai) => Sym::Const(c + imm, ai),
                _ if rn != 31 && !(s..k).any(|j| (p.infos[j].defs >> rn) & 1 == 1) => match ncd(p, p.lo + 4 * s as u64, rn, calls) { Some(c) => Sym::Const(c + imm, 0), None => Sym::Unk },
                _ => Sym::Unk }; continue;
        }
        if w & 0xFFE0_FFE0 == 0xAA00_03E0 && rd != 31 { st[rd] = if rm == 31 { Sym::Unk } else { st[rm] }; origin[rd] = if rm == 31 { None } else { origin[rm] }; continue }
        if rn == 31 && (w >> 25) & 5 == 4 {
            let rt2 = ((w >> 10) & 31) as usize; let u = ((w >> 10) & 0xFFF) as u64 * 8; let pi = ((((w >> 15) & 0x7F) as i64) << 57 >> 54) as u64;
            match w & 0xFFC0_0000 {
                0xF900_0000 => { slots.insert(u, if rd == 31 { Sym::Unk } else { st[rd] }); continue } // str xt, [sp, #u]
                0xF940_0000 => { if rd != 31 { st[rd] = slots.get(&u).copied().unwrap_or(Sym::Unk); if !slots.contains_key(&u) { origin[rd] = Some(u) } } continue } // ldr xt, [sp, #u]
                0xA900_0000 => { slots.insert(pi, if rd == 31 { Sym::Unk } else { st[rd] }); slots.insert(pi.wrapping_add(8), if rt2 == 31 { Sym::Unk } else { st[rt2] }); continue } // stp
                0xA940_0000 => { for (r, o) in [(rd, pi), (rt2, pi.wrapping_add(8))] { if r != 31 { st[r] = slots.get(&o).copied().unwrap_or(Sym::Unk); if !slots.contains_key(&o) { origin[r] = Some(o) } } } continue } // ldp
                _ => slots.clear(), // any other access through sp (or writeback): forget the slots
            }
        }
        if (inf.defs >> 31) & 1 == 1 || matches!(inf.ctl, Ctl::Call(_) | Ctl::CallReg(_)) { slots.clear() }
        // ldr xd, [xn, #imm]: `goto *tbl[k]` with a constant k loads one slot of a label table
        if w & 0xFFC0_0000 == 0xF940_0000 && rd != 31 {
            let addr = (((w >> 10) & 0xFFF) as u64) * 8;
            let (base, hoisted) = match st[rn] { Sym::Const(c, ai) => (Some(c), ai == 0), _ if rn != 31 => (ncd(p, p.lo + 4 * s as u64, rn, calls).filter(|_| !(s..k).any(|j| (p.infos[j].defs >> rn) & 1 == 1)), true), _ => (None, false) };
            st[rd] = match base { Some(c) if p.elf.readonly(c + addr, 8) => Sym::Slot { addr: c + addr, hoisted }, _ => Sym::Unk };
            continue;
        }
        if w & 0x3F20_0C00 == 0x3820_0800 && (w >> 26) & 1 == 0 && rd != 31 {
            let size = w >> 30; let opc = (w >> 22) & 3; let sbit = (w >> 12) & 1;
            let scaled_ok = (sbit == 1) || size == 0;
            let (base, hoisted) = match st[rn] { Sym::Const(c, ai) => (Some(c), ai == 0), _ => (ncd(p, p.lo + 4 * s as u64, rn, calls).filter(|_| !(s..k).any(|j| (p.infos[j].defs >> rn) & 1 == 1)), true) };
            // the first table load decides (later redefinitions of the compared register do not matter)
            if let Some(m) = bound_reg { certain = (m >> rm) & 1 == 1 }
            bound_reg = None;
            st[rd] = match base { Some(c) if scaled_ok && (opc == 1 || opc == 2) => Sym::Load { tbl: c, esize: 1 << size, signed: opc == 2, hoisted }, _ => Sym::Unk };
            continue;
        }
        if (w & 0xFF20_0000 == 0x8B00_0000 || w & 0xFFE0_0000 == 0x8B20_0000) && rd != 31 {
            let ext = w & 0x0020_0000 != 0;
            let (shift, sign_override) = if ext { let opt = (w >> 13) & 7; (((w >> 10) & 7) as u8, if opt == 3 || opt == 7 { None } else { Some(opt >= 4) }) } else { if (w >> 22) & 3 != 0 { st[rd] = Sym::Unk; continue } (((w >> 10) & 63) as u8, None) };
            let anchor_of = |p: &Prog, r: usize, st: &[Sym; 32]| -> Option<(u64, u64)> { match st[r] { Sym::Const(c, ai) => Some((c, ai)), _ => ncd(p, p.lo + 4 * s as u64, r, calls).filter(|_| !(s..k).any(|j| (p.infos[j].defs >> r) & 1 == 1)).map(|c| (c, 0)) } };
            st[rd] = match (st[rn], st[rm]) {
                (_, Sym::Load { tbl, esize, signed, hoisted }) => match anchor_of(p, rn, &st) { Some((c, ai)) => Sym::Target { anchor: c, tbl, esize, signed: sign_override.unwrap_or(signed), shift, hoisted, anchor_insn: ai }, None => Sym::Unk },
                (Sym::Load { tbl, esize, signed, hoisted }, Sym::Const(c, ai)) if shift == 0 && !ext => Sym::Target { anchor: c, tbl, esize, signed, shift: 0, hoisted, anchor_insn: ai },
                _ => Sym::Unk,
            };
            continue;
        }
        let mut dm = inf.defs as u32 & 0x7FFF_FFFF;
        if matches!(inf.ctl, Ctl::Call(_) | Ctl::CallReg(_)) { dm |= 0x4007_FFFF }
        for r in 0..31 { if (dm >> r) & 1 == 1 { st[r] = Sym::Unk; origin[r] = None } }
    }
    (st, bound.map(|b| if certain { b } else { b | UNCERTAIN }), origin)
}

/// flag on a table bound that comes from a compare of another register (a two-level dispatch `ldrb w0, [map, w1];
/// ldr x1, [labels, x0, lsl #3]`, or an unrelated compare): read_table then reads up to the larger of the bound and the
/// next known table, and stops at an invalid entry instead of failing
const UNCERTAIN: u64 = 1 << 63;

fn resolve_tables(p: &mut Prog, calls: &HashSet<u64>, labelsets: bool) {
    let n = p.infos.len();
    let mut found: Vec<(u64, Sym, Option<u64>)> = Vec::new();
    // direct branch sites by target: join points for the base-register search
    let mut preds: HashMap<u64, Vec<u64>> = HashMap::new();
    for (k, inf) in p.infos.iter().enumerate() { if let (true, Ctl::Jump(t) | Ctl::Cond(t)) = (inf.ok, inf.ctl) { preds.entry(t).or_default().push(p.lo + 4 * k as u64) } }
    for idx in 0..n {
        let Ctl::JumpReg(reg) = p.infos[idx].ctl else { continue };
        if !p.infos[idx].ok { continue }
        let a = p.lo + 4 * idx as u64;
        let (st, bound, mut origin) = window_state(p, idx, calls, &preds, 40);
        let sym = st[reg as usize];
        if let (Sym::Unk, None) = (sym, origin[reg as usize]) { origin[reg as usize] = spill_reload_above(p, idx, reg as usize, &preds) }
        if let (Sym::Unk, Some(off)) = (sym, origin[reg as usize]) {
            // the target was reloaded from a stack slot written outside the window (a switch target computed in one
            // block and kept in a spill slot): every store to that slot in the function must hold a table target,
            // and the br gets the union of their tables
            let Some((fs, fe)) = p.elf.fde_of(a) else { continue };
            let mut parts = Vec::new(); let mut all = true;
            let (k0, k1) = (((fs.max(p.lo) - p.lo) / 4) as usize, (((fe.min(p.hi)) - p.lo) / 4) as usize);
            for j in k0..k1.min(n) {
                let w = p.infos[j].word;
                if !p.infos[j].ok || (w >> 5) & 31 != 31 { continue }
                let r = match w & 0xFFC0_0000 {
                    0xF900_0000 if ((w >> 10) & 0xFFF) as u64 * 8 == off => (w & 31) as usize,
                    0xA900_0000 | 0xA980_0000 | 0xA880_0000 => { let pi = ((((w >> 15) & 0x7F) as i64) << 57 >> 54) as u64; if w & 0xFFC0_0000 != 0xA900_0000 && pi != 0 { all = false; continue } if pi == off { (w & 31) as usize } else if pi.wrapping_add(8) == off { ((w >> 10) & 31) as usize } else { continue } }
                    _ => continue,
                };
                // a long window: the target may be computed well before it is spilled
                let (st2, b2, _) = window_state(p, j, calls, &preds, 400);
                match st2[r] { s @ (Sym::Target { .. } | Sym::Load { esize: 8, .. }) => parts.push((s, b2)), _ => all = false }
            }
            if all && !parts.is_empty() { for (s, b) in parts { found.push((a, s, b)) } }
            continue;
        }
        found.push((a, sym, bound));
    }
    let mut failed: HashSet<u64> = HashSet::new();
    let mut starts: BTreeSet<u64> = BTreeSet::new();
    for (_, s, _) in &found { match s { Sym::Load { tbl, .. } | Sym::Target { tbl, .. } => { starts.insert(*tbl); } _ => {} } }
    for (a, s, bound) in found {
        if matches!(s, Sym::Load { hoisted: true, esize: 8, .. } | Sym::Slot { hoisted: true, .. }) && labelsets { p.unresolved_tablelike.push(a); continue }
        let Some(r) = read_table(p, s, bound, &starts) else { if matches!(s, Sym::Load { esize: 8, .. } | Sym::Slot { .. } | Sym::Target { .. }) { failed.insert(a); p.unresolved_tablelike.push(a) } continue };
        // several entries for one site (a reloaded spill slot written from several tables): the union of their targets
        match p.tables.get_mut(&a) {
            Some(t) => { for x in r.targets { if !t.targets.contains(&x) { t.targets.push(x) } } }
            None => { p.tables.insert(a, r); }
        }
    }
    for a in failed { p.tables.remove(&a); }
    if labelsets {
        // an unresolved br in a function that computes switch targets elsewhere (kept in a register or a spill slot
        // across a long stretch of code) may go to any of them: it gets the union of the switch tables computed in its
        // function (the label-set fallback in main adds the address-taken labels). A real tail call through such a br
        // still leaves through the indirect-jump fallback.
        let mut per_fn: HashMap<(u64, u64), Vec<u64>> = HashMap::new();
        for idx in 0..n {
            let a = p.lo + 4 * idx as u64;
            if !matches!(p.infos[idx].ctl, Ctl::JumpReg(_)) || !p.infos[idx].ok || p.tables.contains_key(&a) { continue }
            let Some(f) = p.elf.fde_of(a) else { continue };
            if !per_fn.contains_key(&f) { let t = switch_targets_in(p, f, calls, &preds, &starts); per_fn.insert(f, t); }
            let targets = per_fn[&f].clone();
            if !targets.is_empty() { p.tables.insert(a, Table { labelset: true, targets, tbl: 0, esize: 4, absolute: false, bounded: false, hoisted: true, anchor_insn: 0 }); }
        }
    }
}

/// the targets of a jump table described by a symbolic value (None if it is not a table or does not read as one)
fn read_table(p: &Prog, s: Sym, bound: Option<u64>, starts: &BTreeSet<u64>) -> Option<Table> {
    let (tbl, esize, signed, absolute, anchor, shift, hoisted, anchor_insn) = match s {
        Sym::Load { tbl, esize: 8, hoisted, .. } => (tbl, 8u8, false, true, 0u64, 0u8, hoisted, 0u64),
        Sym::Slot { addr, hoisted } => (addr, 8u8, false, true, 0u64, 0u8, hoisted, 0u64),
        Sym::Target { anchor, tbl, esize, signed, shift, hoisted, anchor_insn } => (tbl, esize, signed, false, anchor, shift, hoisted, anchor_insn),
        _ => return None,
    };
    let next_tbl = starts.range(tbl + 1..).next().copied().unwrap_or(u64::MAX);
    let bound = if matches!(s, Sym::Slot { .. }) { Some(1) } else { bound };
    let (bound, limit) = match bound { Some(b) if b & UNCERTAIN != 0 => (None, (b & !UNCERTAIN).max(next_tbl.saturating_sub(tbl) / esize as u64).min(1024)), b => (b, ((next_tbl.saturating_sub(tbl)) / esize as u64).min(1024)) };
    let mut targets = Vec::new(); let mut k = 0u64;
    loop {
        if let Some(b) = bound { if k >= b { break } } else if k >= limit { break }
        let ea = tbl + k * esize as u64;
        let raw = match esize { 1 => p.elf.u8at(ea), 2 => p.elf.u16at(ea), 4 => p.elf.u32at(ea), _ => p.elf.relmap.get(&ea).copied().or(p.elf.u64at(ea)) };
        let Some(raw) = raw else { if bound.is_some() { return None } break };
        let v = if signed { match esize { 1 => raw as i8 as i64, 2 => raw as i16 as i64, 4 => raw as i32 as i64, _ => raw as i64 } } else { raw as i64 };
        let t = if absolute { raw } else { (anchor as i64).wrapping_add(v << shift) as u64 };
        if !p.intext(t) || !p.info(t).ok { if bound.is_some() { return None } break }
        targets.push(t); k += 1;
    }
    if targets.is_empty() { return None }
    Some(Table { labelset: false, targets, tbl, esize, absolute, bounded: bound.is_some(), hoisted, anchor_insn })
}

/// every relative switch-table target computed (adr + table load + add) inside the function range `f`
fn switch_targets_in(p: &Prog, f: (u64, u64), calls: &HashSet<u64>, preds: &HashMap<u64, Vec<u64>>, starts: &BTreeSet<u64>) -> Vec<u64> {
    let (k0, k1) = (((f.0.max(p.lo) - p.lo) / 4) as usize, ((f.1.min(p.hi) - p.lo) / 4) as usize);
    let mut out: Vec<u64> = Vec::new();
    for k in k0..k1.min(p.infos.len()) {
        let w = p.infos[k].word; let rd = (w & 31) as usize;
        if !p.infos[k].ok || rd == 31 || !(w & 0xFF20_0000 == 0x8B00_0000 || w & 0xFFE0_0000 == 0x8B20_0000) { continue }
        let (st, b, _) = window_state(p, k + 1, calls, preds, 40);
        if let s @ Sym::Target { .. } = st[rd] { if let Some(t) = read_table(p, s, b, starts) { for x in t.targets { if !out.contains(&x) { out.push(x) } } } }
    }
    out
}

// ------------------------------------------------------------------ functions and CFG
#[derive(Clone, Copy, PartialEq, Debug)]
enum Edge { Blk(usize), Tail(u64), Via(usize, u32) }
#[derive(Clone, Debug)]
enum Term { Jump(Edge), Cond(Edge, Edge), Table { reg: u8, lo: u64, slots: Vec<Option<usize>> }, IndTail(u8), Ret(u8), Trap, Halt, Switch(Vec<usize>), TableJump(u8, Edge) }
// reg value for a shared dispatch Table that reads the function's jump-target local instead of a guest register
const JT: u8 = 255;
// a jump table spanning more instruction slots than this is dispatched by a chain of compares instead of a br_table:
// engines cap br_table at about 64k entries (V8: 65520), and such a table is sparse anyway (computed-goto labels or
// shared tables spread over a huge function)
const BR_TABLE_MAX: usize = 16384;
#[derive(Clone)]
struct Block { start: u64, end: u64, term: Term, has_term_insn: bool, succs: Vec<usize> }
#[derive(Clone)]
struct Func { entry: u64, blocks: Vec<Block> }

fn edge_tgt(e: &Edge) -> Option<usize> { match e { Edge::Blk(k) => Some(*k), Edge::Via(d, _) => Some(*d), Edge::Tail(_) => None } }
fn recompute_succs(f: &mut Func) {
    for b in f.blocks.iter_mut() {
        let mut succs = Vec::new();
        match &b.term { Term::Jump(e) | Term::TableJump(_, e) => { if let Some(k) = edge_tgt(e) { succs.push(k) } } Term::Cond(a, c) => { if let Some(k) = edge_tgt(a) { succs.push(k) } if let Some(k) = edge_tgt(c) { succs.push(k) } }
            Term::Table { slots, .. } => { let mut seen = HashSet::new(); for s in slots.iter().flatten() { if seen.insert(*s) { succs.push(*s) } } }
            Term::Switch(t) => { let mut seen = HashSet::new(); for s in t { if seen.insert(*s) { succs.push(*s) } } } _ => {} }
        b.succs = succs;
    }
}
// Tarjan SCCs of the subgraph induced by `nodes`, ignoring edges into `cut`.
fn sccs(f: &Func, nodes: &[usize], inset: &[bool], cut: &[bool]) -> Vec<Vec<usize>> {
    let n = f.blocks.len();
    let mut index = vec![usize::MAX; n]; let mut low = vec![0usize; n]; let mut onst = vec![false; n]; let mut st: Vec<usize> = Vec::new(); let mut out = Vec::new(); let mut next = 0;
    for &root in nodes {
        if index[root] != usize::MAX { continue }
        let mut work: Vec<(usize, usize)> = vec![(root, 0)];
        index[root] = next; low[root] = next; next += 1; st.push(root); onst[root] = true;
        while let Some(&mut (v, ref mut i)) = work.last_mut() {
            if *i < f.blocks[v].succs.len() {
                let w = f.blocks[v].succs[*i]; *i += 1;
                if !inset[w] || cut[w] { continue }
                if index[w] == usize::MAX { index[w] = next; low[w] = next; next += 1; st.push(w); onst[w] = true; work.push((w, 0)); }
                else if onst[w] { low[v] = low[v].min(index[w]) }
            } else {
                work.pop();
                if let Some(&(u, _)) = work.last() { low[u] = low[u].min(low[v]) }
                if low[v] == index[v] { let mut comp = Vec::new(); loop { let w = st.pop().unwrap(); onst[w] = false; comp.push(w); if w == v { break } } out.push(comp); }
            }
        }
    }
    out
}
// find the entry blocks of an outermost strongly connected region that has more than one entry
fn find_multi_entry(f: &Func, nodes: &[usize], cut: &mut Vec<bool>, top: bool) -> Option<Vec<usize>> {
    let n = f.blocks.len();
    let mut inset = vec![false; n]; for &x in nodes { inset[x] = true }
    for comp in sccs(f, nodes, &inset, cut) {
        let selfloop = comp.len() == 1 && f.blocks[comp[0]].succs.contains(&comp[0]) && !cut[comp[0]];
        if comp.len() == 1 && !selfloop { continue }
        let mut inc = vec![false; n]; for &x in &comp { inc[x] = true }
        let mut entries: Vec<usize> = Vec::new();
        for &u in nodes { if inc[u] { continue } for &v in &f.blocks[u].succs { if inc[v] && !cut[v] && !entries.contains(&v) { entries.push(v) } } }
        if top && inc[0] && !entries.contains(&0) { entries.push(0) }
        if entries.len() > 1 { entries.sort(); return Some(entries) }
        if let Some(&h) = entries.first() { cut[h] = true; let r = find_multi_entry(f, &comp, cut, false); if r.is_some() { return r } }
    }
    None
}
// Make the CFG reducible: route every edge into a multi-entry region through one dispatch block.
fn fix_irreducible(f: &mut Func) -> u32 {
    let mut rounds = 0;
    loop {
        recompute_succs(f);
        let n = f.blocks.len(); let nodes: Vec<usize> = (0..n).collect(); let mut cut = vec![false; n];
        let Some(entries) = find_multi_entry(f, &nodes, &mut cut, true) else { return rounds };
        rounds += 1; if rounds > 200 { return rounds }
        let d = f.blocks.len();
        f.blocks.push(Block { start: 0, end: 0, term: Term::Switch(entries.clone()), has_term_insn: false, succs: Vec::new() });
        let idx_of = |k: usize| entries.iter().position(|e| *e == k).map(|i| i as u32);
        let mut tramp: HashMap<usize, usize> = HashMap::new();
        let nb = f.blocks.len();
        for bi in 0..nb {
            if bi == d { continue }
            let fixe = |e: &mut Edge| { if let Edge::Blk(k) = *e { if let Some(i) = idx_of(k) { *e = Edge::Via(d, i) } } };
            let mut term = f.blocks[bi].term.clone();
            match &mut term {
                Term::Jump(e) | Term::TableJump(_, e) => fixe(e), Term::Cond(a, c) => { fixe(a); fixe(c) }
                Term::Table { slots, .. } => { for s in slots.iter_mut() { if let Some(k) = *s { if let Some(i) = idx_of(k) { let t = *tramp.entry(k).or_insert_with(|| { f.blocks.push(Block { start: 0, end: 0, term: Term::Jump(Edge::Via(d, i)), has_term_insn: false, succs: Vec::new() }); f.blocks.len() - 1 }); *s = Some(t) } } } }
                Term::Switch(ts) => { for s in ts.iter_mut() { if let Some(i) = idx_of(*s) { let k = *s; let t = *tramp.entry(k).or_insert_with(|| { f.blocks.push(Block { start: 0, end: 0, term: Term::Jump(Edge::Via(d, i)), has_term_insn: false, succs: Vec::new() }); f.blocks.len() - 1 }); *s = t } } }
                _ => {}
            }
            f.blocks[bi].term = term;
        }
        // the function entry may itself be one of the entries: keep block 0 as entry by prepending nothing; edges into it are rerouted, the first entry is direct
    }
}

fn discover(p: &Prog, seeds: &BTreeSet<u64>, noret_seed: &HashSet<u64>, stats: &mut Stats) -> (Vec<Func>, HashSet<u64>) {
    let mut noret: HashSet<u64> = noret_seed.clone();
    loop {
        let funcs = discover_once(p, seeds, &noret, stats);
        // least fixpoint of "may return"
        let mut returns: HashSet<u64> = HashSet::new();
        let known: HashSet<u64> = funcs.iter().map(|f| f.entry).collect();
        let mut changed = true;
        while changed {
            changed = false;
            for f in &funcs {
                if returns.contains(&f.entry) || noret_seed.contains(&f.entry) { continue }
                let mut r = false;
                for b in &f.blocks {
                    let tail_ret = |e: &Edge| matches!(e, Edge::Tail(t) if !known.contains(t) || returns.contains(t));
                    r |= match &b.term { Term::Ret(_) | Term::IndTail(_) | Term::Table { .. } => true, Term::Trap if !p.info(b.end - 4).ok => true, Term::Jump(e) => tail_ret(e), Term::Cond(x, y) => tail_ret(x) || tail_ret(y), _ => false };
                    if r { break }
                }
                if r { returns.insert(f.entry); changed = true }
            }
        }
        let mut grew = false;
        for f in &funcs { if !returns.contains(&f.entry) && noret.insert(f.entry) { grew = true } }
        stats.noreturn_funcs = noret.len() as u32;
        if !grew || std::env::var("TIRU_NO_NORET").is_ok() { return (funcs, noret) }
        stats.noret_rounds += 1;
    }
}

fn discover_once(p: &Prog, seeds: &BTreeSet<u64>, noret: &HashSet<u64>, stats: &mut Stats) -> Vec<Func> {
    let mut entries: BTreeSet<u64> = seeds.clone();
    let n = p.infos.len();
    loop {
        let mut owner: Vec<u32> = vec![0; n];
        let mut newe: BTreeSet<u64> = BTreeSet::new();
        let mut funcs: Vec<Func> = Vec::new();
        let elist: Vec<u64> = entries.iter().copied().collect();
        for (fi, &entry) in elist.iter().enumerate() {
            let fid = fi as u32 + 1;
            let intra = |t: u64| p.intext(t) && (t == entry || !entries.contains(&t));
            let mut visited: BTreeSet<u64> = BTreeSet::new(); let mut leaders: BTreeSet<u64> = BTreeSet::new();
            leaders.insert(entry);
            let mut work = vec![entry];
            while let Some(mut a) = work.pop() {
                loop {
                    if !p.intext(a) || visited.contains(&a) { break }
                    if a != entry && entries.contains(&a) { break }
                    let ix = ((a - p.lo) / 4) as usize;
                    if owner[ix] != 0 && owner[ix] != fid { newe.insert(a); break }
                    owner[ix] = fid; visited.insert(a);
                    let inf = &p.infos[ix];
                    if !inf.ok { break }
                    match inf.ctl {
                        Ctl::CallReg(_) if p.halt_after.contains(&a) => break,
                        Ctl::Next | Ctl::Svc | Ctl::CallReg(_) => { a += 4; }
                        Ctl::Call(t) => { if p.intext(t) && !entries.contains(&t) { newe.insert(t); } if noret.contains(&t) || p.halt_after.contains(&a) { break } a += 4; }
                        Ctl::Jump(t) => { if intra(t) { leaders.insert(t); work.push(t) } break }
                        Ctl::Cond(t) => { if intra(t) { leaders.insert(t); work.push(t) } if intra(a + 4) { leaders.insert(a + 4); work.push(a + 4) } break }
                        Ctl::JumpReg(_) => { if let Some(tb) = p.tables.get(&a) { for &t in &tb.targets { if intra(t) { leaders.insert(t); work.push(t) } } } break }
                        Ctl::Ret(_) | Ctl::Trap => break,
                    }
                }
            }
            // build blocks
            let mut blocks: Vec<Block> = Vec::new();
            let v: Vec<u64> = visited.iter().copied().collect();
            let mut i = 0;
            while i < v.len() {
                let start = v[i]; let mut j = i;
                loop {
                    let inf = p.info(v[j]);
                    let ends = !inf.ok || !matches!(inf.ctl, Ctl::Next | Ctl::Svc | Ctl::CallReg(_) | Ctl::Call(_)) || matches!(inf.ctl, Ctl::Call(t) if noret.contains(&t)) || p.halt_after.contains(&v[j]);
                    if ends || j + 1 >= v.len() || v[j + 1] != v[j] + 4 || leaders.contains(&v[j + 1]) { break }
                    j += 1;
                }
                blocks.push(Block { start, end: v[j] + 4, term: Term::Trap, has_term_insn: false, succs: Vec::new() });
                i = j + 1;
            }
            let e0 = blocks.iter().position(|b| b.start == entry).expect("entry block");
            if e0 != 0 { let eb = blocks.remove(e0); blocks.insert(0, eb); }
            let bidx: HashMap<u64, usize> = blocks.iter().enumerate().map(|(k, b)| (b.start, k)).collect();
            let edge = |t: u64| -> Edge { match bidx.get(&t) { Some(&k) if t == entry || !entries.contains(&t) => Edge::Blk(k), _ => Edge::Tail(t) } };
            for b in blocks.iter_mut() {
                let last = b.end - 4; let inf = p.info(last);
                let (term, has) = if !inf.ok { (Term::Trap, true) } else { match inf.ctl {
                    Ctl::Jump(t) => (Term::Jump(edge(t)), true),
                    Ctl::Cond(t) => (Term::Cond(edge(t), edge(b.end)), true),
                    Ctl::JumpReg(r) => match p.tables.get(&last) {
                        Some(tb) => { let lo = *tb.targets.iter().min().unwrap(); let hi = *tb.targets.iter().max().unwrap();
                            let mut slots = vec![None; ((hi - lo) / 4 + 1) as usize];
                            for &t in &tb.targets { if let Edge::Blk(k) = edge(t) { slots[((t - lo) / 4) as usize] = Some(k) } }
                            (Term::Table { reg: r, lo, slots }, true) }
                        None => (Term::IndTail(r), true),
                    },
                    Ctl::Ret(r) => (Term::Ret(r), true),
                    Ctl::Trap => (Term::Trap, true),
                    Ctl::Call(t) if noret.contains(&t) => (Term::Halt, false),
                    Ctl::Call(_) | Ctl::CallReg(_) if p.halt_after.contains(&last) => (Term::Halt, false),
                    _ => (Term::Jump(edge(b.end)), false),
                } };
                let mut succs = Vec::new();
                match &term { Term::Jump(Edge::Blk(k)) => succs.push(*k), Term::Cond(a, c) => { if let Edge::Blk(k) = a { succs.push(*k) } if let Edge::Blk(k) = c { succs.push(*k) } }
                    Term::Table { slots, .. } => { let mut seen = HashSet::new(); for s in slots.iter().flatten() { if seen.insert(*s) { succs.push(*s) } } } _ => {} }
                b.term = term; b.has_term_insn = has; b.succs = succs;
            }
            // entry must be block 0
            funcs.push(Func { entry, blocks });
        }
        if newe.is_empty() { return funcs }
        stats.discovery_rounds += 1;
        entries.extend(newe);
    }
}

// ------------------------------------------------------------------ per-function analysis + emission
#[derive(Default)]
struct Stats {
    discovery_rounds: u32, irr_fixed: u32, irr_dispatch_blocks: u32, noret_rounds: u32, noreturn_funcs: u32, temp_livein_true: u32, plt_stubs: u32, temp_livein_funcs: u32, funcs: u32, blocks: u32, insns: u32, bad_insns: u32, irreducible: u32, dispatch_funcs: u32,
    shared_tables: u32, calls: u32, callregs: u32, flush_regs: u64, reload_regs: u64, max_blocks: u32, code_bytes: u64, funcs_with_br: u32,
    bad_words: BTreeMap<u32, u32>,
}

struct FnCtx<'a> {
    p: &'a Prog, f: &'a Func, fidx: &'a HashMap<u64, u32>, em: Em,
    flush: HashMap<u64, u128>, reload: HashMap<u64, u128>, term_flush: Vec<u128>, end_flush: Vec<u128>, live_out: Vec<u128>, entry_load: u128,
    rpo: Vec<usize>, idom: Vec<usize>, kids: Vec<Vec<usize>>, is_merge: Vec<bool>, is_loop: Vec<bool>,
    stack: Vec<Lab>, dispatch: bool, bb: u32, opts: &'a Opts, catch: Option<u32>, labs: HashMap<usize, u32>, jt: u32,
}
#[derive(Clone, Copy, PartialEq)]
enum Lab { Loop(usize), Blk(usize), Other }

const X30: u128 = 1 << 30;
const SVC_ARGS: u128 = 0x13F; // x0-x5, x8
const ALLREGS: u128 = ((1u128 << NREG) - 1) & !FLAGS;
// caller-saved temporaries that the standard ABI never passes between functions: x9-x17, v16-v31 (both halves)
const TEMPS: u128 = (0x1FF << 9) | (0xFFFF << (R_VLO + 16)) | (0xFFFF << (R_VHI + 16));
// registers a callee may legitimately change for its caller: x0-x8, x16, x17, v0-v7
const RET_REGS: u128 = 0x1FF | (3 << 16) | (0xFF << R_VLO) | (0xFF << R_VHI);

impl FnCtx<'_> {
    fn body_range(&self, b: &Block) -> (u64, u64) { (b.start, if b.has_term_insn { b.end - 4 } else { b.end }) }

    fn dataflow(&mut self) {
        let f = self.f; let n = f.blocks.len();
        let trust = self.opts.trust;
        // registers whose dirtiness is tracked (flushed to globals at sync points)
        let track: u128 = if trust { ALLREGS & !TEMPS } else { ALLREGS };
        let rmask: u128 = if trust { RET_REGS } else { ALLREGS };
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (x, b) in f.blocks.iter().enumerate() { for &s in &b.succs { preds[s].push(x) } }
        // forward must-dirty: a register is dirty at block entry only if dirty on every incoming edge
        let lazy = self.opts.lazy;
        let mut din = vec![if lazy { 0 } else { ALLREGS }; n]; din[0] = 0;
        let mut dout = vec![0u128; n];
        let mut changed = true;
        while changed {
            changed = false;
            for bi in 0..n {
                let b = &f.blocks[bi]; let mut d = din[bi] & track;
                let (s, e) = self.body_range(b);
                let mut a = s;
                while a < e {
                    let inf = self.p.info(a);
                    match inf.ctl { Ctl::Call(_) | Ctl::CallReg(_) => { self.flush.insert(a, d | X30); d = 0 } Ctl::Svc => { self.flush.insert(a, d); d = 0 } _ => d |= inf.defs & track }
                    a += 4;
                }
                dout[bi] = d;
            }
            for s in 1..n {
                let mut v = if lazy { 0 } else { ALLREGS }; for &pr in &preds[s] { if lazy { v |= dout[pr] } else { v &= dout[pr] } }
                if v != din[s] { din[s] = v; changed = true }
            }
        }
        self.end_flush = vec![0; n]; self.term_flush = vec![0; n];
        for bi in 0..n {
            let b = &f.blocks[bi];
            let mut k = ALLREGS; let mut any = false; for &s in &b.succs { k &= din[s]; any = true }
            if !any { k = ALLREGS }
            self.end_flush[bi] = dout[bi] & !k; self.term_flush[bi] = dout[bi] & k;
            if trust {
                // a jump into code shared with another function is not a call: temporaries may be live across it
                let split = |e: &Edge| matches!(e, Edge::Tail(t) if !self.p.true_entries.contains(t));
                let any = match &b.term { Term::Jump(e) => split(e), Term::Cond(x, y) => split(x) || split(y), _ => false };
                if any { let mut fd = 0u128; for bb in &f.blocks { let mut a = bb.start; while a < bb.end { fd |= self.p.info(a).defs; a += 4 } } self.term_flush[bi] |= fd & TEMPS; }
            }
        }
        // condition flags that cross a tail edge into code shared with another "function" (a split point inside a
        // real function): materialise them and pass them through the flag globals
        let mut tail_flags = vec![false; n];
        for bi in 0..n {
            let b = &f.blocks[bi];
            let fl = |e: &Edge| matches!(e, Edge::Tail(t) if flags_live_at(self.p, *t));
            let any = match &b.term { Term::Jump(e) => fl(e), Term::Cond(x, y) => fl(x) || fl(y), _ => false };
            if any { tail_flags[bi] = true; self.term_flush[bi] |= FLAGS }
        }
        let mut lin = vec![0u128; n]; self.live_out = vec![0; n];
        changed = true;
        while changed {
            changed = false;
            for bi in (0..n).rev() {
                let b = &f.blocks[bi];
                let mut lo = 0u128; for &s in &b.succs { lo |= lin[s] }
                self.live_out[bi] = lo | if tail_flags[bi] { FLAGS } else { 0 };
                let tf = self.term_flush[bi];
                let mut live = match &b.term {
                    Term::Ret(r) | Term::IndTail(r) => tf | (1 << *r),
                    Term::Table { reg, .. } => lo | tf | if *reg == JT { 0 } else { 1 << *reg },
                    Term::TableJump(reg, _) => lo | (1 << *reg),
                    Term::Jump(Edge::Tail(_)) => tf,
                    Term::Jump(_) => lo,
                    Term::Cond(x, y) => { let inf = self.p.info(b.end - 4); let any_tail = matches!(x, Edge::Tail(_)) || matches!(y, Edge::Tail(_)); lo | inf.uses | if any_tail { tf } else { 0 } }
                    Term::Trap | Term::Halt => 0,
                    Term::Switch(_) => lo,
                };
                live |= self.end_flush[bi];
                let (s, e) = self.body_range(b);
                let mut a = e;
                while a > s {
                    a -= 4;
                    let inf = self.p.info(a);
                    match inf.ctl {
                        Ctl::Call(_) => { self.reload.insert(a, live & rmask & !FLAGS); live = (live & !rmask & !FLAGS) | (self.flush[&a] & !X30) }
                        Ctl::CallReg(r) => { self.reload.insert(a, live & rmask & !FLAGS); live = (live & !rmask & !FLAGS) | (self.flush[&a] & !X30) | (1 << r) }
                        Ctl::Svc => { self.reload.insert(a, live & 1); live = (live & !1 & !FLAGS) | self.flush[&a] | SVC_ARGS }
                        _ => live = inf.uses | (live & !inf.defs),
                    }
                }
                if lin[bi] != live { lin[bi] = live; changed = true }
            }
        }
        self.entry_load = lin[0];
    }

    // returns false if irreducible
    fn structure(&mut self) -> bool {
        let f = self.f; let n = f.blocks.len();
        // RPO via iterative DFS
        let mut post: Vec<usize> = Vec::with_capacity(n); let mut state = vec![0u8; n];
        let mut st: Vec<(usize, usize)> = vec![(0, 0)]; state[0] = 1;
        while let Some(&mut (x, ref mut k)) = st.last_mut() {
            if *k < f.blocks[x].succs.len() { let y = f.blocks[x].succs[*k]; *k += 1; if state[y] == 0 { state[y] = 1; st.push((y, 0)) } }
            else { post.push(x); st.pop(); }
        }
        let mut rpo = vec![usize::MAX; n];
        let order: Vec<usize> = post.iter().rev().copied().collect();
        for (i, &b) in order.iter().enumerate() { rpo[b] = i }
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (x, b) in f.blocks.iter().enumerate() { for &s in &b.succs { preds[s].push(x) } }
        let mut idom = vec![usize::MAX; n]; idom[0] = 0;
        let mut changed = true;
        while changed {
            changed = false;
            for &b in order.iter().skip(1) {
                let mut ni = usize::MAX;
                for &pr in &preds[b] {
                    if idom[pr] == usize::MAX { continue }
                    if ni == usize::MAX { ni = pr } else {
                        let (mut x, mut y) = (pr, ni);
                        while x != y { while rpo[x] > rpo[y] { x = idom[x] } while rpo[y] > rpo[x] { y = idom[y] } }
                        ni = x;
                    }
                }
                if idom[b] != ni { idom[b] = ni; changed = true }
            }
        }
        let dominates = |a: usize, mut b: usize| -> bool { loop { if a == b { return true } if b == 0 { return false } b = idom[b]; } };
        let mut is_loop = vec![false; n]; let mut fwd_in = vec![0u32; n]; let mut is_merge = vec![false; n];
        for (x, b) in f.blocks.iter().enumerate() {
            let multi = matches!(b.term, Term::Table { .. } | Term::Switch(_));
            let es: Vec<usize> = b.succs.clone();
            for s in es {
                if rpo[s] <= rpo[x] { if !dominates(s, x) { return false } is_loop[s] = true }
                else { fwd_in[s] += 1; if multi { is_merge[s] = true } }
            }
        }
        for b in 0..n { if fwd_in[b] >= 2 { is_merge[b] = true } }
        let mut kids: Vec<Vec<usize>> = vec![Vec::new(); n];
        for b in 1..n { kids[idom[b]].push(b) }
        for k in kids.iter_mut() { k.retain(|&c| is_merge[c]); k.sort_by(|a, b| rpo[*b].cmp(&rpo[*a])) }
        self.rpo = rpo; self.idom = idom; self.kids = kids; self.is_merge = is_merge; self.is_loop = is_loop;
        true
    }

    fn flush_regs(&mut self, set: u128, stats: &mut Stats) {
        for r in 0..NREG { if (set >> r) & 1 == 1 { let l = self.em.local_of(r); self.em.sset_pre(r as u32); self.em.lget(l); self.em.sset_post(r as u32); stats.flush_regs += 1 } }
    }
    fn reload_regs(&mut self, set: u128, stats: &mut Stats) {
        for r in 0..NREG { if (set >> r) & 1 == 1 { let l = self.em.local_of(r); self.em.sget(r as u32); self.em.lset(l); stats.reload_regs += 1 } }
    }
    fn pc_check(&mut self, ret: u64) {
        let catch = self.catch; let lo = self.p.lo; let tc = self.opts.tailcalls;
        let e = &mut self.em; e.sget(G_PC); e.i64c(ret as i64); e.op(0x52); e.op(0x04); e.op(0x40);
        if let Some(sp0) = catch {
            // this activation called setjmp: a longjmp that restores our stack pointer re-enters at the saved pc
            e.sget(31); e.lget(sp0); e.op(0x51); e.op(0x04); e.op(0x40);
            e.sget(G_PC); e.i64c(lo as i64); e.op(0x7D); e.i64c(2); e.op(0x88); e.op(0xA7);
            if tc { e.op(0x13); e.u(0); e.u(0) } else { e.op(0x11); e.u(0); e.u(0); e.op(0x0F) }
            e.op(0x0B);
        }
        e.op(0x0F); e.op(0x0B);
    }
    fn table_index(&mut self, l: u32) { let e = &mut self.em; e.lget(l); e.i64c(self.p.lo as i64); e.op(0x7D); e.i64c(2); e.op(0x88); e.op(0xA7); }

    fn emit_body(&mut self, bi: usize, stats: &mut Stats) {
        let b = &self.f.blocks[bi]; let (s, e) = self.body_range(b);
        self.em.fsrc = FSrc::None;
        let mut a = s;
        while a < e {
            let inf = self.p.info(a).clone();
            self.em.mark(a);
            self.em.begin_insn();
            stats.insns += 1;
            // decide flag materialisation for setters
            if inf.defs & FLAGS != 0 {
                let mut need = false; let mut fut = 0u16; let mut killed = false;
                let mut j = a + 4;
                while j < b.end {
                    let ji = self.p.info(j);
                    if !ji.ok { break }
                    if ji.raw { need = true } fut |= ji.cond_uses;
                    if ji.defs & FLAGS != 0 || matches!(ji.ctl, Ctl::Call(_) | Ctl::CallReg(_) | Ctl::Svc) { killed = true; break }
                    j += 4;
                }
                if !killed && self.live_out[bi] & FLAGS != 0 { need = true }
                self.em.mat = need; self.em.future_conds = fut;
            }
            match inf.ctl {
                Ctl::Call(t) => {
                    stats.calls += 1;
                    self.em.i64c((a + 4) as i64); self.em.rset(30);
                    let fl = self.flush[&a]; self.flush_regs(fl, stats);
                    match self.fidx.get(&t) { Some(&fi) => self.em.call(fi), None => { self.em.i64c(t as i64); self.em.call(F_TRAP) } }
                    self.pc_check(a + 4);
                    let rl = self.reload[&a]; self.reload_regs(rl, stats); self.em.fsrc = FSrc::None;
                }
                Ctl::CallReg(r) => {
                    stats.callregs += 1;
                    let t = self.em.tmp(I64); let l = self.em.local_of(r as usize); self.em.lget(l); self.em.lset(t);
                    self.em.i64c((a + 4) as i64); self.em.rset(30);
                    let fl = self.flush[&a]; self.flush_regs(fl, stats);
                    self.table_index(t); self.em.op(0x11); self.em.u(0); self.em.u(0);
                    self.pc_check(a + 4);
                    let rl = self.reload[&a]; self.reload_regs(rl, stats); self.em.fsrc = FSrc::None;
                }
                Ctl::Svc => {
                    let fl = self.flush[&a]; self.flush_regs(fl, stats);
                    self.em.sset_pre(G_PC); self.em.i64c((a + 4) as i64); self.em.sset_post(G_PC); self.em.sset_pre(0);
                    for r in [8usize, 0, 1, 2, 3, 4, 5] { let l = self.em.local_of(r); self.em.lget(l) }
                    self.em.call(F_SYS); self.em.sset_post(0);
                    self.pc_check(a + 4);
                    let rl = self.reload[&a]; self.reload_regs(rl, stats); self.em.fsrc = FSrc::None;
                }
                _ => {
                    // round 6 coverage probe: TIRU_COV=<file of hex instruction words> calls trap(pc | 1<<62) before each such instruction
                    if cov_words().contains(&inf.word) { self.em.i64c((a | (1u64 << 62)) as i64); self.em.call(F_TRAP) }
                    lift(&mut self.em, a, inf.word).expect("lift failed on previously ok insn");
                }
            }
            a += 4;
        }
    }

    fn depth_of(&self, lab: Lab) -> Option<u32> { self.stack.iter().rev().position(|l| *l == lab).map(|d| d as u32) }
    fn br_depth(&self, x: usize, e: Edge) -> Option<u32> {
        if self.dispatch { return None }
        let t = edge_tgt(&e)?;
        if self.rpo[t] <= self.rpo[x] { return Some(self.depth_of(Lab::Loop(t)).expect("loop label")) }
        if self.is_merge[t] { return Some(self.depth_of(Lab::Blk(t)).expect("merge label")) }
        None
    }
    fn tail_jump(&mut self, x: usize, t: u64, stats: &mut Stats) {
        let fl = self.term_flush[x]; self.flush_regs(fl, stats);
        match self.fidx.get(&t) {
            Some(&fi) if self.opts.tailcalls => { self.em.op(0x12); self.em.u(fi as u64) }
            Some(&fi) => { self.em.call(fi); self.em.op(0x0F) }
            None => { self.em.sset_pre(G_PC); self.em.i64c(t as i64); self.em.sset_post(G_PC); self.em.op(0x0F) }
        }
    }
    fn do_edge(&mut self, x: usize, e: Edge, stats: &mut Stats) {
        match e {
            Edge::Tail(t) => self.tail_jump(x, t, stats),
            Edge::Via(d, i) => { self.pre_edge(e); let _ = i; self.do_edge(x, Edge::Blk(d), stats) }
            Edge::Blk(t) => {
                if self.dispatch { self.em.i32c(t as i32); let bb = self.bb; self.em.lset(bb); let d = self.depth_of(Lab::Other).unwrap(); self.em.op(0x0C); self.em.u(d as u64); }
                else if let Some(d) = self.br_depth(x, e) { self.em.op(0x0C); self.em.u(d as u64) }
                else { self.do_tree(t, stats) }
            }
        }
    }
    fn lab(&mut self, d: usize) -> u32 { if let Some(&l) = self.labs.get(&d) { return l } let l = self.em.new_local(I32); self.labs.insert(d, l); l }
    fn pre_edge(&mut self, e: Edge) { if let Edge::Via(d, i) = e { let l = self.lab(d); self.em.i32c(i as i32); self.em.lset(l) } }
    fn ind_tail(&mut self, x: usize, r: u8, stats: &mut Stats) { let l = self.reg_local(r); self.ind_tail_l(x, l, stats) }
    fn reg_local(&mut self, r: u8) -> u32 { if r == JT { if self.jt == u32::MAX { self.jt = self.em.new_local(I64) } self.jt } else { self.em.local_of(r as usize) } }
    fn ind_tail_l(&mut self, x: usize, l: u32, stats: &mut Stats) {
        let fl = self.term_flush[x]; self.flush_regs(fl, stats); self.em.sset_pre(G_PC); self.em.lget(l); self.em.sset_post(G_PC);
        self.table_index(l);
        if self.opts.tailcalls { self.em.op(0x13); self.em.u(0); self.em.u(0) } else { self.em.op(0x11); self.em.u(0); self.em.u(0); self.em.op(0x0F) }
    }
    fn emit_term(&mut self, x: usize, stats: &mut Stats) {
        let b = &self.f.blocks[x]; let term = b.term.clone(); let last = b.end.wrapping_sub(4);
        if b.has_term_insn { self.em.mark(last) }
        let ef = self.end_flush[x]; self.flush_regs(ef, stats);
        match term {
            Term::Jump(e) => self.do_edge(x, e, stats),
            Term::Cond(t, f) => {
                self.em.begin_insn(); stats.insns += 1;
                lift(&mut self.em, last, self.p.info(last).word).unwrap();
                if let Some(d) = self.br_depth(x, t) { self.pre_edge(t); self.em.op(0x0D); self.em.u(d as u64); self.do_edge(x, f, stats) }
                else if let Some(d) = self.br_depth(x, f) { self.em.op(0x45); self.pre_edge(f); self.em.op(0x0D); self.em.u(d as u64); self.do_edge(x, t, stats) }
                else {
                    self.em.op(0x04); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX));
                    self.do_edge(x, t, stats); self.em.op(0x05); self.do_edge(x, f, stats);
                    self.stack.pop(); self.em.op(0x0B);
                }
            }
            Term::Ret(r) => {
                stats.insns += 1;
                let fl = self.term_flush[x]; self.flush_regs(fl, stats);
                let l = self.em.local_of(r as usize); self.em.sset_pre(G_PC); self.em.lget(l); self.em.sset_post(G_PC); self.em.op(0x0F);
            }
            Term::IndTail(r) => { stats.insns += 1; self.ind_tail(x, r, stats) }
            Term::TableJump(reg, e) => { stats.insns += 1; let l = self.em.local_of(reg as usize); let j = self.reg_local(JT); self.em.lget(l); self.em.lset(j); self.do_edge(x, e, stats) }
            Term::Table { reg, lo, slots } => {
                let l = self.reg_local(reg);
                let n = slots.len();
                let t = self.em.tmp(I64);
                if self.dispatch {
                    let mut distinct: Vec<usize> = Vec::new();
                    for s in slots.iter().flatten() { if !distinct.contains(s) { distinct.push(*s) } }
                    let m = distinct.len();
                    for _ in 0..=m { self.em.op(0x02); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX)); }
                    let e = &mut self.em;
                    if n > BR_TABLE_MAX {
                        for (k, s) in slots.iter().enumerate() { if let Some(b) = s { let d = distinct.iter().position(|q| q == b).unwrap(); e.lget(l); e.i64c((lo + 4 * k as u64) as i64); e.op(0x51); e.op(0x0D); e.u(d as u64) } }
                        e.op(0x0C); e.u(m as u64);
                    } else {
                        e.lget(l); e.i64c(lo as i64); e.op(0x7D); e.ltee(t); e.i64c(2); e.op(0x88); e.op(0xA7); e.i32c(n as i32); e.lget(t); e.i64c(4 * n as i64); e.op(0x54); e.op(0x1B);
                        e.op(0x0E); e.u(n as u64);
                        for s in &slots { let d = match s { Some(k) => distinct.iter().position(|q| q == k).unwrap(), None => m }; e.u(d as u64) }
                        e.u(m as u64);
                    }
                    for j in 0..m {
                        self.em.op(0x0B); self.stack.pop();
                        self.em.i32c(distinct[j] as i32); let bb = self.bb; self.em.lset(bb);
                        let d = self.depth_of(Lab::Other).unwrap(); self.em.op(0x0C); self.em.u(d as u64);
                    }
                    self.em.op(0x0B); self.stack.pop();
                } else {
                    self.em.op(0x02); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX));
                    let depths: Vec<u32> = slots.iter().map(|s| match s { Some(k) => self.br_depth(x, Edge::Blk(*k)).expect("table target label"), None => 0 }).collect();
                    let e = &mut self.em;
                    if n > BR_TABLE_MAX {
                        for (k, s) in slots.iter().enumerate() { if s.is_some() { e.lget(l); e.i64c((lo + 4 * k as u64) as i64); e.op(0x51); e.op(0x0D); e.u(depths[k] as u64) } }
                    } else {
                        e.lget(l); e.i64c(lo as i64); e.op(0x7D); e.ltee(t); e.i64c(2); e.op(0x88); e.op(0xA7); e.i32c(n as i32); e.lget(t); e.i64c(4 * n as i64); e.op(0x54); e.op(0x1B);
                        e.op(0x0E); e.u(n as u64);
                        for d in &depths { e.u(*d as u64) }
                        e.u(0);
                    }
                    self.stack.pop(); self.em.op(0x0B);
                }
                self.ind_tail(x, reg, stats);
            }
            Term::Trap => { self.em.i64c(last as i64); self.em.call(F_TRAP); self.em.op(0x00) }
            Term::Halt => { self.em.op(0x00) }
            Term::Switch(ts) => {
                let l = self.lab(x);
                if self.dispatch {
                    // whole-function dispatch form (repair gave up): route through the block-index local
                    let m = ts.len();
                    for _ in 0..m { self.em.op(0x02); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX)); }
                    self.em.lget(l); self.em.op(0x0E); self.em.u(m as u64); for j in 0..m { self.em.u(j as u64) } self.em.u((m - 1) as u64);
                    for j in 0..m {
                        self.em.op(0x0B); self.stack.pop();
                        self.em.i32c(ts[j] as i32); let bb = self.bb; self.em.lset(bb);
                        let d = self.depth_of(Lab::Other).unwrap(); self.em.op(0x0C); self.em.u(d as u64);
                    }
                    return;
                }
                let depths: Vec<u32> = ts.iter().map(|k| self.br_depth(x, Edge::Blk(*k)).expect("switch target label")).collect();
                self.em.lget(l); self.em.op(0x0E); self.em.u((depths.len() - 1) as u64); for d in &depths { self.em.u(*d as u64) }
            }
        }
    }
    fn do_tree(&mut self, x: usize, stats: &mut Stats) {
        let ys = self.kids[x].clone();
        if self.is_loop[x] {
            self.em.op(0x03); self.em.op(0x40); self.stack.push(Lab::Loop(x));
            self.node_within(x, &ys, stats);
            self.stack.pop(); self.em.op(0x0B);
        } else { self.node_within(x, &ys, stats) }
    }
    fn node_within(&mut self, x: usize, ys: &[usize], stats: &mut Stats) {
        if let Some((&y, rest)) = ys.split_first() {
            self.em.op(0x02); self.em.op(0x40); self.stack.push(Lab::Blk(y));
            self.node_within(x, rest, stats);
            self.stack.pop(); self.em.op(0x0B);
            self.do_tree(y, stats);
        } else { self.emit_body(x, stats); self.emit_term(x, stats) }
    }
    fn emit_dispatch(&mut self, stats: &mut Stats) {
        let n = self.f.blocks.len();
        self.bb = self.em.new_local(I32);
        self.em.op(0x03); self.em.op(0x40); self.stack.push(Lab::Other);
        for _ in 0..n { self.em.op(0x02); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX)); }
        let bb = self.bb; self.em.lget(bb); self.em.op(0x0E); self.em.u((n - 1) as u64); for k in 0..n { self.em.u(k as u64) }
        for k in 0..n {
            self.em.op(0x0B); self.stack.pop();
            self.emit_body(k, stats); self.emit_term(k, stats);
        }
        self.stack.pop(); self.em.op(0x0B);
    }
}


struct Opts { fntrace: bool, count_calls: bool, no_share_tables: bool, regmem: bool, no_irr_fix: bool, lazy: bool, trust: bool, dispatch: bool, fuse: bool, tailcalls: bool, syms: bool, stats_only: bool, eager_flush: bool }

// Computed-goto interpreters (`goto *tbl[op]` at the end of every handler) give one indirect jump per handler, all
// through the same table: an all-to-all mesh with one entry per handler, which is irreducible. Route every such site
// through one shared dispatch block (copy the target into a local, jump to the block, br_table there). The block
// then dominates every handler and becomes the single loop header.
fn share_tables(f: &Func) -> Option<Func> {
    // group Table sites whose target blocks overlap (union-find); a merged dispatch block covers the union of the
    // address->block maps, which is sound because the br_table selects by the actual target address
    let sites: Vec<usize> = f.blocks.iter().enumerate().filter(|(_, b)| matches!(b.term, Term::Table { .. })).map(|(k, _)| k).collect();
    if sites.len() < 2 { return None }
    let mut parent: Vec<usize> = (0..sites.len()).collect();
    fn find(p: &mut [usize], x: usize) -> usize { let mut r = x; while p[r] != r { r = p[r] } let mut y = x; while p[y] != r { let n = p[y]; p[y] = r; y = n } r }
    let mut owner: HashMap<usize, usize> = HashMap::new();
    for (i, &s) in sites.iter().enumerate() {
        let Term::Table { slots, .. } = &f.blocks[s].term else { unreachable!() };
        for blk in slots.iter().flatten() { match owner.get(blk) { Some(&j) => { let (a, b) = (find(&mut parent, i), find(&mut parent, j)); parent[a] = b } None => { owner.insert(*blk, i); } } }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..sites.len() { let r = find(&mut parent, i); groups.entry(r).or_default().push(sites[i]) }
    if !groups.values().any(|v| v.len() >= 2) { return None }
    let mut g = f.clone();
    for (_, members) in groups.into_iter().filter(|(_, v)| v.len() >= 2) {
        let mut map: BTreeMap<u64, usize> = BTreeMap::new();
        for &s in &members { let Term::Table { lo, slots, .. } = &f.blocks[s].term else { unreachable!() }; for (k, b) in slots.iter().enumerate() { if let Some(b) = b { map.insert(lo + 4 * k as u64, *b); } } }
        let lo = *map.keys().next().unwrap(); let hi = *map.keys().last().unwrap();
        let mut slots = vec![None; ((hi - lo) / 4 + 1) as usize]; for (a, b) in &map { slots[((a - lo) / 4) as usize] = Some(*b) }
        let d = g.blocks.len();
        g.blocks.push(Block { start: 0, end: 0, term: Term::Table { reg: JT, lo, slots }, has_term_insn: false, succs: Vec::new() });
        for s in members { let Term::Table { reg, .. } = g.blocks[s].term else { unreachable!() }; g.blocks[s].term = Term::TableJump(reg, Edge::Blk(d)) }
    }
    recompute_succs(&mut g);
    Some(g)
}

fn emit_function(p: &Prog, f0: &Func, fidx: &HashMap<u64, u32>, opts: &Opts, stats: &mut Stats, marks: &mut Vec<(u64, u32)>) -> Vec<u8> {
    if std::env::var("TIRU_BLOCKS").ok().and_then(|s| u64::from_str_radix(&s, 16).ok()) == Some(f0.entry) { for (k, b) in f0.blocks.iter().enumerate() { eprintln!("BLK {k} {:x}..{:x} {:?} succs {:?}", b.start, b.end, b.term, b.succs) } }
    let mut fixed: Option<Func> = None;
    if !opts.no_share_tables { if let Some(g) = share_tables(f0) { stats.shared_tables += 1; fixed = Some(g) } }
    let f0: &Func = fixed.as_ref().unwrap_or(f0);
    let base = f0.clone();
    let mut fixed: Option<Func> = None;
    if !opts.dispatch && !opts.no_irr_fix {
        // cheap reducibility probe, then repair on a copy
        let mut probe = FnCtx { p, f: f0, fidx, em: Em::new(), flush: HashMap::new(), reload: HashMap::new(), term_flush: Vec::new(), end_flush: Vec::new(), live_out: Vec::new(), entry_load: 0,
            rpo: Vec::new(), idom: Vec::new(), kids: Vec::new(), is_merge: Vec::new(), is_loop: Vec::new(), stack: Vec::new(), dispatch: false, bb: 0, opts, catch: None, labs: HashMap::new(), jt: u32::MAX };
        if !probe.structure() { let mut g = f0.clone(); let r = fix_irreducible(&mut g); recompute_succs(&mut g); stats.irr_fixed += 1; stats.irr_dispatch_blocks += r; fixed = Some(g) }
    }
    let f: &Func = fixed.as_ref().unwrap_or(f0);
    let _ = &base;
    let mut c = FnCtx { p, f, fidx, em: Em::new(), flush: HashMap::new(), reload: HashMap::new(), term_flush: Vec::new(), end_flush: Vec::new(), live_out: Vec::new(), entry_load: 0,
        rpo: Vec::new(), idom: Vec::new(), kids: Vec::new(), is_merge: Vec::new(), is_loop: Vec::new(), stack: Vec::new(), dispatch: opts.dispatch, bb: 0, opts, catch: None, labs: HashMap::new(), jt: u32::MAX };
    c.em.fuse = opts.fuse; c.em.regmem = opts.regmem;
    c.dataflow();
    if opts.eager_flush {
        // ablation: flush and reload every register the function touches at every call
        let mut all = 0u128;
        for b in &f.blocks { let mut a = b.start; while a < b.end { let i = p.info(a); all |= (i.uses | i.defs) & !FLAGS; a += 4 } }
        all |= X30;
        for v in c.flush.values_mut() { *v = all } for v in c.reload.values_mut() { *v = all }
        for v in c.term_flush.iter_mut() { *v = all } for v in c.end_flush.iter_mut() { *v = 0 } c.entry_load = all;
    }
    let reducible = c.structure();
    if !reducible { stats.irreducible += 1; c.dispatch = true; if std::env::var("TIRU_IRR").is_ok() { eprintln!("IRR {:x} blocks={}", f.entry, f.blocks.len()) } }
    if c.dispatch { stats.dispatch_funcs += 1 }
    if p.setjmp_sites.contains(&f.entry) { let l = c.em.new_local(I64); c.em.sget(31); c.em.lset(l); c.catch = Some(l) }
    if opts.fntrace {
        // debug: ring buffer of (entry, x30) at 0x1000..0x21000, cursor at 0xFF8
        let e = &mut c.em; let t = e.new_local(I32);
        e.i32c(0xFF8); e.op(0x28); e.op(2); e.op(0); e.ltee(t);
        e.i32c(4); e.op(0x74); e.i32c(0x1000); e.op(0x6A); e.i64c(f.entry as i64); e.op(0x37); e.op(3); e.op(0);
        e.lget(t); e.i32c(4); e.op(0x74); e.i32c(0x1008); e.op(0x6A); e.sget(30); e.op(0x37); e.op(3); e.op(0);
        e.i32c(0xFF8); e.lget(t); e.i32c(1); e.op(0x6A); e.i32c(0x1FFF); e.op(0x71); e.op(0x36); e.op(2); e.op(0);
    }
    if opts.count_calls { c.em.gget(NGLOBAL); c.em.i64c(1); c.em.op(0x7C); c.em.gset(NGLOBAL) }
    let el = c.entry_load; c.reload_regs(el, &mut Stats::default());
    if el & TEMPS != 0 && p.true_entries.contains(&f.entry) { stats.temp_livein_true += 1 }
    if el & TEMPS != 0 { stats.temp_livein_funcs += 1; if std::env::var("TIRU_IRR").is_ok() { eprintln!("TEMPIN {:x} {:x}", f.entry, el & TEMPS) } }
    if opts.stats_only { stats.insns += f.blocks.iter().map(|b| ((b.end - b.start) / 4) as u32).sum::<u32>(); return Vec::new() }
    if c.dispatch { c.emit_dispatch(stats) } else { c.do_tree(0, stats) }
    c.em.op(0x0B);
    let mut out = Em::new();
    out.u(c.em.ltypes.len() as u64);
    for t in &c.em.ltypes { out.u(1); out.op(*t) }
    // address map: guest pc -> byte offset inside this function body (locals header included)
    let hdr = out.c.len() as u32;
    marks.extend(c.em.marks.iter().map(|&(a, o)| (a, o + hdr)));
    out.c.extend_from_slice(&c.em.c);
    out.c
}

// ------------------------------------------------------------------ module assembly
fn section(out: &mut Vec<u8>, id: u8, body: &[u8]) { out.push(id); let mut e = Em::new(); e.u(body.len() as u64); out.extend_from_slice(&e.c); out.extend_from_slice(body); }
fn name(e: &mut Em, s: &str) { e.u(s.len() as u64); e.ops(s.as_bytes()) }

fn helper_umulh(signed: bool) -> Vec<u8> {
    let mut e = Em::new();
    // params 0,1 ; locals 2..8: alo ahi blo bhi t u v
    let m = 0xFFFF_FFFFi64;
    e.lget(0); e.i64c(m); e.op(0x83); e.lset(2); e.lget(0); e.i64c(32); e.op(0x88); e.lset(3);
    e.lget(1); e.i64c(m); e.op(0x83); e.lset(4); e.lget(1); e.i64c(32); e.op(0x88); e.lset(5);
    e.lget(2); e.lget(4); e.op(0x7E); e.lset(6);
    e.lget(3); e.lget(4); e.op(0x7E); e.lget(6); e.i64c(32); e.op(0x88); e.op(0x7C); e.lset(7);
    e.lget(2); e.lget(5); e.op(0x7E); e.lget(7); e.i64c(m); e.op(0x83); e.op(0x7C); e.lset(8);
    e.lget(3); e.lget(5); e.op(0x7E); e.lget(7); e.i64c(32); e.op(0x88); e.op(0x7C); e.lget(8); e.i64c(32); e.op(0x88); e.op(0x7C);
    if signed {
        e.lget(0); e.i64c(63); e.op(0x87); e.lget(1); e.op(0x83); e.op(0x7D);
        e.lget(1); e.i64c(63); e.op(0x87); e.lget(0); e.op(0x83); e.op(0x7D);
    }
    e.op(0x0B);
    let mut out = Em::new(); out.u(1); out.u(7); out.op(I64); out.c.extend_from_slice(&e.c); out.c
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 { eprintln!("usage: tiru <elf> [-o out.wasm] [--map map.json] [--no-names] [--stats-only] [--syms] [--count-calls] [--fntrace]\n       ablations: [--trust-abi] [--lazy-flush] [--eager-flush] [--dispatch] [--no-irr-fix] [--no-share-tables] [--no-fuse] [--no-tailcalls] [--regmem]\n       prints translation statistics as JSON on stdout (the host needs its entry and brk)"); std::process::exit(2) }
    let mut opts = Opts { fntrace: false, count_calls: false, no_share_tables: false, regmem: false, no_irr_fix: false, lazy: false, trust: false, dispatch: false, fuse: true, tailcalls: true, syms: false, stats_only: false, eager_flush: false };
    let mut outp: Option<String> = None; let mut mapp: Option<String> = None; let mut names = true;
    let mut k = 2;
    while k < args.len() {
        match args[k].as_str() { "-o" => { outp = Some(args[k + 1].clone()); k += 1 } "--map" => { mapp = Some(args[k + 1].clone()); k += 1 } "--names" => names = true, "--no-names" => names = false, "--dispatch" => opts.dispatch = true, "--trust-abi" => opts.trust = true, "--lazy-flush" => opts.lazy = true, "--no-irr-fix" => opts.no_irr_fix = true, "--regmem" => opts.regmem = true, "--no-fuse" => opts.fuse = false, "--no-tailcalls" => opts.tailcalls = false,
            "--syms" => opts.syms = true, "--fntrace" => opts.fntrace = true, "--stats-only" => opts.stats_only = true, "--eager-flush" => opts.eager_flush = true, "--no-share-tables" => opts.no_share_tables = true, "--count-calls" => opts.count_calls = true, x => { eprintln!("unknown arg {}", x); std::process::exit(2) } }
        k += 1;
    }
    let t0 = std::time::Instant::now();
    let elf = Elf::parse(std::fs::read(&args[1]).expect("read")).expect("parse");
    let lo = elf.segs.iter().filter(|s| s.flags & 1 != 0).map(|s| s.vaddr).min().expect("no exec segment");
    let hi = elf.segs.iter().filter(|s| s.flags & 1 != 0).map(|s| s.vaddr + s.filesz).max().unwrap();
    let lo = lo & !3; let hi = (hi + 3) & !3;
    let mut p = Prog { elf, lo, hi, infos: Vec::new(), tables: HashMap::new(), unresolved_tablelike: Vec::new(), true_entries: HashSet::new(), halt_after: HashSet::new(), setjmp_sites: HashSet::new() };
    let mut stats = Stats::default();
    // analysis pass over all text words
    let mut calls: HashSet<u64> = HashSet::new();
    let mut total_words = 0u32; let mut bad_words: BTreeMap<u32, u32> = BTreeMap::new();
    let mut a = lo;
    while a < hi {
        let word = p.elf.u32at(a).unwrap_or(0) as u32;
        let mut em = Em::new(); em.begin_insn();
        let incode = p.intext(a);
        let inf = match if word == 0 || !incode { Err(String::new()) } else { lift(&mut em, a, word) } {
            Ok(ctl) => { if let Ctl::Call(t) = ctl { calls.insert(t); } Info { ok: true, ctl, uses: em.uses, defs: em.defs, cond_uses: em.cond_uses, raw: em.raw_flags, konst: em.konst, word } }
            Err(_) => { if incode { *bad_words.entry(word).or_insert(0) += 1 } Info { ok: false, ctl: Ctl::Trap, uses: 0, defs: 0, cond_uses: 0, raw: false, konst: None, word } }
        };
        p.infos.push(inf); if incode { total_words += 1 } a += 4;
    }
    let use_fde = std::env::var("TIRU_NO_FDE").is_err() && !p.elf.fdes.is_empty();
    resolve_tables(&mut p, &calls, use_fde);
    if std::env::var("TIRU_TABLES").is_ok() { let mut v: Vec<_> = p.tables.iter().collect(); v.sort_by_key(|x| *x.0); for (a, t) in v { eprintln!("TABLE site={:x} labelset={} tbl={:x} esize={} n={} bounded={} abs={} hoisted={} first={:x} last={:x}", a, t.labelset, t.tbl, t.esize, t.targets.len(), t.bounded, t.absolute, t.hoisted, t.targets[0], t.targets[t.targets.len() - 1]) } }
    if use_fde {
        for k in 0..p.infos.len() {
            let a = lo + 4 * k as u64;
            if p.infos[k].ok && matches!(p.infos[k].ctl, Ctl::Call(_) | Ctl::CallReg(_)) { if let Some(f) = p.elf.fde_of(a) { if a + 4 >= f.1 { p.halt_after.insert(a); } } }
        }
    }
    // candidate code addresses taken from data
    let mut data_taken: Vec<(u64, u64)> = Vec::new();
    if p.elf.etype == 3 || p.elf.has_dynamic { for &(wher, add) in &p.elf.relative { if p.intext(add) && p.info(add).ok { data_taken.push((wher, add)) } } }
    else { for s in &p.elf.segs { if s.flags & 1 != 0 { continue } let mut a = (s.vaddr + 7) & !7; while a + 8 <= s.vaddr + s.filesz { let v = p.elf.u64at(a).unwrap(); if p.intext(v) && p.info(v).ok { data_taken.push((a, v)) } a += 8; } } }
    // label-set fallback: an unresolved `br` may go to any address-taken label inside its own function. Typically fed by a
    // scaled 8-byte table load nearby, but the load of a computed-goto target can also be far from the `br` (hoisted, or
    // kept in a register across a long handler), so every unresolved `br` in a function with address-taken labels gets
    // the label set; a target outside the set still leaves through the indirect-jump fallback (a real tail call)
    let fde_starts: HashSet<u64> = p.elf.fdes.iter().map(|f| f.0).collect();
    let mut label_targets: HashSet<u64> = HashSet::new(); let mut n_labelset = 0;
    if use_fde {
        let taken: BTreeSet<u64> = data_taken.iter().map(|x| x.1).collect();
        for k in 3..p.infos.len() {
            let a = lo + 4 * k as u64;
            if !matches!(p.infos[k].ctl, Ctl::JumpReg(_)) || !p.infos[k].ok || p.tables.get(&a).is_some_and(|t| !t.labelset) { continue }
            let Some((fs, fe)) = p.elf.fde_of(a) else { continue };
            let targets: Vec<u64> = taken.range(fs + 4..fe).copied().filter(|t| !fde_starts.contains(t) && !calls.contains(t)).collect();
            label_targets.extend(targets.iter().copied());
            match p.tables.get_mut(&a) {
                Some(t) => { for x in targets { if !t.targets.contains(&x) { t.targets.push(x) } } n_labelset += 1 }
                None if !targets.is_empty() => { n_labelset += 1; p.tables.insert(a, Table { labelset: true, targets, tbl: 0, esize: 8, absolute: false, bounded: false, hoisted: false, anchor_insn: 0 }); }
                None => {}
            }
        }
    }
    // address-taken candidates
    let anchors: HashSet<u64> = p.tables.values().map(|t| t.anchor_insn).collect();
    let mut seeds: BTreeSet<u64> = BTreeSet::new();
    let mut n_code_taken = 0; let mut n_data_taken = 0;
    if p.intext(p.elf.entry) { seeds.insert(p.elf.entry); }
    for k in 0..p.infos.len() {
        let inf = &p.infos[k]; let a = lo + 4 * k as u64;
        let Some((r, v)) = inf.konst else { continue };
        if inf.word >> 31 == 0 { if p.intext(v) && !anchors.contains(&a) && p.info(v).ok && seeds.insert(v) { n_code_taken += 1 } }
        else { for j in k + 1..(k + 4).min(p.infos.len()) { let w = p.infos[j].word; if w & 0xFFC0_0000 == 0x9100_0000 && ((w >> 5) & 31) as u8 == r { let t = v + ((w >> 10) & 0xFFF) as u64; if p.intext(t) && p.info(t).ok && !anchors.contains(&a) && seeds.insert(t) { n_code_taken += 1 } } if (p.infos[j].defs >> r) & 1 == 1 { break } } }
    }
    let in_abs_table = |loc: u64| p.tables.values().any(|t| t.absolute && loc >= t.tbl && loc < t.tbl + 8 * t.targets.len() as u64);
    for &(wher, add) in &data_taken { if !in_abs_table(wher) && !label_targets.contains(&add) && seeds.insert(add) { n_data_taken += 1 } }
    if p.elf.etype == 3 || p.elf.has_dynamic { for &v in &p.elf.dynfuncs { if p.intext(v) && p.info(v).ok { seeds.insert(v); } } }
    for &v in &p.elf.irel { if p.intext(v) && p.info(v).ok { seeds.insert(v); } }
    if opts.syms { for &v in &p.elf.funcsyms { if p.intext(v) && p.info(v).ok { seeds.insert(v); } } }
    // PLT stubs: adrp x16 ; ldr x17,[x16,#off] ; add x16,x16,#off ; br x17
    const NORET_NAMES: &[&str] = &["abort", "exit", "_exit", "_Exit", "__stack_chk_fail", "__assert_fail", "longjmp", "siglongjmp", "_longjmp", "err", "errx", "verr", "verrx", "pthread_exit", "__cxa_throw", "__cxa_rethrow", "_Unwind_Resume", "_ZSt9terminatev", "__fortify_fail", "__chk_fail", "quick_exit", "__libc_fatal", "__cxa_bad_cast", "__cxa_bad_typeid", "_ZSt17__throw_bad_allocv", "_ZSt20__throw_length_errorPKc", "_ZSt20__throw_out_of_rangePKc", "__cxa_pure_virtual", "__assert", "__stack_chk_fail_local"];
    let mut noret_seed: HashSet<u64> = HashSet::new(); let mut plt: HashSet<u64> = HashSet::new();
    let mut setjmp_fns: HashSet<u64> = p.elf.setjmp_syms.iter().copied().collect();
    for k in 0..p.infos.len().saturating_sub(3) {
        let w0 = p.infos[k].word; let w1 = p.infos[k + 1].word; let w2 = p.infos[k + 2].word; let w3 = p.infos[k + 3].word;
        if w0 & 0x9F00_001F == 0x9000_0010 && w1 & 0xFFC0_03FF == 0xF940_0211 && w2 & 0xFFC0_03FF == 0x9100_0210 && w3 == 0xD61F_0220 {
            let a = lo + 4 * k as u64; plt.insert(a);
            if let Some((_, page)) = p.infos[k].konst { let got = page + (((w1 >> 10) & 0xFFF) as u64) * 8; if let Some(nm) = p.elf.jmpslots.get(&got) { if NORET_NAMES.contains(&nm.as_str()) { noret_seed.insert(a); } if matches!(nm.as_str(), "setjmp" | "_setjmp" | "__setjmp" | "sigsetjmp" | "__sigsetjmp") { setjmp_fns.insert(a); } } }
        }
    }
    stats.plt_stubs = plt.len() as u32;
    let mut true_entries: HashSet<u64> = seeds.iter().copied().collect(); true_entries.extend(calls.iter().copied());
    // return sites of setjmp become entry points so a longjmp can re-enter there
    for k in 0..p.infos.len() { if let Ctl::Call(t) = p.infos[k].ctl { if p.infos[k].ok && setjmp_fns.contains(&t) { let r = lo + 4 * k as u64 + 4; if p.intext(r) { p.setjmp_sites.insert(r); seeds.insert(r); } } } }
    let mut fde_unreferenced = 0;
    if use_fde { for f in &p.elf.fdes { if p.intext(f.0) && p.info(f.0).ok { if !true_entries.contains(&f.0) { fde_unreferenced += 1 } seeds.insert(f.0); } } }
    p.true_entries = true_entries;
    let (funcs, noret) = discover(&p, &seeds, &noret_seed, &mut stats);
    let _ = &noret;
    let t_analysis = t0.elapsed();
    stats.funcs = funcs.len() as u32;
    let fbase = 5u32;
    let fidx: HashMap<u64, u32> = funcs.iter().enumerate().map(|(k, f)| (f.entry, fbase + k as u32)).collect();
    if let Ok(mp) = std::env::var("TIRU_MAP") { let mut o = String::new(); for (k, f) in funcs.iter().enumerate() { o.push_str(&format!("{} {:x} {}\n", fbase as usize + k, f.entry, f.blocks.len())) } std::fs::write(mp, o).unwrap(); }
    // indirect-branch census over discovered functions
    let mut br_plt = 0; let mut br_total = 0; let mut br_table = 0; let mut br_tail = 0; let mut tbl_bounded = 0; let mut tbl_hoisted = 0; let mut tbl_abs = 0; let mut fn_with_table = 0; let mut fn_with_blr = 0; let mut blr_total = 0;
    let mut br_tablelike_unres = 0;
    let unres: HashSet<u64> = p.unresolved_tablelike.iter().copied().collect();
    for f in &funcs {
        let mut has_t = false; let mut has_br = false; let mut has_blr = false;
        for b in &f.blocks {
            stats.blocks += 1;
            let mut a = b.start; while a < b.end { if matches!(p.info(a).ctl, Ctl::CallReg(_)) && p.info(a).ok { blr_total += 1; has_blr = true } a += 4 }
            match &b.term { Term::Table { .. } => { br_total += 1; br_table += 1; has_t = true; has_br = true; let t = &p.tables[&(b.end - 4)]; if t.bounded { tbl_bounded += 1 } if t.hoisted { tbl_hoisted += 1 } if t.absolute { tbl_abs += 1 } }
                Term::IndTail(_) => { br_total += 1; if plt.contains(&f.entry) { br_plt += 1 } else { br_tail += 1; if std::env::var("TIRU_BR").is_ok() { eprintln!("BRU {:x}", b.end - 4) } } has_br = !plt.contains(&f.entry); if unres.contains(&(b.end - 4)) { br_tablelike_unres += 1 } } _ => {} }
        }
        if has_t { fn_with_table += 1 } if has_br { stats.funcs_with_br += 1 } if has_blr { fn_with_blr += 1 }
        stats.max_blocks = stats.max_blocks.max(f.blocks.len() as u32);
    }
    // emit
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    let pref = &p; let fref = &funcs; let fidxr = &fidx; let optr = &opts;
    let (bodies2, mut stats, fmarks) = std::thread::scope(|sc| {
        std::thread::Builder::new().stack_size(1 << 30).spawn_scoped(sc, move || {
            let mut bodies = Vec::new(); let mut stats = stats; let mut fmarks = Vec::new();
            for f in fref { let mut m = Vec::new(); let b = emit_function(pref, f, fidxr, optr, &mut stats, &mut m); stats.code_bytes += b.len() as u64; bodies.push(b); fmarks.push(m) }
            (bodies, stats, fmarks)
        }).unwrap().join().unwrap()
    });
    bodies.extend(bodies2);
    let t_emit = t0.elapsed();
    let mut module: Vec<u8> = b"\0asm\x01\0\0\0".to_vec();
    if !opts.stats_only {
        let ntab = ((hi - lo) / 4) as u64;
        let mut e = Em::new();
        // types
        e.u(4);
        e.op(0x60); e.u(0); e.u(0);
        e.op(0x60); e.u(7); for _ in 0..7 { e.op(I64) } e.u(1); e.op(I64);
        e.op(0x60); e.u(1); e.op(I64); e.u(0);
        e.op(0x60); e.u(2); e.op(I64); e.op(I64); e.u(1); e.op(I64);
        section(&mut module, 1, &e.c);
        let mut e = Em::new(); e.u(2); name(&mut e, "env"); name(&mut e, "sys"); e.op(0); e.u(1); name(&mut e, "env"); name(&mut e, "trap"); e.op(0); e.u(2);
        section(&mut module, 2, &e.c);
        let mut e = Em::new(); e.u(3 + funcs.len() as u64); e.u(3); e.u(3); e.u(0); for _ in 0..funcs.len() { e.u(0) }
        section(&mut module, 3, &e.c);
        let mut e = Em::new(); e.u(1); e.op(0x70); e.op(0); e.u(ntab);
        section(&mut module, 4, &e.c);
        let mut e = Em::new(); e.u(1); e.op(1); e.u(4096); e.u(65536);
        section(&mut module, 5, &e.c);
        let mut e = Em::new(); e.u(NGLOBAL as u64 + 1);
        for g in 0..NGLOBAL as usize { let t = if g < NREG { regtype(g) } else { I64 }; e.op(t); e.op(1);
            match t { I32 => e.i32c(0), F64 => { e.op(0x44); e.ops(&0f64.to_le_bytes()) } _ => e.i64c(0) } e.op(0x0B); }
        e.op(I64); e.op(1); e.i64c(0); e.op(0x0B); section(&mut module, 6, &e.c); // extra global: guest call counter (--count-calls)
        let mut e = Em::new(); e.u(4 + NGLOBAL as u64);
        name(&mut e, "mem"); e.op(2); e.u(0); name(&mut e, "tbl"); e.op(1); e.u(0); name(&mut e, "run"); e.op(0); e.u(4);
        for g in 0..NGLOBAL { name(&mut e, &format!("g{}", g)); e.op(3); e.u(g as u64) }
        name(&mut e, "calls"); e.op(3); e.u(NGLOBAL as u64);
        section(&mut module, 7, &e.c);
        let mut e = Em::new(); e.u(funcs.len() as u64);
        for (k, f) in funcs.iter().enumerate() { e.op(0); e.i32c(((f.entry - lo) / 4) as i32); e.op(0x0B); e.u(1); e.u(fbase as u64 + k as u64) }
        section(&mut module, 9, &e.c);
        // code
        let mut e = Em::new(); e.u(3 + funcs.len() as u64);
        for b in [helper_umulh(false), helper_umulh(true)] { e.u(b.len() as u64); e.ops(&b) }
        let mut r = Em::new(); r.u(0);
        r.regmem = opts.regmem; r.op(0x03); r.op(0x40); r.sget(G_PC); r.i64c(lo as i64); r.op(0x7D); r.i64c(2); r.op(0x88); r.op(0xA7); r.op(0x11); r.u(0); r.u(0); r.op(0x0C); r.u(0); r.op(0x0B); r.op(0x0B);
        e.u(r.c.len() as u64); e.ops(&r.c);
        let mut body_at: Vec<usize> = Vec::new(); // offset of each guest function body inside the code section payload
        for b in &bodies { e.u(b.len() as u64); body_at.push(e.c.len()); e.ops(b) }
        let mut sz = Em::new(); sz.u(e.c.len() as u64);
        let payload0 = module.len() + 1 + sz.c.len(); // module-absolute offset of the code section payload
        section(&mut module, 10, &e.c);
        let fname = |f: &Func| p.elf.symnames.get(&f.entry).cloned().unwrap_or_else(|| format!("sub_{:x}", f.entry));
        if names {
            // standard "name" custom section, subsection 1 (function names): devtools and stack traces show guest symbols
            let mut sub = Em::new(); sub.u(3 + funcs.len() as u64);
            for (i, n) in [(2u64, "umulh"), (3, "smulh"), (4, "run")] { sub.u(i); name(&mut sub, n) }
            for (k, f) in funcs.iter().enumerate() { sub.u(fbase as u64 + k as u64); name(&mut sub, &fname(f)) }
            let mut body = Em::new(); name(&mut body, "name"); body.op(1); body.u(sub.c.len() as u64); body.ops(&sub.c);
            section(&mut module, 0, &body.c);
        }
        if let Some(mp) = &mapp {
            // JSON address map. Per function: wasm index, guest entry, symbol, module-absolute body start/end,
            // and pairs [guest pc - entry, wasm offset - body start] in emission order.
            let mut o = String::from("{\"version\":1,\"text_lo\":"); o.push_str(&format!("{},\"text_hi\":{},\"funcs\":[\n", lo, hi));
            for (k, f) in funcs.iter().enumerate() {
                let start = payload0 + body_at[k]; let end = start + bodies[k].len();
                o.push_str(&format!("{{\"idx\":{},\"entry\":{},\"name\":\"{}\",\"start\":{},\"end\":{},\"blocks\":{},\"pairs\":[", fbase as usize + k, f.entry, fname(f).replace('"', ""), start, end, f.blocks.len()));
                let mut first = true;
                for &(a, off) in &fmarks[k] { if !first { o.push(',') } first = false; o.push_str(&format!("{},{}", a as i64 - f.entry as i64, off)) }
                o.push_str(if k + 1 < funcs.len() { "]},\n" } else { "]}\n" });
            }
            o.push_str("]}\n");
            std::fs::write(mp, o).expect("write map");
        }
        if let Some(o) = &outp { std::fs::write(o, &module).expect("write"); }
    }
    let t_total = t0.elapsed();
    stats.bad_insns = bad_words.values().sum();
    stats.bad_words = bad_words;
    // unsupported instructions that are actually reachable in discovered functions
    let mut reach_bad: BTreeMap<u32, u32> = BTreeMap::new();
    let mut reach_insns = 0u64;
    for f in &funcs { for b in &f.blocks { let mut a = b.start; while a < b.end { reach_insns += 1; let i = p.info(a); if !i.ok { *reach_bad.entry(i.word).or_insert(0) += 1 } a += 4 } } }
    let brk = p.elf.segs.iter().map(|s| s.vaddr + s.memsz).max().unwrap();
    println!("{{");
    println!("  \"regmem\": {}, \"file\": \"{}\", \"etype\": {}, \"text_lo\": {}, \"text_hi\": {}, \"entry\": {}, \"brk\": {}, \"phoff\": {}, \"phnum\": {}, \"phent\": {},", opts.regmem, args[1], p.elf.etype, lo, hi, p.elf.entry, brk, p.elf.phoff, p.elf.phnum, p.elf.phent);
    println!("  \"text_words\": {}, \"undecodable_words_linear\": {}, \"reachable_insns\": {}, \"reachable_unsupported\": {}, \"reachable_unsupported_distinct\": {},", total_words, stats.bad_insns, reach_insns, reach_bad.values().sum::<u32>(), reach_bad.len());
    println!("  \"funcs\": {}, \"blocks\": {}, \"max_blocks_in_func\": {}, \"discovery_rounds\": {}, \"seeds_code_taken\": {}, \"seeds_data_taken\": {}, \"direct_call_targets\": {},", stats.funcs, stats.blocks, stats.max_blocks, stats.discovery_rounds, n_code_taken, n_data_taken, calls.len());
    println!("  \"br_total\": {}, \"br_jump_table\": {}, \"tables_labelset\": {}, \"fdes\": {}, \"fde_unreferenced\": {}, \"halt_after_calls\": {}, \"br_plt\": {}, \"noreturn_funcs\": {}, \"br_tail_or_unknown\": {}, \"br_tablelike_unresolved\": {}, \"tables_bounded\": {}, \"tables_hoisted_base\": {}, \"tables_absolute\": {}, \"funcs_with_br\": {}, \"funcs_with_table\": {}, \"blr_total\": {}, \"funcs_with_blr\": {},", br_total, br_table, n_labelset, p.elf.fdes.len(), fde_unreferenced, p.halt_after.len(), br_plt, stats.noreturn_funcs, br_tail, br_tablelike_unres, tbl_bounded, tbl_hoisted, tbl_abs, stats.funcs_with_br, fn_with_table, blr_total, fn_with_blr);
    println!("  \"irreducible_funcs\": {}, \"irreducible_repaired\": {}, \"irr_dispatch_blocks\": {}, \"dispatch_funcs\": {}, \"calls\": {}, \"callregs\": {}, \"flush_regs\": {}, \"reload_regs\": {}, \"temp_livein_funcs\": {}, \"temp_livein_true_entries\": {}, \"plt_stubs\": {}, \"noret_rounds\": {}, \"shared_table_funcs\": {},", stats.irreducible + stats.irr_fixed, stats.irr_fixed, stats.irr_dispatch_blocks, stats.dispatch_funcs, stats.calls, stats.callregs, stats.flush_regs, stats.reload_regs, stats.temp_livein_funcs, stats.temp_livein_true, stats.plt_stubs, stats.noret_rounds, stats.shared_tables);
    println!("  \"wasm_bytes\": {}, \"code_bytes\": {}, \"text_bytes\": {}, \"ms_analysis\": {:.1}, \"ms_emit\": {:.1}, \"ms_total\": {:.1}", module.len(), stats.code_bytes, hi - lo, t_analysis.as_secs_f64() * 1e3, (t_emit - t_analysis).as_secs_f64() * 1e3, t_total.as_secs_f64() * 1e3);
    println!("}}");
    if std::env::var("TIRU_BAD").is_ok() {
        let mut v: Vec<(u32, u32)> = reach_bad.into_iter().collect(); v.sort_by(|a, b| b.1.cmp(&a.1));
        for (w, c) in v.iter().take(400) { eprintln!("BAD {:08x} x{}", w, c) }
    }
}

// round 6: instruction words to instrument with a coverage probe (TIRU_COV names a file of hex words, one per line)
fn cov_words() -> &'static HashSet<u32> {
    static S: std::sync::OnceLock<HashSet<u32>> = std::sync::OnceLock::new();
    S.get_or_init(|| match std::env::var("TIRU_COV") {
        Ok(p) => std::fs::read_to_string(p).unwrap_or_default().split_whitespace().filter_map(|w| u32::from_str_radix(w, 16).ok()).collect(),
        Err(_) => HashSet::new(),
    })
}

// may code at t read the condition flags before writing them? Follows direct jumps and both ways of conditional
// branches (a split point is often followed by a cbz/tbz before the flag use); an indirect jump is assumed to read
// them, a call or return kills them (the ABI does not preserve NZCV across calls)
fn flags_live_at(p: &Prog, t: u64) -> bool {
    let mut work = vec![t]; let mut seen: HashSet<u64> = HashSet::new();
    while let Some(mut a) = work.pop() {
        loop {
            if seen.len() > 1024 { return true }
            if !p.intext(a) || !seen.insert(a) { break }
            let i = p.info(a);
            if !i.ok { break }
            if i.uses & FLAGS != 0 { return true }
            if i.defs & FLAGS != 0 { break }
            match i.ctl {
                Ctl::Next | Ctl::Svc => a += 4,
                Ctl::Jump(x) => { work.push(x); break }
                Ctl::Cond(x) => { work.push(x); a += 4 }
                Ctl::JumpReg(_) => return true,
                Ctl::Call(_) | Ctl::CallReg(_) | Ctl::Ret(_) | Ctl::Trap => break,
            }
        }
    }
    false
}

#[cfg(test)]
mod tests;
