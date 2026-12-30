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
struct Elf { d: Vec<u8>, segs: Vec<Seg>, entry: u64, etype: u16, relative: Vec<(u64, u64)>, funcsyms: Vec<u64>, dynfuncs: Vec<u64>, jmpslots: HashMap<u64, String>, xsecs: Vec<(u64, u64)>, fdes: Vec<(u64, u64)>, relmap: HashMap<u64, u64>, setjmp_syms: Vec<u64>, symnames: HashMap<u64, String>, phoff: u64, phnum: u16, phent: u16, has_dynamic: bool, interp: bool, irel: Vec<u64> }
fn r16(d: &[u8], o: usize) -> u16 { u16::from_le_bytes(d[o..o + 2].try_into().unwrap()) }
fn r32(d: &[u8], o: usize) -> u32 { u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) }
fn r64(d: &[u8], o: usize) -> u64 { u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) }
impl Elf {
    fn parse(d: Vec<u8>) -> Result<Elf, String> {
        if d.len() < 64 || &d[0..4] != b"\x7fELF" || d[4] != 2 || r16(&d, 18) != 183 { return Err("not an aarch64 ELF64".into()) }
        let etype = r16(&d, 16); let entry = r64(&d, 24); let phoff = r64(&d, 32); let shoff = r64(&d, 40) as usize;
        let phent = r16(&d, 54); let phnum = r16(&d, 56); let shent = r16(&d, 58) as usize; let shnum = r16(&d, 60) as usize;
        let mut segs = Vec::new(); let mut dynamic = None; let mut ehhdr = None; let mut interp = false;
        for k in 0..phnum as usize {
            let o = phoff as usize + k * phent as usize;
            let ty = r32(&d, o);
            if ty == 1 { segs.push(Seg { flags: r32(&d, o + 4), off: r64(&d, o + 8), vaddr: r64(&d, o + 16), filesz: r64(&d, o + 32), memsz: r64(&d, o + 40) }) }
            if ty == 2 { dynamic = Some((r64(&d, o + 16), r64(&d, o + 40))) }
            if ty == 0x6474_e550 { ehhdr = Some(r64(&d, o + 16)) }
            if ty == 3 { interp = true }
        }
        let mut e = Elf { d, segs, entry, etype, relative: Vec::new(), funcsyms: Vec::new(), dynfuncs: Vec::new(), jmpslots: HashMap::new(), xsecs: Vec::new(), fdes: Vec::new(), relmap: HashMap::new(), setjmp_syms: Vec::new(), symnames: HashMap::new(), phoff, phnum, phent, has_dynamic: dynamic.is_some(), interp, irel: Vec::new() };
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
        let raw = match enc & 0x0F { 0x1 => self.uleb(a), 0x9 => { let mut v = 0i64; let mut sh = 0; loop { let b = self.u8at(*a).unwrap_or(0); *a += 1; v |= ((b & 0x7F) as i64) << sh; sh += 7; if b & 0x80 == 0 { if sh < 64 && b & 0x40 != 0 { v |= -1i64 << sh } break } if sh > 63 { break } } v as u64 }
            0x0 | 0x4 | 0xC => { *a += 8; self.u64at(at)? } 0x3 => { *a += 4; self.u32at(at)? } 0xB => { *a += 4; self.u32at(at)? as u32 as i32 as i64 as u64 } 0x2 => { *a += 2; self.u16at(at)? } 0xA => { *a += 2; self.u16at(at)? as u16 as i16 as i64 as u64 } _ => return None };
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
    /// C++ landing pads: walk .eh_frame, and for every FDE with an LSDA (augmentation 'L') read its call-site table.
    /// An unwinder enters a landing pad with an indirect branch, so each one must be an entry point.
    fn landing_pads(&self) -> Vec<(u64, u64, u64)> {
        let Some((start, end)) = self.eh_frame_range() else { return Vec::new() };
        let mut out = Vec::new(); let mut cies: HashMap<u64, (u8, Option<u8>)> = HashMap::new();
        let mut a = start;
        while a + 8 <= end {
            let Some(len) = self.u32at(a) else { break };
            if len == 0 || len == 0xFFFF_FFFF { break }
            let idpos = a + 4; let next = idpos + len; let id = self.u32at(idpos).unwrap_or(0);
            if id == 0 {
                let mut q = idpos + 4; let ver = self.u8at(q).unwrap_or(1); q += 1;
                let mut aug = String::new(); while let Some(c) = self.u8at(q) { q += 1; if c == 0 { break } aug.push(c as u8 as char) }
                self.uleb(&mut q); self.uleb(&mut q); if ver == 1 { q += 1 } else { self.uleb(&mut q); }
                let (mut renc, mut lenc) = (0u8, None);
                if aug.starts_with('z') {
                    self.uleb(&mut q);
                    for ch in aug.chars().skip(1) { match ch { 'R' => { renc = self.u8at(q).unwrap_or(0) as u8; q += 1 } 'L' => { lenc = Some(self.u8at(q).unwrap_or(0) as u8); q += 1 } 'P' => { let pe = self.u8at(q).unwrap_or(0) as u8; q += 1; let _ = self.enc_ptr(&mut q, pe & 0x7F, false); } _ => {} } }
                }
                cies.insert(a, (renc, lenc));
            } else if let Some(&(renc, Some(lenc))) = cies.get(&(idpos - id)) {
                let mut q = idpos + 4;
                if let (Some(begin), Some(_)) = (self.enc_ptr(&mut q, renc, true), self.enc_ptr(&mut q, renc & 0x0F, false)) {
                    self.uleb(&mut q);
                    if let Some(lsda) = self.enc_ptr(&mut q, lenc & 0x7F, true).filter(|&l| l != 0) { self.lsda_pads(lsda, begin, &mut out) }
                }
            }
            a = next;
        }
        out
    }
    fn lsda_pads(&self, lsda: u64, func: u64, out: &mut Vec<(u64, u64, u64)>) {
        let mut q = lsda;
        let lpenc = self.u8at(q).unwrap_or(0xFF) as u8; q += 1;
        let lpstart = if lpenc != 0xFF { self.enc_ptr(&mut q, lpenc, true).unwrap_or(func) } else { func };
        let tenc = self.u8at(q).unwrap_or(0xFF) as u8; q += 1; if tenc != 0xFF { self.uleb(&mut q); }
        let csenc = self.u8at(q).unwrap_or(0xFF) as u8; q += 1; let cslen = self.uleb(&mut q); let csend = q + cslen;
        while q < csend {
            let (Some(start), Some(len), Some(lp)) = (self.enc_ptr(&mut q, csenc, false), self.enc_ptr(&mut q, csenc, false), self.enc_ptr(&mut q, csenc, false)) else { break };
            self.uleb(&mut q);
            if lp != 0 { let at = func.saturating_add(start); out.push((at, at.saturating_add(len), lpstart.wrapping_add(lp))) }
        }
    }
    /// .eh_frame from its section header, or through .eh_frame_hdr's eh_frame_ptr (end: the segment's end)
    fn eh_frame_range(&self) -> Option<(u64, u64)> {
        let (shoff, shnum, shent) = (r64(&self.d, 40) as usize, r16(&self.d, 60) as usize, r16(&self.d, 58) as usize);
        if shoff != 0 && shoff + shnum * shent <= self.d.len() {
            let shstr = r16(&self.d, 62) as usize;
            let stro = if shstr < shnum { r64(&self.d, shoff + shstr * shent + 24) as usize } else { 0 };
            for k in 0..shnum {
                let o = shoff + k * shent;
                let mut q = stro + r32(&self.d, o) as usize; let mut nm = String::new(); while q < self.d.len() && self.d[q] != 0 { nm.push(self.d[q] as char); q += 1 }
                if nm == ".eh_frame" { let a = r64(&self.d, o + 16); return Some((a, a + r64(&self.d, o + 32))) }
            }
        }
        None
    }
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

struct Table { labelset: bool, targets: Vec<u64>, tbl: u64, esize: u8, absolute: bool, bounded: bool, hoisted: bool, anchor_insn: u64, index: Option<(u8, u8, u64)> }

struct Prog {
    elf: Elf,
    lo: u64, hi: u64,
    infos: Vec<Info>,
    tables: HashMap<u64, Table>,
    unresolved_tablelike: Vec<u64>,
    true_entries: HashSet<u64>,
    flags: FlagFlow,
    halt_after: HashSet<u64>,
    pads: HashMap<u64, u64>, continuations: HashSet<u64>,
}
impl Prog {
    fn intext(&self, a: u64) -> bool { a >= self.lo && a < self.hi && a & 3 == 0 && (self.elf.xsecs.is_empty() || self.elf.xsecs.iter().any(|r| a >= r.0 && a < r.1)) }
    fn info(&self, a: u64) -> &Info { &self.infos[((a - self.lo) / 4) as usize] }
}

#[derive(Clone, Copy)]
// `ix`: the table load's index register, its extension (see Table::index) and the load's position
enum Sym { Unk, Const(u64, u64), /// a code address loaded from one fixed slot of a read-only table
    Slot { addr: u64, hoisted: bool }, Load { tbl: u64, esize: u8, signed: bool, hoisted: bool, ix: Option<(u8, u8, usize)> }, Target { anchor: u64, tbl: u64, esize: u8, signed: bool, shift: u8, hoisted: bool, anchor_insn: u64, ix: Option<(u8, u8, usize)> } }

/// the constant `reg` holds when control reaches `from`, if every path into it (fall-through and direct branches,
/// followed backwards) defines it as the same constant. A join point can merge different values: clang tail-merges
/// the identical dispatch code of two computed gotos (`ldr x8, [x9, x8, lsl #3]; br x8` reached with x9 = either
/// label table). None also when only paths from a function entry reach `from`, or the search gets too long.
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
    // a path that reaches the function's entry without a definition: the register holds the caller's value there,
    // which no correct program uses as a table base, so such paths only count when no path has a value (GCC hoists
    // the adrp/add of a jump-table base into the block before a loop that some other path from the entry bypasses)
    let mut entry = false;
    let mut work = vec![(from, reg, 0u64)]; let mut seen: HashSet<(u64, usize, u64)> = HashSet::new(); let mut budget = 16384;
    while let Some((pos, reg, add)) = work.pop() {
        if !seen.insert((pos, reg, add)) { continue }
        if pos <= p.lo || calls.contains(&pos) { entry = true; continue }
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
    match val { Some(v) => Cv::Val(v), None if entry => Cv::Conflict, None => Cv::NoInfo }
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
                // adrp and its add scheduled apart: look further back for the page (adrp only)
                if let Some(pa) = nearest_adrp(p, a, reg, calls) { return Some(pa + ((w >> 10) & 0xFFF) as u64) }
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

// a constant spilled to a stack slot: the nearest `str xS, [sp, #off]` before `from`, and xS's constant there
// (GCC keeps jump-table bases in the frame across a switch inside a loop)
fn slot_const(p: &Prog, from: u64, off: u32, calls: &HashSet<u64>, preds: &HashMap<u64, Vec<u64>>) -> Option<u64> {
    let mut a = from;
    for _ in 0..512 {
        if a <= p.lo || calls.contains(&a) { return None }
        a -= 4;
        let inf = p.info(a);
        if !inf.ok || (inf.defs >> 31) & 1 == 1 { return None }
        // a branch ends the straight-line search: then every store to the slot in the function decides
        if matches!(inf.ctl, Ctl::Jump(_) | Ctl::JumpReg(_) | Ctl::Ret(_) | Ctl::Trap) { return fn_slot_const(p, from, off, calls, preds) }
        let w = inf.word;
        if w & 0xFFC0_03E0 == 0xF900_03E0 && (w >> 10) & 0xFFF == off { let r = (w & 31) as usize; return if r == 31 { None } else { nearest_const_def(p, a, r, calls, preds) } }
    }
    None
}

/// the constant in stack slot [sp + 8*off] if every 64-bit store to it in the function (FDE) around `from` stores
/// that same constant (GCC spills a jump-table base once, before a loop, and reloads it in the loop far away). None if
/// the function adjusts sp by a register (alloca: offsets would not name one slot) or stores anything else there.
fn fn_slot_const(p: &Prog, from: u64, off: u32, calls: &HashSet<u64>, preds: &HashMap<u64, Vec<u64>>) -> Option<u64> {
    let (fs, fe) = p.elf.fde_of(from)?;
    let (k0, k1) = (((fs.max(p.lo) - p.lo) / 4) as usize, ((fe.min(p.hi) - p.lo) / 4) as usize);
    let byte = off as u64 * 8; let mut val: Option<u64> = None;
    for k in k0..k1.min(p.infos.len()) {
        let inf = &p.infos[k]; let w = inf.word;
        if !inf.ok { continue }
        if w & 0xFFE0_03FF == 0xCB20_03FF { return None } // sub sp, sp, xN (extended register)
        if (w >> 5) & 31 != 31 { continue }
        let r = match w & 0xFFC0_0000 {
            0xF900_0000 if ((w >> 10) & 0xFFF) as u64 * 8 == byte => (w & 31) as usize,
            0xA900_0000 | 0xA980_0000 | 0xA880_0000 => {
                let pi = ((((w >> 15) & 0x7F) as i64) << 57 >> 54) as u64;
                if w & 0xFFC0_0000 != 0xA900_0000 { if pi != 0 && (pi == byte || pi.wrapping_add(8) == byte) { return None } continue }
                if pi == byte { (w & 31) as usize } else if pi.wrapping_add(8) == byte { ((w >> 10) & 31) as usize } else { continue }
            }
            _ => continue,
        };
        if r == 31 { return None }
        let v = nearest_const_def(p, p.lo + 4 * k as u64, r, calls, preds)?;
        if val.is_some_and(|x| x != v) { return None }
        val = Some(v);
    }
    val
}

/// window_state's result: register values, table bound, stack-slot origins, and (table index register, window start)
type Window = ([Sym; 32], Option<u64>, [Option<u64>; 32], Option<(usize, usize)>);
/// symbolic register state right before instruction `idx`, from a straight-line window above it: register values
/// (constants, table loads, table targets), the bound from a preceding `cmp #imm; b.hi/b.hs/b.ls/b.lo`, and for a
/// register reloaded from a stack slot the window did not write, that slot's offset from sp
fn window_state(p: &Prog, idx: usize, calls: &HashSet<u64>, preds: &HashMap<u64, Vec<u64>>, max: usize) -> Window {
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
    // the table load's index register, if it still holds its value from the window start, and that start (for pred_bound)
    let mut idx_reg: Option<usize> = None;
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
        // the compared registers before this instruction: a table load may overwrite its own index (`ldrh w1, [x23, w1, uxtw #1]`)
        let bound_reg_in = bound_reg;
        if let Some(m) = bound_reg {
            // `mov wd, ws` / `mov xd, xs` of a compared register adds a copy; any other definition removes the register
            let cp = (w & 0x7FE0_FFE0 == 0x2A00_03E0) && (m >> ((w >> 16) & 31)) & 1 == 1;
            let m = if cp { m | (1 << (w & 31)) } else { m & !(inf.defs as u32) };
            bound_reg = if m == 0 { None } else { Some(m) };
        }
        if w & 0x7F80_001F == 0x7100_001F { last_cmp = Some((k, ((w >> 10) & 0xFFF) as u64, rn)); continue }
        if w & 0xFF00_0010 == 0x5400_0000 {
            if let Some((ck, imm, cr)) = last_cmp { if k - ck <= 4 {
                // b.hi/b.hs skip the table code when out of range; b.ls/b.lo jump forward to it when in range
                let fwd = matches!(inf.ctl, Ctl::Cond(t) if t > a && t <= p.lo + 4 * idx as u64);
                match w & 15 { 8 => { bound = Some(imm + 1); bound_reg = Some(1 << cr) } 2 => { bound = Some(imm); bound_reg = Some(1 << cr) }
                    9 if fwd => { bound = Some(imm + 1); bound_reg = Some(1 << cr) } 3 if fwd => { bound = Some(imm); bound_reg = Some(1 << cr) } _ => {} }
            } }
            continue
        }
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
                0xF940_0000 => { if rd != 31 { st[rd] = slots.get(&u).copied().unwrap_or(Sym::Unk); if !slots.contains_key(&u) {
                    origin[rd] = Some(u);
                    // a constant spilled before the window (GCC keeps jump-table bases in the frame across a switch in a loop)
                    if let Some(c) = slot_const(p, a, (w >> 10) & 0xFFF, calls, preds) { st[rd] = Sym::Const(c, 0) }
                } } continue } // ldr xt, [sp, #u]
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
            // A range check may branch over a non-returning error call. The apparent
            // fallthrough can obscure a constant on the guarded edge. Use that edge
            // only for discovering relative targets, never for index dispatch.
            let mut candidate = None;
            if base.is_none() && size < 3 && scaled_ok && k == s && rn != 31 && rm != 31 {
                if let Some([b]) = preds.get(&a).map(Vec::as_slice) {
                    let j = ((b - p.lo) / 4) as usize;
                    let br = p.infos[j].word;
                    if j > 0 && br & 0xFF00_0010 == 0x5400_0000 && matches!(br & 15, 3 | 9) {
                        let cmp = p.infos[j - 1].word;
                        if cmp & 0x7FC0_03FF == 0x7100_001F | ((rm as u32) << 5) {
                            let n = ((cmp >> 10) & 4095) as u64 + u64::from(br & 15 == 9);
                            candidate = linear_const_def(p, *b, rn, calls)
                                .filter(|&c| n > 0 && p.elf.readonly(c, n << size));
                            if candidate.is_some() { bound = Some(n); certain = true }
                        }
                    }
                }
            }
            // the first table load decides (later redefinitions of the compared register do not matter)
            if let Some(m) = bound_reg_in { certain = (m >> rm) & 1 == 1 }
            bound_reg = None;
            // index extension: uxtw -> 0 (u32), sxtw -> 1 (i32), lsl/uxtx -> 2 (u64), sxtx -> 3 (i64)
            let ix = match (w >> 13) & 7 { 2 => Some(0u8), 6 => Some(1), 3 => Some(2), 7 => Some(3), _ => None }.filter(|_| rm != 31).map(|x| (rm as u8, x, k));
            let ix = ix.filter(|_| candidate.is_none());
            st[rd] = match base.or(candidate) { Some(c) if scaled_ok && (opc == 1 || opc == 2) => Sym::Load { tbl: c, esize: 1 << size, signed: opc == 2, hoisted, ix }, _ => Sym::Unk };
            if matches!(st[rd], Sym::Load { .. }) { idx_reg = (!(s..k).any(|j| (p.infos[j].defs >> rm) & 1 == 1)).then_some(rm) }
            continue;
        }
        if (w & 0xFF20_0000 == 0x8B00_0000 || w & 0xFFE0_0000 == 0x8B20_0000) && rd != 31 {
            let ext = w & 0x0020_0000 != 0;
            let (shift, sign_override) = if ext { let opt = (w >> 13) & 7; (((w >> 10) & 7) as u8, if opt == 3 || opt == 7 { None } else { Some(opt >= 4) }) } else { if (w >> 22) & 3 != 0 { st[rd] = Sym::Unk; continue } (((w >> 10) & 63) as u8, None) };
            let anchor_of = |p: &Prog, r: usize, st: &[Sym; 32]| -> Option<(u64, u64)> { match st[r] { Sym::Const(c, ai) => Some((c, ai)), _ => ncd(p, p.lo + 4 * s as u64, r, calls).filter(|_| !(s..k).any(|j| (p.infos[j].defs >> r) & 1 == 1)).map(|c| (c, 0)) } };
            st[rd] = match (st[rn], st[rm]) {
                (_, Sym::Load { tbl, esize, signed, hoisted, ix }) => match anchor_of(p, rn, &st) { Some((c, ai)) => Sym::Target { anchor: c, tbl, esize, signed: sign_override.unwrap_or(signed), shift, hoisted, anchor_insn: ai, ix }, None => Sym::Unk },
                (Sym::Load { tbl, esize, signed, hoisted, ix }, Sym::Const(c, ai)) if shift == 0 && !ext => Sym::Target { anchor: c, tbl, esize, signed, shift: 0, hoisted, anchor_insn: ai, ix },
                _ => Sym::Unk,
            };
            continue;
        }
        let mut dm = inf.defs as u32 & 0x7FFF_FFFF;
        if matches!(inf.ctl, Ctl::Call(_) | Ctl::CallReg(_)) { dm |= 0x4007_FFFF }
        for r in 0..31 { if (dm >> r) & 1 == 1 { st[r] = Sym::Unk; origin[r] = None } }
    }
    (st, bound.map(|b| if certain { b } else { b | UNCERTAIN }), origin, idx_reg.map(|r| (r, s)))
}

/// flag on a table bound that comes from a compare of another register (a two-level dispatch `ldrb w0, [map, w1];
/// ldr x1, [labels, x0, lsl #3]`, or an unrelated compare): read_table then reads up to the larger of the bound and the
/// next known table, and stops at an invalid entry instead of failing
const UNCERTAIN: u64 = 1 << 63;

// Range check in a predecessor that branches to the table code (window start `s`) only when the index register
// `ir` is in range: `cmp wI, #m ; b.ls` (bound m+1), `cmp wI, #m ; b.lo` (m), or GCC's biased form
// `adds wI, wI, #m ; b.hs` (index = old + m, in range when it carried: bound m). The largest bound over all such
// branches wins; any other kind of predecessor is ignored, so this only ever replaces the 1024-entry guess.
fn pred_bound(p: &Prog, cond_to: &HashMap<u64, Vec<usize>>, s: usize, ir: usize) -> Option<u64> {
    let mut best: Option<u64> = None;
    for &b in cond_to.get(&(p.lo + 4 * s as u64))? {
        let cc = p.infos[b].word & 15;
        for j in 1..=12usize {
            if j > b { break }
            let k = b - j; let pi = &p.infos[k]; if !pi.ok || !matches!(pi.ctl, Ctl::Next) { break }
            let w = pi.word; let rn = ((w >> 5) & 31) as usize; let imm = ((w >> 10) & 0xFFF) as u64;
            let bnd = if w & 0x7FC0_001F == 0x7100_001F && rn == ir { match cc { 9 => Some(imm + 1), 3 => Some(imm), _ => None } }
                else if w & 0xFFC0_0000 == 0x3100_0000 && rn == ir && (w & 31) as usize == ir && cc == 2 { Some(imm) }
                else { None };
            if let Some(v) = bnd { best = Some(best.map_or(v, |x: u64| x.max(v))); break }
            if pi.defs & (FLAGS | (1 << ir)) != 0 { break }
        }
    }
    best
}

fn nearest_adrp(p: &Prog, from: u64, reg: usize, calls: &HashSet<u64>) -> Option<u64> {
    let mut a = from;
    for _ in 0..64 {
        if a <= p.lo || calls.contains(&a) { return None }
        a -= 4;
        let inf = p.info(a);
        if !inf.ok { return None }
        if (inf.defs >> reg) & 1 == 1 { return match inf.konst { Some((r, v)) if r as usize == reg && inf.word >> 31 == 1 => Some(v), _ => None } }
    }
    None
}

fn resolve_tables(p: &mut Prog, calls: &HashSet<u64>, labelsets: bool) {
    let n = p.infos.len();
    // conditional branches by target (GCC places the range check `cmp wI, #max ; b.ls table_code` away from the table code)
    let mut cond_to: HashMap<u64, Vec<usize>> = HashMap::new();
    for k in 0..n { if let Ctl::Cond(t) = p.infos[k].ctl { if p.infos[k].ok && p.infos[k].word & 0xFF00_0010 == 0x5400_0000 { cond_to.entry(t).or_default().push(k) } } }
    let mut found: Vec<(u64, Sym, Option<u64>)> = Vec::new();
    // direct branch sites by target: join points for the base-register search
    let mut preds: HashMap<u64, Vec<u64>> = HashMap::new();
    for (k, inf) in p.infos.iter().enumerate() { if let (true, Ctl::Jump(t) | Ctl::Cond(t)) = (inf.ok, inf.ctl) { preds.entry(t).or_default().push(p.lo + 4 * k as u64) } }
    for idx in 0..n {
        let Ctl::JumpReg(reg) = p.infos[idx].ctl else { continue };
        if !p.infos[idx].ok { continue }
        let a = p.lo + 4 * idx as u64;
        let (st, mut bound, mut origin, idx_reg) = window_state(p, idx, calls, &preds, 40);
        // no range check in the window: one in a predecessor that branches to the window start (GCC)
        if bound.is_none() { if let Some((ir, s)) = idx_reg { bound = pred_bound(p, &cond_to, s, ir) } }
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
                let (st2, b2, _, _) = window_state(p, j, calls, &preds, 400);
                // (the table load is in another block: no guest-index dispatch)
                match st2[r] { Sym::Target { anchor, tbl, esize, signed, shift, hoisted, anchor_insn, .. } => parts.push((Sym::Target { anchor, tbl, esize, signed, shift, hoisted, anchor_insn, ix: None }, b2)), Sym::Load { tbl, esize: 8, signed, hoisted, .. } => parts.push((Sym::Load { tbl, esize: 8, signed, hoisted, ix: None }, b2)), _ => all = false }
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
            Some(t) => { t.index = None; for x in r.targets { if !t.targets.contains(&x) { t.targets.push(x) } } }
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
            let targets = per_fn.entry(f).or_insert_with(|| switch_targets_in(p, f, calls, &preds, &starts)).clone();
            if !targets.is_empty() { p.tables.insert(a, Table { labelset: true, targets, tbl: 0, esize: 4, absolute: false, bounded: false, hoisted: true, anchor_insn: 0, index: None }); }
        }
    }
}

/// the targets of a jump table described by a symbolic value (None if it is not a table or does not read as one)
fn read_table(p: &Prog, s: Sym, bound: Option<u64>, starts: &BTreeSet<u64>) -> Option<Table> {
    let (tbl, esize, signed, absolute, anchor, shift, hoisted, anchor_insn, ix) = match s {
        Sym::Load { tbl, esize: 8, hoisted, ix, .. } => (tbl, 8u8, false, true, 0u64, 0u8, hoisted, 0u64, ix),
        Sym::Slot { addr, hoisted } => (addr, 8u8, false, true, 0u64, 0u8, hoisted, 0u64, None),
        Sym::Target { anchor, tbl, esize, signed, shift, hoisted, anchor_insn, ix } => (tbl, esize, signed, false, anchor, shift, hoisted, anchor_insn, ix),
        _ => return None,
    };
    // the table load's index register: dispatch saves it at the load and switches on it
    let index = ix.map(|(r, x, k)| (r, x, p.lo + 4 * k as u64));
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
    Some(Table { labelset: false, targets, tbl, esize, absolute, bounded: bound.is_some(), hoisted, anchor_insn, index })
}

/// every relative switch-table target computed (adr + table load + add) inside the function range `f`
fn switch_targets_in(p: &Prog, f: (u64, u64), calls: &HashSet<u64>, preds: &HashMap<u64, Vec<u64>>, starts: &BTreeSet<u64>) -> Vec<u64> {
    let (k0, k1) = (((f.0.max(p.lo) - p.lo) / 4) as usize, ((f.1.min(p.hi) - p.lo) / 4) as usize);
    let mut out: Vec<u64> = Vec::new();
    for k in k0..k1.min(p.infos.len()) {
        let w = p.infos[k].word; let rd = (w & 31) as usize;
        if !p.infos[k].ok || rd == 31 || !(w & 0xFF20_0000 == 0x8B00_0000 || w & 0xFFE0_0000 == 0x8B20_0000) { continue }
        let (st, b, _, _) = window_state(p, k + 1, calls, preds, 40);
        if let s @ Sym::Target { .. } = st[rd] { if let Some(t) = read_table(p, s, b, starts) { for x in t.targets { if !out.contains(&x) { out.push(x) } } } }
    }
    out
}

// ------------------------------------------------------------------ functions and CFG
#[derive(Clone, Copy, PartialEq, Debug)]
enum Edge { Blk(usize), Tail(u64), Via(usize, u32) }
#[derive(Clone, Debug)]
enum Term { Jump(Edge), Cond(Edge, Edge), Resume(Edge), Table { reg: u8, slots: BTreeMap<u64, usize>, ix: Option<Ix> }, IndTail(u8), Ret(u8), Trap, Halt, Switch(Vec<usize>), TableJump(u8, Edge) }
/// a jump table's guest index: where it is (JK: the local the table load's index register is saved to, at the
/// load, which is in the same block), its extension (0 u32, 1 i32, 2 u64, 3 i64) and the target block per index
/// (None: a target outside the function). Dispatch switches on it, so the br_table has one entry per table entry
/// instead of one per 4 bytes of the code the targets span (V8's compile time grows faster than linearly in that).
#[derive(Clone, Debug)]
struct Ix { reg: u8, ext: u8, slots: Vec<Option<usize>> }
// reg value for a shared dispatch Table that reads the function's jump-target local instead of a guest register
const JT: u8 = 255;
// a jump table spanning more instruction slots than this is dispatched by a chain of compares instead of a br_table:
// engines cap br_table at about 64k entries (V8: 65520), and such a table is sparse anyway (computed-goto labels or
// shared tables spread over a huge function)
const BR_TABLE_MAX: usize = 16384;
/// Ix::reg value: the function's saved-table-index local
const JK: u8 = 254;
#[derive(Clone)]
struct Block { start: u64, end: u64, term: Term, has_term_insn: bool, succs: Vec<usize> }
#[derive(Clone)]
struct Func { entry: u64, blocks: Vec<Block> }

fn edge_tgt(e: &Edge) -> Option<usize> { match e { Edge::Blk(k) => Some(*k), Edge::Via(d, _) => Some(*d), Edge::Tail(_) => None } }
fn recompute_succs(f: &mut Func) {
    for b in f.blocks.iter_mut() {
        let mut succs = Vec::new();
        match &b.term { Term::Jump(e) | Term::TableJump(_, e) => { if let Some(k) = edge_tgt(e) { succs.push(k) } } Term::Cond(a, c) => { if let Some(k) = edge_tgt(a) { succs.push(k) } if let Some(k) = edge_tgt(c) { succs.push(k) } }
            Term::Resume(e) => { if let Some(k) = edge_tgt(e) { succs.push(k) } }
            Term::Table { slots, .. } => { let mut seen = HashSet::new(); for s in slots.values() { if seen.insert(*s) { succs.push(*s) } } }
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
        let nb = f.blocks.len();
        for bi in 0..nb {
            if bi == d { continue }
            // A trampoline shared across the SCC boundary would itself become a second entry.
            let mut tramp: HashMap<usize, usize> = HashMap::new();
            let fixe = |e: &mut Edge| { if let Edge::Blk(k) = *e { if let Some(i) = idx_of(k) { *e = Edge::Via(d, i) } } };
            let mut term = f.blocks[bi].term.clone();
            match &mut term {
                Term::Jump(e) | Term::TableJump(_, e) => fixe(e), Term::Cond(a, c) => { fixe(a); fixe(c) }
                Term::Table { slots, ix, .. } => { for s in slots.values_mut().chain(ix.iter_mut().flat_map(|x| x.slots.iter_mut().flatten())) { let k = *s; if let Some(i) = idx_of(k) { let t = *tramp.entry(k).or_insert_with(|| { f.blocks.push(Block { start: 0, end: 0, term: Term::Jump(Edge::Via(d, i)), has_term_insn: false, succs: Vec::new() }); f.blocks.len() - 1 }); *s = t } } }
                Term::Switch(ts) => { for s in ts.iter_mut() { if let Some(i) = idx_of(*s) { let k = *s; let t = *tramp.entry(k).or_insert_with(|| { f.blocks.push(Block { start: 0, end: 0, term: Term::Jump(Edge::Via(d, i)), has_term_insn: false, succs: Vec::new() }); f.blocks.len() - 1 }); *s = t } } }
                _ => {}
            }
            f.blocks[bi].term = term;
        }
        // the function entry may itself be one of the entries: keep block 0 as entry by prepending nothing; edges into it are rerouted, the first entry is direct
    }
}

// A long-running loop inside one activation never leaves V8's baseline code: Wasm has no on-stack replacement, so
// an interpreter's dispatch loop (luaV_execute, sqlite3VdbeExec, jq_next, ...) keeps running Liftoff code for the
// whole activation even after TurboFan has compiled the function. So the dispatch loop of a big function becomes a
// Wasm function of its own (a "loop function": a new entry block, then everything reachable from the loop header),
// and the rest of the function tail-calls it where it entered the loop. The loop counts its back-edges, and every
// REENTRY_PERIOD of them stores its dirty registers and tail-calls itself, which runs whatever code V8 has
// installed for it by then. A shared dispatch block's jump target is passed through a global (g_jtsave, and g_jksave
// for the saved table index; after the call counter, so after the imported globals in PIC modules).
const REENTRY_MIN_BLOCKS: usize = 40;
const REENTRY_PERIOD: i32 = 4096;
/// pseudo guest address of the loop function in the outer function's function-index map
const LOOP_FN: u64 = u64::MAX - 3;

/// the header of the dispatch loop among the natural loops of at least `min` blocks: the innermost one around the
/// widest jump table, else the largest one that contains no other such loop's header (an interpreter's
/// per-instruction loop, not the call/return loop around it)
fn big_loop_header(f: &Func, min: usize) -> Option<usize> {
    let n = f.blocks.len();
    if n < min { return None }
    let mut post: Vec<usize> = Vec::with_capacity(n); let mut state = vec![0u8; n];
    let mut st: Vec<(usize, usize)> = vec![(0, 0)]; state[0] = 1;
    while let Some(&mut (x, ref mut k)) = st.last_mut() {
        if *k < f.blocks[x].succs.len() { let y = f.blocks[x].succs[*k]; *k += 1; if state[y] == 0 { state[y] = 1; st.push((y, 0)) } }
        else { post.push(x); st.pop(); }
    }
    let order: Vec<usize> = post.iter().rev().copied().collect();
    let mut rpo = vec![usize::MAX; n]; for (i, &b) in order.iter().enumerate() { rpo[b] = i }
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
                if ni == usize::MAX { ni = pr } else { let (mut x, mut y) = (pr, ni); while x != y { while rpo[x] > rpo[y] { x = idom[x] } while rpo[y] > rpo[x] { y = idom[y] } } ni = x; }
            }
            if idom[b] != ni { idom[b] = ni; changed = true }
        }
    }
    let dominates = |a: usize, mut b: usize| loop { if a == b { return true } if b == 0 || b == usize::MAX { return false } b = idom[b] };
    // natural loop body of each header: blocks that reach a back-edge source without passing the header
    let mut body: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for x in 0..n { if rpo[x] == usize::MAX { continue } for &h in &f.blocks[x].succs { if dominates(h, x) {
        let set = body.entry(h).or_insert_with(|| BTreeSet::from([h]));
        let mut work = vec![x];
        while let Some(y) = work.pop() { if set.insert(y) { work.extend(preds[y].iter().copied().filter(|&q| rpo[q] != usize::MAX)) } }
    } } }
    let big: Vec<(usize, &BTreeSet<usize>)> = body.iter().filter(|(_, b)| b.len() >= min).map(|(h, b)| (*h, b)).collect();
    // an interpreter's loop is the innermost one around its biggest jump table (the opcode switch)
    let width = |b: &BTreeSet<usize>| b.iter().map(|&x| if matches!(f.blocks[x].term, Term::Table { .. }) { f.blocks[x].succs.len() } else { 0 }).max().unwrap_or(0);
    let widest = big.iter().map(|(_, b)| width(b)).max().unwrap_or(0);
    if widest >= 8 { return big.iter().filter(|(_, b)| width(b) == widest).min_by_key(|(h, b)| (b.len(), *h)).map(|(h, _)| *h) }
    big.iter().filter(|(h, b)| !big.iter().any(|(h2, _)| h2 != h && b.contains(h2))).max_by_key(|(h, b)| (b.len(), usize::MAX - *h)).map(|(h, _)| *h)
}

/// the blocks of `f` reachable from `root`, renumbered; with `loop_entry`, block 0 is a new Term::Resume entry
/// that goes to `root`
fn restrict(f: &Func, root: usize, loop_entry: bool) -> Func {
    let n = f.blocks.len();
    let mut seen = vec![false; n]; seen[root] = true; let mut work = vec![root];
    while let Some(x) = work.pop() { for &y in &f.blocks[x].succs { if !seen[y] { seen[y] = true; work.push(y) } } }
    let base = loop_entry as usize;
    let mut order: Vec<usize> = vec![root]; order.extend((0..n).filter(|&k| seen[k] && k != root));
    let mut map = vec![usize::MAX; n]; for (i, &k) in order.iter().enumerate() { map[k] = i + base }
    let me = |e: &mut Edge| match e { Edge::Blk(k) | Edge::Via(k, _) => *k = map[*k], Edge::Tail(_) => {} };
    let mut blocks: Vec<Block> = Vec::new();
    if loop_entry { blocks.push(Block { start: 0, end: 0, term: Term::Resume(Edge::Blk(1)), has_term_insn: false, succs: Vec::new() }) }
    for &k in &order {
        let mut b = f.blocks[k].clone();
        match &mut b.term {
            Term::Jump(e) | Term::TableJump(_, e) | Term::Resume(e) => me(e), Term::Cond(a, c) => { me(a); me(c) }
            Term::Table { slots, ix, .. } => { for x in slots.values_mut().chain(ix.iter_mut().flat_map(|x| x.slots.iter_mut().flatten())) { *x = map[*x] } }
            Term::Switch(ts) => { for x in ts.iter_mut() { *x = map[*x] } }
            _ => {}
        }
        blocks.push(b);
    }
    let mut g = Func { entry: f.entry, blocks };
    recompute_succs(&mut g);
    g
}

/// `f` with every edge into block `h` turned into a tail call of the loop function, minus the blocks only the
/// loop reaches; None if a jump table or a dispatch switch targets `h` directly
fn cut_loop(f: &Func, h: usize) -> Option<Func> {
    // Without tail calls even a loop at function entry needs a caller to drive it.
    // Keep that caller at the guest index for direct calls and the indirect table.
    if h == 0 {
        let jump = Block { start: 0, end: 0, term: Term::Jump(Edge::Tail(LOOP_FN)), has_term_insn: false, succs: Vec::new() };
        return Some(Func { entry: f.entry, blocks: vec![jump] })
    }
    let mut g = f.clone();
    let to = |e: &mut Edge| if *e == Edge::Blk(h) { *e = Edge::Tail(LOOP_FN) };
    for b in g.blocks.iter_mut() {
        match &mut b.term {
            Term::Jump(e) | Term::TableJump(_, e) => to(e), Term::Cond(a, c) => { to(a); to(c) }
            Term::Table { slots, ix, .. } => { if slots.values().any(|&b| b == h) || ix.as_ref().is_some_and(|x| x.slots.contains(&Some(h))) { return None } }
            Term::Switch(ts) => { if ts.contains(&h) { return None } }
            _ => {}
        }
    }
    recompute_succs(&mut g);
    Some(restrict(&g, 0, false))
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
                // An exception can return through a landing pad outside the normal CFG.
                let mut r = false;
                for b in &f.blocks {
                    if p.pads.contains_key(&b.end) { r = true; break }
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
    let ix_of = |a: u64| ((a - p.lo) / 4) as usize;
    let mut is_entry = vec![false; n];
    for &a in &entries { if p.intext(a) { is_entry[ix_of(a)] = true } }
    let mut owner: Vec<u32> = vec![0; n];
    let mut leader: Vec<bool> = vec![false; n];
    let mut work: Vec<u64> = Vec::new();
    let elist = loop {
        owner.fill(0);
        leader.fill(false);
        let mut newe: BTreeSet<u64> = BTreeSet::new();
        let elist: Vec<u64> = entries.iter().copied().collect();
        for (fi, &entry) in elist.iter().enumerate() {
            let fid = fi as u32 + 1;
            let intra = |t: u64| p.intext(t) && (t == entry || !is_entry[ix_of(t)]);
            if p.intext(entry) { leader[ix_of(entry)] = true }
            work.push(entry);
            while let Some(mut a) = work.pop() {
                loop {
                    if !p.intext(a) { break }
                    let ix = ix_of(a);
                    if a != entry && is_entry[ix] { break }
                    if owner[ix] == fid { break }
                    if owner[ix] != 0 { newe.insert(a); break }
                    owner[ix] = fid;
                    let inf = &p.infos[ix];
                    if !inf.ok { break }
                    match inf.ctl {
                        Ctl::CallReg(_) if p.halt_after.contains(&a) => break,
                        Ctl::Next | Ctl::Svc | Ctl::CallReg(_) => { a += 4; }
                        Ctl::Call(t) => { if p.intext(t) && !is_entry[ix_of(t)] { newe.insert(t); } if noret.contains(&t) || p.halt_after.contains(&a) { break } a += 4; }
                        Ctl::Jump(t) => { if intra(t) { leader[ix_of(t)] = true; work.push(t) } break }
                        Ctl::Cond(t) => { if intra(t) { leader[ix_of(t)] = true; work.push(t) } if intra(a + 4) { leader[ix_of(a + 4)] = true; work.push(a + 4) } break }
                        Ctl::JumpReg(_) => { if let Some(tb) = p.tables.get(&a) { for &t in &tb.targets { if intra(t) { leader[ix_of(t)] = true; work.push(t) } } } break }
                        Ctl::Ret(_) | Ctl::Trap => break,
                    }
                }
            }
        }
        if newe.is_empty() { break elist }
        stats.discovery_rounds += 1;
        for &a in &newe { if p.intext(a) { is_entry[ix_of(a)] = true } }
        entries.extend(newe);
    };
    // build blocks once entries have converged
    let mut fblocks: Vec<Vec<Block>> = vec![Vec::new(); elist.len()];
    let mut i = 0;
    while i < n {
        let fid = owner[i];
        if fid == 0 { i += 1; continue }
        let start = p.lo + 4 * i as u64; let mut j = i;
        loop {
            let a = p.lo + 4 * j as u64; let inf = &p.infos[j];
            let ends = !inf.ok || !matches!(inf.ctl, Ctl::Next | Ctl::Svc | Ctl::CallReg(_) | Ctl::Call(_)) || matches!(inf.ctl, Ctl::Call(t) if noret.contains(&t)) || p.halt_after.contains(&a);
            if ends || j + 1 >= n || owner[j + 1] != fid || leader[j + 1] { break }
            j += 1;
        }
        fblocks[(fid - 1) as usize].push(Block { start, end: p.lo + 4 * (j + 1) as u64, term: Term::Trap, has_term_insn: false, succs: Vec::new() });
        i = j + 1;
    }
    let mut funcs: Vec<Func> = Vec::with_capacity(elist.len());
    for (entry, mut blocks) in elist.into_iter().zip(fblocks) {
        let e0 = blocks.iter().position(|b| b.start == entry).expect("entry block");
        if e0 != 0 { let eb = blocks.remove(e0); blocks.insert(0, eb); }
        let bidx: HashMap<u64, usize> = blocks.iter().enumerate().map(|(k, b)| (b.start, k)).collect();
        let edge = |t: u64| -> Edge { match bidx.get(&t) { Some(&k) if t == entry || !is_entry[ix_of(t)] => Edge::Blk(k), _ => Edge::Tail(t) } };
        for b in blocks.iter_mut() {
            let last = b.end - 4; let inf = p.info(last);
            let (term, has) = if !inf.ok { (Term::Trap, true) } else { match inf.ctl {
                Ctl::Jump(t) => (Term::Jump(edge(t)), true),
                Ctl::Cond(t) => (Term::Cond(edge(t), edge(b.end)), true),
                Ctl::JumpReg(r) => match p.tables.get(&last) {
                    // Keep only populated addresses in guest order. Computed gotos may repeat
                    // the same widely spaced targets at hundreds of branch sites.
                    Some(tb) if tb.targets.iter().any(|&t| matches!(edge(t), Edge::Blk(_))) => {
                        let slots = tb.targets.iter().filter_map(|&t| match edge(t) {
                            Edge::Blk(k) => Some((t, k)), _ => None,
                        }).collect();
                        let ix = tb.index.filter(|&(_, _, ld)| ld >= b.start && ld < last).map(|(_, ext, _)| Ix { reg: JK, ext, slots: tb.targets.iter().map(|&t| match edge(t) { Edge::Blk(k) => Some(k), _ => None }).collect() });
                        (Term::Table { reg: r, slots, ix }, true) }
                    _ => (Term::IndTail(r), true),
                },
                Ctl::Ret(r) => (Term::Ret(r), true),
                Ctl::Trap => (Term::Trap, true),
                Ctl::Call(t) if noret.contains(&t) => (Term::Halt, false),
                Ctl::Call(_) | Ctl::CallReg(_) if p.halt_after.contains(&last) => (Term::Halt, false),
                _ => (Term::Jump(edge(b.end)), false),
            } };
            let mut succs = Vec::new();
            match &term { Term::Jump(Edge::Blk(k)) => succs.push(*k), Term::Cond(a, c) => { if let Edge::Blk(k) = a { succs.push(*k) } if let Edge::Blk(k) = c { succs.push(*k) } }
                Term::Table { slots, .. } => { let mut seen = HashSet::new(); for s in slots.values() { if seen.insert(*s) { succs.push(*s) } } } _ => {} }
            b.term = term; b.has_term_insn = has; b.succs = succs;
        }
        // entry must be block 0
        funcs.push(Func { entry, blocks });
    }
    funcs
}

// ------------------------------------------------------------------ per-function analysis + emission
#[derive(Default)]
struct Stats {
    discovery_rounds: u32, irr_fixed: u32, irr_dispatch_blocks: u32, noret_rounds: u32, noreturn_funcs: u32, temp_livein_true: u32, plt_stubs: u32, temp_livein_funcs: u32, funcs: u32, blocks: u32, insns: u32, bad_insns: u32, irreducible: u32, dispatch_funcs: u32,
    shared_tables: u32, reentry_funcs: u32, max_table_slots: u32, max_body_bytes: u32, calls: u32, callregs: u32, flush_regs: u64, reload_regs: u64, max_blocks: u32, code_bytes: u64, funcs_with_br: u32,
    bad_words: BTreeMap<u32, u32>,
}

struct FnCtx<'a> {
    p: &'a Prog, f: &'a Func, fidx: &'a HashMap<u64, u32>, em: Em,
    flush: HashMap<u64, u128>, reload: HashMap<u64, u128>, term_flush: Vec<u128>, end_flush: Vec<u128>, live_out: Vec<u128>, entry_load: u128,
    rpo: Vec<usize>, idom: Vec<usize>, kids: Vec<Vec<usize>>, is_merge: Vec<bool>, is_loop: Vec<bool>,
    stack: Vec<Lab>, dispatch: bool, bb: u32, opts: &'a Opts, labs: HashMap<usize, u32>, jt: u32,
    /// loop function (see REENTRY_PERIOD): the loop header block whose back-edges count down to a re-entry, the
    /// function index the re-entry tail-calls, whether block 0 is the Term::Resume entry, the counter local, and per
    /// block what a re-entry from its back-edge stores
    reenter: Option<usize>, loop_idx: u32, resume: bool, fuel: u32, reentry_flush: Vec<u128>,
    /// the function index behind the LOOP_FN pseudo tail target, and the register summaries of all guest and loop
    /// functions (indexed by Wasm function index - FBASE), see `Summ`
    loop_fn: Option<u32>, summ: Option<&'a [Summ]>,
    /// the saved-table-index local, and the table loads (address -> index register) that save their index into it
    jk: u32, stash: HashMap<u64, u8>,
}
#[derive(Clone, Copy, PartialEq)]
enum Lab { Loop(usize), Blk(usize), Other }

/// LLVM's machine outliner can pass NZCV in either direction across a BL. Compute demand on the
/// original CFG, before loop splitting (which itself needs to know whether flags are live).
#[derive(Default)]
struct FlagFlow {
    inputs: HashMap<u64, u128>,
    outputs: HashMap<u64, u128>,
    indirect: u128,
}

impl FlagFlow {
    fn input(&self, t: u64) -> u128 { self.inputs.get(&t).copied().unwrap_or(0) }

    fn analyze<'a>(funcs: &[Func], taken: &HashSet<u64>, info: impl Fn(u64) -> &'a Info) -> Self {
        // One node per block entry and one per function's return value. The last two nodes
        // join the inputs and outputs of possible indirect targets. Edges point from a use
        // back to its source. A setter cuts the chain, even if it also reads flags (CCMP).
        let mut count = funcs.len();
        let mut first = HashMap::new();
        for (k, f) in funcs.iter().enumerate() {
            first.insert(f.entry, (count, k));
            count += f.blocks.len();
        }
        let indirect = (count, count + 1);
        let mut deps = vec![Vec::new(); count + 2];
        let mut live = vec![0u128; count + 2];
        for f in funcs {
            let (base, ret) = first[&f.entry];
            if taken.contains(&f.entry) {
                deps[base].push(indirect.0);
                deps[indirect.1].push(ret);
            }
            for (bi, b) in f.blocks.iter().enumerate() {
                let mut src = Some(base + bi);
                for a in (b.start..b.end).step_by(4) {
                    let i = info(a);
                    if let Some(s) = src { live[s] |= i.uses & FLAGS }
                    if i.defs & FLAGS != 0 { src = None }
                    let (entry, output) = match i.ctl {
                        Ctl::Call(t) => first.get(&t).copied().unwrap_or(indirect),
                        Ctl::CallReg(_) => indirect,
                        _ => continue,
                    };
                    if let Some(s) = src { deps[entry].push(s) }
                    src = Some(output);
                }
                if let Some(s) = src { for &j in &b.succs { deps[base + j].push(s) } }
                // A tail call consumes the current flags and returns directly to our caller.
                // Propagate return demand even when the tail caller has set flags itself.
                let mut tail = |(entry, output): (usize, usize)| {
                    if let Some(s) = src { deps[entry].push(s) }
                    deps[ret].push(output);
                };
                match &b.term {
                    Term::Ret(_) => if let Some(s) = src { deps[ret].push(s) },
                    Term::Jump(Edge::Tail(t)) => if let Some(&to) = first.get(t) { tail(to) },
                    Term::Cond(x, y) => for e in [x, y] {
                        if let Edge::Tail(t) = e { if let Some(&to) = first.get(t) { tail(to) } }
                    },
                    Term::IndTail(_) | Term::Table { .. } => tail(indirect),
                    _ => {}
                }
            }
        }
        let mut work: Vec<_> = (0..live.len()).filter(|&i| live[i] != 0).collect();
        while let Some(i) = work.pop() {
            for &j in &deps[i] {
                if live[i] & !live[j] != 0 { live[j] |= live[i]; work.push(j) }
            }
        }
        let mut flow = Self { indirect: live[indirect.0], ..Self::default() };
        for (t, (entry, ret)) in first {
            if live[entry] != 0 { flow.inputs.insert(t, live[entry]); }
            if live[ret] != 0 { flow.outputs.insert(t, live[ret]); }
        }
        flow
    }
}

const X30: u128 = 1 << 30;
const SVC_ARGS: u128 = 0x13F; // x0-x5, x8
const ALLREGS: u128 = ((1u128 << NREG) - 1) & !FLAGS;
// caller-saved temporaries that the standard ABI never passes between functions: x9-x17, v16-v31 (both halves)
const TEMPS: u128 = (0x1FF << 9) | (0xFFFF << (R_VLO + 16)) | (0xFFFF << (R_VHI + 16));
// registers a callee may legitimately change for its caller: x0-x8, x16, x17, v0-v7
const RET_REGS: u128 = 0x1FF | (3 << 16) | (0xFF << R_VLO) | (0xFF << R_VHI);

impl<'a> FnCtx<'a> {
    fn new(p: &'a Prog, f: &'a Func, fidx: &'a HashMap<u64, u32>, opts: &'a Opts) -> FnCtx<'a> {
        FnCtx { p, f, fidx, em: Em::new(), flush: HashMap::new(), reload: HashMap::new(), term_flush: Vec::new(), end_flush: Vec::new(), live_out: Vec::new(), entry_load: 0,
            rpo: Vec::new(), idom: Vec::new(), kids: Vec::new(), is_merge: Vec::new(), is_loop: Vec::new(), stack: Vec::new(), dispatch: false, bb: 0, opts, labs: HashMap::new(), jt: u32::MAX,
            reenter: None, loop_idx: 0, resume: false, fuel: u32::MAX, reentry_flush: Vec::new(), loop_fn: None, summ: None, jk: u32::MAX, stash: HashMap::new() }
    }
    /// registers a direct call to guest address `t` may read from / write to the register globals
    fn callee(&self, t: u64) -> Summ {
        match (self.summ, self.fidx.get(&t)) { (Some(s), Some(&i)) => s[(i - FBASE) as usize], _ => Summ::ALL }
    }
    fn body_range(&self, b: &Block) -> (u64, u64) { (b.start, if b.has_term_insn { b.end - 4 } else { b.end }) }

    // When computing a summary, treat every possible output as live at each exit. A register
    // written only on some paths needs its old value in the globals for the other paths.
    // Actual emission leaves those untouched globals alone.
    fn dataflow(&mut self, outputs: u128) {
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
                    match inf.ctl {
                        // a direct call stores what the callee may read; what it neither reads nor writes stays dirty
                        Ctl::Call(t) => { let c = self.callee(t); let dd = d | X30; self.flush.insert(a, (dd & c.reads) | self.p.flags.input(t)); d = dd & !c.reads & !c.writes & track }
                        Ctl::CallReg(_) => { self.flush.insert(a, d | X30 | self.p.flags.indirect); d = 0 }
                        Ctl::Svc => { self.flush.insert(a, d | FLAGS); d = 0 }
                        _ => d |= inf.defs & track }
                    a += 4;
                }
                dout[bi] = d;
            }
            for s in 1..n {
                // the resume edge into the loop header counts as dirty-everything, so the header keeps the dirty set
                // it has without that edge (on the resume path these registers come freshly loaded from globals)
                let mut v = if lazy { 0 } else { ALLREGS }; for &pr in &preds[s] { if pr == 0 && self.resume && Some(s) == self.reenter { continue } if lazy { v |= dout[pr] } else { v &= dout[pr] } }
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
        // A flag crosses a boundary only if some path reads it before the next setter.
        let flags = &self.p.flags;
        let output = flags.outputs.get(&f.entry).copied().unwrap_or(0);
        let tail = |e: &Edge| if let Edge::Tail(t) = e { flags.input(*t) } else { 0 };
        for (bi, b) in f.blocks.iter().enumerate() {
            self.term_flush[bi] |= match &b.term {
                Term::Ret(_) => output,
                Term::Jump(e) => tail(e),
                Term::Cond(x, y) => tail(x) | tail(y),
                Term::IndTail(_) | Term::Table { .. } => flags.indirect,
                _ => 0,
            };
        }
        let mut lin = vec![0u128; n]; self.live_out = vec![0; n];
        changed = true;
        while changed {
            changed = false;
            for bi in (0..n).rev() {
                let b = &f.blocks[bi];
                let mut lo = 0u128; for &s in &b.succs { lo |= lin[s] }
                let tf = self.term_flush[bi] | outputs;
                self.live_out[bi] = lo | (tf & FLAGS);
                let mut live = match &b.term {
                    Term::Ret(r) | Term::IndTail(r) => tf | (1 << *r),
                    Term::Table { reg, ix, .. } => lo | tf | (if *reg == JT { 0 } else { 1 << *reg }) | ix.as_ref().filter(|x| (x.reg as usize) < NREG).map_or(0, |x| 1 << x.reg),
                    Term::TableJump(reg, e) => lo | (1 << *reg) | if matches!(e, Edge::Tail(_)) { tf } else { 0 },
                    Term::Jump(Edge::Tail(_)) => tf,
                    Term::Jump(_) => lo,
                    Term::Resume(..) => lo,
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
                        Ctl::Call(t) => { let rw = (rmask & self.callee(t).writes) | FLAGS; self.reload.insert(a, live & rw); live = (live & !rw) | (self.flush[&a] & !X30) }
                        Ctl::CallReg(r) => { self.reload.insert(a, live & (rmask | FLAGS)); live = (live & !rmask & !FLAGS) | (self.flush[&a] & !X30) | (1 << r) }
                        Ctl::Svc => { self.reload.insert(a, live & 1); live = (live & !1) | self.flush[&a] | SVC_ARGS }
                        _ => live = inf.uses | (live & !inf.defs),
                    }
                }
                if lin[bi] != live { lin[bi] = live; changed = true }
            }
        }
        self.entry_load = lin[0];
        if let Some(h) = self.reenter {
            // what the re-entry tail call must store: registers really written since their last store (forward
            // may-analysis over the flushes chosen above; their locals are current), plus registers live at the
            // header (current because live). Registers counted dirty only through the resume edge and dead at the
            // header may hold stale values and are left alone.
            let mut min = vec![0u128; n]; let mut mout = vec![0u128; n];
            let mut changed = true;
            while changed {
                changed = false;
                for bi in 0..n {
                    let b = &f.blocks[bi]; let mut d = min[bi];
                    let (s, e) = self.body_range(b); let mut a = s;
                    while a < e { let inf = self.p.info(a); match inf.ctl { Ctl::Call(t) => { let c = self.callee(t); d = (d | X30) & !c.reads & !c.writes & track } Ctl::CallReg(_) | Ctl::Svc => d = 0, _ => d |= inf.defs & track } a += 4 }
                    let o = d & !self.end_flush[bi];
                    if o != mout[bi] { mout[bi] = o; changed = true }
                }
                for sx in 0..n { let mut v = 0u128; for &pr in &preds[sx] { v |= mout[pr] } if v != min[sx] { min[sx] = v; changed = true } }
            }
            self.reentry_flush = (0..n).map(|x| self.term_flush[x] & (mout[x] | lin[h])).collect();
            // condition flags are not passed through globals here
            if lin[h] & FLAGS != 0 { self.reenter = None }
        }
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
        let s0 = self.em.c.len();
        for r in 0..NREG { if (set >> r) & 1 == 1 { let l = self.em.local_of(r); self.em.sset_pre(r as u32); self.em.lget(l); self.em.sset_post(r as u32); stats.flush_regs += 1 } }
        self.em.span(s0, 1);
    }
    fn reload_regs(&mut self, set: u128, stats: &mut Stats) {
        let s0 = self.em.c.len();
        for r in 0..NREG { if (set >> r) & 1 == 1 { let l = self.em.local_of(r); self.em.sget(r as u32); self.em.lset(l); stats.reload_regs += 1 } }
        self.em.span(s0, 2);
    }
    // A longjmp or unwinder BR enters the ordinary indirect table, bypassing
    // pc_check. Drive continuations at this SP from one frame. A second entry
    // returns a tagged PC through the usual mismatch path, unwinding even if
    // the landing pad immediately follows the call. A64 PCs are word aligned.
    fn resume(&mut self, entry: u64) {
        let active = g_calls(self.opts) + 3;
        let thread = active + 1;
        let lo = self.tlo();
        let e = &mut self.em;
        let saved = e.new_local(I64);
        let tls = e.new_local(I64);
        e.sget(G_PC); e.i64c(1); e.op(0x83); e.op(0x50); // untagged?
        e.op(0x04); e.op(0x40);
        e.gget(active); e.lset(saved); e.gget(thread); e.lset(tls);
        e.sset_pre(G_PC); e.addr64(entry as i64 | 1); e.sset_post(G_PC);
        e.op(0x02); e.op(0x40); // block
        e.op(0x03); e.op(0x40); // loop
        // On a downward-growing stack, unwind younger drivers before resuming.
        // Otherwise a recursive caller can consume a return to the same PC
        // in an older activation. Zero means no driver. A nested clone runs
        // with its own TLS and an unrelated stack.
        e.lget(saved); e.i64c(1); e.op(0x7D); e.sget(31); e.op(0x54); // saved - 1 <u sp
        e.lget(tls); e.gget(G_TPIDR); e.op(0x51); e.op(0x71); e.op(0x0D); e.u(1);
        e.sget(31); e.gset(active); e.gget(G_TPIDR); e.gset(thread);
        e.sget(G_PC); e.i64c(lo as i64); e.op(0x7D); e.i64c(2); e.op(0x88); e.op(0xA7);
        e.op(0x11); e.u(0); e.u(0);
        e.sget(G_PC); e.op(0xA7); e.i32c(1); e.op(0x71); e.op(0x0D); e.u(0);
        e.op(0x0B);
        e.op(0x0B);
        e.lget(saved); e.gset(active); e.lget(tls); e.gset(thread); e.op(0x0F);
        e.op(0x0B);
        e.sset_pre(G_PC); e.addr64(entry as i64); e.sset_post(G_PC);
    }
    // after a call: if the callee did not return to `ret` (a longjmp unwinds), return too. At a call the x30 local
    // still holds the return address (base + ret in PIC mode), which is shorter to compare against than the constant.
    fn pc_check(&mut self, ret: u64, x30_is_ret: bool) {
        let l30 = self.em.local_of(30);
        let s0 = self.em.c.len();
        let e = &mut self.em;
        // Some unwinders restore the context with RET instead of BR. Consume
        // that return at the protected call, including a pad at ret itself.
        if let Some(fi) = self.p.pads.get(&ret).and_then(|pad| self.fidx.get(pad)) {
            e.sget(G_PC); e.addr64(self.p.pads[&ret] as i64); e.op(0x51);
            e.op(0x04); e.op(0x40); e.call(*fi); e.op(0x0F); e.op(0x0B);
        }
        e.sget(G_PC); if x30_is_ret { e.lget(l30) } else { e.addr64(ret as i64) } e.op(0x52); e.op(0x04); e.op(0x40);
        e.op(0x0F); e.op(0x0B);
        self.em.span(s0, 3);
    }
    /// guest address that table slot 0 stands for: the module's text start, or the shared code arena (PIC)
    fn tlo(&self) -> u64 { if self.opts.pic { TBASE } else { self.p.lo } }
    fn table_index(&mut self, l: u32) { let lo = self.tlo(); let e = &mut self.em; e.lget(l); e.i64c(lo as i64); e.op(0x7D); e.i64c(2); e.op(0x88); e.op(0xA7); }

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
                    if matches!(ji.ctl, Ctl::Call(_) | Ctl::CallReg(_) | Ctl::Svc) {
                        need |= self.flush[&j] & FLAGS != 0;
                        killed = true; break
                    }
                    if ji.defs & FLAGS != 0 { killed = true; break }
                    j += 4;
                }
                if !killed && self.live_out[bi] & FLAGS != 0 { need = true }
                self.em.mat = need; self.em.future_conds = fut;
            }
            if let Some(&r) = self.stash.get(&a) { let l = self.em.local_of(r as usize); let k = self.reg_local(JK); self.em.lget(l); self.em.lset(k) }
            match inf.ctl {
                Ctl::Call(t) => {
                    stats.calls += 1;
                    self.em.addr64((a + 4) as i64); self.em.rset(30);
                    let fl = self.flush[&a]; self.flush_regs(fl, stats);
                    match self.fidx.get(&t) { Some(&fi) => self.em.call(fi), None => { self.em.addr64(t as i64); self.em.call(F_TRAP) } }
                    self.pc_check(a + 4, true);
                    let rl = self.reload[&a]; self.reload_regs(rl, stats); self.em.fsrc = FSrc::None;
                }
                Ctl::CallReg(r) => {
                    stats.callregs += 1;
                    let t = self.em.tmp(I64); let l = self.em.local_of(r as usize); self.em.lget(l); self.em.lset(t);
                    self.em.addr64((a + 4) as i64); self.em.rset(30);
                    let fl = self.flush[&a]; self.flush_regs(fl, stats);
                    self.table_index(t); self.em.op(0x11); self.em.u(0); self.em.u(0);
                    self.pc_check(a + 4, true);
                    let rl = self.reload[&a]; self.reload_regs(rl, stats); self.em.fsrc = FSrc::None;
                }
                Ctl::Svc => {
                    let fl = self.flush[&a]; self.flush_regs(fl, stats);
                    self.em.sset_pre(G_PC); self.em.addr64((a + 4) as i64); self.em.sset_post(G_PC); self.em.sset_pre(0);
                    for r in [8usize, 0, 1, 2, 3, 4, 5] { let l = self.em.local_of(r); self.em.lget(l) }
                    self.em.call(F_SYS); self.em.sset_post(0);
                    self.pc_check(a + 4, false);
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
        if t == LOOP_FN && matches!(self.f.blocks[x].term, Term::TableJump(..)) {
            let j = self.reg_local(JT); self.em.lget(j); self.em.gset(g_jtsave(self.opts));
            if self.jk != u32::MAX { let k = self.reg_local(JK); self.em.lget(k); self.em.gset(g_jksave(self.opts)) }
        }
        let fi = if t == LOOP_FN { self.loop_fn } else { self.fidx.get(&t).copied() };
        match fi.as_ref() {
            Some(&fi) if self.opts.tailcalls => { self.em.op(0x12); self.em.u(fi as u64) }
            Some(&fi) if t == LOOP_FN => {
                // A loop body sets this private flag only immediately before returning to us.
                // Nested drivers consume their own requests and always leave it clear.
                let again = g_again(self.opts); let e = &mut self.em;
                e.op(0x03); e.op(0x40); // loop
                e.i32c(0); e.gset(again); e.call(fi);
                e.gget(again); e.op(0x0D); e.u(0); // br_if 0
                e.op(0x0B); e.op(0x0F)
            }
            Some(&fi) => { self.em.call(fi); self.em.op(0x0F) }
            None => { self.em.sset_pre(G_PC); self.em.addr64(t as i64); self.em.sset_post(G_PC); self.em.op(0x0F) }
        }
    }
    fn do_edge(&mut self, x: usize, e: Edge, stats: &mut Stats) {
        match e {
            Edge::Tail(t) => self.tail_jump(x, t, stats),
            Edge::Via(d, i) => { self.pre_edge(e); let _ = i; self.do_edge(x, Edge::Blk(d), stats) }
            Edge::Blk(t) if self.is_reentry(x, t) => self.reentry_edge(x, stats),
            Edge::Blk(t) => {
                if self.dispatch { self.em.i32c(t as i32); let bb = self.bb; self.em.lset(bb); let d = self.depth_of(Lab::Other).unwrap(); self.em.op(0x0C); self.em.u(d as u64); }
                else if let Some(d) = self.br_depth(x, e) { self.em.op(0x0C); self.em.u(d as u64) }
                else { self.do_tree(t, stats) }
            }
        }
    }
    fn is_reentry(&self, x: usize, t: usize) -> bool { self.reenter == Some(t) && !self.dispatch && self.rpo[t] <= self.rpo[x] }
    // back-edge to the re-entry loop header: every REENTRY_PERIOD times, store the dirty registers (and the dispatch
    // target), and re-enter this function (V8 runs the newest code it has for it); otherwise branch back
    fn reentry_edge(&mut self, x: usize, stats: &mut Stats) {
        let h = self.reenter.unwrap();
        let fl = self.reentry_flush[x];
        let fuel = self.fuel; let me = self.loop_idx;
        let e = &mut self.em; e.lget(fuel); e.i32c(1); e.op(0x6B); e.ltee(fuel); e.op(0x45); e.op(0x04); e.op(0x40);
        self.flush_regs(fl, stats);
        self.save_dispatch(h);
        if self.opts.tailcalls { self.em.op(0x12); self.em.u(me as u64) }
        else { self.em.i32c(1); self.em.gset(g_again(self.opts)); self.em.op(0x0F) }
        self.em.op(0x0B);
        let d = self.depth_of(Lab::Loop(h)).expect("re-entry loop label"); self.em.op(0x0C); self.em.u(d as u64);
    }
    fn lab(&mut self, d: usize) -> u32 { if let Some(&l) = self.labs.get(&d) { return l } let l = self.em.new_local(I32); self.labs.insert(d, l); l }
    fn pre_edge(&mut self, e: Edge) { if let Edge::Via(d, i) = e { let l = self.lab(d); self.em.i32c(i as i32); self.em.lset(l) } }
    fn ind_tail(&mut self, x: usize, r: u8, stats: &mut Stats) { let l = self.reg_local(r); self.ind_tail_l(x, l, stats) }
    fn reg_local(&mut self, r: u8) -> u32 {
        if r == JT { if self.jt == u32::MAX { self.jt = self.em.new_local(I64) } self.jt }
        else if r == JK { if self.jk == u32::MAX { self.jk = self.em.new_local(I64) } self.jk }
        else { self.em.local_of(r as usize) }
    }
    /// the dispatch state a jump into block `h` carries besides registers: the jump target (JT) and, for an indexed
    /// shared dispatch, the saved index (JK)
    fn dispatch_state(&self, h: usize) -> (bool, bool) { match &self.f.blocks[h].term { Term::Table { reg: JT, ix, .. } => (true, ix.is_some()), _ => (false, false) } }
    fn save_dispatch(&mut self, h: usize) {
        let (jt, jk) = self.dispatch_state(h);
        if jt { let j = self.reg_local(JT); self.em.lget(j); self.em.gset(g_jtsave(self.opts)) }
        if jk { let j = self.reg_local(JK); self.em.lget(j); self.em.gset(g_jksave(self.opts)) }
    }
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
                let re = |e: &Edge| matches!(e, Edge::Blk(k) if self.is_reentry(x, *k));
                if re(&t) || re(&f) {
                    self.em.op(0x04); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX));
                    self.do_edge(x, t, stats); self.em.op(0x05); self.do_edge(x, f, stats);
                    self.stack.pop(); self.em.op(0x0B);
                }
                else if let Some(d) = self.br_depth(x, t) { self.pre_edge(t); self.em.op(0x0D); self.em.u(d as u64); self.do_edge(x, f, stats) }
                else if let Some(d) = self.br_depth(x, f) { self.em.op(0x45); self.pre_edge(f); self.em.op(0x0D); self.em.u(d as u64); self.do_edge(x, t, stats) }
                else {
                    self.em.op(0x04); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX));
                    self.do_edge(x, t, stats); self.em.op(0x05); self.do_edge(x, f, stats);
                    self.stack.pop(); self.em.op(0x0B);
                }
            }
            Term::Resume(e) => {
                // entry of a loop function: the dispatch target, if the header is a shared dispatch block
                if let Some(t) = edge_tgt(&e) {
                    let (jt, jk) = self.dispatch_state(t);
                    if jt { let j = self.reg_local(JT); self.em.gget(g_jtsave(self.opts)); self.em.lset(j) }
                    if jk { let j = self.reg_local(JK); self.em.gget(g_jksave(self.opts)); self.em.lset(j) }
                }
                self.do_edge(x, e, stats);
            }
            Term::Ret(r) => {
                stats.insns += 1;
                let fl = self.term_flush[x]; self.flush_regs(fl, stats);
                let l = self.em.local_of(r as usize); self.em.sset_pre(G_PC); self.em.lget(l); self.em.sset_post(G_PC); self.em.op(0x0F);
            }
            Term::IndTail(r) => { stats.insns += 1; self.ind_tail(x, r, stats) }
            Term::TableJump(reg, e) => { stats.insns += 1; let l = self.em.local_of(reg as usize); let j = self.reg_local(JT); self.em.lget(l); self.em.lset(j); self.do_edge(x, e, stats) }
            Term::Table { reg, slots, ix } => {
                let l = self.reg_local(reg);

                let t = self.em.tmp(I64);
                if let (Some(ix), false) = (ix.as_ref().filter(|x| x.slots.len() <= BR_TABLE_MAX), self.dispatch) {
                    // The index predicts a branch, but only the guest address authorizes it.
                    // Give each distinct destination a label and check it before branching.
                    let n = ix.slots.len(); stats.max_table_slots = stats.max_table_slots.max(n as u32);
                    let labels: HashMap<_, _> = slots.values().enumerate().map(|(i, &k)| (k, i)).collect();
                    for _ in 0..=slots.len() {
                        self.em.op(0x02); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX));
                    }
                    let il = self.reg_local(ix.reg);
                    let e = &mut self.em;
                    if ix.ext < 2 { e.lget(il); e.op(0xA7) } else { e.lget(il); e.op(0xA7); e.i32c(n as i32); e.lget(il); e.i64c(n as i64); e.op(0x54); e.op(0x1B) }
                    e.op(0x0E); e.u(n as u64);
                    for k in &ix.slots { e.u(k.and_then(|k| labels.get(&k).copied()).unwrap_or(slots.len()) as u64) }
                    e.u(slots.len() as u64);
                    for (i, (&addr, &k)) in slots.iter().enumerate() {
                        self.stack.pop(); self.em.op(0x0B);
                        self.em.lget(l); self.em.addr64(addr as i64); self.em.op(0x52);
                        self.em.op(0x0D); self.em.u((slots.len() - i - 1) as u64);
                        self.do_edge(x, Edge::Blk(k), stats);
                    }
                    self.stack.pop(); self.em.op(0x0B);
                    // Mutable tables and alternate bases can send us to another local label.
                    for (&addr, &k) in &slots {
                        let d = self.br_depth(x, Edge::Blk(k)).expect("table target label");
                        self.em.lget(l); self.em.addr64(addr as i64); self.em.op(0x51);
                        self.em.op(0x0D); self.em.u(d as u64);
                    }
                    self.ind_tail(x, reg, stats);
                    return;
                }
                let lo = *slots.keys().next().unwrap();
                let n = ((slots.keys().next_back().unwrap() - lo) / 4 + 1) as usize;
                stats.max_table_slots = stats.max_table_slots.max(n as u32);
                if self.dispatch {
                    let mut distinct: Vec<usize> = Vec::new();
                    for s in slots.values() { if !distinct.contains(s) { distinct.push(*s) } }
                    let m = distinct.len();
                    for _ in 0..=m { self.em.op(0x02); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX)); }
                    let e = &mut self.em;
                    if n > BR_TABLE_MAX {
                        for (&addr, b) in &slots { let d = distinct.iter().position(|q| q == b).unwrap(); e.lget(l); e.addr64(addr as i64); e.op(0x51); e.op(0x0D); e.u(d as u64) }
                        e.op(0x0C); e.u(m as u64);
                    } else {
                        e.lget(l); e.addr64(lo as i64); e.op(0x7D); e.ltee(t); e.i64c(2); e.op(0x88); e.op(0xA7); e.i32c(n as i32); e.lget(t); e.i64c(4 * n as i64); e.op(0x54); e.op(0x1B);
                        e.op(0x0E); e.u(n as u64);
                        for i in 0..n { let d = match slots.get(&(lo + 4 * i as u64)) { Some(k) => distinct.iter().position(|q| q == k).unwrap(), None => m }; e.u(d as u64) }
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
                    let depths: Vec<u32> = slots.values().map(|&k| self.br_depth(x, Edge::Blk(k)).expect("table target label")).collect();
                    let e = &mut self.em;
                    if n > BR_TABLE_MAX {
                        for (&addr, d) in slots.keys().zip(depths) { e.lget(l); e.addr64(addr as i64); e.op(0x51); e.op(0x0D); e.u(d as u64) }
                    } else {
                        e.lget(l); e.addr64(lo as i64); e.op(0x7D); e.ltee(t); e.i64c(2); e.op(0x88); e.op(0xA7); e.i32c(n as i32); e.lget(t); e.i64c(4 * n as i64); e.op(0x54); e.op(0x1B);
                        e.op(0x0E); e.u(n as u64);
                        let mut next = lo;
                        for (&addr, d) in slots.keys().zip(depths) {
                            while next < addr { e.u(0); next += 4 }
                            e.u(d as u64); next += 4;
                        }
                        e.u(0);
                    }
                    self.stack.pop(); self.em.op(0x0B);
                }
                self.ind_tail(x, reg, stats);
            }
            Term::Trap => { self.em.addr64(last as i64); self.em.call(F_TRAP); self.em.op(0x00) }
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
    // A worker pool can spin on ordinary shared loads, without a syscall.
    // In cooperative mode poll the host periodically on a hot back edge.
    // Wasm locals survive JSPI suspension. No guest register is changed.
    fn poll(&mut self) {
        if !self.opts.cooperative { return }
        let e = &mut self.em;
        let ticks = e.new_local(I32);
        e.lget(ticks); e.i32c(1); e.op(0x6A); e.ltee(ticks);
        e.i32c(4095); e.op(0x71); e.op(0x45); e.op(0x04); e.op(0x40);
        e.i64c(-1); e.call(F_TRAP); e.op(0x0B);
    }
    fn do_tree(&mut self, x: usize, stats: &mut Stats) {
        let ys = self.kids[x].clone();
        if self.is_loop[x] {
            self.em.op(0x03); self.em.op(0x40); self.stack.push(Lab::Loop(x)); self.poll();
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
        self.em.op(0x03); self.em.op(0x40); self.stack.push(Lab::Other); self.poll();
        for _ in 0..n { self.em.op(0x02); self.em.op(0x40); self.stack.push(Lab::Blk(usize::MAX)); }
        let bb = self.bb; self.em.lget(bb); self.em.op(0x0E); self.em.u((n - 1) as u64); for k in 0..n { self.em.u(k as u64) }
        for k in 0..n {
            self.em.op(0x0B); self.stack.pop();
            self.emit_body(k, stats); self.emit_term(k, stats);
        }
        self.stack.pop(); self.em.op(0x0B);
    }
}


/// PIC modules: table slot k stands for guest address TBASE + 4k (one table shared by every loaded module; the host
/// places position-independent files in a code arena starting here)
const TBASE: u64 = 0x0010_0000;
/// index of the --count-calls counter global (after the imported globals in PIC modules); the loop-function
/// save globals (see REENTRY_PERIOD) follow it
fn g_calls(o: &Opts) -> u32 { if o.pic { NGLOBAL + 2 } else { NGLOBAL } }
fn g_jtsave(o: &Opts) -> u32 { g_calls(o) + 1 }
fn g_jksave(o: &Opts) -> u32 { g_calls(o) + 2 }
fn g_again(o: &Opts) -> u32 { g_calls(o) + 5 }

struct Opts { cooperative: bool, pic: bool, summaries: bool, reentry: bool, reentry_period: i32, fntrace: bool, count_calls: bool, no_share_tables: bool, regmem: bool, no_irr_fix: bool, lazy: bool, trust: bool, dispatch: bool, fuse: bool, tailcalls: bool, syms: bool, stats_only: bool, eager_flush: bool }

// Computed-goto interpreters (`goto *tbl[op]` at the end of every handler) give one indirect jump per handler, all
// through the same table: an all-to-all mesh with one entry per handler, which is irreducible. Route every such site
// through one shared dispatch block (copy the target into a local, jump to the block, br_table there). The block
// then dominates every handler and becomes the single loop header.
fn share_tables(p: &Prog, f: &Func) -> Option<Func> {
    // group Table sites whose target blocks overlap (union-find); a merged dispatch block covers the union of the
    // address->block maps, which is sound because the br_table selects by the actual target address
    let sites: Vec<usize> = f.blocks.iter().enumerate().filter(|(_, b)| matches!(b.term, Term::Table { .. })).map(|(k, _)| k).collect();
    if sites.len() < 2 { return None }
    let mut parent: Vec<usize> = (0..sites.len()).collect();
    fn find(p: &mut [usize], x: usize) -> usize { let mut r = x; while p[r] != r { r = p[r] } let mut y = x; while p[y] != r { let n = p[y]; p[y] = r; y = n } r }
    let mut owner: HashMap<usize, usize> = HashMap::new();
    for (i, &s) in sites.iter().enumerate() {
        let Term::Table { slots, .. } = &f.blocks[s].term else { unreachable!() };
        for blk in slots.values() { match owner.get(blk) { Some(&j) => { let (a, b) = (find(&mut parent, i), find(&mut parent, j)); parent[a] = b } None => { owner.insert(*blk, i); } } }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..sites.len() { let r = find(&mut parent, i); groups.entry(r).or_default().push(sites[i]) }
    if !groups.values().any(|v| v.len() >= 2) { return None }
    let mut g = f.clone();
    for (_, members) in groups.into_iter().filter(|(_, v)| v.len() >= 2) {
        let mut map: BTreeMap<u64, usize> = BTreeMap::new();
        for &s in &members {
            let Term::Table { slots, .. } = &f.blocks[s].term else { unreachable!() };
            map.extend(slots);
        }
        // indexed when every member indexes the same table (the usual computed goto: `goto *tbl[op]` everywhere)
        let ixs: Vec<Option<(&Ix, u64)>> = members.iter().map(|&s| match &f.blocks[s].term { Term::Table { ix: Some(x), .. } => p.tables.get(&(f.blocks[s].end - 4)).map(|t| (x, t.tbl)), _ => None }).collect();
        let ix = match ixs.first() { Some(Some((x0, t0))) if ixs.iter().all(|y| matches!(y, Some((x, t)) if t == t0 && x.ext == x0.ext && x.slots == x0.slots)) => Some((*x0).clone()), _ => None };
        let d = g.blocks.len();
        g.blocks.push(Block { start: 0, end: 0, term: Term::Table { reg: JT, slots: map, ix }, has_term_insn: false, succs: Vec::new() });
        for s in members { let Term::Table { reg, .. } = g.blocks[s].term else { unreachable!() }; g.blocks[s].term = Term::TableJump(reg, Edge::Blk(d)) }
    }
    recompute_succs(&mut g);
    Some(g)
}

/// per-function address-map data for --map: pc marks, glue spans, and the recovered CFG as a JSON fragment
#[derive(Default)]
struct FnMap { want: bool, marks: Vec<(u64, u32)>, spans: Vec<(u32, u32, u8)>, cfg: String }

/// Wasm function index of the first guest function (after the two imports and umulh, smulh, run)
const FBASE: u32 = 5;

/// What a call to a function may do to the register globals: `reads` are registers whose values at the call it may
/// observe (its live-ins, transitively through the functions it calls and tail-calls), `writes` registers it may
/// store (its definitions, transitively). Anything that can reach an indirect branch, a system call or an unknown
/// target gets ALL. At a direct call the caller then stores only dirty registers the callee reads, reloads only
/// registers it writes, and keeps the rest in locals across the call.
#[derive(Clone, Copy, PartialEq)]
struct Summ { reads: u128, writes: u128 }
impl Summ { const ALL: Summ = Summ { reads: ALLREGS, writes: ALLREGS }; }

/// one Wasm function to emit: a guest function (minus its loop function, if split) or a loop function
/// (`irr`: an irreducible region was repaired, for the address map)
struct Unit { f: Func, idx: u32, reenter: Option<(usize, u32)>, loop_fn: Option<u32>, is_loop: bool, irr: bool }

/// restructure guest function `f0` (shared jump tables, irreducible regions, loop function split) into the units to
/// emit; a loop function gets index `loop_base + *nloops`
fn plan_function(p: &Prog, mut f0: Func, fidx: &HashMap<u64, u32>, opts: &Opts, stats: &mut Stats, loop_base: u32, nloops: &mut u32) -> (Unit, Option<Unit>) {
    let idx = fidx[&f0.entry];
    if std::env::var("TIRU_BLOCKS").ok().and_then(|s| u64::from_str_radix(&s, 16).ok()) == Some(f0.entry) { for (k, b) in f0.blocks.iter().enumerate() { eprintln!("BLK {k} {:x}..{:x} {:?} succs {:?}", b.start, b.end, b.term, b.succs) } }
    if !opts.no_share_tables { if let Some(g) = share_tables(p, &f0) { stats.shared_tables += 1; f0 = g } }
    let irr = !opts.dispatch && !opts.no_irr_fix && !FnCtx::new(p, &f0, fidx, opts).structure();
    if irr {
        let r = fix_irreducible(&mut f0); recompute_succs(&mut f0);
        stats.irr_fixed += 1; stats.irr_dispatch_blocks += r;
    }
    let f = &f0;
    // can a loop function with entry block 0 (Term::Resume) and header `h` be emitted? (no flags live at the header,
    // reducible, `h` a loop header; none of this depends on the call summaries)
    let viable = |g: &Func, h: usize| { let mut c = FnCtx::new(p, g, fidx, opts); c.reenter = Some(h); c.resume = true; c.dataflow(0); c.structure() && c.reenter.is_some() && c.is_loop[h] };
    if opts.reentry && !opts.dispatch && !opts.eager_flush && !p.continuations.contains(&f.entry) {
        if let Some(h) = big_loop_header(f, REENTRY_MIN_BLOCKS) {
            if h == 0 && opts.tailcalls {
                // the function is its own loop function
                let g = restrict(f, 0, true);
                if viable(&g, 1) { stats.reentry_funcs += 1; return (Unit { f: g, idx, reenter: Some((1, idx)), loop_fn: None, is_loop: false, irr }, None) }
            } else if let Some(outer) = cut_loop(f, h) {
                let g = restrict(f, h, true);
                if viable(&g, 1) {
                    stats.reentry_funcs += 1;
                    let gi = loop_base + *nloops; *nloops += 1;
                    return (Unit { f: outer, idx, reenter: None, loop_fn: Some(gi), is_loop: false, irr }, Some(Unit { f: g, idx: gi, reenter: Some((1, gi)), loop_fn: None, is_loop: true, irr }));
                }
            }
        }
    }
    (Unit { f: f0, idx, reenter: None, loop_fn: None, is_loop: false, irr }, None)
}

fn unit_ctx<'a>(p: &'a Prog, u: &'a Unit, fidx: &'a HashMap<u64, u32>, opts: &'a Opts, summ: Option<&'a [Summ]>) -> FnCtx<'a> {
    let mut c = FnCtx::new(p, &u.f, fidx, opts);
    c.dispatch = opts.dispatch; c.em.fuse = opts.fuse; c.em.regmem = opts.regmem; c.em.pic = opts.pic; c.loop_fn = u.loop_fn; c.summ = summ;
    if let Some((h, i)) = u.reenter { c.reenter = Some(h); c.loop_idx = i; c.resume = true }
    // indexed dispatch: the table loads of blocks that end in an indexed table or jump to an indexed shared one
    let indexed_d: HashSet<usize> = u.f.blocks.iter().enumerate().filter(|(_, b)| matches!(b.term, Term::Table { reg: JT, ix: Some(_), .. })).map(|(k, _)| k).collect();
    for b in &u.f.blocks {
        let want = match &b.term { Term::Table { ix: Some(_), .. } => true, Term::TableJump(_, Edge::Blk(d)) => indexed_d.contains(d), Term::TableJump(_, Edge::Tail(LOOP_FN) | Edge::Via(..)) => true, _ => false };
        if want && b.start != 0 { if let Some(&(r, _, ld)) = p.tables.get(&(b.end - 4)).and_then(|t| t.index.as_ref()) { if ld >= b.start && ld < b.end { c.stash.insert(ld, r); } } }
    }
    c
}

/// register summaries of all units (indexed by Wasm index - FBASE): `writes` is a plain closure over the call graph;
/// `reads` is the least fixpoint of "live-ins under the current summaries, plus the callees' reads", recomputing a
/// unit's dataflow whenever a callee's summary grows
fn summarize(p: &Prog, units: &[&Unit], fidx: &HashMap<u64, u32>, opts: &Opts) -> Vec<Summ> {
    let n = units.len();
    let mut defs = vec![0u128; n]; let mut unknown = vec![false; n]; let mut callees: Vec<Vec<usize>> = vec![Vec::new(); n];
    let pos = |i: u32| (i - FBASE) as usize;
    for (k, u) in units.iter().enumerate() {
        debug_assert_eq!(u.idx, FBASE + k as u32);
        let add = |t: u64, cs: &mut Vec<usize>, unk: &mut bool| match if t == LOOP_FN { u.loop_fn } else { fidx.get(&t).copied() } { Some(i) => cs.push(pos(i)), None => *unk = true };
        let mut cs = Vec::new(); let mut unk = false; let mut d = 0u128;
        for b in &u.f.blocks {
            let mut a = b.start;
            while a < b.end {
                let inf = p.info(a); d |= inf.defs;
                // a system call gets its arguments as Wasm parameters and returns x0; the host reads no register
                // globals (only for the message after a trap)
                match inf.ctl { Ctl::Call(t) => { d |= X30; add(t, &mut cs, &mut unk) } Ctl::Svc => d |= 1, Ctl::CallReg(_) => unk = true, _ => {} }
                if !inf.ok { unk = true }
                a += 4;
            }
            match &b.term {
                // a resolved, bounded jump table falls back to an indirect jump only for its targets outside the
                // function (other functions' entries); anything else may go anywhere
                Term::Table { .. } if b.start != 0 => match p.tables.get(&(b.end - 4)) {
                    Some(t) if t.bounded => { for &x in &t.targets { if !u.f.blocks.iter().any(|bb| bb.start == x) { add(x, &mut cs, &mut unk) } } }
                    _ => unk = true,
                },
                Term::IndTail(_) | Term::Table { .. } | Term::Trap => unk = true,
                Term::Jump(Edge::Tail(t)) | Term::TableJump(_, Edge::Tail(t)) => add(*t, &mut cs, &mut unk),
                Term::Cond(x, y) => { for e in [x, y] { if let Edge::Tail(t) = e { add(*t, &mut cs, &mut unk) } } }
                _ => {}
            }
        }
        cs.sort(); cs.dedup(); cs.retain(|&c| c != k);
        defs[k] = d & ALLREGS; unknown[k] = unk; callees[k] = cs;
    }
    let mut callers: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (k, cs) in callees.iter().enumerate() { for &c in cs { callers[c].push(k) } }
    let mut s: Vec<Summ> = (0..n).map(|k| if unknown[k] { Summ::ALL } else { Summ { reads: 0, writes: defs[k] } }).collect();
    // writes: closure
    let mut changed = true;
    while changed { changed = false; for k in 0..n { let mut w = s[k].writes; for &c in &callees[k] { w |= s[c].writes } if w != s[k].writes { s[k].writes = w; changed = true } } }
    // reads: worklist
    let mut queued = vec![true; n]; let mut work: Vec<usize> = (0..n).rev().collect();
    while let Some(k) = work.pop() {
        queued[k] = false;
        if s[k] == Summ::ALL || s[k].reads == ALLREGS { continue }
        let mut c = unit_ctx(p, units[k], fidx, opts, Some(&s)); c.dataflow(s[k].writes);
        let mut r = s[k].reads | (c.entry_load & ALLREGS); for &cc in &callees[k] { r |= s[cc].reads }
        if r != s[k].reads { s[k].reads = r; for &cl in &callers[k] { if !queued[cl] { queued[cl] = true; work.push(cl) } } }
    }
    if std::env::var("TIRU_SUMM").is_ok() {
        let all = s.iter().filter(|x| **x == Summ::ALL).count(); let unk = unknown.iter().filter(|x| **x).count();
        eprintln!("SUMM units={} all={} unknown_direct={}", n, all, unk);
    }
    s
}

/// a loop function's emitted body: its guest entry (for names), body, block count and address-map data
struct LoopFn { entry: u64, body: Vec<u8>, blocks: usize, fm: FnMap }

/// emit the Wasm function body of a unit. Emission runs twice: the first pass counts accesses per local, the second
/// numbers the locals so that the 127 most used ones get one-byte indices and the declarations group by type.
fn emit_unit(p: &Prog, u: &Unit, fidx: &HashMap<u64, u32>, opts: &Opts, summ: Option<&[Summ]>, stats: &mut Stats, fm: &mut FnMap) -> Vec<u8> {
    // --stats-only stops before the body: one pass, nothing to number
    if opts.stats_only { return emit_unit_pass(p, u, fidx, opts, summ, stats, fm, None).0 }
    let (_, ltypes, counts) = emit_unit_pass(p, u, fidx, opts, summ, &mut Stats::default(), &mut FnMap::default(), None);
    let n = ltypes.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| (std::cmp::Reverse(counts[i]), i));
    let (hot, cold) = order.split_at_mut(n.min(127));
    hot.sort_by_key(|&i| (ltypes[i], i)); cold.sort_by_key(|&i| (ltypes[i], i));
    let mut remap = vec![0u32; n]; for (k, &i) in order.iter().enumerate() { remap[i] = k as u32 }
    let (body, _, _) = emit_unit_pass(p, u, fidx, opts, summ, stats, fm, Some(remap));
    body
}

#[allow(clippy::too_many_arguments)]
fn emit_unit_pass(p: &Prog, u: &Unit, fidx: &HashMap<u64, u32>, opts: &Opts, summ: Option<&[Summ]>, stats: &mut Stats, fm: &mut FnMap, remap: Option<Vec<u32>>) -> (Vec<u8>, Vec<u8>, Vec<u32>) {
    let f = &u.f;
    let mut c = unit_ctx(p, u, fidx, opts, summ);
    let ordered = remap.is_some(); c.em.remap = remap;
    c.dataflow(0);
    if opts.eager_flush {
        // ablation: flush and reload every register the function touches at every call
        let mut all = 0u128;
        for b in &f.blocks { let mut a = b.start; while a < b.end { let i = p.info(a); all |= (i.uses | i.defs) & !FLAGS; a += 4 } }
        all |= X30;
        for v in c.flush.values_mut().chain(c.reload.values_mut()).chain(c.term_flush.iter_mut()) { *v = all | (*v & FLAGS) }
        c.end_flush.fill(0); c.entry_load = all | (c.entry_load & FLAGS);
    }
    let reducible = c.structure();
    if !reducible { assert!(u.reenter.is_none(), "loop function became irreducible"); stats.irreducible += 1; c.dispatch = true; if std::env::var("TIRU_IRR").is_ok() { eprintln!("IRR {:x} blocks={}", f.entry, f.blocks.len()) } }
    if c.dispatch { stats.dispatch_funcs += 1 }
    if std::env::var("TIRU_REENTRY").is_ok() { if let Some((h, _)) = u.reenter { eprintln!("REENTRY {:x} blocks={} hdr={:x}", f.entry, f.blocks.len(), f.blocks[h].start) } }
    if p.continuations.contains(&f.entry) && !u.is_loop { c.resume(f.entry) }
    if opts.fntrace {
        // debug: ring buffer of (entry, x30) at 0x1000..0x21000, cursor at 0xFF8
        let e = &mut c.em; let t = e.new_local(I32);
        e.i32c(0xFF8); e.op(0x28); e.op(2); e.op(0); e.ltee(t);
        e.i32c(4); e.op(0x74); e.i32c(0x1000); e.op(0x6A); e.i64c(f.entry as i64); e.op(0x37); e.op(3); e.op(0);
        e.lget(t); e.i32c(4); e.op(0x74); e.i32c(0x1008); e.op(0x6A); e.sget(30); e.op(0x37); e.op(3); e.op(0);
        e.i32c(0xFF8); e.lget(t); e.i32c(1); e.op(0x6A); e.i32c(0x1FFF); e.op(0x71); e.op(0x36); e.op(2); e.op(0);
    }
    if opts.count_calls { let g = g_calls(opts); c.em.gget(g); c.em.i64c(1); c.em.op(0x7C); c.em.gset(g) }
    let el = c.entry_load; let s0 = c.em.c.len(); c.reload_regs(el, &mut Stats::default());
    if c.em.spans.last().is_some_and(|s| s.0 as usize == s0) { c.em.spans.last_mut().unwrap().2 = 4 }
    if c.reenter.is_some() { c.fuel = c.em.new_local(I32); c.em.i32c(opts.reentry_period); c.em.lset(c.fuel) }
    if el & TEMPS != 0 && p.true_entries.contains(&f.entry) && !u.is_loop { stats.temp_livein_true += 1 }
    if el & TEMPS != 0 { stats.temp_livein_funcs += 1; if std::env::var("TIRU_IRR").is_ok() { eprintln!("TEMPIN {:x} {:x}", f.entry, el & TEMPS) } }
    if opts.stats_only { if ordered { stats.insns += f.blocks.iter().map(|b| ((b.end - b.start) / 4) as u32).sum::<u32>() } return (Vec::new(), Vec::new(), Vec::new()) }
    if c.dispatch { c.emit_dispatch(stats) } else { c.do_tree(0, stats) }
    c.em.op(0x0B);
    // local declarations in final order, as runs of one type
    let mut decl: Vec<u8> = vec![0; c.em.ltypes.len()];
    for (i, &t) in c.em.ltypes.iter().enumerate() { decl[c.em.remap.as_ref().map_or(i, |m| m[i] as usize)] = t }
    let mut runs: Vec<(u32, u8)> = Vec::new();
    for &t in &decl { match runs.last_mut() { Some((k, rt)) if *rt == t => *k += 1, _ => runs.push((1, t)) } }
    let mut out = Em::new();
    out.u(runs.len() as u64);
    for (k, t) in &runs { out.u(*k as u64); out.op(*t) }
    // address map: guest pc -> byte offset inside this function body (locals header included)
    let hdr = out.c.len() as u32;
    if fm.want {
        fm.marks.extend(c.em.marks.iter().map(|&(a, o)| (a, o + hdr)));
        fm.spans.extend(c.em.spans.iter().map(|&(s, e, k)| (s + hdr, e + hdr, k)));
        // recovered control flow: blocks [start, end] relative to the entry (null for blocks the translator added),
        // terminator kind, loop header flag, successors; jump tables [br, anchor, targets, flags]
        let rel = |a: u64| if a == 0 { "null".to_string() } else { (a as i64 - f.entry as i64).to_string() };
        let mut o = String::from("\"bb\":[");
        let mut jt = String::new();
        for (k, b) in f.blocks.iter().enumerate() {
            let kind = match &b.term { Term::Jump(_) => "j", Term::Cond(..) => "c", Term::Table { .. } => "t", Term::IndTail(_) => "i", Term::Ret(_) => "r", Term::Trap => "x", Term::Halt => "h", Term::Switch(_) => "s", Term::TableJump(..) => "tj", Term::Resume(_) => "re" };
            let succ: Vec<String> = b.succs.iter().map(|s| s.to_string()).collect();
            if k > 0 { o.push(',') }
            o.push_str(&format!("[{},{},\"{}\",{},[{}]]", rel(b.start), rel(b.end), kind, c.is_loop.get(k).copied().unwrap_or(false) as u8, succ.join(",")));
            if b.has_term_insn && matches!(b.term, Term::Table { .. } | Term::TableJump(..)) {
                if let Some(t) = p.tables.get(&(b.end - 4)) {
                    let fl = (t.labelset as u8) | ((t.bounded as u8) << 1) | ((t.hoisted as u8) << 2) | ((t.absolute as u8) << 3) | ((matches!(b.term, Term::TableJump(..)) as u8) << 4);
                    if !jt.is_empty() { jt.push(',') }
                    jt.push_str(&format!("[{},{},{},{}]", b.end - 4 - f.entry, t.anchor_insn as i64 - f.entry as i64, t.targets.len(), fl));
                }
            }
        }
        o.push_str(&format!("],\"jt\":[{}],\"irr\":{},\"dispatch\":{}", jt, u.irr as u8, c.dispatch as u8));
        fm.cfg = o;
    }
    out.c.extend_from_slice(&c.em.c);
    let lt = std::mem::take(&mut c.em.ltypes); let lc = std::mem::take(&mut c.em.lcount);
    (out.c, lt, lc)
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

fn defaults() -> Opts {
    Opts { cooperative: false, pic: false, summaries: true, reentry: true, reentry_period: REENTRY_PERIOD, fntrace: false, count_calls: false, no_share_tables: false, regmem: false, no_irr_fix: false, lazy: false, trust: false, dispatch: false, fuse: true, tailcalls: true, syms: false, stats_only: false, eager_flush: false }
}

#[cfg(target_arch = "wasm32")]
mod browser;
#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 { eprintln!("usage: tiru <elf> [-o out.wasm] [--map map.json] [--no-names] [--no-pic] [--cooperative] [--stats-only] [--syms] [--count-calls] [--fntrace]\n       ablations: [--trust-abi] [--lazy-flush] [--eager-flush] [--dispatch] [--no-irr-fix] [--no-share-tables] [--no-fuse] [--no-tailcalls] [--no-summaries] [--no-reentry] [--reentry-period N] [--regmem]\n       prints translation statistics as JSON on stdout (the host needs its entry and brk)"); std::process::exit(2) }
    let mut opts = defaults();
    let mut outp: Option<String> = None; let mut mapp: Option<String> = None; let mut names = true; let mut no_pic = false;
    let mut k = 2;
    while k < args.len() {
        match args[k].as_str() { "--cooperative" => opts.cooperative = true, "-o" => { outp = Some(args[k + 1].clone()); k += 1 } "--map" => { mapp = Some(args[k + 1].clone()); k += 1 } "--names" => names = true, "--no-pic" => no_pic = true, "--no-names" => names = false, "--dispatch" => opts.dispatch = true, "--trust-abi" => opts.trust = true, "--lazy-flush" => opts.lazy = true, "--no-irr-fix" => opts.no_irr_fix = true, "--regmem" => opts.regmem = true, "--no-fuse" => opts.fuse = false, "--no-tailcalls" => opts.tailcalls = false, "--no-reentry" => opts.reentry = false, "--no-summaries" => opts.summaries = false, "--reentry-period" => { opts.reentry_period = args[k + 1].parse().expect("--reentry-period N"); k += 1 }
            "--syms" => opts.syms = true, "--fntrace" => opts.fntrace = true, "--stats-only" => opts.stats_only = true, "--eager-flush" => opts.eager_flush = true, "--no-share-tables" => opts.no_share_tables = true, "--count-calls" => opts.count_calls = true, x => { eprintln!("unknown arg {}", x); std::process::exit(2) } }
        k += 1;
    }
    let stats_only = opts.stats_only;
    let (module, stats) = translate(std::fs::read(&args[1]).expect("read"), opts, names, no_pic, mapp, &args[1]);
    if !stats_only { if let Some(o) = outp { std::fs::write(o, module).expect("write"); } }
    print!("{stats}");
}

fn translate(bytes: Vec<u8>, mut opts: Opts, names: bool, no_pic: bool, mapp: Option<String>, file: &str) -> (Vec<u8>, String) {
    #[cfg(not(target_arch = "wasm32"))]
    let t0 = std::time::Instant::now();
    #[cfg(not(target_arch = "wasm32"))]
    let elapsed = || t0.elapsed();
    #[cfg(target_arch = "wasm32")]
    let elapsed = || std::time::Duration::ZERO; // browser measures the entire call
    let elf = Elf::parse(bytes).expect("parse");
    // position-independent files (shared objects, PIEs) and dynamically linked executables are loaded by the guest's
    // own dynamic linker at a base chosen at run time: translate them in PIC mode
    if !no_pic && (elf.etype == 3 || elf.interp) { opts.pic = true }
    let lo = elf.segs.iter().filter(|s| s.flags & 1 != 0).map(|s| s.vaddr).min().expect("no exec segment");
    let hi = elf.segs.iter().filter(|s| s.flags & 1 != 0).map(|s| s.vaddr + s.filesz).max().unwrap();
    let lo = lo & !3; let hi = (hi + 3) & !3;
    let mut p = Prog { elf, lo, hi, infos: Vec::new(), tables: HashMap::new(), unresolved_tablelike: Vec::new(), true_entries: HashSet::new(), flags: FlagFlow::default(), halt_after: HashSet::new(), pads: HashMap::new(), continuations: HashSet::new() };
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
    if std::env::var("TIRU_TABLES").is_ok() { let mut v: Vec<_> = p.tables.iter().collect(); v.sort_by_key(|x| *x.0); for (a, t) in v { eprintln!("TABLE site={:x} labelset={} tbl={:x} esize={} n={} bounded={} abs={} hoisted={} first={:x} last={:x} index={:?}", a, t.labelset, t.tbl, t.esize, t.targets.len(), t.bounded, t.absolute, t.hoisted, t.targets[0], t.targets[t.targets.len() - 1], t.index) } }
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
                None if !targets.is_empty() => { n_labelset += 1; p.tables.insert(a, Table { labelset: true, targets, tbl: 0, esize: 8, absolute: false, bounded: false, hoisted: false, anchor_insn: 0, index: None }); }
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
        else { for j in k + 1..(k + 16).min(p.infos.len()) { let w = p.infos[j].word; if w & 0xFFC0_0000 == 0x9100_0000 && ((w >> 5) & 31) as u8 == r { let t = v + ((w >> 10) & 0xFFF) as u64; if p.intext(t) && p.info(t).ok && !anchors.contains(&a) && seeds.insert(t) { n_code_taken += 1 } } if (p.infos[j].defs >> r) & 1 == 1 { break } } }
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
    let mut taken: HashSet<u64> = seeds.iter().copied().collect();
    let mut true_entries = taken.clone(); true_entries.extend(calls.iter().copied());
    // Zig strips the symbol table at -Os/-Oz. Recognise musl's setjmp by the stores of
    // x19..x30 and SP into the jmp_buf at x0, so longjmp still has a continuation.
    const SAVE_CONTEXT: [u32; 8] = [
        0xa9005013, 0xa9015815, 0xa9026017, 0xa9036819,
        0xa904701b, 0xa905781d, 0x910003e2, 0xf9003402,
    ];
    for &t in &calls {
        if p.intext(t) && p.infos[((t - lo) / 4) as usize..].iter().take(SAVE_CONTEXT.len()).map(|i| i.word).eq(SAVE_CONTEXT) {
            setjmp_fns.insert(t);
        }
    }
    // return sites of setjmp become entry points so a longjmp can re-enter there
    for k in 0..p.infos.len() { if let Ctl::Call(t) = p.infos[k].ctl { if p.infos[k].ok && setjmp_fns.contains(&t) { let r = lo + 4 * k as u64 + 4; if p.intext(r) { p.continuations.insert(r); seeds.insert(r); } } } }
    // the instruction after `svc` with x8 = SYS_clone is where a new thread starts (the host runs threads from there)
    for k in 0..p.infos.len() {
        if !p.infos[k].ok || !matches!(p.infos[k].ctl, Ctl::Svc) { continue }
        let mut j = k;
        while j > 0 && k - j < 8 { j -= 1; let i = &p.infos[j]; if !i.ok || !matches!(i.ctl, Ctl::Next) { break } if (i.defs >> 8) & 1 == 1 { if i.word & 0x7FFF_FFFF == 0x5280_1B88 { let r = lo + 4 * k as u64 + 4; if p.intext(r) { seeds.insert(r); } } break } }
    }
    // C++ landing pads (the unwinder branches to them)
    let pads = p.elf.landing_pads(); let mut n_pads = 0;
    for &(start, end, a) in &pads { if p.intext(a) && p.info(a).ok && start & 3 == 0 {
        if seeds.insert(a) { n_pads += 1 }
        p.continuations.insert(a);
        for pc in (start.max(lo)..end.min(hi)).step_by(4) {
            if matches!(p.info(pc).ctl, Ctl::Call(_) | Ctl::CallReg(_)) { p.pads.insert(pc + 4, a); }
        }
    } }
    let mut fde_unreferenced = 0;
    if use_fde { for f in &p.elf.fdes { if p.intext(f.0) && p.info(f.0).ok { if !true_entries.contains(&f.0) { fde_unreferenced += 1 } seeds.insert(f.0); } } }
    p.true_entries = true_entries;
    let (funcs, noret) = discover(&p, &seeds, &noret_seed, &mut stats);
    let _ = &noret;
    for table in p.tables.values() { taken.extend(table.targets.iter().copied()); }
    p.flags = FlagFlow::analyze(&funcs, &taken, |a| p.info(a));
    let t_analysis = elapsed();
    stats.funcs = funcs.len() as u32;
    let fbase = FBASE;
    let fidx: HashMap<u64, u32> = funcs.iter().enumerate().map(|(k, f)| (f.entry, fbase + k as u32)).collect();
    if let Ok(mp) = std::env::var("TIRU_MAP") { let mut o = String::new(); for (k, f) in funcs.iter().enumerate() { o.push_str(&format!("{} {:x} {}\n", fbase as usize + k, f.entry, f.blocks.len())) } std::fs::write(mp, o).unwrap(); }
    // Count reachable instructions before planning consumes the original blocks.
    let mut reach_bad: BTreeMap<u32, u32> = BTreeMap::new();
    let mut reach_insns = 0u64;
    let mut br_plt = 0; let mut br_total = 0; let mut br_table = 0; let mut br_tail = 0; let mut tbl_bounded = 0; let mut tbl_hoisted = 0; let mut tbl_abs = 0; let mut fn_with_table = 0; let mut fn_with_blr = 0; let mut blr_total = 0;
    let mut br_tablelike_unres = 0;
    let unres: HashSet<u64> = p.unresolved_tablelike.iter().copied().collect();
    for f in &funcs {
        let mut has_t = false; let mut has_br = false; let mut has_blr = false;
        for b in &f.blocks {
            stats.blocks += 1;
            let mut a = b.start; while a < b.end {
                let i = p.info(a); reach_insns += 1;
                if !i.ok { *reach_bad.entry(i.word).or_insert(0) += 1 }
                else if matches!(i.ctl, Ctl::CallReg(_)) { blr_total += 1; has_blr = true }
                a += 4;
            }
            match &b.term { Term::Table { .. } => { br_total += 1; br_table += 1; has_t = true; has_br = true; let t = &p.tables[&(b.end - 4)]; if t.bounded { tbl_bounded += 1 } if t.hoisted { tbl_hoisted += 1 } if t.absolute { tbl_abs += 1 } }
                Term::IndTail(_) => { br_total += 1; if plt.contains(&f.entry) { br_plt += 1 } else { br_tail += 1; if std::env::var("TIRU_BR").is_ok() { eprintln!("BRU {:x}", b.end - 4) } } has_br = !plt.contains(&f.entry); if unres.contains(&(b.end - 4)) { br_tablelike_unres += 1 } } _ => {} }
        }
        if has_t { fn_with_table += 1 } if has_br { stats.funcs_with_br += 1 } if has_blr { fn_with_blr += 1 }
        stats.max_blocks = stats.max_blocks.max(f.blocks.len() as u32);
    }
    // emit
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    // Assembly and address maps need only the original entry and block count.
    let entries: Vec<_> = funcs.iter().map(|f| (f.entry, f.blocks.len())).collect();
    let pref = &p; let fref = funcs; let fidxr = &fidx; let optr = &opts; let wantmap = mapp.is_some();
    let loop_base = fbase + entries.len() as u32;
    let emit = move || {
            let mut stats = stats; let mut nloops = 0u32;
            let mut units: Vec<Unit> = Vec::new(); let mut lunits: Vec<Unit> = Vec::new();
            for f in fref { let (u, l) = plan_function(pref, f, fidxr, optr, &mut stats, loop_base, &mut nloops); units.push(u); lunits.extend(l) }
            let all: Vec<&Unit> = units.iter().chain(lunits.iter()).collect();
            let summ = if optr.summaries && !optr.eager_flush { Some(summarize(pref, &all, fidxr, optr)) } else { None };
            let mut bodies = Vec::new(); let mut fmarks = Vec::new(); let mut loops: Vec<LoopFn> = Vec::new();
            for u in &all {
                let mut m = FnMap { want: wantmap, ..Default::default() };
                let b = emit_unit(pref, u, fidxr, optr, summ.as_deref(), &mut stats, &mut m);
                stats.code_bytes += b.len() as u64; stats.max_body_bytes = stats.max_body_bytes.max(b.len() as u32);
                if u.is_loop { loops.push(LoopFn { entry: u.f.entry, body: b, blocks: u.f.blocks.len(), fm: m }) } else { bodies.push(b); fmarks.push(m) }
            }
            (bodies, stats, fmarks, loops)
    };
    #[cfg(not(target_arch = "wasm32"))]
    let emit = || std::thread::scope(|sc| std::thread::Builder::new().stack_size(1 << 30).spawn_scoped(sc, emit).unwrap().join().unwrap());
    let (bodies2, mut stats, fmarks, loops) = emit();
    bodies.extend(bodies2);
    drop(p.infos);
    let t_emit = elapsed();
    let mut module: Vec<u8> = b"\0asm\x01\0\0\0".to_vec();
    if !opts.stats_only {
        let ntab = (hi - lo) / 4;
        let mut e = Em::new();
        // types
        e.u(4);
        e.op(0x60); e.u(0); e.u(0);
        e.op(0x60); e.u(7); for _ in 0..7 { e.op(I64) } e.u(1); e.op(I64);
        e.op(0x60); e.u(1); e.op(I64); e.u(0);
        e.op(0x60); e.u(2); e.op(I64); e.op(I64); e.u(1); e.op(I64);
        section(&mut module, 1, &e.c);
        let gtype = |g: u32| if (g as usize) < NREG { regtype(g as usize) } else { I64 };
        if !opts.pic {
            let mut e = Em::new(); e.u(2); name(&mut e, "env"); name(&mut e, "sys"); e.op(0); e.u(1); name(&mut e, "env"); name(&mut e, "trap"); e.op(0); e.u(2);
            section(&mut module, 2, &e.c);
        } else {
            // PIC: memory, the indirect-call table and the guest register file are shared by every module of the
            // process, so they are imports; `base` and `toff` say where the loader placed this file
            let mut e = Em::new(); e.u(2 + 2 + NGLOBAL as u64 + 2);
            name(&mut e, "env"); name(&mut e, "sys"); e.op(0); e.u(1); name(&mut e, "env"); name(&mut e, "trap"); e.op(0); e.u(2);
            name(&mut e, "env"); name(&mut e, "mem"); e.op(2); e.op(0); e.u(0);
            name(&mut e, "env"); name(&mut e, "tbl"); e.op(1); e.op(0x70); e.op(0); e.u(0);
            for g in 0..NGLOBAL { name(&mut e, "env"); name(&mut e, &format!("g{}", g)); e.op(3); e.op(gtype(g)); e.op(1) }
            name(&mut e, "env"); name(&mut e, "base"); e.op(3); e.op(I64); e.op(0);
            name(&mut e, "env"); name(&mut e, "toff"); e.op(3); e.op(I32); e.op(0);
            section(&mut module, 2, &e.c);
        }
        let mut e = Em::new(); e.u(3 + (entries.len() + loops.len()) as u64); e.u(3); e.u(3); e.u(0); for _ in 0..entries.len() + loops.len() { e.u(0) }
        section(&mut module, 3, &e.c);
        // the module's own globals after the register file (own or imported): guest call counter (--count-calls),
        // then the loop-function save globals (g_jtsave, g_jksave)
        let driver = !opts.tailcalls && !loops.is_empty();
        let own_count = 3 + 2 * u64::from(driver || !p.continuations.is_empty());
        let own_globals = |e: &mut Em| {
            for _ in 0..own_count { e.op(I64); e.op(1); e.i64c(0); e.op(0x0B); }
            if driver { e.op(I32); e.op(1); e.i32c(0); e.op(0x0B) }
        };
        if !opts.pic {
            let mut e = Em::new(); e.u(1); e.op(0x70); e.op(0); e.u(ntab);
            section(&mut module, 4, &e.c);
            let mut e = Em::new(); e.u(1); e.op(1); e.u(4096); e.u(65536);
            section(&mut module, 5, &e.c);
            let mut e = Em::new(); e.u(NGLOBAL as u64 + own_count + driver as u64);
            for g in 0..NGLOBAL { let t = gtype(g); e.op(t); e.op(1);
                match t { I32 => e.i32c(0), F64 => { e.op(0x44); e.ops(&0f64.to_le_bytes()) } _ => e.i64c(0) } e.op(0x0B); }
            own_globals(&mut e); section(&mut module, 6, &e.c);
            let mut e = Em::new(); e.u(4 + NGLOBAL as u64);
            name(&mut e, "mem"); e.op(2); e.u(0); name(&mut e, "tbl"); e.op(1); e.u(0); name(&mut e, "run"); e.op(0); e.u(4);
            for g in 0..NGLOBAL { name(&mut e, &format!("g{}", g)); e.op(3); e.u(g as u64) }
            name(&mut e, "calls"); e.op(3); e.u(g_calls(&opts) as u64);
            section(&mut module, 7, &e.c);
            let mut e = Em::new(); e.u(entries.len() as u64);
            for (k, &(entry, _)) in entries.iter().enumerate() { e.op(0); e.i32c(((entry - lo) / 4) as i32); e.op(0x0B); e.u(1); e.u(fbase as u64 + k as u64) }
            section(&mut module, 9, &e.c);
        } else {
            let mut e = Em::new(); e.u(own_count + driver as u64); own_globals(&mut e); section(&mut module, 6, &e.c);
            let mut e = Em::new(); e.u(2);
            name(&mut e, "run"); e.op(0); e.u(4); name(&mut e, "calls"); e.op(3); e.u(g_calls(&opts) as u64);
            section(&mut module, 7, &e.c);
            // one active segment per function at toff + entry/4 (extended constant expression)
            let mut e = Em::new(); e.u(entries.len() as u64);
            for (k, &(entry, _)) in entries.iter().enumerate() { e.op(0); e.gget(G_TOFF); e.i32c((entry / 4) as i32); e.op(0x6A); e.op(0x0B); e.u(1); e.u(fbase as u64 + k as u64) }
            section(&mut module, 9, &e.c);
        }
        // code
        let mut e = Em::new(); e.u(3 + (entries.len() + loops.len()) as u64);
        for b in [helper_umulh(false), helper_umulh(true)] { e.u(b.len() as u64); e.ops(&b) }
        let mut r = Em::new(); r.u(0);
        r.regmem = opts.regmem; r.op(0x03); r.op(0x40); r.sget(G_PC); r.i64c(if opts.pic { TBASE } else { lo } as i64); r.op(0x7D); r.i64c(2); r.op(0x88); r.op(0xA7); r.op(0x11); r.u(0); r.u(0); r.op(0x0C); r.u(0); r.op(0x0B); r.op(0x0B);
        e.u(r.c.len() as u64); e.ops(&r.c);
        let mut body_at: Vec<usize> = Vec::new(); // offset of each guest function body inside the code section payload
        for b in bodies.iter().chain(loops.iter().map(|l| &l.body)) { e.u(b.len() as u64); body_at.push(e.c.len()); e.ops(b) }
        let mut sz = Em::new(); sz.u(e.c.len() as u64);
        let payload0 = module.len() + 1 + sz.c.len(); // module-absolute offset of the code section payload
        section(&mut module, 10, &e.c);
        let fname = |entry: u64| p.elf.symnames.get(&entry).cloned().unwrap_or_else(|| format!("sub_{entry:x}"));
        if names {
            // standard "name" custom section, subsection 1 (function names): devtools and stack traces show guest symbols
            let mut sub = Em::new(); sub.u(3 + (entries.len() + loops.len()) as u64);
            for (i, n) in [(2u64, "umulh"), (3, "smulh"), (4, "run")] { sub.u(i); name(&mut sub, n) }
            for (k, &(entry, _)) in entries.iter().enumerate() { sub.u(fbase as u64 + k as u64); name(&mut sub, &fname(entry)) }
            let ename = |a: u64| p.elf.symnames.get(&a).cloned().unwrap_or_else(|| format!("sub_{:x}", a));
            for (k, l) in loops.iter().enumerate() { sub.u((loop_base + k as u32) as u64); name(&mut sub, &format!("{}.loop", ename(l.entry))) }
            let mut body = Em::new(); name(&mut body, "name"); body.op(1); body.u(sub.c.len() as u64); body.ops(&sub.c);
            section(&mut module, 0, &body.c);
        }
        if let Some(mp) = &mapp {
            // JSON address map. Per function: wasm index, guest entry, symbol, module-absolute body start/end,
            // and pairs [guest pc - entry, wasm offset - body start] in emission order.
            let mut o = String::from("{\"version\":2,\"text_lo\":"); o.push_str(&format!("{},\"text_hi\":{},\"funcs\":[\n", lo, hi));
            let mapfrag = |o: &mut String, m: &FnMap, entry: u64| {
                let ps: Vec<String> = m.marks.iter().map(|&(a, off)| format!("{},{}", a as i64 - entry as i64, off)).collect();
                o.push_str(&ps.join(","));
                o.push_str("],\"spans\":[");
                let sp: Vec<String> = m.spans.iter().map(|(s, e, kd)| format!("{},{},{}", s, e, kd)).collect();
                o.push_str(&sp.join(","));
                o.push_str("],"); o.push_str(&m.cfg);
            };
            for (k, &(entry, _)) in entries.iter().enumerate() {
                let start = payload0 + body_at[k]; let end = start + bodies[k].len();
                o.push_str(&format!("{{\"idx\":{},\"entry\":{},\"name\":\"{}\",\"start\":{},\"end\":{},\"blocks\":{},\"pairs\":[", fbase as usize + k, entry, fname(entry).replace('"', ""), start, end, entries[k].1));
                mapfrag(&mut o, &fmarks[k], entry);
                o.push_str(if k + 1 < entries.len() + loops.len() { "},\n" } else { "}\n" });
            }
            // loop functions (split off a guest function, see REENTRY_PERIOD): same entry, name with ".loop"
            for (j, l) in loops.iter().enumerate() {
                let k = entries.len() + j; let start = payload0 + body_at[k]; let end = start + l.body.len();
                let nm = p.elf.symnames.get(&l.entry).cloned().unwrap_or_else(|| format!("sub_{:x}", l.entry)).replace('"', "");
                o.push_str(&format!("{{\"idx\":{},\"entry\":{},\"name\":\"{}.loop\",\"start\":{},\"end\":{},\"blocks\":{},\"loop\":1,\"pairs\":[", loop_base as usize + j, l.entry, nm, start, end, l.blocks));
                mapfrag(&mut o, &l.fm, l.entry);
                o.push_str(if j + 1 < loops.len() { "},\n" } else { "}\n" });
            }
            o.push_str("]}\n");
            std::fs::write(mp, o).expect("write map");
        }
    }
    let t_total = elapsed();
    stats.bad_insns = bad_words.values().sum();
    stats.bad_words = bad_words;
    let brk = p.elf.segs.iter().map(|s| s.vaddr + s.memsz).max().unwrap();
    let mut json = String::new();
    macro_rules! println { ($($arg:tt)*) => {{ use std::fmt::Write; writeln!(json, $($arg)*).unwrap() }} }
    println!("{{");
    println!("  \"pic\": {}, \"tbase\": {}, \"interp\": {},", opts.pic, TBASE, p.elf.interp);
    if opts.cooperative { println!("  \"cooperative\": true,"); }
    println!("  \"regmem\": {}, \"file\": \"{}\", \"etype\": {}, \"text_lo\": {}, \"text_hi\": {}, \"entry\": {}, \"brk\": {}, \"phoff\": {}, \"phnum\": {}, \"phent\": {},", opts.regmem, file, p.elf.etype, lo, hi, p.elf.entry, brk, p.elf.phoff, p.elf.phnum, p.elf.phent);
    println!("  \"text_words\": {}, \"undecodable_words_linear\": {}, \"reachable_insns\": {}, \"reachable_unsupported\": {}, \"reachable_unsupported_distinct\": {},", total_words, stats.bad_insns, reach_insns, reach_bad.values().sum::<u32>(), reach_bad.len());
    println!("  \"funcs\": {}, \"blocks\": {}, \"max_blocks_in_func\": {}, \"discovery_rounds\": {}, \"seeds_code_taken\": {}, \"seeds_data_taken\": {}, \"direct_call_targets\": {},", stats.funcs, stats.blocks, stats.max_blocks, stats.discovery_rounds, n_code_taken, n_data_taken, calls.len());
    println!("  \"br_total\": {}, \"br_jump_table\": {}, \"tables_labelset\": {}, \"fdes\": {}, \"fde_unreferenced\": {}, \"landing_pads\": {}, \"halt_after_calls\": {}, \"br_plt\": {}, \"noreturn_funcs\": {}, \"br_tail_or_unknown\": {}, \"br_tablelike_unresolved\": {}, \"tables_bounded\": {}, \"tables_hoisted_base\": {}, \"tables_absolute\": {}, \"funcs_with_br\": {}, \"funcs_with_table\": {}, \"blr_total\": {}, \"funcs_with_blr\": {},", br_total, br_table, n_labelset, p.elf.fdes.len(), fde_unreferenced, n_pads, p.halt_after.len(), br_plt, stats.noreturn_funcs, br_tail, br_tablelike_unres, tbl_bounded, tbl_hoisted, tbl_abs, stats.funcs_with_br, fn_with_table, blr_total, fn_with_blr);
    println!("  \"irreducible_funcs\": {}, \"irreducible_repaired\": {}, \"irr_dispatch_blocks\": {}, \"dispatch_funcs\": {}, \"calls\": {}, \"callregs\": {}, \"flush_regs\": {}, \"reload_regs\": {}, \"temp_livein_funcs\": {}, \"temp_livein_true_entries\": {}, \"plt_stubs\": {}, \"noret_rounds\": {}, \"shared_table_funcs\": {}, \"reentry_funcs\": {}, \"max_table_slots\": {}, \"max_body_bytes\": {},", stats.irreducible + stats.irr_fixed, stats.irr_fixed, stats.irr_dispatch_blocks, stats.dispatch_funcs, stats.calls, stats.callregs, stats.flush_regs, stats.reload_regs, stats.temp_livein_funcs, stats.temp_livein_true, stats.plt_stubs, stats.noret_rounds, stats.shared_tables, stats.reentry_funcs, stats.max_table_slots, stats.max_body_bytes);
    println!("  \"wasm_bytes\": {}, \"code_bytes\": {}, \"text_bytes\": {}, \"ms_analysis\": {:.1}, \"ms_emit\": {:.1}, \"ms_total\": {:.1}", module.len(), stats.code_bytes, hi - lo, t_analysis.as_secs_f64() * 1e3, (t_emit - t_analysis).as_secs_f64() * 1e3, t_total.as_secs_f64() * 1e3);
    println!("}}");
    if std::env::var("TIRU_BAD").is_ok() {
        let mut v: Vec<(u32, u32)> = reach_bad.into_iter().collect(); v.sort_by(|a, b| b.1.cmp(&a.1));
        for (w, c) in v.iter().take(400) { eprintln!("BAD {:08x} x{}", w, c) }
    }
    (module, json)
}

// round 6: instruction words to instrument with a coverage probe (TIRU_COV names a file of hex words, one per line)
fn cov_words() -> &'static HashSet<u32> {
    static S: std::sync::OnceLock<HashSet<u32>> = std::sync::OnceLock::new();
    S.get_or_init(|| match std::env::var("TIRU_COV") {
        Ok(p) => std::fs::read_to_string(p).unwrap_or_default().split_whitespace().filter_map(|w| u32::from_str_radix(w, 16).ok()).collect(),
        Err(_) => HashSet::new(),
    })
}

#[cfg(test)]
mod tests;
