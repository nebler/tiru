//! ELF loading: segments, dynamic relocations, symbols and unwind ranges.
//!
//! The kernel needs only the ELF header and the program headers to run a file, so only those can make parsing fail.
//! Section headers, symbols, dynamic tables and unwind tables are hints for the translator: a part of them that is
//! missing or malformed is ignored.
use crate::eh_frame;
use crate::error::Error;
use crate::reader::BinaryReader;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

pub(crate) const ET_EXEC: u16 = 2;
pub(crate) const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub(crate) const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PHDR_SIZE: u16 = 56;
/// Linux runs no file with more than 64 KiB of program headers
const MAX_PHNUM: u16 = u16::MAX / PHDR_SIZE;

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_DYNSYM: u32 = 11;
const SHF_EXECINSTR: u64 = 4;
const SHDR_SIZE: u16 = 64;

const DT_PLTRELSZ: u64 = 2;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_JMPREL: u64 = 23;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;

const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;
const R_AARCH64_IRELATIVE: u32 = 1032;

const STT_FUNC: u8 = 2;
const STT_GNU_IFUNC: u8 = 10;
const SYM_SIZE: usize = 24;
const RELA_SIZE: usize = 24;
/// Tables that overlap in the file could make a small one cost much memory and time. No well-formed file has its contents
/// in tables or segments this many times over.
const MAX_OVERLAP: u64 = 4;
/// longer symbol names are ignored
const MAX_NAME: usize = 1 << 16;

/// an executable PT_LOAD layout wider than this must be at least a quarter code (see `Error::SparseText`)
const SPARSE_TEXT_MIN: u64 = 16 << 20;

const SETJMP_NAMES: &[&str] = &["setjmp", "_setjmp", "__setjmp", "sigsetjmp", "__sigsetjmp"];
pub(crate) fn is_setjmp(name: &str) -> bool {
    SETJMP_NAMES.contains(&name)
}

/// Go runtime stack-split and goroutine-switch helpers that save x30 and resume callers via `runtime.gogo` (`br`).
/// They must be treated as returning during noreturn analysis even though their own CFG ends in `newstack`/`badmcall2`.
const GO_RETURNING_NAMES: &[&str] = &[
    "runtime.morestack",
    "runtime.morestack.abi0",
    "runtime.morestack_noctxt",
    "runtime.morestack_noctxt.abi0",
    "runtime.mcall",
    "runtime.mcall.abi0",
    "runtime.systemstack_switch",
    "runtime.systemstack_switch.abi0",
];
fn is_go_returning(name: &str) -> bool {
    GO_RETURNING_NAMES.contains(&name)
        || name == "runtime.gopanic"
        || name == "runtime.gopanic.abi0"
        || name.starts_with("runtime.panic")
}

/// Go pclntab magic numbers (Go 1.20+ and Go 1.18–1.19).
const GOPCLNTAB_MAGIC_120: u32 = 0xffff_fff1;
const GOPCLNTAB_MAGIC_118: u32 = 0xffff_fff0;

/// a PT_LOAD segment; its file range lies inside the file and its address range does not wrap
pub(crate) struct Seg {
    pub(crate) vaddr: u64,
    pub(crate) off: u64,
    pub(crate) filesz: u64,
    pub(crate) memsz: u64,
    pub(crate) flags: u32,
}

impl Seg {
    pub(crate) fn executable(&self) -> bool {
        self.flags & PF_X != 0
    }
    /// end of the part backed by the file
    pub(crate) fn file_end(&self) -> u64 {
        self.vaddr + self.filesz
    }
}

/// one entry of a table of address-sized relocations: where, and the link-time value stored there
type Relative = (u64, u64);

pub(crate) struct Elf<'a> {
    bytes: &'a [u8],
    pub(crate) segs: Vec<Seg>,
    pub(crate) entry: u64,
    pub(crate) etype: u16,
    pub(crate) phoff: u64,
    pub(crate) phnum: u16,
    pub(crate) phent: u16,
    /// has a PT_INTERP segment: a dynamic linker loads this program
    pub(crate) interp: bool,
    pub(crate) has_dynamic: bool,
    /// R_AARCH64_RELATIVE and DT_RELR relocations, in file order and by address
    pub(crate) relative: Vec<Relative>,
    pub(crate) relmap: HashMap<u64, u64>,
    /// GOT slots of lazily bound functions, with the function's name
    pub(crate) jmpslots: HashMap<u64, Cow<'a, str>>,
    /// address ranges of executable sections (empty without section headers)
    pub(crate) xsecs: Vec<(u64, u64)>,
    /// function address ranges from the unwind tables, sorted
    pub(crate) fdes: Vec<(u64, u64)>,
    /// address range of .eh_frame
    eh_frame: Option<(u64, u64)>,
    /// functions defined in .symtab and in .dynsym
    pub(crate) funcsyms: Vec<u64>,
    pub(crate) dynfuncs: Vec<u64>,
    pub(crate) symnames: HashMap<u64, Cow<'a, str>>,
    pub(crate) setjmp_syms: Vec<u64>,
    /// true when a valid Go `.gopclntab` section was parsed (goroutines switch stacks via `gogo`)
    pub(crate) is_go: bool,
    /// Go runtime helpers (`morestack*`, `mcall`, `gopanic`, etc.) that resume their callers via `gogo`
    pub(crate) go_returning: HashSet<u64>,
    /// addresses of `runtime.deferreturn` (Go `runtime.recovery` jumps directly to `bl runtime.deferreturn` sites)
    pub(crate) go_deferreturn: HashSet<u64>,
    /// extra Go entry points seeded directly in discovery (`runtime.goexit+4`, `_func.deferreturn` sites,
    /// and `.gopclntab` function entries when `.eh_frame` already populated `fdes`)
    pub(crate) go_entries: Vec<u64>,
    /// address of `runtime.text` from `.symtab` (used when `.gopclntab`'s `textStart` is 0, e.g. cgo static binaries)
    go_text_start: Option<u64>,
    /// ifunc resolvers of a static binary
    pub(crate) irel: Vec<u64>,
    sections: Vec<Section<'a>>,
}

#[derive(Clone)]
struct Section<'a> {
    name: &'a [u8],
    ty: u32,
    flags: u64,
    addr: u64,
    off: u64,
    size: u64,
    link: usize,
}

impl<'a> Elf<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Elf<'a>, Error> {
        if bytes.get(..4) != Some(b"\x7fELF") {
            return Err(Error::NotElf);
        }
        let mut r = BinaryReader::at(bytes, 4);
        expect("EI_CLASS", r.u8()?.into(), 2, "2 (64-bit)")?;
        expect("EI_DATA", r.u8()?.into(), 1, "1 (little-endian)")?;
        let mut r = BinaryReader::at(bytes, 16);
        let etype = r.u16()?;
        expect("e_machine", r.u16()?.into(), EM_AARCH64.into(), "183 (AArch64)")?;
        if etype != ET_EXEC && etype != ET_DYN {
            let expected = "2 (executable) or 3 (shared object)";
            return Err(Error::Unsupported { field: "e_type", value: etype.into(), expected });
        }
        r.skip(4)?; // e_version
        let entry = r.u64()?;
        let phoff = r.u64()?;
        let shoff = r.u64()?;
        r.skip(6)?; // e_flags, e_ehsize
        let phent = r.u16()?;
        let phnum = r.u16()?;
        let shent = r.u16()?;
        let shnum = r.u16()?;
        let shstrndx = r.u16()?;
        if phnum > MAX_PHNUM {
            return Err(Error::Unsupported { field: "e_phnum", value: phnum.into(), expected: "at most 1170" });
        }
        if phnum != 0 {
            expect("e_phentsize", phent.into(), PHDR_SIZE.into(), "56")?;
        }

        let mut segs = Vec::new();
        let mut dynamic = None;
        let mut eh_frame_hdr = None;
        let mut interp = false;
        let mut headers = BinaryReader::at(bytes, phoff);
        for index in 0..usize::from(phnum) {
            let ph = Phdr::read(&mut headers)?;
            match ph.ty {
                PT_LOAD => segs.push(ph.load_segment(index, bytes.len() as u64)?),
                PT_DYNAMIC => dynamic = Some((ph.vaddr, ph.memsz)),
                PT_GNU_EH_FRAME => eh_frame_hdr = Some(ph.vaddr),
                PT_INTERP => interp = true,
                _ => {}
            }
        }

        let mut elf = Elf {
            bytes,
            segs,
            entry,
            etype,
            phoff,
            phnum,
            phent,
            interp,
            has_dynamic: dynamic.is_some(),
            relative: Vec::new(),
            relmap: HashMap::new(),
            jmpslots: HashMap::new(),
            xsecs: Vec::new(),
            fdes: Vec::new(),
            eh_frame: None,
            funcsyms: Vec::new(),
            dynfuncs: Vec::new(),
            symnames: HashMap::new(),
            setjmp_syms: Vec::new(),
            is_go: false,
            go_returning: HashSet::new(),
            go_deferreturn: HashSet::new(),
            go_entries: Vec::new(),
            go_text_start: None,
            irel: Vec::new(),
            sections: read_sections(bytes, shoff, shent, shnum, shstrndx).unwrap_or_default(),
        };
        if let Some((addr, size)) = dynamic {
            elf.read_dynamic(addr, size);
        }
        elf.relmap = elf.relative.iter().copied().collect();
        elf.read_sections();
        elf.xsecs = merge(std::mem::take(&mut elf.xsecs));
        let unwind = eh_frame_hdr.map(|hdr| eh_frame::header(&elf, hdr)).unwrap_or_default();
        elf.fdes = unwind.functions;
        // stripped section headers: the program header still leads to .eh_frame
        let section = elf.sections.iter().find(|s| s.name == b".eh_frame");
        elf.eh_frame = section.map(|s| (s.addr, s.addr.saturating_add(s.size))).or(unwind.eh_frame);
        // no .eh_frame_hdr (static glibc binaries), or without a table: walk .eh_frame itself
        if elf.fdes.is_empty() {
            if let Some((start, end)) = elf.eh_frame {
                let fdes = eh_frame::fdes(&elf, start, end);
                elf.fdes = fdes
                    .iter()
                    .filter(|f| f.len > 0)
                    .filter_map(|f| Some((f.start, f.start.checked_add(f.len)?)))
                    .collect();
                elf.fdes.sort();
            }
        }
        // Go binaries carry function tables in .gopclntab instead of .eh_frame (retained even when stripped)
        elf.read_gopclntab();
        Ok(elf)
    }

    /// the address range [lo, hi) of all executable segments' file contents, in whole instruction words
    pub(crate) fn text_range(&self) -> Result<(u64, u64), Error> {
        let code = || self.segs.iter().filter(|s| s.executable() && s.filesz > 0);
        let lo = code().map(|s| s.vaddr).min().ok_or(Error::NoExecutableSegment)?;
        let hi = code().map(|s| s.file_end()).max().ok_or(Error::NoExecutableSegment)?;
        // segments may share file contents
        let bytes = code().fold(0u64, |n, s| n.saturating_add(s.filesz)).min(self.file_len());
        let span = hi - lo;
        if span > SPARSE_TEXT_MIN && span / 4 > bytes || usize::try_from(span).is_err() {
            return Err(Error::SparseText { span, code: bytes });
        }
        Ok((lo & !3, hi.saturating_add(3) & !3))
    }

    pub(crate) fn file_len(&self) -> u64 {
        self.bytes.len() as u64
    }
    /// how many bytes to read at most from tables that should not overlap
    pub(crate) fn read_limit(&self) -> u64 {
        MAX_OVERLAP * self.file_len()
    }
    /// whether `a` is in an executable section, if there are section headers
    pub(crate) fn in_code_section(&self, a: u64) -> bool {
        self.xsecs.is_empty() || find_range(&self.xsecs, a).is_some()
    }

    /// the end of the highest segment, where the heap starts
    pub(crate) fn brk(&self) -> u64 {
        self.segs.iter().map(|s| s.vaddr + s.memsz).max().unwrap_or(0)
    }

    /// Position-independent files (shared objects, PIEs) and dynamically linked executables are loaded by the guest's own
    /// dynamic linker at a base chosen at run time.
    pub(crate) fn is_relocatable(&self) -> bool {
        self.etype == ET_DYN || self.interp
    }
    /// relocations, not pointers found in the data, say where addresses are stored
    pub(crate) fn has_relocations(&self) -> bool {
        self.etype == ET_DYN || self.has_dynamic
    }

    fn read_dynamic(&mut self, addr: u64, size: u64) {
        let mut tags: HashMap<u64, u64> = HashMap::new();
        for a in entries(addr, size, 16) {
            let (Some(tag), Some(value)) = (self.u64at(a), self.u64at(a + 8)) else { break };
            if tag == 0 {
                break;
            }
            tags.insert(tag, value);
        }
        let table = |start: u64, size: u64| Some((*tags.get(&start)?, *tags.get(&size)?));
        if let (Some((rela, size)), Some(&symtab), Some(&strtab)) =
            (table(DT_JMPREL, DT_PLTRELSZ), tags.get(&DT_SYMTAB), tags.get(&DT_STRTAB))
        {
            let mut names = NameLimit(self.read_limit());
            for r in self.rela_at(rela, size) {
                if r.ty != R_AARCH64_JUMP_SLOT {
                    continue;
                }
                let sym = symtab.wrapping_add(SYM_SIZE as u64 * u64::from(r.sym));
                if let Some(name) = self.u32at(sym).and_then(|n| names.read(self.segment_from(strtab.wrapping_add(n))?))
                {
                    self.jmpslots.insert(r.offset, name);
                }
            }
        }
        for (rela, size) in [table(DT_RELA, DT_RELASZ), table(DT_JMPREL, DT_PLTRELSZ)].into_iter().flatten() {
            let relative = self.rela_at(rela, size).into_iter().filter(|r| r.ty == R_AARCH64_RELATIVE);
            self.relative.extend(relative.map(|r| (r.offset, r.addend)));
        }
        if let Some((relr, size)) = table(DT_RELR, DT_RELRSZ) {
            self.read_relr(relr, size);
        }
    }

    fn rela_at(&self, addr: u64, size: u64) -> Vec<Rela> {
        entries(addr, size, RELA_SIZE as u64)
            .map_while(|a| Rela::read(&mut BinaryReader::new(self.bytes_at(a, RELA_SIZE as u64)?)).ok())
            .collect()
    }

    /// DT_RELR: an even entry is an address; an odd one is a bitmap of which of the 63 words after the last
    /// covered address are relocated. The value is stored in place.
    fn read_relr(&mut self, addr: u64, size: u64) {
        let mut next = 0u64;
        // each relocated word is in the file
        let limit = self.relative.len() + (self.read_limit() / 8) as usize;
        for a in entries(addr, size, 8) {
            let Some(entry) = self.u64at(a).filter(|_| self.relative.len() < limit) else { break };
            if entry & 1 == 0 {
                self.relative.extend(self.u64at(entry).map(|v| (entry, v)));
                next = entry.wrapping_add(8);
            } else {
                for bit in (0..63).filter(|bit| (entry >> (bit + 1)) & 1 == 1) {
                    let word = next.wrapping_add(8 * bit);
                    self.relative.extend(self.u64at(word).map(|v| (word, v)));
                }
                next = next.wrapping_add(63 * 8);
            }
        }
    }

    fn read_sections(&mut self) {
        let mut names = NameLimit(self.read_limit());
        let mut limit = self.read_limit();
        let mut table = |elf: &Elf<'a>, s: &Section| {
            let bytes = elf.file_range(s.off, s.size.min(limit));
            limit -= bytes.len() as u64;
            bytes
        };
        for s in self.sections.clone() {
            match s.ty {
                SHT_PROGBITS if s.flags & SHF_EXECINSTR != 0 => {
                    self.xsecs.push((s.addr, s.addr.saturating_add(s.size)));
                }
                // in a static binary: IRELATIVE (ifunc resolvers, called from apply_irel through blr)
                SHT_RELA => {
                    let rela = table(self, &s).chunks_exact(RELA_SIZE);
                    let rela = rela.filter_map(|c| Rela::read(&mut BinaryReader::new(c)).ok());
                    self.irel.extend(rela.filter(|r| r.ty == R_AARCH64_IRELATIVE).map(|r| r.addend));
                }
                SHT_SYMTAB | SHT_DYNSYM => {
                    let strings = self.sections.get(s.link).map_or(&[][..], |t| self.file_range(t.off, t.size));
                    for c in table(self, &s).chunks_exact(SYM_SIZE) {
                        self.read_symbol(c, s.ty, strings, &mut names);
                    }
                }
                _ => {}
            }
        }
    }

    fn read_symbol(&mut self, sym: &'a [u8], table: u32, strings: &'a [u8], names: &mut NameLimit) {
        let mut r = BinaryReader::new(sym);
        let (Ok(name), Ok(info), Ok(_other), Ok(shndx), Ok(value)) = (r.u32(), r.u8(), r.u8(), r.u16(), r.u64()) else {
            return;
        };
        if shndx == 0 {
            return;
        }
        let st_type = info & 0xF;
        if !matches!(st_type, STT_FUNC | STT_GNU_IFUNC) {
            // `runtime.text` is typically STT_NOTYPE; capture it so `.gopclntab` gets the exact base
            // even when externally linked CRT code precedes Go's text in `.text`.
            if table == SHT_SYMTAB && self.go_text_start.is_none() {
                if let Some(sym_name) = strings.get(name as usize..).and_then(|s| names.read(s)) {
                    if sym_name.as_ref() == "runtime.text" {
                        self.go_text_start = Some(value);
                    }
                }
            }
            return;
        }
        if table == SHT_SYMTAB { &mut self.funcsyms } else { &mut self.dynfuncs }.push(value);
        let name = strings.get(name as usize..).and_then(|s| names.read(s)).unwrap_or_default();
        if is_setjmp(&name) {
            self.setjmp_syms.push(value);
        }
        if name.as_ref() == "runtime.text" {
            self.go_text_start = Some(value);
        }
        if !name.is_empty() {
            self.symnames.entry(value).or_insert(name);
        }
    }

    /// `runtime.firstmoduledata.text`, if the `.go.module` section has it and describes the table at `pclntab`.
    fn go_module_text(&self, pclntab: u64) -> Option<u64> {
        // moduledata starts with pcHeader, 6 slices, findfunctab, minpc, maxpc, text (Go 1.27)
        let sec = self.sections.iter().find(|s| s.name == b".go.module")?;
        let mut r = BinaryReader::new(self.file_range(sec.off, sec.size));
        // In a PIE the pointers are still zero (they are relocations), so this also rejects those.
        if r.u64().ok()? != pclntab {
            return None;
        }
        r.skip(6 * 24 + 8).ok()?;
        let (minpc, _maxpc, text) = (r.u64().ok()?, r.u64().ok()?, r.u64().ok()?);
        // The first function starts at runtime.text. Anything else means a different layout.
        (text == minpc).then_some(text)
    }

    /// Parse Go's `.gopclntab` section (Go 1.18+ / 1.20+ header) to seed function entries, names,
    /// `runtime.goexit+4` return stubs, `_func.deferreturn` recovery sites, and Go runtime returning
    /// helpers.
    ///
    /// The table stores offsets from `runtime.text`. Its header has that address (`textStart`) only for binaries
    /// linked by Go itself. In cgo binaries, where C code can come first in `.text`, the header says 0 and the address
    /// comes from, in this order: the `runtime.text` symbol, `runtime.firstmoduledata` (Go 1.27 has it in
    /// `.go.module`, which survives stripping), or a function that is in both `.symtab` and the table. A stripped cgo
    /// binary from an older Go has none of these. The start of `.text` is then only a guess, and if it is wrong the
    /// seeded addresses are all off by the same distance.
    fn read_gopclntab(&mut self) {
        let Some(sec) = self.sections.iter().find(|s| s.name == b".gopclntab").cloned() else {
            return;
        };
        let Ok((text_lo, text_hi)) = self.text_range() else { return };
        let data = self.file_range(sec.off, sec.size);
        let mut r = BinaryReader::new(data);
        let (Ok(magic), Ok(_pad1), Ok(_pad2), Ok(min_lc), Ok(ptr_size)) = (r.u32(), r.u8(), r.u8(), r.u8(), r.u8())
        else {
            return;
        };
        if !matches!(magic, GOPCLNTAB_MAGIC_120 | GOPCLNTAB_MAGIC_118) || min_lc != 4 || ptr_size != 8 {
            return;
        }
        let (Ok(nfunc), Ok(_nfiles), Ok(header_text_start), Ok(funcname_off)) = (r.u64(), r.u64(), r.u64(), r.u64())
        else {
            return;
        };
        if r.skip(24).is_err() {
            return;
        }
        let Ok(pcln_off) = r.u64() else { return };
        let (Ok(ftab_start), Ok(funcname_start), Ok(nfunc)) =
            (usize::try_from(pcln_off), usize::try_from(funcname_off), usize::try_from(nfunc))
        else {
            return;
        };
        // Bound nfunc by the section size (each ftab entry is 8 bytes).
        let Some(avail) = data.len().checked_sub(ftab_start) else { return };
        let max_funcs = avail / 8;
        if nfunc == 0 || nfunc > max_funcs {
            return;
        }
        let mut text_base = match header_text_start {
            0 => self.go_text_start.or_else(|| self.go_module_text(sec.addr)).unwrap_or(0),
            start => start,
        };
        if text_base == 0 && !self.symnames.is_empty() {
            let by_name: HashMap<&str, u64> = self.symnames.iter().map(|(&addr, n)| (n.as_ref(), addr)).collect();
            let mut probe_names = NameLimit(self.read_limit());
            for i in 0..nfunc.min(64) {
                let Some(entry_pos) = i.checked_mul(8).and_then(|o| ftab_start.checked_add(o)) else { break };
                let Some(chunk) = data.get(entry_pos..entry_pos + 8) else { break };
                let mut er = BinaryReader::new(chunk);
                let (Ok(entry_off), Ok(func_off)) = (er.u32(), er.u32()) else { break };
                let Some(fpos) = ftab_start.checked_add(func_off as usize) else { continue };
                let Some(name_bytes) = fpos.checked_add(8).and_then(|e| data.get(fpos + 4..e)) else { continue };
                let Ok(name_off) = BinaryReader::new(name_bytes).u32() else { continue };
                let Some(npos) = funcname_start.checked_add(name_off as usize) else { continue };
                let Some(slice) = data.get(npos..) else { continue };
                if let Some(name) = probe_names.read(slice) {
                    if let Some(&sym_addr) = by_name.get(name.as_ref()) {
                        if let Some(cand) = sym_addr.checked_sub(u64::from(entry_off)) {
                            if cand >= text_lo && cand < text_hi && cand & 3 == 0 {
                                text_base = cand;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if text_base == 0 {
            text_base = self
                .sections
                .iter()
                .find(|s| s.name == b".text" && s.flags & SHF_EXECINSTR != 0)
                .map(|s| s.addr)
                .or_else(|| self.xsecs.first().map(|&(lo, _)| lo))
                .unwrap_or(0);
        }
        if text_base == 0 || text_base < text_lo || text_base >= text_hi || text_base & 3 != 0 {
            return;
        }
        let in_text = |a: u64| a >= text_lo && a < text_hi && a & 3 == 0;
        let had_eh_fdes = !self.fdes.is_empty();
        let mut names = NameLimit(self.read_limit());
        let mut go_fdes: Vec<(u64, u64)> = Vec::with_capacity(nfunc + 1);
        for i in 0..nfunc {
            let Some(entry_pos) = i.checked_mul(8).and_then(|o| ftab_start.checked_add(o)) else { break };
            let Some(entry_end) = entry_pos.checked_add(8) else { break };
            let Some(chunk) = data.get(entry_pos..entry_end) else { break };
            let mut er = BinaryReader::new(chunk);
            let (Ok(entry_off), Ok(func_off)) = (er.u32(), er.u32()) else { break };
            let Some(start) = text_base.checked_add(u64::from(entry_off)) else { continue };
            if !in_text(start) {
                continue;
            }
            let next_off = entry_end
                .checked_add(4)
                .and_then(|e| data.get(entry_end..e))
                .and_then(|c| BinaryReader::new(c).u32().ok())
                .filter(|&n| n > entry_off);
            let end = next_off
                .and_then(|n| text_base.checked_add(u64::from(n)))
                .unwrap_or_else(|| start.saturating_add(4))
                .min(text_hi);
            self.funcsyms.push(start);
            if had_eh_fdes {
                self.go_entries.push(start);
            }
            let mut is_goexit = false;
            if let Some(fpos) = ftab_start.checked_add(func_off as usize) {
                // `_func` layout (Go 1.18+): +0 entryOff(u32), +4 nameOff(i32), +8 args(i32), +12 deferreturn(u32).
                if let Some(name_bytes) = fpos.checked_add(8).and_then(|e| data.get(fpos + 4..e)) {
                    if let Ok(name_off) = BinaryReader::new(name_bytes).u32() {
                        if let Some(npos) = funcname_start.checked_add(name_off as usize) {
                            if let Some(slice) = data.get(npos..) {
                                if let Some(name) = names.read(slice) {
                                    if is_go_returning(&name) {
                                        self.go_returning.insert(start);
                                    }
                                    if matches!(name.as_ref(), "runtime.deferreturn" | "runtime.deferreturn.abi0") {
                                        self.go_deferreturn.insert(start);
                                    }
                                    if matches!(name.as_ref(), "runtime.goexit" | "runtime.goexit.abi0") {
                                        is_goexit = true;
                                    }
                                    if !name.is_empty() {
                                        self.symnames.entry(start).or_insert(name);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(defer_bytes) = fpos.checked_add(16).and_then(|e| data.get(fpos + 12..e)) {
                    if let Ok(defer_off) = BinaryReader::new(defer_bytes).u32() {
                        if defer_off != 0 {
                            if let Some(defer_pc) = start.checked_add(u64::from(defer_off)) {
                                if in_text(defer_pc) {
                                    self.go_entries.push(defer_pc);
                                }
                            }
                        }
                    }
                }
            }
            if is_goexit {
                // New goroutines set LR = runtime.goexit + 4 so returning from the goroutine enters goexit1.
                // Always seed goexit + 4 in `go_entries` so it survives even when `.eh_frame` populated `fdes`.
                if let Some(after) = start.checked_add(4) {
                    if in_text(after) {
                        self.go_entries.push(after);
                        if end > after {
                            go_fdes.push((start, after));
                            go_fdes.push((after, end));
                            continue;
                        }
                    }
                }
            }
            go_fdes.push((start, end));
        }
        if go_fdes.is_empty() {
            return;
        }
        self.is_go = true;
        // Also seed any Go runtime symbols from `.symtab` (e.g. `.abi0` wrappers) now that `is_go` is confirmed.
        for (&addr, name) in &self.symnames {
            if !in_text(addr) {
                continue;
            }
            if is_go_returning(name) {
                self.go_returning.insert(addr);
            }
            if matches!(name.as_ref(), "runtime.deferreturn" | "runtime.deferreturn.abi0") {
                self.go_deferreturn.insert(addr);
            }
            if matches!(name.as_ref(), "runtime.goexit" | "runtime.goexit.abi0") {
                if let Some(after) = addr.checked_add(4) {
                    if in_text(after) {
                        self.go_entries.push(after);
                    }
                }
            }
        }
        if !had_eh_fdes {
            go_fdes.sort_unstable();
            self.fdes = go_fdes;
        }
    }

    /// C++ landing pads (see `eh_frame::landing_pads`)
    pub(crate) fn landing_pads(&self) -> Vec<eh_frame::LandingPad> {
        self.eh_frame.map_or_else(Vec::new, |(start, end)| eh_frame::landing_pads(self, start, end))
    }

    /// whether [a, a + n) is file contents of a segment that is not writable
    pub(crate) fn readonly(&self, a: u64, n: u64) -> bool {
        let Some(end) = a.checked_add(n) else { return false };
        self.segs.iter().any(|s| a >= s.vaddr && end <= s.file_end() && s.flags & PF_W == 0)
    }

    /// the function range of the unwind tables that contains `a`
    pub(crate) fn fde_of(&self, a: u64) -> Option<(u64, u64)> {
        find_range(&self.fdes, a)
    }

    /// the file contents from address `a` to the end of its segment
    pub(crate) fn segment_from(&self, a: u64) -> Option<&'a [u8]> {
        let s = self.segs.iter().find(|s| a >= s.vaddr && a < s.file_end())?;
        self.bytes.get((s.off + (a - s.vaddr)) as usize..(s.off + s.filesz) as usize)
    }

    /// `n` bytes of file contents at address `a`
    fn bytes_at(&self, a: u64, n: u64) -> Option<&'a [u8]> {
        let end = a.checked_add(n)?;
        let s = self.segs.iter().find(|s| a >= s.vaddr && end <= s.file_end())?;
        let off = (s.off + (a - s.vaddr)) as usize;
        self.bytes.get(off..off + n as usize)
    }

    pub(crate) fn u8at(&self, a: u64) -> Option<u64> {
        BinaryReader::new(self.bytes_at(a, 1)?).u8().ok().map(u64::from)
    }
    pub(crate) fn u16at(&self, a: u64) -> Option<u64> {
        BinaryReader::new(self.bytes_at(a, 2)?).u16().ok().map(u64::from)
    }
    pub(crate) fn u32at(&self, a: u64) -> Option<u64> {
        BinaryReader::new(self.bytes_at(a, 4)?).u32().ok().map(u64::from)
    }
    pub(crate) fn u64at(&self, a: u64) -> Option<u64> {
        BinaryReader::new(self.bytes_at(a, 8)?).u64().ok()
    }

    /// `size` bytes at file offset `off`, clamped to the end of the file
    fn file_range(&self, off: u64, size: u64) -> &'a [u8] {
        let len = self.bytes.len() as u64;
        let (start, end) = (off.min(len), off.saturating_add(size).min(len));
        &self.bytes[start as usize..end as usize]
    }
}

fn expect(field: &'static str, value: u64, want: u64, expected: &'static str) -> Result<(), Error> {
    if value == want {
        Ok(())
    } else {
        Err(Error::Unsupported { field, value, expected })
    }
}

/// start addresses of the whole `step`-sized entries of a table; stops before the address space ends
fn entries(addr: u64, size: u64, step: u64) -> impl Iterator<Item = u64> {
    (0..size / step).map_while(move |k| addr.checked_add(k * step).filter(|a| a.checked_add(step).is_some()))
}

/// the last of the sorted `ranges` that starts at or before `a`, if it contains `a`
fn find_range(ranges: &[(u64, u64)], a: u64) -> Option<(u64, u64)> {
    let i = ranges.partition_point(|r| r.0 <= a).checked_sub(1)?;
    Some(ranges[i]).filter(|r| a < r.1)
}
/// sorted, disjoint ranges that cover the same addresses
fn merge(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

/// how many more bytes of names to read: many symbols can have the same long name
struct NameLimit(u64);

impl NameLimit {
    /// the NUL-terminated name at the start of `bytes` as UTF-8 (malformed sequences become U+FFFD)
    fn read<'a>(&mut self, bytes: &'a [u8]) -> Option<Cow<'a, str>> {
        let bytes = &bytes[..bytes.len().min(MAX_NAME).min(self.0 as usize)];
        let name = BinaryReader::new(bytes).cstr();
        self.0 -= name.as_ref().map_or(bytes.len(), |name| name.len()) as u64;
        name.ok().map(String::from_utf8_lossy)
    }
}

struct Phdr {
    ty: u32,
    flags: u32,
    off: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

impl Phdr {
    fn read(r: &mut BinaryReader) -> Result<Phdr, Error> {
        let (ty, flags, off, vaddr) = (r.u32()?, r.u32()?, r.u64()?, r.u64()?);
        r.skip(8)?; // p_paddr
        let (filesz, memsz) = (r.u64()?, r.u64()?);
        r.skip(8)?; // p_align
        Ok(Phdr { ty, flags, off, vaddr, filesz, memsz })
    }

    fn load_segment(&self, index: usize, file_len: u64) -> Result<Seg, Error> {
        let bad = |reason| Err(Error::BadSegment { index, reason });
        if self.off.checked_add(self.filesz).is_none_or(|end| end > file_len) {
            return bad("its contents reach past the end of the file");
        }
        if self.filesz > self.memsz {
            return bad("p_filesz is larger than p_memsz");
        }
        if self.vaddr.checked_add(self.memsz).is_none() {
            return bad("its address range wraps around");
        }
        Ok(Seg { vaddr: self.vaddr, off: self.off, filesz: self.filesz, memsz: self.memsz, flags: self.flags })
    }
}

struct Rela {
    offset: u64,
    ty: u32,
    sym: u32,
    addend: u64,
}

impl Rela {
    fn read(r: &mut BinaryReader) -> Result<Rela, Error> {
        Ok(Rela { offset: r.u64()?, ty: r.u32()?, sym: r.u32()?, addend: r.u64()? })
    }
}

/// the section headers; an error if the table is missing, has an unknown entry size or leaves the file
fn read_sections(bytes: &[u8], shoff: u64, shent: u16, shnum: u16, shstrndx: u16) -> Result<Vec<Section<'_>>, Error> {
    if shoff == 0 {
        return Ok(Vec::new());
    }
    expect("e_shentsize", shent.into(), SHDR_SIZE.into(), "64")?;
    let mut r = BinaryReader::at(bytes, shoff);
    let mut names = Vec::new();
    let mut sections = Vec::new();
    for _ in 0..shnum {
        names.push(r.u32()?);
        let (ty, flags, addr, off, size, link) = (r.u32()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u32()?);
        r.skip(20)?; // sh_info, sh_addralign, sh_entsize
        sections.push(Section { name: &[], ty, flags, addr, off, size, link: link as usize });
    }
    if let Some(strings) = sections.get(usize::from(shstrndx)).map(|s| s.off) {
        for (s, name) in sections.iter_mut().zip(names) {
            let start = strings.saturating_add(name.into()).min(bytes.len() as u64) as usize;
            // long enough for the names that matter
            let name = &bytes[start..bytes.len().min(start + 64)];
            s.name = BinaryReader::new(name).cstr().unwrap_or_default()
        }
    }
    Ok(sections)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{asm::*, TestElf, DATA, TEXT};

    fn file() -> Vec<u8> {
        TestElf::new(&[movz(0, 1), RET]).data(&[1, 2, 3, 4, 5, 6, 7, 8]).build()
    }
    fn error(bytes: &[u8]) -> Error {
        Elf::parse(bytes).err().expect("the file was accepted")
    }
    fn put<const N: usize>(mut bytes: Vec<u8>, at: usize, value: [u8; N]) -> Vec<u8> {
        bytes[at..at + N].copy_from_slice(&value);
        bytes
    }
    // offsets in the file header
    const E_MACHINE: usize = 18;
    const E_PHOFF: usize = 32;
    const E_SHOFF: usize = 40;
    const E_PHNUM: usize = 56;
    const E_SHNUM: usize = 60;
    const P_OFFSET: usize = 64 + 8;
    const P_VADDR: usize = 64 + 16;
    const P_FILESZ: usize = 64 + 32;

    #[test]
    fn a_small_program() {
        let bytes = file();
        let elf = Elf::parse(&bytes).unwrap();
        assert_eq!((elf.entry, elf.etype, elf.phnum), (TEXT, ET_EXEC, 2));
        assert_eq!(elf.text_range().unwrap(), (TEXT, TEXT + 8));
        assert_eq!(elf.brk(), DATA + 8);
        assert_eq!(elf.u32at(TEXT + 4), Some(RET.into()));
        assert_eq!(elf.u64at(DATA), Some(0x0807_0605_0403_0201));
        assert_eq!((elf.u64at(DATA + 1), elf.u8at(DATA + 8), elf.u8at(u64::MAX)), (None, None, None));
        assert!(elf.readonly(DATA, 8) && !elf.readonly(DATA, 9) && !elf.readonly(u64::MAX, 2));
        assert!(!elf.is_relocatable() && !elf.has_relocations());
    }

    #[test]
    fn every_truncation_is_an_error() {
        let bytes = file();
        for len in 0..bytes.len() {
            Elf::parse(&bytes[..len]).err().unwrap_or_else(|| panic!("{len} bytes were accepted"));
        }
        assert!(matches!(error(&bytes[..3]), Error::NotElf));
        assert!(matches!(error(&bytes[..40]), Error::Truncated { .. }));
        assert!(matches!(error(&bytes[..bytes.len() - 1]), Error::BadSegment { .. }));
    }

    #[test]
    fn header_fields_that_reach_past_the_file() {
        assert!(matches!(error(&put(file(), E_PHNUM, 1170u16.to_le_bytes())), Error::Truncated { .. }));
        assert!(matches!(error(&put(file(), E_PHNUM, 1171u16.to_le_bytes())), Error::Unsupported { value: 1171, .. }));
        assert!(matches!(error(&put(file(), E_PHOFF, [0xFF; 8])), Error::Truncated { .. }));
        assert!(matches!(error(&put(file(), P_OFFSET, [0xFF; 8])), Error::BadSegment { index: 0, .. }));
        assert!(matches!(error(&put(file(), P_VADDR, [0xFF; 8])), Error::BadSegment { index: 0, .. }));
        assert!(matches!(error(&put(file(), P_FILESZ, [0xFF; 8])), Error::BadSegment { index: 0, .. }));
        assert!(matches!(error(&put(file(), E_MACHINE, [62, 0])), Error::Unsupported { field: "e_machine", .. }));
    }

    /// a program runs without section headers, so bad ones are ignored
    #[test]
    fn bad_section_headers_are_ignored() {
        for shoff in [u64::MAX, u64::MAX - 63, 1 << 32, 1] {
            let bytes = put(put(file(), E_SHOFF, shoff.to_le_bytes()), E_SHNUM, [0xFF; 2]);
            let elf = Elf::parse(&bytes).unwrap();
            assert!(elf.sections.is_empty() && elf.xsecs.is_empty(), "{shoff:#x}");
            assert_eq!(elf.text_range().unwrap(), (TEXT, TEXT + 8));
        }
    }

    /// a file with these program headers (type, flags, offset, address, file size) and then `contents`
    fn with_headers(headers: &[(u32, u32, u64, u64, u64)], contents: &[u8]) -> Vec<u8> {
        let mut out = put(file()[..64].to_vec(), E_PHNUM, (headers.len() as u16).to_le_bytes());
        for &(ty, flags, off, addr, size) in headers {
            out.extend([ty, flags].map(u32::to_le_bytes).concat());
            out.extend([off, addr, addr, size, size, 8].map(u64::to_le_bytes).concat());
        }
        out.extend(contents);
        out
    }

    /// 1000 executable segments with the same 64 KiB: together they look like 64 MiB of code in a 256 MiB range
    #[test]
    fn segments_that_share_their_contents_count_once() {
        let size = 1 << 16;
        let headers: Vec<_> = (0..1000).map(|k| (PT_LOAD, PF_X, 0, k << 18, size)).collect();
        let bytes = with_headers(&headers, &vec![0; size as usize]);
        let elf = Elf::parse(&bytes).unwrap();
        let Err(Error::SparseText { span, code }) = elf.text_range() else { panic!("accepted") };
        assert_eq!((span, code), ((999 << 18) + size, bytes.len() as u64));
        assert!(crate::translate(&bytes, &crate::Config::default()).is_err());
    }

    #[test]
    fn data_segments_that_share_their_contents_are_read_a_few_times() {
        let mut contents = [RET.to_le_bytes(), [0; 4]].concat();
        let code = 64 + 56 * 1001;
        contents.extend(TEXT.to_le_bytes().repeat(1000));
        let mut headers = vec![(PT_LOAD, PF_X, code, TEXT, 8)];
        headers.extend((0..1000).map(|k| (PT_LOAD, 0, code + 8, DATA + (k << 16), 8000)));
        let bytes = with_headers(&headers, &contents);
        let text = crate::scan::Text::scan(Elf::parse(&bytes).unwrap()).unwrap();
        let found = text.data_pointers().len();
        assert!((1000..bytes.len()).contains(&found), "{found}");
    }

    /// pairs of an address, always the same one, and a bitmap of 63 words after it
    #[test]
    fn relative_relocations_are_limited_by_the_file_size() {
        let (table, pairs) = (64 + 56, 2048);
        let size = table + 16 * pairs;
        let contents = [0, u64::MAX].map(u64::to_le_bytes).concat().repeat(pairs as usize);
        let bytes = with_headers(&[(PT_LOAD, 0, 0, 0, size)], &contents);
        let mut elf = Elf::parse(&bytes).unwrap();
        elf.read_relr(table, 16 * pairs);
        let limit = elf.read_limit() / 8;
        assert!(64 * pairs > 2 * limit);
        assert!((limit..limit + 64).contains(&(elf.relative.len() as u64)));
    }

    #[test]
    fn names_are_limited_by_the_file_size() {
        let mut names = NameLimit(10);
        assert_eq!(names.read(b"abc\0").as_deref(), Some("abc"));
        assert_eq!(names.read(b"abcdef\0").as_deref(), Some("abcdef"));
        assert_eq!(names.read(b"ab\0"), None);
        assert_eq!(names.read(b"\0"), None);
    }

    #[test]
    fn executable_sections_are_merged() {
        assert_eq!(merge(vec![(8, 12), (0, 4), (3, 6), (0, 2), (12, 16), (20, 24)]), [(0, 6), (8, 16), (20, 24)]);
        let ranges = [(0, 6), (8, 16)];
        assert_eq!(
            [0, 5, 6, 8, 15, 16].map(|a| find_range(&ranges, a).is_some()),
            [true, true, false, true, true, false]
        );
    }

    #[test]
    fn a_file_without_code() {
        let bytes = put(file(), E_PHNUM, [0, 0]);
        assert!(matches!(Elf::parse(&bytes).unwrap().text_range(), Err(Error::NoExecutableSegment)));
    }

    fn attach_gopclntab(mut bytes: Vec<u8>, pcln: &[u8]) -> Vec<u8> {
        let pcln_file_off = bytes.len() as u64;
        bytes.extend(pcln);
        let shstr_off = bytes.len() as u64;
        let shstr = b"\0.gopclntab\0.shstrtab\0";
        bytes.extend(shstr);
        let shoff = bytes.len() as u64;
        let mut shdr = |name: u32, ty: u32, off: u64, size: u64| {
            bytes.extend(name.to_le_bytes());
            bytes.extend(ty.to_le_bytes());
            bytes.extend(0u64.to_le_bytes()); // flags
            bytes.extend(0u64.to_le_bytes()); // addr
            bytes.extend(off.to_le_bytes());
            bytes.extend(size.to_le_bytes());
            bytes.extend([0u8; 24]); // link, info, addralign, entsize
        };
        shdr(0, 0, 0, 0);
        shdr(1, SHT_PROGBITS, pcln_file_off, pcln.len() as u64);
        shdr(12, 3, shstr_off, shstr.len() as u64);
        bytes = put(bytes, E_SHOFF, shoff.to_le_bytes());
        bytes = put(bytes, 58, 64u16.to_le_bytes()); // e_shentsize
        bytes = put(bytes, E_SHNUM, 3u16.to_le_bytes());
        put(bytes, 62, 2u16.to_le_bytes()) // e_shstrndx
    }

    #[test]
    fn gopclntab_seeds_functions_deferreturn_and_go_runtime_helpers() {
        // Build a minimal Go 1.20+ .gopclntab with 4 functions: main.main (deferreturn=+4),
        // runtime.morestack, runtime.deferreturn, runtime.goexit.
        let mut pcln = Vec::new();
        pcln.extend(GOPCLNTAB_MAGIC_120.to_le_bytes());
        pcln.extend([0, 0, 4, 8]); // pad1, pad2, minLC=4, ptrSize=8
        pcln.extend(4u64.to_le_bytes()); // nfunc
        pcln.extend(0u64.to_le_bytes()); // nfiles
        pcln.extend(TEXT.to_le_bytes()); // textStart
        let funcname_off = 72u64;
        pcln.extend(funcname_off.to_le_bytes());
        pcln.extend([0u64; 3].map(u64::to_le_bytes).concat()); // cu, filetab, pctab
        let names = b"main.main\0runtime.morestack.abi0\0runtime.deferreturn\0runtime.goexit.abi0\0";
        let pcln_off = funcname_off + names.len() as u64;
        pcln.extend(pcln_off.to_le_bytes());
        assert_eq!(pcln.len(), funcname_off as usize);
        pcln.extend(names);
        // ftab: (nfunc + 1) * 8 bytes, followed by 4 _func records (16 bytes each: entryOff, nameOff, args, deferreturn)
        let func_recs_base = (5 * 8) as u32;
        let name_offs: [u32; 4] = [0, 10, 33, 53];
        let entry_offs: [u32; 5] = [0, 8, 16, 24, 36];
        let defer_offs: [u32; 4] = [4, 0, 0, 0];
        for (i, &off) in entry_offs[..4].iter().enumerate() {
            pcln.extend(off.to_le_bytes());
            pcln.extend((func_recs_base + (i as u32) * 16).to_le_bytes());
        }
        pcln.extend(entry_offs[4].to_le_bytes());
        pcln.extend(0u32.to_le_bytes());
        for i in 0..4 {
            pcln.extend(entry_offs[i].to_le_bytes());
            pcln.extend(name_offs[i].to_le_bytes());
            pcln.extend(0u32.to_le_bytes()); // args
            pcln.extend(defer_offs[i].to_le_bytes()); // deferreturn
        }

        let base = TestElf::new(&[movz(0, 1), RET, movz(0, 2), RET, movz(0, 3), RET, movz(0, 4), RET, RET]).build();
        let bytes = attach_gopclntab(base, &pcln);
        let elf = Elf::parse(&bytes).unwrap();
        assert!(elf.is_go);
        assert!(elf.go_returning.contains(&(TEXT + 8)) && elf.go_returning.len() == 1);
        assert!(elf.go_deferreturn.contains(&(TEXT + 16)) && elf.go_deferreturn.len() == 1);
        // main.main's _func.deferreturn (+4) and runtime.goexit+4 (+28) are always seeded in go_entries.
        assert!(elf.go_entries.contains(&(TEXT + 4)));
        assert!(elf.go_entries.contains(&(TEXT + 28)));
        assert_eq!(
            elf.fdes,
            [
                (TEXT, TEXT + 8),
                (TEXT + 8, TEXT + 16),
                (TEXT + 16, TEXT + 24),
                (TEXT + 24, TEXT + 28),
                (TEXT + 28, TEXT + 36),
            ]
        );
        assert_eq!(elf.symnames.get(&(TEXT + 24)).map(Cow::as_ref), Some("runtime.goexit.abi0"));
    }

    #[test]
    fn stripped_cgo_text_base_comes_from_firstmoduledata() {
        let word = |v: u64| v.to_le_bytes();
        let module = |pclntab: u64, minpc: u64, text: u64| {
            [word(pclntab).to_vec(), vec![0; 6 * 24 + 8], word(minpc).to_vec(), word(0).to_vec(), word(text).to_vec()]
                .concat()
        };
        let text_of = |data: &[u8]| {
            let bytes = TestElf::new(&[RET]).build();
            let mut elf = Elf::parse(&bytes).unwrap();
            elf.bytes = data;
            let size = data.len() as u64;
            elf.sections = vec![Section { name: b".go.module", ty: 1, flags: 0, addr: 0, off: 0, size, link: 0 }];
            elf.go_module_text(0x5000)
        };
        assert_eq!(text_of(&module(0x5000, TEXT + 80, TEXT + 80)), Some(TEXT + 80));
        assert_eq!(text_of(&module(0x6000, TEXT, TEXT)), None); // another table
        assert_eq!(text_of(&module(0, 0, 0)), None); // unrelocated PIE
        assert_eq!(text_of(&module(0x5000, TEXT, TEXT + 80)), None); // another layout
        assert_eq!(text_of(&module(0x5000, TEXT, TEXT)[..100]), None);
    }

    #[test]
    fn malformed_gopclntab_overflows_do_not_panic() {
        for (text_start, entry_off, defer_off) in
            [(u64::MAX - 3, 0u32, 0u32), (TEXT, u32::MAX, 0u32), (TEXT, 0u32, u32::MAX)]
        {
            let mut pcln = Vec::new();
            pcln.extend(GOPCLNTAB_MAGIC_120.to_le_bytes());
            pcln.extend([0, 0, 4, 8]);
            pcln.extend(1u64.to_le_bytes());
            pcln.extend(0u64.to_le_bytes());
            pcln.extend(text_start.to_le_bytes());
            let funcname_off = 72u64;
            pcln.extend(funcname_off.to_le_bytes());
            pcln.extend([0u64; 3].map(u64::to_le_bytes).concat());
            let names = b"runtime.goexit.abi0\0";
            let pcln_off = funcname_off + names.len() as u64;
            pcln.extend(pcln_off.to_le_bytes());
            pcln.extend(names);
            // ftab: 2 entries (16 bytes), followed by 1 _func record (16 bytes)
            pcln.extend(entry_off.to_le_bytes());
            pcln.extend(16u32.to_le_bytes());
            pcln.extend(u32::MAX.to_le_bytes());
            pcln.extend(0u32.to_le_bytes());
            pcln.extend(entry_off.to_le_bytes());
            pcln.extend(0u32.to_le_bytes());
            pcln.extend(0u32.to_le_bytes());
            pcln.extend(defer_off.to_le_bytes());

            let base = TestElf::new(&[movz(0, 1), RET]).build();
            let bytes = attach_gopclntab(base, &pcln);
            let elf = Elf::parse(&bytes).unwrap();
            assert!(elf.go_entries.iter().all(|&a| (TEXT..TEXT + 8).contains(&a)));
        }
    }
}
