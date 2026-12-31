//! ELF loading: segments, dynamic relocations, symbols and unwind ranges.
//!
//! The kernel needs only the ELF header and the program headers to run a file, so only those can make parsing fail.
//! Section headers, symbols, dynamic tables and unwind tables are hints for the translator: a part of them that is
//! missing or malformed is ignored.
use crate::eh_frame;
use crate::error::Error;
use crate::reader::BinaryReader;
use std::borrow::Cow;
use std::collections::HashMap;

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
        if !matches!(info & 0xF, STT_FUNC | STT_GNU_IFUNC) || shndx == 0 {
            return;
        }
        if table == SHT_SYMTAB { &mut self.funcsyms } else { &mut self.dynfuncs }.push(value);
        let name = strings.get(name as usize..).and_then(|s| names.read(s)).unwrap_or_default();
        if is_setjmp(&name) {
            self.setjmp_syms.push(value);
        }
        if !name.is_empty() {
            self.symnames.entry(value).or_insert(name);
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
}
