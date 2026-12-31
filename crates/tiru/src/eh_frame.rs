//! DWARF unwind tables: `.eh_frame_hdr`, `.eh_frame` (CIEs and FDEs) and the language-specific data areas with the
//! C++ landing pads. One parser serves both users, function ranges and landing pads. The tables are only hints, so
//! a malformed record ends the walk (or is skipped) and what was read before it is kept.
use crate::elf::Elf;
use crate::error::Error;
use crate::reader::BinaryReader;
use std::collections::HashMap;

// DWARF pointer encodings (DW_EH_PE_*): the low nibble is the format, bits 4-6 what the value is relative to
const PE_OMIT: u8 = 0xFF;
const PE_FORMAT: u8 = 0x0F;
const PE_BASE: u8 = 0x70;
const PE_ABS: u8 = 0x00;
const PE_PCREL: u8 = 0x10;
const PE_DATAREL: u8 = 0x30;
/// the result is the address of a word that holds the value
const PE_INDIRECT: u8 = 0x80;
const PE_UDATA4: u8 = 0x03;
const PE_DATAREL_SDATA4: u8 = 0x3B;

/// one frame description entry
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Fde {
    pub(crate) start: u64,
    pub(crate) len: u64,
    /// address of the function's language-specific data area
    pub(crate) lsda: Option<u64>,
}

/// calls in [start, end) that throw continue at `pad`
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LandingPad {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) pad: u64,
}

/// a reader that knows the address of its next byte
struct AddrReader<'e, 'a> {
    r: BinaryReader<'a>,
    base: u64,
    elf: &'e Elf<'a>,
    /// what `PE_DATAREL` values are relative to: known only in .eh_frame_hdr, which starts there
    datarel: Option<u64>,
}

impl<'e, 'a> AddrReader<'e, 'a> {
    fn new(elf: &'e Elf<'a>, bytes: &'a [u8], base: u64) -> Self {
        AddrReader { r: BinaryReader::new(bytes), base, elf, datarel: None }
    }
    fn addr(&self) -> u64 {
        self.base.wrapping_add(self.r.pos() as u64)
    }
    /// the next `n` bytes, with a reader of their own
    fn part(&mut self, n: u64) -> Result<Self, Error> {
        let base = self.addr();
        let bytes = self.r.slice(usize::try_from(n).unwrap_or(usize::MAX))?;
        Ok(AddrReader { r: BinaryReader::new(bytes), base, ..*self })
    }
    /// a number in the format of DWARF pointer encoding `enc`, not relative to anything
    fn number(&mut self, enc: u8) -> Result<u64, Error> {
        Ok(match enc & PE_FORMAT {
            0x0 | 0x4 | 0xC => self.r.u64()?,
            0x1 => self.r.uleb128()?,
            0x2 => self.r.u16()?.into(),
            PE_UDATA4 => self.r.u32()?.into(),
            0x9 => self.r.sleb128()? as u64,
            0xA => self.r.u16()? as i16 as u64,
            0xB => self.r.u32()? as i32 as u64,
            _ => return Err(unknown_encoding(enc)),
        })
    }
    /// The address in DWARF pointer encoding `enc`. A null pointer is a zero in every encoding: nothing is added to it.
    fn pointer(&mut self, enc: u8) -> Result<u64, Error> {
        let base = match enc & PE_BASE {
            PE_ABS => 0,
            PE_PCREL => self.addr(),
            PE_DATAREL => self.datarel.ok_or_else(|| unknown_encoding(enc))?,
            _ => return Err(unknown_encoding(enc)),
        };
        let number = self.number(enc)?;
        if number == 0 {
            return Ok(0);
        }
        let address = base.wrapping_add(number);
        if enc & PE_INDIRECT == 0 {
            return Ok(address);
        }
        // the word may be filled in by a relocation
        let word = self.elf.relmap.get(&address).copied().or_else(|| self.elf.u64at(address));
        word.ok_or_else(|| unknown_encoding(enc))
    }
}

fn unknown_encoding(enc: u8) -> Error {
    let expected = "an absolute, pc-relative or data-relative address in the file";
    Error::Unsupported { field: "DWARF pointer encoding", value: enc.into(), expected }
}

/// what .eh_frame_hdr says
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Header {
    /// address range of .eh_frame
    pub(crate) eh_frame: Option<(u64, u64)>,
    /// function ranges, sorted. An end that the FDE does not give is the start of the next function.
    pub(crate) functions: Vec<(u64, u64)>,
}

/// read .eh_frame_hdr at address `hdr`
pub(crate) fn header(elf: &Elf, hdr: u64) -> Header {
    let mut functions: Vec<(u64, Option<u64>)> = Vec::new();
    let mut last_fde = None;
    let mut eh_frame = None;
    let mut read = || -> Result<(), Error> {
        let mut r = AddrReader::new(elf, elf.segment_from(hdr).unwrap_or_default(), hdr);
        r.datarel = Some(hdr);
        if r.r.u8()? != 1 {
            return Ok(()); // unknown version
        }
        let (pointer, count, table) = (r.r.u8()?, r.r.u8()?, r.r.u8()?);
        if pointer != PE_OMIT {
            eh_frame = Some(r.pointer(pointer)?).filter(|&start| start != 0)
        }
        if (count, table) != (PE_UDATA4, PE_DATAREL_SDATA4) {
            return Ok(());
        }
        // the binary search table: pairs of a function's start and its FDE, relative to `hdr`
        for _ in 0..r.r.u32()? {
            let start = hdr.wrapping_add(r.r.u32()? as i32 as u64);
            let fde = hdr.wrapping_add(r.r.u32()? as i32 as u64);
            // the usual pcrel sdata4 encoding of pc_begin, confirmed by it naming the same address
            let field = |k: u64| fde.checked_add(k).and_then(|a| elf.u32at(a)).map(|v| v as u32);
            let end = match (field(8), field(12)) {
                (Some(begin), Some(len)) if len != 0 && (fde + 8).wrapping_add(begin as i32 as u64) == start => {
                    start.checked_add(len.into())
                }
                _ => None,
            };
            functions.push((start, end));
            last_fde = last_fde.max(Some(fde));
        }
        Ok(())
    };
    let _ = read(); // a cut-off table: keep the entries before the end
    functions.sort();
    let next = functions.iter().skip(1).map(|f| f.0).chain([u64::MAX]).collect::<Vec<_>>();
    let functions = functions.into_iter().zip(next).map(|((start, end), next)| (start, end.unwrap_or(next))).collect();
    // The table lists every FDE, so .eh_frame ends with the last one. Without a table it reaches to its terminator, or
    // at most to the end of the segment.
    let eh_frame = eh_frame.map(|start| {
        let record_end = |fde: u64| fde.checked_add(4)?.checked_add(elf.u32at(fde)?);
        (start, last_fde.and_then(record_end).unwrap_or(u64::MAX))
    });
    Header { eh_frame, functions }
}

/// the FDEs in the .eh_frame contents [start, end)
pub(crate) fn fdes(elf: &Elf, start: u64, end: u64) -> Vec<Fde> {
    let mut out = Vec::new();
    let mut cies: HashMap<u64, Cie> = HashMap::new();
    let Some(bytes) = elf.segment_from(start) else { return out };
    let bytes = &bytes[..bytes.len().min(usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX))];
    let mut r = AddrReader::new(elf, bytes, start);
    loop {
        let at = r.addr();
        // a zero length ends the section; the 64-bit form (0xffffffff) does not occur
        let Ok(len) = r.r.u32() else { break };
        if len == 0 || len == u32::MAX {
            break;
        }
        let id_at = r.addr();
        let Ok(mut record) = r.part(len.into()) else { break };
        match record.r.u32() {
            Ok(0) => {
                if let Ok(cie) = Cie::read(&mut record) {
                    cies.insert(at, cie);
                }
            }
            Ok(id) => {
                // the id is the distance back to the CIE
                let cie = id_at.checked_sub(id.into()).and_then(|a| cies.get(&a));
                if let Some(Ok(fde)) = cie.map(|cie| cie.read_fde(&mut record)) {
                    out.push(fde);
                }
            }
            Err(_) => {}
        }
    }
    out
}

/// the pointer encodings a common information entry sets for its FDEs
struct Cie {
    pointer: u8,
    /// FDEs have augmentation data, preceded by its length
    sized: bool,
    lsda: u8,
}

impl Cie {
    fn read(r: &mut AddrReader) -> Result<Cie, Error> {
        let version = r.r.u8()?;
        let augmentation = r.r.cstr()?;
        r.r.uleb128()?; // code alignment
        r.r.sleb128()?; // data alignment
        match version {
            // return address register
            1 => r.r.skip(1)?,
            _ => drop(r.r.uleb128()?),
        }
        let mut cie = Cie { pointer: PE_ABS, sized: false, lsda: PE_OMIT };
        if let Some((b'z', rest)) = augmentation.split_first() {
            cie.sized = true;
            let len = r.r.uleb128()?;
            let mut data = r.part(len)?;
            for c in rest {
                match c {
                    b'R' => cie.pointer = data.r.u8()?,
                    b'L' => cie.lsda = data.r.u8()?,
                    b'P' => {
                        // the personality routine, usually in a word that the dynamic linker fills in
                        let enc = data.r.u8()?;
                        data.number(enc)?;
                    }
                    b'S' | b'B' | b'G' => {} // flags without data
                    _ => break,              // what follows cannot be found
                }
            }
        }
        Ok(cie)
    }

    /// the fields of an FDE, whose CIE id has been read
    fn read_fde(&self, r: &mut AddrReader) -> Result<Fde, Error> {
        let start = r.pointer(self.pointer)?;
        let len = r.number(self.pointer)?;
        let mut lsda = None;
        if self.sized {
            let len = r.r.uleb128()?;
            let mut data = r.part(len)?;
            if len > 0 && self.lsda != PE_OMIT {
                // the function's range is good without it
                lsda = data.pointer(self.lsda).ok().filter(|&a| a != 0)
            }
        }
        Ok(Fde { start, len, lsda })
    }
}

/// C++ landing pads: the call-site tables of all FDEs in .eh_frame [start, end) with an LSDA. An unwinder enters a
/// landing pad with an indirect branch, so each one must be an entry point.
pub(crate) fn landing_pads(elf: &Elf, start: u64, end: u64) -> Vec<LandingPad> {
    let mut out = Vec::new();
    // every record is at least four bytes long, and no well-formed file uses one twice: more records than fit in the
    // file mean that corrupt tables overlap
    let mut budget = elf.file_len() / 4;
    for fde in fdes(elf, start, end) {
        if let Some(lsda) = fde.lsda {
            // a table that is cut off keeps the pads read so far
            let _ = read_call_sites(elf, lsda, fde.start, &mut budget, &mut out);
        }
    }
    out
}

fn read_call_sites(elf: &Elf, lsda: u64, func: u64, budget: &mut u64, out: &mut Vec<LandingPad>) -> Result<(), Error> {
    let Some(bytes) = elf.segment_from(lsda) else { return Ok(()) };
    let mut r = AddrReader::new(elf, bytes, lsda);
    let enc = r.r.u8()?;
    let pads_from = if enc == PE_OMIT { func } else { r.pointer(enc)? };
    if r.r.u8()? != PE_OMIT {
        r.r.uleb128()?; // offset of the type table
    }
    let enc = r.r.u8()?;
    let size = r.r.uleb128()?;
    let end = r.addr().saturating_add(size);
    while r.addr() < end && *budget > 0 {
        *budget -= 1;
        let (start, len, pad) = (r.number(enc)?, r.number(enc)?, r.number(enc)?);
        r.r.uleb128()?; // action
        if pad != 0 {
            let start = func.saturating_add(start);
            out.push(LandingPad { start, end: start.saturating_add(len), pad: pads_from.wrapping_add(pad) });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{unwind_tables, TestElf, DATA, TEXT, UNWIND};

    /// a language-specific data area with these call sites (start, length, landing pad), all relative to the function
    fn lsda(sites: &[(u8, u8, u8)], size: u8) -> Vec<u8> {
        // landing pads relative to the function, no type table, uleb128 call sites
        let mut out = vec![0xFF, 0xFF, 0x01, size];
        for &(start, len, pad) in sites {
            out.extend([start, len, pad, 0])
        }
        out
    }
    fn elf(data: &[u8], unwind: Vec<u8>) -> Vec<u8> {
        TestElf::new(&[0xD65F_03C0; 32]).data(data).unwind(unwind).build()
    }
    const PADS: [LandingPad; 2] = [
        LandingPad { start: TEXT + 4, end: TEXT + 12, pad: TEXT + 0x40 },
        LandingPad { start: TEXT + 16, end: TEXT + 20, pad: TEXT + 0x44 },
    ];
    const FUNCTIONS: [(u64, u64, Option<u64>); 2] = [(TEXT, TEXT + 0x50, Some(DATA)), (TEXT + 0x50, TEXT + 0x80, None)];

    /// the test files have no section headers, so everything comes from .eh_frame_hdr
    #[test]
    fn the_header_leads_to_functions_and_landing_pads() {
        let sites = [(4, 8, 0x40), (12, 4, 0), (16, 4, 0x44)];
        let file = elf(&lsda(&sites, 12), unwind_tables(&FUNCTIONS));
        let elf = Elf::parse(&file).unwrap();
        assert_eq!(elf.fdes, [(TEXT, TEXT + 0x50), (TEXT + 0x50, TEXT + 0x80)]);
        assert_eq!(elf.landing_pads(), PADS);
        let (start, end) = header(&elf, UNWIND).eh_frame.unwrap();
        assert_eq!(start, UNWIND + 12 + 16);
        assert_eq!(end, elf.segs[2].file_end(), "the last record, not a terminator, ends .eh_frame");
    }

    #[test]
    fn a_header_without_a_table_still_leads_to_eh_frame() {
        let mut unwind = unwind_tables(&FUNCTIONS);
        unwind[2..4].fill(PE_OMIT);
        let file = elf(&lsda(&[(4, 8, 0x40), (16, 4, 0x44)], 8), unwind);
        let elf = Elf::parse(&file).unwrap();
        assert_eq!(elf.fdes, [(TEXT, TEXT + 0x50), (TEXT + 0x50, TEXT + 0x80)]);
        assert_eq!(elf.landing_pads(), PADS);
    }

    /// a call-site table that claims to be longer than the file: the pads before its end are kept
    #[test]
    fn corrupt_data_area_length() {
        let mut data = lsda(&[(4, 8, 0x40), (16, 4, 0x44)], 0);
        data.splice(3..4, [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]);
        let file = elf(&data, unwind_tables(&FUNCTIONS));
        assert_eq!(Elf::parse(&file).unwrap().landing_pads(), PADS);
    }

    /// A null data-area pointer is a plain zero also in a pc-relative encoding. The first function has none; the bytes after
    /// its FDE are the next one, which must not be read as a call-site table.
    #[test]
    fn a_function_without_a_data_area_before_one_with_it() {
        let functions = [(TEXT, TEXT + 0x20, None), (TEXT + 0x20, TEXT + 0x80, Some(DATA))];
        let check = |unwind: Vec<u8>| {
            let file = elf(&lsda(&[(4, 8, 0x40)], 4), unwind);
            let elf = Elf::parse(&file).unwrap();
            let (start, end) = header(&elf, UNWIND).eh_frame.unwrap();
            let fdes: Vec<_> = fdes(&elf, start, end).into_iter().map(|f| (f.start, f.start + f.len, f.lsda)).collect();
            assert_eq!(fdes, functions);
            let pad = LandingPad { start: TEXT + 0x24, end: TEXT + 0x2C, pad: TEXT + 0x60 };
            assert_eq!(elf.landing_pads(), [pad]);
        };
        let unwind = unwind_tables(&functions);
        check(unwind.clone());
        // the same without augmentation data: its length, the last byte before the null pointer, is zero
        let mut empty = unwind;
        let fde = u32::from_le_bytes(empty[16..20].try_into().unwrap()) as usize;
        let length = fde + 16;
        assert_eq!(empty[length..length + 5], [4, 0, 0, 0, 0]);
        empty[length] = 0;
        empty[length + 1..length + 5].fill(0x7F); // call-frame instructions
        check(empty);
    }

    #[test]
    fn pointer_encodings() {
        let file = elf(&(TEXT + 8).to_le_bytes(), unwind_tables(&FUNCTIONS));
        let elf = Elf::parse(&file).unwrap();
        let read = |enc: u8, value: u32, datarel| {
            let bytes = value.to_le_bytes();
            // (the reader borrows from the file's lifetime)
            let mut r = AddrReader::new(&elf, Box::leak(Box::new(bytes)), 0x1000);
            r.datarel = datarel;
            r.pointer(enc)
        };
        assert_eq!(read(0x0B, 16, None), Ok(16));
        assert_eq!(read(0x0B, -16i32 as u32, None), Ok(-16i64 as u64));
        assert_eq!(read(0x1B, -16i32 as u32, None), Ok(0xFF0));
        assert_eq!(read(0x3B, 16, Some(0x2000)), Ok(0x2010));
        for enc in [0x0B, 0x1B, 0x3B, 0x9B, 0xBB] {
            assert_eq!(read(enc, 0, Some(0x2000)), Ok(0), "null in encoding {enc:#x}");
        }
        assert_eq!(read(0x83, DATA as u32, None), Ok(TEXT + 8), "the word at DATA");
        assert_eq!(read(0x9B, DATA as u32 - 0x1000, None), Ok(TEXT + 8));
        assert!(read(0x83, 0x10, None).is_err(), "a word outside the file");
        // data-relative to an unknown address, relative to text or function, aligned, and an unknown format
        for enc in [0x3B, 0x2B, 0x4B, 0x5B, 0x05] {
            assert!(read(enc, 16, None).is_err(), "{enc:#x}");
        }
    }

    #[test]
    fn data_relative_pointer_to_eh_frame_and_unknown_versions() {
        let mut unwind = unwind_tables(&FUNCTIONS);
        unwind[1] = PE_DATAREL_SDATA4;
        unwind[4..8].copy_from_slice(&28u32.to_le_bytes());
        let file = elf(&lsda(&[(4, 8, 0x40), (16, 4, 0x44)], 8), unwind.clone());
        let parsed = Elf::parse(&file).unwrap();
        assert_eq!(header(&parsed, UNWIND).eh_frame.unwrap().0, UNWIND + 28);
        assert_eq!(parsed.landing_pads(), PADS);
        unwind[0] = 2;
        let file = elf(&[0], unwind);
        assert_eq!(header(&Elf::parse(&file).unwrap(), UNWIND), Header::default());
    }

    #[test]
    fn corrupt_records_end_the_walk() {
        let good = unwind_tables(&FUNCTIONS);
        let data = lsda(&[(4, 8, 0x40)], 4);
        for at in 0..good.len() {
            for value in [0, 0x7F, 0x80, 0xFF] {
                let mut unwind = good.clone();
                unwind[at] = value;
                let file = elf(&data, unwind);
                let elf = Elf::parse(&file).unwrap();
                assert!(elf.landing_pads().len() <= 4, "byte {at} = {value:#x}");
            }
        }
        // cut off anywhere
        for len in 1..good.len() {
            let file = elf(&data, good[..len].to_vec());
            Elf::parse(&file).unwrap().landing_pads();
        }
    }
}
