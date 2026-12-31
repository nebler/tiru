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
const PE_PCREL: u8 = 0x10;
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
struct AddrReader<'a> {
    r: BinaryReader<'a>,
    base: u64,
}

impl<'a> AddrReader<'a> {
    fn new(bytes: &'a [u8], base: u64) -> Self {
        AddrReader { r: BinaryReader::new(bytes), base }
    }
    fn addr(&self) -> u64 {
        self.base.wrapping_add(self.r.pos() as u64)
    }
    /// a value in DWARF pointer encoding `enc`; only absolute and pc-relative ones are resolved to an address
    fn encoded(&mut self, enc: u8) -> Result<u64, Error> {
        let at = self.addr();
        let raw = match enc & PE_FORMAT {
            0x0 | 0x4 | 0xC => self.r.u64()?,
            0x1 => self.r.uleb128()?,
            0x2 => self.r.u16()?.into(),
            PE_UDATA4 => self.r.u32()?.into(),
            0x9 => self.r.sleb128()? as u64,
            0xA => self.r.u16()? as i16 as u64,
            0xB => self.r.u32()? as i32 as u64,
            _ => {
                return Err(Error::Unsupported { field: "DWARF pointer encoding", value: enc.into(), expected: "0-12" })
            }
        };
        Ok(if enc & PE_BASE == PE_PCREL { at.wrapping_add(raw) } else { raw })
    }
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
        let mut r = AddrReader::new(elf.segment_from(hdr).unwrap_or_default(), hdr);
        r.r.skip(1)?; // version
        let (pointer, count, table) = (r.r.u8()?, r.r.u8()?, r.r.u8()?);
        if pointer != PE_OMIT {
            eh_frame = Some(r.encoded(pointer)?)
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
                (Some(begin), Some(len)) if (fde + 8).wrapping_add(begin as i32 as u64) == start => {
                    start.checked_add(len.into()).filter(|&end| end != 0)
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
    let mut r = AddrReader::new(bytes, start);
    loop {
        let at = r.addr();
        // a zero length ends the section; the 64-bit form (0xffffffff) does not occur
        let Ok(len) = r.r.u32() else { break };
        if len == 0 || len == u32::MAX {
            break;
        }
        let id_at = r.addr();
        let Ok(record) = r.r.slice(len as usize) else { break };
        let mut record = AddrReader::new(record, id_at);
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
    lsda: Option<u8>,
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
        let mut cie = Cie { pointer: 0, lsda: None };
        if let Some((b'z', rest)) = augmentation.split_first() {
            r.r.uleb128()?; // augmentation data length
            for c in rest {
                match c {
                    b'R' => cie.pointer = r.r.u8()?,
                    b'L' => cie.lsda = Some(r.r.u8()?),
                    b'P' => {
                        let enc = r.r.u8()?;
                        r.encoded(enc)?; // personality routine
                    }
                    _ => {}
                }
            }
        }
        Ok(cie)
    }

    /// the fields of an FDE, whose CIE id has been read
    fn read_fde(&self, r: &mut AddrReader) -> Result<Fde, Error> {
        let start = r.encoded(self.pointer)?;
        let len = r.encoded(self.pointer & PE_FORMAT)?;
        let mut lsda = None;
        if let Some(enc) = self.lsda.filter(|&enc| enc != PE_OMIT) {
            r.r.uleb128()?; // augmentation data length
            lsda = Some(r.encoded(enc)?).filter(|&a| a != 0);
        }
        Ok(Fde { start, len, lsda })
    }
}

/// C++ landing pads: the call-site tables of all FDEs in .eh_frame [start, end) with an LSDA. An unwinder enters a
/// landing pad with an indirect branch, so each one must be an entry point.
pub(crate) fn landing_pads(elf: &Elf, start: u64, end: u64) -> Vec<LandingPad> {
    let mut out = Vec::new();
    // every record is at least four bytes long, and no well-formed file uses one twice: reading more records than
    // the file has bytes means that corrupt tables overlap
    let mut budget = elf.segs.iter().map(|s| s.filesz).sum::<u64>();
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
    let mut r = AddrReader::new(bytes, lsda);
    let enc = r.r.u8()?;
    let pads_from = if enc == PE_OMIT { func } else { r.encoded(enc)? };
    if r.r.u8()? != PE_OMIT {
        r.r.uleb128()?; // offset of the type table
    }
    let enc = r.r.u8()? & PE_FORMAT;
    let size = r.r.uleb128()?;
    let end = r.addr().saturating_add(size);
    while r.addr() < end && *budget > 0 {
        *budget -= 1;
        let (start, len, pad) = (r.encoded(enc)?, r.encoded(enc)?, r.encoded(enc)?);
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
