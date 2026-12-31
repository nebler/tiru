//! Bounds-checked little-endian access to untrusted bytes. Every read either stays inside the slice or returns
//! `Error::Truncated`; nothing here can panic or overflow.
use crate::error::Error;

/// A zero-copy cursor over a byte slice.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BinaryReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinaryReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        BinaryReader { bytes, pos: 0 }
    }

    /// a reader over the same bytes, positioned at `offset` (reads fail if that is past the end)
    pub(crate) fn at(bytes: &'a [u8], offset: u64) -> Self {
        BinaryReader { bytes, pos: usize::try_from(offset).unwrap_or(usize::MAX) }
    }

    /// offset of the next read from the start of the slice
    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    /// the next `n` bytes
    pub(crate) fn slice(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let truncated = Error::Truncated { offset: self.pos as u64, needed: n as u64, len: self.bytes.len() as u64 };
        let end = self.pos.checked_add(n).ok_or(truncated.clone())?;
        let s = self.bytes.get(self.pos..end).ok_or(truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0; N];
        a.copy_from_slice(self.slice(N)?);
        Ok(a)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Result<(), Error> {
        self.slice(n).map(|_| ())
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        self.array::<1>().map(|b| b[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        self.array().map(u16::from_le_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(u64::from_le_bytes)
    }

    /// unsigned LEB128; more bits than fit in 64 are an error
    pub(crate) fn uleb128(&mut self) -> Result<u64, Error> {
        let start = self.pos;
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            let bits = u64::from(b & 0x7F);
            if bits << shift >> shift != bits {
                break;
            }
            v |= bits << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(Error::Leb128 { offset: start as u64 })
    }

    /// signed LEB128; more bits than fit in 64 are an error
    pub(crate) fn sleb128(&mut self) -> Result<i64, Error> {
        let start = self.pos;
        let mut v = 0i64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            // the tenth byte has the sign bit and copies of it
            if shift == 63 && !matches!(b, 0 | 0x7F) {
                break;
            }
            v |= i64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                let used = shift + 7;
                return Ok(if used < 64 && b & 0x40 != 0 { v | (-1i64 << used) } else { v });
            }
        }
        Err(Error::Leb128 { offset: start as u64 })
    }

    /// the bytes up to the next NUL, which is consumed; an unterminated string is an error
    pub(crate) fn cstr(&mut self) -> Result<&'a [u8], Error> {
        let rest = self.bytes.get(self.pos..).unwrap_or(&[]);
        match rest.iter().position(|&b| b == 0) {
            Some(n) => {
                self.pos += n + 1;
                Ok(&rest[..n])
            }
            None => Err(Error::Truncated {
                offset: self.pos as u64,
                needed: rest.len() as u64 + 1,
                len: self.bytes.len() as u64,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_little_endian_and_advance() {
        let mut r = BinaryReader::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.u16(), Ok(0x0302));
        assert_eq!(r.u32(), Ok(0x0706_0504));
        assert_eq!(r.u64(), Ok(0x0f0e_0d0c_0b0a_0908));
        assert_eq!(r.pos(), 15);
        assert_eq!(r.u8(), Err(Error::Truncated { offset: 15, needed: 1, len: 15 }));
    }

    #[test]
    fn a_failed_read_does_not_advance() {
        let mut r = BinaryReader::new(&[1, 2, 3]);
        assert!(r.u32().is_err());
        assert_eq!(r.u16(), Ok(0x0201));
    }

    #[test]
    fn offsets_near_the_address_limit_fail_instead_of_wrapping() {
        assert!(BinaryReader::at(&[0; 16], u64::MAX - 3).u64().is_err());
        assert!(BinaryReader::at(&[0; 16], 17).slice(0).is_err());
        assert_eq!(BinaryReader::at(&[0; 16], 16).slice(0), Ok(&[][..]));
        assert!(BinaryReader::new(&[0; 16]).slice(usize::MAX).is_err());
        assert!(BinaryReader::at(&[0; 16], u64::MAX).cstr().is_err());
    }

    #[test]
    fn leb128() {
        let u = |b: &[u8]| BinaryReader::new(b).uleb128();
        assert_eq!(u(&[0xe5, 0x8e, 0x26]), Ok(624_485));
        assert_eq!(u(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]), Ok(u64::MAX));
        // a 65th bit, an 11-byte encoding, and an encoding cut off by the end of the input
        assert_eq!(u(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]), Err(Error::Leb128 { offset: 0 }));
        assert_eq!(u(&[0x80; 32]), Err(Error::Leb128 { offset: 0 }));
        assert!(matches!(u(&[0x80, 0x80]), Err(Error::Truncated { .. })));
        let s = |b: &[u8]| BinaryReader::new(b).sleb128();
        assert_eq!(s(&[0xc0, 0xbb, 0x78]), Ok(-123_456));
        assert_eq!(s(&[0x3f]), Ok(63));
        assert_eq!(s(&[0x40]), Ok(-64));
        assert_eq!(s(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f]), Ok(i64::MIN));
        assert_eq!(s(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]), Ok(i64::MAX));
        for last in [0x01, 0x40, 0x7e, 0x80, 0xff] {
            let bytes = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, last, 0];
            assert_eq!(s(&bytes), Err(Error::Leb128 { offset: 0 }), "{last:#x}");
        }
    }

    #[test]
    fn cstr_needs_its_terminator() {
        let mut r = BinaryReader::new(b"ab\0\0cd");
        assert_eq!(r.cstr(), Ok(&b"ab"[..]));
        assert_eq!(r.cstr(), Ok(&b""[..]));
        assert!(r.cstr().is_err());
        assert_eq!(r.u8(), Ok(b'c'));
    }
}
