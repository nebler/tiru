//! Why a file cannot be translated.
use std::fmt;

/// A translation error. The input is untrusted (the Node host translates every ELF file a guest maps), so every
/// property of the file the translator relies on is checked and reported here instead of panicking.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// the file does not start with the ELF magic number
    NotElf,
    /// an ELF header field has a value the translator does not support
    Unsupported { field: &'static str, value: u64, expected: &'static str },
    /// a read past the end of the file (or of the table being read)
    Truncated { offset: u64, needed: u64, len: u64 },
    /// a LEB128 number that does not fit in 64 bits
    Leb128 { offset: u64 },
    /// a PT_LOAD segment whose file or address range is impossible
    BadSegment { index: usize, reason: &'static str },
    /// no PT_LOAD segment is executable and has file contents
    NoExecutableSegment,
    /// the executable segments are so far apart that the per-instruction tables would mostly describe the gap
    SparseText { span: u64, code: u64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotElf => write!(f, "not an ELF file"),
            Error::Unsupported { field, value, expected } => {
                write!(f, "unsupported ELF file: {field} is {value}, expected {expected}")
            }
            Error::Truncated { offset, needed, len } => {
                write!(f, "truncated or malformed ELF file: {needed} bytes needed at offset {offset:#x} of {len:#x}")
            }
            Error::Leb128 { offset } => write!(f, "malformed LEB128 number at offset {offset:#x}"),
            Error::BadSegment { index, reason } => write!(f, "malformed ELF file: program header {index}: {reason}"),
            Error::NoExecutableSegment => write!(f, "the ELF file has no executable segment"),
            Error::SparseText { span, code } => {
                write!(f, "the executable segments span {span:#x} bytes but hold only {code:#x} bytes of code")
            }
        }
    }
}

impl std::error::Error for Error {}
