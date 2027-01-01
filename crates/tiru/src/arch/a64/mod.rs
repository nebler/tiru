//! A64 (AArch64) instructions, in three steps that share nothing but `Insn`:
//!
//! - `decode` turns a word and its address into an `Insn`;
//! - `effects` says which registers an `Insn` reads and writes, and where control goes after it;
//! - `crate::lift` turns an `Insn` into Wasm.
//!
//! `values` interprets them on abstract values instead.
mod decode;
mod effects;
mod insn;
mod simd;
pub(crate) mod values;

pub(crate) use decode::decode;
pub(crate) use effects::{effects, Ctl, Effects};
pub(crate) use insn::*;

// Guest registers, as bit numbers in register sets: x0-x30 and sp, the flags, and the low and high halves of v0-v31.
pub(crate) const R_N: usize = 32;
pub(crate) const R_Z: usize = 33;
pub(crate) const R_C: usize = 34;
pub(crate) const R_V: usize = 35;
pub(crate) const R_VLO: usize = 36;
pub(crate) const R_VHI: usize = 68;
pub(crate) const NREG: usize = 100;
pub(crate) const FLAGS: u128 = 0xF << 32;
