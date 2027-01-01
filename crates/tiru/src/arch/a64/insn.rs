//! The decoded form of an instruction.
//!
//! Immediates are final values: scaled, sign-extended, and pc-relative ones turned into link-time addresses. Aliases
//! that the lifter treats like their general form have no variant of their own.

/// A register number. In the general registers, 31 is the zero register or the stack pointer, depending on the
/// instruction and operand; `effects` and `lift` know which.
pub(crate) type Reg = u8;

/// condition codes (the 4-bit field): pairs of a condition and its opposite; 14 and 15 are always true
pub(crate) type Cond = u8;
pub(crate) mod cond {
    pub(crate) const EQ: u8 = 0;
    pub(crate) const NE: u8 = 1;
    pub(crate) const HS: u8 = 2;
    pub(crate) const LO: u8 = 3;
    pub(crate) const HI: u8 = 8;
    pub(crate) const LS: u8 = 9;
    /// this one and the one after it
    pub(crate) const AL: u8 = 14;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Logic {
    And,
    Orr,
    Eor,
    Ands,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Shift {
    Lsl,
    Lsr,
    Asr,
    Ror,
}

/// how a register operand is extended to 64 bits
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Extend {
    Uxtb,
    Uxth,
    Uxtw,
    Uxtx,
    Sxtb,
    Sxth,
    Sxtw,
    Sxtx,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Bitfield {
    Sbfm,
    Bfm,
    Ubfm,
}

/// what CSEL and its relatives do with the second operand
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CselOp {
    Keep,
    Increment,
    Invert,
    Negate,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Reverse {
    /// the bits
    Rbit,
    /// the bytes of each halfword, word or doubleword
    Rev16,
    Rev32,
    Rev64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SysReg {
    Tpidr,
    Fpcr,
    Fpsr,
    Nzcv,
    /// read-only identification registers, which have fixed values here
    Dczid,
    Ctr,
    Midr,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AtomicOp {
    Swap,
    Add,
    Clear,
    Xor,
    Set,
}

/// The address of a load or store, relative to the base register.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Addr {
    Offset(i32),
    /// add the offset to the base register before (`Pre`) or after (`Post`) the access
    Pre(i32),
    Post(i32),
    Index {
        rm: Reg,
        ext: Extend,
        shift: u8,
    },
}

/// how an integer load fills its register
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LoadExt {
    Zero,
    Sign64,
    /// sign-extended to 32 bits, the upper half cleared
    Sign32,
}

/// what a structure load or store adds to its base register
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PostIndex {
    None,
    Bytes(u8),
    Reg(Reg),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Round {
    /// ties to even
    Nearest,
    Up,
    Down,
    Zero,
    /// ties away from zero
    Away,
}

/// n * m + a, with these operands negated
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FmaOp {
    Madd,
    Msub,
    Nmadd,
    Nmsub,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FpOp1 {
    Mov,
    Abs,
    Neg,
    Sqrt,
    Rint(Round),
    /// between single and double precision (`dbl` is the source)
    Convert,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FpOp2 {
    Mul,
    Div,
    Add,
    Sub,
    Max,
    Min,
    MaxNum,
    MinNum,
    NegMul,
}

/// `sf`: 64-bit operation (else 32-bit). `s`: sets the flags. `size`: log2 of the access size in bytes. `dbl`: double
/// precision (else single).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Insn {
    /// not supported, or not an instruction: stops the program when executed
    Unsupported,
    /// hints and barriers
    Nop,

    // control flow
    B {
        target: u64,
    },
    Bl {
        target: u64,
    },
    BCond {
        cond: Cond,
        target: u64,
    },
    /// `nonzero`: CBNZ
    Cbz {
        sf: bool,
        nonzero: bool,
        rt: Reg,
        target: u64,
    },
    /// `set`: TBNZ
    Tbz {
        bit: u8,
        set: bool,
        rt: Reg,
        target: u64,
    },
    Br {
        rn: Reg,
    },
    Blr {
        rn: Reg,
    },
    Ret {
        rn: Reg,
    },
    Svc,
    Brk,
    Mrs {
        rt: Reg,
        sys: SysReg,
    },
    Msr {
        rt: Reg,
        sys: SysReg,
    },

    // integer
    /// ADR and ADRP (`page`)
    Adr {
        page: bool,
        rd: Reg,
        target: u64,
    },
    AddSubImm {
        sf: bool,
        sub: bool,
        s: bool,
        rd: Reg,
        rn: Reg,
        imm: u32,
    },
    AddSubReg {
        sf: bool,
        sub: bool,
        s: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        shift: Shift,
        amount: u8,
    },
    AddSubExt {
        sf: bool,
        sub: bool,
        s: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        ext: Extend,
        amount: u8,
    },
    AddSubCarry {
        sf: bool,
        sub: bool,
        s: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    LogicImm {
        sf: bool,
        op: Logic,
        rd: Reg,
        rn: Reg,
        mask: u64,
    },
    LogicReg {
        sf: bool,
        op: Logic,
        /// the second operand
        invert: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        shift: Shift,
        amount: u8,
    },
    /// MOVZ and MOVN
    MovImm {
        rd: Reg,
        value: u64,
    },
    /// replace the 16 bits at `shift`
    Movk {
        sf: bool,
        rd: Reg,
        imm: u16,
        shift: u8,
    },
    Bitfield {
        sf: bool,
        op: Bitfield,
        rd: Reg,
        rn: Reg,
        immr: u8,
        imms: u8,
    },
    Extr {
        sf: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        lsb: u8,
    },
    CondCmp {
        sf: bool,
        sub: bool,
        cond: Cond,
        /// the flags if the condition does not hold
        nzcv: u8,
        rn: Reg,
        /// a register number, or the operand itself
        rhs: u8,
        imm: bool,
    },
    CondSel {
        sf: bool,
        op: CselOp,
        cond: Cond,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    /// CSET and CSETM (`mask`)
    Cset {
        sf: bool,
        mask: bool,
        cond: Cond,
        rd: Reg,
    },
    Div {
        sf: bool,
        signed: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    ShiftReg {
        sf: bool,
        op: Shift,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    Reverse {
        sf: bool,
        op: Reverse,
        rd: Reg,
        rn: Reg,
    },
    /// CLZ, and CLS (`sign`)
    CountLeading {
        sf: bool,
        sign: bool,
        rd: Reg,
        rn: Reg,
    },
    /// ra + rn * rm, or ra - rn * rm
    MulAdd {
        sf: bool,
        sub: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        ra: Reg,
    },
    /// the same with 32-bit factors and a 64-bit result
    MulAddLong {
        signed: bool,
        sub: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        ra: Reg,
    },
    MulHigh {
        signed: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },

    // memory
    Load {
        size: u8,
        ext: LoadExt,
        rt: Reg,
        rn: Reg,
        addr: Addr,
    },
    Store {
        size: u8,
        rt: Reg,
        rn: Reg,
        addr: Addr,
    },
    Prefetch {
        rn: Reg,
        addr: Addr,
    },
    LoadLit {
        size: u8,
        ext: LoadExt,
        rt: Reg,
        at: u64,
    },
    PrefetchLit {
        at: u64,
    },
    LoadPair {
        size: u8,
        signed: bool,
        rt: Reg,
        rt2: Reg,
        rn: Reg,
        addr: Addr,
    },
    StorePair {
        size: u8,
        rt: Reg,
        rt2: Reg,
        rn: Reg,
        addr: Addr,
    },
    /// LDXR, LDAR and the like
    LoadExclusive {
        size: u8,
        rt: Reg,
        rn: Reg,
    },
    /// STXR and the like, with the register for the status; STLR has none
    StoreExclusive {
        size: u8,
        rt: Reg,
        rn: Reg,
        status: Option<Reg>,
    },
    LoadExclusivePair {
        size: u8,
        rt: Reg,
        rt2: Reg,
        rn: Reg,
    },
    StoreExclusivePair {
        size: u8,
        rt: Reg,
        rt2: Reg,
        rn: Reg,
        status: Reg,
    },
    /// rs: the expected value, and then the old one; rt: the new one
    CompareSwap {
        size: u8,
        rs: Reg,
        rt: Reg,
        rn: Reg,
    },
    /// rs: the operand; rt: the old value
    Atomic {
        size: u8,
        op: AtomicOp,
        rs: Reg,
        rt: Reg,
        rn: Reg,
    },
    /// single FP/SIMD registers; `size` goes up to 4 (128 bits)
    VLoad {
        size: u8,
        rt: Reg,
        rn: Reg,
        addr: Addr,
    },
    VStore {
        size: u8,
        rt: Reg,
        rn: Reg,
        addr: Addr,
    },
    VLoadLit {
        size: u8,
        rt: Reg,
        at: u64,
    },
    VLoadPair {
        size: u8,
        rt: Reg,
        rt2: Reg,
        rn: Reg,
        addr: Addr,
    },
    VStorePair {
        size: u8,
        rt: Reg,
        rt2: Reg,
        rn: Reg,
        addr: Addr,
    },
    /// `count` consecutive registers; `interleaved`: LD2-LD4 and ST2-ST4, else LD1 and ST1
    Structs {
        load: bool,
        q: bool,
        size: u8,
        count: u8,
        interleaved: bool,
        rt: Reg,
        rn: Reg,
        post: PostIndex,
    },
    /// one lane of `count` consecutive registers
    StructLane {
        load: bool,
        size: u8,
        lane: u8,
        count: u8,
        rt: Reg,
        rn: Reg,
        post: PostIndex,
    },
    /// LD1R-LD4R
    StructRepeat {
        q: bool,
        size: u8,
        count: u8,
        rt: Reg,
        rn: Reg,
        post: PostIndex,
    },

    // scalar floating point
    Fma {
        dbl: bool,
        op: FmaOp,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        ra: Reg,
    },
    Fp1 {
        dbl: bool,
        op: FpOp1,
        rd: Reg,
        rn: Reg,
    },
    Fp2 {
        dbl: bool,
        op: FpOp2,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    FmovImm {
        dbl: bool,
        rd: Reg,
        /// see `fp_imm`
        imm: u8,
    },
    /// compare with a register or zero
    Fcmp {
        dbl: bool,
        rn: Reg,
        rm: Option<Reg>,
    },
    Fccmp {
        dbl: bool,
        cond: Cond,
        nzcv: u8,
        rn: Reg,
        rm: Reg,
    },
    Fcsel {
        dbl: bool,
        cond: Cond,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    /// `fbits`: number of fraction bits of the integer (0 for plain conversions)
    IntToFp {
        sf: bool,
        dbl: bool,
        unsigned: bool,
        fbits: u8,
        rd: Reg,
        rn: Reg,
    },
    FpToInt {
        sf: bool,
        dbl: bool,
        unsigned: bool,
        round: Round,
        fbits: u8,
        rd: Reg,
        rn: Reg,
    },
    /// bits between a general register and the low lane, or (`high`) the upper half of a vector register
    FmovToGpr {
        sf: bool,
        high: bool,
        rd: Reg,
        rn: Reg,
    },
    FmovFromGpr {
        sf: bool,
        high: bool,
        rd: Reg,
        rn: Reg,
    },

    Simd(Simd),
}

/// The lanes of a vector operation. Scalar forms work on lane 0 of 128-bit registers, and clear the rest.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Lanes {
    pub(crate) scalar: bool,
    /// all 128 bits (else the lower half; the result's upper half is cleared)
    pub(crate) q: bool,
    /// log2 of the lane size in bytes; for operations that widen or narrow, that of the narrow lanes
    pub(crate) size: u8,
}

impl Lanes {
    /// lane size in bits
    pub(crate) fn bits(self) -> usize {
        8 << self.size
    }
    pub(crate) fn count(self) -> u8 {
        match (self.scalar, self.q) {
            (true, _) => 1,
            (_, true) => 16 >> self.size,
            (_, false) => 8 >> self.size,
        }
    }
    /// for widening and narrowing operations: the number of lanes, and the first narrow one
    pub(crate) fn half(self) -> (u8, u8) {
        let n = 8 >> self.size;
        match (self.scalar, self.q) {
            (true, _) => (1, 0),
            (_, true) => (n, n),
            (_, false) => (n, 0),
        }
    }
    /// floating-point lanes: double precision
    pub(crate) fn dbl(self) -> bool {
        self.size & 1 == 1
    }
}

/// the last operand of a vector operation
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum VArg {
    Vector(Reg),
    /// one lane, used for all lanes of the result
    Lane(Reg, u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum VLogic {
    And,
    Bic,
    Orr,
    Orn,
    Eor,
    Bsl,
    Bit,
    Bif,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Permute {
    Uzp1,
    Uzp2,
    Trn1,
    Trn2,
    Zip1,
    Zip2,
}

/// integer lanes: compare (true is all ones)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum VCmp {
    Gt,
    Ge,
    Eq,
    Le,
    Lt,
    /// any common bit
    Test,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IntOp3 {
    Add,
    Sub,
    Cmp(VCmp),
    Mul,
    Mla,
    Mls,
    Max,
    Min,
    /// pairwise, on the lanes of both operands in a row
    Addp,
    Maxp,
    Minp,
    /// halving, without losing the carry
    Hadd,
    Rhadd,
    Hsub,
    /// saturating
    Qadd,
    Qsub,
    /// absolute difference (and accumulate)
    Abd,
    Aba,
    /// shift left by a signed amount; saturating, rounding
    Shl,
    Qshl,
    Rshl,
    Qrshl,
    Pmul,
    /// high half of the doubled product; rounding
    Qdmulh,
    Qrdmulh,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IntOp2 {
    /// pairwise sums of double width (and accumulate)
    Addlp,
    Adalp,
    CmpZero(VCmp),
    Cls,
    Clz,
    Rbit,
    Cnt,
    Not,
    Neg,
    Abs,
    Qabs,
    Qneg,
    /// saturating sum of a signed and an unsigned number
    Suqadd,
    /// reciprocal (square root) estimate
    Recpe,
    Rsqrte,
    /// reverse the lanes in containers of 1 << n bytes
    Rev(u8),
    /// shift left by the lane size, widening
    Shll,
    /// narrow: truncating, saturating, and from signed to unsigned
    Xtn,
    Qxtn,
    Qxtun,
}

/// results with lanes of double width
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LongOp {
    Addl,
    Subl,
    /// the first operand is wide, too
    Addw,
    Subw,
    Mull,
    Mlal,
    Mlsl,
    Abdl,
    Abal,
    Pmull,
    /// doubling and saturating
    Qdmull,
    Qdmlal,
    Qdmlsl,
}

/// shifts by an immediate
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ShiftOp {
    Shl,
    Shr,
    Rshr,
    /// shift right and accumulate
    Sra,
    Rsra,
    /// keep the destination's bits outside the shifted source
    Sli,
    Sri,
    Qshl,
    /// signed source, unsigned result
    Qshlu,
    /// widen, then shift left
    Shll,
    /// shift right and narrow; rounding, saturating, signed to unsigned
    Shrn,
    Rshrn,
    Qshrn,
    Qrshrn,
    Qshrun,
    Qrshrun,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FpLaneOp3 {
    Add,
    Sub,
    Mul,
    Div,
    Mla,
    Mls,
    Abd,
    Cmp(VCmp),
    /// of the absolute values
    CmpAbs(VCmp),
    MinMax {
        min: bool,
        num: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FpLaneOp2 {
    CmpZero(VCmp),
    Abs,
    Neg,
    Sqrt,
    Rint(Round),
    /// to and from integers of the same size
    ToInt {
        round: Round,
        unsigned: bool,
    },
    FromInt {
        unsigned: bool,
    },
    /// between single and double precision: the lower or upper half of the narrow register
    Lengthen,
    Narrow,
}

/// `unsigned`: how integer lanes are interpreted, where that matters
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Simd {
    /// see `vector_imm`; the fields of MOVI, MVNI and FMOV
    MovImm {
        q: bool,
        op: bool,
        cmode: u8,
        imm: u8,
        rd: Reg,
    },
    /// ORR and BIC (`clear`)
    BitImm {
        q: bool,
        clear: bool,
        cmode: u8,
        imm: u8,
        rd: Reg,
    },
    DupLane {
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        lane: u8,
    },
    DupGpr {
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
    },
    /// UMOV, and SMOV (`signed`); `sf`: to an x register
    LaneToGpr {
        sf: bool,
        signed: bool,
        size: u8,
        rd: Reg,
        rn: Reg,
        lane: u8,
    },
    GprToLane {
        size: u8,
        rd: Reg,
        rn: Reg,
        lane: u8,
    },
    LaneToLane {
        size: u8,
        rd: Reg,
        rn: Reg,
        to: u8,
        from: u8,
    },
    /// `tables`: number of table registers, from rn on; `keep`: TBX
    Tbl {
        q: bool,
        keep: bool,
        tables: u8,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    Ext {
        q: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
        first: u8,
    },
    Permute {
        op: Permute,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    Logic {
        op: VLogic,
        q: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    Int3 {
        op: IntOp3,
        unsigned: bool,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        rm: VArg,
    },
    Int2 {
        op: IntOp2,
        unsigned: bool,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
    },
    Long {
        op: LongOp,
        unsigned: bool,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        rm: VArg,
    },
    /// the high halves of sums (or differences)
    NarrowHigh {
        sub: bool,
        round: bool,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    Shift {
        op: ShiftOp,
        unsigned: bool,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        amount: u8,
    },
    /// ADDP d, v.2d
    AddPair {
        rd: Reg,
        rn: Reg,
    },
    /// reductions to one lane: sum, sum of double width, maximum or minimum
    Addv {
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
    },
    Addlv {
        unsigned: bool,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
    },
    MinMaxv {
        min: bool,
        unsigned: bool,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
    },
    Fp3 {
        op: FpLaneOp3,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        rm: VArg,
    },
    /// `Add` or `MinMax` on pairs of adjacent lanes of both operands, or (scalar) of rn
    FpPair {
        op: FpLaneOp3,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    Fp2 {
        op: FpLaneOp2,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
    },
    /// the maximum or minimum of all (single-precision) lanes
    FpMinMaxv {
        min: bool,
        num: bool,
        rd: Reg,
        rn: Reg,
    },
    /// fixed-point numbers with `fbits` fraction bits
    FixedToFp {
        unsigned: bool,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        fbits: u8,
    },
    FpToFixed {
        unsigned: bool,
        lanes: Lanes,
        rd: Reg,
        rn: Reg,
        fbits: u8,
    },
}

/// the lowest `n` bits
pub(crate) fn ones(n: u32) -> u64 {
    if n >= 64 {
        !0
    } else {
        (1u64 << n) - 1
    }
}

/// the 8-bit floating-point immediate, as the bits of a double
pub(crate) fn fp_imm(imm: u8) -> u64 {
    let (sign, b6) = (u64::from(imm >> 7), u64::from((imm >> 6) & 1));
    let exponent = ((b6 ^ 1) << 10) | if b6 == 1 { 0xFF << 2 } else { 0 } | u64::from((imm >> 4) & 3);
    (sign << 63) | (exponent << 52) | (u64::from(imm & 0xF) << 48)
}

/// the immediate of MOVI, MVNI and vector FMOV, for 64 bits
pub(crate) fn vector_imm(op: bool, cmode: u8, imm: u8) -> u64 {
    let wide = u64::from(imm);
    let repeat = |v: u64, bits: u32| (0..64).step_by(bits as usize).fold(0, |all, k| all | ((v & ones(bits)) << k));
    let v = match cmode >> 1 {
        k @ 0..=3 => repeat(wide << (8 * k), 32),
        k @ 4..=5 => repeat(wide << (8 * (k - 4)), 16),
        6 if cmode & 1 == 0 => repeat((wide << 8) | 0xFF, 32),
        6 => repeat((wide << 16) | 0xFFFF, 32),
        _ => {
            return match (cmode & 1 == 1, op) {
                (false, false) => repeat(wide, 8),
                // one byte per bit
                (false, true) => (0..8).filter(|k| (imm >> k) & 1 == 1).fold(0, |all, k| all | (0xFF << (8 * k))),
                (true, false) => repeat((f64::from_bits(fp_imm(imm)) as f32).to_bits().into(), 32),
                (true, true) => fp_imm(imm),
            };
        }
    };
    if op {
        !v
    } else {
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instructions_are_small() {
        assert!(std::mem::size_of::<Insn>() <= 16, "{}", std::mem::size_of::<Insn>());
    }

    #[test]
    fn immediates() {
        assert_eq!(f64::from_bits(fp_imm(0x70)), 1.0);
        assert_eq!(f64::from_bits(fp_imm(0x80)), -2.0);
        assert_eq!(vector_imm(false, 0, 0xAB), 0x0000_00AB_0000_00AB);
        assert_eq!(vector_imm(true, 2, 0xAB), !0x0000_AB00_0000_AB00);
        assert_eq!(vector_imm(false, 0xA, 0xAB), 0xAB00_AB00_AB00_AB00);
        assert_eq!(vector_imm(false, 0xD, 0xAB), 0x00AB_FFFF_00AB_FFFF);
        assert_eq!(vector_imm(true, 0xE, 0x81), 0xFF00_0000_0000_00FF);
        assert_eq!(vector_imm(false, 0xF, 0x70), 0x3F80_0000_3F80_0000);
    }
}
