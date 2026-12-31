//! WebAssembly encoding: named opcodes, an instruction emitter and section helpers. Nothing here knows about A64.

pub(crate) const I32: u8 = 0x7F;
pub(crate) const I64: u8 = 0x7E;
pub(crate) const F32: u8 = 0x7D;
pub(crate) const F64: u8 = 0x7C;
pub(crate) const V128: u8 = 0x7B;
pub(crate) const FUNCREF: u8 = 0x70;
/// type constructor of a function type in the type section
pub(crate) const FUNC: u8 = 0x60;
/// block type of a block without parameters and results
const VOID: u8 = 0x40;
pub(crate) const CONST: u8 = 0;
pub(crate) const VAR: u8 = 1;

/// what an import or export refers to
pub(crate) mod kind {
    pub(crate) const FUNC: u8 = 0;
    pub(crate) const TABLE: u8 = 1;
    pub(crate) const MEMORY: u8 = 2;
    pub(crate) const GLOBAL: u8 = 3;
}

/// section ids
pub(crate) mod sec {
    pub(crate) const CUSTOM: u8 = 0;
    pub(crate) const TYPE: u8 = 1;
    pub(crate) const IMPORT: u8 = 2;
    pub(crate) const FUNCTION: u8 = 3;
    pub(crate) const TABLE: u8 = 4;
    pub(crate) const MEMORY: u8 = 5;
    pub(crate) const GLOBAL: u8 = 6;
    pub(crate) const EXPORT: u8 = 7;
    pub(crate) const ELEMENT: u8 = 9;
    pub(crate) const CODE: u8 = 10;
}

/// opcodes of scalar and control instructions
#[allow(dead_code)] // the whole table, so that a missing name is never replaced by a number
pub(crate) mod op {
    pub(crate) const UNREACHABLE: u8 = 0x00;
    pub(crate) const BLOCK: u8 = 0x02;
    pub(crate) const LOOP: u8 = 0x03;
    pub(crate) const IF: u8 = 0x04;
    pub(crate) const ELSE: u8 = 0x05;
    pub(crate) const END: u8 = 0x0b;
    pub(crate) const BR: u8 = 0x0c;
    pub(crate) const BR_IF: u8 = 0x0d;
    pub(crate) const BR_TABLE: u8 = 0x0e;
    pub(crate) const RETURN: u8 = 0x0f;
    pub(crate) const CALL: u8 = 0x10;
    pub(crate) const CALL_INDIRECT: u8 = 0x11;
    pub(crate) const RETURN_CALL: u8 = 0x12;
    pub(crate) const RETURN_CALL_INDIRECT: u8 = 0x13;
    pub(crate) const DROP: u8 = 0x1a;
    pub(crate) const SELECT: u8 = 0x1b;
    pub(crate) const LOCAL_GET: u8 = 0x20;
    pub(crate) const LOCAL_SET: u8 = 0x21;
    pub(crate) const LOCAL_TEE: u8 = 0x22;
    pub(crate) const GLOBAL_GET: u8 = 0x23;
    pub(crate) const GLOBAL_SET: u8 = 0x24;
    pub(crate) const I32_LOAD: u8 = 0x28;
    pub(crate) const I64_LOAD: u8 = 0x29;
    pub(crate) const F32_LOAD: u8 = 0x2a;
    pub(crate) const F64_LOAD: u8 = 0x2b;
    pub(crate) const I32_LOAD8_S: u8 = 0x2c;
    pub(crate) const I32_LOAD8_U: u8 = 0x2d;
    pub(crate) const I32_LOAD16_S: u8 = 0x2e;
    pub(crate) const I32_LOAD16_U: u8 = 0x2f;
    pub(crate) const I64_LOAD8_S: u8 = 0x30;
    pub(crate) const I64_LOAD8_U: u8 = 0x31;
    pub(crate) const I64_LOAD16_S: u8 = 0x32;
    pub(crate) const I64_LOAD16_U: u8 = 0x33;
    pub(crate) const I64_LOAD32_S: u8 = 0x34;
    pub(crate) const I64_LOAD32_U: u8 = 0x35;
    pub(crate) const I32_STORE: u8 = 0x36;
    pub(crate) const I64_STORE: u8 = 0x37;
    pub(crate) const F32_STORE: u8 = 0x38;
    pub(crate) const F64_STORE: u8 = 0x39;
    pub(crate) const I32_STORE8: u8 = 0x3a;
    pub(crate) const I32_STORE16: u8 = 0x3b;
    pub(crate) const I64_STORE8: u8 = 0x3c;
    pub(crate) const I64_STORE16: u8 = 0x3d;
    pub(crate) const I64_STORE32: u8 = 0x3e;
    pub(crate) const I32_CONST: u8 = 0x41;
    pub(crate) const I64_CONST: u8 = 0x42;
    pub(crate) const F32_CONST: u8 = 0x43;
    pub(crate) const F64_CONST: u8 = 0x44;
    pub(crate) const I32_EQZ: u8 = 0x45;
    pub(crate) const I32_EQ: u8 = 0x46;
    pub(crate) const I32_NE: u8 = 0x47;
    pub(crate) const I32_LT_S: u8 = 0x48;
    pub(crate) const I32_LT_U: u8 = 0x49;
    pub(crate) const I32_GT_S: u8 = 0x4a;
    pub(crate) const I32_GT_U: u8 = 0x4b;
    pub(crate) const I32_LE_S: u8 = 0x4c;
    pub(crate) const I32_LE_U: u8 = 0x4d;
    pub(crate) const I32_GE_S: u8 = 0x4e;
    pub(crate) const I32_GE_U: u8 = 0x4f;
    pub(crate) const I64_EQZ: u8 = 0x50;
    pub(crate) const I64_EQ: u8 = 0x51;
    pub(crate) const I64_NE: u8 = 0x52;
    pub(crate) const I64_LT_S: u8 = 0x53;
    pub(crate) const I64_LT_U: u8 = 0x54;
    pub(crate) const I64_GT_S: u8 = 0x55;
    pub(crate) const I64_GT_U: u8 = 0x56;
    pub(crate) const I64_LE_S: u8 = 0x57;
    pub(crate) const I64_LE_U: u8 = 0x58;
    pub(crate) const I64_GE_S: u8 = 0x59;
    pub(crate) const I64_GE_U: u8 = 0x5a;
    pub(crate) const F32_EQ: u8 = 0x5b;
    pub(crate) const F32_NE: u8 = 0x5c;
    pub(crate) const F32_LT: u8 = 0x5d;
    pub(crate) const F32_GT: u8 = 0x5e;
    pub(crate) const F32_LE: u8 = 0x5f;
    pub(crate) const F32_GE: u8 = 0x60;
    pub(crate) const F64_EQ: u8 = 0x61;
    pub(crate) const F64_NE: u8 = 0x62;
    pub(crate) const F64_LT: u8 = 0x63;
    pub(crate) const F64_GT: u8 = 0x64;
    pub(crate) const F64_LE: u8 = 0x65;
    pub(crate) const F64_GE: u8 = 0x66;
    pub(crate) const I32_CLZ: u8 = 0x67;
    pub(crate) const I32_CTZ: u8 = 0x68;
    pub(crate) const I32_POPCNT: u8 = 0x69;
    pub(crate) const I32_ADD: u8 = 0x6a;
    pub(crate) const I32_SUB: u8 = 0x6b;
    pub(crate) const I32_MUL: u8 = 0x6c;
    pub(crate) const I32_DIV_S: u8 = 0x6d;
    pub(crate) const I32_DIV_U: u8 = 0x6e;
    pub(crate) const I32_REM_S: u8 = 0x6f;
    pub(crate) const I32_REM_U: u8 = 0x70;
    pub(crate) const I32_AND: u8 = 0x71;
    pub(crate) const I32_OR: u8 = 0x72;
    pub(crate) const I32_XOR: u8 = 0x73;
    pub(crate) const I32_SHL: u8 = 0x74;
    pub(crate) const I32_SHR_S: u8 = 0x75;
    pub(crate) const I32_SHR_U: u8 = 0x76;
    pub(crate) const I32_ROTL: u8 = 0x77;
    pub(crate) const I32_ROTR: u8 = 0x78;
    pub(crate) const I64_CLZ: u8 = 0x79;
    pub(crate) const I64_CTZ: u8 = 0x7a;
    pub(crate) const I64_POPCNT: u8 = 0x7b;
    pub(crate) const I64_ADD: u8 = 0x7c;
    pub(crate) const I64_SUB: u8 = 0x7d;
    pub(crate) const I64_MUL: u8 = 0x7e;
    pub(crate) const I64_DIV_S: u8 = 0x7f;
    pub(crate) const I64_DIV_U: u8 = 0x80;
    pub(crate) const I64_REM_S: u8 = 0x81;
    pub(crate) const I64_REM_U: u8 = 0x82;
    pub(crate) const I64_AND: u8 = 0x83;
    pub(crate) const I64_OR: u8 = 0x84;
    pub(crate) const I64_XOR: u8 = 0x85;
    pub(crate) const I64_SHL: u8 = 0x86;
    pub(crate) const I64_SHR_S: u8 = 0x87;
    pub(crate) const I64_SHR_U: u8 = 0x88;
    pub(crate) const I64_ROTL: u8 = 0x89;
    pub(crate) const I64_ROTR: u8 = 0x8a;
    pub(crate) const F32_ABS: u8 = 0x8b;
    pub(crate) const F32_NEG: u8 = 0x8c;
    pub(crate) const F32_CEIL: u8 = 0x8d;
    pub(crate) const F32_FLOOR: u8 = 0x8e;
    pub(crate) const F32_TRUNC: u8 = 0x8f;
    pub(crate) const F32_NEAREST: u8 = 0x90;
    pub(crate) const F32_SQRT: u8 = 0x91;
    pub(crate) const F32_ADD: u8 = 0x92;
    pub(crate) const F32_SUB: u8 = 0x93;
    pub(crate) const F32_MUL: u8 = 0x94;
    pub(crate) const F32_DIV: u8 = 0x95;
    pub(crate) const F32_MIN: u8 = 0x96;
    pub(crate) const F32_MAX: u8 = 0x97;
    pub(crate) const F32_COPYSIGN: u8 = 0x98;
    pub(crate) const F64_ABS: u8 = 0x99;
    pub(crate) const F64_NEG: u8 = 0x9a;
    pub(crate) const F64_CEIL: u8 = 0x9b;
    pub(crate) const F64_FLOOR: u8 = 0x9c;
    pub(crate) const F64_TRUNC: u8 = 0x9d;
    pub(crate) const F64_NEAREST: u8 = 0x9e;
    pub(crate) const F64_SQRT: u8 = 0x9f;
    pub(crate) const F64_ADD: u8 = 0xa0;
    pub(crate) const F64_SUB: u8 = 0xa1;
    pub(crate) const F64_MUL: u8 = 0xa2;
    pub(crate) const F64_DIV: u8 = 0xa3;
    pub(crate) const F64_MIN: u8 = 0xa4;
    pub(crate) const F64_MAX: u8 = 0xa5;
    pub(crate) const F64_COPYSIGN: u8 = 0xa6;
    pub(crate) const I32_WRAP_I64: u8 = 0xa7;
    pub(crate) const I32_TRUNC_F32_S: u8 = 0xa8;
    pub(crate) const I32_TRUNC_F32_U: u8 = 0xa9;
    pub(crate) const I32_TRUNC_F64_S: u8 = 0xaa;
    pub(crate) const I32_TRUNC_F64_U: u8 = 0xab;
    pub(crate) const I64_EXTEND_I32_S: u8 = 0xac;
    pub(crate) const I64_EXTEND_I32_U: u8 = 0xad;
    pub(crate) const I64_TRUNC_F32_S: u8 = 0xae;
    pub(crate) const I64_TRUNC_F32_U: u8 = 0xaf;
    pub(crate) const I64_TRUNC_F64_S: u8 = 0xb0;
    pub(crate) const I64_TRUNC_F64_U: u8 = 0xb1;
    pub(crate) const F32_CONVERT_I32_S: u8 = 0xb2;
    pub(crate) const F32_CONVERT_I32_U: u8 = 0xb3;
    pub(crate) const F32_CONVERT_I64_S: u8 = 0xb4;
    pub(crate) const F32_CONVERT_I64_U: u8 = 0xb5;
    pub(crate) const F32_DEMOTE_F64: u8 = 0xb6;
    pub(crate) const F64_CONVERT_I32_S: u8 = 0xb7;
    pub(crate) const F64_CONVERT_I32_U: u8 = 0xb8;
    pub(crate) const F64_CONVERT_I64_S: u8 = 0xb9;
    pub(crate) const F64_CONVERT_I64_U: u8 = 0xba;
    pub(crate) const F64_PROMOTE_F32: u8 = 0xbb;
    pub(crate) const I32_REINTERPRET_F32: u8 = 0xbc;
    pub(crate) const I64_REINTERPRET_F64: u8 = 0xbd;
    pub(crate) const F32_REINTERPRET_I32: u8 = 0xbe;
    pub(crate) const F64_REINTERPRET_I64: u8 = 0xbf;
    pub(crate) const I32_EXTEND8_S: u8 = 0xc0;
    pub(crate) const I32_EXTEND16_S: u8 = 0xc1;
    pub(crate) const I64_EXTEND8_S: u8 = 0xc2;
    pub(crate) const I64_EXTEND16_S: u8 = 0xc3;
    pub(crate) const I64_EXTEND32_S: u8 = 0xc4;
    pub(crate) const PREFIX_FC: u8 = 0xfc;
    pub(crate) const PREFIX_SIMD: u8 = 0xfd;
}

/// opcodes after the SIMD prefix
#[allow(dead_code)] // see `op`
pub(crate) mod simd {
    pub(crate) const V128_LOAD: u32 = 0x0;
    pub(crate) const V128_CONST: u32 = 0xc;
    pub(crate) const I8X16_SHUFFLE: u32 = 0xd;
    pub(crate) const I8X16_SWIZZLE: u32 = 0xe;
    pub(crate) const I8X16_SPLAT: u32 = 0xf;
    pub(crate) const I16X8_SPLAT: u32 = 0x10;
    pub(crate) const I32X4_SPLAT: u32 = 0x11;
    pub(crate) const I64X2_SPLAT: u32 = 0x12;
    pub(crate) const F32X4_SPLAT: u32 = 0x13;
    pub(crate) const F64X2_SPLAT: u32 = 0x14;
    pub(crate) const I8X16_EXTRACT_LANE_S: u32 = 0x15;
    pub(crate) const I8X16_EXTRACT_LANE_U: u32 = 0x16;
    pub(crate) const I8X16_REPLACE_LANE: u32 = 0x17;
    pub(crate) const I16X8_EXTRACT_LANE_S: u32 = 0x18;
    pub(crate) const I16X8_EXTRACT_LANE_U: u32 = 0x19;
    pub(crate) const I16X8_REPLACE_LANE: u32 = 0x1a;
    pub(crate) const I32X4_EXTRACT_LANE: u32 = 0x1b;
    pub(crate) const I32X4_REPLACE_LANE: u32 = 0x1c;
    pub(crate) const I64X2_EXTRACT_LANE: u32 = 0x1d;
    pub(crate) const I64X2_REPLACE_LANE: u32 = 0x1e;
    pub(crate) const F32X4_EXTRACT_LANE: u32 = 0x1f;
    pub(crate) const F32X4_REPLACE_LANE: u32 = 0x20;
    pub(crate) const F64X2_EXTRACT_LANE: u32 = 0x21;
    pub(crate) const F64X2_REPLACE_LANE: u32 = 0x22;
    pub(crate) const I8X16_EQ: u32 = 0x23;
    pub(crate) const I8X16_NE: u32 = 0x24;
    pub(crate) const I8X16_LT_S: u32 = 0x25;
    pub(crate) const I8X16_LT_U: u32 = 0x26;
    pub(crate) const I8X16_GT_S: u32 = 0x27;
    pub(crate) const I8X16_GT_U: u32 = 0x28;
    pub(crate) const I8X16_LE_S: u32 = 0x29;
    pub(crate) const I8X16_LE_U: u32 = 0x2a;
    pub(crate) const I8X16_GE_S: u32 = 0x2b;
    pub(crate) const I8X16_GE_U: u32 = 0x2c;
    pub(crate) const I16X8_EQ: u32 = 0x2d;
    pub(crate) const I16X8_NE: u32 = 0x2e;
    pub(crate) const I16X8_LT_S: u32 = 0x2f;
    pub(crate) const I16X8_LT_U: u32 = 0x30;
    pub(crate) const I16X8_GT_S: u32 = 0x31;
    pub(crate) const I16X8_GT_U: u32 = 0x32;
    pub(crate) const I16X8_LE_S: u32 = 0x33;
    pub(crate) const I16X8_LE_U: u32 = 0x34;
    pub(crate) const I16X8_GE_S: u32 = 0x35;
    pub(crate) const I16X8_GE_U: u32 = 0x36;
    pub(crate) const I32X4_EQ: u32 = 0x37;
    pub(crate) const I32X4_NE: u32 = 0x38;
    pub(crate) const I32X4_LT_S: u32 = 0x39;
    pub(crate) const I32X4_LT_U: u32 = 0x3a;
    pub(crate) const I32X4_GT_S: u32 = 0x3b;
    pub(crate) const I32X4_GT_U: u32 = 0x3c;
    pub(crate) const I32X4_LE_S: u32 = 0x3d;
    pub(crate) const I32X4_LE_U: u32 = 0x3e;
    pub(crate) const I32X4_GE_S: u32 = 0x3f;
    pub(crate) const I32X4_GE_U: u32 = 0x40;
    pub(crate) const F32X4_EQ: u32 = 0x41;
    pub(crate) const F32X4_NE: u32 = 0x42;
    pub(crate) const F32X4_LT: u32 = 0x43;
    pub(crate) const F32X4_GT: u32 = 0x44;
    pub(crate) const F32X4_LE: u32 = 0x45;
    pub(crate) const F32X4_GE: u32 = 0x46;
    pub(crate) const F64X2_EQ: u32 = 0x47;
    pub(crate) const F64X2_NE: u32 = 0x48;
    pub(crate) const F64X2_LT: u32 = 0x49;
    pub(crate) const F64X2_GT: u32 = 0x4a;
    pub(crate) const F64X2_LE: u32 = 0x4b;
    pub(crate) const F64X2_GE: u32 = 0x4c;
    pub(crate) const V128_NOT: u32 = 0x4d;
    pub(crate) const V128_AND: u32 = 0x4e;
    pub(crate) const V128_ANDNOT: u32 = 0x4f;
    pub(crate) const V128_OR: u32 = 0x50;
    pub(crate) const V128_XOR: u32 = 0x51;
    pub(crate) const V128_BITSELECT: u32 = 0x52;
    pub(crate) const I8X16_ABS: u32 = 0x60;
    pub(crate) const I8X16_NEG: u32 = 0x61;
    pub(crate) const I8X16_POPCNT: u32 = 0x62;
    pub(crate) const I8X16_SHL: u32 = 0x6b;
    pub(crate) const I8X16_SHR_S: u32 = 0x6c;
    pub(crate) const I8X16_SHR_U: u32 = 0x6d;
    pub(crate) const I8X16_ADD: u32 = 0x6e;
    pub(crate) const I8X16_SUB: u32 = 0x71;
    pub(crate) const I8X16_MIN_S: u32 = 0x76;
    pub(crate) const I8X16_MIN_U: u32 = 0x77;
    pub(crate) const I8X16_MAX_S: u32 = 0x78;
    pub(crate) const I8X16_MAX_U: u32 = 0x79;
    pub(crate) const I16X8_EXTADD_PAIRWISE_I8X16_S: u32 = 0x7c;
    pub(crate) const I16X8_EXTADD_PAIRWISE_I8X16_U: u32 = 0x7d;
    pub(crate) const I32X4_EXTADD_PAIRWISE_I16X8_S: u32 = 0x7e;
    pub(crate) const I32X4_EXTADD_PAIRWISE_I16X8_U: u32 = 0x7f;
    pub(crate) const I16X8_ABS: u32 = 0x80;
    pub(crate) const I16X8_NEG: u32 = 0x81;
    pub(crate) const I16X8_EXTEND_LOW_I8X16_S: u32 = 0x87;
    pub(crate) const I16X8_EXTEND_HIGH_I8X16_S: u32 = 0x88;
    pub(crate) const I16X8_EXTEND_LOW_I8X16_U: u32 = 0x89;
    pub(crate) const I16X8_EXTEND_HIGH_I8X16_U: u32 = 0x8a;
    pub(crate) const I16X8_SHL: u32 = 0x8b;
    pub(crate) const I16X8_SHR_S: u32 = 0x8c;
    pub(crate) const I16X8_SHR_U: u32 = 0x8d;
    pub(crate) const I16X8_ADD: u32 = 0x8e;
    pub(crate) const I16X8_SUB: u32 = 0x91;
    pub(crate) const I16X8_MUL: u32 = 0x95;
    pub(crate) const I16X8_MIN_S: u32 = 0x96;
    pub(crate) const I16X8_MIN_U: u32 = 0x97;
    pub(crate) const I16X8_MAX_S: u32 = 0x98;
    pub(crate) const I16X8_MAX_U: u32 = 0x99;
    pub(crate) const I16X8_EXTMUL_LOW_I8X16_S: u32 = 0x9c;
    pub(crate) const I16X8_EXTMUL_HIGH_I8X16_S: u32 = 0x9d;
    pub(crate) const I16X8_EXTMUL_LOW_I8X16_U: u32 = 0x9e;
    pub(crate) const I16X8_EXTMUL_HIGH_I8X16_U: u32 = 0x9f;
    pub(crate) const I32X4_ABS: u32 = 0xa0;
    pub(crate) const I32X4_NEG: u32 = 0xa1;
    pub(crate) const I32X4_EXTEND_LOW_I16X8_S: u32 = 0xa7;
    pub(crate) const I32X4_EXTEND_HIGH_I16X8_S: u32 = 0xa8;
    pub(crate) const I32X4_EXTEND_LOW_I16X8_U: u32 = 0xa9;
    pub(crate) const I32X4_EXTEND_HIGH_I16X8_U: u32 = 0xaa;
    pub(crate) const I32X4_SHL: u32 = 0xab;
    pub(crate) const I32X4_SHR_S: u32 = 0xac;
    pub(crate) const I32X4_SHR_U: u32 = 0xad;
    pub(crate) const I32X4_ADD: u32 = 0xae;
    pub(crate) const I32X4_SUB: u32 = 0xb1;
    pub(crate) const I32X4_MUL: u32 = 0xb5;
    pub(crate) const I32X4_MIN_S: u32 = 0xb6;
    pub(crate) const I32X4_MIN_U: u32 = 0xb7;
    pub(crate) const I32X4_MAX_S: u32 = 0xb8;
    pub(crate) const I32X4_MAX_U: u32 = 0xb9;
    pub(crate) const I32X4_EXTMUL_LOW_I16X8_S: u32 = 0xbc;
    pub(crate) const I32X4_EXTMUL_HIGH_I16X8_S: u32 = 0xbd;
    pub(crate) const I32X4_EXTMUL_LOW_I16X8_U: u32 = 0xbe;
    pub(crate) const I32X4_EXTMUL_HIGH_I16X8_U: u32 = 0xbf;
    pub(crate) const I64X2_ABS: u32 = 0xc0;
    pub(crate) const I64X2_NEG: u32 = 0xc1;
    pub(crate) const I64X2_EXTEND_LOW_I32X4_S: u32 = 0xc7;
    pub(crate) const I64X2_EXTEND_HIGH_I32X4_S: u32 = 0xc8;
    pub(crate) const I64X2_EXTEND_LOW_I32X4_U: u32 = 0xc9;
    pub(crate) const I64X2_EXTEND_HIGH_I32X4_U: u32 = 0xca;
    pub(crate) const I64X2_SHL: u32 = 0xcb;
    pub(crate) const I64X2_SHR_S: u32 = 0xcc;
    pub(crate) const I64X2_SHR_U: u32 = 0xcd;
    pub(crate) const I64X2_ADD: u32 = 0xce;
    pub(crate) const I64X2_SUB: u32 = 0xd1;
    pub(crate) const I64X2_MUL: u32 = 0xd5;
    pub(crate) const I64X2_EQ: u32 = 0xd6;
    pub(crate) const I64X2_NE: u32 = 0xd7;
    pub(crate) const I64X2_LT_S: u32 = 0xd8;
    pub(crate) const I64X2_GT_S: u32 = 0xd9;
    pub(crate) const I64X2_LE_S: u32 = 0xda;
    pub(crate) const I64X2_GE_S: u32 = 0xdb;
    pub(crate) const I64X2_EXTMUL_LOW_I32X4_S: u32 = 0xdc;
    pub(crate) const I64X2_EXTMUL_HIGH_I32X4_S: u32 = 0xdd;
    pub(crate) const I64X2_EXTMUL_LOW_I32X4_U: u32 = 0xde;
    pub(crate) const I64X2_EXTMUL_HIGH_I32X4_U: u32 = 0xdf;
    pub(crate) const F32X4_ABS: u32 = 0xe0;
    pub(crate) const F32X4_NEG: u32 = 0xe1;
    pub(crate) const F32X4_SQRT: u32 = 0xe3;
    pub(crate) const F32X4_ADD: u32 = 0xe4;
    pub(crate) const F32X4_SUB: u32 = 0xe5;
    pub(crate) const F32X4_MUL: u32 = 0xe6;
    pub(crate) const F32X4_DIV: u32 = 0xe7;
    pub(crate) const F32X4_MIN: u32 = 0xe8;
    pub(crate) const F32X4_MAX: u32 = 0xe9;
    pub(crate) const F64X2_ABS: u32 = 0xec;
    pub(crate) const F64X2_NEG: u32 = 0xed;
    pub(crate) const F64X2_SQRT: u32 = 0xef;
    pub(crate) const F64X2_ADD: u32 = 0xf0;
    pub(crate) const F64X2_SUB: u32 = 0xf1;
    pub(crate) const F64X2_MUL: u32 = 0xf2;
    pub(crate) const F64X2_DIV: u32 = 0xf3;
    pub(crate) const F64X2_MIN: u32 = 0xf4;
    pub(crate) const F64X2_MAX: u32 = 0xf5;
    pub(crate) const I32X4_TRUNC_SAT_F32X4_S: u32 = 0xf8;
    pub(crate) const I32X4_TRUNC_SAT_F32X4_U: u32 = 0xf9;
    pub(crate) const F32X4_CONVERT_I32X4_S: u32 = 0xfa;
    pub(crate) const F32X4_CONVERT_I32X4_U: u32 = 0xfb;
    pub(crate) const F32X4_RELAXED_MADD: u32 = 0x105;
    pub(crate) const F32X4_RELAXED_NMADD: u32 = 0x106;
    pub(crate) const F64X2_RELAXED_MADD: u32 = 0x107;
    pub(crate) const F64X2_RELAXED_NMADD: u32 = 0x108;

    // by lane width: index 0-3 for lanes of 8, 16, 32 and 64 bits
    pub(crate) const SPLAT: [u32; 4] = [I8X16_SPLAT, I16X8_SPLAT, I32X4_SPLAT, I64X2_SPLAT];
    pub(crate) const EXTRACT_LANE_S: [u32; 4] =
        [I8X16_EXTRACT_LANE_S, I16X8_EXTRACT_LANE_S, I32X4_EXTRACT_LANE, I64X2_EXTRACT_LANE];
    pub(crate) const EXTRACT_LANE_U: [u32; 4] =
        [I8X16_EXTRACT_LANE_U, I16X8_EXTRACT_LANE_U, I32X4_EXTRACT_LANE, I64X2_EXTRACT_LANE];
    pub(crate) const REPLACE_LANE: [u32; 4] =
        [I8X16_REPLACE_LANE, I16X8_REPLACE_LANE, I32X4_REPLACE_LANE, I64X2_REPLACE_LANE];
}

/// Appends instructions to a byte buffer. Implemented by `Code` (module assembly, helper functions) and by the
/// lifter's `Em`, which adds locals and the guest register file.
pub(crate) trait Emit {
    fn code(&mut self) -> &mut Vec<u8>;

    /// one opcode, or one immediate byte
    fn op(&mut self, b: u8) {
        self.code().push(b)
    }
    fn ops(&mut self, b: &[u8]) {
        self.code().extend_from_slice(b)
    }
    /// unsigned LEB128
    fn u(&mut self, v: u64) {
        uleb(self.code(), v)
    }
    /// signed LEB128
    fn s(&mut self, mut v: i64) {
        loop {
            let b = (v & 0x7F) as u8;
            v >>= 7;
            if (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0) {
                return self.code().push(b);
            }
            self.code().push(b | 0x80);
        }
    }
    fn i32c(&mut self, v: i32) {
        self.op(op::I32_CONST);
        self.s(v.into())
    }
    fn i64c(&mut self, v: i64) {
        self.op(op::I64_CONST);
        self.s(v)
    }
    fn f32c(&mut self, v: f32) {
        self.op(op::F32_CONST);
        self.ops(&v.to_le_bytes())
    }
    fn f64c(&mut self, v: f64) {
        self.op(op::F64_CONST);
        self.ops(&v.to_le_bytes())
    }
    fn gget(&mut self, i: u32) {
        self.op(op::GLOBAL_GET);
        self.u(i.into())
    }
    fn gset(&mut self, i: u32) {
        self.op(op::GLOBAL_SET);
        self.u(i.into())
    }
    /// a load or store with alignment hint 1 and offset 0
    fn mem(&mut self, opcode: u8) {
        self.ops(&[opcode, 0, 0])
    }
    /// ... with an alignment hint of 1 << `align` bytes
    fn mem_aligned(&mut self, opcode: u8, align: u8) {
        self.ops(&[opcode, align, 0])
    }
    fn simd(&mut self, opcode: u32) {
        self.op(op::PREFIX_SIMD);
        self.u(opcode.into())
    }
    /// a saturating float-to-int conversion: 4 for i64 results, plus 2 for f64 operands, plus 1 for unsigned
    fn trunc_sat(&mut self, form: u8) {
        self.ops(&[op::PREFIX_FC, form])
    }
    fn select(&mut self) {
        self.op(op::SELECT)
    }
    fn drop_(&mut self) {
        self.op(op::DROP)
    }

    fn block(&mut self) {
        self.ops(&[op::BLOCK, VOID])
    }
    fn loop_(&mut self) {
        self.ops(&[op::LOOP, VOID])
    }
    fn if_(&mut self) {
        self.if_ty(VOID)
    }
    /// `if` with one result of type `ty`
    fn if_ty(&mut self, ty: u8) {
        self.ops(&[op::IF, ty])
    }
    fn else_(&mut self) {
        self.op(op::ELSE)
    }
    fn end(&mut self) {
        self.op(op::END)
    }
    fn br(&mut self, depth: u32) {
        self.op(op::BR);
        self.u(depth.into())
    }
    fn br_if(&mut self, depth: u32) {
        self.op(op::BR_IF);
        self.u(depth.into())
    }
    fn br_table(&mut self, targets: impl ExactSizeIterator<Item = u32>, default: u32) {
        self.op(op::BR_TABLE);
        self.u(targets.len() as u64);
        for depth in targets {
            self.u(depth.into())
        }
        self.u(default.into())
    }
    fn return_(&mut self) {
        self.op(op::RETURN)
    }
    fn unreachable(&mut self) {
        self.op(op::UNREACHABLE)
    }
    fn call(&mut self, f: u32) {
        self.op(op::CALL);
        self.u(f.into())
    }
    fn return_call(&mut self, f: u32) {
        self.op(op::RETURN_CALL);
        self.u(f.into())
    }
    /// through table 0, with function type 0 (no parameters, no results)
    fn call_indirect(&mut self) {
        self.ops(&[op::CALL_INDIRECT, 0, 0])
    }
    /// see `call_indirect`
    fn return_call_indirect(&mut self) {
        self.ops(&[op::RETURN_CALL_INDIRECT, 0, 0])
    }
}

pub(crate) fn uleb(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8)
}

/// a plain instruction or section buffer
#[derive(Default)]
pub(crate) struct Code(pub(crate) Vec<u8>);

impl Emit for Code {
    fn code(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Code {
    pub(crate) fn lget(&mut self, i: u32) {
        self.op(op::LOCAL_GET);
        self.u(i.into())
    }
    pub(crate) fn lset(&mut self, i: u32) {
        self.op(op::LOCAL_SET);
        self.u(i.into())
    }
    pub(crate) fn name(&mut self, s: &str) {
        self.sized(s.as_bytes())
    }
    /// a byte vector: its length, then its bytes
    pub(crate) fn sized(&mut self, bytes: &[u8]) {
        self.u(bytes.len() as u64);
        self.ops(bytes)
    }
    pub(crate) fn import(&mut self, name: &str, kind: u8) {
        self.name("env");
        self.name(name);
        self.op(kind)
    }
    pub(crate) fn export(&mut self, name: &str, kind: u8, index: u32) {
        self.name(name);
        self.op(kind);
        self.u(index.into())
    }
}

/// a module under construction
pub(crate) struct Module(Vec<u8>);

impl Module {
    pub(crate) fn new() -> Module {
        Module(b"\0asm\x01\0\0\0".to_vec())
    }
    /// append a section; returns the offset of its contents in the module
    pub(crate) fn section(&mut self, id: u8, contents: &Code) -> usize {
        self.0.push(id);
        uleb(&mut self.0, contents.0.len() as u64);
        let start = self.0.len();
        self.0.extend_from_slice(&contents.0);
        start
    }
    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leb128_encodings() {
        let u = |v| {
            let mut c = Code::default();
            c.u(v);
            c.0
        };
        let s = |v| {
            let mut c = Code::default();
            c.s(v);
            c.0
        };
        assert_eq!(u(0), [0]);
        assert_eq!(u(127), [0x7f]);
        assert_eq!(u(128), [0x80, 1]);
        assert_eq!(u(624_485), [0xe5, 0x8e, 0x26]);
        assert_eq!(u(u64::MAX).len(), 10);
        assert_eq!(s(63), [0x3f]);
        assert_eq!(s(64), [0xc0, 0]);
        assert_eq!(s(-64), [0x40]);
        assert_eq!(s(-123_456), [0xc0, 0xbb, 0x78]);
    }

    #[test]
    fn sections_report_where_their_contents_start() {
        let mut m = Module::new();
        assert_eq!(m.section(sec::TYPE, &Code(vec![0])), 10);
        assert_eq!(m.section(sec::CODE, &Code(vec![7; 200])), 14);
        assert_eq!(m.finish().len(), 214);
    }

    #[test]
    fn br_table_has_a_count_the_targets_and_the_default() {
        let mut c = Code::default();
        c.br_table([3, 200].into_iter(), 1);
        assert_eq!(c.0, [op::BR_TABLE, 2, 3, 0xc8, 1, 1]);
    }
}
