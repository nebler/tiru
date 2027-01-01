// Lazy shared-library entry scanner & minimal Wasm trampoline stub generator.
//
// Platform-neutral: no Node or DOM APIs (shared between host/node.ts and web/ browser workers).
//
// When a dynamic linker (ld-musl) mmaps an arm64 ET_DYN shared object with PROT_EXEC, instead of
// eagerly translating, compiling, and instantiating its full Wasm module, LinuxHost can:
//   1. Scan the ELF's dynamic metadata (.dynsym, DT_INIT/DT_FINI, DT_INIT_ARRAY/DT_FINI_ARRAY,
//      DT_RELA/DT_JMPREL relative & irelative entries, DT_RELR, e_entry) to find every code entry
//      address reachable from outside the library before it has ever executed.
//   2. Classify proven pure GCC CRT no-ops (_init/_fini empty stubs, crtbeginS.o frame_dummy when
//      __register_frame_info is NULL and __TMC_END__ == __TMC_LIST__, and __do_global_dtors_aux
//      when the library was never materialized) so ld-musl's startup/shutdown loops do not force
//      compilation of unused DT_NEEDED libraries (e.g. libreadline, libncursesw, libonig).
//   3. Emit a tiny Wasm stub module populating only those table slots; on first non-noop call, the
//      stub invokes env.lazy(slot) to materialize the real PIC Wasm module into the shared table
//      and immediately dispatches via call_indirect with all guest registers and stack intact.

const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const PF_X = 1;

const DT_HASH = 4;
const DT_SYMTAB = 6;
const DT_RELA = 7;
const DT_RELASZ = 8;
const DT_INIT = 12;
const DT_FINI = 13;
const DT_PLTRELSZ = 2;
const DT_JMPREL = 23;
const DT_INIT_ARRAY = 25;
const DT_FINI_ARRAY = 26;
const DT_INIT_ARRAYSZ = 27;
const DT_FINI_ARRAYSZ = 28;
const DT_RELRSZ = 35;
const DT_RELR = 36;
const DT_GNU_HASH = 0x6ffffef5;

const SHT_DYNSYM = 11;

const R_AARCH64_RELATIVE = 1027;
const R_AARCH64_IRELATIVE = 1032;

const STT_NOTYPE = 0;
const STT_FUNC = 2;
const STT_GNU_IFUNC = 10;

export type CrtNoopCheck =
  | { kind: "always" }
  | { kind: "ifGotZero"; gotVa: number }
  | { kind: "finiIfUnmaterialized"; deregGotVa?: number };

export interface LazyElfScan {
  /** sorted unique link-time code VAs that need a lazy table stub */
  entries: number[];
  /** link-time code VA -> proven CRT no-op condition */
  crtNoops: Map<number, CrtNoopCheck>;
  /** exclusive upper bound of executable PT_LOAD file contents (link-time VA) */
  maxExecVa: number;
}

interface LoadSeg {
  va: number;
  off: number;
  fsz: number;
  msz: number;
  exec: boolean;
}

function signExtend(val: number, bits: number): number {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

/** Decode ADRP target page: pcPage + sign_extend(immhi:immlo) << 12 */
function decodeAdrp(pc: number, insn: number): { rd: number; page: number } | null {
  if (((insn & 0x9f000000) >>> 0) !== 0x90000000) return null;
  const rd = insn & 31;
  const immlo = (insn >>> 29) & 3;
  const immhi = (insn >>> 5) & 0x7ffff;
  const imm = signExtend((immhi << 2) | immlo, 21);
  const page = (pc & ~4095) + imm * 4096;
  return { rd, page };
}

/** Decode unsigned-offset 64-bit LDR Xt, [Xn, #imm*8] */
function decodeLdrXImm(insn: number): { rt: number; rn: number; off: number } | null {
  if (((insn & 0xffc00000) >>> 0) !== 0xf9400000) return null;
  const rt = insn & 31;
  const rn = (insn >>> 5) & 31;
  const imm12 = (insn >>> 10) & 0xfff;
  return { rt, rn, off: imm12 * 8 };
}

/** Decode ADD Xd, Xn, #imm12 (sh=0 or sh=1) */
function decodeAddXImm(insn: number): { rd: number; rn: number; imm: number } | null {
  if (((insn & 0xff800000) >>> 0) !== 0x91000000) return null;
  const rd = insn & 31;
  const rn = (insn >>> 5) & 31;
  const sh = (insn >>> 22) & 1;
  const imm12 = (insn >>> 10) & 0xfff;
  return { rd, rn, imm: sh ? imm12 << 12 : imm12 };
}

/** Decode CBZ Xt, target */
function decodeCbzX(pc: number, insn: number): { rt: number; target: number } | null {
  if (((insn & 0xff000000) >>> 0) !== 0xb4000000) return null;
  const rt = insn & 31;
  const imm19 = signExtend((insn >>> 5) & 0x7ffff, 19);
  return { rt, target: pc + imm19 * 4 };
}

/** Decode B target */
function decodeB(pc: number, insn: number): number | null {
  if (((insn & 0xfc000000) >>> 0) !== 0x14000000) return null;
  const imm26 = signExtend(insn & 0x3ffffff, 26);
  return pc + imm26 * 4;
}

/** Decode BL target */
function decodeBl(pc: number, insn: number): number | null {
  if (((insn & 0xfc000000) >>> 0) !== 0x94000000) return null;
  const imm26 = signExtend(insn & 0x3ffffff, 26);
  return pc + imm26 * 4;
}

/**
 * Scan an arm64 ELF64 ET_DYN shared library for external entry points and GCC CRT no-ops.
 */
export function scanDynamicElf(elf: Uint8Array): LazyElfScan {
  const dv = new DataView(elf.buffer, elf.byteOffset, elf.byteLength);
  const entry = Number(dv.getBigUint64(24, true));
  const phoff = Number(dv.getBigUint64(32, true));
  const shoff = Number(dv.getBigUint64(40, true));
  const phent = dv.getUint16(54, true);
  const phnum = dv.getUint16(56, true);
  const shent = dv.getUint16(58, true);
  const shnum = dv.getUint16(60, true);

  const loads: LoadSeg[] = [];
  let dynVa = 0, dynSz = 0;
  for (let i = 0; i < phnum; i++) {
    const o = phoff + i * phent;
    if (o + 56 > elf.length) break;
    const ty = dv.getUint32(o, true);
    const flags = dv.getUint32(o + 4, true);
    const off = Number(dv.getBigUint64(o + 8, true));
    const va = Number(dv.getBigUint64(o + 16, true));
    const fsz = Number(dv.getBigUint64(o + 32, true));
    const msz = Number(dv.getBigUint64(o + 40, true));
    if (ty === PT_LOAD) loads.push({ va, off, fsz, msz, exec: (flags & PF_X) !== 0 });
    else if (ty === PT_DYNAMIC) { dynVa = va; dynSz = msz; }
  }

  const execSegs = loads.filter((s) => s.exec && s.fsz > 0);
  const maxExecVa = execSegs.reduce((m, s) => Math.max(m, (s.va + s.fsz + 3) & ~3), 0);
  const minExecVa = execSegs.length ? execSegs.reduce((m, s) => Math.min(m, s.va & ~3), Infinity) : 0;
  const singleExec = execSegs.length === 1 ? execSegs[0] : null;
  const exLo = singleExec ? singleExec.va : 0;
  const exHi = singleExec ? singleExec.va + singleExec.fsz : 0;

  // Flat bitset over 4-byte instruction words in [minExecVa, maxExecVa) avoids Set hashing & sorting.
  const wordCount = maxExecVa > minExecVa ? Math.ceil((maxExecVa - minExecVa) / 4) : 0;
  const useBits = wordCount > 0 && wordCount <= (8 << 20);
  const bits = useBits ? new Uint8Array((wordCount + 7) >> 3) : null;
  const fallbackSet = useBits ? null : new Set<number>();

  const inExec = (va: number): boolean => {
    if (va <= 0 || (va & 3) !== 0) return false;
    if (singleExec) return va >= exLo && va < exHi;
    for (let i = 0; i < execSegs.length; i++) {
      const s = execSegs[i];
      if (va >= s.va && va < s.va + s.fsz) return true;
    }
    return false;
  };

  const addEntry = (va: number | null) => {
    if (va === null || !inExec(va)) return;
    if (bits) {
      const idx = (va - minExecVa) >>> 2;
      bits[idx >>> 3] |= 1 << (idx & 7);
    } else {
      fallbackSet!.add(va);
    }
  };

  const vaToOff = (va: number, len = 1): number => {
    for (let i = 0; i < loads.length; i++) {
      const s = loads[i];
      if (va >= s.va && va + len <= s.va + s.fsz) return s.off + (va - s.va);
    }
    return -1;
  };

  const u32 = (va: number): number | null => {
    const o = vaToOff(va, 4);
    return o >= 0 && o + 4 <= elf.length ? dv.getUint32(o, true) : null;
  };
  const u64 = (va: number): number | null => {
    const o = vaToOff(va, 8);
    return o >= 0 && o + 8 <= elf.length ? Number(dv.getBigUint64(o, true)) : null;
  };

  addEntry(entry);

  const tags = new Map<number, number>();
  if (dynVa && dynSz) {
    for (let off = 0; off + 16 <= dynSz; off += 16) {
      const tag = u64(dynVa + off);
      const val = u64(dynVa + off + 8);
      if (tag === null || val === null || tag === 0) break;
      tags.set(tag, val);
    }
  }

  const initArr = tags.get(DT_INIT_ARRAY) ?? 0, initArrSz = tags.get(DT_INIT_ARRAYSZ) ?? 0;
  const finiArr = tags.get(DT_FINI_ARRAY) ?? 0, finiArrSz = tags.get(DT_FINI_ARRAYSZ) ?? 0;

  // Relative relocations map ONLY for init_array/fini_array slots (avoids allocating tens of thousands of Map entries)
  const relMap = new Map<number, number>();
  const recordRel = (rOff: number, rVal: number) => {
    if ((initArrSz && rOff >= initArr && rOff < initArr + initArrSz) ||
        (finiArrSz && rOff >= finiArr && rOff < finiArr + finiArrSz)) {
      relMap.set(rOff, rVal);
    }
    addEntry(rVal);
  };
  const readRela = (va: number | undefined, sz: number | undefined) => {
    if (!va || !sz) return;
    const baseOff = vaToOff(va, sz);
    if (baseOff >= 0 && baseOff + sz <= elf.length) {
      for (let off = 0; off + 24 <= sz; off += 24) {
        const o = baseOff + off;
        const rTy = dv.getUint32(o + 8, true);
        if (rTy === R_AARCH64_RELATIVE || rTy === R_AARCH64_IRELATIVE) {
          recordRel(Number(dv.getBigUint64(o, true)), Number(dv.getBigUint64(o + 16, true)));
        }
      }
      return;
    }
    for (let off = 0; off + 24 <= sz; off += 24) {
      const rOff = u64(va + off);
      const rInfo = u64(va + off + 8);
      const rAddend = u64(va + off + 16);
      if (rOff === null || rInfo === null || rAddend === null) break;
      const rTy = rInfo % 0x1_0000_0000;
      if (rTy === R_AARCH64_RELATIVE || rTy === R_AARCH64_IRELATIVE) recordRel(rOff, rAddend);
    }
  };
  readRela(tags.get(DT_RELA), tags.get(DT_RELASZ));
  readRela(tags.get(DT_JMPREL), tags.get(DT_PLTRELSZ));

  // DT_RELR compressed relative relocations
  const relrVa = tags.get(DT_RELR), relrSz = tags.get(DT_RELRSZ);
  if (relrVa && relrSz) {
    let next = 0;
    for (let off = 0; off + 8 <= relrSz; off += 8) {
      const o = vaToOff(relrVa + off, 8);
      if (o < 0 || o + 8 > elf.length) break;
      const word = dv.getBigUint64(o, true);
      if ((word & 1n) === 0n) {
        const addr = Number(word);
        const val = u64(addr);
        if (val !== null) recordRel(addr, val);
        next = addr + 8;
      } else {
        for (let bit = 0; bit < 63; bit++) {
          if (((word >> BigInt(bit + 1)) & 1n) === 1n) {
            const addr = next + bit * 8;
            const val = u64(addr);
            if (val !== null) recordRel(addr, val);
          }
        }
        next += 63 * 8;
      }
    }
  }

  // DT_SYMTAB (.dynsym): determine symbol count via DT_HASH, DT_GNU_HASH, or section headers
  const symtabVa = tags.get(DT_SYMTAB);
  if (symtabVa !== undefined) {
    let nsyms = 0;
    const hashVa = tags.get(DT_HASH);
    const gnuHashVa = tags.get(DT_GNU_HASH);
    if (hashVa !== undefined) {
      nsyms = u32(hashVa + 4) ?? 0;
    } else if (gnuHashVa !== undefined) {
      const nbuckets = u32(gnuHashVa) ?? 0;
      const symoffset = u32(gnuHashVa + 4) ?? 0;
      const bloomSize = u32(gnuHashVa + 8) ?? 0;
      const bucketsVa = gnuHashVa + 16 + bloomSize * 8;
      const chainsVa = bucketsVa + nbuckets * 4;
      let maxSym = symoffset;
      for (let i = 0; i < nbuckets; i++) {
        const b = u32(bucketsVa + i * 4) ?? 0;
        if (b > maxSym) maxSym = b;
      }
      if (maxSym >= symoffset && nbuckets > 0) {
        let idx = maxSym;
        while (idx < 200_000) {
          const ch = u32(chainsVa + (idx - symoffset) * 4);
          if (ch === null) break;
          idx++;
          if (ch & 1) break;
        }
        nsyms = idx;
      }
    }
    if (nsyms === 0 && shoff && shent === 64 && shnum > 0) {
      for (let i = 0; i < shnum; i++) {
        const o = shoff + i * 64;
        if (o + 64 > elf.length) break;
        if (dv.getUint32(o + 4, true) === SHT_DYNSYM) {
          nsyms = Math.floor(Number(dv.getBigUint64(o + 32, true)) / 24);
          break;
        }
      }
    }
    for (let i = 1; i < nsyms; i++) {
      const o = vaToOff(symtabVa + i * 24, 24);
      if (o < 0 || o + 24 > elf.length) break;
      const stInfo = elf[o + 4];
      const stShndx = dv.getUint16(o + 6, true);
      if (stShndx === 0) continue;
      const stType = stInfo & 0xf;
      if (stType !== STT_FUNC && stType !== STT_GNU_IFUNC && stType !== STT_NOTYPE) continue;
      const stVal = Number(dv.getBigUint64(o + 8, true));
      addEntry(stVal);
    }
  }

  // DT_INIT / DT_FINI / DT_INIT_ARRAY / DT_FINI_ARRAY
  const initVa = tags.get(DT_INIT);
  const finiVa = tags.get(DT_FINI);
  addEntry(initVa ?? null);
  addEntry(finiVa ?? null);

  const initArrVAs: number[] = [];
  if (initArr && initArrSz) {
    for (let off = 0; off + 8 <= initArrSz; off += 8) {
      const fn = relMap.get(initArr + off) ?? u64(initArr + off);
      if (fn === null) break;
      if (inExec(fn)) { addEntry(fn); initArrVAs.push(fn); }
    }
  }

  const finiArrVAs: number[] = [];
  if (finiArr && finiArrSz) {
    for (let off = 0; off + 8 <= finiArrSz; off += 8) {
      const fn = relMap.get(finiArr + off) ?? u64(finiArr + off);
      if (fn === null) break;
      if (inExec(fn)) { addEntry(fn); finiArrVAs.push(fn); }
    }
  }

  // Classify proven GCC CRT no-ops (never skips real constructors/destructors)
  const crtNoops = new Map<number, CrtNoopCheck>();

  /** Exact 4-instruction empty _init / _fini from GCC crti.o/crtn.o */
  const isEmptyInitFini = (va: number): boolean =>
    u32(va) === 0xa9bf7bfd && // stp x29, x30, [sp, #-0x10]!
    u32(va + 4) === 0x910003fd && // mov x29, sp
    u32(va + 8) === 0xa8c17bfd && // ldp x29, x30, [sp], #0x10
    u32(va + 12) === 0xd65f03c0; // ret

  /** Verify GCC register_tm_clones when __TMC_END__ == __TMC_LIST__ (guaranteed no-op) */
  const isNoopRegisterTmClones = (va: number): boolean => {
    const w0 = u32(va), w1 = u32(va + 4), w2 = u32(va + 8), w3 = u32(va + 12);
    const w4 = u32(va + 16), w5 = u32(va + 20), w6 = u32(va + 24), w7 = u32(va + 28), w8 = u32(va + 32);
    if (w0 === null || w1 === null || w2 === null || w3 === null || w4 === null || w5 === null || w6 === null || w7 === null || w8 === null) return false;
    const a0 = decodeAdrp(va, w0), d0 = decodeAddXImm(w1);
    const a1 = decodeAdrp(va + 8, w2), d1 = decodeAddXImm(w3);
    if (!a0 || !d0 || !a1 || !d1) return false;
    if (a0.rd !== 0 || d0.rd !== 0 || d0.rn !== 0 || a1.rd !== 1 || d1.rd !== 1 || d1.rn !== 1) return false;
    if (a0.page + d0.imm !== a1.page + d1.imm) return false;
    if (w4 !== 0xcb000021 || w5 !== 0xd37ffc22 || w6 !== 0x8b810c41 || w7 !== 0x9341fc21) return false;
    const cbz = decodeCbzX(va + 32, w8);
    if (!cbz || cbz.rt !== 1) return false;
    return u32(cbz.target) === 0xd65f03c0; // ret
  };

  /** Verify GCC deregister_tm_clones when __TMC_END__ == __TMC_LIST__ (guaranteed no-op) */
  const isNoopDeregisterTmClones = (va: number): boolean => {
    const w0 = u32(va), w1 = u32(va + 4), w2 = u32(va + 8), w3 = u32(va + 12), w4 = u32(va + 16), w5 = u32(va + 20);
    if (w0 === null || w1 === null || w2 === null || w3 === null || w4 === null || w5 === null) return false;
    const a0 = decodeAdrp(va, w0), d0 = decodeAddXImm(w1);
    const a1 = decodeAdrp(va + 8, w2), d1 = decodeAddXImm(w3);
    if (!a0 || !d0 || !a1 || !d1) return false;
    if (a0.rd !== 0 || d0.rd !== 0 || d0.rn !== 0 || a1.rd !== 1 || d1.rd !== 1 || d1.rn !== 1) return false;
    if (a0.page + d0.imm !== a1.page + d1.imm) return false;
    if (w4 !== 0xeb00003f) return false; // cmp x1, x0
    if (((w5 & 0xff00001f) >>> 0) !== 0x54000000) return false; // b.eq target
    const target = va + 20 + signExtend((w5 >>> 5) & 0x7ffff, 19) * 4;
    return u32(target) === 0xd65f03c0; // ret
  };

  /** Verify GCC crtbeginS.o frame_dummy -> checks GOT[__register_frame_info], then register_tm_clones */
  const checkFrameDummy = (va: number): CrtNoopCheck | null => {
    if (isNoopRegisterTmClones(va)) return { kind: "always" };
    const w0 = u32(va), w1 = u32(va + 4), w2 = u32(va + 8);
    if (w0 === null || w1 === null || w2 === null) return null;
    const adrp = decodeAdrp(va, w0), ldr = decodeLdrXImm(w1), cbz = decodeCbzX(va + 8, w2);
    if (!adrp || !ldr || !cbz) return null;
    if (adrp.rd !== 0 || ldr.rt !== 0 || ldr.rn !== 0 || cbz.rt !== 0) return null;
    const gotVa = adrp.page + ldr.off;
    const wTgt = u32(cbz.target);
    if (wTgt === null) return null;
    const regTm = decodeB(cbz.target, wTgt);
    if (regTm === null || !isNoopRegisterTmClones(regTm)) return null;
    return { kind: "ifGotZero", gotVa };
  };

  /** Verify GCC crtbeginS.o __do_global_dtors_aux (no-op if library was never materialized) */
  const checkDoGlobalDtorsAux = (va: number): CrtNoopCheck | null => {
    // Pattern:
    // +0:  stp x29, x30, [sp, #-0x20]!  (0xa9be7bfd)
    // +4:  mov x29, sp                  (0x910003fd)
    // +8:  str x19, [sp, #0x10]         (0xf9000bf3)
    // +12: adrp x19, ...
    // +16: ldrb w0, [x19, #imm]
    // +20: tbnz w0, #0, epilogue
    if (u32(va) !== 0xa9be7bfd || u32(va + 4) !== 0x910003fd || u32(va + 8) !== 0xf9000bf3) return null;
    const a19 = decodeAdrp(va + 12, u32(va + 12) ?? 0);
    const w16 = u32(va + 16), w20 = u32(va + 20);
    if (!a19 || a19.rd !== 19 || w16 === null || w20 === null) return null;
    if (((w16 & 0xffc003ff) >>> 0) !== 0x39400260) return null; // ldrb w0, [x19, #imm]
    if (((w20 & 0xfff8001f) >>> 0) !== 0x37000000) return null; // tbnz w0, #0, target
    // Find bl deregister_tm_clones and optional adrp/ldr/cbz for __deregister_frame_info
    let foundDeregTm = false;
    let deregGotVa: number | undefined;
    for (let off = 24; off <= 80; off += 4) {
      const w = u32(va + off);
      if (w === null || w === 0xd65f03c0) break; // stop at end of function (ret)
      const bl = decodeBl(va + off, w);
      if (bl !== null && isNoopDeregisterTmClones(bl)) {
        foundDeregTm = true;
        // Check right after bl deregister_tm_clones for __deregister_frame_info GOT load
        const n0 = u32(va + off + 4), n1 = u32(va + off + 8), n2 = u32(va + off + 12);
        if (n0 !== null && n1 !== null && n2 !== null) {
          const da = decodeAdrp(va + off + 4, n0), dl = decodeLdrXImm(n1), dc = decodeCbzX(va + off + 12, n2);
          if (da && dl && dc && da.rd === 0 && dl.rt === 0 && dl.rn === 0 && dc.rt === 0) {
            deregGotVa = da.page + dl.off;
          }
        }
        break;
      }
    }
    if (!foundDeregTm) return null;
    return { kind: "finiIfUnmaterialized", deregGotVa };
  };

  if (initVa !== undefined && isEmptyInitFini(initVa)) crtNoops.set(initVa, { kind: "always" });
  if (finiVa !== undefined && isEmptyInitFini(finiVa)) crtNoops.set(finiVa, { kind: "always" });
  for (const va of initArrVAs) {
    const chk = checkFrameDummy(va);
    if (chk) crtNoops.set(va, chk);
  }
  for (const va of finiArrVAs) {
    const chk = checkDoGlobalDtorsAux(va);
    if (chk) crtNoops.set(va, chk);
  }

  let entriesOut: number[];
  if (bits) {
    entriesOut = [];
    for (let b = 0; b < bits.length; b++) {
      let mask = bits[b];
      if (!mask) continue;
      const baseWord = b << 3;
      while (mask) {
        const lsb = mask & -mask;
        const bit = 31 - Math.clz32(lsb);
        entriesOut.push(minExecVa + ((baseWord + bit) << 2));
        mask ^= lsb;
      }
    }
  } else {
    entriesOut = [...fallbackSet!].sort((a, b) => a - b);
  }

  return {
    entries: entriesOut,
    crtNoops,
    maxExecVa,
  };
}

/** Tiny compiled Wasm module providing native `table.fill(start, ref.null func, len)`. */
let clearTableMod: WebAssembly.Module | null = null;
const CLEAR_TABLE_WASM = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type: (i32, i32) -> ()
  0x01, 0x06, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x00,
  // Import: env.tbl (table funcref min=0)
  0x02, 0x0d, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x03, 0x74, 0x62, 0x6c, 0x01, 0x70, 0x00, 0x00,
  // Function: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Export: "clear" -> func 0
  0x07, 0x09, 0x01, 0x05, 0x63, 0x6c, 0x65, 0x61, 0x72, 0x00, 0x00,
  // Code: local.get 0; ref.null func; local.get 1; table.fill 0; end
  0x0a, 0x0d, 0x01, 0x0b, 0x00, 0x20, 0x00, 0xd0, 0x70, 0x20, 0x01, 0xfc, 0x11, 0x00, 0x0b,
]);

/** Bind a native Wasm `table.fill` range-clearer to `tbl` (clears thousands of slots in ~5 µs). */
export function makeTableClearer(tbl: WebAssembly.Table): (start: number, len: number) => void {
  if (!clearTableMod) clearTableMod = new WebAssembly.Module(CLEAR_TABLE_WASM);
  const inst = new WebAssembly.Instance(clearTableMod, { env: { tbl } });
  return inst.exports.clear as (start: number, len: number) => void;
}

// ------------------------------------------------------------------ minimal Wasm lazy-stub module builder
class Buf {
  b: Uint8Array;
  n = 0;
  constructor(cap = 256) { this.b = new Uint8Array(cap); }
  private grow(need: number) {
    if (this.n + need <= this.b.length) return;
    let cap = this.b.length;
    while (cap < this.n + need) cap *= 2;
    const nb = new Uint8Array(cap);
    nb.set(this.b.subarray(0, this.n));
    this.b = nb;
  }
  u8(v: number) { this.grow(1); this.b[this.n++] = v; }
  bytes(arr: ArrayLike<number>) {
    this.grow(arr.length);
    for (let i = 0; i < arr.length; i++) this.b[this.n++] = arr[i];
  }
  uleb(v: number) {
    this.grow(5);
    let x = v >>> 0;
    do {
      let c = x & 0x7f;
      x >>>= 7;
      if (x) c |= 0x80;
      this.b[this.n++] = c;
    } while (x);
  }
  sleb(v: number) {
    this.grow(5);
    let x = v | 0;
    for (;;) {
      const c = x & 0x7f;
      x >>= 7;
      if ((x === 0 && (c & 0x40) === 0) || (x === -1 && (c & 0x40) !== 0)) {
        this.b[this.n++] = c;
        return;
      }
      this.b[this.n++] = c | 0x80;
    }
  }
  str(s: string) {
    this.uleb(s.length);
    this.grow(s.length);
    for (let i = 0; i < s.length; i++) this.b[this.n++] = s.charCodeAt(i);
  }
  section(id: number, body: Buf) {
    this.u8(id);
    this.uleb(body.n);
    this.grow(body.n);
    this.b.set(body.b.subarray(0, body.n), this.n);
    this.n += body.n;
  }
  finish(): Uint8Array { return this.b.subarray(0, this.n); }
}

/**
 * Emit a minimal Wasm module whose active element segments place a tiny trampoline stub at each slot
 * in `slots`. Each stub calls `env.lazy(slot)`:
 *   - if `env.lazy(slot)` returns 0 (verified pure CRT no-op; host already set G_PC = x30), return.
 *   - if `env.lazy(slot)` returns non-zero (host materialized the real PIC module into `env.tbl`),
 *     immediately dispatch via `call_indirect (type 0) slot` to the real translated function.
 */
export function buildLazyStubModule(slots: number[]): Uint8Array {
  const n = slots.length;
  const out = new Buf(128 + n * 32);
  out.bytes([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

  // Section 1 (Type): type 0 = () -> (), type 1 = (i32) -> (i32)
  const ty = new Buf(16);
  ty.bytes([2, 0x60, 0x00, 0x00, 0x60, 0x01, 0x7f, 0x01, 0x7f]);
  out.section(1, ty);

  // Section 2 (Import): env.lazy (func type 1), env.tbl (table funcref min=0)
  const imp = new Buf(32);
  imp.u8(2);
  imp.str("env"); imp.str("lazy"); imp.bytes([0x00, 0x01]);
  imp.str("env"); imp.str("tbl"); imp.bytes([0x01, 0x70, 0x00, 0x00]);
  out.section(2, imp);

  // Section 3 (Function): N stubs, each of type 0 (func indices 1..N)
  const fn = new Buf(8 + n);
  fn.uleb(n);
  fn.b.fill(0, fn.n, fn.n + n);
  fn.n += n;
  out.section(3, fn);

  // Section 9 (Element): N active element segments placing stub (1+i) at tbl[slots[i]]
  const elem = new Buf(8 + n * 12);
  elem.uleb(n);
  for (let i = 0; i < n; i++) {
    elem.u8(0x00); elem.u8(0x41);
    elem.sleb(slots[i]);
    elem.u8(0x0b); elem.u8(0x01);
    elem.uleb(1 + i);
  }
  out.section(9, elem);

  // Section 10 (Code): N bodies
  const code = new Buf(8 + n * 20);
  code.uleb(n);
  const body = new Buf(32);
  for (let i = 0; i < n; i++) {
    body.n = 0;
    body.u8(0x00); // 0 local decls
    body.u8(0x41); body.sleb(slots[i]); // i32.const slot
    body.u8(0x10); body.u8(0x00); // call 0 (env.lazy)
    body.u8(0x04); body.u8(0x40); // if (void)
    body.u8(0x41); body.sleb(slots[i]); // i32.const slot
    body.u8(0x11); body.u8(0x00); body.u8(0x00); // call_indirect type=0 table=0
    body.u8(0x0b); // end if
    body.u8(0x0b); // end func
    code.uleb(body.n);
    code.bytes(body.b.subarray(0, body.n));
  }
  out.section(10, code);

  return out.finish();
}
