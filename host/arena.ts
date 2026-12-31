// Address-space allocators for Tiru guests: CodeArena (PIC indirect-call table & ELF code spans)
// and MmapAllocator (interval-based VMA tracker for mmap / MAP_FIXED / munmap / madvise).
//
// Platform-neutral: no Node or DOM APIs (shared with browser builds).

/** Code arena base address; must match tiru's TBASE. */
export const CODE_BASE = 0x00100000;
/**
 * V8 caps a WebAssembly.Table at 10,000,000 slots. Each 4 bytes of guest code consumes 1 table slot
 * starting at CODE_BASE, so the usable code arena is ~38.1 MiB, not 63 MiB.
 */
export const MAX_TABLE_SLOTS = 10_000_000;
/** Last page-aligned upper bound whose table slot index fits strictly inside MAX_TABLE_SLOTS. */
export const CODE_LIMIT = (CODE_BASE + (MAX_TABLE_SLOTS - 1) * 4) & ~4095; // 0x02725000 (~38.1 MiB)

export const MMAP_BASE = 0x10000000;
export const MMAP_LIMIT = 0xf0000000;

export function alignUp(n: number, align: number): number {
  return Math.ceil(n / align) * align;
}

export function alignDown(n: number, align: number): number {
  return Math.floor(n / align) * align;
}

export interface CodeSpan {
  lo: number;
  hi: number;
  label: string;
}

/**
 * Manages occupied address intervals inside `[CODE_BASE, CODE_LIMIT)` for PIC executables,
 * non-PIE (`ET_EXEC`) fixed-address executables, interpreters, and shared libraries.
 *
 * Invariants:
 * - Every span `[lo, hi)` is page-aligned (`lo % 4096 === 0`, `hi % 4096 === 0`), non-empty,
 *   within `[base, limit]`, and non-overlapping with all other spans.
 * - `spans` is kept sorted by ascending `lo`.
 * - Every address in `[base, limit)` maps to a WebAssembly.Table slot `< MAX_TABLE_SLOTS`.
 */
export class CodeArena {
  readonly base: number;
  readonly limit: number;
  readonly defaultAlign: number;
  private spans: CodeSpan[] = [];

  constructor(base = CODE_BASE, limit = CODE_LIMIT, defaultAlign = 65536) {
    this.base = base;
    this.limit = limit;
    this.defaultAlign = defaultAlign;
  }

  /** Number of table slots required to cover up to `hiAddr` (exclusive). */
  tableSlotsNeeded(hiAddr: number): number {
    if (hiAddr <= this.base) return 0;
    return Math.ceil((hiAddr - this.base) / 4) + 1;
  }

  /** Whether `hiAddr` fits inside both `[base, limit]` and V8's table slot ceiling. */
  fitsTable(hiAddr: number): boolean {
    return hiAddr >= this.base && hiAddr <= this.limit && this.tableSlotsNeeded(hiAddr) <= MAX_TABLE_SLOTS;
  }

  /** Snapshot of occupied spans (sorted by `lo`). */
  occupied(): readonly CodeSpan[] {
    return this.spans;
  }

  /** Highest occupied end address, or `base` if empty. */
  top(): number {
    return this.spans.length ? this.spans[this.spans.length - 1].hi : this.base;
  }

  /**
   * Reserve a fixed address range `[lo, hi)` (e.g. for an `ET_EXEC` executable at 0x400000).
   * Throws an Error if outside `[base, limit]`, exceeds the table ceiling, or overlaps an existing span.
   */
  reserve(lo: number, hi: number, label = ""): CodeSpan {
    const a = alignDown(lo, 4096);
    const b = alignUp(hi, 4096);
    if (a < this.base || b > this.limit || a >= b || !this.fitsTable(b)) {
      throw new Error(
        `code arena range [0x${a.toString(16)}, 0x${b.toString(16)}) for ${label || "<elf>"} ` +
        `outside usable arena [0x${this.base.toString(16)}, 0x${this.limit.toString(16)})`,
      );
    }
    for (const s of this.spans) {
      if (a < s.hi && b > s.lo) {
        throw new Error(
          `code arena range [0x${a.toString(16)}, 0x${b.toString(16)}) for ${label || "<elf>"} ` +
          `overlaps existing ${s.label || "<elf>"} [0x${s.lo.toString(16)}, 0x${s.hi.toString(16)})`,
        );
      }
    }
    const span: CodeSpan = { lo: a, hi: b, label };
    let idx = 0;
    while (idx < this.spans.length && this.spans[idx].lo < a) idx++;
    this.spans.splice(idx, 0, span);
    return span;
  }

  /**
   * Find the lowest `align`-aligned free address for `size` bytes without mutating the arena.
   * Returns `null` if no gap fits within `[base, limit]` and `MAX_TABLE_SLOTS`.
   */
  findFree(size: number, align = this.defaultAlign): number | null {
    if (size <= 0) return null;
    const needed = alignUp(size, align);
    let cur = alignUp(this.base, align);
    for (const s of this.spans) {
      if (cur + needed <= s.lo) break;
      if (cur < s.hi) cur = alignUp(s.hi, align);
    }
    if (cur + needed > this.limit || !this.fitsTable(cur + needed)) return null;
    return cur;
  }

  /**
   * Allocate `size` bytes (rounded up to `align`) in the lowest fitting gap.
   * Returns the allocated start address, or `null` without mutating state if the arena is full.
   */
  alloc(size: number, label = "", align = this.defaultAlign): number | null {
    const addr = this.findFree(size, align);
    if (addr === null) return null;
    const end = addr + alignUp(size, align);
    this.reserve(addr, end, label);
    return addr;
  }

  /** Release a previously reserved/allocated span starting at `lo` (used for transactional rollback). */
  release(lo: number): boolean {
    const a = alignDown(lo, 4096);
    const idx = this.spans.findIndex((s) => s.lo === a);
    if (idx < 0) return false;
    this.spans.splice(idx, 1);
    return true;
  }

  /** Map a guest address to the span whose `[lo, hi)` contains it. */
  resolve(addr: number): CodeSpan | undefined {
    for (const s of this.spans) {
      if (addr >= s.lo && addr < s.hi) return s;
      if (s.lo > addr) break;
    }
    return undefined;
  }
}

export interface Vma {
  lo: number;
  hi: number;
  anon: boolean;
  prot: number;
}

interface Range {
  lo: number;
  hi: number;
}

/**
 * Interval-based VMA allocator for `[MMAP_BASE, MMAP_LIMIT)`.
 *
 * Maintains two complementary sorted, non-overlapping interval sets:
 * - `vmas`: live mappings with per-region `anon` and `prot` metadata.
 * - `free`: coalesced free gaps available for `alloc()`.
 *
 * Guarantees that `munmap` + `MAP_FIXED` replacement never leaves a live region on the free list,
 * duplicate `munmap` calls are idempotent, and `isAnonymousRange()` checks exact live coverage.
 */
export class MmapAllocator {
  readonly base: number;
  readonly limit: number;
  private vmas: Vma[] = [];
  private free: Range[];

  constructor(base = MMAP_BASE, limit = MMAP_LIMIT) {
    this.base = base;
    this.limit = limit;
    this.free = [{ lo: base, hi: limit }];
  }

  /** Snapshot of live VMAs (sorted by `lo`). */
  live(): readonly Vma[] {
    return this.vmas;
  }

  /** Snapshot of coalesced free ranges (sorted by `lo`). */
  freeRanges(): readonly Range[] {
    return this.free;
  }

  /** Highest end address of any live VMA (or `base` if none). */
  highestEnd(): number {
    return this.vmas.length ? this.vmas[this.vmas.length - 1].hi : this.base;
  }

  /** Allocate `size` bytes (rounded up to 4 KiB) from the first fitting free interval. */
  alloc(size: number, anon: boolean, prot: number): number | null {
    if (size <= 0) return null;
    const len = alignUp(size, 4096);
    for (let i = 0; i < this.free.length; i++) {
      const f = this.free[i];
      if (f.hi - f.lo >= len) {
        const addr = f.lo;
        f.lo += len;
        if (f.lo === f.hi) this.free.splice(i, 1);
        this.insertVma({ lo: addr, hi: addr + len, anon, prot });
        return addr;
      }
    }
    return null;
  }

  /**
   * Place a `MAP_FIXED` mapping at `[addr, alignUp(addr + size, 4096))`.
   * Any overlap with `[base, limit)` replaces existing VMAs and carves out free ranges so the region
   * can never be handed out again by `alloc()`. Mappings outside `[base, limit)` (e.g. `ld.so`
   * segment overlays in the code arena) are ignored by this allocator.
   */
  mapFixed(addr: number, size: number, anon: boolean, prot: number): void {
    if (size <= 0) return;
    const lo = Math.max(this.base, alignDown(addr, 4096));
    const hi = Math.min(this.limit, alignUp(addr + size, 4096));
    if (lo >= hi) return;
    this.removeFromVmas(lo, hi);
    this.removeFromFree(lo, hi);
    this.insertVma({ lo, hi, anon, prot });
  }

  /**
   * Unmap `[addr, alignUp(addr + size, 4096))`, splitting/trimming live VMAs and returning the
   * range to the coalesced free list. Idempotent on already-unmapped pages.
   */
  unmap(addr: number, size: number): void {
    if (size <= 0) return;
    const lo = Math.max(this.base, alignDown(addr, 4096));
    const hi = Math.min(this.limit, alignUp(addr + size, 4096));
    if (lo >= hi) return;
    this.removeFromVmas(lo, hi);
    this.addToFree(lo, hi);
  }

  /**
   * True iff every page in `[addr, alignUp(addr + size, 4096))` is covered by live private-anonymous VMAs.
   */
  isAnonymousRange(addr: number, size: number): boolean {
    if (size <= 0) return true;
    const lo = addr;
    const hi = alignUp(addr + size, 4096);
    if (lo < this.base || hi > this.limit || (lo & 4095) !== 0) return false;
    let cur = lo;
    for (const v of this.vmas) {
      if (v.hi <= cur) continue;
      if (v.lo > cur) return false; // gap
      if (!v.anon) return false;
      cur = Math.min(hi, v.hi);
      if (cur >= hi) return true;
    }
    return cur >= hi;
  }

  /** Update protection bits on live VMAs intersecting `[addr, alignUp(addr + size, 4096))`. */
  protect(addr: number, size: number, prot: number): void {
    if (size <= 0) return;
    const lo = Math.max(this.base, alignDown(addr, 4096));
    const hi = Math.min(this.limit, alignUp(addr + size, 4096));
    if (lo >= hi) return;
    const next: Vma[] = [];
    for (const v of this.vmas) {
      if (v.hi <= lo || v.lo >= hi) {
        next.push(v);
        continue;
      }
      if (v.lo < lo) next.push({ lo: v.lo, hi: lo, anon: v.anon, prot: v.prot });
      next.push({ lo: Math.max(v.lo, lo), hi: Math.min(v.hi, hi), anon: v.anon, prot });
      if (v.hi > hi) next.push({ lo: hi, hi: v.hi, anon: v.anon, prot: v.prot });
    }
    this.vmas = next;
  }

  private insertVma(v: Vma): void {
    let idx = 0;
    while (idx < this.vmas.length && this.vmas[idx].lo < v.lo) idx++;
    this.vmas.splice(idx, 0, v);
  }

  private removeFromVmas(lo: number, hi: number): void {
    const next: Vma[] = [];
    for (const v of this.vmas) {
      if (v.hi <= lo || v.lo >= hi) {
        next.push(v);
        continue;
      }
      if (v.lo < lo) next.push({ lo: v.lo, hi: lo, anon: v.anon, prot: v.prot });
      if (v.hi > hi) next.push({ lo: hi, hi: v.hi, anon: v.anon, prot: v.prot });
    }
    this.vmas = next;
  }

  private removeFromFree(lo: number, hi: number): void {
    const next: Range[] = [];
    for (const f of this.free) {
      if (f.hi <= lo || f.lo >= hi) {
        next.push(f);
        continue;
      }
      if (f.lo < lo) next.push({ lo: f.lo, hi: lo });
      if (f.hi > hi) next.push({ lo: hi, hi: f.hi });
    }
    this.free = next;
  }

  private addToFree(lo: number, hi: number): void {
    const next: Range[] = [];
    let curLo = lo;
    let curHi = hi;
    let inserted = false;
    for (const f of this.free) {
      if (f.hi < curLo) {
        next.push(f);
      } else if (f.lo > curHi) {
        if (!inserted) {
          next.push({ lo: curLo, hi: curHi });
          inserted = true;
        }
        next.push(f);
      } else {
        curLo = Math.min(curLo, f.lo);
        curHi = Math.max(curHi, f.hi);
      }
    }
    if (!inserted) next.push({ lo: curLo, hi: curHi });
    this.free = next;
  }
}
