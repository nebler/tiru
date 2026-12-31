// node tests/host-arena.ts
import assert from "node:assert/strict";
import * as abi from "../host/abi.ts";
import { CODE_BASE, CODE_LIMIT, CodeArena, MAX_TABLE_SLOTS, MMAP_BASE, MmapAllocator } from "../host/arena.ts";
import { LinuxHost } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";

// 1. CodeArena: ET_EXEC reservation at 0x400000, gap skipping, table ceiling, rollback, [lo, hi) resolve
{
  const arena = new CodeArena();
  arena.reserve(0x400000, 0x412000, "demo-nopie");
  assert.throws(() => arena.reserve(0x408000, 0x420000, "overlap"), /overlaps/);
  assert.throws(() => arena.reserve(0x10000, 0x20000, "too-low"), /outside usable arena/);
  assert.throws(() => arena.reserve(CODE_LIMIT, CODE_LIMIT + 0x10000, "too-high"), /outside usable arena/);

  const ld = arena.alloc(0xd0000, "ld.so");
  assert.equal(ld, 0x100000);
  // libstdc++ (0x2a5000) does not fit between 0x1d0000 and 0x400000, so it must skip past 0x412000!
  const libstd = arena.alloc(0x2a5000, "libstdc++.so.6");
  assert(libstd !== null && libstd >= 0x420000, `expected >= 0x420000, got 0x${libstd?.toString(16)}`);
  // A smaller library fits in the gap [0x1d0000, 0x400000)
  const small = arena.alloc(0x80000, "libsmall.so");
  assert.equal(small, 0x1d0000);

  // resolve uses [lo, hi), so an address below ET_EXEC resolves to ld.so, never demo-nopie
  assert.equal(arena.resolve(0x12a19c)?.label, "ld.so");
  assert.equal(arena.resolve(0x404000)?.label, "demo-nopie");
  assert.equal(arena.resolve(0x3f0000), undefined);

  // Enforce V8's 10,000,000-slot ceiling without mutating state on failure
  const before = arena.occupied().length;
  assert.equal(arena.alloc(50 << 20, "too-big"), null);
  assert.equal(arena.occupied().length, before);
  assert(arena.tableSlotsNeeded(CODE_LIMIT) <= MAX_TABLE_SLOTS);
  assert(arena.fitsTable(CODE_LIMIT));
  assert(!arena.fitsTable(CODE_BASE + MAX_TABLE_SLOTS * 4));

  // Rollback releases span cleanly
  assert.equal(arena.release(small), true);
  assert.equal(arena.alloc(0x80000, "reused"), small);
}

// 2. MmapAllocator: interval coalescing, MAP_FIXED replacement never aliases live memory, madvise check
{
  const mm = new MmapAllocator();
  const a = mm.alloc(8192, true, abi.PROT_READ | abi.PROT_WRITE);
  assert.equal(a, MMAP_BASE);
  mm.unmap(a, 8192);
  mm.unmap(a, 8192); // duplicate unmap is idempotent
  assert.deepEqual(mm.freeRanges(), [{ lo: MMAP_BASE, hi: 0xf0000000 }]);

  // Reclaim the first page via MAP_FIXED; next alloc must NOT alias `a`!
  mm.mapFixed(a, 4096, true, abi.PROT_READ | abi.PROT_WRITE);
  const b = mm.alloc(4096, true, abi.PROT_READ | abi.PROT_WRITE);
  assert.equal(b, a + 4096);
  assert.equal(mm.isAnonymousRange(a, 8192), true);

  // File mapping via MAP_FIXED marks page non-anonymous
  mm.mapFixed(a + 4096, 4096, false, abi.PROT_READ);
  assert.equal(mm.isAnonymousRange(a, 4096), true);
  assert.equal(mm.isAnonymousRange(a, 8192), false);

  // MAP_FIXED below MMAP_BASE (e.g. ld.so segment overlay) leaves mmap free ranges intact
  const freeBefore = mm.freeRanges().map((r) => ({ ...r }));
  mm.mapFixed(0x120000, 4096, false, abi.PROT_READ | abi.PROT_WRITE);
  assert.deepEqual(mm.freeRanges(), freeBefore);
}

// 3. LinuxHost mmap integration: anonymous ignores fd, tight ELF library detection, loader errors -> Fatal + rollback
{
  const makeElf = (etype: number, machine: number, eclass = 2) => {
    const b = new Uint8Array(4096);
    b.set([0x7f, 0x45, 0x4c, 0x46, eclass, 1, 1, 0], 0);
    const dv = new DataView(b.buffer);
    dv.setUint16(16, etype, true);
    dv.setUint16(18, machine, true);
    dv.setBigUint64(32, 64n, true); // phoff
    dv.setUint16(54, 56, true); // phent
    dv.setUint16(56, 1, true); // phnum
    dv.setUint32(64, 1, true); // PT_LOAD
    dv.setBigUint64(64 + 8, 0n, true);
    dv.setBigUint64(64 + 16, 0n, true);
    dv.setBigUint64(64 + 32, 4096n, true);
    dv.setBigUint64(64 + 40, 4096n, true);
    return b;
  };

  const mem = new MemFs({
    "/lib/arm64.so": makeElf(3, 183, 2),
    "/lib/x86.so": makeElf(3, 62, 2),
    "/lib/elf32.so": makeElf(3, 183, 1),
  });
  let loadAttempts = 0;
  const host = new LinuxHost({
    elf: new Uint8Array(0), meta: { entry: 0, brk: 0, pic: true }, argv: ["arena-test"],
    fs: mem, cwd: "/", stdout: () => {},
    loadModule: () => { loadAttempts++; throw new Error("boom in translator"); },
  });
  host.mem = new WebAssembly.Memory({ initial: 4100 });
  host.u8 = new Uint8Array(host.mem.buffer);
  host.dv = new DataView(host.mem.buffer);
  host.regs = Array.from({ length: 104 }, () => new WebAssembly.Global({ value: "i64", mutable: true }, 0n));
  host.tbl = new WebAssembly.Table({ element: "anyfunc", initial: 0 });
  const put = (off: number, s: string) => { host.u8.set(new TextEncoder().encode(s + "\0"), off); return off; };
  const sys = (nr: number, a0 = 0, a1 = 0, a2 = 0, a3 = 0, a4 = 0, a5 = 0) =>
    Number(host.sys(BigInt(nr), BigInt(a0), BigInt(a1), BigInt(a2), BigInt(a3), BigInt(a4), BigInt(a5)));

  // Anonymous private mapping ignores invalid fd=999
  const anon = sys(222, 0, 4096, abi.PROT_READ | abi.PROT_WRITE, abi.MAP_PRIVATE | abi.MAP_ANONYMOUS, 999, 0);
  assert(anon >= MMAP_BASE);
  // Zero-length and unaligned MAP_FIXED fail with EINVAL
  assert.equal(sys(222, 0, 0, abi.PROT_READ, abi.MAP_PRIVATE | abi.MAP_ANONYMOUS, -1, 0), abi.E.INVAL);
  assert.equal(sys(222, MMAP_BASE + 123, 4096, abi.PROT_READ, abi.MAP_PRIVATE | abi.MAP_ANONYMOUS | abi.MAP_FIXED, -1, 0), abi.E.INVAL);

  // Read-only mmap of arm64 ET_DYN ELF must NOT trigger translation or consume CodeArena
  const fdArm = sys(56, abi.AT_FDCWD, put(100, "/lib/arm64.so"), abi.O_RDONLY, 0);
  const roMap = sys(222, 0, 4096, abi.PROT_READ, abi.MAP_PRIVATE, fdArm, 0);
  assert(roMap >= MMAP_BASE);
  assert.equal(loadAttempts, 0);
  assert.equal(host.codeArena.occupied().length, 0);

  // PROT_EXEC mmap of x86_64 or ELF32 must NOT trigger translation
  const fdX86 = sys(56, abi.AT_FDCWD, put(100, "/lib/x86.so"), abi.O_RDONLY, 0);
  assert(sys(222, 0, 4096, abi.PROT_READ | abi.PROT_EXEC, abi.MAP_PRIVATE, fdX86, 0) >= MMAP_BASE);
  const fd32 = sys(56, abi.AT_FDCWD, put(100, "/lib/elf32.so"), abi.O_RDONLY, 0);
  assert(sys(222, 0, 4096, abi.PROT_READ | abi.PROT_EXEC, abi.MAP_PRIVATE, fd32, 0) >= MMAP_BASE);
  assert.equal(loadAttempts, 0);

  // PROT_EXEC mmap of arm64 ET_DYN ELF triggers loadModule; error throws Fatal (not -EINVAL) and rolls back CodeArena!
  assert.throws(
    () => sys(222, 0, 4096, abi.PROT_READ | abi.PROT_EXEC, abi.MAP_PRIVATE, fdArm, 0),
    /boom in translator/,
  );
  assert.equal(loadAttempts, 1);
  assert.equal(host.codeArena.occupied().length, 0);
}

// 4. Cooperative thread drain on tid-1 SYS_exit, 12+ sleeping workers, and stop-flag worker pattern
{
  const ran: number[] = [];
  const host = new LinuxHost({
    elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["thr"], stdout: () => {},
  });
  host.mem = new WebAssembly.Memory({ initial: 2 });
  host.u8 = new Uint8Array(host.mem.buffer);
  host.dv = new DataView(host.mem.buffer);
  const globals: Record<string, { value: number | bigint }> = {};
  for (let i = 0; i < 104; i++) globals["g" + i] = { value: i >= 32 && i < 36 ? 0 : 0n };
  host.dv.setBigInt64(100, 0n, true);
  host.dv.setBigInt64(108, 1000n, true);
  host.ex = {
    ...globals,
    run() {
      const tid = Number(host.sys(178n, 0n, 0n, 0n, 0n, 0n, 0n));
      // Each worker sleeps once, records its tid, and exits with SYS_exit(0)
      assert.equal(host.sys(101n, 100n, 0n, 0n, 0n, 0n, 0n), 0n);
      ran.push(tid);
      host.sys(93n, 0n, 0n, 0n, 0n, 0n, 0n);
    },
  };

  // 12 workers that each sleep once and are joined via futex (must NOT hit depth cap!)
  const ctids: number[] = [];
  for (let i = 0; i < 12; i++) {
    const ctid = 512 + i * 8;
    const tid = Number(host.sys(220n, 0x100n | 0x200000n | 0x1000000n, 0x2000n, 0n, 0n, BigInt(ctid), 0n));
    assert.equal(tid, 2 + i);
    ctids.push(ctid);
  }
  for (const ctid of ctids) {
    while (host.dv.getInt32(ctid, true) !== 0) {
      const cur = host.dv.getInt32(ctid, true);
      host.sys(98n, BigInt(ctid), BigInt(abi.FUTEX_WAIT), BigInt(cur), 0n, 0n, 0n);
    }
  }
  assert.equal(ran.length, 12);

  // Register tid-1 clear-child-tid via set_tid_address; SYS_exit must clear it and drain remaining worker
  host.dv.setInt32(256, 1, true);
  assert.equal(host.sys(96n, 256n, 0n, 0n, 0n, 0n, 0n), 1n);
  const tidLast = Number(host.sys(220n, 0x100n, 0x3000n, 0n, 0n, 0n, 0n));
  assert.equal(tidLast, 14);
  assert.throws(() => host.sys(93n, 0n, 0n, 0n, 0n, 0n, 0n));
  assert.equal(host.dv.getInt32(256, true), 0);
  assert.equal(ran.length, 13);
}

// 5. Failed memory.grow during mmap returns -ENOMEM (not -EINVAL) and rolls back VMA
{
  const host = new LinuxHost({ elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["oom"], stdout: () => {} });
  host.mem = new WebAssembly.Memory({ initial: 1, maximum: 1 });
  host.u8 = new Uint8Array(host.mem.buffer);
  host.dv = new DataView(host.mem.buffer);
  const rc = Number(host.sys(222n, 0n, 4096n, BigInt(abi.PROT_READ | abi.PROT_WRITE), BigInt(abi.MAP_PRIVATE | abi.MAP_ANONYMOUS), -1n, 0n));
  assert.equal(rc, abi.E.NOMEM);
  assert.equal(host.mmapAlloc.live().length, 0);
}

// 6. Stop-flag worker pattern: worker loops `while (!stop) usleep(...)`; main sleeps, sets stop=1, joins
{
  let stop = false;
  let workerDone = false;
  const host = new LinuxHost({ elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["stopflag"], stdout: () => {} });
  host.mem = new WebAssembly.Memory({ initial: 2 });
  host.u8 = new Uint8Array(host.mem.buffer);
  host.dv = new DataView(host.mem.buffer);
  const globals: Record<string, { value: number | bigint }> = {};
  for (let i = 0; i < 104; i++) globals["g" + i] = { value: i >= 32 && i < 36 ? 0 : 0n };
  host.dv.setBigInt64(100, 0n, true);
  host.dv.setBigInt64(108, 1000n, true);
  host.ex = {
    ...globals,
    run() {
      let spins = 0;
      while (!stop) {
        if (++spins > 100) throw new Error("stop-flag worker hung!");
        host.sys(101n, 100n, 0n, 0n, 0n, 0n, 0n);
      }
      workerDone = true;
      host.sys(93n, 0n, 0n, 0n, 0n, 0n, 0n);
    },
  };
  const ctid = 512;
  assert.equal(Number(host.sys(220n, 0x100n | 0x200000n | 0x1000000n, 0x2000n, 0n, 0n, BigInt(ctid), 0n)), 2);
  // Main sleeps first (must NOT enter worker while stop===false), sets stop=1, then joins via futex
  assert.equal(host.sys(101n, 100n, 0n, 0n, 0n, 0n, 0n), 0n);
  stop = true;
  while (host.dv.getInt32(ctid, true) !== 0) {
    const cur = host.dv.getInt32(ctid, true);
    host.sys(98n, BigInt(ctid), BigInt(abi.FUTEX_WAIT), BigInt(cur), 0n, 0n, 0n);
  }
  assert.equal(workerDone, true);
}

console.log("host-arena.ts: PASS");
