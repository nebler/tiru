// Verification & cold-startup benchmark for lazy shared-library compilation & instantiation.
//
//   node tests/lazy-shlib.ts [--bench]
//
// Proves:
//   1. Lazy library loading produces byte-identical exit code, stdout, and stderr to eager loading
//      across stock Alpine binaries (lua5.4, jq, sqlite3, python3 + py1.py, demo + dlopen, cxxdemo
//      with C++ exceptions across .so boundaries, demo-nopie, demo-static-pie).
//   2. Unused DT_NEEDED libraries (e.g. libreadline.so.8 + libncursesw.so.6 in batch lua5.4 and
//      sqlite3) are NEVER translated, compiled, or instantiated (0 loadModule calls).
//   3. Libraries with real __attribute__((constructor)) (libdemo.so) or C++ exception registration
//      when libgcc_s.so.1 is present (cxxdemo) materialize automatically at the right point.
//   4. Measures cold-start wall & CPU times (warm disk cache and cold cache miss) eager vs lazy.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanDynamicElf } from "../host/lazy.ts";
import { ModuleCache, rootProgram, runNode } from "../host/node.ts";

const root = path.resolve(import.meta.dirname, "..");
const alpineRoot = path.join(root, "programs", "alpine", "root");
if (!fs.existsSync(path.join(alpineRoot, "lib", "ld-musl-aarch64.so.1"))) {
  console.error("programs/alpine/root missing");
  process.exit(1);
}

// ------------------------------------------------------------------ 0. Hostile ELF bounds test
{
  // Build a minimal synthetic 64-bit little-endian ET_DYN ELF with PT_DYNAMIC specifying
  // DT_INIT_ARRAYSZ = 8_000_000_000 (8e9) and DT_FINI_ARRAYSZ = 8_000_000_000.
  // scanDynamicElf must break on the first unreadable slot and return immediately.
  const buf = new Uint8Array(0x200);
  const dv = new DataView(buf.buffer);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0); // ELF64 LE
  dv.setUint16(16, 3, true); // ET_DYN
  dv.setUint16(18, 183, true); // EM_AARCH64
  dv.setBigUint64(32, 64n, true); // e_phoff
  dv.setUint16(54, 56, true); // e_phentsize
  dv.setUint16(56, 2, true); // e_phnum
  // Phdr 0: PT_LOAD covering [0, 0x200)
  dv.setUint32(64, 1, true); // PT_LOAD
  dv.setUint32(68, 5, true); // PF_R | PF_X
  dv.setBigUint64(72, 0n, true); // p_offset
  dv.setBigUint64(80, 0n, true); // p_vaddr
  dv.setBigUint64(96, 0x200n, true); // p_filesz
  dv.setBigUint64(104, 0x200n, true); // p_memsz
  // Phdr 1: PT_DYNAMIC at 0x100, size 0x60
  dv.setUint32(120, 2, true); // PT_DYNAMIC
  dv.setBigUint64(128, 0x100n, true);
  dv.setBigUint64(136, 0x100n, true);
  dv.setBigUint64(152, 0x60n, true);
  dv.setBigUint64(160, 0x60n, true);
  // Dynamic entries at 0x100: DT_INIT_ARRAY(25)=0x1f8, DT_INIT_ARRAYSZ(27)=8e9,
  // DT_FINI_ARRAY(26)=0x1f8, DT_FINI_ARRAYSZ(28)=8e9, DT_NULL(0)=0
  const ents: [bigint, bigint][] = [
    [25n, 0x1f8n],
    [27n, 8_000_000_000n],
    [26n, 0x1f8n],
    [28n, 8_000_000_000n],
    [0n, 0n],
  ];
  ents.forEach(([tag, val], i) => {
    dv.setBigInt64(0x100 + i * 16, tag, true);
    dv.setBigUint64(0x108 + i * 16, val, true);
  });
  const t0 = performance.now();
  const scan = scanDynamicElf(buf);
  const dt = performance.now() - t0;
  assert(dt < 100, `hostile DT_INIT_ARRAYSZ scan took ${dt}ms`);
  assert.equal(scan.maxExecVa, 0x200);
  console.log(`PASS hostile DT_INIT_ARRAYSZ/FINI_ARRAYSZ (8e9) scanned in ${dt.toFixed(2)}ms`);
}

// ------------------------------------------------------------------ 1. Equivalence & deferral checks
interface Case {
  name: string;
  exe: string;
  argv: string[];
  cwd?: string;
  expectDeferred?: string[];
  expectMaterialized?: string[];
}

const cases: Case[] = [
  {
    name: "lua5.4 batch (-e)",
    exe: "/usr/bin/lua5.4",
    argv: ["/usr/bin/lua5.4", "-e", "local s=0 for i=1,50 do s=s+i end print(_VERSION, s, pcall(error, 'x'))"],
    expectDeferred: ["libreadline.so.8.2", "libncursesw.so.6.5"],
    expectMaterialized: ["liblua-5.4.so.0.0.0"],
  },
  {
    name: "sqlite3 batch (SELECT)",
    exe: "/usr/bin/sqlite3",
    argv: ["/usr/bin/sqlite3", ":memory:", "SELECT 6*7, sqlite_version();"],
    expectDeferred: ["libreadline.so.8.2", "libncursesw.so.6.5"],
  },
  {
    name: "jq (json filter)",
    exe: "/usr/bin/jq",
    argv: ["/usr/bin/jq", "-n", "[range(6)] | map(. * .)"],
    expectMaterialized: ["libjq.so.1.0.4"],
  },
  {
    name: "jq (onig regex)",
    exe: "/usr/bin/jq",
    argv: ["/usr/bin/jq", "-n", "\"tiru-2027\" | test(\"^tiru-[0-9]+$\")"],
    expectMaterialized: ["libjq.so.1.0.4", "libonig.so.5.5.0"],
  },
  {
    name: "python3 -c",
    exe: "/usr/bin/python3",
    argv: ["/usr/bin/python3", "-c", "print(sum(range(100)))"],
    expectMaterialized: ["libpython3.12.so.1.0"],
  },
  {
    name: "python3 py1.py (dlopen extensions)",
    exe: "/usr/bin/python3",
    argv: ["/usr/bin/python3", "tests/alpine/py1.py"],
    cwd: root,
    expectMaterialized: ["libpython3.12.so.1.0", "libcrypto.so.3", "libmpdec.so.4.0.1"],
  },
  {
    name: "demo (ctors + dlopen + dtors)",
    exe: "/usr/local/bin/demo",
    argv: ["/usr/local/bin/demo"],
    expectMaterialized: ["libdemo.so", "libplugin.so"],
  },
  {
    name: "cxxdemo (C++ exceptions across .so)",
    exe: "/usr/local/bin/cxxdemo",
    argv: ["/usr/local/bin/cxxdemo"],
    expectMaterialized: ["libshapes.so", "libstdc++.so.6.0.33", "libgcc_s.so.1"],
  },
  {
    name: "demo-nopie (ET_EXEC + .so)",
    exe: "/usr/local/bin/demo-nopie",
    argv: ["/usr/local/bin/demo-nopie"],
    expectMaterialized: ["libdemo.so", "libplugin.so"],
  },
  {
    name: "demo-static-pie",
    exe: "/usr/local/bin/demo-static-pie",
    argv: ["/usr/local/bin/demo-static-pie"],
  },
];

for (const tc of cases) {
  const cEager = new ModuleCache();
  const pEager = rootProgram(alpineRoot, tc.exe, cEager);
  const rEager = runNode(pEager, { argv: tc.argv, cwd: tc.cwd ?? alpineRoot, extra: { lazy: false } });

  const loadedInLazy: string[] = [];
  const cLazy = new ModuleCache();
  const origLoad = cLazy.load;
  cLazy.load = (elf, p) => {
    loadedInLazy.push(path.basename(p));
    return origLoad(elf, p);
  };
  const pLazy = rootProgram(alpineRoot, tc.exe, cLazy);
  const rLazy = runNode(pLazy, { argv: tc.argv, cwd: tc.cwd ?? alpineRoot, extra: { lazy: true } });

  assert.equal(rLazy.code, rEager.code, `${tc.name}: exit code mismatch`);
  assert.deepEqual(rLazy.stdout, rEager.stdout, `${tc.name}: stdout mismatch`);
  assert.deepEqual(rLazy.stderr, rEager.stderr, `${tc.name}: stderr mismatch`);

  const st = rLazy.host.lazyStats();
  const deferredNames = st.deferredLibs.map((p) => path.basename(p));
  const matNames = st.materializedLibs.map((p) => path.basename(p));

  for (const wantDef of tc.expectDeferred ?? []) {
    assert(deferredNames.includes(wantDef), `${tc.name}: expected ${wantDef} to stay deferred, got ${JSON.stringify(deferredNames)}`);
    assert(!loadedInLazy.includes(wantDef), `${tc.name}: loadModule should NOT have been called for deferred ${wantDef}`);
  }
  for (const wantMat of tc.expectMaterialized ?? []) {
    assert(matNames.includes(wantMat), `${tc.name}: expected ${wantMat} to materialize, got ${JSON.stringify(matNames)}`);
  }

  console.log(
    `PASS ${tc.name.padEnd(36)} exit=${rLazy.code} mapped=${st.mapped} mat=${st.materialized} def=${st.deferred} noops=${st.crtNoopsSkipped}` +
      (deferredNames.length ? ` deferred=[${deferredNames.join(", ")}]` : ""),
  );
}

// ------------------------------------------------------------------ 2. Benchmarks (warm cache + cold cache miss)
function benchProc(argv: string[], lazy: boolean, cacheDir?: string) {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    TIRU_LAZY: lazy ? "1" : "0",
    TIRU_TIME: "1",
    ...(cacheDir ? { TIRU_CACHE: cacheDir } : {}),
  };
  const t0 = performance.now();
  const r = spawnSync(process.execPath, [path.join(root, "host", "node.ts"), "--root", alpineRoot, ...argv], {
    env,
    encoding: "utf8",
    maxBuffer: 1 << 24,
  });
  const wallMs = performance.now() - t0;
  if (r.status !== 0) throw new Error(`bench ${argv.join(" ")} failed: ${r.stderr}`);
  const line = r.stderr.trim().split("\n").find((l) => l.startsWith("{"));
  const j = line ? JSON.parse(line) : { runMs: 0, totalCpuMs: 0 };
  return { wallMs: +wallMs.toFixed(1), runMs: j.runMs as number, cpuMs: j.totalCpuMs as number };
}

const benchCases: { name: string; argv: string[]; coldCache?: boolean }[] = [
  { name: "lua5.4 -e 'print(1)'", argv: ["/usr/bin/lua5.4", "-e", "print(1)"], coldCache: true },
  { name: "sqlite3 SELECT 1", argv: ["/usr/bin/sqlite3", ":memory:", "SELECT 1;"], coldCache: true },
  { name: "jq -n 1", argv: ["/usr/bin/jq", "-n", "1"] },
  { name: "python3 -c 'print(1)'", argv: ["/usr/bin/python3", "-c", "print(1)"] },
];

console.log("\n=== Cold-process startup (warm disk cache, median of 3) ===");
for (const b of benchCases) {
  const eager = [0, 1, 2].map(() => benchProc(b.argv, false)).sort((a, c) => a.wallMs - c.wallMs)[1];
  const lazy = [0, 1, 2].map(() => benchProc(b.argv, true)).sort((a, c) => a.wallMs - c.wallMs)[1];
  const delta = +(eager.wallMs - lazy.wallMs).toFixed(1);
  console.log(
    `${b.name.padEnd(24)} eager=${eager.wallMs}ms (run ${eager.runMs}ms, cpu ${eager.cpuMs}ms) | ` +
      `lazy=${lazy.wallMs}ms (run ${lazy.runMs}ms, cpu ${lazy.cpuMs}ms) | delta=${delta >= 0 ? "-" + delta : "+" + (-delta)}ms`,
  );
}

console.log("\n=== Cold-process startup (cold cache miss: includes first-run ELF->Wasm translation) ===");
for (const b of benchCases.filter((x) => x.coldCache)) {
  const dEager = fs.mkdtempSync(path.join(os.tmpdir(), "tiru-lazy-bench-e-"));
  const dLazy = fs.mkdtempSync(path.join(os.tmpdir(), "tiru-lazy-bench-l-"));
  try {
    const eager = benchProc(b.argv, false, dEager);
    const lazy = benchProc(b.argv, true, dLazy);
    const saved = eager.wallMs - lazy.wallMs;
    const pct = ((saved / eager.wallMs) * 100).toFixed(1);
    const eFiles = fs.readdirSync(dEager).filter((f) => f.endsWith(".wasm")).length;
    const lFiles = fs.readdirSync(dLazy).filter((f) => f.endsWith(".wasm")).length;
    console.log(
      `${b.name.padEnd(24)} eager=${eager.wallMs}ms (${eFiles} .wasm built) | ` +
        `lazy=${lazy.wallMs}ms (${lFiles} .wasm built) | saved=${saved.toFixed(0)}ms (${pct}%)`,
    );
    assert(lFiles < eFiles, `${b.name}: expected fewer translated .wasm files under lazy mode (${lFiles} vs ${eFiles})`);
  } finally {
    fs.rmSync(dEager, { recursive: true, force: true });
    fs.rmSync(dLazy, { recursive: true, force: true });
  }
}

console.log("\nlazy-shlib.ts: ALL PASSED");
