// The differential suite: one command, one build.
//
//   node tests/suite.ts [--only lua,sqlite,jq-upstream,jq-diff,quickjs-bellard,quickjs-ng,neon,fuzz,startup,alpine,alpine-jq] [--serial] [--no-build] [--browser]
//   TIRU_FLAGS="--reentry-period 1" node tests/suite.ts     (extra translator flags, e.g. to run the suite on an ablation)
//
// --browser additionally builds the showcase site (web/build.ts) and runs its headless check (web/check.ts --quick:
// every program in a real browser tab, plus the in-page correctness checks); it is skipped if playwright-core is
// not installed.
//
// 1. builds tiru (cargo build --release),
// 2. translates every program in programs/bin (see programs/fetch.ts) into out/,
// 3. runs the groups, each in its own worker thread, guests in-process on the Node host (host/node.ts),
// 4. compares against reference outputs recorded natively / under unkernel (tests/*/expected*), prints pass counts.
// Exit code 0 only if everything passes.
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { alpineRoot, outDir, programsBin, root } from "./cases.ts";
import { ModuleCache } from "../host/node.ts";
import { elfFiles } from "../programs/alpine.ts";
import { groupNames, groupPrograms, runGroup, type GroupResult } from "./groups.ts";

if (!isMainThread) {
  parentPort!.postMessage(runGroup(workerData as string));
} else {
  await main();
}

function translate(name: string, tiru: string): Promise<{ name: string; ok: boolean; ms: number; stats?: Record<string, number>; err?: string }> {
  return new Promise((res) => {
    const t0 = performance.now();
    const extra = (process.env.TIRU_FLAGS ?? "").split(" ").filter(Boolean);
    const p = spawn(tiru, [path.join(programsBin, `${name}.guest`), "-o", path.join(outDir, `${name}.wasm`), ...extra], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => {
      const ms = performance.now() - t0;
      if (code !== 0) return res({ name, ok: false, ms, err });
      fs.writeFileSync(path.join(outDir, `${name}.json`), out);
      res({ name, ok: true, ms, stats: JSON.parse(out) });
    });
  });
}

/** translate every ELF file of the Alpine root into the module cache (in parallel), so guests find them there */
async function pretranslateAlpine(tiru: string) {
  const cache = new ModuleCache(undefined, tiru);
  const pruned = cache.prune();
  const files = elfFiles(alpineRoot);
  const rows: string[] = []; let totalMs = 0, totalIn = 0, totalOut = 0;
  const t0 = performance.now();
  const one = (f: string) => new Promise<void>((res, rej) => {
    const e = cache.entry(fs.readFileSync(f), f);
    const show = (s: Record<string, number>, ms: number | null) => { totalIn += s.text_bytes; totalOut += s.wasm_bytes; if (ms !== null) totalMs += ms; rows.push(`  ${path.relative(alpineRoot, f).padEnd(40)} ${ms === null ? " cached" : `${ms.toFixed(0).padStart(4)} ms`}  ${String(s.reachable_insns).padStart(7)} insns  ${String(s.funcs).padStart(5)} funcs  ${(s.text_bytes / 1e6).toFixed(2)} MB text -> ${(s.wasm_bytes / 1e6).toFixed(2).padStart(5)} MB wasm  unsupported ${s.reachable_unsupported}`); };
    if (fs.existsSync(e.wasm) && fs.existsSync(e.json)) { show(JSON.parse(fs.readFileSync(e.json, "utf8")), null); return res(); }
    const c = cache.command(f, e); const ts = performance.now();
    const p = spawn(tiru, c.argv, { stdio: ["ignore", "pipe", "pipe"] }); let out = "", err = "";
    p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => { if (code !== 0) return rej(new Error(`tiru ${f}: ${err}`)); show(c.finish(out), performance.now() - ts); res(); });
  });
  const queue = [...files]; const workers = Array.from({ length: 6 }, async () => { while (queue.length) await one(queue.shift()!); });
  await Promise.all(workers);
  console.log(`\nAlpine root: ${files.length} ELF files (PIC mode, module cache ${path.relative(root, cache.dir)}${pruned ? `, ${pruned} stale files removed` : ""})`);
  for (const r of rows.sort()) console.log(r);
  console.log(`  total ${(totalIn / 1e6).toFixed(1)} MB text -> ${(totalOut / 1e6).toFixed(1)} MB wasm, ${(totalMs / 1000).toFixed(1)} s translation CPU (wall ${((performance.now() - t0) / 1000).toFixed(1)} s)`);
}

async function main() {
  const args = process.argv.slice(2);
  const only = args.includes("--only") ? args[args.indexOf("--only") + 1].split(",") : groupNames;
  for (const o of only) if (!groupNames.includes(o)) { console.error(`unknown group ${o}; groups: ${groupNames.join(", ")}`); process.exit(2); }
  const t0 = performance.now();

  if (!args.includes("--no-build")) {
    console.log("building tiru (cargo build --release)");
    const b = spawnSync("cargo", ["build", "--release", "-q", "-p", "tiru", "-p", "tiru-fuzz"], { cwd: root, stdio: "inherit" });
    if (b.status !== 0) process.exit(1);
  }
  const tiru = path.join(root, "target", "release", "tiru");
  const needed = [...new Set(only.flatMap((g) => groupPrograms[g]))];
  const missing = needed.filter((n) => !fs.existsSync(path.join(programsBin, `${n}.guest`)));
  if (missing.length) { console.error(`missing programs in ${programsBin}: ${missing.join(", ")}\nrun: node programs/fetch.ts`); process.exit(1); }

  fs.mkdirSync(outDir, { recursive: true });
  const tr = await Promise.all(needed.map((n) => translate(n, tiru)));
  console.log("\ntranslation (tiru, wall ms incl. process start; reachable unsupported instructions)");
  for (const t of tr) {
    if (!t.ok) { console.log(`  ${t.name.padEnd(9)} FAILED\n${t.err}`); process.exit(1); }
    const s = t.stats!;
    console.log(`  ${t.name.padEnd(9)} ${t.ms.toFixed(0).padStart(5)} ms  ${String(s.reachable_insns).padStart(7)} insns  ${String(s.funcs).padStart(5)} funcs  ${(s.wasm_bytes / 1e6).toFixed(2).padStart(5)} MB  unsupported ${s.reachable_unsupported}  irreducible ${s.irreducible_funcs} (dispatch ${s.dispatch_funcs})`);
  }

  if (only.some((g) => g.startsWith("alpine")) && fs.existsSync(alpineRoot)) await pretranslateAlpine(tiru);

  console.log(`\nrunning ${only.length} groups${args.includes("--serial") ? " serially" : " in parallel"}`);
  const results: GroupResult[] = [];
  const runOne = (g: string) => new Promise<GroupResult>((res, rej) => {
    const w = new Worker(new URL(import.meta.url), { workerData: g, resourceLimits: { stackSizeMb: 64 } });
    w.once("message", res); w.once("error", rej);
  }).then((r) => { results.push(r); console.log(`  ${r.group.padEnd(16)} ${r.passed === r.total ? "PASS" : "FAIL"} ${r.passed}/${r.total}`); return r; });
  if (args.includes("--serial")) { for (const g of only) await runOne(g); } else await Promise.all(only.map(runOne));

  results.sort((a, b) => only.indexOf(a.group) - only.indexOf(b.group));
  console.log("\n| group | passed | total | thread CPU s | note |\n|---|---|---|---|---|");
  for (const r of results) console.log(`| ${r.group} | ${r.passed} | ${r.total} | ${(r.cpuMs / 1000).toFixed(1)} | ${r.notes.join("; ")} |`);
  let bad = 0;
  for (const r of results) for (const f of r.failures) { bad++; if (bad <= 40) console.log(`\nFAIL ${r.group} / ${f.name}\n  ${f.msg}`); }
  const allP = results.reduce((s, r) => s + r.passed, 0), allT = results.reduce((s, r) => s + r.total, 0);
  console.log(`\n${allP}/${allT} checks passed in ${((performance.now() - t0) / 1000).toFixed(1)} s wall${bad ? `, ${bad} failures` : ""}`);
  if (args.includes("--browser")) {
    console.log("\nbrowser: building out/site and running web/check.ts --quick");
    const b = spawnSync(process.execPath, [path.join(root, "web", "build.ts")], { stdio: ["ignore", "ignore", "inherit"] });
    const c = b.status === 0 ? spawnSync(process.execPath, [path.join(root, "web", "check.ts"), "--quick"], { stdio: "inherit" }) : b;
    if (c.status !== 0) bad++;
  }
  process.exitCode = bad ? 1 : 0;
}
