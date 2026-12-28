// Test groups of the differential suite. Each group runs translated guests in-process (one compiled module,
// a fresh instance per guest process) and compares against recorded reference outputs.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { LinuxHost } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";
import { ModuleCache, loadProgram, rootProgram, runNode, type Program } from "../host/node.ts";
import { serviceRun } from "./service.ts";
import { runFuzzGroup } from "./fuzz/group.ts";
import { DEFAULT_ENV, T, alpineCases, alpineRoot, jqDiffCases, jqTestFiles, outDir, prepareAlpineWork, programsBin, quickjsCases, root, workDir, type Run } from "./cases.ts";

export interface Failure { name: string; msg: string }
export interface GroupResult { group: string; passed: number; total: number; failures: Failure[]; notes: string[]; cpuMs: number }

const md5 = (b: Uint8Array) => crypto.createHash("md5").update(b).digest("hex");
const sha256 = (b: Uint8Array) => crypto.createHash("sha256").update(b).digest("hex");
const progs = new Map<string, Program>();
function prog(name: string): Program {
  if (!progs.has(name)) progs.set(name, loadProgram(path.join(outDir, `${name}.wasm`), path.join(outDir, `${name}.json`), path.join(programsBin, `${name}.guest`)));
  return progs.get(name)!;
}
function run(name: string, r: Run) {
  if (process.env.TIRU_TEST_SOCKET) return serviceRun(path.join(programsBin, `${name}.guest`), { argv0: name, ...r });
  return runNode(prog(name), {
    argv: [r.argv0 ?? name, ...r.args], cwd: r.cwd, env: r.env ?? DEFAULT_ENV, tty: r.tty,
    stdin: r.stdinFile ? { path: r.stdinFile } : { bytes: new Uint8Array(0) },
  });
}
/** where two outputs first differ, for the failure message */
function firstDiff(got: string, want: string): string {
  let i = 0; while (i < got.length && i < want.length && got[i] === want[i]) i++;
  const line = want.slice(0, i).split("\n").length;
  return `differs at byte ${i} (line ${line}): got ${JSON.stringify(got.slice(Math.max(0, i - 30), i + 60))}, want ${JSON.stringify(want.slice(Math.max(0, i - 30), i + 60))}`;
}
type Expect = string | { sha256: string; bytes: number };
function same(got: Buffer, want: Expect): string | null {
  if (typeof want === "string") { const g = got.toString(); return g === want ? null : firstDiff(g, want); }
  return sha256(got) === want.sha256 ? null : `sha256 differs (got ${got.length} bytes, want ${want.bytes})`;
}

class Group {
  r: GroupResult;
  constructor(group: string) { this.r = { group, passed: 0, total: 0, failures: [], notes: [], cpuMs: 0 }; }
  check(name: string, err: string | null) { this.r.total++; if (err) this.r.failures.push({ name, msg: err }); else this.r.passed++; }
}

const groups: Record<string, (g: Group) => void> = {
  lua(g) {
    const r = run("lua", { args: ["t1.lua"], cwd: T("lua") });
    const want = fs.readFileSync(T("lua", "t1.expected"), "utf8"), got = r.stdout.toString();
    // the one heap pointer the script prints depends on the exact build; round 5 masked it too
    const mask = (s: string) => s.replace(/table: 0x[0-9a-f]+/g, "table: 0x?");
    if (got !== want && mask(got) === mask(want)) g.r.notes.push("t1.lua: identical after masking the printed heap pointer (different Lua build)");
    g.check("t1.lua", r.code !== 0 ? `exit ${r.code}: ${r.stderr}` : r.stderr.length ? `stderr: ${r.stderr}` : mask(got) === mask(want) ? null : firstDiff(got, want));
  },

  sqlite(g) {
    const dir = path.join(workDir, "sqlite"); fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir, { recursive: true });
    const E = (f: string) => fs.readFileSync(T("sqlite", "expected", f), "utf8");
    const codes: number[] = [];
    for (const [k, db] of [["t1", ":memory:"], ["t2a", "fdb.db"], ["t2b", "fdb.db"]]) {
      const r = run("sqlite3", { args: [db], cwd: dir, stdinFile: T("sqlite", `${k}.sql`) }); codes.push(r.code);
      g.check(`${k}.sql stdout`, same(r.stdout, E(`${k}.out`)));
      g.check(`${k}.sql stderr`, same(r.stderr, E(`${k}.err`)));
    }
    g.check("exit codes", codes.join(" ") === E("codes").trim() ? null : `exit codes ${codes.join(" ")}, want ${E("codes")}`);
    const files = fs.readdirSync(dir).sort().map((f) => `${f}:${fs.statSync(path.join(dir, f)).size}`).join(" ");
    g.check("database files", files === E("files").trim() ? null : `files ${files}, want ${E("files")}`);
    // md5 of the database files, as computed inside unkernel running the same ELF
    const kw = new Map(E("unkernel-md5.txt").split("\n").map((l) => l.trim().split(/\s+/)).filter((p) => p.length === 2 && /^[0-9a-f]{32}$/.test(p[0])).map(([h, f]) => [f, h]));
    for (const f of ["fdb.db", "fdb2.db"]) { const p = path.join(dir, f); g.check(`${f} md5 = unkernel`, !fs.existsSync(p) ? "missing" : md5(fs.readFileSync(p)) === kw.get(f) ? null : `md5 ${md5(fs.readFileSync(p))}, unkernel ${kw.get(f)}`); }
  },

  "jq-upstream"(g) {
    for (const [file, n] of jqTestFiles) {
      const env = [...DEFAULT_ENV, ...(file.startsWith("man") ? ["PAGER=less"] : [])];
      const r = run("jq", { argv0: "jq", args: ["-L", "modules", "--run-tests", file], cwd: T("jq", "upstream"), tty: true, env });
      const m = /(\d+) of (\d+) tests passed \((\d+) malformed, (\d+) skipped\)/.exec(r.stdout.toString());
      const passed = m ? +m[1] : 0;
      // count individual tests, so the group total is the upstream test count (838)
      g.r.total += n; g.r.passed += Math.min(passed, n);
      if (!m) g.r.failures.push({ name: file, msg: `no summary line (exit ${r.code}): ${r.stderr.toString().slice(-300)}` });
      else if (passed !== n || +m[2] !== n) g.r.failures.push({ name: file, msg: `${m[0]}, want ${n} of ${n}` });
    }
  },

  "jq-diff"(g) {
    const data = path.join(workDir, "jq-data");
    fs.mkdirSync(data, { recursive: true });
    for (const f of fs.readdirSync(T("jq", "data"))) fs.writeFileSync(path.join(data, f.replace(/\.gz$/, "")), zlib.gunzipSync(fs.readFileSync(T("jq", "data", f))));
    const want: Record<string, { code: number; out: Expect; err: Expect }> = JSON.parse(fs.readFileSync(T("jq", "expected-native.json"), "utf8"));
    let bytes = 0;
    for (const c of jqDiffCases()) {
      const r = run("jq", { argv0: "jq", args: c.args, cwd: data }); bytes += r.stdout.length;
      const w = want[c.name];
      g.check(c.name, r.code !== w.code ? `exit ${r.code}, want ${w.code}: ${r.stderr.toString().slice(0, 200)}` : same(r.stdout, w.out) ?? same(r.stderr, w.err));
    }
    g.r.notes.push(`${(bytes / 1e6).toFixed(2)} MB of stdout compared`);
  },

  // the browser code path: core host + in-memory file system, no node:fs (what web/ uses)
  "browser-host"(g) {
    const mem = new MemFs({ "/lua/t1.lua": fs.readFileSync(T("lua", "t1.lua")), "/sq/.keep": "" });
    const runMem = (name: string, args: string[], cwd: string, stdin?: Uint8Array) => {
      const out: Uint8Array[] = [], err: Uint8Array[] = []; const p = prog(name);
      const host = new LinuxHost({ elf: p.elf, meta: p.meta, argv: [name, ...args], fs: mem, cwd, stdout: (b) => out.push(b), stderr: (b) => err.push(b), stdin: { bytes: stdin ?? new Uint8Array(0) } });
      host.boot(new WebAssembly.Instance(p.mod, host.imports()));
      const code = host.run(); return { code, out: Buffer.concat(out), err: Buffer.concat(err) };
    };
    const lua = runMem("lua", ["t1.lua"], "/lua");
    const mask = (s: string) => s.replace(/table: 0x[0-9a-f]+/g, "table: 0x?");
    g.check("lua t1.lua (MemFs)", lua.code === 0 && mask(lua.out.toString()) === mask(fs.readFileSync(T("lua", "t1.expected"), "utf8")) ? null : `exit ${lua.code}: ${lua.err}`);
    const E = (f: string) => fs.readFileSync(T("sqlite", "expected", f), "utf8");
    for (const k of ["t2a", "t2b"]) { const r = runMem("sqlite3", ["fdb.db"], "/sq", fs.readFileSync(T("sqlite", `${k}.sql`))); g.check(`sqlite ${k}.sql (MemFs)`, r.code !== 0 ? `exit ${r.code}: ${r.err}` : same(r.out, E(`${k}.out`)) ?? same(r.err, E(`${k}.err`))); }
    const kw = E("unkernel-md5.txt");
    for (const f of ["fdb.db", "fdb2.db"]) { const h = md5(mem.readFile(`/sq/${f}`)); g.check(`${f} md5 = unkernel (MemFs)`, kw.includes(`${h}  ${f}`) ? null : `md5 ${h}`); }
  },

  "quickjs-bellard"(g) { quickjs(g, "bellard"); },
  "quickjs-ng"(g) { quickjs(g, "ng"); },

  // startup regressions: deterministic budgets from the translator's statistics, and one timed short run.
  // jq used to pay seconds of TurboFan for 65k-entry br_tables built from misread jump tables (fixed by bounding
  // them and by switching on the table index); interpreter loops must stay split into loop functions.
  startup(g) {
    for (const name of ["lua", "sqlite3", "jq", "qjs", "ngqjs"]) {
      const s = JSON.parse(fs.readFileSync(path.join(outDir, `${name}.json`), "utf8"));
      g.check(`${name} largest br_table <= 16384 entries`, s.max_table_slots <= 16384 ? null : `${s.max_table_slots} entries`);
      g.check(`${name} largest function <= 256 KB`, s.max_body_bytes <= 256 << 10 ? null : `${s.max_body_bytes} bytes`);
      g.check(`${name} has loop functions`, s.reentry_funcs > 0 ? null : "no interpreter loop was split off (reentry_funcs 0)");
    }
    // jq is the sha256-pinned release binary, so its size is stable: 5.0 MB of code before, 4.0 MB now
    const jq = JSON.parse(fs.readFileSync(path.join(outDir, "jq.json"), "utf8"));
    g.check("jq code <= 4.4 MB", jq.code_bytes <= 4.4e6 ? null : `${jq.code_bytes} bytes`);
    // a whole `jq -n 1` process with V8's default flags: about 3 s CPU before, 0.26 s now (0.12 s with a Node
    // compile cache, which is off here); the bound leaves room for a loaded machine
    const noCache: NodeJS.ProcessEnv = { ...process.env, NODE_DISABLE_COMPILE_CACHE: "1" }; delete noCache.NODE_COMPILE_CACHE;
    const r = spawnSync("/usr/bin/time", ["-p", process.execPath, path.join(root, "host", "node.ts"), path.join(outDir, "jq.wasm"), path.join(outDir, "jq.json"), path.join(programsBin, "jq.guest"), "-n", "1"], { encoding: "utf8", env: noCache });
    const u = /^user\s+([\d.]+)/m.exec(r.stderr), sy = /^sys\s+([\d.]+)/m.exec(r.stderr);
    const cpu = u && sy ? +u[1] + +sy[1] : NaN;
    g.check("jq -n 1 whole process < 1.2 s CPU", r.status !== 0 || r.stdout !== "1\n" ? `exit ${r.status}: ${r.stdout} ${r.stderr.slice(-300)}` : cpu < 1.2 ? null : `${cpu.toFixed(2)} s CPU`);
    g.r.notes.push(`jq -n 1: ${cpu.toFixed(2)} s CPU`);
  },
  alpine(g) { alpine(g, "alpine"); },
  "alpine-jq"(g) { alpine(g, "alpine-jq"); },

  neon(g) {
    const r = run("neontest", { args: [], cwd: outDir });
    const want = fs.readFileSync(T("neon", "expected.txt"), "utf8").split("\n"), got = r.stdout.toString().split("\n");
    if (r.code !== 0) g.r.failures.push({ name: "neontest", msg: `exit ${r.code}: ${r.stderr}` });
    // one check per (instruction, input) line; the first 510 are the round 6 recording
    for (let i = 0; i < want.length - 1; i++) g.check(want[i].split(" #")[0].trim() + ` #${i % 6}`, got[i] === want[i] ? null : `got ${got[i]}\n  want ${want[i]}`);
  },

  // fixed-seed instruction-sequence cases and random C programs (crates/tiru-fuzz, tests/fuzz/group.ts)
  fuzz(g) { for (const c of runFuzzGroup(g.r.notes)) g.check(c.name, c.err); },
};

/** compare against a recording stored as a latin1 string (one char per byte) */
const sameBytes = (got: Buffer, want: string, maskHeap = false) => {
  const m = (s: string) => (maskHeap ? s.replace(/table: 0x[0-9a-f]+/g, "table: 0x?") : s);
  const g = m(got.toString("latin1")), w = m(want); return g === w ? null : firstDiff(g, w);
};

// stock Alpine packages, dynamically linked: the guest's own musl ld.so loads the translated libraries
function alpine(g: Group, group: string) {
  if (!fs.existsSync(path.join(alpineRoot, "lib", "ld-musl-aarch64.so.1"))) { g.check("(setup)", `no Alpine root at ${alpineRoot}: run node programs/alpine.ts`); return; }
  const want = JSON.parse(fs.readFileSync(T("alpine", "expected-native.json"), "utf8")) as { cases: Record<string, { code: number; out: string; err: string }>; sqliteMd5: string; sqliteFiles: string };
  const files: Record<string, string> = JSON.parse(fs.readFileSync(T("alpine", "files.json"), "utf8"));
  const changed = Object.entries(files).filter(([f, h]) => { const p = path.join(alpineRoot, f); return !fs.existsSync(p) || sha256(fs.readFileSync(p)) !== h; }).map(([f]) => f);
  if (changed.length) g.r.notes.push(`WARNING: ${changed.length} files differ from the natively recorded ones (${changed.slice(0, 3).join(", ")}); re-run tests/record-native.ts alpine`);
  prepareAlpineWork(group);
  const cache = new ModuleCache(); const progs = new Map<string, Program>();
  for (const c of alpineCases().filter((c) => c.group === group)) {
    if (!process.env.TIRU_TEST_SOCKET && !progs.has(c.prog)) progs.set(c.prog, rootProgram(alpineRoot, c.prog, cache));
    const r = process.env.TIRU_TEST_SOCKET ? serviceRun(c.prog, { ...c, stdinFile: c.stdin }, true) : runNode(progs.get(c.prog)!, { argv: [c.prog, ...c.args], cwd: c.cwd, env: c.env ?? DEFAULT_ENV, stdin: c.stdin ? { path: c.stdin } : { bytes: new Uint8Array(0) } });
    const w = want.cases[c.name];
    const err = !w ? "no native recording (node tests/record-native.ts alpine)" : r.code !== w.code ? `exit ${r.code}, want ${w.code}: ${r.stderr.toString().slice(0, 300)}` : sameBytes(r.stdout, w.out, c.maskHeap) ?? sameBytes(r.stderr, w.err);
    const n = c.count ?? 1; g.r.total += n; if (err) g.r.failures.push({ name: c.name, msg: err }); else g.r.passed += n;
  }
  if (group === "alpine") {
    const dir = path.join(workDir, "alpine", "sqlite");
    const md5s = fs.readdirSync(dir).filter((f) => f.endsWith(".db")).sort().map((f) => `${md5(fs.readFileSync(path.join(dir, f)))}  ${f}`).join("\n") + "\n";
    g.check("sqlite3 database files md5 = native", md5s === want.sqliteMd5 ? null : `got ${md5s}, want ${want.sqliteMd5}`);
  }
  if (cache.translated.length) g.r.notes.push(`translated ${cache.translated.length} files on first use`);
}

function quickjs(g: Group, dir: "bellard" | "ng") {
  const want: Record<string, { code: number; out: string; err: string }> = JSON.parse(fs.readFileSync(T("quickjs", "expected.json"), "utf8"));
  const w = path.join(workDir, "quickjs"); fs.mkdirSync(w, { recursive: true });
  fs.cpSync(T("quickjs", dir), path.join(w, dir), { recursive: true });
  for (const f of ["t1.js", "bench.js"]) fs.copyFileSync(T("quickjs", f), path.join(w, f));
  for (const c of quickjsCases().filter((c) => c.name.startsWith(dir + "/"))) {
    const r = run(c.prog, c.run); const x = want[c.name];
    if (!x) { g.check(c.name, "no recorded native output (run tests/record-native.ts quickjs)"); continue; }
    g.check(c.name, r.code !== x.code ? `exit ${r.code}, want ${x.code}: ${r.stderr.toString().slice(0, 300)}` : same(r.stdout, x.out) ?? same(r.stderr, x.err));
  }
}

export const groupNames = Object.keys(groups);
/** which translated programs a group needs */
export const groupPrograms: Record<string, string[]> = { lua: ["lua"], sqlite: ["sqlite3"], "browser-host": ["lua", "sqlite3"], "jq-upstream": ["jq"], "jq-diff": ["jq"], "quickjs-bellard": ["qjs"], "quickjs-ng": ["ngqjs"], neon: ["neontest"], fuzz: [], startup: ["lua", "sqlite3", "jq", "qjs", "ngqjs"], alpine: [], "alpine-jq": [] };

export function runGroup(name: string): GroupResult {
  const g = new Group(name); const c0 = process.threadCpuUsage();
  try { groups[name](g); } catch (e) { g.r.failures.push({ name: "(group)", msg: String((e as Error).stack ?? e) }); g.r.total++; }
  const c = process.threadCpuUsage(c0); g.r.cpuMs = Math.round((c.user + c.system) / 1000);
  return g.r;
}
