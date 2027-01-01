// Build the showcase site into out/site/: a directory of plain static files.
//
//   node web/build.ts            everything (translate the four programs, address maps, disassembly, test data, pages)
//   node web/build.ts --pages    only the pages (strip TypeScript types, copy HTML/CSS): fast, for editing
//
// Run rustup target add wasm32-unknown-unknown once for the browser translator.
// Needs target/release/tiru (cargo build --release), programs/bin/*.guest (programs/fetch.ts) and llvm-objdump /
// llvm-strip (Homebrew llvm, or LLVM_BIN). unkernel (the emulator in the race panel) is copied from UNKERNEL_DIR
// (default: node_modules/unkernel) when present; without it the race shows recorded numbers only.
//
// Layout of out/site/:
//   index.html style.css *.js host/*.js       the page and its modules (types stripped, imports rewritten to .js)
//   data/<prog>/prog.wasm prog.elf meta.json  translated module, stripped ELF image (the PT_LOAD bytes), tiru stats
//   data/<prog>/map/index.json, map/<n>.json  function list, and per-function shards: address map, glue spans,
//                                             CFG, jump tables, arm64 text, Wasm [start, end) byte offsets
//   data/tests/*.json                         inputs and recorded reference outputs for the in-browser checks
//   data/sqlite3/tiru.db                      the sample database (built by the translated sqlite3 itself)
//   vendor/unkernel/                          unkernel's browser build (optional)
//   _headers                                  COOP/COEP/CORP/nosniff/Cache-Control for static hosts (Netlify, CF Pages)
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { stripTypeScriptTypes } from "node:module";
import { LinuxHost } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";

process.removeAllListeners("warning");
const root = path.resolve(import.meta.dirname, "..");
const site = path.join(root, "out", "site");
const bin = process.env.TIRU_PROGRAMS ?? path.join(root, "programs", "bin");
const tiru = path.join(root, "target", "release", "tiru");
const pagesOnly = process.argv.includes("--pages");
const alpineOnly = process.argv.includes("--alpine");
const bombOnly = process.argv.includes("--bomb");
const alpineRoot = process.env.TIRU_ALPINE ?? path.join(root, "programs", "alpine", "root");
const T = (...p: string[]) => path.join(root, "tests", ...p);
const log = (s: string) => console.log(s);

/** the programs on the page: guest file name, and how the page names it */
export const PROGRAMS = { sqlite3: "sqlite3", jq: "jq", lua: "lua", qjs: "qjs" } as const;

function tool(name: string): string {
  const dirs = [process.env.LLVM_BIN, ...(fs.existsSync("/opt/homebrew/opt") ? fs.readdirSync("/opt/homebrew/opt").filter((d) => d.startsWith("llvm")).sort().reverse().map((d) => `/opt/homebrew/opt/${d}/bin`) : [])];
  return dirs.filter(Boolean).map((d) => path.join(d!, name)).find((p) => fs.existsSync(p)) ?? name;
}
function findZig(): string | null {
  if (process.env.ZIG && fs.existsSync(process.env.ZIG)) return process.env.ZIG;
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, "zig");
    if (fs.existsSync(p)) return p;
  }
  const home = process.env.HOME;
  if (home) {
    const p = path.join(home, ".local", "share", "zig-0.16.0", "zig");
    if (fs.existsSync(p)) return p;
  }
  return null;
}
const run = (cmd: string, args: string[], env?: NodeJS.ProcessEnv) => { const r = spawnSync(cmd, args, { maxBuffer: 1 << 30, env: env ? { ...process.env, ...env } : process.env }); if (r.status !== 0) throw new Error(`${cmd} ${args.join(" ")}: ${r.stderr}`); return r.stdout; };

// ------------------------------------------------------------------ pages
function stripTimings(obj: Record<string, unknown>): Record<string, unknown> {
  for (const k of Object.keys(obj)) {
    if (k.startsWith("ms_")) delete obj[k];
  }
  if (obj.page && typeof obj.page === "object") {
    delete (obj.page as Record<string, unknown>).translateMs;
  }
  return obj;
}

function hashDir(h: crypto.Hash, dir: string, prefix: string, stripJsonTimings = false) {
  if (!fs.existsSync(dir)) return;
  for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const p = path.join(dir, e.name);
    const rel = `${prefix}/${e.name}`;
    if (e.isDirectory()) hashDir(h, p, rel, stripJsonTimings);
    else {
      h.update(rel);
      if (stripJsonTimings && e.name.endsWith(".json")) {
        const parsed = JSON.parse(fs.readFileSync(p, "utf8"));
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) stripTimings(parsed);
        h.update(JSON.stringify(parsed));
      } else {
        h.update(fs.readFileSync(p));
      }
    }
  }
}

function computeBuildHash(): string {
  const h = crypto.createHash("sha256");
  for (const dir of [path.join(root, "web"), path.join(root, "host")]) {
    for (const f of fs.readdirSync(dir).sort()) {
      if (!/\.(ts|html|css|svg)$/.test(f) || ["build.ts", "serve.ts", "check.ts"].includes(f)) continue;
      const p = path.join(dir, f);
      if (fs.statSync(p).isFile()) { h.update(f); h.update(fs.readFileSync(p)); }
    }
  }
  for (const prog of Object.keys(PROGRAMS)) {
    const metaPath = path.join(site, "data", prog, "meta.json");
    if (fs.existsSync(metaPath)) {
      const m = stripTimings(JSON.parse(fs.readFileSync(metaPath, "utf8")));
      h.update(`${prog}/meta.json`); h.update(JSON.stringify(m));
    }
    for (const rel of ["prog.wasm", "prog.elf"]) {
      const p = path.join(site, "data", prog, rel);
      if (fs.existsSync(p)) { h.update(`${prog}/${rel}`); h.update(fs.readFileSync(p)); }
    }
    hashDir(h, path.join(site, "data", prog, "map"), `data/${prog}/map`);
  }
  if (fs.existsSync(path.join(site, "data", "sqlite3", "tiru.db"))) {
    // Hash the sample DB's deterministic SQL with translate_ms normalized to 0 rather than raw
    // tiru.db bytes, so rebuilds with identical inputs produce the exact same BUILD_HASH.
    h.update("data/sqlite3/tiru.db:sql");
    h.update(sampleDbSql(false).sql);
  }
  hashDir(h, path.join(site, "data", "tests"), "data/tests");
  hashDir(h, path.join(site, "data", "alpine"), "data/alpine", true);
  hashDir(h, path.join(site, "data", "bomb"), "data/bomb", true);
  hashDir(h, path.join(site, "vendor", "unkernel"), "vendor/unkernel");
  const tiruWasm = path.join(site, "tiru.wasm");
  if (fs.existsSync(tiruWasm)) { h.update("tiru.wasm"); h.update(fs.readFileSync(tiruWasm)); }
  return h.digest("hex").slice(0, 12);
}

function buildPages(buildHash: string) {
  fs.mkdirSync(path.join(site, "host"), { recursive: true });
  for (const f of fs.readdirSync(site)) if (/\.(js|html|css)$/.test(f)) fs.rmSync(path.join(site, f));
  const hasAlpine = fs.existsSync(path.join(site, "data", "alpine", "lua5.4", "bundle.json"));
  const rewrite = (src: string) => src
    .replace(/(["'])\.\.\/host\/([\w-]+)\.ts\1/g, `$1./host/$2.js?v=${buildHash}$1`)
    .replace(/(["'])\.\/([\w-]+)\.ts\1/g, `$1./$2.js?v=${buildHash}$1`);
  const strip = (from: string, to: string) => fs.writeFileSync(to, rewrite(stripTypeScriptTypes(fs.readFileSync(from, "utf8"), { mode: "strip" })));
  for (const f of fs.readdirSync(path.join(root, "web"))) {
    const p = path.join(root, "web", f);
    if (f.endsWith(".ts") && !["build.ts", "serve.ts", "check.ts"].includes(f)) strip(p, path.join(site, f.replace(/\.ts$/, ".js")));
    else if (f.endsWith(".html")) {
      let html = fs.readFileSync(p, "utf8")
        .replace(/src="(?:\.\/)?([\w-]+)\.ts"/g, `src="$1.js?v=${buildHash}"`)
        .replace(/href="(?:\.\/)?([\w-]+\.css)"/g, `href="$1?v=${buildHash}"`);
      if (!hasAlpine && f === "index.html") {
        html = html.replace('id="tab-alpine"', 'id="tab-alpine" hidden');
      }
      fs.writeFileSync(path.join(site, f), html);
    } else if (/\.(css|svg)$/.test(f)) fs.copyFileSync(p, path.join(site, f));
  }
  for (const f of ["abi.ts", "arena.ts", "core.ts", "lazy.ts", "memfs.ts"]) strip(path.join(root, "host", f), path.join(site, "host", f.replace(/\.ts$/, ".js")));
  fs.writeFileSync(path.join(site, "version.js"), `export const BUILD_HASH = "${buildHash}";\n`);
  fs.writeFileSync(
    path.join(site, "_headers"),
    "/*\n" +
      "  Cross-Origin-Opener-Policy: same-origin\n" +
      "  Cross-Origin-Embedder-Policy: require-corp\n" +
      "  Cross-Origin-Resource-Policy: same-origin\n" +
      "  X-Content-Type-Options: nosniff\n" +
      "/\n" +
      "  Cache-Control: no-cache\n" +
      "/*.html\n" +
      "  Cache-Control: no-cache\n",
  );
  log(`pages → out/site/ (build ${buildHash})`);
}

// ------------------------------------------------------------------ programs: translation, map shards
interface MapFunc { idx: number; entry: number; name: string; start: number; end: number; blocks: number; pairs: number[]; spans: number[]; bb: unknown[]; jt: number[][]; irr: number; dispatch: number }

function buildProgram(name: string) {
  const elf = path.join(bin, `${name}.guest`);
  const out = path.join(site, "data", name); fs.rmSync(out, { recursive: true, force: true }); fs.mkdirSync(path.join(out, "map"), { recursive: true });
  const t0 = performance.now();
  const mapFile = path.join(out, "map.full.json");
  const stats = run(tiru, [elf, "-o", path.join(out, "prog.wasm"), "--map", mapFile]);
  const ms = performance.now() - t0;
  const meta = JSON.parse(stats.toString());
  meta.file = `programs/bin/${name}.guest`;
  const elfBytes = fs.readFileSync(elf);
  meta.page = {
    elfBytes: elfBytes.length, elfSha256: crypto.createHash("sha256").update(elfBytes).digest("hex"), translateMs: Math.round(ms),
    file: run("file", ["-b", elf]).toString().trim(),
  };
  try { run(tool("llvm-strip"), ["-o", path.join(out, "prog.elf"), elf]); } catch { fs.copyFileSync(elf, path.join(out, "prog.elf")); }
  meta.page.strippedBytes = fs.statSync(path.join(out, "prog.elf")).size;

  // arm64 text per address from llvm-objdump
  const dis = new Map<number, string>();
  const txt2 = run(tool("llvm-objdump"), ["-d", "--no-show-raw-insn", "--print-imm-hex", elf]).toString();
  for (const line of txt2.split("\n")) { const m = /^\s*([0-9a-f]+):\s+(.*)$/.exec(line); if (m) dis.set(parseInt(m[1], 16), m[2].replace(/\s+/g, " ").replace(/ \/\/ =.*$/, "").trim()); }

  const map: { funcs: MapFunc[] } = JSON.parse(fs.readFileSync(mapFile, "utf8"));
  fs.rmSync(mapFile);
  const wasm = fs.readFileSync(path.join(out, "prog.wasm"));
  const index: unknown[] = [];
  let shard: unknown[] = [], shardBytes = 0, shardNo = 0;
  const flush = () => { if (!shard.length) return; fs.writeFileSync(path.join(out, "map", `${shardNo}.json`), JSON.stringify(shard)); shardNo++; shard = []; shardBytes = 0; };
  let glueBytes = 0, codeBytes = 0, tables = 0;
  for (const f of map.funcs) {
    const pcs = [...new Set(f.pairs.filter((_, i) => i % 2 === 0))].sort((a, b) => a - b);
    const ins = pcs.map((r) => [r, dis.get(f.entry + r) ?? "?"]);
    let glue = 0; for (let i = 0; i < f.spans.length; i += 3) glue += f.spans[i + 1] - f.spans[i];
    glueBytes += glue; codeBytes += f.end - f.start; tables += f.jt.length;
    const rec = { idx: f.idx, entry: f.entry, name: f.name, start: f.start, end: f.end, pairs: f.pairs, spans: f.spans, bb: f.bb, jt: f.jt, irr: f.irr, dispatch: f.dispatch, ins };
    const s = JSON.stringify(rec).length;
    if (shardBytes + s > 400_000) flush();
    // [idx, name, entry, guest instructions, wasm bytes, blocks, jump tables, irreducible repaired, glue bytes, shard]
    index.push([f.idx, f.name, f.entry, pcs.length, f.end - f.start, f.bb.length, f.jt.length, f.irr, glue, shardNo]);
    shard.push(rec); shardBytes += s;
  }
  flush();
  fs.writeFileSync(path.join(out, "map", "index.json"), JSON.stringify(index));
  meta.page.glueBytes = glueBytes; meta.page.codeBytesMapped = codeBytes; meta.page.tablesMapped = tables; meta.page.shards = shardNo;
  fs.writeFileSync(path.join(out, "meta.json"), JSON.stringify(meta));
  log(`${name}: ${meta.reachable_insns} insns, ${map.funcs.length} funcs, ${(wasm.length / 1e6).toFixed(2)} MB wasm, ${shardNo} map shards, ${(100 * glueBytes / codeBytes).toFixed(1)}% glue bytes`);
}

// ------------------------------------------------------------------ test data for the in-browser checks
function filesUnder(dir: string, prefix: string, out: Record<string, string>) {
  for (const f of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, f.name);
    if (f.isDirectory()) filesUnder(p, `${prefix}/${f.name}`, out);
    else out[`${prefix}/${f.name}`] = fs.readFileSync(p).toString("base64");
  }
  return out;
}
function buildTests() {
  const d = path.join(site, "data", "tests"); fs.mkdirSync(d, { recursive: true });
  const E = (f: string) => fs.readFileSync(T("sqlite", "expected", f), "utf8");
  const jqFiles: [string, number][] = [["jq.test", 522], ["onig.test", 47], ["man.test", 231], ["manonig.test", 19], ["base64.test", 10], ["uri.test", 7], ["optional.test", 2]];
  fs.writeFileSync(path.join(d, "jq.json"), JSON.stringify({ files: filesUnder(T("jq", "upstream"), "/jq", {}), tests: jqFiles }));
  const md5 = Object.fromEntries(E("unkernel-md5.txt").split("\n").map((l) => l.trim().split(/\s+/)).filter((p) => p.length === 2 && /^[0-9a-f]{32}$/.test(p[0])).map(([h, f]) => [f, h]));
  fs.writeFileSync(path.join(d, "sqlite.json"), JSON.stringify({
    files: { "/sq/t1.sql": fs.readFileSync(T("sqlite", "t1.sql")).toString("base64"), "/sq/t2a.sql": fs.readFileSync(T("sqlite", "t2a.sql")).toString("base64"), "/sq/t2b.sql": fs.readFileSync(T("sqlite", "t2b.sql")).toString("base64") },
    expected: { t1: { out: E("t1.out"), err: E("t1.err") }, t2a: { out: E("t2a.out"), err: E("t2a.err") }, t2b: { out: E("t2b.out"), err: E("t2b.err") } }, md5,
  }));
  fs.writeFileSync(path.join(d, "lua.json"), JSON.stringify({ files: { "/lua/t1.lua": fs.readFileSync(T("lua", "t1.lua")).toString("base64") }, expected: fs.readFileSync(T("lua", "t1.expected"), "utf8") }));
  const qx = JSON.parse(fs.readFileSync(T("quickjs", "expected.json"), "utf8"));
  const qfiles = filesUnder(T("quickjs", "bellard"), "/qjs/bellard", {}); qfiles["/qjs/t1.js"] = fs.readFileSync(T("quickjs", "t1.js")).toString("base64"); qfiles["/tmp/.keep"] = "";
  const cases = Object.keys(qx).filter((k) => k.startsWith("bellard/")).map((k) => {
    const f = k.slice("bellard/".length);
    // t1.js recurses until QuickJS's own stack check (1 MB of guest stack by default). A browser worker's native
    // stack is smaller than that many translated frames, so the limit is lowered to 600 KB (its 500-deep recursion
    // test still passes; the expected output is unchanged).
    return { name: k, argv: f === "t1.js" ? ["--stack-size", "600000", "--std", "t1.js"] : f === "test_builtin.js" ? ["--std", f] : [f], cwd: f === "t1.js" ? "/qjs" : "/qjs/bellard", want: qx[k] };
  });
  fs.writeFileSync(path.join(d, "qjs.json"), JSON.stringify({ files: qfiles, cases }));
  log("test data → out/site/data/tests/");
}

// ------------------------------------------------------------------ the sample database, made by the translated sqlite3
function sampleDbSql(includeTiming: boolean): { sql: string; rowCount: number } {
  const rows: string[] = [];
  const progs: string[] = [];
  for (const name of Object.keys(PROGRAMS)) {
    const meta = JSON.parse(fs.readFileSync(path.join(site, "data", name, "meta.json"), "utf8"));
    const tms = includeTiming ? meta.page.translateMs : 0;
    progs.push(`('${name}', ${meta.page.elfBytes}, ${meta.reachable_insns}, ${meta.funcs}, ${meta.blocks}, ${meta.br_jump_table}, ${meta.irreducible_funcs}, ${meta.wasm_bytes}, ${tms})`);
    const idx: [number, string, number, number, number, number, number, number, number][] = JSON.parse(fs.readFileSync(path.join(site, "data", name, "map", "index.json"), "utf8"));
    for (const [, fname, entry, insns, bytes, blocks, jt, irr, glue] of idx) rows.push(`('${name}','${fname.replace(/'/g, "''")}',${entry},${insns},${blocks},${bytes},${glue},${jt},${irr})`);
  }
  let sql = `PRAGMA page_size=4096;
CREATE TABLE programs(name TEXT PRIMARY KEY, elf_bytes INT, arm64_insns INT, functions INT, blocks INT, jump_tables INT, irreducible INT, wasm_bytes INT, translate_ms INT);
INSERT INTO programs VALUES ${progs.join(",")};
CREATE TABLE functions(program TEXT, name TEXT, entry INT, arm64_insns INT, blocks INT, wasm_bytes INT, glue_bytes INT, jump_tables INT, irreducible INT);
`;
  for (let i = 0; i < rows.length; i += 500) sql += `INSERT INTO functions VALUES ${rows.slice(i, i + 500).join(",")};\n`;
  sql += "CREATE INDEX functions_by_program ON functions(program, wasm_bytes);\nVACUUM;\n";
  return { sql, rowCount: rows.length };
}

function buildSampleDb() {
  const dir = path.join(site, "data", "sqlite3");
  const { sql, rowCount } = sampleDbSql(true);
  const mod = new WebAssembly.Module(fs.readFileSync(path.join(dir, "prog.wasm")));
  const mem = new MemFs({ "/db/.keep": "" });
  const err: Uint8Array[] = [];
  const host = new LinuxHost({ elf: fs.readFileSync(path.join(dir, "prog.elf")), meta: JSON.parse(fs.readFileSync(path.join(dir, "meta.json"), "utf8")), argv: ["sqlite3", "tiru.db"], fs: mem, cwd: "/db", stdout: () => {}, stderr: (b) => err.push(b), stdin: { bytes: new TextEncoder().encode(sql) } });
  host.boot(new WebAssembly.Instance(mod, host.imports()));
  const code = host.run();
  if (code !== 0 || err.length) throw new Error(`sample db: exit ${code} ${Buffer.concat(err)}`);
  fs.writeFileSync(path.join(dir, "tiru.db"), mem.readFile("/db/tiru.db"));
  log(`sample database: ${rowCount} functions, ${fs.statSync(path.join(dir, "tiru.db")).size} bytes (written by translated sqlite3)`);
}

// ------------------------------------------------------------------ dynamic Alpine bundles (ld-musl + .so PIC modules)
interface AlpineBundleSpec {
  id: string;
  title: string;
  exe: string;
  /** guest paths of ELF files to include; optional `preload: false` tests on-demand fetching (e.g. dlopen) */
  files: (string | { path: string; preload?: boolean })[];
  symlinks: Record<string, string>;
}

const ALPINE_BUNDLES: AlpineBundleSpec[] = [
  {
    id: "lua5.4",
    title: "Alpine 3.22 Lua 5.4 (dynamic)",
    exe: "/usr/bin/lua5.4",
    files: [
      "/usr/bin/lua5.4",
      "/lib/ld-musl-aarch64.so.1",
      "/usr/lib/lua5.4/liblua-5.4.so.0.0.0",
      { path: "/usr/lib/libreadline.so.8.2", preload: false },
      { path: "/usr/lib/libncursesw.so.6.5", preload: false },
    ],
    symlinks: {
      "/lib/libc.musl-aarch64.so.1": "ld-musl-aarch64.so.1",
      "/usr/lib/liblua-5.4.so.0": "lua5.4/liblua-5.4.so.0",
      "/usr/lib/lua5.4/liblua-5.4.so.0": "liblua-5.4.so.0.0.0",
      "/usr/lib/libreadline.so.8": "libreadline.so.8.2",
      "/usr/lib/libncursesw.so.6": "libncursesw.so.6.5",
    },
  },
  {
    id: "jq",
    title: "Alpine 3.22 jq 1.8.2 (dynamic)",
    exe: "/usr/bin/jq",
    files: [
      "/usr/bin/jq",
      "/lib/ld-musl-aarch64.so.1",
      "/usr/lib/libjq.so.1.0.4",
      { path: "/usr/lib/libonig.so.5.5.0", preload: false },
    ],
    symlinks: {
      "/lib/libc.musl-aarch64.so.1": "ld-musl-aarch64.so.1",
      "/usr/lib/libjq.so.1": "libjq.so.1.0.4",
      "/usr/lib/libonig.so.5": "libonig.so.5.5.0",
    },
  },
  {
    id: "demo",
    title: "Dynamic linking & dlopen demo",
    exe: "/usr/local/bin/demo",
    files: [
      "/usr/local/bin/demo",
      "/lib/ld-musl-aarch64.so.1",
      "/usr/local/lib/libdemo.so",
      { path: "/usr/local/lib/libplugin.so", preload: false },
    ],
    symlinks: {
      "/lib/libc.musl-aarch64.so.1": "ld-musl-aarch64.so.1",
    },
  },
];

function buildAlpine() {
  const outRoot = path.join(site, "data", "alpine");
  fs.rmSync(outRoot, { recursive: true, force: true });
  if (!fs.existsSync(path.join(alpineRoot, "lib", "ld-musl-aarch64.so.1"))) {
    log("programs/alpine/root not found: skipping browser dynamic-linking bundles");
    return;
  }
  const elfDir = path.join(outRoot, "elfs");
  const modDir = path.join(outRoot, "mods");
  fs.mkdirSync(elfDir, { recursive: true });
  fs.mkdirSync(modDir, { recursive: true });

  const ldPathFile = path.join(alpineRoot, "etc", "ld-musl-aarch64.path");
  const ldPathText = fs.existsSync(ldPathFile) ? fs.readFileSync(ldPathFile, "utf8") : "/lib:/usr/local/lib:/usr/lib\n";

  // Deduplicate ELFs and translated PIC modules by content sha256 across bundles.
  const built = new Map<string, { id: string; sha256: string; elfBytes: number; wasmBytes: number; insns: number; funcs: number }>();
  const ensureElf = (guestPath: string) => {
    const src = path.join(alpineRoot, guestPath.replace(/^\/+/, ""));
    const bytes = fs.readFileSync(src);
    const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
    let rec = built.get(sha256);
    if (!rec) {
      const id = sha256.slice(0, 16);
      const elfOut = path.join(elfDir, `${id}.elf`);
      const wasmOut = path.join(modDir, `${id}.wasm`);
      const jsonOut = path.join(modDir, `${id}.json`);
      fs.writeFileSync(elfOut, bytes);
      const stats = run(tiru, [src, "-o", wasmOut]);
      const meta = JSON.parse(stats.toString());
      meta.file = guestPath;
      fs.writeFileSync(jsonOut, JSON.stringify(meta));
      rec = {
        id,
        sha256,
        elfBytes: bytes.length,
        wasmBytes: fs.statSync(wasmOut).size,
        insns: meta.reachable_insns ?? 0,
        funcs: meta.funcs ?? 0,
      };
      built.set(sha256, rec);
    }
    return rec;
  };

  for (const spec of ALPINE_BUNDLES) {
    const missing = spec.files.some((f) => !fs.existsSync(path.join(alpineRoot, (typeof f === "string" ? f : f.path).replace(/^\/+/, ""))));
    if (missing) { log(`alpine/${spec.id}: skipped (missing files in programs/alpine/root)`); continue; }
    const bdir = path.join(outRoot, spec.id);
    fs.mkdirSync(bdir, { recursive: true });
    const files: Record<string, { elf: string; wasm: string; meta: string; elfBytes: number; wasmBytes: number; sha256: string; preload?: boolean }> = {};
    let totalElfBytes = 0, totalWasmBytes = 0, totalInsns = 0, totalFuncs = 0;
    for (const item of spec.files) {
      const gp = typeof item === "string" ? item : item.path;
      const preload = typeof item === "string" ? true : item.preload !== false;
      const rec = ensureElf(gp);
      files[gp] = {
        elf: `../elfs/${rec.id}.elf`,
        wasm: `../mods/${rec.id}.wasm`,
        meta: `../mods/${rec.id}.json`,
        elfBytes: rec.elfBytes,
        wasmBytes: rec.wasmBytes,
        sha256: rec.sha256,
        ...(preload ? {} : { preload: false }),
      };
      totalElfBytes += rec.elfBytes;
      totalWasmBytes += rec.wasmBytes;
      totalInsns += rec.insns;
      totalFuncs += rec.funcs;
    }
    const exeSrc = path.join(alpineRoot, spec.exe.replace(/^\/+/, ""));
    const bundle = {
      prog: `alpine/${spec.id}`,
      exe: spec.exe,
      files,
      symlinks: spec.symlinks,
      textFiles: { "/etc/ld-musl-aarch64.path": ldPathText },
      page: {
        title: spec.title,
        file: run("file", ["-b", exeSrc]).toString().trim(),
        totalElfBytes,
        totalWasmBytes,
        totalInsns,
        totalFuncs,
        libCount: spec.files.length - 1,
      },
    };
    fs.writeFileSync(path.join(bdir, "bundle.json"), JSON.stringify(bundle, null, 2));
    log(`alpine/${spec.id}: ${spec.files.length} ELFs, ${totalInsns} insns, ${(totalWasmBytes / 1e6).toFixed(2)} MB wasm`);
  }
}

function buildBomb() {
  const src = path.join(root, "programs", "bomb", "bomb.c");
  const out = path.join(site, "data", "bomb");
  fs.rmSync(out, { recursive: true, force: true });
  if (!fs.existsSync(src)) {
    log("programs/bomb/bomb.c not found: skipping binary bomb");
    return;
  }
  const zig = findZig();
  if (!zig) {
    log("zig not found: skipping binary bomb");
    return;
  }
  fs.mkdirSync(out, { recursive: true });
  const tmpElf = path.join(out, "bomb.unstripped.elf");
  const mapFile = path.join(out, "map.full.json");
  try {
    run(zig, ["cc", "-target", "aarch64-linux-musl", "-O2", "-static", "-o", tmpElf, src]);
    const t0 = performance.now();
    const stats = run(tiru, [tmpElf, "-o", path.join(out, "prog.wasm"), "--map", mapFile]);
    const ms = performance.now() - t0;
    const meta = JSON.parse(stats.toString());
    meta.file = "programs/bomb/bomb.elf";
    const wasmBytes = fs.statSync(path.join(out, "prog.wasm")).size;
    const strippedPath = path.join(out, "prog.elf");
    run(tool("llvm-strip"), ["-o", strippedPath, tmpElf]);
    const strippedBuf = fs.readFileSync(strippedPath);
    const fileDesc = run("file", ["-b", strippedPath]).toString().trim();

    const dis = new Map<number, string>();
    const txt = run(tool("llvm-objdump"), ["-d", "--no-show-raw-insn", "--print-imm-hex", tmpElf]).toString();
    for (const line of txt.split("\n")) {
      const m = /^\s*([0-9a-f]+):\s+(.*)$/.exec(line);
      if (m) dis.set(parseInt(m[1], 16), m[2].replace(/\s+/g, " ").replace(/ \/\/ =.*$/, "").trim());
    }

    const map: { funcs: MapFunc[] } = JSON.parse(fs.readFileSync(mapFile, "utf8"));
    const funcs = map.funcs.map((f) => {
      const pcs = [...new Set(f.pairs.filter((_, i) => i % 2 === 0))].sort((a, b) => a - b);
      const ins: [number, string][] = pcs.map((r) => [r, dis.get(f.entry + r) ?? "?"]);
      return {
        idx: f.idx, entry: f.entry, name: f.name, start: f.start, end: f.end,
        blocks: f.blocks, pairs: f.pairs, spans: f.spans, bb: f.bb, jt: f.jt,
        irr: f.irr, dispatch: f.dispatch, ins,
      };
    });
    fs.writeFileSync(path.join(out, "map.json"), JSON.stringify({ funcs }));
    meta.page = {
      elfBytes: strippedBuf.length,
      elfSha256: crypto.createHash("sha256").update(strippedBuf).digest("hex"),
      strippedBytes: strippedBuf.length,
      wasmBytes,
      translateMs: Math.round(ms),
      file: fileDesc,
    };
    fs.writeFileSync(path.join(out, "meta.json"), JSON.stringify(meta));
    log(`bomb: ${meta.reachable_insns} insns, ${funcs.length} funcs, ${(wasmBytes / 1e3).toFixed(1)} KB wasm`);
  } finally {
    fs.rmSync(mapFile, { force: true });
    fs.rmSync(tmpElf, { force: true });
  }
}

function copyUnkernel() {
  const src = process.env.UNKERNEL_DIR ?? path.join(root, "node_modules", "unkernel");
  const dst = path.join(site, "vendor", "unkernel");
  fs.rmSync(dst, { recursive: true, force: true });
  if (!fs.existsSync(path.join(src, "dist", "web.mjs"))) { log("unkernel not found: the race panel will show recorded numbers only"); return; }
  fs.mkdirSync(path.join(dst, "_chunks"), { recursive: true });
  for (const f of ["web.mjs", "unkernel.wasm"]) fs.copyFileSync(path.join(src, "dist", f), path.join(dst, f));
  for (const f of fs.readdirSync(path.join(src, "dist", "_chunks"))) if (f.endsWith(".mjs")) fs.copyFileSync(path.join(src, "dist", "_chunks", f), path.join(dst, "_chunks", f));
  for (const f of ["LICENSE", "LICENSE-MIT", "THIRD-PARTY.md", "package.json"]) if (fs.existsSync(path.join(src, f))) fs.copyFileSync(path.join(src, f), path.join(dst, f));
  log(`unkernel ${JSON.parse(fs.readFileSync(path.join(src, "package.json"), "utf8")).version} → out/site/vendor/unkernel/`);
}

fs.mkdirSync(site, { recursive: true });
if (alpineOnly) {
  if (!fs.existsSync(tiru)) { console.error("target/release/tiru missing: cargo build --release"); process.exit(1); }
  buildAlpine();
} else if (bombOnly) {
  if (!fs.existsSync(tiru)) { console.error("target/release/tiru missing: cargo build --release"); process.exit(1); }
  buildBomb();
} else if (!pagesOnly) {
  if (!fs.existsSync(tiru)) { console.error("target/release/tiru missing: cargo build --release"); process.exit(1); }
  const remap = [`--remap-path-prefix=${root}=.`];
  if (process.env.HOME) remap.push(`--remap-path-prefix=${process.env.HOME}=~`);
  const rustflags = [process.env.RUSTFLAGS, ...remap].filter(Boolean).join(" ");
  run("cargo", ["rustc", "-j", "4", "-p", "tiru", "--bin", "tiru", "--release", "--target", "wasm32-unknown-unknown", "--",
    "-C", "link-arg=-zstack-size=8388608", "-C", "link-arg=--max-memory=536870912", "-C", "strip=debuginfo"], { RUSTFLAGS: rustflags });
  fs.copyFileSync(path.join(process.env.CARGO_TARGET_DIR ?? path.join(root, "target"), "wasm32-unknown-unknown/release/tiru.wasm"), path.join(site, "tiru.wasm"));
  for (const p of Object.keys(PROGRAMS)) buildProgram(p);
  buildAlpine();
  buildBomb();
  buildTests();
  buildSampleDb();
  copyUnkernel();
}
buildPages(computeBuildHash());
