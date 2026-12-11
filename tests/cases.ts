// The differential suite's test cases. Used by tests/suite.ts (translated runs) and tests/record-native.ts
// (re-recording reference outputs on native arm64 Linux in Docker).
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

export const root = path.resolve(import.meta.dirname, "..");
export const T = (...p: string[]) => path.join(root, "tests", ...p);
export const programsBin = process.env.TIRU_PROGRAMS ?? path.join(root, "programs", "bin");
export const outDir = path.join(root, "out");
/** scratch copies of test inputs (tests write files next to themselves) */
export const workDir = path.join(outDir, "work");

/** a guest program: the ELF in programs/bin and its translation in out/ */
export const programs = ["lua", "sqlite3", "jq", "qjs", "ngqjs", "neontest"] as const;
export type ProgramName = (typeof programs)[number];

/** one guest process: argv (without argv[0]), working directory, stdin, environment */
export interface Run { argv0?: string; args: string[]; cwd: string; stdinFile?: string; env?: string[]; tty?: boolean }

export const DEFAULT_ENV = ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C"];

// ---------------------------------------------------------------- QuickJS
export interface QjsCase { name: string; prog: "qjs" | "ngqjs"; run: Run }
export function quickjsCases(): QjsCase[] {
  const out: QjsCase[] = [];
  for (const [dir, prog] of [["bellard", "qjs"], ["ng", "ngqjs"]] as const) {
    out.push({ name: `${dir}/t1.js`, prog, run: { args: ["--std", "t1.js"], cwd: path.join(workDir, "quickjs") } });
    const files = fs.readdirSync(T("quickjs", dir)).filter((f) => f.endsWith(".js") && f !== "assert.js" && f !== "empty.js" && !f.startsWith("fixture_") && !f.startsWith("test_worker")).sort();
    // upstream Makefile: test_builtin.js needs the std module preloaded in Bellard's build
    for (const f of files) out.push({ name: `${dir}/${f}`, prog, run: { args: dir === "bellard" && f === "test_builtin.js" ? ["--std", f] : [f], cwd: path.join(workDir, "quickjs", dir) } });
  }
  return out;
}

// ---------------------------------------------------------------- jq
export interface JqDiffCase { name: string; args: string[] }
export const jqDiffCases = (): JqDiffCase[] => JSON.parse(fs.readFileSync(T("jq", "cases.json"), "utf8"));
/** jq's own test files, run with --run-tests as upstream's tests/*test scripts do; expected pass counts (native arm64 = translated) */
export const jqTestFiles: [file: string, expected: number][] = [
  ["jq.test", 522], ["onig.test", 47], ["man.test", 231], ["manonig.test", 19], ["base64.test", 10], ["uri.test", 7], ["optional.test", 2],
];

// ---------------------------------------------------------------- Alpine (dynamically linked, stock packages)
/** the guest root file system fetched by programs/alpine.ts */
export const alpineRoot = process.env.TIRU_ALPINE ?? path.join(root, "programs", "alpine", "root");
/** one process of a stock Alpine program; `prog` is a guest path inside alpineRoot, `cwd`/`stdin` are host paths */
export interface AlpineCase { name: string; group: string; prog: string; args: string[]; cwd: string; stdin?: string; env?: string[]; count?: number; maskHeap?: boolean }
const aw = (...p: string[]) => path.join(workDir, "alpine", ...p);
/** inputs the cases read or write, recreated before every run (natively and translated alike) */
export function prepareAlpineWork(group?: string) {
  if (!group || group === "alpine") {
    fs.rmSync(aw("sqlite"), { recursive: true, force: true }); fs.mkdirSync(aw("sqlite"), { recursive: true });
    fs.copyFileSync(T("lua", "t1.lua"), aw("t1.lua")); fs.copyFileSync(T("alpine", "py1.py"), aw("py1.py"));
  }
  if (!group || group === "alpine-jq") {
    fs.rmSync(aw("jq-data"), { recursive: true, force: true }); fs.mkdirSync(aw("jq-data"), { recursive: true });
    for (const f of fs.readdirSync(T("jq", "data"))) fs.writeFileSync(aw("jq-data", f.replace(/\.gz$/, "")), zlib.gunzipSync(fs.readFileSync(T("jq", "data", f))));
  }
}
export function alpineCases(): AlpineCase[] {
  const out: AlpineCase[] = [];
  // tests/shlib/src built with Alpine's gcc: PIE + libdemo.so + dlopen(libplugin.so), the same as non-PIE, a static PIE
  out.push({ name: "demo (PIE, libdemo.so, dlopen)", group: "alpine", prog: "/usr/local/bin/demo", args: ["hello"], cwd: aw() });
  out.push({ name: "demo-nopie", group: "alpine", prog: "/usr/local/bin/demo-nopie", args: [], cwd: aw() });
  out.push({ name: "cxxdemo (libstdc++, exceptions across libshapes.so)", group: "alpine", prog: "/usr/local/bin/cxxdemo", args: [], cwd: aw() });
  out.push({ name: "demo-static-pie", group: "alpine", prog: "/usr/local/bin/demo-static-pie", args: [], cwd: aw() });
  // t1.lua prints one heap pointer (`table: 0x...`), masked on both sides as in the static lua group
  out.push({ name: "lua5.4 t1.lua", group: "alpine", prog: "/usr/bin/lua5.4", args: ["t1.lua"], cwd: aw(), maskHeap: true });
  out.push({ name: "lua5.4 -v", group: "alpine", prog: "/usr/bin/lua5.4", args: ["-v"], cwd: aw() });
  // CPython 3.12: libpython plus extension modules dlopen()ed from lib-dynload (_json, _hashlib -> libcrypto, ...)
  out.push({ name: "python3 py1.py", group: "alpine", prog: "/usr/bin/python3", args: ["py1.py"], cwd: aw() });
  for (const [k, db] of [["t1", ":memory:"], ["t2a", "fdb.db"], ["t2b", "fdb.db"]]) out.push({ name: `sqlite3 ${k}.sql`, group: "alpine", prog: "/usr/bin/sqlite3", args: [db], cwd: aw("sqlite"), stdin: T("sqlite", `${k}.sql`) });
  // jq's own test files (jq 1.8.1's suite against Alpine's jq 1.8.2): one check per test when the output is identical
  for (const [file, n] of jqTestFiles) out.push({ name: `jq --run-tests ${file}`, group: "alpine-jq", prog: "/usr/bin/jq", args: ["-L", "modules", "--run-tests", file], cwd: T("jq", "upstream"), env: [...DEFAULT_ENV, ...(file.startsWith("man") ? ["PAGER=less"] : [])], count: n });
  for (const c of jqDiffCases()) out.push({ name: `jq ${c.name}`, group: "alpine-jq", prog: "/usr/bin/jq", args: c.args, cwd: aw("jq-data") });
  return out;
}
