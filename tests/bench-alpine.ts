// Dynamically linked Alpine builds vs the static builds of the same programs, natively and translated.
//
//   node tests/bench-alpine.ts [-n 3] [--write]      (after tests/suite.ts: static modules in out/, Alpine modules in the cache)
//
// Every native run is in Docker's arm64 Linux VM (busybox time, user+sys): static guests directly, Alpine programs
// with programs/alpine/root's /lib and /usr mounted. Translated runs are whole `node host/node.ts` processes (V8
// default flags, compile and library loading included) and "warm": the best of runs 2-3 of one process
// (TIRU_REPEAT=3), which re-instantiates every library per run but compiles once.
// --write stores the table in tests/bench-alpine.md.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ALPINE_IMAGE } from "../programs/alpine.ts";
import { T, alpineRoot, outDir, programsBin, root } from "./cases.ts";

const args = process.argv.slice(2);
const n = args.includes("-n") ? +args[args.indexOf("-n") + 1] : 3;
interface Bench { name: string; what: string; stat?: string; dyn: string; args: string[]; cwd: string; stdin?: string }
const benches: Bench[] = [
  { name: "lua", what: "bench.lua", stat: "lua", dyn: "/usr/bin/lua5.4", args: ["bench.lua"], cwd: T("lua") },
  { name: "sqlite3", what: "compute.sql", stat: "sqlite3", dyn: "/usr/bin/sqlite3", args: [":memory:"], cwd: T("sqlite", "bench"), stdin: T("sqlite", "bench", "compute.sql") },
  { name: "jq", what: "reduce range(2000000)", stat: "jq", dyn: "/usr/bin/jq", args: ["-n", "reduce range(2000000) as $i (0; . + ($i % 7))"], cwd: root },
  { name: "python3", what: "py1.py (stdlib, dlopen'ed extensions)", dyn: "/usr/bin/python3", args: ["py1.py"], cwd: T("alpine") },
  { name: "jq", what: "startup: jq -n 1", stat: "jq", dyn: "/usr/bin/jq", args: ["-n", "1"], cwd: root },
];
const q = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'";
const dw = (p: string) => "/w/" + path.relative(root, p);
function native(cmd: string, b: Bench): number {
  const sh = `cd ${q(dw(b.cwd))} && /bin/busybox time -f '%U %S' ${cmd} ${b.args.map(q).join(" ")} < ${b.stdin ? q(dw(b.stdin)) : "/dev/null"} > /dev/null`;
  const r = spawnSync("docker", ["run", "--rm", "--platform", "linux/arm64", "--network", "none", "-v", `${alpineRoot}/lib:/lib:ro`, "-v", `${alpineRoot}/usr:/usr:ro`, "-v", `${root}:/w:ro`, "-v", `${programsBin}:/b:ro`, ALPINE_IMAGE, "/bin/sh", "-c", sh]);
  const [u, s] = r.stderr.toString().trim().split("\n").at(-1)!.split(" ").map(Number);
  if (Number.isNaN(u)) throw new Error(r.stderr.toString());
  return (u + s) * 1000;
}
function tiru(cmd: string[], b: Bench, warm: boolean): number {
  const env = { ...process.env, TZ: "UTC", ...(warm ? { TIRU_TIME: "1", TIRU_REPEAT: "3", ...(b.stdin ? { TIRU_STDIN: b.stdin } : {}) } : {}) };
  const r = spawnSync("/usr/bin/time", ["-p", process.execPath, path.join(root, "host", "node.ts"), ...cmd, ...b.args], { cwd: b.cwd, input: b.stdin ? fs.readFileSync(b.stdin) : "", env, maxBuffer: 1 << 28 });
  const err = r.stderr.toString();
  if (r.status !== 0) throw new Error(`${cmd.join(" ")}: exit ${r.status} ${err.slice(-300)}`);
  if (warm) return Math.min(...err.split("\n").filter((l) => l.startsWith("{")).map((l) => JSON.parse(l).runCpuMs as number).slice(1));
  return (+/^user\s+([\d.]+)/m.exec(err)![1] + +/^sys\s+([\d.]+)/m.exec(err)![1]) * 1000;
}
const min = (xs: number[]) => Math.min(...xs);
const rows: string[] = []; const loads = [os.loadavg()[0]];
for (const b of benches) {
  const st = [path.join(outDir, `${b.stat ?? ""}.wasm`), path.join(outDir, `${b.stat}.json`), path.join(programsBin, `${b.stat}.guest`)];
  const dy = ["--root", alpineRoot, b.dyn];
  const r: Record<string, number[]> = { ns: [], nd: [], ts: [], td: [], ws: [], wd: [] };
  for (let k = 0; k < n; k++) {
    if (b.stat) { r.ns.push(native(`/b/${b.stat}.guest`, b)); r.ts.push(tiru(st, b, false)); r.ws.push(tiru(st, b, true)); }
    r.nd.push(native(b.dyn, b)); r.td.push(tiru(dy, b, false)); r.wd.push(tiru(dy, b, true));
    process.stderr.write(`${b.name} ${b.what} round ${k + 1}/${n}\n`);
  }
  loads.push(os.loadavg()[0]);
  const m = Object.fromEntries(Object.entries(r).map(([k, v]) => [k, v.length ? min(v) : NaN]));
  // busybox time has 10 ms resolution: no ratio against a native time below that
  const x = (a: number, c: number) => (Number.isNaN(a) || c < 10 ? "–" : `${(a / c).toFixed(2)}×`);
  const nf = (v: number) => (Number.isNaN(v) ? "–" : v < 10 ? "<10" : v.toFixed(0));
  rows.push(`| ${b.name} | ${b.what} | ${nf(m.ns)} / ${nf(m.nd)} | ${nf(m.ts)} / ${nf(m.td)} | ${nf(m.ws)} / ${nf(m.wd)} | ${x(m.ts, m.ns)} / ${x(m.td, m.nd)} | ${x(m.ws, m.ns)} / ${x(m.wd, m.nd)} |`);
}
const table = [
  "| program | benchmark | native CPU ms static / dynamic | tiru CPU ms (whole process) static / dynamic | tiru warm CPU ms static / dynamic | tiru ÷ native static / dynamic | warm ÷ native static / dynamic |",
  "|---|---|---|---|---|---|---|", ...rows].join("\n");
const meta = `${new Date().toISOString().slice(0, 16)}Z, ${os.cpus()[0].model}, Node ${process.version}, min of ${n} runs, 1-min load average ${Math.min(...loads).toFixed(1)}–${Math.max(...loads).toFixed(1)}`;
console.log(`\n${table}\n\n${meta}`);
if (args.includes("--write")) fs.writeFileSync(T("bench-alpine.md"), `# Static vs dynamically linked builds\n\nRecorded by \`node tests/bench-alpine.ts --write\`. ${meta}.\nStatic = programs/bin (zig cc / clang, static musl; jq: the static glibc release binary 1.8.1). Dynamic = stock Alpine 3.22 packages (gcc -O2, musl ld.so + shared libraries; jq 1.8.2, sqlite3 with libsqlite3.so 3.49.2, Lua 5.4.7, CPython 3.12.16). Native runs: Docker's arm64 Linux VM. Different compilers and versions, so compare each column's ratio to its own native run.\n\n${table}\n`);
