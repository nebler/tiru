// Baseline performance: one small benchmark per program, CPU time (user+sys) of whole processes, minimum of n runs.
//
//   node tests/bench.ts [-n 3] [--only lua,jq] [--write]     (after tests/suite.ts, which translates into out/)
//
// Configurations:
//   native      the same program built for macOS (programs/bin/*.native; jq: the same ELF in Docker's arm64 Linux VM)
//   tiru        translated, `node host/node.ts`, V8 default flags: what a user gets, including compile time
//   tiru warm   same module run 3 times in one process; CPU of the best later run (steady state, tier-up done)
// --write stores the table in tests/bench-baseline.md. The machine is shared: compare ratios, not milliseconds.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { T, outDir, programsBin, root } from "./cases.ts";

const args = process.argv.slice(2);
const n = args.includes("-n") ? +args[args.indexOf("-n") + 1] : 3;
const only = args.includes("--only") ? args[args.indexOf("--only") + 1].split(",") : undefined;

interface Bench { prog: string; what: string; args: string[]; cwd: string; stdin?: string }
const benches: Bench[] = [
  { prog: "lua", what: "bench.lua (5 rows x 3 reps)", args: ["bench.lua"], cwd: T("lua") },
  { prog: "sqlite3", what: "compute.sql (Mandelbrot CTE + 200k printf)", args: [":memory:"], cwd: T("sqlite", "bench"), stdin: T("sqlite", "bench", "compute.sql") },
  { prog: "jq", what: "reduce range(2000000) (bytecode VM)", args: ["-n", "reduce range(2000000) as $i (0; . + ($i % 7))"], cwd: root },
  { prog: "qjs", what: "bench.js, 10 benchmarks x 1", args: ["--std", "bench.js", "1"], cwd: T("quickjs") },
  { prog: "ngqjs", what: "bench.js, 10 benchmarks x 1", args: ["--std", "bench.js", "1"], cwd: T("quickjs") },
];

const timeCmd = (cmd: string[], cwd: string, stdin?: string, env: Record<string, string> = {}) => {
  const r = spawnSync("/usr/bin/time", ["-p", ...cmd], { cwd, input: stdin ? fs.readFileSync(stdin) : "", env: { ...process.env, TZ: "UTC", ...env }, maxBuffer: 1 << 28 });
  const err = r.stderr.toString();
  const u = /^user\s+([\d.]+)/m.exec(err), s = /^sys\s+([\d.]+)/m.exec(err);
  if (r.status !== 0 || !u || !s) throw new Error(`${cmd.join(" ")} failed (exit ${r.status}): ${err.slice(-400)}`);
  return { cpuMs: (+u[1] + +s[1]) * 1000, stderr: err, stdout: r.stdout.toString() };
};
const min = (xs: number[]) => Math.min(...xs);
const host = path.join(root, "host", "node.ts");

const rows: string[] = [];
const loads: number[] = [os.loadavg()[0]];
for (const b of benches) {
  if (only && !only.includes(b.prog)) continue;
  const wasm = path.join(outDir, `${b.prog}.wasm`), meta = path.join(outDir, `${b.prog}.json`), elf = path.join(programsBin, `${b.prog}.guest`);
  if (!fs.existsSync(wasm)) { console.error(`${wasm} missing: run node tests/suite.ts first`); process.exit(1); }
  const tiruCmd = [process.execPath, host, wasm, meta, elf, ...b.args];
  const nat: number[] = [], def: number[] = [], warm: number[] = [];
  let natLabel = "macOS";
  for (let k = 0; k < n; k++) {
    const native = path.join(programsBin, `${b.prog}.native`);
    if (fs.existsSync(native)) nat.push(timeCmd([native, ...b.args], b.cwd, b.stdin).cpuMs);
    else if (b.prog === "jq" && spawnSync("docker", ["info"], { stdio: "ignore" }).status === 0) {
      // same ELF on arm64 Linux in Docker's VM; bash's `time` measures the process inside the VM
      natLabel = "Linux VM";
      const r = spawnSync("docker", ["run", "--rm", "--network", "none", "-v", `${programsBin}:/b:ro`, "node:24-bookworm-slim", "bash", "-c", `TIMEFORMAT='%U %S'; time /b/jq.guest ${b.args.map((a) => `'${a}'`).join(" ")} > /dev/null`]);
      const [u, s] = r.stderr.toString().trim().split("\n").at(-1)!.split(" ").map(Number); nat.push((u + s) * 1000);
    }
    def.push(timeCmd(tiruCmd, b.cwd, b.stdin).cpuMs);
    const w = timeCmd(tiruCmd, b.cwd, b.stdin, { TIRU_TIME: "1", TIRU_REPEAT: "3", ...(b.stdin ? { TIRU_STDIN: b.stdin } : {}) });
    const runs = w.stderr.split("\n").filter((l) => l.startsWith("{")).map((l) => JSON.parse(l).runCpuMs as number);
    warm.push(min(runs.slice(1)));
    process.stderr.write(`${b.prog} round ${k + 1}/${n}\n`);
  }
  loads.push(os.loadavg()[0]);
  const N = nat.length ? min(nat) : NaN, D = min(def), W = min(warm);
  const f = (x: number) => (Number.isNaN(x) ? "–" : x.toFixed(0));
  const r = (x: number) => (Number.isNaN(x) ? "–" : x.toFixed(2) + "×");
  rows.push(`| ${b.prog} | ${b.what} | ${f(N)}${nat.length ? ` (${natLabel})` : ""} | ${f(D)} | ${f(W)} | ${r(D / N)} | ${r(W / N)} |`);
}
const table = [
  `| program | benchmark | native CPU ms | tiru CPU ms (V8 default, whole process) | tiru warm CPU ms (steady state) | tiru ÷ native | warm ÷ native |`,
  `|---|---|---|---|---|---|---|`, ...rows,
].join("\n");
const meta = `${new Date().toISOString().slice(0, 16)}Z, ${os.cpus()[0].model}, Node ${process.version}, min of ${n} runs, 1-min load average ${Math.min(...loads).toFixed(1)}–${Math.max(...loads).toFixed(1)}`;
console.log(`\n${table}\n\n${meta}`);
if (args.includes("--write")) fs.writeFileSync(T("bench-baseline.md"), `# Baseline performance\n\nRecorded by \`node tests/bench.ts --write\`. ${meta}.\n"warm" runs the same compiled module three times in one process and takes the best CPU of runs 2–3 (TurboFan tier-up done); it excludes compile. "tiru" is the whole process with V8's default flags, compile included.\n\n${table}\n`);
