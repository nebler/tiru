// Re-record reference outputs by running the *same guest ELFs* natively on arm64 Linux (Docker, node:24-bookworm-slim).
// Only needed when cases change; the recordings are committed.
//
//   node tests/record-native.ts quickjs      -> tests/quickjs/expected.json
//   node tests/record-native.ts fuzz         -> tests/fuzz/expected.json (fixed-seed tiru-fuzz programs, see tests/fuzz/group.ts)
//
// The jq, sqlite, Lua and NEON references were recorded in round 6 (native arm64 Linux in Docker for jq, unkernel
// running the same ELF for sqlite and Lua, the Mac itself for the NEON test) and are copied in tests/ as they were.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { quickjsCases, root, programsBin, T, workDir } from "./cases.ts";
import { hash, prepare, records, type Expected } from "./fuzz/group.ts";

const what = process.argv[2];
if (what !== "quickjs" && what !== "fuzz") { console.error("usage: node tests/record-native.ts quickjs|fuzz"); process.exit(2); }

const toW = (p: string) => (p.startsWith(workDir) ? "/tmp/work/" + path.relative(workDir, p) : "/w/" + path.relative(root, p));
interface Case { name: string; elf: string; args: string[]; cwd: string }
// runs inside the container: spawn each case, collect stdout/stderr/exit code
const inner = `
const { spawnSync } = require("node:child_process");
const cases = JSON.parse(process.argv[1]); const out = {};
require("node:fs").cpSync("/w/tests/quickjs", "/tmp/work/quickjs", { recursive: true });
for (const c of cases) {
  const r = spawnSync(c.elf, c.args, { cwd: c.cwd, env: { PATH: "/bin", HOME: "/", TZ: "UTC", LC_ALL: "C" }, maxBuffer: 1 << 28, timeout: 600000 });
  out[c.name] = { code: r.status, out: r.stdout.toString("latin1"), err: r.stderr.toString() };
}
process.stdout.write(JSON.stringify(out));`;
function runNative(cases: Case[]): Record<string, { code: number; out: string; err: string }> {
  const binMount = path.relative(root, programsBin).startsWith("..") ? ["-v", `${programsBin}:/w/programs/bin:ro`] : [];
  const r = spawnSync("docker", ["run", "--rm", "--network", "none", "-v", `${root}:/w:ro`, ...binMount, "node:24-bookworm-slim", "node", "-e", inner, JSON.stringify(cases)], { maxBuffer: 1 << 28 });
  if (r.status !== 0) { console.error(r.stderr.toString()); process.exit(1); }
  return JSON.parse(r.stdout.toString());
}

if (what === "quickjs") {
  const res = runNative(quickjsCases().map((c) => ({ name: c.name, elf: toW(path.join(programsBin, `${c.prog}.guest`)), args: c.run.args, cwd: toW(c.run.cwd) })));
  for (const v of Object.values(res)) v.out = Buffer.from(v.out, "latin1").toString();
  fs.writeFileSync(T("quickjs", "expected.json"), JSON.stringify(res, null, 1) + "\n");
  console.log(`recorded ${Object.keys(res).length} QuickJS cases natively (arm64 Linux, Docker)`);
  for (const [k, v] of Object.entries(res) as [string, { code: number }][]) if (v.code !== 0) console.log(`  ${k}: exit ${v.code}`);
} else {
  const progs = prepare();
  const res = runNative(progs.map((p) => ({ name: p.name, elf: toW(p.elf), args: [], cwd: "/tmp" })));
  const exp: Expected = { insn: {}, cfg: {} };
  for (const p of progs) {
    const r = res[p.name];
    if (p.kind === "insn") {
      const recs = records(Buffer.from(r.out, "latin1"), p.cases!);
      if (r.code !== 0 || recs.some((h) => h.endsWith("-short"))) throw new Error(`${p.name}: native exit ${r.code}, ${r.out.length} bytes: generator error`);
      exp.insn[p.key] = { elf: hash(fs.readFileSync(p.elf)), records: recs };
    } else {
      const v = { seed: p.seeds![0], code: r.code, out: Buffer.from(r.out, "latin1").toString() };
      const prev = exp.cfg[p.key];
      if (prev && (prev.code !== v.code || prev.out !== v.out)) throw new Error(`${p.key}: native output differs between optimisation levels (undefined behaviour in the generated program)`);
      exp.cfg[p.key] = v;
    }
  }
  fs.writeFileSync(T("fuzz", "expected.json"), JSON.stringify(exp, null, 1) + "\n");
  console.log(`recorded ${Object.keys(exp.insn).length} instruction ELFs and ${Object.keys(exp.cfg).length} C programs natively (arm64 Linux, Docker)`);
}
