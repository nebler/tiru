// Re-record reference outputs by running the *same guest ELFs* natively on arm64 Linux (Docker, node:24-bookworm-slim).
// Only needed when cases change; the recordings are committed.
//
//   node tests/record-native.ts quickjs      -> tests/quickjs/expected.json
//
// The jq, sqlite, Lua and NEON references were recorded in round 6 (native arm64 Linux in Docker for jq, unkernel
// running the same ELF for sqlite and Lua, the Mac itself for the NEON test) and are copied in tests/ as they were.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { quickjsCases, root, programsBin, T, workDir } from "./cases.ts";

const what = process.argv[2];
if (what !== "quickjs") { console.error("usage: node tests/record-native.ts quickjs"); process.exit(2); }

const toW = (p: string) => (p.startsWith(workDir) ? "/tmp/work/" + path.relative(workDir, p) : "/w/" + path.relative(root, p));
const cases = quickjsCases().map((c) => ({ name: c.name, elf: toW(path.join(programsBin, `${c.prog}.guest`)), args: c.run.args, cwd: toW(c.run.cwd) }));
// runs inside the container: spawn each case, collect stdout/stderr/exit code
const inner = `
const { spawnSync } = require("node:child_process");
const cases = JSON.parse(process.argv[1]); const out = {};
require("node:fs").cpSync("/w/tests/quickjs", "/tmp/work/quickjs", { recursive: true });
for (const c of cases) {
  const r = spawnSync(c.elf, c.args, { cwd: c.cwd, env: { PATH: "/bin", HOME: "/", TZ: "UTC", LC_ALL: "C" }, maxBuffer: 1 << 28, timeout: 600000 });
  out[c.name] = { code: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
}
process.stdout.write(JSON.stringify(out));`;
const binMount = path.relative(root, programsBin).startsWith("..") ? ["-v", `${programsBin}:/w/programs/bin:ro`] : [];
const r = spawnSync("docker", ["run", "--rm", "--network", "none", "-v", `${root}:/w:ro`, ...binMount, "node:24-bookworm-slim", "node", "-e", inner, JSON.stringify(cases)], { maxBuffer: 1 << 28 });
if (r.status !== 0) { console.error(r.stderr.toString()); process.exit(1); }
const res = JSON.parse(r.stdout.toString());
fs.writeFileSync(T("quickjs", "expected.json"), JSON.stringify(res, null, 1) + "\n");
console.log(`recorded ${Object.keys(res).length} QuickJS cases natively (arm64 Linux, Docker)`);
for (const [k, v] of Object.entries(res) as [string, { code: number }][]) if (v.code !== 0) console.log(`  ${k}: exit ${v.code}`);
