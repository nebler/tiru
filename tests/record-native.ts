// Re-record reference outputs by running the *same guest ELFs* natively on arm64 Linux (Docker, node:24-bookworm-slim).
// Only needed when cases change; the recordings are committed.
//
//   node tests/record-native.ts quickjs      -> tests/quickjs/expected.json
//   node tests/record-native.ts fuzz         -> tests/fuzz/expected.json (fixed-seed tiru-fuzz programs, see tests/fuzz/group.ts)
//   node tests/record-native.ts alpine       -> tests/alpine/expected-native.json: the stock Alpine programs of
//                                              programs/alpine/root, run natively in an arm64 Alpine container with
//                                              that root's /lib and /usr mounted, so native and translated runs use
//                                              byte-identical files (their sha256s go to tests/alpine/files.json)
//
// The jq, sqlite, Lua and NEON references were recorded in round 6 (native arm64 Linux in Docker for jq, unkernel
// running the same ELF for sqlite and Lua, the Mac itself for the NEON test) and are copied in tests/ as they were.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { alpineCases, alpineRoot, prepareAlpineWork, quickjsCases, root, programsBin, T, workDir } from "./cases.ts";
import { ALPINE_IMAGE, elfFiles } from "../programs/alpine.ts";
import { hash, prepare, records, type Expected } from "./fuzz/group.ts";

const what = process.argv[2];
if (what !== "quickjs" && what !== "fuzz" && what !== "alpine") { console.error("usage: node tests/record-native.ts quickjs|fuzz|alpine"); process.exit(2); }
if (what === "alpine") { recordAlpine(); process.exit(0); }

function recordAlpine() {
  prepareAlpineWork();
  const cases = alpineCases();
  const dw = (p: string) => (p.startsWith(workDir) ? "/tmp/work/" + path.relative(workDir, p) : "/w/" + path.relative(root, p));
  const q = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'";
  const res = path.join(workDir, "native-alpine"); fs.rmSync(res, { recursive: true, force: true }); fs.mkdirSync(res, { recursive: true });
  // one shell script, run in order (the sqlite cases share a database file), then md5s of the sqlite files
  let sh = "set +e\n";
  cases.forEach((c, i) => {
    const env = (c.env ?? ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C"]).map(q).join(" ");
    sh += `cd ${q(dw(c.cwd))} && /bin/busybox env -i ${env} ${q(c.prog)} ${c.args.map(q).join(" ")} < ${c.stdin ? q(dw(c.stdin)) : "/dev/null"} > /res/${i}.out 2> /res/${i}.err; echo $? > /res/${i}.code\n`;
  });
  sh += "cd /tmp/work/alpine/sqlite && /bin/busybox md5sum fdb.db fdb2.db > /res/md5.txt; /bin/busybox ls > /res/files.txt\n";
  fs.writeFileSync(path.join(res, "run.sh"), sh);
  const r = spawnSync("docker", ["run", "--rm", "--platform", "linux/arm64", "--network", "none", "-v", `${alpineRoot}/lib:/lib:ro`, "-v", `${alpineRoot}/usr:/usr:ro`, "-v", `${root}:/w:ro`, "-v", `${workDir}:/tmp/work`, "-v", `${res}:/res`, ALPINE_IMAGE, "/bin/sh", "/res/run.sh"], { stdio: "inherit" });
  if (r.status !== 0) { console.error("docker failed"); process.exit(1); }
  const out: Record<string, { code: number; out: string; err: string }> = {};
  cases.forEach((c, i) => { out[c.name] = { code: +fs.readFileSync(path.join(res, `${i}.code`), "utf8"), out: fs.readFileSync(path.join(res, `${i}.out`), "latin1"), err: fs.readFileSync(path.join(res, `${i}.err`), "latin1") }; });
  fs.mkdirSync(T("alpine"), { recursive: true });
  fs.writeFileSync(T("alpine", "expected-native.json"), JSON.stringify({ cases: out, sqliteMd5: fs.readFileSync(path.join(res, "md5.txt"), "utf8"), sqliteFiles: fs.readFileSync(path.join(res, "files.txt"), "utf8") }, null, 1) + "\n");
  const files = Object.fromEntries(elfFiles(alpineRoot).map((f) => ["/" + path.relative(alpineRoot, f), crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex")]));
  fs.writeFileSync(T("alpine", "files.json"), JSON.stringify(files, null, 1) + "\n");
  console.log(`recorded ${cases.length} Alpine cases natively (arm64 Linux, Docker)`);
  for (const [k, v] of Object.entries(out)) if (v.code !== 0) console.log(`  ${k}: exit ${v.code}`);
}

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
