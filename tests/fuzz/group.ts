// The fixed-seed fuzz programs of the differential suite (group `fuzz`) and their native recording.
//
// `tiru-fuzz suite-gen` writes 4 ELFs of 64 random instruction-sequence cases each (seed 1) and 6 random C programs
// (seeds 1-6), which are compiled here with zig cc at -O0..-O3, -Os and -Oz. tests/fuzz/expected.json holds, per instruction
// ELF, its hash (to notice generator changes) and a hash of every case's 1280-byte output record, and per C program
// the native stdout and exit code (the same at every optimisation level: the programs are free of UB).
// Re-record with `node tests/record-native.ts fuzz` after changing the generators.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { serviceRun } from "../service.ts";
import { loadProgram, runNode } from "../../host/node.ts";
import { outDir, root, T } from "../cases.ts";

export const REC = 1280;
export const LEVELS = ["O0", "O1", "O2", "O3", "Os", "Oz"];
export const fuzzDir = path.join(outDir, "fuzz-suite");
const zig = process.env.ZIG ?? "zig";
export const hash = (b: Uint8Array) => crypto.createHash("sha256").update(b).digest("hex").slice(0, 24);

interface Manifest { elf?: string; cases?: number; seeds?: string[]; names?: string[]; c?: string; seed?: string; levels?: string[] }
export interface Expected { insn: Record<string, { elf: string; records: string[] }>; cfg: Record<string, { seed: string; code: number; out: string }> }
export interface Prog { name: string; elf: string; kind: "insn" | "cfg"; key: string; cases?: number; seeds?: string[]; names?: string[] }

/** regenerate the programs with target/release/tiru-fuzz and compile the C ones */
export function prepare(): Prog[] {
  fs.rmSync(fuzzDir, { recursive: true, force: true });
  const g = spawnSync(path.join(root, "target", "release", "tiru-fuzz"), ["suite-gen", fuzzDir]);
  if (g.status !== 0) throw new Error(`tiru-fuzz suite-gen failed (cargo build --release -p tiru-fuzz): ${g.stderr}`);
  const m: Manifest[] = JSON.parse(fs.readFileSync(path.join(fuzzDir, "programs.json"), "utf8"));
  const out: Prog[] = [];
  // reduced C programs of translator bugs the control-flow fuzzer found (tests/fuzz/regress/*.c)
  for (const f of fs.readdirSync(T("fuzz", "regress")).filter((f) => f.endsWith(".c")).sort()) { fs.copyFileSync(T("fuzz", "regress", f), path.join(fuzzDir, `regress-${f}`)); m.push({ c: `regress-${f}`, seed: "(regression)" }); }
  const jobs: string[][] = [];
  for (const p of m) {
    if (p.elf) { out.push({ name: p.elf, elf: path.join(fuzzDir, p.elf), kind: "insn", key: p.elf, cases: p.cases, seeds: p.seeds, names: p.names }); continue; }
    for (const o of p.levels ?? LEVELS) {
      const elf = path.join(fuzzDir, p.c!.replace(/\.c$/, `-${o}.elf`));
      const extra = p.c === "regress-outlined-strnlen.c" ? ["-fno-builtin"] : [];
      jobs.push(["cc", "-target", "aarch64-linux-musl", `-${o}`, "-w", "-o", elf, ...extra, path.join(fuzzDir, p.c!)]);
      out.push({ name: `${p.c} -${o}`, elf, kind: "cfg", key: p.c!.replace(/\.c$/, ""), seeds: [p.seed!] });
    }
  }
  // compile four at a time, then report the first failure with its compiler output
  const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
  for (let i = 0; i < jobs.length; i += 4) spawnSync("sh", ["-c", jobs.slice(i, i + 4).map((j) => [zig, ...j].map(q).join(" ")).join(" & ") + " & wait"]);
  for (const j of jobs) if (!fs.existsSync(j[6])) { const r = spawnSync(zig, j); throw new Error(`zig ${j.join(" ")} failed: ${r.stderr}`); }
  return out;
}

export const records = (b: Uint8Array, n: number) => Array.from({ length: n }, (_, k) => hash(b.subarray(k * REC, (k + 1) * REC)) + (b.length >= (k + 1) * REC ? "" : "-short"));

export interface Check { name: string; err: string | null }
/** translate and run every program, compare with tests/fuzz/expected.json */
export function runFuzzGroup(notes: string[]): Check[] {
  const progs = prepare();
  const want: Expected = JSON.parse(fs.readFileSync(T("fuzz", "expected.json"), "utf8"));
  const checks: Check[] = [];
  for (const p of progs) {
    const base = p.elf.replace(/\.elf$/, "");
    const t = spawnSync(path.join(root, "target", "release", "tiru"), [p.elf, "-o", `${base}.wasm`]);
    if (t.status !== 0) { checks.push({ name: p.name, err: `tiru failed: ${t.stderr}` }); continue; }
    fs.writeFileSync(`${base}.json`, t.stdout);
    const r = process.env.TIRU_TEST_SOCKET ? serviceRun(p.elf, { args: [], cwd: root }) : runNode(loadProgram(`${base}.wasm`, `${base}.json`, p.elf), { argv: [p.elf], stdin: { bytes: new Uint8Array(0) } });
    if (p.kind === "insn") {
      const w = want.insn[p.key];
      if (!w || w.elf !== hash(fs.readFileSync(p.elf))) { checks.push({ name: p.name, err: "generator output changed: re-record with node tests/record-native.ts fuzz" }); continue; }
      const got = records(r.stdout, p.cases!);
      got.forEach((h, k) => checks.push({ name: p.names ? `regression: ${p.names[k]}` : `${p.name} case ${k}`, err: h === w.records[k] ? null : `differs from native (repro: tiru-fuzz insn --repro ${p.seeds![k]}${p.names ? " --words ..., see crates/tiru-fuzz/src/regress.rs" : ""}; exit ${r.code} ${r.stderr.toString().slice(0, 200)})` }));
    } else {
      const w = want.cfg[p.key];
      const out = r.stdout.toString();
      checks.push({ name: p.name, err: !w ? "no recording" : r.code === w.code && out === w.out ? null : `exit ${r.code} (native ${w.code}); stdout ${JSON.stringify(out.slice(0, 200))}, native ${JSON.stringify(w.out.slice(0, 200))} (repro: tiru-fuzz cfg --repro ${p.seeds![0]})` });
    }
  }
  notes.push(`${progs.filter((p) => p.kind === "insn").reduce((s, p) => s + p.cases!, 0)} instruction cases, ${progs.filter((p) => p.kind === "cfg").length} compiled C programs`);
  return checks;
}
