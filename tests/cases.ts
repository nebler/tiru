// The differential suite's test cases. Used by tests/suite.ts (translated runs) and tests/record-native.ts
// (re-recording reference outputs on native arm64 Linux in Docker).
import fs from "node:fs";
import path from "node:path";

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
