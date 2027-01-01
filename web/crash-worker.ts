// The fault sweep behind crash.html. Runs the translated arm64 sqlite3 once per (operation, fault) pair on a
// simulated disk, then boots a fresh sqlite3 on whatever the disk holds and asks it what it sees.
//
// A plain Web Worker: no SharedArrayBuffer, so it needs no COOP/COEP headers.
//   in:  { t: "sweep", id, scenario }  { t: "replay", id, scenario, fault }  { t: "stop" }
//   out: FromWorker
import { LinuxHost, type HostOptions, type Meta } from "../host/core.ts";
import { compileWasm, fetchOk } from "./net.ts";
import { md5 } from "./md5.ts";
import { CrashSimFs, EPOCH_MS, FAULT_KINDS, faultApplies, mount, snapshot, type DiskImage, type Fault, type StorageOp } from "./crash-fs.ts";

export interface Scenario {
  /** SQL that builds the database before the test; never faulted */
  setup: string;
  /** the workload every fault is injected into */
  sql: string;
  /** must give the same answer in every legal state */
  invariantSql: string;
  /** rows to show for the recovered database */
  rowsSql: string;
}

export type Verdict = "pass" | "corrupt" | "violation" | "inconclusive";

/** what a fresh sqlite3 reports about a disk */
export interface Recovery {
  integrity: string;
  invariant: string;
  /** JSON array of row objects, or "" */
  rows: string;
  rowsError: string;
  failure?: string;
}

export interface BranchResult {
  fault: Fault;
  op: StorageOp;
  verdict: Verdict;
  /** which fault-free state the recovered rows equal */
  state: "before" | "after" | "other";
  exitCode: number;
  stderr: string;
  recovery: Recovery;
  /** MD5 over every file on the post-crash disk */
  disk: string;
  ms: number;
}

export interface Baseline { ops: StorageOp[]; totalOps: number; branches: number; before: Recovery; after: Recovery }

export type ToWorker =
  | { t: "sweep"; id: number; scenario: Scenario }
  | { t: "replay"; id: number; scenario: Scenario; fault: Fault }
  | { t: "stop" };
export type FromWorker =
  | { t: "ready"; compileMs: number; wasmBytes: number }
  | { t: "baseline"; id: number; baseline: Baseline }
  | { t: "branch"; id: number; result: BranchResult; done: number; elapsedMs: number }
  | { t: "done"; id: number; done: number; elapsedMs: number; stopped: boolean }
  | { t: "replayed"; id: number; baseline: Baseline; result: BranchResult }
  | { t: "error"; id: number; message: string };

const DB = "/bank.db";
/** a workload with more operations than this is swept over its first MAX_OPS only */
const MAX_OPS = 400;
const SYSCALLS: Record<number, string> = {
  35: "unlinkat", 38: "renameat", 46: "ftruncate", 56: "openat", 64: "write", 66: "writev", 68: "pwrite64", 82: "fsync", 83: "fdatasync", 276: "renameat2",
};
const post = (m: FromWorker) => self.postMessage(m);
const now = performance.now.bind(performance);

// ------------------------------------------------------------------ one process
interface Guest { mod: WebAssembly.Module; elf: Uint8Array; meta: Meta }

/** sqlite3 mixes time(0) into the names and nonces of its journals, so a replayable run needs a pinned clock. */
function withPinnedClock<T>(run: () => T): T {
  const date = Date.now, perf = Object.getOwnPropertyDescriptor(performance, "now");
  let ticks = 0;
  Date.now = () => EPOCH_MS;
  Object.defineProperty(performance, "now", { value: () => ++ticks / 1000, configurable: true, writable: true });
  try { return run(); } finally {
    Date.now = date;
    if (perf) Object.defineProperty(performance, "now", perf); else delete (performance as { now?: unknown }).now;
  }
}

function sqlite3(guest: Guest, fs: HostOptions["fs"], sql: string, onSyscall?: (name: string) => void) {
  const decoders = [new TextDecoder(), new TextDecoder()], text = ["", ""];
  const sink = (k: number) => (b: Uint8Array) => { text[k] += decoders[k].decode(b, { stream: true }); };
  const options: HostOptions & { clockStartNs: bigint } = {
    elf: guest.elf, meta: guest.meta, argv: ["sqlite3", DB], cwd: "/", fs,
    deterministicRng: true, clockStartNs: BigInt(EPOCH_MS) * 1_000_000n,
    stdin: { bytes: new TextEncoder().encode(sql) }, stdout: sink(0), stderr: sink(1),
    limits: { memory: 512 << 20, output: 65536, calls: 1_000_000, unsupported() {} },
  };
  return withPinnedClock(() => {
    const host = new LinuxHost(options);
    const sys = (nr: bigint, ...a: [bigint, bigint, bigint, bigint, bigint, bigint]) => {
      onSyscall?.(SYSCALLS[Number(nr)] ?? `syscall ${nr}`);
      return host.sys(nr, ...a);
    };
    host.boot(new WebAssembly.Instance(guest.mod, host.imports(sys)));
    const code = host.run();
    return { code, stdout: text[0], stderr: text[1], failure: host.failure };
  });
}

// ------------------------------------------------------------------ recovery: a fresh sqlite3 on the crashed disk
const MARK = "--crash-explorer-section--";

function recover(guest: Guest, disk: DiskImage, s: Scenario): Recovery {
  const sections = ["PRAGMA integrity_check;", `${s.invariantSql}\n;`, `.mode json\n${s.rowsSql}\n;`];
  const starts: number[] = [];
  let script = "", line = 1;
  for (const sec of sections) {
    starts.push(line);
    const part = `${sec}\n.print ${MARK}\n`;
    script += part; line += part.split("\n").length - 1;
  }
  const r = sqlite3(guest, mount(disk), script);
  const out = r.stdout.split(`${MARK}\n`).map((t) => t.trim());
  // stderr is a separate stream; "near line N" says which section an error came from
  const errors: string[][] = [[], [], []];
  let at = 0;
  for (const l of r.stderr.split("\n")) {
    if (!l.trim()) continue;
    const m = /near line (\d+):\s*/.exec(l);
    if (m) at = starts.findLastIndex((n) => n <= Number(m[1]));
    errors[at].push(m ? l.replace(/^.*?near line \d+:\s*/, "Error: ") : l);
  }
  const both = (k: number) => [out[k] ?? "", ...errors[k]].filter(Boolean).join("\n");
  return { integrity: both(0), invariant: both(1), rows: out[2] ?? "", rowsError: errors[2].join("\n"), failure: r.failure };
}

// ------------------------------------------------------------------ one branch
interface Prepared { key: string; disk: DiskImage; baseline: Baseline }

function prepare(guest: Guest, s: Scenario): Prepared {
  const fs = mount(new Map());
  const setup = sqlite3(guest, fs, `.bail on\n${s.setup}`);
  if (setup.code !== 0) throw new Error(`The setup SQL failed before any fault was injected.\n${setup.stderr.trim()}`);
  const disk = snapshot(fs);
  const sim = new CrashSimFs(disk);
  const run = sqlite3(guest, sim, s.sql, (n) => { sim.syscall = n; });
  if (run.code !== 0 || run.stderr) throw new Error(`The workload must succeed on a healthy disk first. sqlite3 exited with ${run.code}.\n${run.stderr.trim()}`);
  if (!sim.ops.length) throw new Error("The workload never wrote to the disk, so there is nothing to interrupt.");
  const before = recover(guest, disk, s), after = recover(guest, sim.disk(), s);
  for (const r of [before, after]) {
    if (r.failure) throw new Error(`The check could not finish on a healthy disk.\n${r.failure}`);
    if (r.integrity !== "ok") throw new Error(`integrity_check fails without any fault:\n${r.integrity}`);
  }
  const ops = sim.ops.slice(0, MAX_OPS);
  const branches = ops.reduce((n, op) => n + FAULT_KINDS.filter((k) => faultApplies(k, op)).length, 0);
  return { key: JSON.stringify(s), disk, baseline: { ops, totalOps: sim.ops.length, branches, before, after } };
}

function digest(disk: DiskImage): string {
  const enc = new TextEncoder(), parts: Uint8Array[] = [];
  for (const [p, data] of [...disk].sort(([a], [b]) => (a < b ? -1 : 1))) parts.push(enc.encode(`${p}\0${data.length}\0`), data);
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { all.set(p, off); off += p.length; }
  return md5(all);
}

const sameOp = (a: StorageOp, b: StorageOp) => a.kind === b.kind && a.path === b.path && a.offset === b.offset && a.length === b.length;

function runBranch(guest: Guest, p: Prepared, s: Scenario, fault: Fault): BranchResult {
  const t0 = now();
  const sim = new CrashSimFs(p.disk, fault);
  const run = sqlite3(guest, sim, s.sql, (n) => { sim.syscall = n; });
  const planned = p.baseline.ops[fault.opIndex];
  if (!sim.hit || !sameOp(sim.hit, planned)) throw new Error(`Operation #${fault.opIndex} was not the same call in this run as in the fault-free run, so the result would not be replayable.`);
  const disk = sim.disk();
  const recovery = recover(guest, disk, s);
  const { before, after } = p.baseline;
  let verdict: Verdict = "pass";
  if (recovery.failure || run.failure) verdict = "inconclusive";
  else if (recovery.integrity !== "ok") verdict = "corrupt";
  else if (recovery.invariant !== before.invariant && recovery.invariant !== after.invariant) verdict = "violation";
  const rows = recovery.rows + recovery.rowsError;
  const state = rows === before.rows + before.rowsError ? "before" : rows === after.rows + after.rowsError ? "after" : "other";
  return { fault, op: sim.hit, verdict, state, exitCode: run.code, stderr: run.stderr.trim(), recovery, disk: digest(disk), ms: now() - t0 };
}

// ------------------------------------------------------------------ messages
const loading: Promise<Guest> = (async () => {
  const t0 = now();
  const [{ mod, bytes }, elf, meta] = await Promise.all([
    compileWasm("data/sqlite3/prog.wasm"),
    fetchOk("data/sqlite3/prog.elf").then((r) => r.arrayBuffer()),
    fetchOk("data/sqlite3/meta.json").then((r) => r.json()),
  ]);
  post({ t: "ready", compileMs: now() - t0, wasmBytes: meta.wasm_bytes ?? bytes });
  return { mod, elf: new Uint8Array(elf), meta };
})();
loading.catch(() => { /* reported by the first request */ });

let prepared: Prepared | undefined;
const prepareOnce = (g: Guest, s: Scenario) => (prepared?.key === JSON.stringify(s) ? prepared : (prepared = prepare(g, s)));
/** the sweep allowed to run; a newer sweep or a stop replaces it */
let active = 0;

async function sweep(id: number, scenario: Scenario) {
  active = id;
  const guest = await loading;
  if (active !== id) return;
  const p = prepareOnce(guest, scenario);
  post({ t: "baseline", id, baseline: p.baseline });
  const t0 = now();
  let done = 0, rested = t0;
  for (const op of p.baseline.ops) for (const kind of FAULT_KINDS) {
    if (!faultApplies(kind, op)) continue;
    const result = runBranch(guest, p, scenario, { kind, opIndex: op.index });
    post({ t: "branch", id, result, done: ++done, elapsedMs: now() - t0 });
    if (now() - rested > 50) { // let stop, replay and the garbage collector in
      await new Promise((r) => setTimeout(r));
      rested = now();
      if (active !== id) { post({ t: "done", id, done, elapsedMs: now() - t0, stopped: true }); return; }
    }
  }
  post({ t: "done", id, done, elapsedMs: now() - t0, stopped: false });
}

async function replay(id: number, scenario: Scenario, fault: Fault) {
  const guest = await loading;
  const p = prepareOnce(guest, scenario);
  const op = p.baseline.ops[fault.opIndex];
  if (!op) throw new Error(`This workload has ${p.baseline.ops.length} storage operations; there is no #${fault.opIndex}.`);
  if (!faultApplies(fault.kind, op)) throw new Error(`That fault cannot happen to operation #${fault.opIndex} (${op.syscall}).`);
  post({ t: "replayed", id, baseline: p.baseline, result: runBranch(guest, p, scenario, fault) });
}

self.onmessage = async ({ data: m }: MessageEvent<ToWorker>) => {
  if (m.t === "stop") { active = 0; return; }
  try {
    if (m.t === "sweep") await sweep(m.id, m.scenario);
    else await replay(m.id, m.scenario, m.fault);
  } catch (e) {
    post({ t: "error", id: m.id, message: e instanceof Error ? e.message : String(e) });
  }
};
