// Node adapter for host/core.ts: real files through node:fs, CPU clocks from process.cpuUsage, buffered stdout.
//
// CLI: node host/node.ts <prog.wasm> <prog.json> <prog.elf> [guest args...]
// env: TIRU_TIME=1        print compile/run times and CPU to stderr (JSON)
//      TIRU_REPEAT=n      run the guest n times on fresh instances of one compiled module (steady-state timing)
//      TIRU_STDIN=file    feed fd 0 from a file (re-opened each run); otherwise fd 0 is the process's stdin
//      TIRU_TTY=1         stdio answers as a terminal (line-buffered libc stdio)
//      TIRU_CPUCLOCK=1    CLOCK_MONOTONIC reports process CPU time;  TIRU_WALL=1  CPU clocks report wall time
//      TIRU_ENV=a=b,c=d   extra environment;  TIRU_ARGV0=name  guest argv[0]
//      TIRU_RM=a,b        delete these files before each run
//      TIRU_TRACE=1 syscall counts, TIRU_STRACE=1 every syscall, TIRU_FNTRACE=n dump n last function entries on a trap
//      (module built with --fntrace), TIRU_COVOUT=file coverage probe hits (module built with TIRU_COV)
import fs from "node:fs";
import path from "node:path";
import { LinuxHost, type HostOptions, type FsLike, type Stdin } from "./core.ts";

export const nodeFs = fs as unknown as FsLike;
export const cpuNs = () => { const c = process.cpuUsage(); return BigInt(c.user + c.system) * 1000n; };
const sleepCell = new Int32Array(new SharedArrayBuffer(4));
export const sleep = (ms: number) => { Atomics.wait(sleepCell, 0, 0, ms); };

export interface NodeRunOptions {
  argv: string[];
  cwd?: string;
  env?: string[];
  stdin?: Stdin;
  tty?: boolean;
  cpuMonotonic?: boolean;
  wallCpu?: boolean;
  stdout?: (b: Uint8Array) => void;
  stderr?: (b: Uint8Array) => void;
  extra?: Partial<HostOptions>;
}

export interface Program { mod: WebAssembly.Module; meta: HostOptions["meta"]; elf: Uint8Array }
export function loadProgram(wasmPath: string, metaPath: string, elfPath: string): Program {
  return { mod: new WebAssembly.Module(fs.readFileSync(wasmPath)), meta: JSON.parse(fs.readFileSync(metaPath, "utf8")), elf: fs.readFileSync(elfPath) };
}

/** run one guest process to exit in this Node process; stdout/stderr are collected unless callbacks are given */
export function runNode(p: Program, o: NodeRunOptions): { code: number; stdout: Buffer; stderr: Buffer; host: LinuxHost } {
  const out: Uint8Array[] = [], err: Uint8Array[] = [];
  const host = new LinuxHost({
    elf: p.elf, meta: p.meta, argv: o.argv, env: o.env, fs: nodeFs, cwd: path.resolve(o.cwd ?? "."),
    stdout: o.stdout ?? ((b) => out.push(b)), stderr: o.stderr ?? ((b) => err.push(b)),
    stdin: o.stdin ?? { bytes: new Uint8Array(0) }, tty: o.tty,
    cpuNs: o.wallCpu ? undefined : cpuNs, cpuMonotonic: o.cpuMonotonic, sleep, ...o.extra,
  });
  const inst = new WebAssembly.Instance(p.mod, host.imports());
  host.boot(inst);
  const code = host.run();
  return { code, stdout: Buffer.concat(out), stderr: Buffer.concat(err), host };
}

function main() {
  const [wasmPath, metaPath, elfPath, ...gargs] = process.argv.slice(2);
  if (!elfPath) { console.error("usage: node host/node.ts <prog.wasm> <prog.json> <prog.elf> [guest args...]"); process.exit(2); }
  const env = process.env;
  const t0 = performance.now(); const cpu0 = process.cpuUsage();
  const prog = loadProgram(wasmPath, metaPath, elfPath);
  const t1 = performance.now();
  // stdout is buffered (cheap for big outputs; flushed before stderr writes and at exit)
  const ob: Uint8Array[] = []; let olen = 0;
  const flush = () => { if (!olen) return; const b = Buffer.concat(ob); ob.length = 0; olen = 0; let o = 0; while (o < b.length) { try { o += fs.writeSync(1, b, o); } catch (e) { if ((e as { code?: string }).code !== "EAGAIN") throw e; } } };
  const stdout = (b: Uint8Array) => { ob.push(b); olen += b.length; if (olen > 1 << 20) flush(); };
  const stderr = (b: Uint8Array) => { flush(); fs.writeSync(2, b); };
  const stdinReader = { read: (max: number) => { const b = Buffer.alloc(max); for (;;) { try { return b.subarray(0, fs.readSync(0, b, 0, max, null)); } catch (e) { const c = (e as { code?: string }).code; if (c === "EOF") return b.subarray(0, 0); if (c !== "EAGAIN") throw e; } } } };
  const covHits = new Map<number, number>();
  const reps = Number(env.TIRU_REPEAT ?? 1);
  let code = 0;
  for (let k = 0; k < reps; k++) {
    for (const p of (env.TIRU_RM ?? "").split(",").filter(Boolean)) fs.rmSync(p, { force: true });
    const t2 = performance.now(); const c2 = process.cpuUsage();
    const r = runNode(prog, {
      argv: [env.TIRU_ARGV0 ?? elfPath, ...gargs],
      env: ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C", ...(env.TIRU_ENV ? env.TIRU_ENV.split(",") : [])],
      stdin: env.TIRU_STDIN ? { path: path.resolve(env.TIRU_STDIN) } : stdinReader,
      tty: !!env.TIRU_TTY, cpuMonotonic: !!env.TIRU_CPUCLOCK, wallCpu: !!env.TIRU_WALL, stdout, stderr,
      extra: {
        trace: !!env.TIRU_TRACE, strace: env.TIRU_STRACE ? (l) => stderr(Buffer.from(l + "\n")) : undefined, fntrace: Number(env.TIRU_FNTRACE ?? 0),
        onCoverage: (a) => covHits.set(a, (covHits.get(a) ?? 0) + 1),
      },
    });
    code = r.code;
    flush();
    if (env.TIRU_TIME) {
      const c = process.cpuUsage(c2), all = process.cpuUsage(cpu0);
      console.error(JSON.stringify({ run: k, compileMs: +(t1 - t0).toFixed(1), runMs: +(performance.now() - t2).toFixed(1), runCpuMs: +((c.user + c.system) / 1000).toFixed(1), totalCpuMs: +((all.user + all.system) / 1000).toFixed(1), exit: code, guestCalls: r.host.guestCalls() }));
    }
    if (env.TIRU_TRACE) console.error("[tiru] syscalls", JSON.stringify([...r.host.sysCount].sort((a, b) => b[1] - a[1])));
  }
  if (env.TIRU_COVOUT) fs.appendFileSync(env.TIRU_COVOUT, [...covHits].map(([a, n]) => `${a.toString(16)} ${n}\n`).join(""));
  process.exitCode = code;
}

if (import.meta.main) main();
