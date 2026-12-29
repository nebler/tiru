// Node adapter for host/core.ts: real files through node:fs, CPU clocks from process.cpuUsage, buffered stdout.
//
// CLI: node host/node.ts <prog.wasm> <prog.json> <prog.elf> [guest args...]
//      node host/node.ts --root <sysroot> <guest path> [guest args...]
//           a dynamically linked guest from an unpacked root file system (e.g. Alpine): /lib, /usr and /etc are
//           mounted from <sysroot>; every ELF file is translated once on first use into the module cache
//           (TIRU_CACHE, default out/modcache, keyed by sha256; TIRU_BIN names the tiru binary)
// env: TIRU_TIME=1        print compile/run times and CPU to stderr (JSON)
//      TIRU_REPEAT=n      run the guest n times on fresh instances of one compiled module (steady-state timing)
//      TIRU_STDIN=file    feed fd 0 from a file (re-opened each run); otherwise fd 0 is the process's stdin
//      TIRU_TTY=1         stdio answers as a terminal (line-buffered libc stdio)
//      TIRU_CPUCLOCK=1    CLOCK_MONOTONIC reports process CPU time;  TIRU_WALL=1  CPU clocks report wall time
//      TIRU_ENV=a=b,c=d   extra environment;  TIRU_ARGV0=name  guest argv[0]
//      TIRU_RM=a,b        delete these files before each run
//      TIRU_TRACE=1 syscall counts, TIRU_STRACE=1 every syscall, TIRU_FNTRACE=n dump n last function entries on a trap
//      (module built with --fntrace), TIRU_COVOUT=file coverage probe hits (module built with TIRU_COV)
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { LinuxHost, type GuestModule, type HostOptions, type FsLike, type Stdin } from "./core.ts";

const repo = path.resolve(import.meta.dirname, "..");

/**
 * Translated modules of the ELF files PIC guests load, keyed by the file's sha256: <dir>/<sha>.wasm and .json.
 * A miss runs tiru on the file. Compiled modules are kept in memory for the life of the cache object.
 */
export class ModuleCache {
  private mem = new Map<string, GuestModule>();
  private byPath = new Map<string, string>();
  translated: { path: string; ms: number; stats: Record<string, number> }[] = [];
  dir: string; tiru: string; private stamp = "";
  constructor(dir = process.env.TIRU_CACHE ?? path.join(repo, "out", "modcache"), tiru = process.env.TIRU_BIN ?? path.join(repo, "target", "release", "tiru")) { this.dir = dir; this.tiru = tiru; }
  /** cache file names for an ELF file */
  entry(elf: Uint8Array, fsPath: string): { h: string; wasm: string; json: string } {
    const key = `${fsPath}:${elf.length}`;
    const h = this.byPath.get(key) ?? crypto.createHash("sha256").update(elf).digest("hex"); this.byPath.set(key, h);
    // translations depend on the translator: the cache key includes the tiru binary's size and mtime
    if (!this.stamp) { try { const st = fs.statSync(this.tiru); this.stamp = `${st.size.toString(36)}${Math.floor(st.mtimeMs).toString(36)}`; } catch { this.stamp = "none"; } }
    return { h, wasm: path.join(this.dir, `${h}-${this.stamp}.wasm`), json: path.join(this.dir, `${h}-${this.stamp}.json`) };
  }
  /** delete entries made by other tiru builds */
  prune(): number {
    if (!fs.existsSync(this.dir)) return 0;
    this.entry(new Uint8Array(0), "");
    let n = 0; for (const f of fs.readdirSync(this.dir)) if (/^[0-9a-f]{64}-/.test(f) && !f.startsWith(`${f.slice(0, 64)}-${this.stamp}.`)) { fs.rmSync(path.join(this.dir, f), { force: true }); n++; }
    return n;
  }
  /** tiru's command line for a cache miss (writes to a unique temporary file, then renames: safe across processes) */
  command(src: string, e: { wasm: string; json: string }): { argv: string[]; finish: (stdout: Buffer | string) => Record<string, number> } {
    const tmp = `${e.wasm}.${process.pid}.${Math.random().toString(36).slice(2)}`;
    fs.mkdirSync(this.dir, { recursive: true });
    return { argv: [src, "-o", tmp], finish: (out) => { fs.writeFileSync(e.json, out); fs.renameSync(tmp, e.wasm); return JSON.parse(out.toString()); } };
  }
  load = (elf: Uint8Array, fsPath: string): GuestModule => {
    const e = this.entry(elf, fsPath);
    const hit = this.mem.get(e.h); if (hit) return hit;
    if (!fs.existsSync(e.wasm) || !fs.existsSync(e.json)) {
      let src = fsPath;
      if (!fs.existsSync(src)) { fs.mkdirSync(this.dir, { recursive: true }); src = path.join(this.dir, `${e.h}.elf`); fs.writeFileSync(src, elf); }
      const t0 = performance.now(); const c = this.command(src, e);
      const r = spawnSync(this.tiru, c.argv, { maxBuffer: 1 << 26 });
      if (r.status !== 0) throw new Error(`tiru failed on ${fsPath}: ${r.stderr}`);
      this.translated.push({ path: fsPath, ms: performance.now() - t0, stats: c.finish(r.stdout) });
    }
    const gm = { mod: new WebAssembly.Module(fs.readFileSync(e.wasm)), meta: JSON.parse(fs.readFileSync(e.json, "utf8")) };
    this.mem.set(e.h, gm); return gm;
  };
}
/** mount table for an unpacked root file system */
export const sysrootMounts = (root: string): Record<string, string> => Object.fromEntries(["/lib", "/usr", "/etc"].map((d) => [d, path.join(path.resolve(root), d.slice(1))]));
/** a program from a root file system (guest path such as /usr/bin/jq), its module from the cache */
export function rootProgram(root: string, guestPath: string, cache: ModuleCache): Program {
  const p = sysrootMounts(root)["/" + guestPath.split("/")[1]] ? path.join(path.resolve(root), guestPath) : guestPath;
  const elf = fs.readFileSync(p); const gm = cache.load(elf, p);
  return { mod: gm.mod, meta: gm.meta, elf, mounts: sysrootMounts(root), loadModule: cache.load };
}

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

export interface Program { mod: WebAssembly.Module; meta: HostOptions["meta"]; elf: Uint8Array; mounts?: Record<string, string>; loadModule?: HostOptions["loadModule"] }
export function loadProgram(wasmPath: string, metaPath: string, elfPath: string): Program {
  return { mod: new WebAssembly.Module(fs.readFileSync(wasmPath)), meta: JSON.parse(fs.readFileSync(metaPath, "utf8")), elf: fs.readFileSync(elfPath) };
}

/** run one guest process to exit in this Node process; stdout/stderr are collected unless callbacks are given */
export function runNode(p: Program, o: NodeRunOptions): { code: number; stdout: Buffer; stderr: Buffer; host: LinuxHost } {
  const { host, out, err } = prepareNode(p, o);
  if (p.meta.pic) host.bootDynamic(p);
  else host.boot(new WebAssembly.Instance(p.mod, host.imports()));
  const code = host.run();
  return { code, stdout: Buffer.concat(out), stderr: Buffer.concat(err), host };
}

function prepareNode(p: Program, o: NodeRunOptions) {
  const out: Uint8Array[] = [], err: Uint8Array[] = [];
  const host = new LinuxHost({
    elf: p.elf, meta: p.meta, argv: o.argv, env: o.env, fs: nodeFs, cwd: path.resolve(o.cwd ?? "."),
    stdout: o.stdout ?? ((b) => out.push(b)), stderr: o.stderr ?? ((b) => err.push(b)),
    stdin: o.stdin ?? { bytes: new Uint8Array(0) }, tty: o.tty,
    cpuNs: o.wallCpu ? undefined : cpuNs, cpuMonotonic: o.cpuMonotonic, sleep, mounts: p.mounts, loadModule: p.loadModule, ...o.extra,
  });
  return { host, out, err };
}

async function main() {
  const argv = process.argv.slice(2);
  const rootMode = argv[0] === "--root";
  const [wasmPath, metaPath, elfPath, ...gargs0] = rootMode ? ["", "", argv[2], ...argv.slice(3)] : argv;
  const gargs = gargs0;
  if (!elfPath) { console.error("usage: node host/node.ts <prog.wasm> <prog.json> <prog.elf> [guest args...]\n       node host/node.ts --root <sysroot> <guest path> [guest args...]"); process.exit(2); }
  const env = process.env;
  const t0 = performance.now(); const cpu0 = process.cpuUsage();
  const cache = new ModuleCache();
  const prog = rootMode ? rootProgram(argv[1], elfPath, cache) : loadProgram(wasmPath, metaPath, elfPath);
  if (!rootMode && prog.meta.pic) { prog.loadModule = cache.load; if (env.TIRU_ROOT) prog.mounts = sysrootMounts(env.TIRU_ROOT); }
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
    const options: NodeRunOptions = {
      argv: [env.TIRU_ARGV0 ?? elfPath, ...gargs],
      env: ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C", ...(env.TIRU_ENV ? env.TIRU_ENV.split(",") : [])],
      stdin: env.TIRU_STDIN ? { path: path.resolve(env.TIRU_STDIN) } : stdinReader,
      tty: !!env.TIRU_TTY, cpuMonotonic: !!env.TIRU_CPUCLOCK, wallCpu: !!env.TIRU_WALL, stdout, stderr,
      extra: {
        trace: !!env.TIRU_TRACE, strace: env.TIRU_STRACE ? (l) => stderr(Buffer.from(l + "\n")) : undefined, fntrace: Number(env.TIRU_FNTRACE ?? 0), regsOnTrap: !!env.TIRU_REGS,
        onCoverage: (a) => covHits.set(a, (covHits.get(a) ?? 0) + 1),
      },
    };
    const host = prog.meta.cooperative && !prog.meta.pic ? prepareNode(prog, options).host : undefined;
    const r = host ? { host, code: await host.runCooperative(prog.mod) } : runNode(prog, options);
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
