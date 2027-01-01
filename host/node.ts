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
import { LinuxHost, resolveConfinedPath, type GuestModule, type HostOptions, type FsLike, type Stdin } from "./core.ts";

const repo = path.resolve(import.meta.dirname, "..");

/** Translator-affecting environment variables included in the cache key and forwarded explicitly. */
const TRANSLATOR_ENV_KEYS = ["TIRU_COV", "TIRU_NO_FDE", "TIRU_NO_NORET", "TIRU_LD2_SCALAR"] as const;

/**
 * Translated modules of the ELF files PIC guests load, keyed by the file's sha256, translator build stamp,
 * and translator-affecting environment variables: <dir>/<sha>-<stamp>[-<env>].wasm and .json.
 * A miss runs tiru on the exact hashed bytes via a temporary file. Compiled modules are kept in memory for
 * the life of the cache object.
 */
export class ModuleCache {
  private mem = new Map<string, GuestModule>();
  translated: { path: string; ms: number; stats: Record<string, number> }[] = [];
  dir: string; tiru: string; private stamp = "";
  private readonly envSource: Record<string, string | undefined>;
  constructor(
    dir = process.env.TIRU_CACHE ?? path.join(repo, "out", "modcache"),
    tiru = process.env.TIRU_BIN ?? path.join(repo, "target", "release", "tiru"),
    envSource: Record<string, string | undefined> = process.env,
  ) {
    this.dir = dir;
    this.tiru = tiru;
    this.envSource = envSource;
  }
  /** explicit scrubbed environment for spawning `tiru` and a stable tag for cache keys, which covers `flags` too */
  translatorEnv(flags: readonly string[] = []): { env: NodeJS.ProcessEnv; tag: string } {
    const env: NodeJS.ProcessEnv = {};
    for (const k of ["PATH", "HOME", "TMPDIR", "USER", "LANG", "LC_ALL"]) {
      if (this.envSource[k] !== undefined) env[k] = this.envSource[k];
    }
    const pairs: string[] = [...flags];
    for (const k of TRANSLATOR_ENV_KEYS) {
      const v = this.envSource[k];
      if (v !== undefined && v !== "") {
        env[k] = v;
        // TIRU_COV names a file of addresses/probes; hash its contents so editing the file invalidates the key (I10).
        if (k === "TIRU_COV") {
          try {
            if (fs.statSync(v).isFile()) {
              const contentHash = crypto.createHash("sha256").update(fs.readFileSync(v)).digest("hex");
              pairs.push(`TIRU_COV_CONTENT=${contentHash}`);
              continue;
            }
          } catch { /* fall back to literal value if not a readable file */ }
        }
        pairs.push(`${k}=${v}`);
      }
    }
    const tag = pairs.length ? "-" + crypto.createHash("sha256").update(pairs.join("\0")).digest("hex").slice(0, 12) : "";
    return { env, tag };
  }
  /** cache file names for an ELF file translated with extra tiru `flags` (always hashes `elf` directly; never relies on stale path:length memos) */
  entry(elf: Uint8Array, _fsPath: string, flags: readonly string[] = []): { h: string; wasm: string; json: string } {
    const h = crypto.createHash("sha256").update(elf).digest("hex");
    // translations depend on the translator binary and translator-affecting env vars
    if (!this.stamp) {
      try { const st = fs.statSync(this.tiru); this.stamp = `${st.size.toString(36)}${Math.floor(st.mtimeMs).toString(36)}`; }
      catch { this.stamp = "none"; }
    }
    const { tag } = this.translatorEnv(flags);
    const base = `${h}-${this.stamp}${tag}`;
    return { h, wasm: path.join(this.dir, `${base}.wasm`), json: path.join(this.dir, `${base}.json`) };
  }
  /** delete completed entries made by other tiru builds (ignores in-flight `.tmp` files) */
  prune(): number {
    if (!fs.existsSync(this.dir)) return 0;
    this.entry(new Uint8Array(0), "");
    let n = 0;
    for (const f of fs.readdirSync(this.dir)) {
      const m = /^([0-9a-f]{64})-([^.-]+)(?:-[0-9a-f]+)?\.(wasm|json)$/.exec(f);
      if (m && m[2] !== this.stamp) {
        fs.rmSync(path.join(this.dir, f), { force: true });
        n++;
      }
    }
    return n;
  }
  /** tiru's command line for a cache miss (writes both .wasm and .json to temp files, then atomically renames) */
  command(src: string, e: { wasm: string; json: string }): { argv: string[]; finish: (stdout: Buffer | string) => Record<string, number>; cleanup: () => void } {
    const uniq = `${process.pid}.${Math.random().toString(36).slice(2)}`;
    const tmpWasm = `${e.wasm}.${uniq}.tmp`;
    const tmpJson = `${e.json}.${uniq}.tmp`;
    const cleanup = () => {
      fs.rmSync(tmpWasm, { force: true });
      fs.rmSync(tmpJson, { force: true });
    };
    fs.mkdirSync(this.dir, { recursive: true });
    return {
      argv: [src, "-o", tmpWasm],
      cleanup,
      finish: (out) => {
        try {
          const parsed = JSON.parse(out.toString());
          fs.writeFileSync(tmpJson, out);
          fs.renameSync(tmpWasm, e.wasm);
          fs.renameSync(tmpJson, e.json);
          return parsed;
        } catch (err) {
          cleanup();
          throw err;
        }
      },
    };
  }
  load = (elf: Uint8Array, fsPath: string): GuestModule => {
    const e = this.entry(elf, fsPath);
    const hit = this.mem.get(e.wasm); if (hit) return hit;
    if (!fs.existsSync(e.wasm) || !fs.existsSync(e.json)) {
      fs.mkdirSync(this.dir, { recursive: true });
      // Always translate from a temp copy of the exact hashed bytes: avoids TOCTOU races and
      // never passes synthetic names (like "fd3") or unverified relative paths to fs.existsSync.
      const src = path.join(this.dir, `${e.h}.${process.pid}.${Math.random().toString(36).slice(2)}.elf.tmp`);
      fs.writeFileSync(src, elf);
      const c = this.command(src, e);
      try {
        const t0 = performance.now();
        const { env } = this.translatorEnv();
        const r = spawnSync(this.tiru, c.argv, { maxBuffer: 1 << 26, env });
        if (r.error) throw r.error;
        if (r.status !== 0) throw new Error(`tiru failed on ${fsPath || "<anonymous>"}: ${r.stderr}`);
        this.translated.push({ path: fsPath, ms: performance.now() - t0, stats: c.finish(r.stdout) });
      } catch (err) {
        c.cleanup();
        throw err;
      } finally {
        fs.rmSync(src, { force: true });
      }
    }
    const gm = { mod: new WebAssembly.Module(fs.readFileSync(e.wasm)), meta: JSON.parse(fs.readFileSync(e.json, "utf8")) };
    this.mem.set(e.wasm, gm); return gm;
  };
}
/** mount table for an unpacked root file system */
export const sysrootMounts = (root: string): Record<string, string> => Object.fromEntries(["/lib", "/usr", "/etc"].map((d) => [d, path.join(path.resolve(root), d.slice(1))]));
/** a program from a root file system (guest path such as /usr/bin/jq), its module from the cache */
export function rootProgram(root: string, guestPath: string, cache: ModuleCache): Program {
  const absRoot = path.resolve(root);
  let p: string;
  let exePath: string;
  if (guestPath.startsWith("/")) {
    // Resolve through the confined walker so symlinks inside root cannot escape to host (I2).
    const r = resolveConfinedPath(nodeFs, absRoot, guestPath, true);
    p = r.hostPath;
    exePath = r.guestPath;
  } else {
    const r = resolveConfinedPath(nodeFs, absRoot, "/" + guestPath, true);
    if (fs.existsSync(r.hostPath)) {
      p = r.hostPath;
      exePath = r.guestPath;
    } else {
      p = guestPath;
      exePath = path.resolve(guestPath);
    }
  }
  const elf = fs.readFileSync(p); const gm = cache.load(elf, p);
  return { mod: gm.mod, meta: gm.meta, elf, exePath, root: absRoot, mounts: sysrootMounts(absRoot), loadModule: cache.load };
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

export interface Program { mod: WebAssembly.Module; meta: HostOptions["meta"]; elf: Uint8Array; exePath?: string; root?: string; mounts?: Record<string, string>; loadModule?: HostOptions["loadModule"] }
export function loadProgram(wasmPath: string, metaPath: string, elfPath: string): Program {
  return { mod: new WebAssembly.Module(fs.readFileSync(wasmPath)), meta: JSON.parse(fs.readFileSync(metaPath, "utf8")), elf: fs.readFileSync(elfPath), exePath: path.resolve(elfPath) };
}

/** run one guest process to exit in this Node process; stdout/stderr are collected unless callbacks are given */
export function runNode(p: Program, o: NodeRunOptions): { code: number; stdout: Buffer; stderr: Buffer; host: LinuxHost } {
  const { host, out, err } = prepareNode(p, o);
  if (p.meta.pic) host.bootDynamic(p);
  else host.boot(new WebAssembly.Instance(p.mod, host.imports()));
  const code = host.run();
  return { code, stdout: Buffer.concat(out), stderr: Buffer.concat(err), host };
}

/** like runNode, for a static program translated with `--cooperative` (threads are suspended with JSPI) */
export async function runNodeCooperative(p: Program, o: NodeRunOptions): Promise<ReturnType<typeof runNode>> {
  const { host, out, err } = prepareNode(p, o);
  const code = await host.runCooperative(p.mod);
  return { code, stdout: Buffer.concat(out), stderr: Buffer.concat(err), host };
}

function prepareNode(p: Program, o: NodeRunOptions) {
  const out: Uint8Array[] = [], err: Uint8Array[] = [];
  const unrestricted = o.extra?.unrestricted ?? process.env.TIRU_UNRESTRICTED === "1";
  const deterministicRng = o.extra?.deterministicRng ?? process.env.TIRU_DETERMINISTIC_RNG === "1";
  const lazy = o.extra?.lazy ?? (process.env.TIRU_LAZY !== "0");
  const resolvedRoot = p.root ? path.resolve(p.root) : undefined;
  let cwd: string;
  let allowedDirs = o.extra?.allowedDirs;
  if (resolvedRoot && !unrestricted) {
    if (o.cwd !== undefined && o.cwd !== "/") {
      const absCwd = path.resolve(o.cwd);
      const isInsideRoot = absCwd === resolvedRoot || absCwd.startsWith(resolvedRoot + path.sep);
      if (isInsideRoot) {
        const rel = path.relative(resolvedRoot, absCwd).replace(/\\/g, "/");
        cwd = rel ? "/" + rel : "/";
      } else if (absCwd !== "/" && path.parse(absCwd).root !== absCwd) {
        // Grant only this specific non-root directory; NEVER grant host "/" (fixes C1).
        cwd = absCwd;
        allowedDirs = [...(allowedDirs ?? []), absCwd];
      } else {
        cwd = "/";
      }
    } else {
      cwd = "/";
    }
  } else {
    cwd = path.resolve(o.cwd ?? ".");
  }
  const host = new LinuxHost({
    ...o.extra,
    elf: p.elf, meta: p.meta, argv: o.argv, env: o.env, fs: o.extra?.fs ?? nodeFs, cwd,
    exePath: o.extra?.exePath ?? p.exePath,
    stdout: o.stdout ?? ((b) => out.push(b)), stderr: o.stderr ?? ((b) => err.push(b)),
    stdin: o.stdin ?? { bytes: new Uint8Array(0) }, tty: o.tty,
    cpuNs: o.extra?.cpuNs ?? (o.wallCpu || o.extra?.clockStartNs !== undefined ? undefined : cpuNs), cpuMonotonic: o.cpuMonotonic, sleep: o.extra?.sleep ?? sleep,
    root: resolvedRoot, unrestricted, allowedDirs, deterministicRng,
    mounts: p.mounts, loadModule: p.loadModule, lazy,
  });
  return { host, out, err };
}

async function main() {
  const argv = process.argv.slice(2);
  let unrestrictedCli = false;
  if (argv[0] === "--unrestricted") { unrestrictedCli = true; argv.shift(); }
  const rootMode = argv[0] === "--root";
  const [wasmPath, metaPath, elfPath, ...gargs0] = rootMode ? ["", "", argv[2], ...argv.slice(3)] : argv;
  const gargs = gargs0;
  if (!elfPath) { console.error("usage: node host/node.ts <prog.wasm> <prog.json> <prog.elf> [guest args...]\n       node host/node.ts [--unrestricted] --root <sysroot> <guest path> [guest args...]"); process.exit(2); }
  const env = process.env;
  const t0 = performance.now(); const cpu0 = process.cpuUsage();
  const cache = new ModuleCache();
  const prog = rootMode ? rootProgram(argv[1], elfPath, cache) : loadProgram(wasmPath, metaPath, elfPath);
  if (!rootMode && prog.meta.pic) {
    prog.loadModule = cache.load;
    if (env.TIRU_ROOT) { prog.root = path.resolve(env.TIRU_ROOT); prog.mounts = sysrootMounts(env.TIRU_ROOT); }
  }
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
      cwd: process.cwd(),
      env: ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C", ...(env.TIRU_ENV ? env.TIRU_ENV.split(",") : [])],
      stdin: env.TIRU_STDIN ? { path: path.resolve(env.TIRU_STDIN) } : stdinReader,
      tty: !!env.TIRU_TTY, cpuMonotonic: !!env.TIRU_CPUCLOCK, wallCpu: !!env.TIRU_WALL, stdout, stderr,
      extra: {
        unrestricted: unrestrictedCli || env.TIRU_UNRESTRICTED === "1",
        deterministicRng: env.TIRU_DETERMINISTIC_RNG === "1",
        trace: !!env.TIRU_TRACE, strace: env.TIRU_STRACE ? (l) => stderr(Buffer.from(l + "\n")) : undefined, fntrace: Number(env.TIRU_FNTRACE ?? 0), regsOnTrap: !!env.TIRU_REGS,
        onCoverage: (a) => covHits.set(a, (covHits.get(a) ?? 0) + 1),
      },
    };
    const r = prog.meta.cooperative && !prog.meta.pic ? await runNodeCooperative(prog, options) : runNode(prog, options);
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
