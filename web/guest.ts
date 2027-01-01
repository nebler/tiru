// Page-side API for running translated programs. Modules are fetched and compiled lazily, per program.
//
// Batch runs (stdin is bytes) always go to a Web Worker. Interactive sessions (a REPL blocking in read(0)) use
//   "worker": the guest runs in a Worker and read(0) parks it with Atomics.wait (needs a cross-origin isolated page:
//             COOP same-origin + COEP require-corp; the dev server and _headers set them), or
//   "jspi":   the guest runs on the main thread; env.sys is a WebAssembly.Suspending import, so read(0) returns a
//             Promise and the whole Wasm stack suspends (no headers needed; the tab is busy while the guest computes).
import { LinuxHost, type GuestModule } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";
import { compileWasm, fetchOk } from "./net.ts";
import type { DynamicBundle, LoadedLibInfo, RunMsg } from "./guest-worker.ts";

export type StdinMode = "worker" | "jspi";

function resolveStdinMode(): StdinMode {
  const raw = new URLSearchParams(location.search).get("stdin");
  if (raw === "jspi") return "jspi";
  if (raw === "worker") return globalThis.crossOriginIsolated ? "worker" : "jspi";
  return globalThis.crossOriginIsolated ? "worker" : "jspi";
}
export const stdinMode: StdinMode = resolveStdinMode();
export const dataBase = (prog: string) => new URL(`data/${prog}/`, document.baseURI).href;

export interface RunResult { code: number; ms: number; files: Record<string, Uint8Array>; loadedLibs?: LoadedLibInfo[]; lazy?: { mapped: number; materialized: number; deferred: number; crtNoopsSkipped: number; materializedLibs: string[]; deferredLibs: string[] } }
export interface LoadInfo { fetchMs: number; compileMs: number; wasmBytes: number; dynamic?: boolean; libs?: string[] }
export type RunOpts = Omit<RunMsg, "t" | "id" | "sab" | "stdin"> & { stdin?: Uint8Array | string };
export interface GuestOpts { dynamic?: boolean; inTabTranslate?: boolean }

interface PendingHandler {
  onMsg: (m: any) => void;
  reject: (err: Error) => void;
}

/** one Worker running one program; runs are queued */
export class Guest {
  readonly prog: string;
  readonly opts: GuestOpts;
  private w: Worker | null = null;
  private loaded: Promise<LoadInfo> | null = null;
  private rejectLoad: ((err: Error) => void) | null = null;
  private seq = 0;
  private handlers = new Map<number, PendingHandler>();
  constructor(prog: string, opts: GuestOpts = {}) { this.prog = prog; this.opts = opts; }
  private failAll(err: Error) {
    const rej = this.rejectLoad;
    this.rejectLoad = null;
    rej?.(err);
    const hs = [...this.handlers.values()];
    this.handlers.clear();
    for (const h of hs) h.reject(err);
  }
  load(): Promise<LoadInfo> {
    if (this.loaded) return this.loaded;
    const w = new Worker(new URL("./guest-worker.ts", import.meta.url), { type: "module" });
    this.w = w;
    let settled = false;
    this.loaded = new Promise<LoadInfo>((res, rej) => {
      const rejectOnce = (err: Error) => {
        if (!settled) { settled = true; this.rejectLoad = null; rej(err); }
      };
      this.rejectLoad = rejectOnce;
      const fail = (err: Error) => {
        rejectOnce(err);
        if (this.w === w) {
          w.terminate();
          this.w = null;
          this.loaded = null;
        }
        this.failAll(err);
      };
      w.onmessage = (ev) => {
        const m = ev.data;
        if (m.t === "loaded") { settled = true; this.rejectLoad = null; res(m); }
        else if (m.t === "error") {
          const err = new Error(m.msg);
          if (m.id !== undefined && this.handlers.has(m.id)) {
            const h = this.handlers.get(m.id)!;
            this.handlers.delete(m.id);
            h.reject(err);
          } else {
            fail(err);
          }
        } else {
          this.handlers.get(m.id)?.onMsg(m);
        }
      };
      w.onerror = (e) => fail(new Error(e.message || "worker error"));
    });
    w.postMessage({ t: "load", base: dataBase(this.prog), dynamic: this.opts.dynamic, inTabTranslate: this.opts.inTabTranslate });
    return this.loaded;
  }
  /** run one guest process to exit; output arrives through onOut as it is produced */
  async run(
    o: RunOpts,
    onOut?: (fd: number, b: Uint8Array) => void,
    sab?: SharedArrayBuffer,
    onState?: (waiting: boolean) => void,
    onAck?: () => void,
    onLib?: (lib: LoadedLibInfo) => void,
  ): Promise<RunResult> {
    await this.load();
    if (!this.w) throw new Error("guest worker is not running");
    const id = ++this.seq;
    return new Promise((res, rej) => {
      this.handlers.set(id, {
        onMsg: (m) => {
          if (m.t === "out") onOut?.(m.fd, m.b);
          else if (m.t === "lib") onLib?.(m.lib);
          else if (m.t === "ack") onAck?.();
          else if (m.t === "wait") onState?.(true);
          else if (m.t === "running") onState?.(false);
          else if (m.t === "exit") { this.handlers.delete(id); res({ code: m.code, ms: m.ms, files: m.files, loadedLibs: m.loadedLibs, lazy: m.lazy }); }
        },
        reject: rej,
      });
      const stdin = typeof o.stdin === "string" ? new TextEncoder().encode(o.stdin) : o.stdin;
      this.w!.postMessage({ ...o, t: "run", id, stdin, sab });
    });
  }
  terminate() {
    this.w?.terminate();
    this.w = null;
    this.loaded = null;
    this.failAll(new Error("guest terminated"));
  }
}

export interface Session {
  /** a line without its newline, or null for end of input (Ctrl-D) */
  send(line: string | null): void;
  exited: Promise<number>;
  stop(): void;
}
export interface SessionOpts {
  winsize?: { rows: number; cols: number };
  argv: string[];
  cwd?: string;
  files?: Record<string, string | Uint8Array>;
  dynamic?: boolean;
  onOut: (b: Uint8Array) => void;
  onWait: (waiting: boolean) => void;
  onLoad?: (i: LoadInfo) => void;
  onLib?: (lib: LoadedLibInfo) => void;
}

interface MainBundle {
  mod: WebAssembly.Module;
  elf: Uint8Array;
  meta: any;
  info: LoadInfo;
  dynamic?: {
    bundle: DynamicBundle;
    elfs: Map<string, Uint8Array>;
    mods: Map<string, GuestModule>;
  };
}
const mainBundles = new Map<string, Promise<MainBundle>>();
function loadMainBundle(prog: string, dynamic = false): Promise<MainBundle> {
  const key = `${dynamic ? "dyn:" : ""}${prog}`;
  if (!mainBundles.has(key)) {
    const p = (async () => {
      const base = dataBase(prog);
      const t0 = performance.now();
      if (dynamic) {
        const bundleUrl = new URL("bundle.json", base).href;
        const bundle: DynamicBundle = await fetchOk(bundleUrl).then((r) => r.json());
        const elfs = new Map<string, Uint8Array>();
        const mods = new Map<string, GuestModule>();
        await Promise.all(Object.entries(bundle.files).map(async ([guestPath, spec]) => {
          const elfBuf = new Uint8Array(await fetchOk(new URL(spec.elf, bundleUrl).href).then((r) => r.arrayBuffer()));
          elfs.set(guestPath, elfBuf);
          if (spec.wasm && spec.meta) {
            const [compiled, j] = await Promise.all([
              compileWasm(new URL(spec.wasm, bundleUrl).href),
              fetchOk(new URL(spec.meta, bundleUrl).href).then((r) => r.json()),
            ]);
            mods.set(guestPath, { mod: compiled.mod, meta: j });
          }
        }));
        const exeMod = mods.get(bundle.exe);
        const exeElf = elfs.get(bundle.exe);
        if (!exeMod || !exeElf) throw new Error(`dynamic bundle missing executable ${bundle.exe}`);
        const elapsed = performance.now() - t0;
        const wasmBytes = bundle.page?.totalWasmBytes ?? Object.values(bundle.files).reduce((s, f) => s + (f.wasmBytes || 0), 0);
        return {
          mod: exeMod.mod,
          elf: exeElf,
          meta: exeMod.meta,
          info: { fetchMs: elapsed, compileMs: 0, wasmBytes, dynamic: true, libs: Object.keys(bundle.files) },
          dynamic: { bundle, elfs, mods },
        };
      }
      const [wasm, e, j] = await Promise.all([
        compileWasm(base + "prog.wasm"),
        fetchOk(base + "prog.elf").then((r) => r.arrayBuffer()),
        fetchOk(base + "meta.json").then((r) => r.json()),
      ]);
      const elapsed = performance.now() - t0;
      return {
        mod: wasm.mod,
        elf: new Uint8Array(e),
        meta: j,
        info: { fetchMs: elapsed, compileMs: 0, wasmBytes: j.wasm_bytes ?? wasm.bytes },
      };
    })().catch((err) => {
      mainBundles.delete(key);
      throw err;
    });
    mainBundles.set(key, p);
  }
  return mainBundles.get(key)!;
}

/** an interactive guest (REPL) in the chosen stdin mode */
export async function startSession(prog: string, o: SessionOpts, mode: StdinMode = stdinMode): Promise<Session> {
  if (mode === "worker") {
    if (!globalThis.crossOriginIsolated || typeof SharedArrayBuffer === "undefined") {
      throw new Error("Worker stdin mode requires a cross-origin isolated page (COOP/COEP headers)");
    }
    const g = new Guest(prog, { dynamic: o.dynamic });
    try {
      o.onLoad?.(await g.load());
    } catch (e) {
      g.terminate();
      throw e;
    }
    const sab = new SharedArrayBuffer(8 + 65536);
    const ctrl = new Int32Array(sab, 0, 2), data = new Uint8Array(sab, 8);
    const enc = new TextEncoder();
    const queue: (Uint8Array | null)[] = [];
    const pump = () => {
      if (!queue.length) return;
      if (Atomics.load(ctrl, 0) !== 0) return;
      const chunk = queue.shift()!;
      if (chunk === null) {
        Atomics.store(ctrl, 1, -1);
      } else {
        data.set(chunk);
        Atomics.store(ctrl, 1, chunk.length);
      }
      Atomics.store(ctrl, 0, 1);
      Atomics.notify(ctrl, 0);
    };
    const exited = g.run(
      { argv: o.argv, cwd: o.cwd, files: o.files, tty: true, winsize: o.winsize },
      (_fd, b) => o.onOut(b),
      sab,
      (waiting) => {
        if (waiting && queue.length) { pump(); return; }
        o.onWait(waiting);
      },
      pump,
      o.onLib,
    ).then((r) => r.code);
    return {
      send(line) {
        if (line === null) {
          queue.push(null);
        } else {
          const b = enc.encode(line + "\n");
          for (let off = 0; off < b.length; off += data.length) {
            queue.push(b.subarray(off, Math.min(off + data.length, b.length)));
          }
        }
        pump();
      },
      exited,
      stop: () => g.terminate(),
    };
  }
  // JSPI on the main thread
  const W = WebAssembly as any;
  if (!W.Suspending) {
    throw new Error("Interactive prompts require either cross-origin isolation (COOP/COEP) or WebAssembly JSPI");
  }
  const bundle = await loadMainBundle(prog, o.dynamic);
  o.onLoad?.(bundle.info);
  const fs = new MemFs();
  const enc = new TextEncoder();
  if (bundle.dynamic) {
    for (const [p, bytes] of bundle.dynamic.elfs) fs.writeFile(p, bytes);
    for (const [p, txt] of Object.entries(bundle.dynamic.bundle.textFiles ?? {})) fs.writeFile(p, enc.encode(txt));
    for (const [linkPath, target] of Object.entries(bundle.dynamic.bundle.symlinks ?? {})) fs.writeSymlink(target, linkPath);
  }
  const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  for (const [p, d] of Object.entries(o.files ?? {})) fs.writeFile(p, typeof d === "string" ? b64(d) : d);
  let resolveLine: ((b: Uint8Array) => void) | null = null;
  let pending = new Uint8Array(0);
  const lineQueue: Uint8Array[] = [];
  const take = (max: number) => { const r = pending.subarray(0, max); pending = pending.subarray(r.length); return r; };
  const loadModule = bundle.dynamic
    ? (_elf: Uint8Array, fsPath: string): GuestModule => {
        let canon = fsPath;
        try { canon = fs.realpath(fsPath); } catch { /* keep raw */ }
        const gm = bundle.dynamic!.mods.get(canon);
        if (!gm) throw new Error(`missing precompiled PIC module for ${canon}`);
        return gm;
      }
    : undefined;
  const host = new LinuxHost({
    elf: bundle.elf, meta: bundle.meta, argv: o.argv, fs, cwd: o.cwd ?? "/", exePath: bundle.dynamic?.bundle.exe, tty: true, winsize: o.winsize,
    stdout: (b) => o.onOut(b.slice()), stderr: (b) => o.onOut(b.slice()),
    stdin: { read: (max) => {
      if (pending.length) return take(max);
      if (lineQueue.length) { pending = lineQueue.shift()!; return take(max); }
      o.onWait(true);
      return new Promise<Uint8Array>((res) => { resolveLine = (b) => { pending = b; res(take(max)); }; });
    } },
    loadModule,
    lazy: false, // main-thread JSPI pre-compiles all modules async; avoid sync WebAssembly.Module on main thread
    onLoadLib: o.onLib ? (lib) => o.onLib!({ path: lib.path, base: lib.base, lo: lib.lo, hi: lib.hi }) : undefined,
  });
  const suspendingSys = new W.Suspending(host.sys);
  if (bundle.meta.pic) host.bootDynamic({ mod: bundle.mod, meta: bundle.meta }, suspendingSys);
  else host.boot(await WebAssembly.instantiate(bundle.mod, host.imports(suspendingSys)));
  const exited = host.runAsync();
  return {
    send(line) {
      const b = line === null ? new Uint8Array(0) : enc.encode(line + "\n");
      if (resolveLine) {
        const r = resolveLine; resolveLine = null; o.onWait(false); r(b);
      } else {
        lineQueue.push(b);
      }
    },
    exited,
    stop() { /* main-thread guest: nothing to kill while it waits; drop it */ resolveLine = null; lineQueue.length = 0; },
  };
}

/** run a batch guest synchronously on the main thread (blocks the page). Browser main threads have a larger native
 *  stack than workers (WebKit's worker stack does not hold QuickJS's 500-deep recursion test). */
export async function runMain(prog: string, o: RunOpts, onOut: (fd: number, b: Uint8Array) => void): Promise<RunResult> {
  const bundle = await loadMainBundle(prog);
  const fs = new MemFs();
  const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  for (const [p, d] of Object.entries(o.files ?? {})) fs.writeFile(p, typeof d === "string" ? b64(d) : d);
  const stdin = typeof o.stdin === "string" ? new TextEncoder().encode(o.stdin) : o.stdin ?? new Uint8Array(0);
  const host = new LinuxHost({ elf: bundle.elf, meta: bundle.meta, argv: o.argv, env: o.env, fs, cwd: o.cwd ?? "/", tty: o.tty, stdin: { bytes: stdin }, stdout: (b) => onOut(1, b.slice()), stderr: (b) => onOut(2, b.slice()) });
  const t0 = performance.now();
  host.boot(new WebAssembly.Instance(bundle.mod, host.imports()));
  const code = host.run();
  return { code, ms: performance.now() - t0, files: {} };
}
