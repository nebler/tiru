// Page-side API for running translated programs. Modules are fetched and compiled lazily, per program.
//
// Batch runs (stdin is bytes) always go to a Web Worker. Interactive sessions (a REPL blocking in read(0)) use
//   "worker": the guest runs in a Worker and read(0) parks it with Atomics.wait (needs a cross-origin isolated page:
//             COOP same-origin + COEP require-corp; the dev server and _headers set them), or
//   "jspi":   the guest runs on the main thread; env.sys is a WebAssembly.Suspending import, so read(0) returns a
//             Promise and the whole Wasm stack suspends (no headers needed; the tab is busy while the guest computes).
import { LinuxHost } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";
import type { RunMsg } from "./guest-worker.ts";

export type StdinMode = "worker" | "jspi";
export const stdinMode: StdinMode = (new URLSearchParams(location.search).get("stdin") as StdinMode) ?? (globalThis.crossOriginIsolated ? "worker" : "jspi");
export const dataBase = (prog: string) => new URL(`data/${prog}/`, document.baseURI).href;

export interface RunResult { code: number; ms: number; files: Record<string, Uint8Array> }
export interface LoadInfo { fetchMs: number; compileMs: number; wasmBytes: number }
export type RunOpts = Omit<RunMsg, "t" | "id" | "sab" | "stdin"> & { stdin?: Uint8Array | string };

/** one Worker running one program; runs are queued */
export class Guest {
  readonly prog: string;
  private w: Worker | null = null;
  private loaded: Promise<LoadInfo> | null = null;
  private seq = 0;
  private handlers = new Map<number, (m: any) => void>();
  constructor(prog: string) { this.prog = prog; }
  load(): Promise<LoadInfo> {
    if (this.loaded) return this.loaded;
    this.w = new Worker(new URL("./guest-worker.ts", import.meta.url), { type: "module" });
    this.loaded = new Promise((res, rej) => {
      this.w!.onmessage = (ev) => {
        const m = ev.data;
        if (m.t === "loaded") res(m);
        else if (m.t === "error") rej(new Error(m.msg));
        else this.handlers.get(m.id)?.(m);
      };
      this.w!.onerror = (e) => rej(new Error(e.message));
    });
    this.w.postMessage({ t: "load", base: dataBase(this.prog) });
    return this.loaded;
  }
  /** run one guest process to exit; output arrives through onOut as it is produced */
  async run(o: RunOpts, onOut?: (fd: number, b: Uint8Array) => void, sab?: SharedArrayBuffer, onState?: (waiting: boolean) => void): Promise<RunResult> {
    await this.load();
    const id = ++this.seq;
    return new Promise((res) => {
      this.handlers.set(id, (m) => {
        if (m.t === "out") onOut?.(m.fd, m.b);
        else if (m.t === "wait") onState?.(true);
        else if (m.t === "running") onState?.(false);
        else if (m.t === "exit") { this.handlers.delete(id); res({ code: m.code, ms: m.ms, files: m.files }); }
      });
      const stdin = typeof o.stdin === "string" ? new TextEncoder().encode(o.stdin) : o.stdin;
      this.w!.postMessage({ ...o, t: "run", id, stdin, sab });
    });
  }
  terminate() { this.w?.terminate(); this.w = null; this.loaded = null; }
}

export interface Session {
  /** a line without its newline, or null for end of input (Ctrl-D) */
  send(line: string | null): void;
  exited: Promise<number>;
  stop(): void;
}
export interface SessionOpts { winsize?: { rows: number; cols: number }; argv: string[]; cwd?: string; files?: Record<string, string | Uint8Array>; onOut: (b: Uint8Array) => void; onWait: (waiting: boolean) => void; onLoad?: (i: LoadInfo) => void }

/** an interactive guest (REPL) in the chosen stdin mode */
export async function startSession(prog: string, o: SessionOpts, mode: StdinMode = stdinMode): Promise<Session> {
  if (mode === "worker") {
    const g = new Guest(prog);
    o.onLoad?.(await g.load());
    const sab = new SharedArrayBuffer(8 + 65536);
    const ctrl = new Int32Array(sab, 0, 2), data = new Uint8Array(sab, 8);
    const exited = g.run({ argv: o.argv, cwd: o.cwd, files: o.files, tty: true, winsize: o.winsize }, (_fd, b) => o.onOut(b), sab, o.onWait).then((r) => r.code);
    return {
      send(line) {
        if (line === null) ctrl[1] = -1;
        else { const b = new TextEncoder().encode(line + "\n"); data.set(b.subarray(0, data.length)); ctrl[1] = Math.min(b.length, data.length); }
        Atomics.store(ctrl, 0, 1); Atomics.notify(ctrl, 0);
      },
      exited, stop: () => g.terminate(),
    };
  }
  // JSPI on the main thread
  const base = dataBase(prog);
  const t0 = performance.now();
  const [w, e, j] = await Promise.all(["prog.wasm", "prog.elf", "meta.json"].map((f) => fetch(base + f).then((r) => r.arrayBuffer())));
  const t1 = performance.now();
  const mod = await WebAssembly.compile(w);
  o.onLoad?.({ fetchMs: t1 - t0, compileMs: performance.now() - t1, wasmBytes: w.byteLength });
  const fs = new MemFs();
  const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  for (const [p, d] of Object.entries(o.files ?? {})) fs.writeFile(p, typeof d === "string" ? b64(d) : d);
  let resolveLine: ((b: Uint8Array) => void) | null = null;
  let pending = new Uint8Array(0);
  const take = (max: number) => { const r = pending.subarray(0, max); pending = pending.subarray(r.length); return r; };
  const host = new LinuxHost({
    elf: new Uint8Array(e), meta: JSON.parse(new TextDecoder().decode(j)), argv: o.argv, fs, cwd: o.cwd ?? "/", tty: true, winsize: o.winsize,
    stdout: (b) => o.onOut(b.slice()), stderr: (b) => o.onOut(b.slice()),
    stdin: { read: (max) => {
      if (pending.length) return take(max);
      o.onWait(true);
      return new Promise<Uint8Array>((res) => { resolveLine = (b) => { pending = b; res(take(max)); }; });
    } },
  });
  const W = WebAssembly as any;
  host.boot(await WebAssembly.instantiate(mod, host.imports(new W.Suspending(host.sys))));
  const exited = host.runAsync();
  return {
    send(line) { const r = resolveLine; resolveLine = null; o.onWait(false); r?.(line === null ? new Uint8Array(0) : new TextEncoder().encode(line + "\n")); },
    exited, stop() { /* main-thread guest: nothing to kill while it waits; drop it */ resolveLine = null; },
  };
}

/** run a batch guest synchronously on the main thread (blocks the page). Browser main threads have a larger native
 *  stack than workers (WebKit's worker stack does not hold QuickJS's 500-deep recursion test). */
export async function runMain(prog: string, o: RunOpts, onOut: (fd: number, b: Uint8Array) => void): Promise<RunResult> {
  const base = dataBase(prog);
  const [w, e, j] = await Promise.all(["prog.wasm", "prog.elf", "meta.json"].map((f) => fetch(base + f).then((r) => r.arrayBuffer())));
  const mod = await WebAssembly.compile(w);
  const fs = new MemFs();
  const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  for (const [p, d] of Object.entries(o.files ?? {})) fs.writeFile(p, typeof d === "string" ? b64(d) : d);
  const stdin = typeof o.stdin === "string" ? new TextEncoder().encode(o.stdin) : o.stdin ?? new Uint8Array(0);
  const host = new LinuxHost({ elf: new Uint8Array(e), meta: JSON.parse(new TextDecoder().decode(j)), argv: o.argv, env: o.env, fs, cwd: o.cwd ?? "/", tty: o.tty, stdin: { bytes: stdin }, stdout: (b) => onOut(1, b.slice()), stderr: (b) => onOut(2, b.slice()) });
  const t0 = performance.now();
  host.boot(new WebAssembly.Instance(mod, host.imports()));
  const code = host.run();
  return { code, ms: performance.now() - t0, files: {} };
}
