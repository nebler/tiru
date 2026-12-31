// Web Worker that runs one translated program. The page sends "load" once, then any number of "run" messages:
// each run is a fresh guest process (new instance of the one compiled module) on an in-memory file system.
//
// A "local" message instead translates an ELF, runs it once with limits, then the page discards this worker.
// stdin is either bytes (a pipe that ends) or interactive: then a blocking read(0) parks this worker with
// Atomics.wait on a SharedArrayBuffer until the page writes a line into it (needs a cross-origin isolated page).
import { LinuxHost } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";
import { compileWasm, fetchOk } from "./net.ts";

interface Local { t: "local"; cooperative: boolean; file: File | string; inputs: File[]; run: RunMsg }
interface Load { t: "load"; base: string }
export interface RunMsg {
  t: "run"; id: number; argv: string[]; cwd?: string; env?: string[]; tty?: boolean; winsize?: { rows: number; cols: number };
  /** files to create before the run, base64 or bytes, keyed by absolute path */
  files?: Record<string, string | Uint8Array>;
  /** keep the file system between runs under this name (two sqlite processes on one database) */
  fsId?: string;
  stdin?: Uint8Array; sab?: SharedArrayBuffer;
  /** files to send back after exit */
  readBack?: string[];
}

let mod: WebAssembly.Module, elf: Uint8Array, meta: any;
const fss = new Map<string, MemFs>();
const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const post = (m: unknown, t: Transferable[] = []) => (self as any).postMessage(m, t);
const sleepCell = globalThis.crossOriginIsolated ? new Int32Array(new SharedArrayBuffer(4)) : null;

self.onmessage = async (ev: MessageEvent<Load | RunMsg | Local>) => {
  const m = ev.data;
  if (m.t === "local") {
    try {
      const { translate } = await import("./translate.ts");
      const progress = (stage: string, size?: number) => post({ t: "progress", stage, size });
      const result = await translate(m.file, progress, m.cooperative);
      elf = result.elf; meta = result.meta;
      const { wasm, ms, peak } = result;
      progress("Compiling Wasm");
      mod = await WebAssembly.compile(wasm);
      post({ t: "translated", wasm, ms, peak, funcs: meta.funcs }, [wasm.buffer]);
      const files: Record<string, Uint8Array> = {};
      for (const f of m.inputs) files["/" + f.name] = new Uint8Array(await f.arrayBuffer());
      progress("Running");
      await runOne({ ...m.run, files }, true);
    } catch (e) {
      // translate() uses plain Error for its user-facing validation messages.
      post({ t: "error", msg: String(e), notice: e instanceof Error && e.constructor === Error ? e.message : undefined });
    }
    return;
  }
  if (m.t === "load") {
    try {
      const t0 = performance.now();
      const [wasm, e, j] = await Promise.all([
        compileWasm(m.base + "prog.wasm"),
        fetchOk(m.base + "prog.elf").then((r) => r.arrayBuffer()),
        fetchOk(m.base + "meta.json").then((r) => r.json()),
      ]);
      const elapsed = performance.now() - t0;
      mod = wasm.mod;
      elf = new Uint8Array(e);
      meta = j;
      post({ t: "loaded", fetchMs: elapsed, compileMs: 0, wasmBytes: meta.wasm_bytes ?? wasm.bytes });
    } catch (err) { post({ t: "error", msg: String(err) }); }
    return;
  }
  await runOne(m);
};

async function runOne(m: RunMsg, local = false) {
  try {
    let fs = m.fsId ? fss.get(m.fsId) : undefined;
    if (!fs) { fs = new MemFs({}, local ? 32 << 20 : Infinity); if (m.fsId) fss.set(m.fsId, fs); }
    for (const [p, d] of Object.entries(m.files ?? {})) fs.writeFile(p, typeof d === "string" ? b64(d) : d);
    // output: coalesced, posted at most every 40 ms while the guest runs (it never yields)
    let out: { fd: number; b: Uint8Array }[] = []; let last = performance.now();
    const flush = () => {
      if (!out.length) return;
      for (const fd of [1, 2]) {
        const parts = out.filter((o) => o.fd === fd); if (!parts.length) continue;
        const n = parts.reduce((s, o) => s + o.b.length, 0); const b = new Uint8Array(n); let k = 0;
        for (const o of parts) { b.set(o.b, k); k += o.b.length; }
        post({ t: "out", id: m.id, fd, b }, [b.buffer]);
      }
      out = []; last = performance.now();
    };
    const emit = (fd: number) => (b: Uint8Array) => { out.push({ fd, b }); if (performance.now() - last > 40) flush(); };
    let stdin: any = { bytes: m.stdin ?? new Uint8Array(0) };
    if (m.sab) {
      const ctrl = new Int32Array(m.sab, 0, 2), data = new Uint8Array(m.sab, 8); // ctrl[0]: 1 = chunk ready; ctrl[1]: length, -1 = EOF
      let pending = new Uint8Array(0);
      stdin = { read: (max: number) => {
        if (!pending.length) {
          flush(); post({ t: "wait", id: m.id });
          while (Atomics.load(ctrl, 0) === 0) Atomics.wait(ctrl, 0, 0);
          const n = Atomics.load(ctrl, 1);
          pending = n < 0 ? new Uint8Array(0) : data.slice(0, n);
          Atomics.store(ctrl, 0, 0);
          post({ t: "ack", id: m.id });
          post({ t: "running", id: m.id });
          if (n < 0) return pending;
        }
        const r = pending.subarray(0, max); pending = pending.subarray(r.length); return r;
      } };
    }
    const missing = new Set<number>();
    const host = new LinuxHost({
      limits: local ? { memory: 512 << 20, calls: 100000, output: 65536,
        unsupported(n) { if (missing.size < 8) missing.add(n); } } : undefined,
      elf, meta, argv: m.argv, env: m.env, fs, cwd: m.cwd ?? "/", tty: m.tty, winsize: m.winsize, stdin,
      stdout: emit(1), stderr: emit(2),
      sleep: sleepCell ? (ms) => { Atomics.wait(sleepCell, 0, 0, ms); } : undefined,
    });
    const t0 = performance.now();
    let code: number, failure: string | undefined;
    try {
      if (local && meta.cooperative && !meta.pic) code = await host.runCooperative(mod);
      else {
        if (meta.pic) host.bootDynamic({ mod, meta });
        else host.boot(new WebAssembly.Instance(mod, host.imports()));
        code = host.run();
      }
      failure = host.failure;
    }
    catch (e) { failure = String(e); emit(2)(new TextEncoder().encode(`[host] ${e}\n`)); code = 70; }
    const ms = performance.now() - t0;
    flush();
    const files: Record<string, Uint8Array> = {};
    for (const p of m.readBack ?? []) { try { files[p] = fs.readFile(p).slice(); } catch { /* missing */ } }
    post({ t: "exit", id: m.id, code, ms, files, failure, missing: [...missing] });
  } catch (e) {
    post({ t: "error", id: m.id, msg: String(e) });
  }
}
