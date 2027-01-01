// Web Worker that runs one translated program. The page sends "load" once, then any number of "run" messages:
// each run is a fresh guest process (new instance of the one compiled module) on an in-memory file system.
//
// Dynamic PIC bundles (`load` with `dynamic: true`) fetch `bundle.json`, populate `MemFs` with unmodified Alpine
// ELFs and symlinks, instantiate pre-translated PIC Wasm modules (preloaded or fetched synchronously on demand,
// e.g. for `dlopen`), and can translate unknown `.so` ELFs in-tab via `tiru.wasm`.
//
// A "local" message instead translates an ELF, runs it once with limits, then the page discards this worker.
// stdin is either bytes (a pipe that ends) or interactive: then a blocking read(0) parks this worker with
// Atomics.wait on a SharedArrayBuffer until the page writes a line into it (needs a cross-origin isolated page).
import { LinuxHost, type GuestModule, type LoadedElf } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";
import { compileWasm, fetchOk, versioned } from "./net.ts";

export interface DynamicBundleFile {
  elf: string;
  wasm?: string;
  meta?: string;
  elfBytes: number;
  wasmBytes: number;
  sha256: string;
  preload?: boolean;
}

export interface DynamicBundle {
  prog: string;
  exe: string;
  files: Record<string, DynamicBundleFile>;
  symlinks: Record<string, string>;
  textFiles?: Record<string, string>;
  page?: {
    title: string;
    file: string;
    totalElfBytes: number;
    totalWasmBytes: number;
    totalInsns: number;
    totalFuncs: number;
    libCount: number;
  };
}

export interface LoadedLibInfo { path: string; base: number; lo: number; hi: number }

interface Local { t: "local"; cooperative: boolean; file: File | string; inputs: File[]; run: RunMsg }
interface Load { t: "load"; base: string; dynamic?: boolean; inTabTranslate?: boolean }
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
let dynamicBundle: DynamicBundle | null = null;
let dynamicBundleUrl = "";
let dynamicInTab = false;
const bundleElfs = new Map<string, Uint8Array>();
const dynamicMods = new Map<string, { gm: GuestModule; elf: Uint8Array }>();
let tiruMod: WebAssembly.Module | null = null;
const fss = new Map<string, MemFs>();
const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const enc = new TextEncoder();
const dec = new TextDecoder();
const post = (m: unknown, t: Transferable[] = []) => (self as any).postMessage(m, t);
const sleepCell = globalThis.crossOriginIsolated ? new Int32Array(new SharedArrayBuffer(4)) : null;

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function syncFetchBytes(url: string): Uint8Array {
  const xhr = new XMLHttpRequest();
  xhr.open("GET", versioned(url), false);
  xhr.responseType = "arraybuffer";
  xhr.send();
  if (xhr.status < 200 || xhr.status >= 300) throw new Error(`${url}: HTTP ${xhr.status}`);
  return new Uint8Array(xhr.response as ArrayBuffer);
}

function translatePicSync(elfBytes: Uint8Array): GuestModule {
  if (!tiruMod) {
    const tiruUrl = new URL("tiru.wasm", self.location.href).href;
    tiruMod = new WebAssembly.Module(syncFetchBytes(tiruUrl));
  }
  let wasmBytes!: Uint8Array, outMeta: any;
  let inst!: WebAssembly.Instance;
  inst = new WebAssembly.Instance(tiruMod, {
    env: {
      result(p: number, n: number, j: number, len: number) {
        const mem = (inst.exports.memory as WebAssembly.Memory).buffer;
        wasmBytes = new Uint8Array(mem, p, n).slice();
        outMeta = JSON.parse(dec.decode(new Uint8Array(mem, j, len)));
      },
    },
  });
  const e = inst.exports as unknown as { memory: WebAssembly.Memory; input(len: number): number; compile(cooperative: number): void };
  const p = e.input(elfBytes.length);
  new Uint8Array(e.memory.buffer, p, elfBytes.length).set(elfBytes);
  e.compile(0);
  return { mod: new WebAssembly.Module(wasmBytes), meta: outMeta };
}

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
      if (m.dynamic) {
        dynamicBundleUrl = m.base.endsWith(".json") ? m.base : m.base + "bundle.json";
        dynamicInTab = !!m.inTabTranslate;
        bundleElfs.clear();
        dynamicMods.clear();
        const bundle: DynamicBundle = await fetchOk(dynamicBundleUrl).then((r) => r.json());
        dynamicBundle = bundle;
        const entries = Object.entries(bundle.files);
        const tasks: Promise<void>[] = entries.map(async ([guestPath, spec]) => {
          const elfUrl = new URL(spec.elf, dynamicBundleUrl).href;
          const elfBuf = new Uint8Array(await fetchOk(elfUrl).then((r) => r.arrayBuffer()));
          bundleElfs.set(guestPath, elfBuf);
          if (!dynamicInTab && spec.preload !== false && spec.wasm && spec.meta) {
            const [compiled, j] = await Promise.all([
              compileWasm(new URL(spec.wasm, dynamicBundleUrl).href),
              fetchOk(new URL(spec.meta, dynamicBundleUrl).href).then((r) => r.json()),
            ]);
            dynamicMods.set(guestPath, { gm: { mod: compiled.mod, meta: j }, elf: elfBuf });
          }
        });
        if (dynamicInTab && !tiruMod) {
          tasks.push(compileWasm(new URL("tiru.wasm", self.location.href).href).then((c) => { tiruMod = c.mod; }));
        }
        await Promise.all(tasks);
        const exeElf = bundleElfs.get(bundle.exe);
        if (!exeElf) throw new Error(`dynamic bundle missing executable ${bundle.exe}`);
        elf = exeElf;
        let exeMod = dynamicMods.get(bundle.exe)?.gm;
        if (!exeMod) {
          exeMod = translatePicSync(exeElf);
          dynamicMods.set(bundle.exe, { gm: exeMod, elf: exeElf });
        }
        mod = exeMod.mod;
        meta = exeMod.meta;
        const elapsed = performance.now() - t0;
        const wasmBytes = bundle.page?.totalWasmBytes ?? entries.reduce((s, [, f]) => s + (f.wasmBytes || 0), 0);
        post({ t: "loaded", fetchMs: elapsed, compileMs: 0, wasmBytes, dynamic: true, libs: entries.map(([p]) => p) });
        return;
      }
      dynamicBundle = null;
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
    const isFreshFs = !fs;
    if (!fs) { fs = new MemFs({}, local ? 32 << 20 : Infinity); if (m.fsId) fss.set(m.fsId, fs); }
    if (dynamicBundle && isFreshFs) {
      for (const [p, bytes] of bundleElfs) fs.writeFile(p, bytes);
      for (const [p, txt] of Object.entries(dynamicBundle.textFiles ?? {})) fs.writeFile(p, enc.encode(txt));
      for (const [linkPath, target] of Object.entries(dynamicBundle.symlinks ?? {})) fs.writeSymlink(target, linkPath);
    }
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
    const loadedLibs: LoadedLibInfo[] = [];
    const onLoadLib = (lib: LoadedElf) => {
      const info: LoadedLibInfo = { path: lib.path, base: lib.base, lo: lib.lo, hi: lib.hi };
      loadedLibs.push(info);
      post({ t: "lib", id: m.id, lib: info });
    };
    const loadModule = dynamicBundle
      ? (elfBytes: Uint8Array, fsPath: string): GuestModule => {
          let canon = fsPath;
          try { canon = fs!.realpath(fsPath); } catch { /* keep raw path */ }
          const cached = dynamicMods.get(canon);
          if (cached && bytesEqual(cached.elf, elfBytes)) return cached.gm;
          const spec = dynamicBundle!.files[canon];
          const origElf = bundleElfs.get(canon);
          if (!dynamicInTab && spec?.wasm && spec?.meta && origElf && bytesEqual(origElf, elfBytes)) {
            const wasmBytes = syncFetchBytes(new URL(spec.wasm, dynamicBundleUrl).href);
            const j = JSON.parse(dec.decode(syncFetchBytes(new URL(spec.meta, dynamicBundleUrl).href)));
            const gm: GuestModule = { mod: new WebAssembly.Module(wasmBytes), meta: j };
            dynamicMods.set(canon, { gm, elf: origElf });
            return gm;
          }
          // Fall back to in-tab PIC translation via tiru.wasm (supports arbitrary/unbundled .so files).
          const gm = translatePicSync(elfBytes);
          dynamicMods.set(canon, { gm, elf: elfBytes.slice() });
          return gm;
        }
      : undefined;

    const host = new LinuxHost({
      limits: local ? { memory: 512 << 20, calls: 100000, output: 65536,
        unsupported(n) { if (missing.size < 8) missing.add(n); } } : undefined,
      elf, meta, argv: m.argv, env: m.env, fs, cwd: m.cwd ?? "/", exePath: dynamicBundle?.exe, tty: m.tty, winsize: m.winsize, stdin,
      stdout: emit(1), stderr: emit(2),
      sleep: sleepCell ? (ms) => { Atomics.wait(sleepCell, 0, 0, ms); } : undefined,
      loadModule, onLoadLib: dynamicBundle ? onLoadLib : undefined,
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
    catch (e) { failure = String(e); emit(2)(enc.encode(`[host] ${e}\n`)); code = 70; }
    const ms = performance.now() - t0;
    flush();
    const files: Record<string, Uint8Array> = {};
    for (const p of m.readBack ?? []) { try { files[p] = fs.readFile(p).slice(); } catch { /* missing */ } }
    post({ t: "exit", id: m.id, code, ms, files, failure, missing: [...missing], loadedLibs, lazy: dynamicBundle ? host.lazyStats() : undefined });
  } catch (e) {
    post({ t: "error", id: m.id, msg: String(e) });
  }
}
