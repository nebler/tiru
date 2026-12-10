// Web Worker that runs translated Lua with a *blocking* read(0): the guest's read syscall parks the worker
// with Atomics.wait on a SharedArrayBuffer until the page writes a line into it. Needs crossOriginIsolated.
import { LinuxHost } from "../host/core.ts";

interface Init { wasm: ArrayBuffer; elf: ArrayBuffer; meta: any; sab: SharedArrayBuffer; argv: string[] }

self.onmessage = async (ev: MessageEvent<Init>) => {
  const { wasm, elf, meta, sab, argv } = ev.data;
  const ctrl = new Int32Array(sab, 0, 2); // [0]: 0 = empty, 1 = data ready ; [1]: byte length (-1 = EOF)
  const data = new Uint8Array(sab, 8);
  let pending = new Uint8Array(0); let woke = 0;
  let out: Uint8Array[] = []; let outLen = 0;
  const flush = () => { if (!outLen) return; const b = new Uint8Array(outLen); let k = 0; for (const p of out) { b.set(p, k); k += p.length; } out = []; outLen = 0; (self as any).postMessage({ t: "out", b }, [b.buffer]); };
  const t0 = performance.now();
  const mod = await WebAssembly.compile(wasm);
  const t1 = performance.now();
  const host = new LinuxHost({
    elf: new Uint8Array(elf), meta, argv, tty: true,
    stdout: (b) => { out.push(b); outLen += b.length; if (outLen > 1 << 16) flush(); },
    stdin: { read: (max) => {
      if (!pending.length) {
        flush();
        (self as any).postMessage({ t: "wait", guestMs: woke ? performance.now() - woke : 0, wokeAbs: performance.timeOrigin + woke, postAbs: performance.timeOrigin + performance.now() });
        Atomics.wait(ctrl, 0, 0);
        const n = ctrl[1];
        pending = n < 0 ? new Uint8Array(0) : data.slice(0, n);
        Atomics.store(ctrl, 0, 0); woke = performance.now();
        (self as any).postMessage({ t: "run" });
        if (n < 0) return pending;
      }
      const r = pending.subarray(0, max); pending = pending.subarray(r.length); return r;
    } },
  });
  const inst = new WebAssembly.Instance(mod, host.imports());
  const t2 = performance.now();
  (self as any).postMessage({ t: "timing", compileMs: t1 - t0, instantiateMs: t2 - t1 });
  host.boot(inst);
  const code = host.run();
  flush();
  (self as any).postMessage({ t: "exit", code });
};
