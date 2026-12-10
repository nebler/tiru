// Lua prompt in the browser, running the arm64 Lua ELF translated to Wasm by tiru.
// Two ways to give a blocking read(0) to code that cannot yield:
//   ?mode=worker  guest runs in a Web Worker, read(0) parks it with Atomics.wait (needs COOP/COEP)
//   ?mode=jspi    guest runs on the main thread, env.sys is a WebAssembly.Suspending import and read(0) returns a Promise
import { LinuxHost } from "../host/core.ts";

const $ = (s: string) => document.querySelector(s) as HTMLElement;
const term = $("#term"), input = $("#in") as HTMLInputElement, statusEl = $("#status");
const params = new URLSearchParams(location.search);
const W = WebAssembly as any;
const mode = params.get("mode") ?? (globalThis.crossOriginIsolated ? "worker" : "jspi");
const g = globalThis as any;
g.replReady = false; g.replIdle = false;
const stats: any = (g.replStats = { mode, lines: [] as { src: string; ms: number }[] });
const dec = new TextDecoder();
const write = (s: string) => { term.textContent += s; term.scrollTop = term.scrollHeight; };
let lineStart = 0;
const history: string[] = []; let hpos = 0;

function idle(v: boolean) {
  g.replIdle = v; input.disabled = !v;
  if (v) { if (lineStart) { stats.lines.at(-1).ms = +(performance.now() - lineStart).toFixed(1); lineStart = 0; } input.focus(); }
  statusEl.textContent = `${mode} · ${v ? "waiting for input" : "running…"}`;
}

const t0 = performance.now();
const [wasm, elf, meta] = await Promise.all(["../out/web/lua.wasm", "../out/web/lua.elf", "../out/web/lua.json"].map((u) => fetch(u).then((r) => r.arrayBuffer())));
const tFetch = performance.now();
stats.fetchMs = +(tFetch - t0).toFixed(1);
stats.wasmBytes = wasm.byteLength;
const metaJ = JSON.parse(dec.decode(meta));
let send: (line: string | null) => void;

if (mode === "worker") {
  if (!globalThis.crossOriginIsolated) write("[not cross-origin isolated: SharedArrayBuffer unavailable, try ?mode=jspi]\n");
  const sab = new SharedArrayBuffer(8 + 65536);
  const ctrl = new Int32Array(sab, 0, 2), data = new Uint8Array(sab, 8);
  const worker = new Worker(new URL("repl-worker.ts", import.meta.url), { type: "module" });
  let first = true;
  worker.onmessage = (ev) => {
    const m = ev.data;
    if (m.t === "out") { write(dec.decode(m.b)); if (first) { first = false; stats.bannerMs = +(performance.now() - t0).toFixed(1); } }
    else if (m.t === "wait") { if (lineStart) { const L = stats.lines.at(-1); L.guestMs = +m.guestMs.toFixed(1); L.wakeMs = +(m.wokeAbs - (performance.timeOrigin + lineStart)).toFixed(2); L.backMs = +(performance.timeOrigin + performance.now() - m.postAbs).toFixed(2); } if (!g.replReady) { g.replReady = true; stats.readyMs = +(performance.now() - t0).toFixed(1); } idle(true); }
    else if (m.t === "timing") { stats.compileMs = +m.compileMs.toFixed(1); stats.instantiateMs = +m.instantiateMs.toFixed(1); }
    else if (m.t === "exit") { write(`\n[lua exited with code ${m.code}; reload to restart]\n`); idle(false); statusEl.textContent = "exited"; }
  };
  worker.postMessage({ wasm, elf, meta: metaJ, sab, argv: ["lua"] }, [wasm]);
  send = (line) => {
    if (line === null) ctrl[1] = -1;
    else { const b = new TextEncoder().encode(line + "\n"); data.set(b.subarray(0, data.length)); ctrl[1] = Math.min(b.length, data.length); }
    Atomics.store(ctrl, 0, 1); Atomics.notify(ctrl, 0);
  };
} else {
  // JSPI: everything on the main thread; the page freezes while Lua computes
  let resolveLine: ((b: Uint8Array) => void) | null = null;
  let pending = new Uint8Array(0);
  let first = true;
  const host = new LinuxHost({
    elf: new Uint8Array(elf), meta: metaJ, argv: ["lua"], tty: true,
    stdout: (b) => { write(dec.decode(b)); if (first) { first = false; stats.bannerMs = +(performance.now() - t0).toFixed(1); } },
    stdin: { read: (max) => {
      if (pending.length) { const r = pending.subarray(0, max); pending = pending.subarray(r.length); return r; }
      if (!g.replReady) { g.replReady = true; stats.readyMs = +(performance.now() - t0).toFixed(1); }
      idle(true);
      return new Promise<Uint8Array>((res) => { resolveLine = (b) => { pending = b; const r = pending.subarray(0, max); pending = pending.subarray(r.length); res(r); }; });
    } },
  });
  const tc = performance.now();
  const mod = await WebAssembly.compile(wasm);
  const tc2 = performance.now();
  const inst = await WebAssembly.instantiate(mod, host.imports(new W.Suspending(host.sys)));
  stats.compileMs = +(tc2 - tc).toFixed(1); stats.instantiateMs = +(performance.now() - tc2).toFixed(1);
  host.boot(inst);
  host.runAsync().then((code) => { write(`\n[lua exited with code ${code}; reload to restart]\n`); idle(false); statusEl.textContent = "exited"; });
  send = (line) => { const r = resolveLine; resolveLine = null; idle(false); r?.(line === null ? new Uint8Array(0) : new TextEncoder().encode(line + "\n")); };
}

input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && g.replIdle) {
    const line = input.value; input.value = "";
    if (line.trim()) { history.push(line); hpos = history.length; }
    write(line + "\n"); stats.lines.push({ src: line, ms: 0 }); lineStart = performance.now();
    idle(false); send(line);
  } else if (e.key === "ArrowUp" && hpos > 0) { input.value = history[--hpos]; e.preventDefault(); }
  else if (e.key === "ArrowDown" && hpos < history.length) { input.value = history[++hpos] ?? ""; e.preventDefault(); }
  else if (e.key === "d" && e.ctrlKey && g.replIdle) { e.preventDefault(); idle(false); send(null); }
});
document.querySelectorAll("[data-ex]").forEach((b) => b.addEventListener("click", () => { input.value = (b as HTMLElement).dataset.ex!; input.focus(); }));
($("#mode") as HTMLElement).textContent = mode;
