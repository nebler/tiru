// Race panel: the same ELF and workload as tiru's Wasm (a Worker) and inside unkernel (a Linux kernel in Wasm with
// an aarch64 emulator + JIT, in its own Worker when the page is cross-origin isolated). unkernel's browser build is
// loaded from vendor/unkernel/ if web/build.ts found it; otherwise only the recorded numbers are shown.
import { Guest } from "./guest.ts";
import { fetchOk, versioned } from "./net.ts";

const WORKLOADS = [
  { id: "lua", prog: "lua", label: "Lua: fib(30), recursive", args: ["-e", "local function fib(n) if n < 2 then return n end return fib(n-1) + fib(n-2) end print(fib(30))"] },
  { id: "sqlite", prog: "sqlite3", label: "sqlite3: 300k-row recursive CTE + printf", args: [":memory:", "WITH RECURSIVE x(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM x WHERE i<300000) SELECT count(*), sum(length(printf('%.3f', i*1.5))) FROM x;"] },
  { id: "jq", prog: "jq", label: "jq: reduce range(300000), bytecode VM", args: ["-n", "reduce range(300000) as $i (0; . + ($i % 7))"] },
];

const $ = (s: string) => document.querySelector(s) as HTMLElement;
const fmt = (ms: number) => (ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms.toFixed(0)} ms`);
let vm: any = null; let booting: Promise<any> | null = null;
let bootNoteSink: ((s: string) => void) | null = null;
const shipped = new Set<string>();

async function boot(note: (s: string) => void) {
  if (vm) return vm;
  bootNoteSink = note;
  const emit = (s: string) => { bootNoteSink?.(s); };
  booting ??= (async () => {
    emit("loading unkernel (about 11 MB)…");
    const t0 = performance.now();
    const uk = await import(versioned(new URL("vendor/unkernel/web.mjs", document.baseURI).href));
    emit("booting Linux…");
    const v = await uk.createKernel({ memoryMiB: 512, jit: true, net: false, log: () => {} });
    const bootMs = performance.now() - t0;
    vm = v; (globalThis as any).showcase.race.bootMs = bootMs;
    emit(`unkernel booted in ${fmt(bootMs)} (download + kernel boot; not counted below)`);
    return v;
  })().catch((e) => {
    booting = null;
    throw e;
  });
  return booting;
}

export function initRace() {
  const st: any = ((globalThis as any).showcase.race = { runs: [] });
  const sel = $("#race-w") as HTMLSelectElement;
  sel.innerHTML = WORKLOADS.map((w) => `<option value="${w.id}">${w.label}</option>`).join("");
  const note = (s: string) => { $("#race-note").textContent = s; };
  const out = $("#race-out");
  const btn = $("#race-go") as HTMLButtonElement;
  btn.addEventListener("click", async () => {
    const w = WORKLOADS.find((x) => x.id === sel.value)!;
    btn.disabled = true; out.textContent = "";
    const lane = (id: string, frac: number, label: string) => { ($(`#lane-${id}`)).style.width = `${Math.max(2, frac * 100)}%`; $(`#t-${id}`).textContent = label; };
    lane("tiru", 0, "–"); lane("emu", 0, "–");
    const g = new Guest(w.prog);
    let tick: ReturnType<typeof setInterval> | undefined;
    let failed = false;
    const bootNote = (s: string) => { if (!failed) note(s); };
    try {
      let emu: any = null;
      const [, v] = await Promise.all([
        g.load(),
        boot(bootNote).catch((e) => { bootNote(`unkernel unavailable here (${e.message ?? e}); see the recorded numbers below`); return null; }),
      ]);
      emu = v;
      if (emu && !shipped.has(w.prog)) {
        const elf = new Uint8Array(await fetchOk(`data/${w.prog}/prog.elf`).then((r) => r.arrayBuffer()));
        await emu.mount(`/mnt/${w.prog}`, { [w.prog]: elf });
        await emu.exec("sh", ["-c", `cp /mnt/${w.prog}/${w.prog} /tmp/ && chmod +x /tmp/${w.prog}`]);
        shipped.add(w.prog);
      }
      // both start now; each side reports its own wall time
      const t0 = performance.now(); const res: Record<string, number> = {};
      tick = setInterval(() => {
        const el = performance.now() - t0; const slow = Math.max(el, ...Object.values(res));
        for (const id of ["tiru", "emu"]) if (!(id in res) && (id === "tiru" || emu)) lane(id, Math.min(0.97, el / Math.max(slow * 1.15, 1000)), fmt(el) + "…");
      }, 50);
      const finish = (id: string, ms: number, text: string) => {
        res[id] = ms; out.textContent += `${id === "tiru" ? "tiru     " : "unkernel "} ${fmt(ms).padStart(8)}  ${text.trim().replace(/\s*\n\s*/g, " ")}\n`;
        const slow = Math.max(...Object.values(res));
        for (const [k, v] of Object.entries(res)) lane(k, v / slow, fmt(v));
      };
      let tiruOut = "", tiruErr = "";
      const outDec = new TextDecoder(), errDec = new TextDecoder();
      const tStart = performance.now();
      const tiru = g.run({ argv: [w.prog, ...w.args] }, (fd, b) => {
        if (fd === 1) tiruOut += outDec.decode(b, { stream: true });
        else tiruErr += errDec.decode(b, { stream: true });
      }).then((r) => {
        tiruOut += outDec.decode();
        tiruErr += errDec.decode();
        finish("tiru", performance.now() - tStart, `${(tiruOut + tiruErr).trim()} (exit ${r.code})`);
      });
      const kern = emu ? (async () => {
        const t = performance.now();
        const r = await emu.exec(`/tmp/${w.prog}`, w.args);
        finish("emu", performance.now() - t, `${(r.stdout + r.stderr).trim()} (exit ${r.exitCode})`);
      })() : Promise.resolve();
      await Promise.all([tiru, kern]);
      if (res.emu && res.tiru) note(`unkernel ÷ tiru: ${(res.emu / res.tiru).toFixed(1)}× on this machine, now (tiru includes compiling the functions it touches)`);
      st.runs.push({ workload: w.id, ...res });
    } catch (e) {
      failed = true;
      bootNoteSink = null;
      note(`race failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      bootNoteSink = null;
      if (tick !== undefined) clearInterval(tick);
      g.terminate();
      btn.disabled = false;
    }
  });
}
