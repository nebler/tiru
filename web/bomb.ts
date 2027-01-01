// The binary bomb page: a terminal for the translated bomb, its arm64 next to the Wasm tiru made of it, and the Linux
// system calls of the last run. programs/bomb/bomb.c is the guest; data/bomb/ has the translated module, the stripped
// ELF, tiru's stats and the address map.
//
// The process never waits for input. Every guess starts a new one in bomb-worker.ts with the solved lines and the guess
// on standard input; its exit status (0, 10 + phase, 20 + phase) says how far it got.
import "./theme.ts";
import { fetchOk } from "./net.ts";
import { decode, fmtB } from "./xlate.ts";
import type { Reply, RunResult, SysEvent } from "./bomb-worker.ts";

interface Fn { idx: number; entry: number; name: string; start: number; end: number; pairs: number[]; bb: [number | null, number | null, string, number, number[]][]; jt: number[][]; ins: [number, string][] }

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const hex = (n: number) => n.toString(16);

const KEY_FILE = { "/etc/bomb.key": "31336\n" };
/** per phase: its function, the instruction to show first, the answer, and a hint that names instructions, not answers */
const PHASES = [
  { fn: "phase_1_bitfield", show: /^madd/, answer: "a64c0ded",
    hint: "Start at the <code>cmp</code> and go up. <code>mov</code> + <code>movk</code> build the wanted value. Two <code>madd</code>s packed three fields in base 4093, so divide twice and keep the remainders. Put the 8, 12 and 12 bits back together, then undo <code>eor</code> and <code>ror</code>." },
  { fn: "phase_2_jumptable", show: /^br /, answer: "defcon",
    hint: "Each letter from a to p jumps to a case with one instruction that changes <code>w1</code>. It starts at 1 and must be <code>0x539</code> (1337) after six letters. Two programs out of 16,777,216 get there, and hackers know one of them as a word." },
  { fn: "phase_3_neon", show: /^eor/, answer: "simd goes brrrr!",
    hint: "All 16 characters go through the same steps at once: <code>eor</code> with <code>0x5a</code>, then <code>shl</code> + <code>usra</code>, which rotate each byte left by 3. The result must equal the 16 bytes that <code>ldr q0</code> loads (shown below it). “Saw” counts the characters you have right." },
  { fn: "phase_4_syscall", show: /getpid/, answer: "31337",
    hint: "The answer isn’t in the code. Submit any number, then look at the system calls: what did <code>read</code> get from <code>/etc/bomb.key</code>, and what did <code>getpid</code> return? The <code>add</code> before the <code>cmp</code> combines them." },
];

// ---------------------------------------------------------------- the worker
let worker: Worker, seq = 0;
let assets: { wasm: Uint8Array; elf: Uint8Array; meta: any };
const waiting = new Map<number, { res: (r: RunResult) => void; rej: (e: Error) => void }>();

function startWorker(): Promise<void> {
  const w = new Worker(new URL("./bomb-worker.ts", import.meta.url), { type: "module" });
  worker = w;
  return new Promise((res, rej) => {
    const fail = (e: Error) => { rej(e); for (const p of waiting.values()) p.rej(e); waiting.clear(); };
    w.onmessage = (ev: MessageEvent<Reply>) => {
      const m = ev.data;
      if (m.t === "ready") res();
      else if (m.t === "done") { waiting.get(m.id)?.res(m); waiting.delete(m.id); }
      else if (m.id !== undefined) { waiting.get(m.id)?.rej(new Error(m.msg)); waiting.delete(m.id); }
      else fail(new Error(m.msg));
    };
    w.onerror = (e) => fail(new Error(e.message || "The worker could not start."));
    w.postMessage({ t: "init", ...assets, files: KEY_FILE });
  });
}
const post = (lines: string[]) => new Promise<RunResult>((res, rej) => { const id = ++seq; waiting.set(id, { res, rej }); worker.postMessage({ t: "run", id, lines }); });
/** Every process reserves its own Wasm memory. If the browser has run out because old ones are not collected yet, a new worker helps. */
async function replay(lines: string[]): Promise<RunResult> {
  try { return await post(lines); } catch {
    worker.terminate();
    await startWorker();
    return post(lines);
  }
}

// ---------------------------------------------------------------- share links: #1.<base64url of the solved lines>
function encodeHash(lines: string[]): string {
  if (!lines.length) return "";
  return "#1." + btoa(String.fromCharCode(...new TextEncoder().encode(lines.join("\n")))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function decodeHash(hash: string): string[] {
  const m = /^#1\.([\w-]{1,400})$/.exec(hash);
  if (!m) return [];
  try {
    const bytes = Uint8Array.from(atob(m[1].replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes).split("\n").slice(0, 4).map((l) => l.slice(0, 63));
  } catch { return []; }
}

// ---------------------------------------------------------------- game state
let solved: string[] = [];
let phase = 1; // the phase waiting for input; 5 when all are defused
let busy = true;
let last: RunResult | null = null;
const state: Record<string, unknown> = { ready: false };
(globalThis as any).bomb = state;

async function play(lines: string[]) {
  setBusy(true);
  let r: RunResult;
  try { r = await replay(lines); }
  catch (e) { setBusy(false); return fail(e); }
  const c = r.code, boom = c > 10 && c <= 14 ? c - 10 : 0;
  if (c !== 0 && !boom && !(c > 20 && c <= 24)) { setBusy(false); return fail(new Error(r.failure ?? `The bomb exited with unexpected status ${c}.`)); }
  last = r;
  phase = c === 0 ? 5 : boom || c - 20;
  solved = lines.slice(0, phase - 1);
  history.replaceState(null, "", encodeHash(solved) || location.pathname + location.search);
  setBusy(false);
  // only the bomb's own output: the terminal also echoes what the visitor typed. The return address is the
  // instruction after the call.
  const site = boom ? /called from (0x[0-9a-f]+)/.exec(r.events.filter((e) => e.k === "out").map((e) => e.text).join("")) : null;
  const boomPc = site ? Number(site[1]) - 4 : undefined;
  $("m-time").textContent = r.ms < 0.1 ? "<0.1 ms" : `${r.ms.toFixed(1)} ms`;
  renderTerminal(r, boom, boomPc);
  renderSyscalls(true);
  renderSteps(boom);
  showHint(!boom ? false : $("hint").getAttribute("aria-expanded") === "true");
  showFunction(PHASES[Math.min(phase, 4) - 1].fn, boomPc);
  Object.assign(state, { ready: true, phase, code: c, ms: r.ms, solved: [...solved] });
}

function setBusy(b: boolean) {
  busy = b;
  const done = phase > 4;
  for (const id of ["guess", "submit", "hint", "solve"]) ($(id) as HTMLButtonElement).disabled = done || (b && !last);
  ($("reset") as HTMLButtonElement).disabled = !last || (!solved.length && last.code === 21);
}
function fail(e: unknown) {
  $("status").textContent = "Error";
  const b = $("blast");
  b.hidden = false; b.className = "";
  b.textContent = `${e instanceof Error ? e.message : e} Reload the page to try again.`;
  state.error = b.textContent;
}

// ---------------------------------------------------------------- pane 1: terminal
function renderTerminal(r: RunResult, boom: number, pc?: number) {
  const el = $("term");
  let html = "";
  for (const e of r.events) {
    if (e.k === "sys") continue;
    const cls = e.k === "in" ? "in" : /^BOOM/.test(e.text) ? "err bold" : /DEFUSED/.test(e.text) ? "ok" : "";
    html += cls ? `<span class="${cls}">${esc(e.text)}</span>` : esc(e.text);
  }
  el.innerHTML = html;
  el.scrollTop = el.scrollHeight;
  $("status").textContent = boom ? `Detonated in phase ${boom}` : phase > 4 ? "Defused, exit status 0" : `Waiting at phase ${phase}`;
  const box = el.parentElement!;
  box.classList.toggle("boom", !!boom);
  box.classList.toggle("won", phase > 4);
  el.classList.remove("flash");
  if (boom) { void el.offsetWidth; el.classList.add("flash"); }

  const b = $("blast");
  b.className = "";
  b.hidden = !boom && phase <= 4;
  if (boom && pc !== undefined) {
    const f = funcs.find((f) => f.name === PHASES[boom - 1].fn);
    b.innerHTML = `<b>Exit status ${r.code}.</b> <code>explode_bomb</code> was called at guest pc <button type="button" class="linkbtn" data-pc="${pc}">0x${hex(pc)}</button>${f ? ` (${esc(f.name)}+0x${hex(pc - f.entry)})` : ""}. Solved phases are kept.`;
  } else if (phase > 4) {
    b.className = "won";
    b.innerHTML = `<b>All four phases defused.</b> Exit status 0. The share link replays your answers.`;
  }
}

function renderSteps(boom: number) {
  document.querySelectorAll<HTMLButtonElement>("#steps button").forEach((b, i) => {
    const n = i + 1, s = n < phase ? "done" : n === boom ? "boom" : n === phase ? "now" : "todo";
    b.dataset.state = s;
    b.querySelector("i")!.textContent = s === "done" ? "✓" : s === "boom" ? "!" : String(n);
    b.setAttribute("aria-label", `Phase ${n}, ${b.querySelector("small")!.textContent}: ${{ done: "defused", boom: "detonated", now: "current", todo: "not reached" }[s]}. Show its code`);
    if (n === Math.min(phase, 4)) b.setAttribute("aria-current", "step"); else b.removeAttribute("aria-current");
  });
}

function showHint(open: boolean) {
  const p = $("hint-text"), on = open && phase <= 4;
  $("hint").setAttribute("aria-expanded", String(on));
  $("hint").textContent = on ? "Hide hint" : "Hint";
  p.hidden = !on;
  p.innerHTML = on ? PHASES[phase - 1].hint : "";
  $("term").scrollTop = $("term").scrollHeight;
}

// ---------------------------------------------------------------- pane 2: arm64 next to Wasm
let funcs: Fn[] = [];
let names = new Map<number, string>();
let current: Fn | null = null;
/** links between the two columns for the function on screen */
let view: { a64: Map<number, HTMLElement>; wasm: Map<number, HTMLElement[]>; pcs: number[] } = { a64: new Map(), wasm: new Map(), pcs: [] };
let picked: number | null = null;

// SIMD opcodes web/xlate.ts prints by number. Six comparisons per integer shape sit in one block from 35.
const CMP = "eq ne lt_s lt_u gt_s gt_u le_s le_u ge_s ge_u".split(" ");
const SIMD: Record<number, string> = {
  15: "i8x16.splat", 16: "i16x8.splat", 17: "i32x4.splat", 18: "i64x2.splat", 19: "f32x4.splat", 20: "f64x2.splat",
  77: "v128.not", 78: "v128.and", 79: "v128.andnot", 80: "v128.or", 81: "v128.xor", 82: "v128.bitselect", 83: "v128.any_true",
  98: "i8x16.popcnt", 99: "i8x16.all_true", 100: "i8x16.bitmask", 107: "i8x16.shl", 108: "i8x16.shr_s", 109: "i8x16.shr_u", 110: "i8x16.add", 113: "i8x16.sub",
  139: "i16x8.shl", 140: "i16x8.shr_s", 141: "i16x8.shr_u", 142: "i16x8.add", 145: "i16x8.sub", 149: "i16x8.mul",
  171: "i32x4.shl", 172: "i32x4.shr_s", 173: "i32x4.shr_u", 174: "i32x4.add", 177: "i32x4.sub", 181: "i32x4.mul",
  203: "i64x2.shl", 204: "i64x2.shr_s", 205: "i64x2.shr_u", 206: "i64x2.add", 209: "i64x2.sub", 213: "i64x2.mul",
};
["i8x16", "i16x8", "i32x4"].forEach((shape, k) => CMP.forEach((c, i) => { SIMD[35 + 10 * k + i] = `${shape}.${c}`; }));
const wasmText = (t: string) => t
  .replace(/^simd\.op_(\d+)$/, (m, n) => SIMD[+n] ?? m)
  // tiru keeps flags and the two halves of each vector register in globals
  .replace(/^(global\.[gs]et) g(\d+)$/, (m, op, g) => { const n = +g; return n < 36 ? `${op} flag_${"nzcv"[n - 32]}` : n < 68 ? `${op} v${n - 36}.lo` : n < 100 ? `${op} v${n - 68}.hi` : m; });
const isSimd = (t: string) => /^(v128|[if]\d+x\d+)\./.test(t);

/** the initialized bytes at a guest address, from the ELF's program headers */
function image(va: number, len: number): Uint8Array | null {
  const e = assets.elf, dv = new DataView(e.buffer, e.byteOffset, e.length);
  const ph = Number(dv.getBigUint64(32, true)), size = dv.getUint16(54, true), count = dv.getUint16(56, true);
  for (let o = ph; o < ph + size * count; o += size) {
    const off = Number(dv.getBigUint64(o + 8, true)), at = Number(dv.getBigUint64(o + 16, true)), n = Number(dv.getBigUint64(o + 32, true));
    if (dv.getUint32(o, true) === 1 && !(dv.getUint32(o + 4, true) & 1) && va >= at && va + len <= at + n) return e.subarray(off + va - at, off + va - at + len);
  }
  return null;
}

/** what a reader would look up by hand: constants built in two steps, strings and vectors in .rodata, the letters of a jump table */
function annotate(f: Fn): { notes: Map<number, string>; cases: Map<number, string[]> } {
  const notes = new Map<number, string>(), cases = new Map<number, string[]>();
  const regs = new Map<number, number>();
  const text = new Map(f.ins);
  const string = (rel: number, va: number) => {
    const b = image(va, 1) && (image(va, 64) ?? image(va, 16));
    const n = b ? b.indexOf(0) : -1;
    if (n >= 3 && b!.subarray(0, n).every((c) => c === 10 || (c >= 32 && c < 127))) notes.set(rel, JSON.stringify(String.fromCharCode(...b!.subarray(0, n))));
  };
  for (const [rel, t] of f.ins) {
    let m: RegExpExecArray | null;
    if ((m = /^adrp? x(\d+), 0x([0-9a-f]+)/.exec(t))) { regs.set(+m[1], parseInt(m[2], 16)); if (t[3] === " ") string(rel, parseInt(m[2], 16)); }
    else if ((m = /^add x(\d+), x(\d+), #0x([0-9a-f]+)$/.exec(t)) && regs.has(+m[2])) { const v = regs.get(+m[2])! + parseInt(m[3], 16); regs.set(+m[1], v); string(rel, v); }
    else if ((m = /^mov w(\d+), #0x([0-9a-f]+)$/.exec(t))) regs.set(+m[1], parseInt(m[2], 16));
    else if ((m = /^movk w(\d+), #0x([0-9a-f]+), lsl #16$/.exec(t)) && regs.has(+m[1])) { const v = parseInt(m[2], 16) * 65536 + (regs.get(+m[1])! & 0xffff); regs.set(+m[1], v); notes.set(rel, `w${m[1]} = 0x${hex(v)}`); }
    else if ((m = /^ldr q\d+, \[x(\d+)(?:, #0x([0-9a-f]+))?\]$/.exec(t)) && regs.has(+m[1])) {
      const b = image(regs.get(+m[1])! + parseInt(m[2] ?? "0", 16), 16);
      if (b) notes.set(rel, [...b].map((c) => c.toString(16).padStart(2, "0")).join(" "));
    } else if ((m = /^(?!st|cmp|b|cb|tb)\S+ [wx](\d+)\b/.exec(t))) regs.delete(+m[1]);
  }
  // a dense switch: sub index, char, #first; ldrb entry, [table, index]; target = anchor + 4 * entry
  for (const [br, anchor, count] of f.jt) {
    const base = /^adr x\d+, 0x([0-9a-f]+)/.exec(text.get(anchor) ?? ""), load = f.ins.filter(([r]) => r < br).map(([, t]) => /^ldrb w\d+, \[x(\d+), x(\d+)\]$/.exec(t)).findLast(Boolean);
    const first = load && f.ins.map(([, t]) => new RegExp(`^sub w${load[2]}, w\\d+, #0x([0-9a-f]+)$`).exec(t)).find(Boolean);
    const setup = load && f.ins.map(([, t]) => new RegExp(`^adr x${load[1]}, 0x([0-9a-f]+)`).exec(t)).find(Boolean);
    const table = setup && image(parseInt(setup[1], 16), count);
    if (!base || !first || !table) continue;
    table.forEach((e, i) => {
      const at = parseInt(base[1], 16) - f.entry + 4 * e;
      cases.set(at, [...(cases.get(at) ?? []), String.fromCharCode(parseInt(first[1], 16) + i)]);
    });
  }
  return { notes, cases };
}

function showFunction(name: string, boomPc?: number) {
  const f = funcs.find((x) => x.name === name);
  if (!f) return;
  ($("fn") as HTMLSelectElement).value = String(f.idx);
  current = f;
  const code = decode(assets.wasm.subarray(f.start, f.end), (i) => "$" + (names.get(i) ?? ["linux_syscall", "trap", "umulh", "smulh"][i] ?? `f${i}`)).map((w) => ({ ...w, text: wasmText(w.text) }));
  // each mark owns the Wasm up to the next one
  const marks: [number, number][] = [];
  for (let i = 0; i < f.pairs.length; i += 2) marks.push([f.pairs[i + 1], f.pairs[i]]);
  marks.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const size = new Map<number, number>(), owner: number[] = [];
  let mi = -1;
  code.forEach((w, k) => {
    while (mi + 1 < marks.length && marks[mi + 1][0] <= w.off) mi++;
    const pc = mi < 0 ? -1 : marks[mi][1];
    owner.push(pc);
    size.set(pc, (size.get(pc) ?? 0) + (code[k + 1]?.off ?? f.end - f.start) - w.off);
  });

  // left: instructions in address order; a thin line between basic blocks
  const { notes, cases } = annotate(f);
  const starts = new Set(f.bb.map((b) => b[0])), loops = new Set(f.bb.filter((b) => b[3]).map((b) => b[0]));
  const tables = new Map(f.jt.map((t) => [t[0], t[2]]));
  const hue = new Map<number, number>([[-1, 0]]);
  let left = size.has(-1) ? `<div class="r" data-pc="-1" data-h="0" role="option" id="a-1"><span class="ad"></span><span class="ia note">function entry</span></div>` : "";
  f.ins.forEach(([rel, t], i) => {
    hue.set(rel, size.get(rel) ? (i % 6) + 1 : 0);
    const label = [cases.has(rel) ? `case ${cases.get(rel)!.map((c) => `'${c}'`).join(", ")}` : "", loops.has(rel) ? "loop" : ""].filter(Boolean).join(" · ");
    if (label) left += `<div class="r b-label" role="presentation">${esc(label)}</div>`;
    // "0x1010e88 <put>" → "put", and "0x1010948 <phase_2_jumptable+0x20>" → "0x1010948"
    const s = t.replace(/(0x[0-9a-f]+) <([^>]+)>/, (_, a, sym) => (sym.includes("+") ? a : sym));
    left += `<div class="r${starts.has(rel) && i && !label ? " b-new" : ""}${f.entry + rel === boomPc ? " b-boom" : ""}" data-pc="${rel}" data-h="${hue.get(rel)}" role="option" id="a${rel}"><span class="ad">${hex(f.entry + rel)}</span><span class="ia">${esc(s)}</span>${tables.has(rel) ? `<b class="tag jt">${tables.get(rel)} targets</b>` : ""}${f.entry + rel === boomPc ? '<b class="tag b-bang">detonated here</b>' : ""}</div>`;
    if (notes.has(rel)) left += `<div class="r b-note" data-pc="${rel}" data-h="${hue.get(rel)}" role="presentation">${esc(notes.get(rel)!)}</div>`;
  });
  $("a64").innerHTML = left;
  $("wasm").innerHTML = code.map((w, k) => `<div class="r k-${isSimd(w.text) ? "simd" : w.kind}" data-pc="${owner[k]}" data-h="${hue.get(owner[k]) ?? 0}"><span class="ad">${hex(f.start + w.off)}</span><span class="ia">${"  ".repeat(Math.max(0, Math.min(w.depth - 1, 6)))}${esc(w.text)}</span></div>`).join("");

  view = { a64: new Map(), wasm: new Map(), pcs: f.ins.map(([rel]) => rel) };
  for (const el of $("a64").querySelectorAll<HTMLElement>('[role="option"]')) view.a64.set(+el.dataset.pc!, el);
  for (const el of $("wasm").children as Iterable<HTMLElement>) { const pc = +el.dataset.pc!; view.wasm.set(pc, [...(view.wasm.get(pc) ?? []), el]); }

  const simd = code.filter((w) => isSimd(w.text)).length, br = code.filter((w) => w.text.startsWith("br_table")).length;
  $("facts").innerHTML = [
    `<li>${f.ins.length} arm64 → ${code.length} Wasm instructions, ${fmtB(f.end - f.start)}</li>`,
    ...f.jt.map((t) => `<li class="tag jt">br → br_table, ${t[2]} targets</li>`),
    simd ? `<li class="tag b-simd">NEON → ${simd} v128 instructions</li>` : "",
  ].join("");

  $("a64").scrollTop = $("wasm").scrollTop = 0;
  const p = PHASES.find((p) => p.fn === name);
  const first = boomPc !== undefined && view.a64.has(boomPc - f.entry) ? boomPc - f.entry : p && f.ins.find(([, t]) => p.show.test(t))?.[0];
  picked = null;
  link(first ?? f.ins[0][0], true, true);
  state.view = { fn: f.name, a64: f.ins.length, wasm: code.length, unknown: code.filter((w) => /^(\?\?|simd\.op_)/.test(w.text)).length, tables: f.jt.length, brTables: br, simd, cases: cases.size };
}

/** scroll only inside the pane, and only if the row and up to five more of its group are not visible */
function reveal(pane: HTMLElement, row: HTMLElement, group = 1) {
  const top = row.offsetTop, h = pane.clientHeight;
  if (top < pane.scrollTop || top + row.offsetHeight * Math.min(group, 6) > pane.scrollTop + h) pane.scrollTop = Math.max(0, top - h / 3);
}
/** highlight one arm64 instruction and the Wasm it became */
function link(pc: number, scrollWasm: boolean, scrollA64: boolean) {
  if (pc !== picked) {
    for (const el of document.querySelectorAll(".b-pane .hl")) el.classList.remove("hl");
    for (const el of document.querySelectorAll(`.b-pane [data-pc="${pc}"]`)) el.classList.add("hl");
    view.a64.get(picked ?? NaN)?.removeAttribute("aria-selected");
    const a = view.a64.get(pc);
    a?.setAttribute("aria-selected", "true");
    if (a) $("a64").setAttribute("aria-activedescendant", a.id); else $("a64").removeAttribute("aria-activedescendant");
    picked = pc;
  }
  const a = view.a64.get(pc), rows = view.wasm.get(pc) ?? [];
  // a br_table comes after one "block" per target: show the table itself
  const w = rows.find((el) => el.textContent!.includes("br_table")) ?? rows[0];
  if (scrollA64 && a) reveal($("a64"), a);
  if (scrollWasm && w) reveal($("wasm"), w, rows.length - rows.indexOf(w));
}
let dwell = 0;
for (const side of ["a64", "wasm"] as const) {
  const pane = $(side), left = side === "a64";
  const at = (e: Event) => (e.target as HTMLElement).closest<HTMLElement>("[data-pc]")?.dataset.pc;
  pane.addEventListener("mouseover", (e) => {
    const pc = at(e);
    if (pc === undefined) return;
    link(+pc, false, false);
    clearTimeout(dwell);
    dwell = setTimeout(() => link(+pc, left, !left), 90) as unknown as number;
  });
  pane.addEventListener("mouseleave", () => clearTimeout(dwell));
  pane.addEventListener("click", (e) => { const pc = at(e); if (pc !== undefined) { clearTimeout(dwell); link(+pc, left, !left); } });
}
$("a64").addEventListener("keydown", (e) => {
  const d = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (!d) return;
  e.preventDefault();
  const i = view.pcs.indexOf(picked ?? -1), pc = view.pcs[Math.max(0, Math.min(view.pcs.length - 1, i + d))];
  link(pc, true, true);
});

// ---------------------------------------------------------------- pane 3: system calls
function renderSyscalls(toEnd = false) {
  const startup = ($("startup") as HTMLInputElement).checked;
  const all = (last?.events ?? []).filter((e): e is SysEvent => e.k === "sys"), rows = all.filter((e) => startup || e.phase > 0);
  // without cross-origin isolation, browsers round timers to 0.1 ms or more
  const time = (us: number) => (globalThis.crossOriginIsolated && us < 100000 ? `${us.toLocaleString("en-US")} µs` : `${(us / 1000).toFixed(1)} ms`);
  let group = -1, html = "";
  for (const e of rows) {
    if (e.phase !== group) { group = e.phase; html += `<tr class="g"><th colspan="4" scope="rowgroup">${group ? `Phase ${group}${group < phase && phase <= 4 ? ", replayed" : ""}` : "libc startup"}</th></tr>`; }
    html += `<tr${e.failed ? ' class="bad"' : ""}><td>${time(e.us)}</td><td>${e.nr}</td><td><b>${esc(e.name)}</b>(${esc(e.args)})</td><td>${esc(e.ret)}</td></tr>`;
  }
  document.querySelector("#sys tbody")!.innerHTML = html;
  $("sys-count").textContent = `${rows.length} calls`;
  if (toEnd) $("sys").scrollTop = $("sys").scrollHeight;
  state.syscalls = all.map((e) => `${e.name}(${e.args}) = ${e.ret}`);
}

// ---------------------------------------------------------------- controls
const guess = $<HTMLInputElement>("guess");
const canHover = matchMedia("(hover: hover)").matches; // on a phone, focusing the input opens the keyboard
async function submit(line: string) {
  if (busy || phase > 4) return;
  if (!line) { guess.focus(); return; }
  await play([...solved, line]);
  if (!last) return;
  if (last.code > 10 && last.code <= 14) guess.select(); else guess.value = "";
  if (canHover && phase <= 4) guess.focus({ preventScroll: true });
}
$("form").addEventListener("submit", (e) => { e.preventDefault(); void submit(guess.value); });
$("solve").addEventListener("click", async () => {
  if (busy || phase > 4) return;
  await submit(PHASES[phase - 1].answer);
  // stay on the button, so that a second press solves the next phase
  if (phase <= 4) $("solve").focus({ preventScroll: true }); else $("share").focus({ preventScroll: true });
});
$("hint").addEventListener("click", () => showHint($("hint").getAttribute("aria-expanded") !== "true"));
$("reset").addEventListener("click", async () => { if (busy) return; guess.value = ""; await play([]); if (canHover) guess.focus({ preventScroll: true }); });
$("blast").addEventListener("click", (e) => {
  const pc = (e.target as HTMLElement).closest<HTMLElement>("[data-pc]")?.dataset.pc;
  if (pc === undefined) return;
  showFunction(PHASES[Math.min(phase, 4) - 1].fn, +pc);
  $("a64").scrollIntoView({ block: "nearest" });
});
$("startup").addEventListener("change", () => renderSyscalls());
$("fn").addEventListener("change", () => { const f = funcs.find((f) => String(f.idx) === ($("fn") as HTMLSelectElement).value); if (f) showFunction(f.name); });
$("steps").addEventListener("click", (e) => { const b = (e.target as HTMLElement).closest<HTMLElement>("[data-fn]"); if (b && current) showFunction(b.dataset.fn!); });
let shareTimer = 0;
$("share").addEventListener("click", async () => {
  const url = location.href.replace(/#.*$/, "") + encodeHash(solved);
  let label = `Copied, ${url.length} bytes`;
  try { await navigator.clipboard.writeText(url); } catch { label = "Copy the address bar"; }
  $("share").textContent = label;
  clearTimeout(shareTimer);
  shareTimer = setTimeout(() => { $("share").textContent = "Share link"; }, 2400) as unknown as number;
});
addEventListener("hashchange", () => { if (!busy) void play(decodeHash(location.hash)); });

// ---------------------------------------------------------------- start
async function gzipSize(b: Uint8Array): Promise<number> {
  const s = new Blob([b as BlobPart]).stream().pipeThrough(new CompressionStream("gzip"));
  return (await new Response(s).arrayBuffer()).byteLength;
}
function fillSelect() {
  const own = ["explode_bomb", "main", "read_line", "parse_hex", "parse_dec", "put", "put_hex", "flush"];
  const group = (label: string, list: Fn[]) => `<optgroup label="${label}">${list.map((f) => `<option value="${f.idx}">${esc(f.name)}</option>`).join("")}</optgroup>`;
  const phases = PHASES.map((p) => p.fn);
  $("fn").innerHTML = group("Phases", funcs.filter((f) => phases.includes(f.name))) + group("Rest of bomb.c", funcs.filter((f) => own.includes(f.name))) + group("libc", funcs.filter((f) => !own.includes(f.name) && !phases.includes(f.name)));
  ($("fn") as HTMLSelectElement).disabled = false;
}
try {
  const at = (f: string) => fetchOk(new URL(`data/bomb/${f}`, document.baseURI).href);
  const bytes = async (f: string) => new Uint8Array(await (await at(f)).arrayBuffer());
  const [wasm, elf, meta, map] = await Promise.all([bytes("prog.wasm"), bytes("prog.elf"), at("meta.json").then((r) => r.json()), at("map.json").then((r) => r.json())]);
  assets = { wasm, elf, meta };
  funcs = map.funcs;
  names = new Map(funcs.map((f) => [f.idx, f.name]));
  fillSelect();
  await startWorker();
  await play(decodeHash(location.hash));
  if (canHover && phase <= 4) guess.focus({ preventScroll: true });
  if (typeof CompressionStream === "function") $("m-size").textContent = `${((await gzipSize(wasm)) / 1000).toFixed(1)} KB`;
  else $("m-size").parentElement!.hidden = true;
} catch (e) { fail(e); }
