// The translation view: one function of a translated program, arm64 (grouped by the basic blocks tiru recovered)
// next to the Wasm tiru emitted for it. Data comes from `tiru --map` (built into data/<prog>/map/ by web/build.ts):
// per-instruction guest pc → Wasm offset marks, glue spans (register flushes/reloads around calls, the return-pc
// check, entry loads), blocks with successors and loop headers, and the resolved jump tables.
// Hovering a row highlights its counterpart; clicking scrolls the other side to it. Both panes use windowed
// virtualization (only visible rows ± overscan stay in the DOM), so 90,000-instruction functions stay fast.
import { fetchOk } from "./net.ts";

type IndexRow = [idx: number, name: string, entry: number, insns: number, bytes: number, blocks: number, tables: number, irr: number, glue: number, shard: number];
interface Fn { idx: number; entry: number; name: string; start: number; end: number; pairs: number[]; spans: number[]; bb: [number | null, number | null, string, number, number[]][]; jt: number[][]; irr: number; dispatch: number; ins: [number, string][]; body?: string }

// ---------------------------------------------------------------- Wasm decoder for the opcodes tiru emits
const NUM = ("i32.eqz i32.eq i32.ne i32.lt_s i32.lt_u i32.gt_s i32.gt_u i32.le_s i32.le_u i32.ge_s i32.ge_u " +
  "i64.eqz i64.eq i64.ne i64.lt_s i64.lt_u i64.gt_s i64.gt_u i64.le_s i64.le_u i64.ge_s i64.ge_u " +
  "f32.eq f32.ne f32.lt f32.gt f32.le f32.ge f64.eq f64.ne f64.lt f64.gt f64.le f64.ge " +
  "i32.clz i32.ctz i32.popcnt i32.add i32.sub i32.mul i32.div_s i32.div_u i32.rem_s i32.rem_u i32.and i32.or i32.xor i32.shl i32.shr_s i32.shr_u i32.rotl i32.rotr " +
  "i64.clz i64.ctz i64.popcnt i64.add i64.sub i64.mul i64.div_s i64.div_u i64.rem_s i64.rem_u i64.and i64.or i64.xor i64.shl i64.shr_s i64.shr_u i64.rotl i64.rotr " +
  "f32.abs f32.neg f32.ceil f32.floor f32.trunc f32.nearest f32.sqrt f32.add f32.sub f32.mul f32.div f32.min f32.max f32.copysign " +
  "f64.abs f64.neg f64.ceil f64.floor f64.trunc f64.nearest f64.sqrt f64.add f64.sub f64.mul f64.div f64.min f64.max f64.copysign " +
  "i32.wrap_i64 i32.trunc_f32_s i32.trunc_f32_u i32.trunc_f64_s i32.trunc_f64_u i64.extend_i32_s i64.extend_i32_u i64.trunc_f32_s i64.trunc_f32_u i64.trunc_f64_s i64.trunc_f64_u " +
  "f32.convert_i32_s f32.convert_i32_u f32.convert_i64_s f32.convert_i64_u f32.demote_f64 f64.convert_i32_s f64.convert_i32_u f64.convert_i64_s f64.convert_i64_u f64.promote_f32 " +
  "i32.reinterpret_f32 i64.reinterpret_f64 f32.reinterpret_i32 f64.reinterpret_i64 i32.extend8_s i32.extend16_s i64.extend8_s i64.extend16_s i64.extend32_s").split(" ");
const MEM = "i32.load i64.load f32.load f64.load i32.load8_s i32.load8_u i32.load16_s i32.load16_u i64.load8_s i64.load8_u i64.load16_s i64.load16_u i64.load32_s i64.load32_u i32.store i64.store f32.store f64.store i32.store8 i32.store16 i64.store8 i64.store16 i64.store32".split(" ");
const VT: Record<number, string> = { 0x7f: "i32", 0x7e: "i64", 0x7d: "f32", 0x7c: "f64", 0x7b: "v128" };
/** tiru's globals: g0..g30 = x0..x30, g31 = sp, g100 = pc; the rest hold flags and vector-register halves */
const gname = (g: number) => (g < 31 ? `x${g}` : g === 31 ? "sp" : g === 100 ? "pc" : `g${g}`);

interface Ins { off: number; text: string; depth: number; kind: "ctl" | "call" | "glob" | "mem" | "" }
export function decode(b: Uint8Array, fnName: (i: number) => string): Ins[] {
  let p = 0;
  const u = () => { let r = 0, s = 0, x; do { x = b[p++]; r += (x & 0x7f) * 2 ** s; s += 7; } while (x & 0x80); return r; };
  const sl = () => { let r = 0n, s = 0n, x; do { x = b[p++]; r |= BigInt(x & 0x7f) << s; s += 7n; } while (x & 0x80); if (x & 0x40) r -= 1n << s; return r; };
  const ins: Ins[] = []; let depth = 1;
  for (let n = u(); n > 0; n--) { u(); p++; } // locals
  while (p < b.length) {
    const off = p; const op = b[p++]; let t: string; let kind: Ins["kind"] = "";
    if (op === 0x02 || op === 0x03 || op === 0x04) { const bt = b[p]; p++; ins.push({ off, text: ["block", "loop", "if"][op - 2] + (bt === 0x40 ? "" : ` (result ${VT[bt] ?? bt})`), depth: depth++, kind: "ctl" }); continue; }
    if (op === 0x05) { ins.push({ off, text: "else", depth: depth - 1, kind: "ctl" }); continue; }
    if (op === 0x0b) { depth--; ins.push({ off, text: "end", depth, kind: "ctl" }); continue; }
    if (op === 0x00) { t = "unreachable"; kind = "ctl"; } else if (op === 0x01) t = "nop"; else if (op === 0x0f) { t = "return"; kind = "ctl"; } else if (op === 0x1a) t = "drop"; else if (op === 0x1b) t = "select";
    else if (op === 0x0c) { t = `br ${u()}`; kind = "ctl"; } else if (op === 0x0d) { t = `br_if ${u()}`; kind = "ctl"; }
    else if (op === 0x0e) { const n = u(); const ls = []; for (let i = 0; i <= n; i++) ls.push(u()); t = `br_table [${ls.length > 10 ? ls.slice(0, 10).join(" ") + ` … ${ls.length} labels` : ls.join(" ")}]`; kind = "ctl"; }
    else if (op === 0x10) { t = `call ${fnName(u())}`; kind = "call"; } else if (op === 0x12) { t = `return_call ${fnName(u())}`; kind = "call"; }
    else if (op === 0x11 || op === 0x13) { u(); u(); t = op === 0x11 ? "call_indirect (guest pc → table)" : "return_call_indirect (guest pc → table)"; kind = "call"; }
    else if (op >= 0x20 && op <= 0x22) t = `${["local.get", "local.set", "local.tee"][op - 0x20]} ${u()}`;
    else if (op === 0x23 || op === 0x24) { t = `${op === 0x23 ? "global.get" : "global.set"} ${gname(u())}`; kind = "glob"; }
    else if (op >= 0x28 && op <= 0x3e) { u(); const o = u(); t = `${MEM[op - 0x28]}${o ? ` offset=${o}` : ""}`; kind = "mem"; }
    else if (op === 0x3f || op === 0x40) { p++; t = op === 0x3f ? "memory.size" : "memory.grow"; }
    else if (op === 0x41 || op === 0x42) { const v = sl(); t = `${op === 0x41 ? "i32" : "i64"}.const ${v > 4096n || v < -4096n ? "0x" + BigInt.asUintN(op === 0x41 ? 32 : 64, v).toString(16) : v}`; }
    else if (op === 0x43) { t = `f32.const ${new DataView(b.buffer, b.byteOffset + p, 4).getFloat32(0, true)}`; p += 4; }
    else if (op === 0x44) { t = `f64.const ${new DataView(b.buffer, b.byteOffset + p, 8).getFloat64(0, true)}`; p += 8; }
    else if (op >= 0x45 && op <= 0xc4) t = NUM[op - 0x45];
    else if (op === 0xfc) { const s = u(); t = s < 8 ? ["i32.trunc_sat_f32_s", "i32.trunc_sat_f32_u", "i32.trunc_sat_f64_s", "i32.trunc_sat_f64_u", "i64.trunc_sat_f32_s", "i64.trunc_sat_f32_u", "i64.trunc_sat_f64_s", "i64.trunc_sat_f64_u"][s] : s === 10 ? "memory.copy" : s === 11 ? "memory.fill" : `0xfc ${s}`; if (s === 10) p += 2; if (s === 11) p += 1; }
    else if (op === 0xfd) {
      const s = u();
      if (s <= 11 || s === 92 || s === 93) { u(); u(); t = s === 0 ? "v128.load" : s === 11 ? "v128.store" : `v128.load_ext_${s}`; kind = "mem"; }
      else if (s === 12 || s === 13) { p += 16; t = s === 12 ? "v128.const" : "i8x16.shuffle"; }
      else if (s >= 21 && s <= 34) { p += 1; t = ["i8x16.extract_lane_s", "i8x16.extract_lane_u", "i8x16.replace_lane", "i16x8.extract_lane_s", "i16x8.extract_lane_u", "i16x8.replace_lane", "i32x4.extract_lane", "i32x4.replace_lane", "i64x2.extract_lane", "i64x2.replace_lane", "f32x4.extract_lane", "f32x4.replace_lane", "f64x2.extract_lane", "f64x2.replace_lane"][s - 21]; }
      else if (s >= 84 && s <= 91) { u(); u(); p += 1; t = `v128.lane_mem_${s}`; kind = "mem"; }
      else t = s === 14 ? "i8x16.swizzle" : s === 0x105 ? "f32x4.relaxed_madd" : s === 0x107 ? "f64x2.relaxed_madd" : `simd.op_${s}`;
    } else t = `?? 0x${op.toString(16)}`;
    ins.push({ off, text: t, depth, kind });
  }
  return ins;
}

// ---------------------------------------------------------------- windowed virtual pane
const ROW = 20, OVERSCAN = 30;
class Pane {
  el: HTMLElement;
  rows: number;
  render: (i: number) => string;
  private spacer: HTMLElement;
  private win: HTMLElement;
  private first = -1;
  private last = -1;
  private hl = new Set<number>();
  private raf = 0;
  private ro: ResizeObserver | null = null;
  private onScroll: () => void;

  constructor(el: HTMLElement, rows: number, render: (i: number) => string) {
    this.el = el; this.rows = rows; this.render = render;
    el.textContent = "";
    el.scrollTop = 0;
    el.scrollLeft = 0;
    this.spacer = document.createElement("div");
    this.spacer.className = "vspacer";
    this.spacer.style.height = `${rows * ROW}px`;
    this.win = document.createElement("div");
    this.win.className = "vwin";
    this.spacer.append(this.win);
    el.append(this.spacer);

    this.onScroll = () => {
      if (this.raf) return;
      this.raf = requestAnimationFrame(() => { this.raf = 0; this.paint(); });
    };
    el.addEventListener("scroll", this.onScroll, { passive: true });
    if (typeof ResizeObserver !== "undefined") {
      this.ro = new ResizeObserver(() => this.paint());
      this.ro.observe(el);
    }
    this.paint();
  }

  private paint() {
    const h = this.el.clientHeight || 620;
    const first = Math.max(0, Math.floor(this.el.scrollTop / ROW) - OVERSCAN);
    const last = Math.min(this.rows, Math.ceil((this.el.scrollTop + h) / ROW) + OVERSCAN);
    if (first === this.first && last === this.last) return;
    const prevFirst = this.first, prevLast = this.last;
    const overlap = prevFirst >= 0 && first < prevLast && last > prevFirst;
    this.first = first; this.last = last;
    this.win.style.top = `${first * ROW}px`;
    if (overlap) {
      // Reuse existing DOM nodes in the overlapping window so a focused link/button stays
      // intact as long as its row remains within the rendered overscan window.
      for (let i = prevFirst; i < first; i++) this.win.firstElementChild?.remove();
      for (let i = last; i < prevLast; i++) this.win.lastElementChild?.remove();
      if (first < prevFirst) {
        let head = "";
        for (let i = first; i < prevFirst; i++) head += this.render(i);
        this.win.insertAdjacentHTML("afterbegin", head);
        for (const i of this.hl) if (i >= first && i < prevFirst) this.row(i)?.classList.add("hl");
      }
      if (last > prevLast) {
        let tail = "";
        for (let i = prevLast; i < last; i++) tail += this.render(i);
        this.win.insertAdjacentHTML("beforeend", tail);
        for (const i of this.hl) if (i >= prevLast && i < last) this.row(i)?.classList.add("hl");
      }
    } else {
      let html = "";
      for (let i = first; i < last; i++) html += this.render(i);
      this.win.innerHTML = html;
      for (const i of this.hl) if (i >= first && i < last) this.row(i)?.classList.add("hl");
    }
  }

  row(i: number): HTMLElement | null {
    if (i < this.first || i >= this.last) return null;
    return (this.win.children[i - this.first] as HTMLElement) ?? null;
  }

  highlight(rows: number[]) {
    for (const i of this.hl) this.row(i)?.classList.remove("hl");
    this.hl = new Set(rows);
    for (const i of rows) this.row(i)?.classList.add("hl");
  }

  visible(i: number) {
    const top = i * ROW;
    return top >= this.el.scrollTop && top + ROW <= this.el.scrollTop + this.el.clientHeight;
  }

  scrollTo(i: number) {
    const top = Math.max(0, i * ROW - this.el.clientHeight / 3);
    const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
    this.el.scrollTo({ top, behavior: reduced ? "auto" : "smooth" });
  }

  /** Scroll directly to row `i`, ensure it is painted, and move keyboard focus onto it so jumps never drop focus to <body>. */
  scrollToAndFocus(i: number) {
    const top = Math.max(0, i * ROW - this.el.clientHeight / 3);
    this.el.scrollTop = top;
    this.paint();
    const target = this.row(i);
    if (target) {
      target.tabIndex = -1;
      target.focus({ preventScroll: true });
    }
  }

  destroy() {
    this.el.removeEventListener("scroll", this.onScroll);
    if (this.raf) { cancelAnimationFrame(this.raf); this.raf = 0; }
    this.ro?.disconnect();
    this.el.onmouseover = null;
    this.el.onmouseleave = null;
    this.el.onclick = null;
    this.el.textContent = "";
  }
}

// ---------------------------------------------------------------- the view
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const hex = (n: number) => n.toString(16);
const MAX_INDENT = 10;
const GLUE = ["", "flush", "reload", "pccheck", "entry"];
const GLUE_LABEL = ["", "register flush", "register reload", "return-pc check", "entry load"];
const TERM: Record<string, string> = { j: "jump", c: "conditional", t: "jump table", i: "indirect tail jump", r: "return", x: "trap", h: "halt", s: "switch", tj: "to shared dispatch" };

export class XlateView {
  private root: HTMLElement;
  private prog = "";
  private currentIdx = -1;
  private index: IndexRow[] = [];
  private shards = new Map<number, Promise<Fn[]>>();
  private wasmBufs = new Map<string, Promise<Uint8Array>>();
  private names = new Map<number, string>();
  private panes: Pane[] = [];
  private openReq = 0;
  private showReq = 0;
  private dwell = 0;
  private q: (s: string) => HTMLElement;

  constructor(root: HTMLElement) {
    this.root = root; this.q = (s) => root.querySelector(s) as HTMLElement;
    (this.q(".x-search") as HTMLInputElement).addEventListener("input", () => this.list());
    (this.q(".x-filter") as HTMLSelectElement).addEventListener("change", () => this.list());
    this.q(".x-list").addEventListener("click", (e) => {
      const btn = (e.target as HTMLElement).closest("[data-idx]") as HTMLElement | null;
      if (btn) void this.show(+btn.dataset.idx!);
    });
  }

  private clearDwell() {
    if (this.dwell) { clearTimeout(this.dwell); this.dwell = 0; }
  }

  async open(prog: string, fn?: string) {
    const req = ++this.openReq;
    this.showReq++;
    this.clearDwell();
    try {
      if (prog !== this.prog) {
        this.q(".x-list").innerHTML = `<li class="muted x-msg">loading ${esc(prog)} map…</li>`;
        const idxData: IndexRow[] = await fetchOk(`data/${prog}/map/index.json`).then((r) => r.json());
        if (req !== this.openReq) return;
        this.prog = prog;
        this.currentIdx = -1;
        this.shards.clear();
        this.index = idxData;
        this.names = new Map(this.index.map((r) => [r[0], r[1]]));
      }
      this.list();
      const pick = this.index.find((r) => r[1] === fn) ?? this.pickDefault();
      if (pick) await this.show(pick[0]);
    } catch (e) {
      if (req !== this.openReq) return;
      this.prog = "";
      this.currentIdx = -1;
      this.index = [];
      this.names.clear();
      this.shards.clear();
      for (const p of this.panes) p.destroy();
      this.panes = [];
      this.q(".x-count").textContent = "";
      this.q(".x-facts").innerHTML = "";
      this.q(".x-list").innerHTML = `<li class="x-msg err">could not load ${esc(prog)} map (${esc(e instanceof Error ? e.message : String(e))})</li>`;
      this.q(".x-title").innerHTML = `<span class="err">failed to load map</span>`;
    }
  }

  /** a mid-sized function with a resolved jump table, to show the interesting parts at once */
  private pickDefault(): IndexRow {
    const pref: Record<string, string> = { lua: "luaV_finishOp", sqlite3: "sqlite3VdbeSerialGet", jq: "sub_4f0b30", qjs: "JS_CallInternal" };
    return this.index.find((r) => r[1] === pref[this.prog]) ?? this.index.filter((r) => r[6] > 0 && r[3] > 40 && r[3] < 160).sort((a, b) => a[3] - b[3])[0] ?? this.index[0];
  }

  private list() {
    const s = (this.q(".x-search") as HTMLInputElement).value.trim().toLowerCase();
    const f = (this.q(".x-filter") as HTMLSelectElement).value;
    let rows = this.index.filter((r) => (!s || r[1].toLowerCase().includes(s) || hex(r[2]).includes(s.replace(/^0x/, ""))) && (f !== "jt" || r[6] > 0) && (f !== "irr" || r[7] > 0));
    rows = rows.sort((a, b) => (f === "glue" ? b[8] / Math.max(1, b[4]) - a[8] / Math.max(1, a[4]) : b[4] - a[4]));
    const shown = rows.slice(0, 250);
    this.q(".x-count").textContent = `${rows.length} of ${this.index.length} functions${rows.length > shown.length ? ", largest 250 shown" : ""}`;
    this.q(".x-list").innerHTML = shown.map((r) => {
      const on = r[0] === this.currentIdx;
      return `<li class="${on ? "on" : ""}"><button type="button" data-idx="${r[0]}" aria-current="${on ? "true" : "false"}"><span class="fn">${esc(r[1])}</span><span class="sz">${r[3]} → ${fmtB(r[4])}${r[6] ? ' <b class="tag jt">JT</b>' : ""}${r[7] ? ' <b class="tag irr">IRR</b>' : ""}</span></button></li>`;
    }).join("");
  }

  private shard(prog: string, n: number) {
    if (!this.shards.has(n)) {
      const p = fetchOk(`data/${prog}/map/${n}.json`).then((r) => r.json()).catch((e) => {
        if (this.prog === prog) this.shards.delete(n);
        throw e;
      });
      this.shards.set(n, p);
    }
    return this.shards.get(n)!;
  }

  private wasmBytes(prog: string): Promise<Uint8Array> {
    if (!this.wasmBufs.has(prog)) {
      const p = fetchOk(`data/${prog}/prog.wasm`).then((r) => r.arrayBuffer()).then((b) => new Uint8Array(b)).catch((e) => {
        this.wasmBufs.delete(prog);
        throw e;
      });
      this.wasmBufs.set(prog, p);
    }
    return this.wasmBufs.get(prog)!;
  }

  async show(idx: number) {
    const req = ++this.showReq;
    const prog = this.prog;
    this.clearDwell();
    const row = this.index.find((r) => r[0] === idx);
    if (!row) return;
    let f: Fn | undefined;
    let body: Uint8Array;
    try {
      const list = await this.shard(prog, row[9]);
      if (req !== this.showReq || prog !== this.prog) return;
      f = list.find((x) => x.idx === idx);
      if (!f) return;
      if (f.body) {
        body = Uint8Array.from(atob(f.body), (c) => c.charCodeAt(0));
      } else {
        const full = await this.wasmBytes(prog);
        if (req !== this.showReq || prog !== this.prog) return;
        body = full.subarray(f.start, f.end);
      }
    } catch (e) {
      if (req !== this.showReq) return;
      this.q(".x-title").innerHTML = `<span class="err">failed to load ${esc(row[1])}: ${esc(e instanceof Error ? e.message : String(e))}</span>`;
      return;
    }

    this.currentIdx = idx;
    for (const btn of this.root.querySelectorAll<HTMLElement>(".x-list [data-idx]")) {
      const on = btn.dataset.idx === String(idx);
      btn.setAttribute("aria-current", String(on));
      btn.parentElement?.classList.toggle("on", on);
    }

    const ins = decode(body, (i) => "$" + (this.names.get(i) ?? (i === 0 ? "sys (Linux system call)" : i === 1 ? "trap" : i === 2 ? "umulh" : i === 3 ? "smulh" : `f${i}`)));
    // marks: each owns the Wasm bytes up to the next mark (in offset order)
    const marks: { pc: number; off: number }[] = [];
    for (let i = 0; i < f.pairs.length; i += 2) marks.push({ pc: f.pairs[i], off: f.pairs[i + 1] });
    marks.sort((a, b) => a.off - b.off || a.pc - b.pc);
    // O(N + S) precomputed glue map across sorted spans
    const glueMap = new Uint8Array(ins.length);
    if (f.spans.length) {
      const sp: [number, number, number][] = [];
      for (let i = 0; i < f.spans.length; i += 3) sp.push([f.spans[i], f.spans[i + 1], f.spans[i + 2]]);
      sp.sort((a, b) => a[0] - b[0]);
      let si = 0;
      for (let k = 0; k < ins.length; k++) {
        const off = ins[k].off;
        while (si < sp.length && sp[si][1] <= off) si++;
        if (si < sp.length && off >= sp[si][0] && off < sp[si][1]) glueMap[k] = sp[si][2];
      }
    }
    const owner: number[] = []; const wasmRowsOf = new Map<number, number[]>(); const bytesOf = new Map<number, number>();
    let mi = -1;
    ins.forEach((w, k) => {
      while (mi + 1 < marks.length && marks[mi + 1].off <= w.off) mi++;
      const pc = mi < 0 ? -1 : marks[mi].pc; owner.push(pc);
      if (!wasmRowsOf.has(pc)) wasmRowsOf.set(pc, []); wasmRowsOf.get(pc)!.push(k);
      const next = ins[k + 1]?.off ?? body.length; bytesOf.set(pc, (bytesOf.get(pc) ?? 0) + next - w.off);
    });
    const text = new Map(f.ins);
    const jtAt = new Map(f.jt.map((t) => [t[0], t])); const anchorAt = new Map(f.jt.map((t) => [t[1], t]));
    // left rows: blocks in address order
    type L = { pc: number | null; block?: number };
    const left: L[] = [];
    const order = f.bb.map((b, k) => [k, b] as const).filter(([, b]) => b[0] !== null).sort((a, b) => a[1][0]! - b[1][0]!);
    const added = f.bb.length - order.length;
    if (wasmRowsOf.has(-1)) left.push({ pc: -1 });
    for (const [k, b] of order) { left.push({ pc: null, block: k }); for (let a = b[0]!; a < b[1]!; a += 4) left.push({ pc: a }); }
    const leftRowOf = new Map<number, number>(); left.forEach((l, i) => { if (l.pc !== null) leftRowOf.set(l.pc, i); });
    const blockOfStart = new Map(order.map(([k, b]) => [k, b[0]!]));
    const tag = (t: number[]) => `<b class="tag jt" title="resolved jump table: ${t[2]} targets${t[3] & 2 ? ", bounds check found" : ""}${t[3] & 4 ? ", base hoisted out of the loop" : ""}${t[3] & 1 ? ", label set (computed goto)" : ""}${t[3] & 16 ? ", routed through one shared dispatch block" : ""}">jump table · ${t[2]} targets${t[3] & 16 ? " · shared" : ""}</b>`;
    const renderL = (i: number) => {
      const l = left[i];
      if (l.pc === null) {
        const b = f!.bb[l.block!]; const succ = b[4].map((s) => blockOfStart.has(s) ? `<button type="button" class="bl-link" data-goto="${blockOfStart.get(s)}">B${s}</button>` : `B${s}*`).join(" ");
        return `<div class="r bh"><span class="bl">B${l.block}</span>${b[3] ? ' <b class="tag loop">loop header</b>' : ""} <span class="muted">${TERM[b[2]] ?? b[2]}${succ ? " → " : ""}</span>${succ}</div>`;
      }
      if (l.pc === -1) return `<div class="r" data-pc="-1"><span class="ad"></span><span class="note">function entry</span><span class="by">${bytesOf.get(-1) ?? 0} B</span></div>`;
      const by = bytesOf.get(l.pc) ?? 0; const t = jtAt.get(l.pc), an = anchorAt.get(l.pc);
      return `<div class="r${by ? "" : " fused"}" data-pc="${l.pc}"><span class="ad">${hex(f!.entry + l.pc)}</span><span class="ia">${esc(text.get(l.pc) ?? "?")}</span>${t ? tag(t) : ""}${an && !t ? '<b class="tag jt" title="loads the jump-table entry">table load</b>' : ""}<span class="by">${by ? by + " B" : "fused"}</span></div>`;
    };
    const renderW = (k: number) => {
      const w = ins[k]; const g = glueMap[k];
      const d = Math.max(0, w.depth - 1);
      const indent = "  ".repeat(Math.min(d, MAX_INDENT));
      const dp = d > MAX_INDENT ? `<span class="dp" title="nesting depth ${d}">d${d}</span> ` : "";
      return `<div class="r w ${GLUE[g]} k-${w.kind}" data-k="${k}" data-pc="${owner[k]}"${g ? ` title="${GLUE_LABEL[g]}"` : ""}><span class="ad">${hex(f!.start + w.off)}</span><span class="ia">${indent}${dp}${esc(w.text)}</span></div>`;
    };
    for (const p of this.panes) p.destroy();
    const pl = new Pane(this.q(".x-left"), left.length, renderL), pw = new Pane(this.q(".x-wasm"), ins.length, renderW);
    this.panes = [pl, pw];
    const link = (pc: number, scroll: "l" | "w" | null) => {
      const ws = wasmRowsOf.get(pc) ?? []; const lr = leftRowOf.get(pc);
      pw.highlight(ws); pl.highlight(lr === undefined ? [] : [lr]);
      if (scroll === "w" && ws.length) pw.scrollTo(ws[0]);
      if (scroll === "l" && lr !== undefined) pl.scrollTo(lr);
    };
    // hover highlights; if the counterpart is out of view, the other pane follows after a short dwell
    for (const [el, side] of [[pl.el, "w"], [pw.el, "l"]] as const) {
      el.onmouseover = (e) => {
        const r = (e.target as HTMLElement).closest("[data-pc]") as HTMLElement | null; if (!r) return;
        const pc = +r.dataset.pc!; link(pc, null); this.clearDwell();
        this.dwell = setTimeout(() => {
          this.dwell = 0;
          if (req !== this.showReq) return;
          const other = side === "w" ? pw : pl;
          const rows = side === "w" ? wasmRowsOf.get(pc) ?? [] : [leftRowOf.get(pc)].filter((x) => x !== undefined) as number[];
          if (rows.length && !rows.some((i) => other.visible(i))) other.el.scrollTo({ top: Math.max(0, rows[0] * ROW - other.el.clientHeight / 3) });
        }, 180) as unknown as number;
      };
      el.onmouseleave = () => this.clearDwell();
      el.onclick = (e) => {
        const a = (e.target as HTMLElement).closest("[data-goto]") as HTMLElement | null;
        if (a) {
          const pc = +a.dataset.goto!;
          const lr = leftRowOf.get(pc);
          if (lr !== undefined) {
            link(pc, null);
            const targetRow = lr > 0 && left[lr - 1].pc === null ? lr - 1 : lr;
            pl.scrollToAndFocus(targetRow);
          }
          return;
        }
        const r = (e.target as HTMLElement).closest("[data-pc]") as HTMLElement | null; if (r) link(+r.dataset.pc!, side);
      };
    }
    // summary
    const glue = [0, 0, 0, 0, 0]; for (let i = 0; i < f.spans.length; i += 3) glue[f.spans[i + 2]] += f.spans[i + 1] - f.spans[i];
    const code = body.length, g = glue.reduce((a, b) => a + b, 0);
    const loops = f.bb.filter((b) => b[3]).length;
    this.q(".x-title").innerHTML = `<b>${esc(f.name)}</b> <span class="muted">0x${hex(f.entry)} · wasm func ${f.idx} · module offset 0x${hex(f.start)}</span>`;
    this.q(".x-facts").innerHTML = [
      `${row[3].toLocaleString()} arm64 instructions → ${ins.length.toLocaleString()} Wasm instructions (${fmtB(code)})`,
      `${order.length} basic blocks${added ? ` (+${added} added by the translator)` : ""}, ${loops} loop header${loops === 1 ? "" : "s"}`,
      f.jt.length ? `${f.jt.length} resolved jump table${f.jt.length > 1 ? "s" : ""}` : "no jump tables",
      f.irr ? "irreducible control flow, repaired" : "reducible",
      `register-sync glue: ${(code ? (100 * g / code) : 0).toFixed(0)}% of bytes (flush ${fmtB(glue[1])}, reload ${fmtB(glue[2] + glue[4])}, pc check ${fmtB(glue[3])})`,
    ].map((s) => `<li>${s}</li>`).join("");
    (globalThis as any).xlateReady = { prog: this.prog, fn: f.name, left: left.length, wasm: ins.length, unknown: ins.filter((i) => i.text.startsWith("??")).length, depth: ins.at(-1)?.depth };
  }
}
export const fmtB = (n: number) => (n >= 1e6 ? `${(n / 1e6).toFixed(2)} MB` : n >= 1e4 ? `${(n / 1e3).toFixed(0)} KB` : n >= 1e3 ? `${(n / 1e3).toFixed(1)} KB` : `${n} B`);
