// arm64 <-> Wasm side-by-side prototype. Uses tiru's --map output to line up each guest instruction with the
// Wasm bytes emitted for it, decodes those bytes (small decoder for the opcodes tiru emits), and shows the
// arm64 text from llvm-objdump (precomputed: work/lua.dis.txt).
interface MapFunc { idx: number; entry: number; name: string; start: number; end: number; blocks: number; pairs: number[] }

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

/** guest register names for tiru's globals (g0..g30 = x0..x30, g31 = sp, others are flags/pc/vector halves) */
const gname = (g: number) => (g < 31 ? `x${g}` : g === 31 ? "sp" : g === 100 ? "pc" : `g${g}`);

interface Ins { off: number; text: string; depth: number }
function decode(b: Uint8Array, start: number, end: number): { ins: Ins[]; bodyStart: number } {
  let p = start;
  const u = () => { let r = 0, s = 0, x; do { x = b[p++]; r += (x & 0x7f) * 2 ** s; s += 7; } while (x & 0x80); return r; };
  const sl = () => { let r = 0n, s = 0n, x; do { x = b[p++]; r |= BigInt(x & 0x7f) << s; s += 7n; } while (x & 0x80); if (x & 0x40) r -= 1n << s; return r; };
  const ins: Ins[] = []; let depth = 1;
  for (let n = u(); n > 0; n--) { u(); p++; } // locals
  const bodyStart = p;
  while (p < end) {
    const off = p; const op = b[p++]; let t: string;
    if (op === 0x02 || op === 0x03 || op === 0x04) { const bt = b[p]; p++; t = ["block", "loop", "if"][op - 2] + (bt === 0x40 ? "" : ` (result ${VT[bt] ?? bt})`); ins.push({ off, text: t, depth: depth++ }); continue; }
    if (op === 0x05) { ins.push({ off, text: "else", depth: depth - 1 }); continue; }
    if (op === 0x0b) { depth--; ins.push({ off, text: "end", depth }); continue; }
    if (op === 0x00) t = "unreachable"; else if (op === 0x01) t = "nop"; else if (op === 0x0f) t = "return"; else if (op === 0x1a) t = "drop"; else if (op === 0x1b) t = "select";
    else if (op === 0x0c) t = `br ${u()}`; else if (op === 0x0d) t = `br_if ${u()}`;
    else if (op === 0x0e) { const n = u(); const ls = []; for (let i = 0; i <= n; i++) ls.push(u()); t = `br_table [${ls.length > 12 ? ls.slice(0, 12).join(" ") + " …" : ls.join(" ")}]`; }
    else if (op === 0x10) t = `call ${fnName(u())}`; else if (op === 0x12) t = `return_call ${fnName(u())}`;
    else if (op === 0x11 || op === 0x13) { u(); u(); t = op === 0x11 ? "call_indirect (guest pc → table)" : "return_call_indirect"; }
    else if (op >= 0x20 && op <= 0x22) t = `${["local.get", "local.set", "local.tee"][op - 0x20]} ${u()}`;
    else if (op === 0x23 || op === 0x24) t = `${op === 0x23 ? "global.get" : "global.set"} ${gname(u())}`;
    else if (op >= 0x28 && op <= 0x3e) { u(); const o = u(); t = `${MEM[op - 0x28]}${o ? ` offset=${o}` : ""}`; }
    else if (op === 0x3f || op === 0x40) { p++; t = op === 0x3f ? "memory.size" : "memory.grow"; }
    else if (op === 0x41 || op === 0x42) { const v = sl(); t = `${op === 0x41 ? "i32" : "i64"}.const ${v > 4096n || v < -4096n ? "0x" + BigInt.asUintN(64, v).toString(16) : v}`; }
    else if (op === 0x43) { t = `f32.const ${new DataView(b.buffer, b.byteOffset + p, 4).getFloat32(0, true)}`; p += 4; }
    else if (op === 0x44) { t = `f64.const ${new DataView(b.buffer, b.byteOffset + p, 8).getFloat64(0, true)}`; p += 8; }
    else if (op >= 0x45 && op <= 0xc4) t = NUM[op - 0x45];
    else if (op === 0xfc) { const s = u(); t = s < 8 ? ["i32.trunc_sat_f32_s", "i32.trunc_sat_f32_u", "i32.trunc_sat_f64_s", "i32.trunc_sat_f64_u", "i64.trunc_sat_f32_s", "i64.trunc_sat_f32_u", "i64.trunc_sat_f64_s", "i64.trunc_sat_f64_u"][s] : `0xfc ${s}`; if (s === 10) p += 2; if (s === 11) p += 1; }
    else if (op === 0xfd) {
      const s = u();
      if (s <= 11 || s === 92 || s === 93) { u(); u(); t = `v128.mem_${s}`; }
      else if (s === 12 || s === 13) { p += 16; t = s === 12 ? "v128.const" : "i8x16.shuffle"; }
      else if (s >= 21 && s <= 34) { p += 1; t = `simd.lane_op_${s}`; }
      else if (s >= 84 && s <= 91) { u(); u(); p += 1; t = `v128.lane_mem_${s}`; }
      else t = s === 0x105 ? "f32x4.relaxed_madd" : s === 0x107 ? "f64x2.relaxed_madd" : `simd.op_${s}`;
    } else t = `?? 0x${op.toString(16)}`;
    ins.push({ off, text: t, depth });
  }
  return { ins, bodyStart };
}

let names = new Map<number, string>();
const fnName = (i: number) => names.get(i) ?? (i === 0 ? "$sys (Linux system call)" : i === 1 ? "$trap" : i === 2 ? "$umulh" : i === 3 ? "$smulh" : `$f${i}`);

const [mapJ, wasm, disTxt] = await Promise.all([
  fetch("../out/web/lua.map.json").then((r) => r.json()) as Promise<{ funcs: MapFunc[] }>,
  fetch("../out/web/lua.wasm").then((r) => r.arrayBuffer()).then((a) => new Uint8Array(a)),
  fetch("../out/web/lua.dis.txt").then((r) => r.text()),
]);
const dis = new Map<number, string>();
for (const line of disTxt.split("\n")) { const m = /^\s*([0-9a-f]+):\s+(.*)$/.exec(line); if (m) dis.set(parseInt(m[1], 16), m[2].replace(/\s+/g, " ").trim()); }
names = new Map(mapJ.funcs.map((f) => [f.idx, "$" + f.name]));
const funcs = [...mapJ.funcs].sort((a, b) => a.name.localeCompare(b.name));

const $ = (s: string) => document.querySelector(s) as HTMLElement;
const sel = $("#fn") as HTMLSelectElement;
for (const f of funcs) { const o = document.createElement("option"); o.value = String(f.idx); o.textContent = `${f.name} (${f.pairs.length / 2} insns, ${f.end - f.start} B)`; sel.append(o); }
const esc = (s: string) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]!);

function show(idx: number) {
  const f = mapJ.funcs.find((x) => x.idx === idx)!;
  const { ins, bodyStart } = decode(wasm, f.start, f.end);
  // marks sorted by wasm offset; each owns the bytes up to the next mark
  const marks: { pc: number; off: number }[] = [];
  for (let i = 0; i < f.pairs.length; i += 2) marks.push({ pc: f.entry + f.pairs[i], off: f.start + f.pairs[i + 1] });
  marks.sort((a, b) => a.off - b.off || a.pc - b.pc);
  const rows: { pc: number | null; wasm: Ins[] }[] = [{ pc: null, wasm: [] }];
  let mi = 0;
  for (const i of ins) {
    while (mi < marks.length && marks[mi].off <= i.off) { rows.push({ pc: marks[mi].pc, wasm: [] }); mi++; }
    rows[rows.length - 1].wasm.push(i);
  }
  while (mi < marks.length) rows.push({ pc: marks[mi++].pc, wasm: [] });
  let html = "";
  for (const r of rows) {
    if (r.pc === null && !r.wasm.length) continue;
    const left = r.pc === null ? `<span class="note">function entry: load live-in guest registers from globals</span>` : `<span class="addr">${r.pc.toString(16)}</span> ${esc(dis.get(r.pc) ?? "?")}`;
    const right = r.wasm.map((w) => `<div><span class="addr">${w.off.toString(16).padStart(6, "0")}</span> ${"  ".repeat(Math.max(0, w.depth - 1))}${esc(w.text)}</div>`).join("") || `<span class="note">(no code: folded into a neighbour)</span>`;
    html += `<div class="row"><div class="l">${left}</div><div class="r">${right}</div></div>`;
  }
  $("#view").innerHTML = html;
  $("#info").textContent = `${f.name}: wasm function ${f.idx}, ${f.blocks} basic blocks, ${f.pairs.length / 2} arm64 instructions → ${f.end - bodyStart} code bytes (body at module offset 0x${f.start.toString(16)}). Rows are in Wasm emission order (structured control flow), so arm64 addresses jump around.`;
  history.replaceState(null, "", "?fn=" + encodeURIComponent(f.name));
}
sel.addEventListener("change", () => show(+sel.value));
const want = new URLSearchParams(location.search).get("fn") ?? "luaH_getshortstr";
const start = mapJ.funcs.find((f) => f.name === want) ?? funcs[0];
sel.value = String(start.idx); show(start.idx);
(globalThis as any).mapReady = true;
(globalThis as any).checkAll = () => {
  let unknown = 0, badDepth = 0, ins = 0;
  for (const f of mapJ.funcs) { const d = decode(wasm, f.start, f.end); ins += d.ins.length; unknown += d.ins.filter((i) => i.text.startsWith("??")).length; if (d.ins.at(-1)?.depth !== 0) badDepth++; }
  return { funcs: mapJ.funcs.length, wasmInstructions: ins, unknown, badDepth };
};
