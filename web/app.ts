// The showcase page: program tabs (REPLs and the jq playground), in-browser correctness checks, the translation
// view and the race. Each program's module is fetched when it is first needed.
import { Guest, runMain, startSession, stdinMode, type Session } from "./guest.ts";
import { Term } from "./term.ts";
import { md5 } from "./md5.ts";
import { XlateView, fmtB } from "./xlate.ts";
import { initRace } from "./race.ts";

const $ = <T extends HTMLElement = HTMLElement>(s: string, r: ParentNode = document) => r.querySelector(s) as T;
const $$ = (s: string, r: ParentNode = document) => [...r.querySelectorAll(s)] as HTMLElement[];
const g = globalThis as any;
g.showcase = { repl: {}, checks: {} };
const esc = (s: string) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]!);
const metas = new Map<string, Promise<any>>();
const meta = (p: string) => { if (!metas.has(p)) metas.set(p, fetch(`data/${p}/meta.json`).then((r) => r.json())); return metas.get(p)!; };
const ms = (x: number) => (x >= 1000 ? `${(x / 1000).toFixed(2)} s` : `${x.toFixed(0)} ms`);

// ---------------------------------------------------------------- theme
$("#theme").addEventListener("click", () => {
  const dark = document.documentElement.dataset.theme ? document.documentElement.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "light" : "dark";
  try { localStorage.setItem("theme", document.documentElement.dataset.theme); } catch { /* private mode */ }
});

// ---------------------------------------------------------------- stdin mode
$("#mode").textContent = stdinMode === "worker" ? "Worker + Atomics.wait" : "JSPI on the main thread";
const sw = $<HTMLAnchorElement>("#mode-switch");
sw.textContent = stdinMode === "worker" ? "(switch to JSPI)" : globalThis.crossOriginIsolated ? "(switch to worker)" : "(page is not cross-origin isolated)";
sw.href = `?stdin=${stdinMode === "worker" ? "jspi" : "worker"}#run`;
if (stdinMode === "jspi" && !(WebAssembly as any).Suspending) $("#mode").textContent += " (not supported by this browser: interactive prompts need COOP/COEP or JSPI)";

// ---------------------------------------------------------------- binary cards
async function fillBin(prog: string) {
  const m = await meta(prog); const el = $(`[data-bin="${prog}"]`);
  const rows: [string, string][] = [
    ["file", m.page.file.replace(/, (with debug_info|BuildID\[sha1\]=[0-9a-f]+|for GNU\/Linux [\d.]+|not stripped)/g, "").replace(/ \(SYSV\)/, "")],
    ["ELF", `${fmtB(m.page.elfBytes)} · sha256 ${m.page.elfSha256.slice(0, 16)}…`],
    ["translated", `${m.reachable_insns.toLocaleString()} instructions, ${m.funcs.toLocaleString()} functions in ${ms(m.page.translateMs)}`],
    ["control flow", `${m.blocks.toLocaleString()} blocks, ${m.br_jump_table} jump tables (${m.br_tablelike_unresolved} unresolved), ${m.irreducible_funcs} irreducible functions repaired`],
    ["Wasm", `${fmtB(m.wasm_bytes)} module + ${fmtB(m.page.strippedBytes)} ELF image (PT_LOAD bytes)`],
  ];
  el.innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("") + `<dt></dt><dd><a href="#xlate" data-xl="${prog}">see the translation →</a></dd>`;
}
document.addEventListener("click", (e) => { const a = (e.target as HTMLElement).closest("[data-xl]") as HTMLElement | null; if (a) { ($("#x-prog") as HTMLSelectElement).value = a.dataset.xl!; void xlate().open(a.dataset.xl!); } });
Promise.all(["sqlite3", "jq", "lua", "qjs"].map(meta)).then((ms) => {
  $("#st-insns").textContent = ms.reduce((s, m) => s + m.reachable_insns, 0).toLocaleString();
  $("#st-tables").textContent = ms.reduce((s, m) => s + m.br_jump_table, 0).toLocaleString();
});

// ---------------------------------------------------------------- tabs
const inited = new Set<string>();
function openTab(prog: string) {
  for (const b of $$(".tabs [role=tab]")) b.setAttribute("aria-selected", String(b.dataset.prog === prog));
  for (const p of $$("[data-panel]")) p.hidden = p.dataset.panel !== prog;
  if (inited.has(prog)) return; inited.add(prog);
  void fillBin(prog);
  if (prog === "jq") initJq(); else void initRepl(prog);
}
for (const b of $$(".tabs [role=tab]")) b.addEventListener("click", () => openTab(b.dataset.prog!));

// ---------------------------------------------------------------- REPLs
const REPL: Record<string, { argv: string[]; cwd?: string; echo: boolean; files?: () => Promise<Record<string, Uint8Array>> }> = {
  sqlite3: { argv: ["sqlite3", "tiru.db"], cwd: "/db", echo: true, files: async () => ({ "/db/tiru.db": new Uint8Array(await fetch("data/sqlite3/tiru.db").then((r) => r.arrayBuffer())) }) },
  lua: { argv: ["lua"], echo: true },
  qjs: { argv: ["qjs", "--stack-size", "200000"], echo: false }, // QuickJS raises InternalError before a worker's native stack runs out (WebKit: about 230 KB of guest stack)
};
async function initRepl(prog: string) {
  const box = $(`[data-term="${prog}"]`);
  box.innerHTML = `<div class="term" role="log" aria-live="polite"></div><div class="inrow"><span>›</span><input aria-label="${prog} input" spellcheck="false" autocomplete="off" autocapitalize="off" disabled placeholder="loading…"></div><p class="meta"></p>`;
  const term = new Term($(".term", box)), input = $<HTMLInputElement>("input", box), status = $(".meta", box);
  const cfg = REPL[prog]; const st: any = (g.showcase.repl[prog] = { ready: false, idle: false, lines: 0 });
  const history: string[] = []; let hpos = 0; let t0 = 0; let sess: Session | null = null;
  const idle = (v: boolean) => {
    st.idle = v; input.disabled = !v;
    if (v) { st.ready = true; if (t0) { st.lastMs = performance.now() - t0; status.textContent = `${ms(st.lastMs)} for the last line · ${st.load}`; t0 = 0; } else status.textContent = `waiting for input · ${st.load}`; if (document.activeElement?.tagName !== "TEXTAREA" && box.getBoundingClientRect().top < innerHeight) input.focus({ preventScroll: true }); input.placeholder = "type here, Enter to run"; }
    else status.textContent = `running… · ${st.load}`;
  };
  const tl = performance.now();
  try {
    sess = await startSession(prog, {
      argv: cfg.argv, cwd: cfg.cwd, winsize: term.size(), files: cfg.files ? await cfg.files() : undefined,
      onOut: (b) => term.write(b), onWait: idle,
      onLoad: (i) => { st.load = `${fmtB(i.wasmBytes)} fetched in ${ms(i.fetchMs)}, compiled in ${ms(i.compileMs)} (lazily: functions compile on first call)`; st.loadMs = performance.now() - tl; },
    });
  } catch (e) { term.write(`[could not start: ${e}]\n`, "err"); return; }
  sess.exited.then((code) => { term.write(`\n[${prog} exited with code ${code}. Reload the tab to restart.]\n`, "note"); input.disabled = true; st.exited = code; });
  const send = (line: string) => {
    if (line.trim()) { history.push(line); hpos = history.length; }
    if (cfg.echo) term.write(line + "\n", "in");
    st.lines++; t0 = performance.now(); idle(false); sess!.send(line);
  };
  st.send = send;
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && st.idle) { const v = input.value; input.value = ""; send(v); }
    else if (e.key === "ArrowUp" && hpos > 0) { input.value = history[--hpos]; e.preventDefault(); }
    else if (e.key === "ArrowDown" && hpos < history.length) { input.value = history[++hpos] ?? ""; e.preventDefault(); }
    else if (e.key === "d" && e.ctrlKey && st.idle) { e.preventDefault(); idle(false); sess!.send(null); }
  });
  for (const b of $$(`[data-for="${prog}"] [data-ex]`)) b.addEventListener("click", () => { if (st.idle) send(b.dataset.ex!); else { input.value = b.dataset.ex!; } });
}

// ---------------------------------------------------------------- jq playground
let jqGuest: Guest | null = null;
async function initJq() {
  const ms4 = await Promise.all(["sqlite3", "jq", "lua", "qjs"].map(async (p) => { const m = await meta(p); return { name: p, elf: m.page.elfBytes, insns: m.reachable_insns, funcs: m.funcs, wasm: m.wasm_bytes, jump_tables: m.br_jump_table }; }));
  const inp = $<HTMLTextAreaElement>("#jq-in"); if (!inp.value) inp.value = JSON.stringify(ms4, null, 1);
  jqGuest = new Guest("jq");
  const out = $("#jq-out"), metaEl = $("#jq-meta"), btn = $<HTMLButtonElement>("#jq-run");
  metaEl.textContent = "loading jq…";
  const li = await jqGuest.load();
  metaEl.textContent = `${fmtB(li.wasmBytes)} fetched in ${ms(li.fetchMs)}, compiled in ${ms(li.compileMs)}`;
  const st: any = (g.showcase.jq = { runs: 0 });
  const run = async () => {
    btn.disabled = true; out.textContent = ""; out.classList.remove("err");
    const flags = [["#jq-c", "-c"], ["#jq-r", "-r"], ["#jq-s", "-S"]].filter(([s]) => $<HTMLInputElement>(s).checked).map(([, f]) => f);
    let text = "", err = "";
    const r = await jqGuest!.run({ argv: ["jq", ...flags, $<HTMLInputElement>("#jq-filter").value], stdin: inp.value }, (fd, b) => { const s = new TextDecoder().decode(b); if (fd === 1) text += s; else err += s; out.textContent = text + err; });
    if (err) out.classList.add("err");
    metaEl.textContent = `exit ${r.code} · ${ms(r.ms)} (fresh process; V8 tiers up across runs)`;
    st.runs++; st.last = { code: r.code, out: text, err };
    btn.disabled = false;
  };
  btn.addEventListener("click", run);
  $("#jq-filter").addEventListener("keydown", (e) => { if ((e as KeyboardEvent).key === "Enter") void run(); });
  for (const b of $$('[data-for="jq"] [data-filter]')) b.addEventListener("click", () => { $<HTMLInputElement>("#jq-filter").value = b.dataset.filter!; void run(); });
  void run();
}

// ---------------------------------------------------------------- correctness checks
const dec = new TextDecoder();
const firstDiff = (got: string, want: string) => {
  let i = 0; while (i < got.length && i < want.length && got[i] === want[i]) i++;
  return `differs at byte ${i} (line ${want.slice(0, i).split("\n").length}): got ${JSON.stringify(got.slice(Math.max(0, i - 20), i + 40))}, want ${JSON.stringify(want.slice(Math.max(0, i - 20), i + 40))}`;
};
function rowsTable(el: HTMLElement) {
  return (name: string, ok: boolean | null, detail = "") => {
    let tr = el.querySelector(`tr[data-n="${CSS.escape(name)}"]`) as HTMLElement | null;
    if (!tr) { tr = document.createElement("tr"); tr.dataset.n = name; el.append(tr); }
    tr.className = ok === null ? "run" : ok ? "pass" : "fail";
    tr.innerHTML = `<td class="st">${ok === null ? "…" : ok ? "✓" : "✗"}</td><td>${esc(name)}</td><td class="muted">${esc(detail)}</td>`;
  };
}
const collect = () => { const o: Uint8Array[] = [], e: Uint8Array[] = []; return { on: (fd: number, b: Uint8Array) => (fd === 1 ? o : e).push(b), out: () => dec.decode(cat(o)), err: () => dec.decode(cat(e)) }; };
const cat = (bs: Uint8Array[]) => { const n = bs.reduce((s, b) => s + b.length, 0); const r = new Uint8Array(n); let k = 0; for (const b of bs) { r.set(b, k); k += b.length; } return r; };
const data = (n: string) => fetch(`data/tests/${n}.json`).then((r) => r.json());

const checks: Record<string, () => Promise<{ passed: number; total: number }>> = {
  async jq() {
    const d = await data("jq"); const gq = new Guest("jq"); await gq.load();
    let pass = 0, fail = 0; const total = d.tests.reduce((s: number, t: [string, number]) => s + t[1], 0); let done = 0;
    const log = $("#jq-log"); log.textContent = "";
    const upd = () => { $("#jq-pass").textContent = String(pass); $("#jq-fail").textContent = String(fail); $("#jq-fill").style.width = `${(100 * (done + 0)) / total}%`; };
    let first = true;
    for (const [file, n] of d.tests as [string, number][]) {
      $("#jq-file").textContent = `running ${file}`;
      let buf = "", seen = 0, fileFail = 0;
      const t0 = performance.now();
      const r = await gq.run({ argv: ["jq", "-L", "modules", "--run-tests", file], cwd: "/jq", tty: true, files: first ? d.files : undefined, fsId: "jq", env: ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C", ...(file.startsWith("man") ? ["PAGER=less"] : [])] }, (_fd, b) => {
        buf += dec.decode(b);
        const lines = buf.split("\n"); buf = lines.pop()!;
        for (const l of lines) {
          if (/^Test #\d+:/.test(l)) { seen++; done++; }
          if (/^\*\*\*/.test(l)) { fileFail++; log.textContent += l + "\n"; }
        }
        pass = done - fail - fileFail; upd();
      });
      first = false;
      const m = /(\d+) of (\d+) tests passed/.exec(buf + "\n"); void r;
      const got = m ? +m[1] : seen - fileFail;
      done += n - seen; fail += n - got; pass = done - fail; upd();
      log.textContent += `${file}: ${got} / ${n} in ${ms(performance.now() - t0)}\n`; log.scrollTop = log.scrollHeight;
    }
    $("#jq-file").textContent = pass === total ? "all upstream tests pass, as on native arm64" : "";
    gq.terminate();
    return { passed: pass, total };
  },
  async sqlite() {
    const d = await data("sqlite"); const gs = new Guest("sqlite3"); await gs.load();
    const row = rowsTable($("#sq-rows")); $("#sq-rows").textContent = "";
    let passed = 0, total = 0; const check = (n: string, err: string | null) => { total++; if (!err) passed++; row(n, !err, err ?? ""); };
    let first = true;
    for (const [k, db] of [["t1", ":memory:"], ["t2a", "fdb.db"], ["t2b", "fdb.db"]]) {
      row(`${k}.sql`, null, "running");
      const c = collect(); const sql = Uint8Array.from(atob(d.files[`/sq/${k}.sql`]), (x) => x.charCodeAt(0));
      const r = await gs.run({ argv: ["sqlite3", db], cwd: "/sq", stdin: sql, fsId: "sq", files: first ? { "/sq/.keep": "" } : undefined, readBack: k === "t2b" ? ["/sq/fdb.db", "/sq/fdb2.db"] : [] }, c.on);
      first = false;
      const out = c.out(), err = c.err(), w = d.expected[k];
      check(`${k}.sql: stdout (${out.split("\n").length - 1} lines), stderr, exit`, out !== w.out ? firstDiff(out, w.out) : err !== w.err ? firstDiff(err, w.err) : null);
      if (k === "t2b") for (const f of ["fdb.db", "fdb2.db"]) { const b = r.files[`/sq/${f}`]; const h = b ? md5(b) : "missing"; check(`${f} md5 ${h}`, h === d.md5[f] ? null : `want ${d.md5[f]}`); }
      $(`tr[data-n="${k}.sql"]`, $("#sq-rows"))?.remove();
    }
    gs.terminate();
    return { passed, total };
  },
  async lua() {
    const d = await data("lua"); const gl = new Guest("lua"); await gl.load();
    const row = rowsTable($("#lua-rows")); $("#lua-rows").textContent = "";
    const c = collect(); const r = await gl.run({ argv: ["lua", "t1.lua"], cwd: "/lua", files: d.files }, c.on);
    const mask = (s: string) => s.replace(/table: 0x[0-9a-f]+/g, "table: 0x?");
    const err = r.code ? `exit ${r.code}` : mask(c.out()) === mask(d.expected) ? null : firstDiff(c.out(), d.expected);
    row(`t1.lua: ${c.out().split("\n").length - 1} lines identical`, !err, err ?? (c.out() === d.expected ? "byte-identical" : "identical after masking one heap address"));
    gl.terminate();
    return { passed: err ? 0 : 1, total: 1 };
  },
  async qjs() {
    const d = await data("qjs"); const gq = new Guest("qjs"); await gq.load();
    const row = rowsTable($("#qjs-rows")); $("#qjs-rows").textContent = "";
    let passed = 0, first = true;
    for (const cs of d.cases) {
      row(cs.name, null, "running");
      let c = collect(); let r = await gq.run({ argv: ["qjs", ...cs.argv], cwd: cs.cwd, files: first ? d.files : undefined, fsId: "q" }, c.on); first = false;
      let note = "";
      if (r.code === 70 && /Maximum call stack size exceeded/.test(c.err())) {
        // this engine's Worker stack is smaller than the guest's deepest recursion: rerun on the main thread
        c = collect(); r = await runMain("qjs", { argv: ["qjs", ...cs.argv], cwd: cs.cwd, files: d.files }, c.on); note = " (on the main thread: this browser's Worker stack is too small)";
      }
      const err = r.code !== cs.want.code ? `exit ${r.code}, want ${cs.want.code}: ${c.err().slice(0, 200)}` : c.out() !== cs.want.out ? firstDiff(c.out(), cs.want.out) : c.err() !== cs.want.err ? firstDiff(c.err(), cs.want.err) : null;
      if (!err) passed++;
      row(cs.name, !err, (err ?? `${ms(r.ms)}`) + note);
    }
    gq.terminate();
    return { passed, total: d.cases.length };
  },
};
async function runCheck(name: string) {
  const btn = $<HTMLButtonElement>(`[data-run="${name}"]`); btn.disabled = true; const label = btn.textContent; btn.textContent = "running…";
  const st: any = (g.showcase.checks[name] = { done: false });
  const t0 = performance.now();
  try { Object.assign(st, await checks[name]()); } catch (e) { st.error = String(e); }
  st.ms = performance.now() - t0; st.done = true;
  btn.textContent = st.error ? "error" : `${st.passed} / ${st.total} · ${ms(st.ms)}`; btn.disabled = false; btn.title = st.error ?? "";
  void label;
  $(`[data-check="${name}"]`).classList.toggle("ok", !st.error && st.passed === st.total);
}
for (const b of $$("[data-run]")) b.addEventListener("click", () => runCheck(b.dataset.run!));
$("#run-all").addEventListener("click", async () => { for (const n of ["lua", "sqlite", "qjs", "jq"]) await runCheck(n); });

// ---------------------------------------------------------------- translation view (loads its map when scrolled to)
let xv: XlateView | null = null;
const xlate = () => (xv ??= new XlateView($("#xl")));
$("#x-prog").addEventListener("change", () => void xlate().open(($("#x-prog") as HTMLSelectElement).value));
new IntersectionObserver((es, o) => { if (es.some((e) => e.isIntersecting)) { o.disconnect(); if (!xv) void xlate().open(($("#x-prog") as HTMLSelectElement).value, new URLSearchParams(location.search).get("fn") ?? undefined); } }, { rootMargin: "300px" }).observe($("#xl"));

// ---------------------------------------------------------------- start
initRace();
const want = new URLSearchParams(location.search).get("prog");
openTab(want && $(`[data-prog="${want}"]`) ? want : "sqlite3");
g.showcase.ready = true;
