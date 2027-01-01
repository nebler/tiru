// The showcase page: program tabs (REPLs and the jq playground), in-browser correctness checks, the translation
// view and the race. Each program's module is fetched when it is first needed.
import { Guest, runMain, startSession, stdinMode, type Session } from "./guest.ts";
import { fetchOk } from "./net.ts";
import { Term } from "./term.ts";
import { md5 } from "./md5.ts";
import { XlateView, fmtB } from "./xlate.ts";
import { initRace } from "./race.ts";

const $ = <T extends HTMLElement = HTMLElement>(s: string, r: ParentNode = document) => r.querySelector(s) as T;
const $$ = (s: string, r: ParentNode = document) => [...r.querySelectorAll(s)] as HTMLElement[];
const g = globalThis as any;
g.showcase = { repl: {}, checks: {} };
const alpineTab = $("#tab-alpine");
const hasAlpine = !!alpineTab && !alpineTab.hidden;
const VALID_PROGS = new Set(["sqlite3", "jq", "lua", "qjs", ...(hasAlpine ? ["alpine"] : [])]);
const esc = (s: string) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]!);
const metas = new Map<string, Promise<any>>();
const meta = (p: string) => {
  if (!metas.has(p)) {
    const pr = fetchOk(`data/${p}/meta.json`).then((r) => r.json()).catch((e) => {
      metas.delete(p);
      throw e;
    });
    metas.set(p, pr);
  }
  return metas.get(p)!;
};
const ms = (x: number) => (x >= 1000 ? `${(x / 1000).toFixed(2)} s` : `${x.toFixed(0)} ms`);

import "./theme.ts";

// ---------------------------------------------------------------- stdin mode
const hasJspi = typeof (WebAssembly as any).Suspending === "function";
const canInteractiveRepl = stdinMode === "worker"
  ? (Boolean(globalThis.crossOriginIsolated) && typeof SharedArrayBuffer !== "undefined")
  : hasJspi;

const sw = $<HTMLAnchorElement>("#mode-switch");
const disableSwitch = (label: string) => {
  sw.textContent = label;
  sw.removeAttribute("href");
  sw.setAttribute("aria-disabled", "true");
  sw.classList.add("muted");
};
if (stdinMode === "worker" && canInteractiveRepl) {
  $("#mode").textContent = "Worker + Atomics.wait";
  if (hasJspi) {
    sw.textContent = "(switch to JSPI)";
    sw.href = "?stdin=jspi#run";
  } else {
    disableSwitch("(worker only in this browser)");
  }
} else if (stdinMode === "jspi" && hasJspi) {
  $("#mode").textContent = "JSPI on the main thread";
  if (globalThis.crossOriginIsolated) {
    sw.textContent = "(switch to worker)";
    sw.href = "?stdin=worker#run";
  } else {
    disableSwitch("(page is not cross-origin isolated)");
  }
} else {
  $("#mode").textContent = "interactive stdin unavailable (needs COOP/COEP or WebAssembly JSPI)";
  if (globalThis.crossOriginIsolated && typeof SharedArrayBuffer !== "undefined") {
    sw.textContent = "(switch to worker)";
    sw.href = "?stdin=worker#run";
  } else {
    disableSwitch("(non-blocking demos below still work)");
  }
}

// ---------------------------------------------------------------- binary cards
async function fillBin(prog: string) {
  const el = $(`[data-bin="${prog}"]`);
  try {
    if (prog === "alpine") {
      const b = await fetchOk("data/alpine/lua5.4/bundle.json").then((r) => r.json());
      const p = b.page;
      const rows: [string, string][] = [
        ["file", p.file.replace(/, BuildID\[sha1\]=[0-9a-f]+/g, "").replace(/ \(SYSV\)/, "")],
        ["ELF + .so", `${fmtB(p.totalElfBytes)} across ${p.libCount + 1} unmodified Alpine 3.22 binaries`],
        ["translated", `${p.totalInsns.toLocaleString()} instructions, ${p.totalFuncs.toLocaleString()} PIC functions`],
        ["Wasm", `${fmtB(p.totalWasmBytes)} across ${p.libCount + 1} PIC modules (shared memory & table)`],
      ];
      const loaded = g.showcase.repl.alpine?.loadedLibs as any[] | undefined;
      const loadedText = loaded?.length
        ? loaded.map((l) => `${l.path.split("/").pop()}@0x${l.base.toString(16)}`).join(", ")
        : canInteractiveRepl ? "starting ld-musl…" : "interactive prompt needs COOP/COEP or JSPI";
      el.innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("") + `<dt>loaded</dt><dd data-alpine-libs>${esc(loadedText)}</dd>`;
      return;
    }
    const m = await meta(prog);
    const rows: [string, string][] = [
      ["file", m.page.file.replace(/, (with debug_info|BuildID\[sha1\]=[0-9a-f]+|for GNU\/Linux [\d.]+|not stripped)/g, "").replace(/ \(SYSV\)/, "")],
      ["ELF", `${fmtB(m.page.elfBytes)} · sha256 ${m.page.elfSha256.slice(0, 16)}…`],
      ["translated", `${m.reachable_insns.toLocaleString()} instructions, ${m.funcs.toLocaleString()} functions in ${ms(m.page.translateMs)}`],
      ["control flow", `${m.blocks.toLocaleString()} blocks, ${m.br_jump_table} jump tables (${m.br_tablelike_unresolved} unresolved), ${m.irreducible_funcs} irreducible functions repaired`],
      ["Wasm", `${fmtB(m.wasm_bytes)} module + ${fmtB(m.page.strippedBytes)} ELF image (PT_LOAD bytes)`],
    ];
    el.innerHTML = rows.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("") + `<dt></dt><dd><a href="#xlate" data-xl="${prog}">see the translation →</a></dd>`;
  } catch (e) {
    el.innerHTML = `<dt>error</dt><dd class="err">${esc(e instanceof Error ? e.message : String(e))}</dd>`;
  }
}
document.addEventListener("click", (e) => { const a = (e.target as HTMLElement).closest("[data-xl]") as HTMLElement | null; if (a) { ($("#x-prog") as HTMLSelectElement).value = a.dataset.xl!; void xlate().open(a.dataset.xl!); } });

// ---------------------------------------------------------------- tabs
const inited = new Set<string>();
const tabBtns = $$(".tabs [role=tab]").filter((b) => !b.hidden);
function openTab(prog: string) {
  if (!VALID_PROGS.has(prog)) prog = "sqlite3";
  for (const b of tabBtns) {
    const active = b.dataset.prog === prog;
    b.setAttribute("aria-selected", String(active));
    b.tabIndex = active ? 0 : -1;
  }
  for (const p of $$("[data-panel]")) p.hidden = p.dataset.panel !== prog;
  if (inited.has(prog)) return; inited.add(prog);
  void fillBin(prog);
  if (prog === "jq") void initJq(); else void initRepl(prog);
}
for (const b of tabBtns) b.addEventListener("click", () => openTab(b.dataset.prog!));
$(".tabs").addEventListener("keydown", (e) => {
  const ke = e as KeyboardEvent;
  const i = tabBtns.indexOf(document.activeElement as HTMLElement);
  if (i < 0) return;
  let next = -1;
  if (ke.key === "ArrowRight") next = (i + 1) % tabBtns.length;
  else if (ke.key === "ArrowLeft") next = (i - 1 + tabBtns.length) % tabBtns.length;
  else if (ke.key === "Home") next = 0;
  else if (ke.key === "End") next = tabBtns.length - 1;
  if (next >= 0) {
    ke.preventDefault();
    tabBtns[next].focus();
    openTab(tabBtns[next].dataset.prog!);
  }
});

// ---------------------------------------------------------------- REPLs
const REPL: Record<string, { bundle?: string; dynamic?: boolean; argv: string[]; cwd?: string; echo: boolean; files?: () => Promise<Record<string, Uint8Array>> }> = {
  sqlite3: { argv: ["sqlite3", "tiru.db"], cwd: "/db", echo: true, files: async () => ({ "/db/tiru.db": new Uint8Array(await fetchOk("data/sqlite3/tiru.db").then((r) => r.arrayBuffer())) }) },
  lua: { argv: ["lua"], echo: true },
  qjs: { argv: ["qjs", "--stack-size", "200000"], echo: false }, // QuickJS raises InternalError before a worker's native stack runs out (WebKit: about 230 KB of guest stack)
  alpine: { bundle: "alpine/lua5.4", dynamic: true, argv: ["/usr/bin/lua5.4"], echo: true },
};
async function initRepl(prog: string) {
  const box = $(`[data-term="${prog}"]`);
  const cfg = REPL[prog];
  const st: any = (g.showcase.repl[prog] = { ready: false, idle: false, lines: 0 });
  const history: string[] = []; let hpos = 0; let t0 = 0; let sess: Session | null = null;
  let term!: Term, input!: HTMLInputElement, status!: HTMLElement;

  const send = (line: string) => {
    if (!sess || !st.idle) return;
    if (line.trim()) { history.push(line); hpos = history.length; }
    if (cfg.echo) term.write(line + "\n", "in");
    st.lines++; t0 = performance.now(); idle(false); sess.send(line);
  };
  st.send = send;

  const idle = (v: boolean) => {
    st.idle = v; input.disabled = !v;
    if (v) {
      st.ready = true;
      if (t0) { st.lastMs = performance.now() - t0; status.textContent = `${ms(st.lastMs)} for the last line · ${st.load}`; t0 = 0; }
      else status.textContent = `waiting for input · ${st.load}`;
      if (document.activeElement?.tagName !== "TEXTAREA" && box.getBoundingClientRect().top < innerHeight) input.focus({ preventScroll: true });
      input.placeholder = "type here, Enter to run";
    } else {
      status.textContent = `running… · ${st.load}`;
    }
  };

  const bootRepl = async () => {
    sess?.stop(); sess = null;
    st.ready = false; st.idle = false; delete st.exited; t0 = 0;
    box.innerHTML = `<div class="term" role="log" aria-live="polite"></div><div class="inrow"><span>›</span><input aria-label="${prog} input" spellcheck="false" autocomplete="off" autocapitalize="off" disabled placeholder="loading…"></div><p class="meta"></p>`;
    term = new Term($(".term", box));
    input = $<HTMLInputElement>("input", box);
    status = $(".meta", box);
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && st.idle) { const v = input.value; input.value = ""; send(v); }
      else if (e.key === "ArrowUp" && hpos > 0) { input.value = history[--hpos]; e.preventDefault(); }
      else if (e.key === "ArrowDown" && hpos < history.length) { input.value = history[++hpos] ?? ""; e.preventDefault(); }
      else if (e.key === "d" && e.ctrlKey && st.idle) { e.preventDefault(); idle(false); sess!.send(null); }
    });
    const showRestart = (msg: string) => {
      status.innerHTML = `${esc(msg)} <button type="button" class="linkbtn">Restart</button>`;
      status.querySelector("button")!.addEventListener("click", () => void bootRepl());
    };
    if (!canInteractiveRepl) {
      st.unsupported = true;
      term.write(
        "Interactive line-by-line prompts need either cross-origin isolation (COOP/COEP headers) or WebAssembly JSPI.\n" +
        "This browser/host does not expose either, so blocking stdin is paused here.\n" +
        "Everything non-blocking works right now: the jq playground, SQLite Crash Explorer, Binary Bomb, and Try your own ELF.\n",
        "note",
      );
      input.disabled = true;
      input.placeholder = "interactive stdin needs COOP/COEP or JSPI";
      status.innerHTML =
        `Interactive REPL needs COOP/COEP or JSPI · works here without either: ` +
        `<button type="button" class="linkbtn" data-open-jq>jq playground</button> · ` +
        `<a href="crash.html">Crash Explorer</a> · ` +
        `<a href="bomb.html">Binary Bomb</a> · ` +
        `<a href="try.html">Try your own</a>`;
      status.querySelector<HTMLButtonElement>("[data-open-jq]")?.addEventListener("click", () => openTab("jq"));
      return;
    }
    const tl = performance.now();
    st.loadedLibs = [];
    try {
      sess = await startSession(cfg.bundle ?? prog, {
        argv: cfg.argv, cwd: cfg.cwd, winsize: term.size(), dynamic: cfg.dynamic,
        files: cfg.files ? await cfg.files() : undefined,
        onOut: (b) => term.write(b), onWait: idle,
        onLoad: (i) => {
          const timing = i.compileMs > 0 ? `fetched in ${ms(i.fetchMs)}, compiled in ${ms(i.compileMs)}` : `fetched & compiled in ${ms(i.fetchMs)}`;
          st.load = `${fmtB(i.wasmBytes)} ${timing} (lazily: functions compile on first call)`;
          st.loadMs = performance.now() - tl;
        },
        onLib: (lib) => {
          st.loadedLibs.push(lib);
          const el = document.querySelector("[data-alpine-libs]");
          if (prog === "alpine" && el) {
            el.textContent = st.loadedLibs.map((l: any) => `${l.path.split("/").pop()}@0x${l.base.toString(16)}`).join(", ");
          }
        },
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      term.write(`[could not start: ${msg}]\n`, "err");
      input.placeholder = "failed to load";
      showRestart(`load failed: ${msg}`);
      return;
    }
    sess.exited.then((code) => {
      term.write(`\n[${prog} exited with code ${code}.]\n`, "note");
      input.disabled = true; input.placeholder = "process exited";
      st.idle = false; st.exited = code;
      showRestart(`exited with code ${code}`);
    }, (e) => {
      const msg = e instanceof Error ? e.message : String(e);
      term.write(`\n[${prog} failed: ${msg}]\n`, "err");
      input.disabled = true; input.placeholder = "process stopped";
      st.idle = false;
      showRestart(`stopped: ${msg}`);
    });
  };

  for (const b of $$(`[data-for="${prog}"] [data-ex]`)) {
    b.addEventListener("click", () => {
      if (st.idle) send(b.dataset.ex!);
      else if (input) input.value = b.dataset.ex!;
      if (innerWidth <= 900) box.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "nearest" });
    });
  }
  await bootRepl();
}

// ---------------------------------------------------------------- jq playground
let jqGuest: Guest | null = null;
let jqWired = false;
async function initJq() {
  const inp = $<HTMLTextAreaElement>("#jq-in");
  const out = $("#jq-out"), metaEl = $("#jq-meta"), btn = $<HTMLButtonElement>("#jq-run");
  const st: any = (g.showcase.jq ??= { runs: 0 });
  let inFlight = false;

  const ensureLoaded = async () => {
    if (!inp.value) {
      try {
        const ms4 = await Promise.all(["sqlite3", "jq", "lua", "qjs"].map(async (p) => { const m = await meta(p); return { name: p, elf: m.page.elfBytes, insns: m.reachable_insns, funcs: m.funcs, wasm: m.wasm_bytes, jump_tables: m.br_jump_table }; }));
        inp.value = JSON.stringify(ms4, null, 1);
      } catch {
        if (!inp.value) inp.value = '[{"name":"sqlite3"},{"name":"jq"},{"name":"lua"},{"name":"qjs"}]';
      }
    }
    if (!jqGuest) jqGuest = new Guest("jq");
    metaEl.textContent = "loading jq…";
    try {
      const li = await jqGuest.load();
      metaEl.textContent = li.compileMs > 0 ? `${fmtB(li.wasmBytes)} fetched in ${ms(li.fetchMs)}, compiled in ${ms(li.compileMs)}` : `${fmtB(li.wasmBytes)} fetched & compiled in ${ms(li.fetchMs)}`;
      return true;
    } catch (e) {
      jqGuest.terminate();
      jqGuest = null;
      const msg = e instanceof Error ? e.message : String(e);
      metaEl.textContent = `failed to load jq: ${msg} (click Run to retry)`;
      out.textContent = msg;
      out.classList.add("err");
      return false;
    }
  };

  const run = async () => {
    if (inFlight) return;
    inFlight = true;
    btn.disabled = true; out.textContent = ""; out.classList.remove("err");
    try {
      if (!jqGuest) {
        if (!(await ensureLoaded())) return;
      }
      const flags = [["#jq-c", "-c"], ["#jq-r", "-r"], ["#jq-s", "-S"]].filter(([s]) => $<HTMLInputElement>(s).checked).map(([, f]) => f);
      let text = "", err = "";
      const outDec = new TextDecoder(), errDec = new TextDecoder();
      const r = await jqGuest!.run({ argv: ["jq", ...flags, $<HTMLInputElement>("#jq-filter").value], stdin: inp.value }, (fd, b) => {
        if (fd === 1) text += outDec.decode(b, { stream: true });
        else err += errDec.decode(b, { stream: true });
        out.textContent = text + err;
      });
      text += outDec.decode();
      err += errDec.decode();
      out.textContent = text + err;
      if (err) out.classList.add("err");
      metaEl.textContent = `exit ${r.code} · ${ms(r.ms)} (fresh process; V8 tiers up across runs)`;
      st.runs++; st.last = { code: r.code, out: text, err };
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      out.textContent = msg;
      out.classList.add("err");
      metaEl.textContent = `error: ${msg} (click Run to retry)`;
      jqGuest?.terminate();
      jqGuest = null;
    } finally {
      inFlight = false;
      btn.disabled = false;
    }
  };

  if (!jqWired) {
    jqWired = true;
    btn.addEventListener("click", () => void run());
    $("#jq-filter").addEventListener("keydown", (e) => { if ((e as KeyboardEvent).key === "Enter") void run(); });
    for (const b of $$('[data-for="jq"] [data-filter]')) b.addEventListener("click", () => { $<HTMLInputElement>("#jq-filter").value = b.dataset.filter!; void run(); });
  }
  if (await ensureLoaded()) await run();
}

// ---------------------------------------------------------------- correctness checks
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
const collect = () => {
  const o: Uint8Array[] = [], e: Uint8Array[] = [];
  return {
    on: (fd: number, b: Uint8Array) => (fd === 1 ? o : e).push(b),
    out: () => new TextDecoder().decode(cat(o)),
    err: () => new TextDecoder().decode(cat(e)),
  };
};
const cat = (bs: Uint8Array[]) => { const n = bs.reduce((s, b) => s + b.length, 0); const r = new Uint8Array(n); let k = 0; for (const b of bs) { r.set(b, k); k += b.length; } return r; };
const data = (n: string) => fetchOk(`data/tests/${n}.json`).then((r) => r.json());

const checks: Record<string, () => Promise<{ passed: number; total: number }>> = {
  async jq() {
    const d = await data("jq");
    const gq = new Guest("jq");
    try {
      await gq.load();
      let pass = 0, fail = 0; const total = d.tests.reduce((s: number, t: [string, number]) => s + t[1], 0); let done = 0;
      const log = $("#jq-log"); log.textContent = "";
      const upd = () => { $("#jq-pass").textContent = String(pass); $("#jq-fail").textContent = String(fail); $("#jq-fill").style.width = `${(100 * done) / total}%`; };
      let first = true;
      for (const [file, n] of d.tests as [string, number][]) {
        $("#jq-file").textContent = `running ${file}`;
        let buf = "", seen = 0, fileFail = 0;
        let summaryPassed: number | null = null;
        const outDec = new TextDecoder(), errDec = new TextDecoder();
        const processLine = (l: string) => {
          if (/^Test #\d+:/.test(l)) { seen++; done++; }
          if (/^\*\*\*/.test(l)) { fileFail++; log.textContent += l + "\n"; }
          const m = /(\d+) of (\d+) tests passed/.exec(l);
          if (m) summaryPassed = +m[1];
        };
        const t0 = performance.now();
        const r = await gq.run({ argv: ["jq", "-L", "modules", "--run-tests", file], cwd: "/jq", tty: true, files: first ? d.files : undefined, fsId: "jq", env: ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C", ...(file.startsWith("man") ? ["PAGER=less"] : [])] }, (fd, b) => {
          buf += (fd === 1 ? outDec : errDec).decode(b, { stream: true });
          const lines = buf.split("\n"); buf = lines.pop()!;
          for (const l of lines) processLine(l);
          pass = done - fail - fileFail; upd();
        });
        buf += outDec.decode() + errDec.decode();
        if (buf) processLine(buf);
        first = false;
        let got = summaryPassed !== null ? summaryPassed : seen - fileFail;
        if (r.code !== 0) {
          log.textContent += `${file}: exited with code ${r.code}\n`;
          if (got >= n) got = Math.max(0, n - 1);
        }
        done += n - seen; fail += n - got; pass = done - fail; upd();
        log.textContent += `${file}: ${got} / ${n} in ${ms(performance.now() - t0)}\n`; log.scrollTop = log.scrollHeight;
      }
      $("#jq-file").textContent = pass === total ? "all upstream tests pass, as on native arm64" : "";
      return { passed: pass, total };
    } finally {
      gq.terminate();
    }
  },
  async sqlite() {
    const d = await data("sqlite");
    const gs = new Guest("sqlite3");
    try {
      await gs.load();
      const row = rowsTable($("#sq-rows")); $("#sq-rows").textContent = "";
      let passed = 0, total = 0; const check = (n: string, err: string | null) => { total++; if (!err) passed++; row(n, !err, err ?? ""); };
      let first = true;
      for (const [k, db] of [["t1", ":memory:"], ["t2a", "fdb.db"], ["t2b", "fdb.db"]]) {
        row(`${k}.sql`, null, "running");
        const c = collect(); const sql = Uint8Array.from(atob(d.files[`/sq/${k}.sql`]), (x) => x.charCodeAt(0));
        const r = await gs.run({ argv: ["sqlite3", db], cwd: "/sq", stdin: sql, fsId: "sq", files: first ? { "/sq/.keep": "" } : undefined, readBack: k === "t2b" ? ["/sq/fdb.db", "/sq/fdb2.db"] : [] }, c.on);
        first = false;
        const out = c.out(), err = c.err(), w = d.expected[k];
        const diffErr = r.code !== 0 ? `exit ${r.code}: ${err.slice(0, 200)}` : out !== w.out ? firstDiff(out, w.out) : err !== w.err ? firstDiff(err, w.err) : null;
        check(`${k}.sql: stdout (${out.split("\n").length - 1} lines), stderr, exit`, diffErr);
        if (k === "t2b") for (const f of ["fdb.db", "fdb2.db"]) { const b = r.files[`/sq/${f}`]; const h = b ? md5(b) : "missing"; check(`${f} md5 ${h}`, h === d.md5[f] ? null : `want ${d.md5[f]}`); }
        $(`tr[data-n="${k}.sql"]`, $("#sq-rows"))?.remove();
      }
      return { passed, total };
    } finally {
      gs.terminate();
    }
  },
  async lua() {
    const d = await data("lua");
    const gl = new Guest("lua");
    try {
      await gl.load();
      const row = rowsTable($("#lua-rows")); $("#lua-rows").textContent = "";
      const c = collect(); const r = await gl.run({ argv: ["lua", "t1.lua"], cwd: "/lua", files: d.files }, c.on);
      const mask = (s: string) => s.replace(/table: 0x[0-9a-f]+/g, "table: 0x?");
      const err = r.code ? `exit ${r.code}` : mask(c.out()) === mask(d.expected) ? null : firstDiff(c.out(), d.expected);
      row(`t1.lua: ${c.out().split("\n").length - 1} lines identical`, !err, err ?? (c.out() === d.expected ? "byte-identical" : "identical after masking one heap address"));
      return { passed: err ? 0 : 1, total: 1 };
    } finally {
      gl.terminate();
    }
  },
  async qjs() {
    const d = await data("qjs");
    const gq = new Guest("qjs");
    try {
      await gq.load();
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
      return { passed, total: d.cases.length };
    } finally {
      gq.terminate();
    }
  },
};

const runningChecks = new Set<string>();
async function runCheck(name: string) {
  if (runningChecks.has(name)) return;
  runningChecks.add(name);
  const card = $(`[data-check="${name}"]`);
  const btn = $<HTMLButtonElement>(`[data-run="${name}"]`);
  btn.disabled = true; btn.textContent = "running…";
  let errEl = card.querySelector<HTMLElement>(".ch-err");
  if (errEl) errEl.textContent = "";
  const st: any = (g.showcase.checks[name] = { done: false });
  const t0 = performance.now();
  try {
    Object.assign(st, await checks[name]());
  } catch (e) {
    st.error = e instanceof Error ? e.message : String(e);
  } finally {
    runningChecks.delete(name);
  }
  st.ms = performance.now() - t0; st.done = true;
  btn.textContent = st.error ? "error (retry)" : `${st.passed} / ${st.total} · ${ms(st.ms)}`;
  btn.disabled = false; btn.title = st.error ?? "";
  if (st.error) {
    if (!errEl) { errEl = document.createElement("p"); errEl.className = "ch-err"; errEl.setAttribute("role", "alert"); card.append(errEl); }
    errEl.textContent = st.error;
  }
  card.classList.toggle("ok", !st.error && st.passed === st.total);
}
for (const b of $$("[data-run]")) b.addEventListener("click", () => void runCheck(b.dataset.run!));
const runAllBtn = $<HTMLButtonElement>("#run-all");
runAllBtn.addEventListener("click", async () => {
  if (runAllBtn.disabled) return;
  runAllBtn.disabled = true;
  try {
    for (const n of ["lua", "sqlite", "qjs", "jq"]) await runCheck(n);
  } finally {
    runAllBtn.disabled = false;
  }
});

// ---------------------------------------------------------------- translation view (loads its map when scrolled to)
let xv: XlateView | null = null;
const xlate = () => (xv ??= new XlateView($("#xl")));
$("#x-prog").addEventListener("change", () => void xlate().open(($("#x-prog") as HTMLSelectElement).value));
new IntersectionObserver((es, o) => { if (es.some((e) => e.isIntersecting)) { o.disconnect(); if (!xv) void xlate().open(($("#x-prog") as HTMLSelectElement).value, new URLSearchParams(location.search).get("fn") ?? undefined); } }, { rootMargin: "300px" }).observe($("#xl"));

// ---------------------------------------------------------------- start
initRace();
const want = new URLSearchParams(location.search).get("prog");
openTab(want && VALID_PROGS.has(want) ? want : "sqlite3");
g.showcase.ready = true;
