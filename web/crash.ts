// crash.html: the fault matrix, the inspector and the replay links. All the work happens in crash-worker.ts.
import "./theme.ts";
import { FAULT_KINDS, faultApplies, opFates, type Fault, type FaultKind, type StorageOp } from "./crash-fs.ts";
import type { Baseline, BranchResult, FromWorker, Scenario, ToWorker, Verdict } from "./crash-worker.ts";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls = "", text = ""): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text) e.textContent = text;
  return e;
}
const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

// ------------------------------------------------------------------ scenarios
const INVARIANT = "SELECT SUM(balance) FROM accounts;";
const ROWS = "SELECT id, owner, balance FROM accounts ORDER BY id;";
const setup = (journal: string) => `PRAGMA journal_mode=${journal};
CREATE TABLE accounts(id INTEGER PRIMARY KEY, owner TEXT, balance INTEGER, notes TEXT);
CREATE TABLE ledger(id INTEGER PRIMARY KEY, memo TEXT UNIQUE, amount INTEGER);
-- the padding puts Alice and Bob on different 4 KiB pages
INSERT INTO accounts VALUES
  (1, 'Alice', 1000, printf('%.3000c', 'a')),
  (2, 'Bob',   1500, printf('%.3000c', 'b'));
INSERT INTO ledger(memo, amount) VALUES
  (printf('opening %.900c', 'x'), 1000), (printf('deposit %.900c', 'x'), 1500),
  (printf('payroll %.900c', 'x'), 400),  (printf('savings %.900c', 'x'), 600);
`;
const transfer = (sync: string) => `.bail on
PRAGMA synchronous=${sync};
BEGIN;
UPDATE accounts SET balance = balance - 250 WHERE owner = 'Alice';
UPDATE accounts SET balance = balance + 250 WHERE owner = 'Bob';
INSERT INTO ledger(memo, amount) VALUES (printf('rent %.900c', 'x'), 250);
COMMIT;
`;
const scenario = (journal: string, sql: string): Scenario => ({ setup: setup(journal), sql, invariantSql: INVARIANT, rowsSql: ROWS });
type PresetId = "off" | "full" | "wal" | "nobail";
const PRESETS: Record<PresetId, Scenario> = {
  off: scenario("DELETE", transfer("OFF")),
  full: scenario("DELETE", transfer("FULL")),
  wal: scenario("WAL", transfer("FULL")),
  nobail: scenario("DELETE", `-- no ".bail on": the shell carries on after an error
PRAGMA synchronous=FULL;
BEGIN;
UPDATE accounts SET balance = balance - 250 WHERE owner = 'Alice';
UPDATE accounts SET balance = balance + 250 WHERE owner = 'Bob';
COMMIT;
`),
};
const isPreset = (s: string | null): s is PresetId => s !== null && Object.hasOwn(PRESETS, s);
const sameScenario = (a: Scenario, b: Scenario) => JSON.stringify(a) === JSON.stringify(b);

const FAULTS: Record<FaultKind, string> = {
  power_loss: "Power loss", torn_write: "Torn write", reordered_write: "Reordered write", enospc: "ENOSPC", eio: "EIO",
};
const VERDICTS: Record<Verdict, string> = {
  pass: "PASS · atomic and intact", corrupt: "CORRUPT · database damaged", violation: "VIOLATION · atomicity broken", inconclusive: "INCONCLUSIVE · the run did not finish",
};
const GLYPH: Record<Verdict, string> = { pass: "", corrupt: "×", violation: "!", inconclusive: "?" };
const LETTER: Record<StorageOp["kind"], string> = { write: "W", fsync: "S", truncate: "T", unlink: "D", rename: "R", open_trunc: "T" };

// ------------------------------------------------------------------ state
let preset: PresetId | "custom" = "off";
/** the preset that "Reset" goes back to */
let lastPreset: PresetId = "off";
let current: Scenario = PRESETS.off;
let baseline: Baseline | undefined;
const results = new Map<string, BranchResult>();
const cells = new Map<string, HTMLButtonElement>();
let selected: BranchResult | undefined;
/** the visitor picked a cell, so the sweep must not pick one for them */
let picked = false;
let link = "";
const keyOf = (f: Fault) => `${f.kind}:${f.opIndex}`;

// ------------------------------------------------------------------ worker
const STALL_MS = 20_000;
let worker: Worker | undefined, ready = false;
let nextId = 1, sweepId = 0, replayId = 0;
/** digest the running replay must reproduce, and where it came from */
let expected: { disk: string; from: "sweep" | "link" } | undefined;
let stall = 0;

function send(m: ToWorker) {
  if (!worker) {
    const w = worker = new Worker(new URL("./crash-worker.ts", import.meta.url), { type: "module" });
    ready = false;
    w.onmessage = ({ data }: MessageEvent<FromWorker>) => { if (worker === w) receive(data); };
    w.onerror = (e) => { if (worker === w) fail(e.message || "The worker could not start."); };
  }
  worker.postMessage(m);
  watch();
}
function kill() { worker?.terminate(); worker = undefined; clearTimeout(stall); }
/** One branch takes milliseconds. Silence for STALL_MS means the SQL itself does not end. */
function watch() {
  clearTimeout(stall);
  if (ready && (sweepId || replayId)) stall = window.setTimeout(() => fail("Stopped: one run took longer than 20 seconds. Try a smaller workload."), STALL_MS);
}
function fail(message: string) {
  kill();
  sweepId = replayId = 0;
  status(message, true);
  buttons();
}

function receive(m: FromWorker) {
  try { dispatch(m); } finally { watch(); }
}
function dispatch(m: FromWorker) {
  if (m.t === "ready") {
    ready = true;
    if (sweepId || replayId) status(`Loaded sqlite3: ${(m.wasmBytes / 1e6).toFixed(1)} MB of WebAssembly. Running the transfer without faults…`);
  } else if (m.t === "error") {
    if (m.id === sweepId || m.id === replayId) {
      if (!ready) { fail(`sqlite3 could not be loaded. ${m.message}`); return; }
      if (m.id === sweepId) sweepId = 0; else replayId = 0;
      status(m.message, true);
      buttons();
    }
  } else if (m.t === "replayed") {
    if (m.id === replayId) { replayId = 0; replayed(m.baseline, m.result); buttons(); }
  } else if (m.id === sweepId) {
    if (m.t === "baseline") { showBaseline(m.baseline); status(`Testing ${plural(m.baseline.branches, "fault")}…`); }
    else if (m.t === "branch") { record(m.result); counters(m.done, m.elapsedMs); }
    else { sweepId = 0; counters(m.done, m.elapsedMs); finished(m.done, m.stopped); buttons(); }
  }
}

// ------------------------------------------------------------------ sweep
function startSweep() {
  sweepId = nextId++; replayId = 0;
  clearResults();
  picked = false;
  buttons();
  status(ready && worker ? "Running the workload without faults…" : "Loading sqlite3…");
  send({ t: "sweep", id: sweepId, scenario: current });
}
function stopSweep() {
  send({ t: "stop" });
  const id = sweepId;
  setTimeout(() => { if (sweepId === id) { fail("Stopped."); $("status").classList.remove("err"); } }, 1000);
}
function clearResults() {
  results.clear(); cells.clear();
  baseline = selected = undefined;
  $("matrix").replaceChildren(); $("readout").textContent = "";
  $("inspector").hidden = true;
  counters(0, 0);
}
function finished(done: number, stopped: boolean) {
  const bad = { corrupt: 0, violation: 0, inconclusive: 0, pass: 0 };
  for (const r of results.values()) bad[r.verdict]++;
  const broken = bad.corrupt + bad.violation;
  const capped = baseline && baseline.totalOps > baseline.ops.length ? ` Only the first ${baseline.ops.length} of ${baseline.totalOps} storage calls were tested.` : "";
  const unsure = bad.inconclusive ? ` ${plural(bad.inconclusive, "run")} did not finish.` : "";
  let text: string;
  if (stopped) text = `Stopped after ${plural(done, "fault")}; ${broken} broke the database.`;
  else if (!broken) text = preset === "custom" ? `${plural(done, "fault")} tested. None corrupted the database or broke the invariant.`
    : `${plural(done, "fault")}, and every one recovered to the full $2,500.`;
  else {
    const parts = [bad.corrupt && `${bad.corrupt} corrupted it`, bad.violation && `${bad.violation} ${preset === "custom" ? "broke the invariant" : "changed how much money exists"}`].filter(Boolean);
    text = `${broken} of ${plural(done, "fault")} broke the database: ${parts.join(", ")}.`;
  }
  status(text + unsure + capped);
  if (!picked && !stopped) {
    const all = [...results.values()];
    const best = all.find((r) => r.verdict === "corrupt" && r.recovery.integrity.startsWith("***")) ?? all.find((r) => r.verdict === "corrupt")
      ?? all.find((r) => r.verdict === "violation") ?? all.find((r) => r.fault.kind === "torn_write" && r.op.path === "/bank.db");
    if (best) select(best);
  }
}
function status(text: string, error = false) { $("status").textContent = text; $("status").classList.toggle("err", error); }
function buttons() {
  $("run").textContent = sweepId ? "Stop" : "Run fault sweep";
  $("run").classList.toggle("primary", !sweepId);
  $<HTMLButtonElement>("replay").disabled = replayId !== 0;
  const pressed = (b: HTMLElement, on: boolean) => b.setAttribute("aria-pressed", String(on));
  for (const b of document.querySelectorAll<HTMLElement>(".presets [data-preset]")) pressed(b, b.dataset.preset === (preset === "wal" ? "full" : preset));
  for (const b of document.querySelectorAll<HTMLElement>("#journal [data-preset]")) pressed(b, b.dataset.preset === preset);
  $("journal").hidden = preset !== "full" && preset !== "wal";
}
function counters(done: number, ms: number) {
  const count = (v: Verdict) => [...results.values()].filter((r) => r.verdict === v).length;
  $("n-branches").textContent = done.toLocaleString("en-US");
  $("n-rate").textContent = done && ms ? (done / ms * 1000).toFixed(0) : "–";
  for (const v of ["corrupt", "violation"] as const) {
    const n = count(v), b = $(`n-${v}`);
    b.textContent = String(n);
    b.parentElement!.classList.toggle("some", n > 0);
  }
}

// ------------------------------------------------------------------ matrix
const base = (path: string) => path.replace(/^\//, "") || "/";
/** the call as strace would put it, e.g. "pwrite64 /bank.db len=4096 off=8192" */
function callText(op: StorageOp): string {
  const args = [op.length !== undefined && op.kind !== "open_trunc" ? `len=${op.length}` : "", op.offset !== undefined ? `off=${op.offset}` : "", op.to ? `→ ${op.to}` : "", op.kind === "open_trunc" ? "O_TRUNC" : ""];
  return [op.syscall, op.path, ...args].filter(Boolean).join(" ");
}
/** what the bytes are, where SQLite's file formats make that certain */
function role(op: StorageOp): string {
  if (op.kind !== "write") return "";
  if (op.path.endsWith("-journal")) return op.offset === 0 ? "journal header" : op.length === 4096 ? "backup of an old page" : "";
  if (op.path.endsWith("-wal")) return op.offset === 0 ? "WAL header" : op.length === 4096 ? "new page image" : op.length === 24 ? "frame header" : "";
  return op.path === "/bank.db" && op.length === 4096 && op.offset! % 4096 === 0 ? `page ${op.offset! / 4096 + 1}` : "";
}
function cellLabel(kind: FaultKind, op: StorageOp): string {
  const r = results.get(`${kind}:${op.index}`);
  const what = role(op);
  return `${FAULTS[kind]} at #${op.index} ${callText(op)}${what ? ` (${what})` : ""}: ${!faultApplies(kind, op) ? "cannot happen" : r ? VERDICTS[r.verdict] : "not tested yet"}`;
}

function showBaseline(b: Baseline) {
  baseline = b;
  cells.clear();
  const table = el("table");
  table.setAttribute("role", "grid");
  table.setAttribute("aria-label", "Fault matrix: one row per fault, one column per storage system call");
  table.style.setProperty("--n", String(b.ops.length));
  const row = (label: string, cls = "") => {
    const tr = el("tr", cls), th = el("th", "", label);
    th.scope = "row"; tr.append(th); table.append(tr);
    return tr;
  };
  // one lane per file, so the order of journal writes, fsyncs and page writes reads left to right
  for (const path of new Set(b.ops.map((op) => op.path))) {
    const tr = row(base(path), "ops");
    for (const op of b.ops) {
      const td = el("td", op.kind === "fsync" ? "sync" : "", op.path === path ? LETTER[op.kind] : "");
      td.dataset.op = String(op.index);
      tr.append(td);
    }
  }
  const num = row("", "num");
  for (const op of b.ops) num.append(el("td", "", op.index % 5 ? "" : `#${op.index}`));
  for (const kind of FAULT_KINDS) {
    const tr = row(FAULTS[kind]);
    for (const op of b.ops) {
      const td = el("td"), cell = el("button", "cell");
      cell.type = "button";
      cell.tabIndex = -1;
      cell.dataset.kind = kind; cell.dataset.op = String(op.index);
      if (!faultApplies(kind, op)) { cell.classList.add("na"); cell.disabled = true; }
      cell.setAttribute("aria-label", cellLabel(kind, op));
      cells.set(`${kind}:${op.index}`, cell);
      td.append(cell); tr.append(td);
    }
  }
  const first = [...cells.values()].find((c) => !c.disabled);
  if (first) first.tabIndex = 0;
  $("matrix").replaceChildren(table);
}

function record(r: BranchResult) {
  results.set(keyOf(r.fault), r);
  const cell = cells.get(keyOf(r.fault));
  if (!cell) return;
  cell.className = `cell ${r.verdict}`;
  cell.textContent = GLYPH[r.verdict];
  cell.setAttribute("aria-label", cellLabel(r.fault.kind, r.op));
}

const cellOf = (e: Event) => (e.target as Element).closest<HTMLButtonElement>(".cell");
const matrix = $("matrix");
function point(cell: HTMLButtonElement | null) {
  if (!cell || !baseline) return;
  const op = baseline.ops[Number(cell.dataset.op)];
  $("readout").textContent = cellLabel(cell.dataset.kind as FaultKind, op);
  for (const td of matrix.querySelectorAll<HTMLElement>(".ops td")) td.classList.toggle("col", td.dataset.op === cell.dataset.op);
}
matrix.addEventListener("pointerover", (e) => point(cellOf(e)));
matrix.addEventListener("focusin", (e) => {
  const cell = cellOf(e);
  point(cell);
  if (cell) for (const c of cells.values()) c.tabIndex = c === cell ? 0 : -1;
});
matrix.addEventListener("click", (e) => {
  const cell = cellOf(e);
  if (!cell || !baseline) return;
  const fault: Fault = { kind: cell.dataset.kind as FaultKind, opIndex: Number(cell.dataset.op) };
  const r = results.get(keyOf(fault));
  picked = true;
  if (r) { select(r, true); return; }
  startReplay(fault); // not reached by the sweep yet: run just this one
});
matrix.addEventListener("keydown", (e) => {
  const cell = cellOf(e);
  const step: Record<string, [number, number]> = { ArrowLeft: [0, -1], ArrowRight: [0, 1], ArrowUp: [-1, 0], ArrowDown: [1, 0] };
  const d = step[e.key];
  if (!cell || !baseline || !(d || e.key === "Home" || e.key === "End")) return;
  e.preventDefault();
  let row = FAULT_KINDS.indexOf(cell.dataset.kind as FaultKind), col = Number(cell.dataset.op);
  const [dr, dc] = d ?? [0, e.key === "Home" ? 1 : -1];
  if (!d) col = e.key === "Home" ? -1 : baseline.ops.length;
  for (;;) { // skip combinations that cannot happen
    row += dr; col += dc;
    const next = cells.get(`${FAULT_KINDS[row]}:${col}`);
    if (!next) return;
    if (!next.disabled) { next.focus(); return; }
  }
});

// ------------------------------------------------------------------ inspector
function select(r: BranchResult, byVisitor = false) {
  selected = r;
  for (const [k, c] of cells) c.setAttribute("aria-pressed", String(k === keyOf(r.fault)));
  const cell = cells.get(keyOf(r.fault)) ?? null;
  point(cell);
  if (cell) { // on a phone the matrix is wider than the screen
    const c = cell.getBoundingClientRect(), m = matrix.getBoundingClientRect();
    if (c.left < m.left + 140 || c.right > m.right) matrix.scrollLeft += c.left - m.left - m.width * 0.6;
  }
  note("");
  inspect(r);
  void makeLink(r).then((url) => {
    if (selected !== r) return;
    link = url;
    if (byVisitor) history.replaceState(null, "", url);
  });
  if (byVisitor) $("inspector").scrollIntoView({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
}
function note(text: string, cls = "") { $("i-note").textContent = text; $("i-note").className = `i-note ${cls}`; }

function headline(r: BranchResult): string {
  const workload = preset === "custom" ? "workload" : "transfer";
  if (r.verdict === "corrupt") return "The next sqlite3 finds a damaged database";
  if (r.verdict === "inconclusive") return "This run did not finish";
  if (r.verdict === "violation") {
    const diff = Number(r.recovery.invariant) - Number(baseline!.before.invariant);
    if (preset === "custom" || !Number.isFinite(diff) || !r.recovery.invariant) return "The database is readable, but the invariant is broken";
    return diff > 0 ? `$${diff} appeared from nowhere` : `$${-diff} vanished`;
  }
  if (r.state === "before") return `Rolled back: the ${workload} never happened`;
  if (r.state === "after") return `Committed: the ${workload} is complete`;
  return "Recovered to a state that keeps the invariant";
}
function explain(r: BranchResult, lost: number): string {
  const { op } = r, status = `sqlite3 kept running and exited with status ${r.exitCode}.`;
  const others = lost ? `${plural(lost, "earlier unsynced change")} never reached the disk.` : "Nothing else was waiting to be written.";
  switch (r.fault.kind) {
    case "power_loss": return `The power failed before this ${op.syscall} finished. ${others}`;
    case "torn_write": return `Only the first ${Math.floor(op.length! / 2)} of ${op.length} bytes reached the disk before the power failed. Everything earlier was already there.`;
    case "reordered_write": return `The drive did this ${op.syscall} ahead of the others, then the power failed. ${others}`;
    case "enospc": return `This ${op.syscall} returned ENOSPC, disk full. ${status}`;
    case "eio": return `This ${op.syscall} returned EIO, a hardware error. ${status}`;
  }
}
function hexdump(bytes: number[]): string {
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 8) {
    const b = bytes.slice(i, i + 8);
    lines.push(`${i.toString(16).padStart(2, "0")}  ${b.map((x) => x.toString(16).padStart(2, "0")).join(" ").padEnd(23)}  ${b.map((x) => (x > 31 && x < 127 ? String.fromCharCode(x) : ".")).join("")}`);
  }
  return lines.join("\n");
}

function inspect(r: BranchResult) {
  const { op, recovery } = r;
  const ops = baseline!.ops, fates = opFates(ops, r.fault);
  const lost = fates.slice(0, -1).filter((f) => f === "lost").length;
  $("i-badge").textContent = VERDICTS[r.verdict]; $("i-badge").className = `badge ${r.verdict}`;
  $("i-title").textContent = headline(r);
  $("i-what").textContent = explain(r, lost);

  const what = role(op);
  $("i-call").replaceChildren(`#${op.index}  ${callText(op)}`, el("span", "dim", `${what ? `\n${what}` : ""}${op.preview?.length ? `\n${hexdump(op.preview)}${op.length! > op.preview.length ? "\n…" : ""}` : ""}`));

  const fateText: Record<string, string> = { durable: "on disk", lost: "lost", torn: "half written", failed: r.fault.kind === "eio" ? "EIO" : "ENOSPC", cached: "in cache" };
  $("i-fates").replaceChildren(...fates.map((f, i) => {
    const li = el("li", `${f}${i === op.index ? " hit" : ""}`);
    li.append(el("span", "n", `#${i}`), el("span", "call", callText(ops[i])), el("span", "", i === op.index && f === "lost" ? "cut here" : fateText[f]));
    return li;
  }));

  const { before, after } = baseline!;
  const legal = before.invariant === after.invariant ? before.invariant : `${before.invariant} or ${after.invariant}`;
  const held = recovery.invariant === before.invariant || recovery.invariant === after.invariant;
  $("i-boot").replaceChildren(
    el("span", "dim", "sqlite> PRAGMA integrity_check;\n"), el("span", recovery.integrity === "ok" ? "ok" : "bad", `${recovery.integrity || "(no output)"}\n`),
    el("span", "dim", `sqlite> ${current.invariantSql.trim()}\n`), el("span", held ? "ok" : "warn", recovery.invariant || "(no output)"), el("span", "dim", held ? "" : `   expected ${legal}`),
    ...(recovery.failure ? [el("span", "bad", `\n${recovery.failure}`)] : []));

  rows(r, held);
  $("i-state").textContent = { before: "before the workload", after: "after the workload", other: "neither before nor after" }[r.state];
  $("i-exit").textContent = `${r.exitCode}${r.fault.kind === "enospc" || r.fault.kind === "eio" ? "" : " (killed by the power cut)"}`;
  $("i-disk").textContent = r.disk;
  $("i-stderr").textContent = r.stderr;
  $("i-stderr-box").hidden = !r.stderr;
  $("inspector").hidden = false;
  $("i-fates").scrollTop = $("i-fates").scrollHeight; // the fault is the last line
}
function rows(r: BranchResult, held: boolean) {
  const box = $("i-rows"), text = r.recovery.rows || "[]";
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { /* a damaged file can end the output early */ }
  const isRow = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
  if (!Array.isArray(parsed) || !parsed.every(isRow)) {
    box.replaceChildren(el("p", "err", ["This is not a table of rows:", text.slice(0, 500), r.recovery.rowsError].filter(Boolean).join("\n")));
    return;
  }
  const data: Record<string, unknown>[] = parsed;
  if (!data.length) { box.replaceChildren(el("p", "muted", r.recovery.rowsError || "No rows.")); return; }
  const names = Object.keys(data[0]);
  const isNum = (n: string) => data.every((d) => typeof d[n] === "number");
  const table = el("table"), head = el("tr"), body = el("tbody");
  for (const n of names) head.append(el("th", isNum(n) ? "num" : "", n));
  for (const d of data) {
    const tr = el("tr");
    for (const n of names) tr.append(el("td", isNum(n) ? "num" : "", String(d[n] ?? "NULL")));
    body.append(tr);
  }
  const thead = el("thead"); thead.append(head); table.append(thead, body);
  if (current.invariantSql.trim() === INVARIANT && names.at(-1) === "balance") {
    const foot = el("tfoot"), tr = el("tr"), label = el("td", "", "SUM(balance)");
    label.colSpan = names.length - 1;
    tr.append(label, el("td", held ? "num" : "num off", r.recovery.invariant)); foot.append(tr); table.append(foot);
  }
  box.replaceChildren(table, ...(r.recovery.rowsError ? [el("p", "err small", r.recovery.rowsError)] : []));
}

// ------------------------------------------------------------------ replay and links
function startReplay(fault: Fault, want?: typeof expected) {
  replayId = nextId++;
  expected = want;
  buttons();
  note(want ? "Replaying…" : "");
  if (!sweepId) status(ready && worker ? `Replaying one crash at #${fault.opIndex}…` : "Loading sqlite3…");
  send({ t: "replay", id: replayId, scenario: current, fault });
}
function replayed(b: Baseline, r: BranchResult) {
  if (!baseline) showBaseline(b);
  const fromLink = expected?.from === "link";
  record(r);
  if (!sweepId) {
    if (fromLink || results.size === 1) counters(results.size, 0);
    status(fromLink ? "Replayed the crash from this link. Run the sweep to test every other one." : `Replayed ${FAULTS[r.fault.kind].toLowerCase()} at #${r.fault.opIndex} in ${r.ms.toFixed(0)} ms.`);
  }
  select(r, true);
  if (!expected?.disk) return;
  const same = r.disk.startsWith(expected.disk);
  const source = fromLink ? "the link" : "the first run";
  note(same ? `Reproduced exactly: the post-crash disk is byte for byte the one from ${source}.` : `Not the same crash: the post-crash disk differs from the one in ${source}.`, same ? "good" : "bad");
}

const MAX_LINK_SQL = 256 << 10;
async function through(bytes: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  const reader = new Blob([bytes as BlobPart]).stream().pipeThrough(stream as ReadableWritablePair<Uint8Array, BlobPart>).getReader();
  const parts: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > MAX_LINK_SQL) { void reader.cancel(); throw new Error("SQL too long"); }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
/** The SQL always travels with the link, so old links keep working if a preset changes. */
async function makeLink(r: BranchResult): Promise<string> {
  const z = await through(new TextEncoder().encode(JSON.stringify(current)), new CompressionStream("deflate-raw"));
  const q = new URLSearchParams({
    preset, fault: r.fault.kind, op: String(r.fault.opIndex), disk: r.disk.slice(0, 12),
    sql: btoa(String.fromCharCode(...z)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
  });
  return `${location.origin}${location.pathname}#${q}`;
}
async function openLink(): Promise<boolean> {
  const q = new URLSearchParams(location.hash.slice(1));
  const kind = q.get("fault") as FaultKind, op = q.get("op") ?? "", sql = q.get("sql"), id = q.get("preset");
  if (!q.has("fault")) return false;
  try {
    if (!FAULT_KINDS.includes(kind) || !/^\d{1,6}$/.test(op)) throw new Error("no such fault");
    let s: Scenario;
    if (sql) {
      const raw = Uint8Array.from(atob(sql.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      const o = JSON.parse(new TextDecoder().decode(await through(raw, new DecompressionStream("deflate-raw"))));
      s = { setup: o.setup, sql: o.sql, invariantSql: o.invariantSql, rowsSql: o.rowsSql };
      if (Object.values(s).some((v) => typeof v !== "string")) throw new Error("incomplete SQL");
    } else if (isPreset(id)) s = PRESETS[id];
    else throw new Error("no SQL");
    use(s);
    if (sweepId) { sweepId = 0; send({ t: "stop" }); }
    clearResults();
    picked = true;
    startReplay({ kind, opIndex: Number(op) }, { disk: q.get("disk") ?? "", from: "link" });
  } catch {
    status("This replay link is damaged or incomplete. Ask for it again, or run a sweep.", true);
    buttons();
  }
  return true;
}

// ------------------------------------------------------------------ controls
const fields = { setup: $<HTMLTextAreaElement>("e-setup"), sql: $<HTMLTextAreaElement>("e-sql"), invariantSql: $<HTMLTextAreaElement>("e-inv"), rowsSql: $<HTMLTextAreaElement>("e-rows") };
function use(s: Scenario) {
  current = s;
  const id = (Object.keys(PRESETS) as PresetId[]).find((k) => sameScenario(PRESETS[k], s));
  preset = id ?? "custom";
  if (id) lastPreset = id;
  for (const k of Object.keys(fields) as (keyof Scenario)[]) fields[k].value = s[k];
  buttons();
}
/** a sweep replaces whatever crash the address bar named */
function sweepAfresh() {
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
  startSweep();
}
for (const b of document.querySelectorAll<HTMLElement>("[data-preset]")) {
  b.addEventListener("click", () => { use(PRESETS[b.dataset.preset as PresetId]); sweepAfresh(); });
}
$("run").addEventListener("click", () => { if (sweepId) stopSweep(); else sweepAfresh(); });
$("form").addEventListener("submit", (e) => {
  e.preventDefault();
  use({ setup: fields.setup.value, sql: fields.sql.value, invariantSql: fields.invariantSql.value, rowsSql: fields.rowsSql.value });
  sweepAfresh();
  document.querySelector(".sweep")!.scrollIntoView({ block: "start" });
});
$("reset").addEventListener("click", () => { for (const k of Object.keys(fields) as (keyof Scenario)[]) fields[k].value = PRESETS[lastPreset][k]; });
$("replay").addEventListener("click", () => { if (selected) startReplay(selected.fault, { disk: selected.disk, from: "sweep" }); });
$("copy").addEventListener("click", async () => {
  if (!link) return;
  history.replaceState(null, "", link);
  try { await navigator.clipboard.writeText(link); note("Link copied. Anyone who opens it replays this exact crash.", "good"); }
  catch { note("This browser blocked copying. The link is in the address bar."); }
});
addEventListener("hashchange", () => void openLink());

use(PRESETS.off);
void openLink().then((opened) => {
  const saveData = (navigator as { connection?: { saveData?: boolean } }).connection?.saveData;
  if (!opened && !saveData) startSweep();
});
