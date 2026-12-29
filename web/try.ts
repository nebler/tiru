import "./theme.ts";
import { Term } from "./term.ts";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const binary = $<HTMLInputElement>("binary"), inputs = $<HTMLInputElement>("inputs");
const args = $<HTMLInputElement>("args"), stdin = $<HTMLTextAreaElement>("stdin");
const run = $<HTMLButtonElement>("run"), stop = $<HTMLButtonElement>("stop");
const download = $<HTMLAnchorElement>("download"), drop = $("drop");
const threads = $<HTMLInputElement>("threads");
$("thread-option").hidden = !("Suspending" in WebAssembly);
const output = document.querySelector<HTMLElement>(".term")!;
const size = (n: number) => n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KiB" : (n / 1048576).toFixed(2) + " MiB";
const time = (ms: number) => ms < 1000 ? ms.toFixed(1) + " ms" : (ms / 1000).toFixed(2) + " s";
const examples: Record<string, [string, string]> = {
  lua: ["", 'print(_VERSION)\nfor i = 1, 5 do print(i, i^2) end\n'],
  jq: ["'map(.name)'", '[{"name":"Ada"},{"name":"Lin"}]\n'],
  sqlite3: [":memory:", "SELECT sqlite_version();\nSELECT 6 * 7 AS answer;\n"],
};

// Split quoted arguments without invoking a shell or expanding variables.
function split(s: string) {
  const words: string[] = [];
  let word = "", quote = "", started = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (!quote && /\s/.test(c)) {
      if (started) words.push(word);
      started = false; word = ""; continue;
    }
    started = true;
    if (c === quote) quote = "";
    else if (!quote && (c === "'" || c === '"')) quote = c;
    else if (c === "\\" && quote !== "'" && i + 1 < s.length) word += s[++i];
    else word += c;
  }
  if (quote) throw new Error("Close the quote in Arguments and run again.");
  if (started) words.push(word);
  return words;
}

let file: File | string, worker: Worker | undefined, timer: number;
function finish(status: string, notice = "") {
  worker?.terminate(); worker = undefined; clearTimeout(timer);
  $("status").textContent = status; $("notice").textContent = notice;
  stop.disabled = true; run.disabled = !file;
}
function explain(raw: string) {
  if (/stack size|stack overflow|too much recursion/i.test(raw)) return "The program ran out of call stack space.";
  if (/null function|signature mismatch|indirect call|table (index|out of bounds)/i.test(raw)) return "The program jumped to an address that Tiru could not resolve.";
  if (/guest trap|unreachable/i.test(raw)) return "An unsupported instruction or unresolved jump stopped the program.";
  if (/futex|no thread can run/i.test(raw)) {
    if (!threads.checked && !$("thread-option").hidden) return "A worker is waiting for another thread. Enable Cooperative threads and run again.";
    return "The program is waiting for a thread that cannot run with Tiru’s cooperative scheduling.";
  }
  if (/memory limit|failed to grow|out of memory/i.test(raw)) return "The program needs more memory than this tab can provide.";
  if (/out of bounds|RangeError/i.test(raw)) return "The program tried to access memory outside the available range.";
  if (/output exceeded/i.test(raw)) return "The program wrote more than the 64 KiB output limit.";
  if (/system call limit/i.test(raw)) return "The program reached the limit of 100,000 system calls.";
  if (/CompileError/i.test(raw)) return "The browser could not compile the translated program.";
  return "Tiru could not finish running this program.";
}
function details(raw: string) {
  $("details").hidden = !raw;
  ($("details") as HTMLDetailsElement).open = false;
  $("raw").textContent = raw;
}
function start() {
  details("");
  finish("Preparing");
  output.replaceChildren();
  const term = new Term(output);
  const stdout = new TextDecoder(), stderr = new TextDecoder();
  if (download.hasAttribute("href")) URL.revokeObjectURL(download.href);
  download.hidden = true; download.removeAttribute("href");
  for (const id of ["size", "funcs", "time", "wasm", "runtime"]) $(id).textContent = "—";
  $("time").removeAttribute("title");
  const name = typeof file === "string" ? file : file.name;
  $("name").textContent = name;
  try {
    const files = Array.from(inputs.files!);
    if (files.length > 32 || files.reduce((n, f) => n + f.size, 0) > 16 << 20)
      throw new Error("Choose up to 32 input files totalling at most 16 MiB.");
    if (new Set(files.map(f => f.name)).size !== files.length) throw new Error("Input files need distinct names.");
    const argv = [name, ...split(args.value)];
    const w = worker = new Worker(new URL("./guest-worker.ts", import.meta.url), { type: "module" });
    stop.disabled = false; run.disabled = true;
    timer = window.setTimeout(() => finish("Stopped", "The 30-second limit was reached. Try a smaller program or shorter input."), 30000);
    w.onerror = () => { if (worker === w) finish("Stopped", "The worker failed. Try a smaller static executable."); };
    w.onmessage = ({ data: m }) => {
      if (worker !== w) return;
      if (m.t === "progress") {
        $("status").textContent = m.stage + "…";
        if (m.size !== undefined) $("size").textContent = size(m.size);
      } else if (m.t === "translated") {
        $("funcs").textContent = m.funcs.toLocaleString();
        $("time").textContent = time(m.ms);
        $("time").title = "Peak translator linear memory: " + size(m.peak);
        $("wasm").textContent = size(m.wasm.length);
        download.href = URL.createObjectURL(new Blob([m.wasm], { type: "application/wasm" }));
        download.download = name + ".wasm"; download.hidden = false;
      } else if (m.t === "out") {
        const decoder = m.fd === 2 ? stderr : stdout;
        term.appendText(decoder.decode(m.b, { stream: true }), m.fd === 2 ? "err" : "");
      } else if (m.t === "exit") {
        term.appendText(stdout.decode()); term.appendText(stderr.decode(), "err");
        $("runtime").textContent = time(m.ms);
        const raw = m.failure ?? "";
        const missing = m.missing.length ? "Linux returned ENOSYS for system calls " + m.missing.join(", ") + "." : "";
        if (m.code) details([raw, missing].filter(Boolean).join("\n"));
        finish("Exit " + m.code, raw ? explain(raw) : m.code ? "The program exited with status " + m.code + "." : "");
      } else if (m.t === "error") {
        details(m.msg);
        finish("Stopped", m.notice ?? explain(m.msg));
      }
    };
    w.postMessage({ t: "local", cooperative: threads.checked, file, inputs: files, run: { t: "run", id: 1, argv, stdin: new TextEncoder().encode(stdin.value) } });
  } catch (e) { finish("Stopped", e instanceof Error ? e.message : String(e)); }
}

function choose(f?: File) {
  if (!f) return;
  file = f; start();
}
drop.onclick = () => binary.click();
binary.onchange = () => { choose(binary.files?.[0]); binary.value = ""; };
drop.ondragover = e => { e.preventDefault(); drop.classList.add("over"); };
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = e => { e.preventDefault(); drop.classList.remove("over"); choose(e.dataTransfer?.files[0]); };
for (const event of ["dragover", "drop"]) window.addEventListener(event, e => e.preventDefault());
inputs.onchange = () => { $("clear").hidden = !inputs.files?.length; };
$("clear").onclick = () => { inputs.value = ""; $("clear").hidden = true; };
run.onclick = start;
stop.onclick = () => finish("Stopped");
for (const button of document.querySelectorAll<HTMLButtonElement>("[data-sample]")) {
  button.onclick = () => {
    file = button.dataset.sample!;
    [args.value, stdin.value] = examples[file];
    inputs.value = ""; $("clear").hidden = true;
    start();
  };
}
