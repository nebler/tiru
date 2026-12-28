import "./theme.ts";
import { Term } from "./term.ts";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const binary = $<HTMLInputElement>("binary"), inputs = $<HTMLInputElement>("inputs");
const args = $<HTMLInputElement>("args"), stdin = $<HTMLTextAreaElement>("stdin");
const run = $<HTMLButtonElement>("run"), stop = $<HTMLButtonElement>("stop");
const download = $<HTMLAnchorElement>("download"), drop = $("drop");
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
function start() {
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
        const messages = [];
        if (m.code === 70 && output.textContent?.includes("guest trap at"))
          messages.push("An unsupported instruction or unresolved jump stopped the program. See the address above.");
        if (m.missing.length) messages.push("Unsupported Linux system call(s): " + m.missing.join(", ") + ". The program received ENOSYS.");
        finish("Exit " + m.code, messages.join(" "));
      } else if (m.t === "error") finish("Stopped", m.msg);
    };
    w.postMessage({ t: "local", file, inputs: files, run: { t: "run", id: 1, argv, stdin: new TextEncoder().encode(stdin.value) } });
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
