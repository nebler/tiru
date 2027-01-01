// Headless browser check of the showcase site (out/site/, built by web/build.ts): every program runs and prints
// the right thing, the in-browser correctness checks pass, the translation view decodes, the race runs.
//
//   node web/check.ts [--browser=chrome|firefox|webkit] [--quick] [--shots] [--no-race]
//     --quick   skip the slow parts (jq's 838 upstream tests, the race)
//     --shots   write screenshots to web/screenshots/
//
// Needs playwright-core (not a dependency of this repo): `npm i -D playwright-core`, or PLAYWRIGHT=<path to an
// existing playwright-core package>. Chrome uses the installed Google Chrome; firefox/webkit need Playwright's builds.
// Starts web/serve.ts on 127.0.0.1 and stops it at the end. Exit code 0 only if every check passes.
import { spawn } from "node:child_process";
import { gunzipSync } from "node:zlib";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const which = (args.find((a) => a.startsWith("--browser=")) ?? "--browser=chrome").split("=")[1];
const quick = args.includes("--quick"), shots = args.includes("--shots"), race = !args.includes("--no-race") && !quick;
const root = path.resolve(import.meta.dirname, "..");
const spec = process.env.PLAYWRIGHT ? pathToFileURL(path.join(process.env.PLAYWRIGHT, "index.mjs")).href : "playwright-core";
let pw: any;
try { pw = await import(spec); } catch { console.log("playwright-core not found: skipping (see the header of web/check.ts)"); process.exit(0); }
if (!fs.existsSync(path.join(root, "out", "site", "data", "lua", "prog.wasm"))) { console.log("out/site not built: run node web/build.ts"); process.exit(1); }

function startServer(extra: string[] = []): Promise<{ proc: ReturnType<typeof spawn>; base: string }> {
  return new Promise((res, rej) => {
    const proc = spawn(process.execPath, [path.join(import.meta.dirname, "serve.ts"), "0", ...extra], { stdio: ["ignore", "pipe", "inherit"] });
    let buf = "";
    proc.stdout!.on("data", (d) => {
      buf += d.toString();
      const m = /http:\/\/127\.0\.0\.1:(\d+)\//.exec(buf);
      if (m) res({ proc, base: `http://127.0.0.1:${m[1]}/` });
    });
    proc.on("exit", (code) => rej(new Error(`serve.ts exited early with ${code}`)));
  });
}

const { proc: server, base } = await startServer();
const browser = which === "chrome" ? await pw.chromium.launch({ channel: "chrome" }) : await pw[which].launch();
const shotDir = path.join(import.meta.dirname, "screenshots"); if (shots) fs.mkdirSync(shotDir, { recursive: true });
let failed = 0;
const ok = (name: string, cond: boolean, detail = "") => { console.log(`${cond ? "PASS" : "FAIL"} [${which}] ${name}${detail ? "  " + detail : ""}`); if (!cond) failed++; };
const T = 120_000;

const hasUnkernel = fs.existsSync(path.join(root, "out", "site", "vendor", "unkernel", "web.mjs"));
const hasAlpine = fs.existsSync(path.join(root, "out", "site", "data", "alpine", "lua5.4", "bundle.json"));

const LOCAL_HOME_NEEDLE = Buffer.from("/" + "Users/");

function findLocalPathLeaks(dir: string, leaks: string[] = []): string[] {
  if (!fs.existsSync(dir)) return leaks;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) findLocalPathLeaks(p, leaks);
    else if (e.isFile()) {
      if (fs.readFileSync(p).includes(LOCAL_HOME_NEEDLE)) leaks.push(path.relative(root, p));
    }
  }
  return leaks;
}

async function newPage(q = "", opts: any = {}, baseUrl = base) {
  const { allowConsoleErrors = false, ...ctxOpts } = opts;
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, ...ctxOpts });
  page.on("pageerror", (e: Error) => { ok("pageerror", false, e.message); });
  page.on("console", (msg: any) => {
    if (msg.type() !== "error" || allowConsoleErrors) return;
    const loc = msg.location()?.url ?? "";
    if (!hasUnkernel && loc.includes("vendor/unkernel/")) return;
    ok("console error", false, `${msg.text()}${loc ? ` (${loc})` : ""}`);
  });
  await page.goto(baseUrl + q);
  await page.waitForFunction(() => (globalThis as any).showcase?.ready, null, { timeout: T });
  return page;
}
const termText = (page: any, prog: string) => page.textContent(`[data-term="${prog}"] .term`);
async function repl(page: any, prog: string, line: string, want: string) {
  await page.click(`[data-prog="${prog}"]`);
  await page.waitForFunction((p: string) => (globalThis as any).showcase.repl[p]?.idle, prog, { timeout: T });
  await page.evaluate(([p, l]: string[]) => (globalThis as any).showcase.repl[p].send(l), [prog, line]);
  try { await page.waitForFunction(([p, w]: string[]) => document.querySelector(`[data-term="${p}"] .term`)!.textContent!.includes(w) && (globalThis as any).showcase.repl[p].idle, [prog, want], { timeout: T }); } catch { /* reported below */ }
  const t = await termText(page, prog);
  ok(`${prog} prompt`, t.includes(want), JSON.stringify(t.slice(-120)));
}

// Small, single-segment ELF fixtures exercise the real decoder and host.
function executable(...words: number[]) {
  const b = Buffer.alloc(120 + 4 * words.length);
  b.set([127, 69, 76, 70, 2, 1, 1]);
  b.writeUInt16LE(2, 16); b.writeUInt16LE(183, 18); b.writeUInt32LE(1, 20);
  b.writeUInt32LE(0x10078, 24); b.writeUInt32LE(64, 32);
  b.writeUInt16LE(64, 52); b.writeUInt16LE(56, 54); b.writeUInt16LE(1, 56);
  b.writeUInt32LE(1, 64); b.writeUInt32LE(5, 68); b.writeUInt32LE(0x10000, 80);
  b.writeUInt32LE(b.length, 96); b.writeUInt32LE(b.length, 104);
  words.forEach((word, i) => b.writeUInt32LE(word, 120 + 4 * i));
  return b;
}

async function checkLocal() {
  const p = await browser.newPage({ viewport: { width: 1280, height: 850 }, colorScheme: "light" });
  p.on("pageerror", (e: Error) => ok("local page error", false, e.message));
  const requests: string[] = [];
  p.on("request", (r: any) => requests.push(r.method() + " " + r.url()));
  await p.goto(base + "try.html");
  const tryNav = await p.evaluate(() => [...document.querySelectorAll("header nav a")].map((a) => a.getAttribute("href")));
  ok("try.html unified 4-page nav", JSON.stringify(tryNav) === JSON.stringify(["./", "crash.html", "bomb.html", "try.html"]), JSON.stringify(tryNav));
  const done = () => p.waitForFunction(() => /^(Exit |Stopped)/.test(document.querySelector("#status")!.textContent!), null, { timeout: 40000 });
  const result = () => p.textContent(".term");
  const file = (name: string, buffer: Buffer) => ({ name, buffer, mimeType: "application/octet-stream" });
  await p.evaluate(() => {
    const input = document.createElement("input"); input.type = "file"; input.id = "fixture"; input.hidden = true; document.body.append(input);
  });
  async function drop(source: string | Buffer) {
    await p.setInputFiles("#fixture", typeof source === "string" ? source : file("test", source));
    await p.evaluate(() => {
      const dt = new DataTransfer();
      dt.items.add(document.querySelector<HTMLInputElement>("#fixture")!.files![0]);
      document.querySelector("#drop")!.dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true }));
    });
    await done();
  }
  const read = (f: string) => fs.readFileSync(path.join(root, "tests", f), "utf8");
  const events = gunzipSync(fs.readFileSync(path.join(root, "tests/jq/data/events-1k.json.gz")));
  for (const [name, argv, stdin, inputs, expected] of [
    ["lua", "t1.lua", "", [path.join(root, "tests/lua/t1.lua")], read("lua/t1.expected")],
    ["jq", "'.[0]' events-1k.json", "", [file("events-1k.json", events)], JSON.parse(read("jq/expected-native.json")).first.out],
    ["sqlite3", ":memory:", read("sqlite/t1.sql"), [], read("sqlite/expected/t1.out")],
  ] as const) {
    await p.fill("#args", argv); await p.fill("#stdin", stdin); await p.setInputFiles("#inputs", inputs);
    await drop(path.join(process.env.TIRU_PROGRAMS ?? path.join(root, "programs/bin"), name + ".guest"));
    const mask = (s: string) => name === "lua" ? s.replace(/table: 0x[0-9a-f]+/g, "table: 0x?") : s;
    const output = await result();
    const matches = await p.textContent("#status") === "Exit 0" && mask(output) === mask(expected);
    ok("drop " + name, matches, matches ? "" : (await p.textContent("#notice")) || output.slice(-50));
    if (await p.isVisible("#download")) {
      const [download] = await Promise.all([p.waitForEvent("download"), p.click("#download")]);
      ok(name + " browser Wasm matches CLI", fs.readFileSync(await download.path()).equals(fs.readFileSync(path.join(root, "out/site/data", name, "prog.wasm"))));
    } else ok(name + " download", false);
  }
  await p.fill("#args", ""); await p.fill("#stdin", "");
  // Optional release binaries, kept outside the repository.
  for (const [name, argv, input, content, expected] of [
    ["rg", "-in memfs hello.txt", "hello.txt", "Tiru\nMemFs\n", "2:MemFs"],
    ["jq171", "-nc '[range(5)]|map(.*2)'", "input.json", "[]", "[0,2,4,6,8]"],
    ["dust", "-Pcs -T1 -w80 /", "hello.txt", "hello world\n", "hello.txt"],
    ["fd", "hello", "hello.txt", "hello world\n", "hello.txt"],
    ["just", "--list", "justfile", "hello:\n    echo hello\n", "    hello"],
  ]) {
    const binary = process.env["TIRU_CHECK_" + name.toUpperCase()];
    if (!binary) continue;
    if (name === "dust") await p.check("#threads");
    await p.fill("#args", argv);
    await p.setInputFiles("#inputs", [file(input, Buffer.from(content))]);
    await drop(binary);
    const output = await result();
    if (name === "dust") await p.uncheck("#threads");
    ok("drop " + name, await p.textContent("#status") === "Exit 0" && output.includes(expected)
      && !await p.textContent("#notice"), output.slice(-300));
  }
  await p.fill("#args", ""); await p.setInputFiles("#inputs", []);
  const x86 = executable(0); x86.writeUInt16LE(62, 18);
  const narrow = executable(0); narrow[4] = 1;
  const dynamic = executable(...Array(12).fill(0));
  dynamic.writeUInt32LE(3, 64); dynamic.writeUInt32LE(120, 72); dynamic.writeUInt32LE(48, 96);
  dynamic.write("/lib/ld-linux-aarch64.so.1", 120);
  for (const [input, message] of [
    [Buffer.from("hello"), "isn’t an ELF"], [x86, "x86-64"], [narrow, "32-bit"],
    [Buffer.from([207, 250, 237, 254]), "macOS"], [dynamic, "/lib/ld-linux-aarch64.so.1"],
    [executable(0).subarray(0, 65), "malformed"], [Buffer.alloc(16 * 1024 * 1024 + 1), "too large"],
    [executable(0), "unsupported instruction"],
    [executable(0x94000000), "call stack space"],
    [executable(0x10000009, 0x91001129, 0xd61f0120), "could not resolve"],
  ] as const) {
    await drop(input);
    const notice = await p.textContent("#notice");
    ok("drop " + message, notice.includes(message), notice);
  }
  ok("raw trap details", !!(await p.textContent("#raw")) && await p.isVisible("#details"));
  // LD4R from sp, CMHI, pipe2(sp, 0), exit with the syscall result.
  await drop(executable(0x4d60ebe0, 0x7ee03422, 0x910003e0, 0xd2800001, 0xd2800768, 0xd4000001, 0xd2800ba8, 0xd4000001));
  ok("replicate load, scalar compare and pipe", await p.textContent("#status") === "Exit 0");
  // Unknown syscall 999 followed by a successful fallback.
  await drop(executable(0xd2807ce8, 0xd4000001, 0xd2800000, 0xd2800ba8, 0xd4000001));
  ok("handled ENOSYS stays quiet", await p.textContent("#status") === "Exit 0" && !await p.textContent("#notice") && !await p.isVisible("#details"));
  await p.setInputFiles("#binary", file("loop", executable(0x14000000)));
  await p.waitForFunction(() => document.querySelector("#status")!.textContent!.startsWith("Running"));
  await p.click("#stop"); ok("stop infinite loop", await p.textContent("#status") === "Stopped");
  for (const [sample, want] of [["lua", "Lua 5.4"], ["sqlite3", "42"], ["jq", "Ada"]]) {
    await p.press('[data-sample="' + sample + '"]', "Enter"); await done();
    ok("example " + sample, await p.textContent("#status") === "Exit 0" && (await result()).includes(want));
    if (shots && sample === "lua") await p.screenshot({ path: path.join(shotDir, `try-${which}.png`), fullPage: true });
  }
  await p.setViewportSize({ width: 390, height: 844 }); await p.click("#theme");
  ok("local page fits phone", await p.evaluate(() => document.documentElement.scrollWidth <= 390));
  if (shots) await p.screenshot({ path: path.join(shotDir, `try-phone-${which}.png`), fullPage: true });
  ok("only local GETs", requests.every(r => r.startsWith("GET " + base)));
  await p.close();
}

try {
  // --- static deployment hygiene: zero local macOS home paths anywhere in out/site/
  const leaks = findLocalPathLeaks(path.join(root, "out", "site"));
  ok("zero local home paths in out/site/", leaks.length === 0, leaks.join(", "));

  await checkLocal();
  // --- the four programs + Alpine dynamic tab, worker + Atomics (cross-origin isolated)
  const page = await newPage();
  ok("cross-origin isolated", await page.evaluate(() => globalThis.crossOriginIsolated));
  const navHrefs = await page.evaluate(() => [...document.querySelectorAll("header nav a")].map((a) => a.getAttribute("href")));
  ok("unified 4-page header nav", JSON.stringify(navHrefs) === JSON.stringify(["./", "crash.html", "bomb.html", "try.html"]), JSON.stringify(navHrefs));
  const demoHrefs = await page.evaluate(() => [...document.querySelectorAll(".demos a.demo-card")].map((a) => a.getAttribute("href")));
  ok("featured demos strip", JSON.stringify(demoHrefs) === JSON.stringify(["crash.html", "bomb.html", "try.html"]), JSON.stringify(demoHrefs));
  // the sample database holds one row per Wasm function of the four programs (web/build.ts): expect the sum the
  // address-map indexes give (it changes with the translator, e.g. loop functions repeat their loop's instructions)
  const insns = ["sqlite3", "jq", "lua", "qjs"].reduce((s, n) => s + (JSON.parse(fs.readFileSync(path.join(root, "out", "site", "data", n, "map", "index.json"), "utf8")) as number[][]).reduce((t, r) => t + r[3], 0), 0);
  await repl(page, "sqlite3", "SELECT count(*), sum(arm64_insns) FROM functions;", String(insns));
  if (shots) { await page.locator("#run").screenshot({ path: path.join(shotDir, `run-sqlite3-${which}.png`) }); }
  await repl(page, "lua", "print(string.format('%a', 0.1), pcall(error, 'x', 0), 6 * 7)", "0x1.999999999999ap-4\tfalse\t42");
  await repl(page, "qjs", "[1, 2, 3].map(x => x ** 2).join('|') + ' ' + 2n ** 64n", "1|4|9 18446744073709551616");
  if (shots) await page.locator("#run").screenshot({ path: path.join(shotDir, `run-qjs-${which}.png`) });
  if (hasAlpine) {
    await repl(page, "alpine", "print(_VERSION, pcall(error, 'dyn'))", "Lua 5.4\tfalse\tdyn");
    const alpineLibs = await page.textContent("[data-alpine-libs]");
    ok("alpine dynamic libs reported", !!alpineLibs && alpineLibs.includes("liblua-5.4.so.0"), alpineLibs ?? "");
  }
  await page.click('[data-prog="jq"]');
  await page.waitForFunction(() => (globalThis as any).showcase.jq?.runs >= 1, null, { timeout: T });
  await page.fill("#jq-filter", '[.[] | select(.name | test("^s")) | .name] | first');
  await page.click("#jq-run");
  await page.waitForFunction(() => (globalThis as any).showcase.jq.runs >= 2, null, { timeout: T });
  const jq = await page.evaluate(() => (globalThis as any).showcase.jq.last);
  ok("jq playground", jq.code === 0 && jq.out === '"sqlite3"\n', JSON.stringify(jq));
  if (shots) await page.locator("#run").screenshot({ path: path.join(shotDir, `run-jq-${which}.png`) });

  // --- correctness checks in the page
  for (const c of quick ? ["lua", "sqlite", "qjs"] : ["lua", "sqlite", "qjs", "jq"]) {
    await page.click(`[data-run="${c}"]`);
    await page.waitForFunction((n: string) => (globalThis as any).showcase.checks[n]?.done, c, { timeout: 600_000 });
    const r = await page.evaluate((n: string) => (globalThis as any).showcase.checks[n], c);
    ok(`check ${c}`, !r.error && r.passed === r.total && r.total > 0, `${r.passed}/${r.total} in ${Math.round(r.ms)} ms${r.error ? " " + r.error : ""}`);
  }
  if (shots) await page.locator("#check").screenshot({ path: path.join(shotDir, `checks-${which}.png`) });

  // --- translation view: default function of each program renders (slicing Wasm from prog.wasm)
  await page.locator("#xlate").scrollIntoViewIfNeeded();
  for (const prog of ["lua", "sqlite3", "qjs", "jq"]) {
    await page.selectOption("#x-prog", prog);
    await page.waitForFunction((p: string) => (globalThis as any).xlateReady?.prog === p, prog, { timeout: T });
    const x = await page.evaluate(() => (globalThis as any).xlateReady);
    ok(`translation view ${prog}`, x.unknown === 0 && x.depth === 0 && x.wasm > 10, JSON.stringify(x));
  }
  // Check deep function legibility + windowed virtualization on JS_CallInternal.loop (qjs)
  await page.selectOption("#x-prog", "qjs");
  await page.waitForFunction(() => (globalThis as any).xlateReady?.prog === "qjs", null, { timeout: T });
  const bigBtn = page.locator('#xl .x-list button', { hasText: 'JS_CallInternal.loop' }).first();
  const hasBigBtn = (await bigBtn.count()) > 0;
  ok("JS_CallInternal.loop button present", hasBigBtn);
  if (hasBigBtn) {
    await bigBtn.click();
    await page.waitForFunction(() => (globalThis as any).xlateReady?.fn === "JS_CallInternal.loop", null, { timeout: T });
    const checkDeep = await page.evaluate(() => {
      const pane = document.querySelector("#xl .x-wasm") as HTMLElement;
      pane.scrollTop = Math.floor(pane.scrollHeight / 2);
      return new Promise<{ rendered: number; visibleText: number }>((res) => requestAnimationFrame(() => requestAnimationFrame(() => {
        const rows = [...pane.querySelectorAll<HTMLElement>(".r.w")];
        const pr = pane.getBoundingClientRect();
        let visibleText = 0;
        for (const r of rows) {
          const ia = r.querySelector(".ia") as HTMLElement | null;
          if (!ia) continue;
          const t = ia.textContent ?? "";
          const m = /\S/.exec(t);
          if (!m) continue;
          const range = document.createRange();
          const walker = document.createTreeWalker(ia, NodeFilter.SHOW_TEXT);
          let node: Node | null;
          while ((node = walker.nextNode())) {
            const idx = (node.textContent ?? "").search(/\S/);
            if (idx >= 0) {
              range.setStart(node, idx); range.setEnd(node, idx + 1);
              if (range.getBoundingClientRect().left < pr.right - 8) visibleText++;
              break;
            }
          }
        }
        res({ rendered: rows.length, visibleText });
      })));
    });
    ok("deep function legible & virtualized", checkDeep.rendered > 10 && checkDeep.rendered < 200 && checkDeep.visibleText === checkDeep.rendered, JSON.stringify(checkDeep));
  }
  await page.selectOption("#x-prog", "lua");
  await page.waitForFunction(() => (globalThis as any).xlateReady?.prog === "lua", null, { timeout: T });
  await page.hover("#xl .x-left .r[data-pc]:not([data-pc='-1']) >> nth=6");
  const hl = await page.locator("#xl .x-wasm .r.hl").count();
  ok("hover highlights the emitted Wasm", hl > 0, `${hl} Wasm rows highlighted`);
  // Check keyboard focus retention across overlapping repaint and block jump in translation pane
  const focusCheck = await page.evaluate(async () => {
    const pane = document.querySelector("#xl .x-left") as HTMLElement;
    const link = pane.querySelector<HTMLButtonElement>(".bl-link");
    if (!link) return { found: false, keptOnScroll: false, keptOnJump: false };
    link.focus();
    pane.scrollTop = 40;
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    const keptOnScroll = document.activeElement === link;
    link.click();
    const keptOnJump = document.activeElement !== null && pane.contains(document.activeElement);
    return { found: true, keptOnScroll, keptOnJump };
  });
  ok("translation pane retains keyboard focus", focusCheck.found && focusCheck.keptOnScroll && focusCheck.keptOnJump, JSON.stringify(focusCheck));
  if (shots) await page.locator("#xlate").screenshot({ path: path.join(shotDir, `translation-${which}.png`) });

  // --- race (unkernel in the tab, if it was vendored)
  if (race) {
    await page.locator("#race").scrollIntoViewIfNeeded();
    await page.selectOption("#race-w", "lua");
    await page.click("#race-go");
    await page.waitForFunction(() => (globalThis as any).showcase.race.runs.length >= 1, null, { timeout: 300_000 });
    const r = await page.evaluate(() => (globalThis as any).showcase.race);
    const out = await page.textContent("#race-out");
    ok("race", r.runs[0].tiru > 0 && (out.match(/832040/g) ?? []).length >= 1, JSON.stringify(r.runs[0]) + " " + JSON.stringify(out));
    if (shots) await page.locator("#race").screenshot({ path: path.join(shotDir, `race-${which}.png`) });
  }
  if (shots) {
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: path.join(shotDir, `top-${which}.png`) });
    await page.locator("#limits").screenshot({ path: path.join(shotDir, `limits-${which}.png`) });
  }
  await page.close();

  // --- JSPI mode (main thread, no worker) for a REPL
  const p2 = await newPage("?stdin=jspi&prog=lua");
  if (await p2.evaluate(() => !!(WebAssembly as any).Suspending)) await repl(p2, "lua", "print(('jspi'):upper(), 2^10)", "JSPI\t1024.0");
  else console.log(`SKIP [${which}] JSPI not available`);
  await p2.close();

  // --- regression: ?prog="] does not inject into querySelector
  const pBadProg = await newPage("?prog=%22%5D");
  ok("invalid ?prog= falls back cleanly", await pBadProg.evaluate(() => (globalThis as any).showcase?.ready === true));
  await pBadProg.close();

  // --- regression: HTTP 500 on prog.wasm recovers cleanly in Race (no stuck button or pageerror)
  const pErr = await newPage("", { allowConsoleErrors: true });
  await pErr.route("**/data/jq/prog.wasm*", (route: any) => route.fulfill({ status: 500, body: "boom" }));
  await pErr.selectOption("#race-w", "jq");
  await pErr.click("#race-go");
  await pErr.waitForFunction(() => !(document.querySelector("#race-go") as HTMLButtonElement).disabled, null, { timeout: 20_000 });
  const raceNote = await pErr.textContent("#race-note");
  ok("race recovers from HTTP 500", raceNote.includes("500") || raceNote.includes("failed"), raceNote);
  await pErr.close();

  // --- regression: --no-isolation does not link #mode-switch to ?stdin=worker
  // --- regression: non-isolated browser without JSPI shows graceful REPL fallback & still runs jq
  const noIso = await startServer(["--no-isolation"]);
  try {
    const pNoIso = await newPage("", {}, noIso.base);
    const hasHref = await pNoIso.evaluate(() => document.querySelector("#mode-switch")!.hasAttribute("href"));
    ok("non-isolated mode-switch has no worker href", !hasHref);
    await pNoIso.close();

    const pFallback = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    const fbErrors: string[] = [];
    pFallback.on("pageerror", (e: Error) => fbErrors.push(`pageerror: ${e.message}`));
    pFallback.on("console", (msg: any) => {
      if (msg.type() !== "error") return;
      const loc = msg.location()?.url ?? "";
      if (!hasUnkernel && loc.includes("vendor/unkernel/")) return;
      fbErrors.push(`console: ${msg.text()}`);
    });
    await pFallback.addInitScript(() => { try { delete (WebAssembly as any).Suspending; } catch {} });
    await pFallback.goto(noIso.base);
    await pFallback.waitForFunction(() => (globalThis as any).showcase?.ready, null, { timeout: T });
    const fbState = await pFallback.evaluate(() => {
      const meta = document.querySelector('[data-term="sqlite3"] .meta');
      const links = [...(meta?.querySelectorAll("a") ?? [])].map((a) => a.getAttribute("href"));
      return {
        unsupported: Boolean((globalThis as any).showcase?.repl?.sqlite3?.unsupported),
        hasJqBtn: Boolean(meta?.querySelector("[data-open-jq]")),
        links,
      };
    });
    ok("non-isolated no-JSPI REPL fallback is graceful", fbErrors.length === 0 && fbState.unsupported && fbState.hasJqBtn && JSON.stringify(fbState.links) === JSON.stringify(["crash.html", "bomb.html", "try.html"]), JSON.stringify({ fbErrors, fbState }));
    await pFallback.click('[data-term="sqlite3"] [data-open-jq]');
    await pFallback.waitForFunction(() => (globalThis as any).showcase.jq?.runs >= 1, null, { timeout: T });
    const fbJq = await pFallback.evaluate(() => (globalThis as any).showcase.jq.last);
    ok("jq playground works without COOP/COEP or JSPI", fbErrors.length === 0 && fbJq?.code === 0, JSON.stringify(fbJq));
    await pFallback.close();
  } finally { noIso.proc.kill(); }

  // --- optional sibling pages: crash.html and bomb.html (verified automatically once merged)
  if (fs.existsSync(path.join(root, "out", "site", "crash.html"))) {
    const pCrash = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    const errs: string[] = [];
    pCrash.on("pageerror", (e: Error) => errs.push(`pageerror: ${e.message}`));
    pCrash.on("console", (msg: any) => {
      if (msg.type() === "error") errs.push(`console: ${msg.text()}`);
    });
    await pCrash.goto(base + "crash.html");
    await pCrash.waitForFunction(() => {
      const btn = document.querySelector("#run")?.textContent?.trim();
      const branches = document.querySelector("#n-branches")?.textContent?.trim();
      return btn === "Run fault sweep" && !!branches && branches !== "0";
    }, null, { timeout: T });
    const crashState = await pCrash.evaluate(() => ({
      statusErr: document.querySelector("#status")?.classList.contains("err") ?? false,
      statusText: document.querySelector("#status")?.textContent?.trim() ?? "",
      branches: Number(document.querySelector("#n-branches")?.textContent?.trim() ?? "0"),
      corrupt: Number(document.querySelector("#n-corrupt")?.textContent?.trim() ?? "0"),
    }));
    ok("crash.html sweep completes cleanly with corruption observed", errs.length === 0 && !crashState.statusErr && crashState.corrupt > 0, JSON.stringify({ errs, crashState }));
    await pCrash.close();
  }
  if (fs.existsSync(path.join(root, "out", "site", "bomb.html"))) {
    const pBomb = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    const errs: string[] = [];
    pBomb.on("pageerror", (e: Error) => errs.push(`pageerror: ${e.message}`));
    pBomb.on("console", (msg: any) => {
      if (msg.type() === "error") errs.push(`console: ${msg.text()}`);
    });
    await pBomb.goto(base + "bomb.html");
    await pBomb.waitForFunction(() => (globalThis as any).bomb?.ready === true, null, { timeout: T });
    ok("bomb.html loads and boots ready with zero errors", errs.length === 0, errs.join("; "));
    await pBomb.close();
  }

  // --- mobile header nav fits all 4 links at 390 px without clipping
  {
    const pMob = await newPage("", { viewport: { width: 390, height: 844 } });
    const mob = await pMob.evaluate(() => {
      const links = [...document.querySelectorAll<HTMLElement>("header nav a")];
      const rects = links.map((a) => {
        const r = a.getBoundingClientRect();
        return { text: a.textContent?.trim(), left: Math.round(r.left), right: Math.round(r.right), width: Math.round(r.width) };
      });
      return {
        scrollWidth: document.documentElement.scrollWidth,
        allVisible: rects.length === 4 && rects.every((r) => r.left >= 0 && r.right <= 390 && r.width > 0),
        rects,
      };
    });
    ok("mobile 390px header shows all 4 nav links unclipped", mob.scrollWidth <= 390 && mob.allVisible, JSON.stringify(mob));
    await pMob.close();
  }

  if (shots) {
    // phone width, dark
    const p3 = await newPage("", { viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, colorScheme: "dark" });
    await p3.waitForFunction(() => (globalThis as any).showcase.repl.sqlite3?.idle, null, { timeout: T });
    await p3.evaluate(() => (globalThis as any).showcase.repl.sqlite3.send("SELECT * FROM programs;"));
    await p3.waitForTimeout(800);
    await p3.screenshot({ path: path.join(shotDir, `phone-dark-${which}.png`), fullPage: false });
    await p3.locator("#run").screenshot({ path: path.join(shotDir, `phone-run-dark-${which}.png`) });
    await p3.locator("#xlate").scrollIntoViewIfNeeded();
    await p3.waitForFunction(() => (globalThis as any).xlateReady, null, { timeout: T });
    await p3.locator("#xlate").screenshot({ path: path.join(shotDir, `phone-translation-dark-${which}.png`) });
    const wide = await p3.evaluate(() => document.documentElement.scrollWidth);
    ok("no horizontal scroll at 390 px", wide <= 390, `scrollWidth ${wide}`);
    await p3.close();
  }
} finally { await browser.close(); server.kill(); }
console.log(failed ? `${failed} FAILED` : "all passed");
process.exitCode = failed ? 1 : 0;
