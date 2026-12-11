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

const port = 8700 + Math.floor(Math.random() * 30);
const server = spawn(process.execPath, [path.join(import.meta.dirname, "serve.ts"), String(port)], { stdio: ["ignore", "pipe", "inherit"] });
await new Promise((r) => server.stdout!.once("data", r));
const base = `http://127.0.0.1:${port}/`;
const browser = which === "chrome" ? await pw.chromium.launch({ channel: "chrome" }) : await pw[which].launch();
const shotDir = path.join(import.meta.dirname, "screenshots"); if (shots) fs.mkdirSync(shotDir, { recursive: true });
let failed = 0;
const ok = (name: string, cond: boolean, detail = "") => { console.log(`${cond ? "PASS" : "FAIL"} [${which}] ${name}${detail ? "  " + detail : ""}`); if (!cond) failed++; };
const T = 120_000;

async function newPage(q = "", opts: any = {}) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, ...opts });
  page.on("pageerror", (e: Error) => { console.log(`  page error: ${e.message}`); });
  await page.goto(base + q);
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

try {
  // --- the four programs, worker + Atomics (cross-origin isolated)
  const page = await newPage();
  ok("cross-origin isolated", await page.evaluate(() => globalThis.crossOriginIsolated));
  // the sample database holds one row per Wasm function of the four programs (web/build.ts): expect the sum the
  // address-map indexes give (it changes with the translator, e.g. loop functions repeat their loop's instructions)
  const insns = ["sqlite3", "jq", "lua", "qjs"].reduce((s, n) => s + (JSON.parse(fs.readFileSync(path.join(root, "out", "site", "data", n, "map", "index.json"), "utf8")) as number[][]).reduce((t, r) => t + r[3], 0), 0);
  await repl(page, "sqlite3", "SELECT count(*), sum(arm64_insns) FROM functions;", String(insns));
  if (shots) { await page.locator("#run").screenshot({ path: path.join(shotDir, `run-sqlite3-${which}.png`) }); }
  await repl(page, "lua", "print(string.format('%a', 0.1), pcall(error, 'x', 0), 6 * 7)", "0x1.999999999999ap-4\tfalse\t42");
  await repl(page, "qjs", "[1, 2, 3].map(x => x ** 2).join('|') + ' ' + 2n ** 64n", "1|4|9 18446744073709551616");
  if (shots) await page.locator("#run").screenshot({ path: path.join(shotDir, `run-qjs-${which}.png`) });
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

  // --- translation view: every shard of Lua decodes; the default function of each program renders
  await page.locator("#xlate").scrollIntoViewIfNeeded();
  for (const prog of ["lua", "sqlite3", "qjs", "jq"]) {
    await page.selectOption("#x-prog", prog);
    await page.waitForFunction((p: string) => (globalThis as any).xlateReady?.prog === p, prog, { timeout: T });
    const x = await page.evaluate(() => (globalThis as any).xlateReady);
    ok(`translation view ${prog}`, x.unknown === 0 && x.depth === 0 && x.wasm > 10, JSON.stringify(x));
  }
  await page.selectOption("#x-prog", "lua");
  await page.waitForFunction(() => (globalThis as any).xlateReady?.prog === "lua", null, { timeout: T });
  await page.hover("#xl .x-left .r[data-pc]:not([data-pc='-1']) >> nth=6");
  const hl = await page.locator("#xl .x-wasm .r.hl").count();
  ok("hover highlights the emitted Wasm", hl > 0, `${hl} Wasm rows highlighted`);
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
