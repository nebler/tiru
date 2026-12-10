// Headless browser smoke test of the demo pages: the Lua REPL in both stdin modes, and the map viewer.
//   node web/check.ts [--browser=chrome|firefox|webkit]
// Needs playwright-core (not a dependency of this repo): `npm i -D playwright-core`, or set PLAYWRIGHT to the path of
// an existing playwright-core package. Chrome uses the installed Google Chrome; firefox/webkit need playwright's builds.
import { spawn } from "node:child_process";
import path from "node:path";
import { pathToFileURL } from "node:url";

const which = (process.argv.find((a) => a.startsWith("--browser=")) ?? "--browser=chrome").split("=")[1];
const spec = process.env.PLAYWRIGHT ? pathToFileURL(path.join(process.env.PLAYWRIGHT, "index.mjs")).href : "playwright-core";
let pw: any;
try { pw = await import(spec); } catch { console.log("playwright-core not found: skipping (see header of web/check.ts)"); process.exit(0); }
const port = 8738;
const server = spawn(process.execPath, [path.join(import.meta.dirname, "serve.ts"), String(port)], { stdio: ["ignore", "pipe", "inherit"] });
await new Promise((r) => server.stdout!.once("data", r));
const browser = which === "chrome" ? await pw.chromium.launch({ channel: "chrome" }) : await pw[which].launch();
let failed = 0;
const ok = (name: string, cond: boolean, detail = "") => { console.log(`${cond ? "PASS" : "FAIL"} ${name}${detail ? "  " + detail : ""}`); if (!cond) failed++; };
try {
  for (const mode of ["worker", "jspi"]) {
    const page = await browser.newPage();
    page.on("pageerror", (e: Error) => console.log(`  [${mode}] page error: ${e.message}`));
    await page.goto(`http://127.0.0.1:${port}/web/?mode=${mode}`);
    await page.waitForFunction(() => (globalThis as any).replIdle === true, null, { timeout: 30000 });
    await page.fill("#in", "print(string.format('%a', 0.1), pcall(error, 'x', 0), 6 * 7)"); await page.press("#in", "Enter");
    await page.waitForFunction(() => document.querySelector("#term")!.textContent!.includes("42") && (globalThis as any).replIdle, null, { timeout: 30000 });
    const text = await page.textContent("#term");
    ok(`REPL (${mode})`, text.includes("Lua 5.4") && text.includes("0x1.999999999999ap-4\tfalse\t42"), JSON.stringify(text.slice(-80)));
    await page.close();
  }
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${port}/web/map.html?fn=luaH_getshortstr`);
  await page.waitForFunction(() => document.querySelectorAll("#view .row").length > 5, null, { timeout: 30000 });
  const rows = await page.locator("#view .row").count();
  ok("map viewer", rows > 5, `${rows} rows for luaH_getshortstr`);
} finally { await browser.close(); server.kill(); }
process.exitCode = failed ? 1 : 0;
