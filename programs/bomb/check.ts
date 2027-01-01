// Headless check of bomb.html in the built site (out/site/, with data/bomb/).
//
//   PLAYWRIGHT=<path to playwright-core> node programs/bomb/check.ts [--browser=chrome|firefox|webkit] [--isolate] [--shots=<dir>]
//
// Serves the site without COOP/COEP headers unless --isolate is given: the page must not need them.
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const arg = (name: string) => process.argv.find((a) => a.startsWith(`--${name}=`))?.split("=")[1];
const root = path.resolve(import.meta.dirname, "..", "..");
const which = arg("browser") ?? "chrome", shots = arg("shots");
const spec = process.env.PLAYWRIGHT ? pathToFileURL(path.join(process.env.PLAYWRIGHT, "index.mjs")).href : "playwright-core";
const pw: any = await import(spec);
const ANSWERS = ["a64c0ded", "defcon", "simd goes brrrr!", "31337"];
const FUNCS = ["phase_1_bitfield", "phase_2_jumptable", "phase_3_neon", "phase_4_syscall"];

const server = spawn(process.execPath, [path.join(root, "web", "serve.ts"), "0", ...(process.argv.includes("--isolate") ? [] : ["--no-isolation"])], { stdio: ["ignore", "pipe", "inherit"] });
const base = await new Promise<string>((res, rej) => {
  server.stdout!.on("data", (d) => { const m = /http:\/\/127\.0\.0\.1:\d+\//.exec(String(d)); if (m) res(m[0]); });
  server.on("exit", (c) => rej(new Error(`serve.ts exited with ${c}`)));
});
const browser = await (which === "chrome" ? pw.chromium.launch({ channel: "chrome" }) : pw[which].launch()).catch((e: Error) => {
  console.log(`${which} does not start: ${e.message.split("\n")[0]}`);
  server.kill();
  process.exit(1);
});
let failed = 0;
const ok = (name: string, cond: boolean, detail: unknown = "") => { console.log(`${cond ? "PASS" : "FAIL"} ${name}${detail === "" ? "" : "  " + (typeof detail === "string" ? detail : JSON.stringify(detail))}`); if (!cond) failed++; };
let pageErrors = 0;

async function open(hash = "", opts: object = {}) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, colorScheme: "light", ...opts });
  page.on("pageerror", (e: Error) => { pageErrors++; console.log("pageerror:", e.message); });
  page.on("console", (m: any) => { if (m.type() === "error") { pageErrors++; console.log("console.error:", m.text(), m.location()?.url); } });
  await page.goto(`${base}bomb.html${hash}`);
  await page.waitForFunction(() => (globalThis as any).bomb?.ready || (globalThis as any).bomb?.error, null, { timeout: 20000 });
  return page;
}
const state = (p: any) => p.evaluate(() => (globalThis as any).bomb);
const term = (p: any) => p.textContent("#term");
const shot = async (p: any, name: string, fullPage = false) => { if (shots) { fs.mkdirSync(shots, { recursive: true }); await p.screenshot({ path: path.join(shots, `${name}.png`), fullPage }); } };
const overflow = (p: any) => p.evaluate(() => document.documentElement.scrollWidth - innerWidth);
async function answer(p: any, line: string, code: number) {
  await p.fill("#guess", line);
  await p.press("#guess", "Enter");
  await p.waitForFunction((c: number) => (globalThis as any).bomb.code === c, code, { timeout: 5000 }).catch(() => {});
}

/** typed answers with one wrong guess per phase, then the auto-solve button */
async function solve() {
  const p = await open();
  ok("starts at phase 1", (await state(p)).code === 21, await p.textContent("#status"));
  ok("cross-origin isolation", (await p.evaluate(() => crossOriginIsolated)) === process.argv.includes("--isolate"));
  const widths = await p.evaluate(() => [".top .wrap", "main.wrap"].map((q) => document.querySelector(q)!.getBoundingClientRect().width));
  ok("the header keeps the width from style.css", widths[0] === 1180 && widths[1] === 1440, widths);
  await shot(p, "1-start");
  for (let i = 0; i < 4; i++) {
    await answer(p, ["deadbeef", "aaaaaa", "simd goes brrrr?", "42"][i], 11 + i);
    let s = await state(p);
    const text = await term(p);
    ok(`phase ${i + 1}: wrong guess detonates`, s.code === 11 + i && text.includes(`BOOM! phase ${i + 1}`) && (await p.isVisible("#blast")), text.trim().split("\n").at(-1));
    ok(`phase ${i + 1}: the call is marked in the disassembly`, /explode_bomb/.test(await p.textContent(".b-boom .ia")) && s.view.fn === FUNCS[i]);
    if (i === 3) {
      const key = s.syscalls.find((c: string) => c.startsWith("openat"));
      ok("phase 4: openat, read, getpid, write and exit_group are in the timeline", /\/etc\/bomb\.key/.test(key) && s.syscalls.some((c: string) => c.includes('read(3, "31336\\n"')) && ["getpid() = 1", "write(", "exit_group(14)"].every((x) => s.syscalls.some((c: string) => c.startsWith(x))), s.syscalls.slice(-8));
      ok("phase 4: the timeline shows them", /openat.*bomb\.key.*getpid/s.test(await p.textContent("#sys")));
    }
    await shot(p, `2-boom-${i + 1}`);
    await answer(p, ANSWERS[i], i === 3 ? 0 : 22 + i);
    s = await state(p);
    ok(`phase ${i + 1}: typed answer defuses`, (await term(p)).includes(`PHASE ${i + 1} DEFUSED`) && s.phase === i + 2, `${s.ms.toFixed(2)} ms`);
  }
  ok("all four defused by typing", (await term(p)).includes("ALL 4 PHASES DEFUSED!") && (await state(p)).code === 0);
  await shot(p, "3-won");

  // the auto-solve button, and every phase's function on the way
  await p.click("#reset");
  await p.waitForFunction(() => (globalThis as any).bomb.code === 21);
  for (let i = 0; i < 4; i++) {
    const v = (await state(p)).view;
    ok(`${FUNCS[i]}: shown, fully decoded`, v.fn === FUNCS[i] && v.unknown === 0, v);
    if (i === 1) ok("phase 2: resolved jump table, br_table, 16 labelled cases", v.tables === 1 && v.brTables === 1 && v.cases === 16);
    if (i === 2) ok("phase 3: NEON became v128", v.simd > 10 && (await p.textContent("#wasm")).includes("v128.xor"), v.simd);
    if (i === 2) { await p.click("#hint"); ok("hint opens", await p.isVisible("#hint-text")); await shot(p, "4-hint"); }
    // hover in both directions
    const row = p.locator("#a64 [role=option]").nth(3);
    await row.scrollIntoViewIfNeeded(); await row.hover(); await p.waitForTimeout(150);
    const a = await p.evaluate(() => ({ a: document.querySelectorAll("#a64 .hl").length, w: document.querySelectorAll("#wasm .hl").length, seen: [...document.querySelectorAll<HTMLElement>("#wasm .hl")].some((r) => { const b = r.getBoundingClientRect(), q = document.querySelector("#wasm")!.getBoundingClientRect(); return b.top >= q.top - 1 && b.bottom <= q.bottom + 1; }) }));
    await p.locator("#wasm .r").nth(2).hover();
    const pcs = await p.evaluate(() => [...new Set([...document.querySelectorAll<HTMLElement>(".b-pane .hl")].map((r) => r.dataset.pc))].length);
    ok(`${FUNCS[i]}: hover links both panes`, a.a >= 1 && a.w >= 1 && a.seen && pcs === 1, a);
    await p.click("#solve");
    await p.waitForFunction((n: number) => (globalThis as any).bomb.phase === n, i + 2);
  }
  ok("all four defused by auto-solve", (await term(p)).includes("ALL 4 PHASES DEFUSED!"));
  await p.check("#startup");
  ok("libc startup toggle", (await p.textContent("#sys")).includes("set_tid_address"));
  await p.selectOption("#fn", { label: "main" });
  ok("function selector", (await state(p)).view.fn === "main");

  // every function decodes
  const bad = await p.evaluate(async () => { const s = document.querySelector<HTMLSelectElement>("#fn")!, out: string[] = []; for (const o of s.options) { s.value = o.value; s.dispatchEvent(new Event("change")); if ((globalThis as any).bomb.view.unknown) out.push(o.text); } return out; });
  ok("no unknown Wasm opcode in any function", bad.length === 0, bad);

}

const link = "#1." + Buffer.from(ANSWERS.slice(0, 2).join("\n")).toString("base64url");
/** a share link for phase 3 in a fresh context, then many processes in one tab */
async function share() {
  const q = await open(link);
  const s3 = await state(q);
  ok("share link replays to phase 3 in under 50 ms", s3.code === 23 && s3.phase === 3 && s3.view.fn === FUNCS[2] && s3.ms < 50, `${s3.ms.toFixed(2)} ms, ${q.url().length} byte URL`);
  await answer(q, "called from 0x1234", 13);
  const shown = await q.getAttribute("#blast [data-pc]", "data-pc"), marked = await q.textContent(".b-boom .ad");
  ok("typed text cannot fake the detonation address", Number(shown).toString(16) === marked, `0x${marked}`);
  ok("the address bar keeps the link", q.url().endsWith(link));
  if (which === "chrome") await q.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await q.click("#share");
  await q.waitForFunction(() => document.querySelector("#share")!.textContent !== "Share link");
  ok("share button copies the link", which !== "chrome" || (await q.evaluate(() => navigator.clipboard.readText())) === q.url(), await q.textContent("#share"));
  await q.click("#theme");
  ok("theme toggle", (await q.evaluate(() => document.documentElement.dataset.theme)) === "dark");
  const ran = await q.evaluate(async () => {
    const g = document.querySelector<HTMLInputElement>("#guess")!, b = (globalThis as any).bomb;
    let n = 0;
    for (; n < 200 && !b.error; n++) {
      const before = b.solved;
      g.value = "x" + n;
      document.querySelector<HTMLFormElement>("#form")!.requestSubmit();
      for (let k = 0; b.solved === before && k < 2000; k++) await new Promise((res) => setTimeout(res, 1));
      if (b.solved === before) break;
    }
    return n;
  });
  await answer(q, ANSWERS[2], 24);
  ok("still works after 200 guesses in a row", ran === 200 && (await state(q)).code === 24, ran);
}

async function badLinks() {
  for (const h of ["#1.!!", "#1.AA", "#x", "#1." + Buffer.from("<img src=x onerror=alert(1)>").toString("base64url")]) {
    const b = await open(h);
    ok(`bad link ${h.slice(0, 12)}`, [11, 21].includes((await state(b)).code) && (await b.locator("#term img").count()) === 0);
    await b.close();
  }

}

/** dark mode and small screens */
async function layout() {
  const d = await open("#1." + Buffer.from(ANSWERS[0]).toString("base64url"), { colorScheme: "dark" });
  await shot(d, "5-dark-phase2");
  await answer(d, "aaaaaa", 12); await shot(d, "5-dark-boom");
  for (const [name, o] of [["light", {}], ["dark", { colorScheme: "dark" }]] as const) {
    const m = await open(link, { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: which !== "firefox", ...o });
    ok(`390x844 ${name}: no sideways scroll`, (await overflow(m)) <= 0, await overflow(m));
    await shot(m, `6-mobile-${name}`, true);
  }
  const t = await open("", { viewport: { width: 820, height: 1180 } });
  ok("820 wide: no sideways scroll", (await overflow(t)) <= 0); await shot(t, "7-tablet", true);
  const n = await open(link, { viewport: { width: 1280, height: 720 } }); await shot(n, "8-1280x720");
}

try {
  await Promise.all([solve(), share(), badLinks(), layout()]);
  ok("no page errors or console errors", pageErrors === 0, pageErrors);
} finally { await browser.close(); server.removeAllListeners("exit"); server.kill(); }
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
