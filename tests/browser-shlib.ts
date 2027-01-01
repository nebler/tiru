// Headless Chrome verification of dynamic linking (ld-musl + .so PIC modules + dlopen + in-tab PIC translation)
// in the browser showcase (out/site/, built by `node web/build.ts`).
//
//   PLAYWRIGHT=/path/to/playwright-core node tests/browser-shlib.ts
//
// Compares browser output of unmodified Alpine 3.22 dynamically linked binaries (lua5.4, jq, demo + dlopen)
// byte-for-byte against running the exact same ELFs on the Node host, checks interactive Alpine Lua in both
// Worker and JSPI modes, and verifies in-tab PIC translation via tiru.wasm.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { MemFs } from "../host/memfs.ts";
import { ModuleCache, rootProgram, runNode } from "../host/node.ts";

const root = path.resolve(import.meta.dirname, "..");
const alpineRoot = path.join(root, "programs", "alpine", "root");
const site = path.join(root, "out", "site");
const spec = process.env.PLAYWRIGHT ? pathToFileURL(path.join(process.env.PLAYWRIGHT, "index.mjs")).href : "playwright-core";

let pw: any;
try { pw = await import(spec); }
catch (e) { console.error(`playwright-core not found at ${spec}: ${e}`); process.exit(1); }

if (!fs.existsSync(path.join(site, "data", "alpine", "lua5.4", "bundle.json"))) {
  console.error("out/site/data/alpine missing: run `node web/build.ts` first");
  process.exit(1);
}

function startServer(): Promise<{ proc: ReturnType<typeof spawn>; base: string }> {
  return new Promise((res, rej) => {
    const proc = spawn(process.execPath, [path.join(root, "web", "serve.ts"), "0"], { stdio: ["ignore", "pipe", "inherit"] });
    let buf = "";
    proc.stdout!.on("data", (d) => {
      buf += d.toString();
      const m = /http:\/\/127\.0\.0\.1:(\d+)\//.exec(buf);
      if (m) res({ proc, base: `http://127.0.0.1:${m[1]}/` });
    });
    proc.on("exit", (code) => rej(new Error(`serve.ts exited early with ${code}`)));
  });
}

// ------------------------------------------------------------------ 0. MemFs POSIX symlink/path checks (I6)
{
  const mem = new MemFs({ "/real/a": "hello", "/etc/passwd": "root:x:0:0\n" });
  mem.symlinkSync("/real", "/link");
  // Parent directory symlink followed across writeFile, mkdirSync, renameSync, symlinkSync
  mem.writeFile("/link/w", new TextEncoder().encode("world"));
  assert.equal(new TextDecoder().decode(mem.readFile("/real/w")), "world");
  mem.mkdirSync("/link/sub", { mode: 0o755 });
  assert.equal(mem.statSync("/real/sub").isDirectory(), true);
  mem.renameSync("/link/a", "/link/b");
  assert.equal(new TextDecoder().decode(mem.readFile("/real/b")), "hello");
  assert.throws(() => mem.statSync("/real/a"), (e: any) => e?.code === "ENOENT");
  mem.symlinkSync("b", "/link/s");
  assert.equal(mem.readlinkSync("/real/s"), "b");
  assert.equal(new TextDecoder().decode(mem.readFile("/link/s")), "hello");
  // Intermediate missing dir before `..` returns ENOENT (matches Linux)
  assert.throws(() => mem.statSync("/missing/../etc/passwd"), (e: any) => e?.code === "ENOENT");
  // Trailing slash on non-directory returns ENOTDIR (matches Linux)
  assert.throws(() => mem.statSync("/etc/passwd/"), (e: any) => e?.code === "ENOTDIR");
  assert.throws(() => mem.lstatSync("/etc/passwd/"), (e: any) => e?.code === "ENOTDIR");
  assert.throws(() => mem.openSync("/etc/passwd/", mem.constants.O_RDONLY), (e: any) => e?.code === "ENOTDIR");
  console.log("PASS [memfs] symlink parent traversal + ENOENT/ENOTDIR semantics");
}

// Compute reference outputs on Node from the exact same unmodified Alpine ELFs.
const cache = new ModuleCache();
function runRef(guestExe: string, argv: string[], stdin = "") {
  const prog = rootProgram(alpineRoot, guestExe, cache);
  const r = runNode(prog, { argv, stdin: { bytes: Buffer.from(stdin) }, cwd: alpineRoot });
  return { code: r.code, out: r.stdout.toString("utf8"), err: r.stderr.toString("utf8") };
}

const luaScript = "local s=0 for i=1,100 do s=s+i end print(_VERSION, s, pcall(error, 'boom'))";
const jqFilter = "[.[] | select(.n > 1) | {k: .k, v: (.n * 10)}] | sort_by(.k)";
const jqInput = JSON.stringify([{ k: "b", n: 2 }, { k: "a", n: 3 }, { k: "c", n: 1 }]);

const refLua = runRef("/usr/bin/lua5.4", ["/usr/bin/lua5.4", "-e", luaScript]);
assert.equal(refLua.code, 0, `ref lua failed: ${refLua.err}`);
const refJq = runRef("/usr/bin/jq", ["/usr/bin/jq", "-c", jqFilter], jqInput);
assert.equal(refJq.code, 0, `ref jq failed: ${refJq.err}`);
const refDemo = runRef("/usr/local/bin/demo", ["/usr/local/bin/demo", "hello-browser"]);
assert.equal(refDemo.code, 3, `ref demo unexpected exit: ${refDemo.code} ${refDemo.err}`);

const { proc: server, base } = await startServer();
const browser = await pw.chromium.launch({ channel: "chrome" });
let failed = 0;
const ok = (name: string, cond: boolean, detail = "") => {
  console.log(`${cond ? "PASS" : "FAIL"} [chrome] ${name}${detail ? "  " + detail : ""}`);
  if (!cond) failed++;
};

try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  page.on("pageerror", (e: Error) => ok("pageerror", false, e.message));
  page.on("console", (msg: any) => {
    if (msg.type() !== "error") return;
    const loc = msg.location()?.url ?? "";
    if (loc.includes("vendor/unkernel/")) return;
    ok("console error", false, `${msg.text()}${loc ? ` (${loc})` : ""}`);
  });
  await page.goto(base);
  await page.waitForFunction(() => (globalThis as any).showcase?.ready, null, { timeout: 60_000 });
  ok("cross-origin isolated", await page.evaluate(() => globalThis.crossOriginIsolated));

  // Helper to run any dynamic bundle inside the page's real Web Worker via web/guest.ts
  async function runInBrowser(bundle: string, argv: string[], stdin = "", inTabTranslate = false) {
    return page.evaluate(
      async ({ bundle, argv, stdin, inTabTranslate }: { bundle: string; argv: string[]; stdin: string; inTabTranslate: boolean }) => {
        const modUrl = document.querySelector<HTMLScriptElement>('script[type="module"]')!.src;
        const v = new URL(modUrl).search;
        const { Guest } = await import(`./guest.js${v}`);
        const g = new Guest(bundle, { dynamic: true, inTabTranslate });
        try {
          const loadInfo = await g.load();
          const outChunks: Uint8Array[] = [];
          const errChunks: Uint8Array[] = [];
          const r = await g.run(
            { argv, stdin },
            (fd: number, b: Uint8Array) => (fd === 1 ? outChunks : errChunks).push(b.slice()),
          );
          const join = (xs: Uint8Array[]) => {
            const n = xs.reduce((s, x) => s + x.length, 0);
            const buf = new Uint8Array(n);
            let k = 0;
            for (const x of xs) { buf.set(x, k); k += x.length; }
            return new TextDecoder().decode(buf);
          };
          return {
            code: r.code,
            ms: r.ms,
            loadMs: loadInfo.fetchMs,
            out: join(outChunks),
            err: join(errChunks),
            libs: (r.loadedLibs ?? []).map((l: any) => l.path),
            lazy: r.lazy,
          };
        } finally {
          g.terminate();
        }
      },
      { bundle, argv, stdin, inTabTranslate },
    );
  }

  // 1. Stock Alpine lua5.4 + ld-musl + liblua-5.4.so.0 (libreadline & libncursesw deferred lazily!)
  const brLua = await runInBrowser("alpine/lua5.4", ["/usr/bin/lua5.4", "-e", luaScript]);
  ok(
    "alpine lua5.4 byte-identical to Node",
    brLua.code === 0 && brLua.out === refLua.out && brLua.err === refLua.err,
    `exit=${brLua.code} ${brLua.ms.toFixed(1)}ms libs=${JSON.stringify(brLua.libs)}`,
  );
  ok(
    "alpine lua5.4 loaded ld-musl + liblua.so and deferred libreadline + libncursesw",
    brLua.libs.some((p: string) => p.includes("ld-musl"))
      && brLua.libs.some((p: string) => p.includes("liblua-5.4"))
      && !brLua.libs.some((p: string) => p.includes("libreadline"))
      && (brLua.lazy?.deferred ?? 0) === 2,
    `libs=${JSON.stringify(brLua.libs)} deferred=${JSON.stringify(brLua.lazy?.deferredLibs)}`,
  );

  // 2. Stock Alpine jq + ld-musl + libjq.so.1 + libonig.so.5
  const brJq = await runInBrowser("alpine/jq", ["/usr/bin/jq", "-c", jqFilter], jqInput);
  ok(
    "alpine jq byte-identical to Node",
    brJq.code === 0 && brJq.out === refJq.out && brJq.err === refJq.err,
    `exit=${brJq.code} ${brJq.ms.toFixed(1)}ms out=${JSON.stringify(brJq.out.trim())}`,
  );
  ok(
    "alpine jq loaded ld-musl + libjq.so + libonig.so",
    brJq.libs.some((p: string) => p.includes("ld-musl"))
      && brJq.libs.some((p: string) => p.includes("libjq"))
      && brJq.libs.some((p: string) => p.includes("libonig")),
    JSON.stringify(brJq.libs),
  );

  // 3. Dynamic demo + on-demand dlopen("libplugin.so") (preload: false -> sync fetched on demand in Worker!)
  const brDemo = await runInBrowser("alpine/demo", ["/usr/local/bin/demo", "hello-browser"]);
  ok(
    "alpine demo + on-demand dlopen byte-identical to Node",
    brDemo.code === refDemo.code && brDemo.out === refDemo.out && brDemo.err === refDemo.err,
    `exit=${brDemo.code} ${brDemo.ms.toFixed(1)}ms libs=${JSON.stringify(brDemo.libs)}`,
  );
  ok(
    "alpine demo loaded libdemo.so + dlopen'd libplugin.so",
    brDemo.libs.some((p: string) => p.includes("libdemo.so")) && brDemo.libs.some((p: string) => p.includes("libplugin.so")),
    JSON.stringify(brDemo.libs),
  );

  // 4. In-tab PIC translation via tiru.wasm (no pre-translated .wasm modules used at all!)
  const brInTab = await runInBrowser("alpine/demo", ["/usr/local/bin/demo", "hello-browser"], "", true);
  ok(
    "in-tab tiru.wasm PIC translation + dlopen byte-identical",
    brInTab.code === refDemo.code && brInTab.out === refDemo.out && brInTab.err === refDemo.err,
    `exit=${brInTab.code} load=${brInTab.loadMs.toFixed(0)}ms run=${brInTab.ms.toFixed(0)}ms`,
  );

  // 5. Interactive Alpine (dynamic) tab on index.html (Worker + Atomics.wait)
  await page.click('[data-prog="alpine"]');
  await page.waitForFunction(() => (globalThis as any).showcase.repl.alpine?.idle, null, { timeout: 60_000 });
  await page.evaluate(() => (globalThis as any).showcase.repl.alpine.send("print('dyn', 6 * 7, _VERSION)"));
  await page.waitForFunction(
    () => document.querySelector('[data-term="alpine"] .term')!.textContent!.includes("dyn\t42\tLua 5.4")
      && (globalThis as any).showcase.repl.alpine.idle,
    null,
    { timeout: 60_000 },
  );
  const alpineLibsText = await page.textContent("[data-alpine-libs]");
  ok(
    "interactive Alpine Lua REPL tab (Worker)",
    !!alpineLibsText && alpineLibsText.includes("ld-musl") && alpineLibsText.includes("liblua-5.4"),
    alpineLibsText ?? "",
  );
  await page.close();

  // 6. Interactive Alpine (dynamic) tab in JSPI mode (main thread, no Worker!)
  const pJspi = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  pJspi.on("pageerror", (e: Error) => ok("jspi pageerror", false, e.message));
  await pJspi.goto(base + "?stdin=jspi&prog=alpine");
  await pJspi.waitForFunction(() => (globalThis as any).showcase?.ready, null, { timeout: 60_000 });
  if (await pJspi.evaluate(() => !!(WebAssembly as any).Suspending)) {
    await pJspi.waitForFunction(() => (globalThis as any).showcase.repl.alpine?.idle, null, { timeout: 60_000 });
    await pJspi.evaluate(() => (globalThis as any).showcase.repl.alpine.send("print('jspi-dyn', 2^12)"));
    await pJspi.waitForFunction(
      () => document.querySelector('[data-term="alpine"] .term')!.textContent!.includes("jspi-dyn\t4096.0")
        && (globalThis as any).showcase.repl.alpine.idle,
      null,
      { timeout: 60_000 },
    );
    const term = await pJspi.textContent('[data-term="alpine"] .term');
    ok("interactive Alpine Lua REPL tab (JSPI)", !!term && term.includes("jspi-dyn\t4096.0"), JSON.stringify((term ?? "").slice(-80)));
  } else {
    console.log("SKIP [chrome] JSPI not available");
  }
  await pJspi.close();
} finally {
  await browser.close();
  server.kill();
}

console.log(failed ? `${failed} FAILED` : "browser-shlib.ts: ALL PASSED");
process.exitCode = failed ? 1 : 0;
