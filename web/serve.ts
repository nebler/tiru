// Local static server for the showcase site (out/site/, built by web/build.ts). Binds 127.0.0.1 only.
// Sends COOP/COEP so the page is cross-origin isolated (SharedArrayBuffer + Atomics.wait for interactive stdin),
// and gzips like a static host would (compressed once per file, cached).
//
//   node web/build.ts && node web/serve.ts [port]     then open http://127.0.0.1:8737/
//
// Deploying elsewhere: copy out/site/ to any static host. Set the two headers above (out/site/_headers does that on
// Netlify and Cloudflare Pages); without them the page falls back to JSPI for the prompts, which needs a browser
// with JS Promise Integration (Chrome 137+, Firefox 139+).
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const site = path.resolve(import.meta.dirname, "..", "out", "site");
const port = Number(process.argv[2] ?? 8737);
const isolate = !process.argv.includes("--no-isolation");
const gz = new Map<string, { mtime: number; body: Buffer }>();
const types: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".mjs": "text/javascript", ".wasm": "application/wasm", ".json": "application/json", ".css": "text/css", ".svg": "image/svg+xml", ".txt": "text/plain", ".md": "text/plain" };
const compressible = new Set([".html", ".js", ".mjs", ".wasm", ".json", ".css", ".svg", ".elf", ".db"]);

if (!fs.existsSync(path.join(site, "index.html"))) { console.error("out/site/index.html missing: run node web/build.ts first"); process.exit(1); }
const server = http.createServer((req, res) => {
  try {
    const url = new URL(req.url ?? "/", "http://x");
    let pathname: string;
    try { pathname = decodeURIComponent(url.pathname); }
    catch { res.writeHead(400).end("bad request"); return; }
    let p = path.resolve(site, "." + pathname);
    if (p !== site && !p.startsWith(site + path.sep)) { res.writeHead(403).end(); return; }
    if (fs.existsSync(p) && fs.statSync(p).isDirectory()) p = path.join(p, "index.html");
    if (!fs.existsSync(p)) { res.writeHead(404).end("not found"); return; }
    const ext = path.extname(p); const st = fs.statSync(p);
    const headers: Record<string, string> = {
      "content-type": types[ext] ?? "application/octet-stream",
      "cache-control": "no-cache",
      "x-content-type-options": "nosniff",
      "cross-origin-resource-policy": "same-origin",
    };
    if (isolate) { headers["cross-origin-opener-policy"] = "same-origin"; headers["cross-origin-embedder-policy"] = "require-corp"; }
    let body: Buffer;
    if (compressible.has(ext) && /gzip/.test(String(req.headers["accept-encoding"]))) {
      let c = gz.get(p); if (!c || c.mtime !== st.mtimeMs) { c = { mtime: st.mtimeMs, body: zlib.gzipSync(fs.readFileSync(p), { level: 6 }) }; gz.set(p, c); }
      body = c.body; headers["content-encoding"] = "gzip"; headers["vary"] = "Accept-Encoding";
    } else body = fs.readFileSync(p);
    res.writeHead(200, headers).end(body);
  } catch (e) {
    if (!res.headersSent) res.writeHead(500).end(String(e));
  }
});
server.listen(port, "127.0.0.1", () => {
  const addr = server.address();
  const actual = typeof addr === "object" && addr ? addr.port : port;
  console.log(`http://127.0.0.1:${actual}/${isolate ? "" : "  (no COOP/COEP)"}`);
});
