// Local static server for the browser demo. Binds 127.0.0.1 only.
// Serves the repository root, strips TypeScript types from .ts files on the fly (node:module, no bundler),
// and sends COOP/COEP so pages are cross-origin isolated (SharedArrayBuffer + Atomics.wait in the REPL worker).
//
//   node web/prepare.ts      translate Lua for the pages (once, after programs/fetch.ts)
//   node web/serve.ts [port] then open http://127.0.0.1:8737/web/  (REPL)  or  /web/map.html  (arm64 <-> Wasm view)
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { stripTypeScriptTypes } from "node:module";

process.removeAllListeners("warning"); // stripTypeScriptTypes is "experimental"
const root = path.resolve(import.meta.dirname, "..");
const port = Number(process.argv[2] ?? 8737);
const gzCache = new Map<string, Buffer>();
const types: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".ts": "text/javascript", ".wasm": "application/wasm", ".json": "application/json", ".css": "text/css", ".lua": "text/plain", ".txt": "text/plain" };

http.createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://x");
  let p = path.normalize(path.join(root, decodeURIComponent(url.pathname)));
  if (!p.startsWith(root + path.sep) && p !== root) { res.writeHead(403).end(); return; }
  if (fs.existsSync(p) && fs.statSync(p).isDirectory()) p = path.join(p, "index.html");
  if (!fs.existsSync(p)) { res.writeHead(404).end("not found"); return; }
  let body: Buffer = fs.readFileSync(p);
  const ext = path.extname(p);
  if (ext === ".ts") body = Buffer.from(stripTypeScriptTypes(body.toString(), { mode: "strip" }));
  const headers: Record<string, string> = {
    "content-type": types[ext] ?? "application/octet-stream",
    "cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp",
    "cache-control": "no-store",
  };
  // gzip when asked (?gz), compressed once and cached, so a page can report realistic transfer sizes
  if (url.searchParams.has("gz") && /gzip/.test(String(req.headers["accept-encoding"]))) {
    if (!gzCache.has(p)) gzCache.set(p, zlib.gzipSync(body, { level: 9 }));
    body = gzCache.get(p)!; headers["content-encoding"] = "gzip";
  }
  res.writeHead(200, headers).end(body);
}).listen(port, "127.0.0.1", () => console.log(`http://127.0.0.1:${port}/web/  (map viewer: /web/map.html)`));
