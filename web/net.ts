// Shared fetch and Wasm compilation helpers for the showcase site (main thread and Web Workers).
import { BUILD_HASH } from "./version.ts";

/** Append the build hash query parameter so CDN redeploys never mix stale and fresh assets. */
export function versioned(url: string): string {
  if (!BUILD_HASH || BUILD_HASH === "dev") return url;
  if (/[?&]v=/.test(url)) return url;
  return `${url}${url.includes("?") ? "&" : "?"}v=${BUILD_HASH}`;
}

/** Fetch a URL (cache-busted by build hash) and throw a clear error on non-2xx HTTP status. */
export async function fetchOk(url: string, init?: RequestInit): Promise<Response> {
  const r = await fetch(versioned(url), init);
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r;
}

/** Compile a Wasm module using compileStreaming when available, falling back to ArrayBuffer. */
export async function compileWasm(url: string): Promise<{ mod: WebAssembly.Module; bytes: number }> {
  const resp = await fetchOk(url);
  const cl = Number(resp.headers.get("content-length")) || 0;
  if (typeof WebAssembly.compileStreaming === "function") {
    try {
      const mod = await WebAssembly.compileStreaming(resp);
      return { mod, bytes: cl };
    } catch {
      // Fall back by refetching into an ArrayBuffer so the streaming path never buffers via clone()
      const retry = await fetchOk(url);
      const buf = await retry.arrayBuffer();
      return { mod: await WebAssembly.compile(buf), bytes: buf.byteLength };
    }
  }
  const buf = await resp.arrayBuffer();
  return { mod: await WebAssembly.compile(buf), bytes: buf.byteLength };
}
