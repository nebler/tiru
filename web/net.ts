// Shared fetch helpers for the showcase site (usable from both main thread and Web Workers).

/** Fetch a URL and throw a clear error on non-2xx HTTP status. */
export async function fetchOk(url: string, init?: RequestInit): Promise<Response> {
  const r = await fetch(url, init);
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r;
}
