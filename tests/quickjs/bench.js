// Small classic benchmarks for qjs. Each runs REPS times; prints the minimum time per benchmark (ms, in-guest clock)
// and a checksum so every configuration can be checked for identical results.
// usage: qjs --std bench.js [reps] [name-filter]
const now = typeof performance !== "undefined" ? () => performance.now() : os.now;
const REPS = +(scriptArgs[1] ?? 3);
const only = scriptArgs[2];

function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

const benches = {
  fib() { return fib(29); },
  intloop() { let s = 0; for (let i = 0; i < 3000000; i++) { s = (s + (i ^ (i >> 3)) * 7) | 0; } return s; },
  floats() {
    // mandelbrot, 120x120, 200 iterations max
    let inside = 0;
    for (let y = 0; y < 120; y++) for (let x = 0; x < 120; x++) {
      const cr = x / 60 - 1.5, ci = y / 60 - 1; let zr = 0, zi = 0, k = 0;
      while (k < 200 && zr * zr + zi * zi < 4) { const t = zr * zr - zi * zi + cr; zi = 2 * zr * zi + ci; zr = t; k++; }
      if (k === 200) inside++;
    }
    let acc = 0; for (let i = 1; i < 200000; i++) acc += Math.sin(i) * Math.sqrt(i) / i;
    return inside + ":" + acc.toFixed(6);
  },
  strings() {
    let s = ""; for (let i = 0; i < 20000; i++) s += String.fromCharCode(97 + (i % 26)) + (i % 10);
    let parts = s.split("5"); let j = parts.join("-").toUpperCase();
    let c = 0; for (let i = 0; i < 2000; i++) c += j.indexOf("Q", i * 10) & 7;
    return j.length + c + parts.length;
  },
  json() {
    const arr = []; for (let i = 0; i < 3000; i++) arr.push({ id: i, name: "item" + i, tags: ["a", "b", i % 7], v: i / 7, nested: { ok: i % 2 === 0 } });
    let n = 0; for (let k = 0; k < 4; k++) { const s = JSON.stringify(arr); n += JSON.parse(s).length + s.length; }
    return n;
  },
  regex() {
    const text = "The quick brown fox jumps over the lazy dog 2024-01-15 user@example.com ".repeat(400);
    let n = 0;
    for (let k = 0; k < 5; k++) {
      n += (text.match(/\b\w+@\w+\.com\b/g) || []).length;
      n += text.replace(/(\d{4})-(\d{2})-(\d{2})/g, "$3/$2/$1").length;
      n += text.split(/\s+/).filter((w) => /^[a-z]+$/i.test(w)).length;
    }
    return n;
  },
  objects() {
    class Vec { constructor(x, y) { this.x = x; this.y = y; } add(o) { return new Vec(this.x + o.x, this.y + o.y); } len2() { return this.x * this.x + this.y * this.y; } }
    let v = new Vec(0, 0); const m = new Map();
    for (let i = 0; i < 200000; i++) { v = v.add(new Vec(i & 3, 1)); if ((i & 255) === 0) m.set("k" + (i >> 8), v.len2()); }
    let s = 0; for (const [k, x] of m) s += x % 1000;
    return v.x + v.y + s;
  },
  bigint() { let f = 1n; for (let i = 1n; i <= 4000n; i++) f *= i; const s = f.toString(); return s.length + ":" + s.slice(0, 8); },
  sort() {
    let seed = 1; const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff);
    const a = Array.from({ length: 60000 }, rnd); a.sort((x, y) => x - y);
    const b = a.map(String); b.sort();
    return a[100] + b[100].length;
  },
  closures() {
    const a = Array.from({ length: 50000 }, (_, i) => i);
    let t = 0; for (let k = 0; k < 6; k++) t += a.map((x) => x * 2).filter((x) => x % 3 === 0).reduce((p, x) => p + x, 0);
    return t;
  },
};

const results = [];
for (const [name, f] of Object.entries(benches)) {
  if (only && !only.split(",").includes(name)) continue;
  let best = Infinity, r;
  for (let i = 0; i < REPS; i++) { const t0 = now(); r = f(); const dt = now() - t0; if (dt < best) best = dt; }
  results.push(name + " " + best.toFixed(1) + " " + r);
}
print(results.join("\n"));
