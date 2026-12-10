// Correctness probe for translated qjs. Output must be byte-identical to the same ELF on native arm64 Linux.
const out = [];
const p = (...a) => { out.push(a.map(String).join(" ")); print(...a); };

// closures
function counter() { let n = 0; return { inc: () => ++n, get: () => n }; }
const c1 = counter(), c2 = counter(); c1.inc(); c1.inc(); c2.inc();
p("closures", c1.get(), c2.get(), [1, 2, 3].map((x) => (y) => x * y).map((f) => f(10)).join(","));

// classes, inheritance, getters, static, private fields
class Animal { #secret = 42; static count = 0; constructor(name) { this.name = name; Animal.count++; } speak() { return `${this.name} makes a sound`; } get secret() { return this.#secret; } }
class Dog extends Animal { speak() { return super.speak() + " (woof)"; } toString() { return `Dog(${this.name})`; } }
const d = new Dog("rex"); new Animal("cat");
p("classes", d.speak(), String(d), d.secret, Animal.count, d instanceof Animal, Object.getPrototypeOf(Dog) === Animal);

// generators and iterators
function* fib() { let [a, b] = [0, 1]; for (;;) { yield a; [a, b] = [b, a + b]; } }
const fs = []; for (const v of fib()) { if (v > 1000) break; fs.push(v); }
function* deleg() { const r = yield* [1, 2]; yield 3; return 9; }
p("generators", fs.join(","), [...deleg()].join(","), JSON.stringify(deleg().next()));

// async/await and the job queue ordering
const log = [];
Promise.resolve().then(() => log.push("micro1"));
(async () => { log.push("async-start"); await null; log.push("after-await1"); await new Promise((r) => r()); log.push("after-await2"); })();
Promise.resolve().then(() => log.push("qm"));
Promise.resolve().then(() => { throw new Error("boom"); }).catch((e) => log.push("caught " + e.message));
Promise.all([1, Promise.resolve(2), new Promise((r) => r(3))]).then((v) => log.push("all " + v.join("+")));
Promise.allSettled([Promise.resolve().then(() => { throw 1; }), 2]).then((v) => log.push("settled " + v.map((x) => x.status).join("/")));
log.push("sync-end");
async function* agen() { yield 1; await 0; yield 2; }
(async () => { const xs = []; for await (const x of agen()) xs.push(x); log.push("forawait " + xs.join(",")); })();

// Proxy and Reflect
const trapped = [];
const prx = new Proxy({ a: 1 }, { get(t, k, r) { trapped.push("get:" + String(k)); return Reflect.get(t, k, r); }, has(t, k) { trapped.push("has:" + k); return k === "zzz" || k in t; }, ownKeys(t) { return ["a", "b"]; }, getOwnPropertyDescriptor(t, k) { return { value: k, enumerable: true, configurable: true }; } });
p("proxy", prx.a, "zzz" in prx, Object.keys(prx).join(","), trapped.join(" "));

// regex (libregexp)
const re = /(?<y>\d{4})-(?<m>\d{2})-(?<d>\d{2})/g;
const s = "dates: 2024-01-15 and 1999-12-31.";
p("regex", [...s.matchAll(re)].map((m) => m.groups.d + "/" + m.groups.m + "/" + m.groups.y).join(" "), s.replace(/\d/g, (x) => 9 - x), /^\p{Lu}+$/u.test("ÄÖÜ"), "aBc".split(/(?=[A-Z])/).join("|"), /a.c/s.test("a\nc"), "x".padStart(5, "ab"));
p("regex2", JSON.stringify("The Quick Brown fox".match(/\b\w/g)), /(a+)+b/.test("aaaaaaaaaaaaaaaaaaaaaaab"), "abc".replace(/(?<=a)b/, "B"));

// JSON
const obj = { a: [1, 2.5, -0, 1e21, 1e-7], b: { "c ": "q\"uote\\", d: null, e: true }, u: undefined, f() {} };
const js = JSON.stringify(obj, null, 1);
p("json", js.replace(/\n/g, "\\n"), JSON.stringify(JSON.parse('{"x":[1,{"y":"\\u00e9"}],"z":1.5e300}')), JSON.stringify({ k: 1n === 1n, big: [1, 2].toString() }, (k, v) => (typeof v === "number" ? v * 2 : v)));

// BigInt
const big = 2n ** 200n - 1n;
p("bigint", big, big % 1000000007n, (-big) / 3n, BigInt.asUintN(64, -1n), BigInt.asIntN(8, 255n), (123456789012345678901234567890n * 987654321098765432109876543210n).toString(36), BigInt("0x" + "f".repeat(40)) >> 100n, 7n ** 77n % 1000n);

// float printing / dtoa
p("floats", 0.1 + 0.2, 1 / 3, 2 / 3, 1e21, 1e-7, 123456789.123456789, -0, 5e-324, 1.7976931348623157e308, (0.000001234).toExponential(3), (1234.5678).toFixed(2), (0.5).toFixed(0), (1.005).toFixed(2), (255).toString(16), (0.1).toString(3), (123.456).toPrecision(10), Number("  0x1F "), parseFloat("3.14abc"), Math.PI);
p("math", Math.sin(1), Math.cos(1), Math.exp(1), Math.log(10), Math.pow(2, 0.5), Math.atan2(1, 2), Math.cbrt(27), Math.hypot(3, 4), Math.fround(1.1), Math.trunc(-4.7), Math.sign(-3), Math.clz32(1), Math.imul(0x7fffffff, 3), Math.expm1(1e-10), Math.log1p(1e-10), Math.tanh(0.5), Math.max(), Math.min(NaN, 1));
p("numconv", (1e21).toLocaleString === undefined, Number.MAX_SAFE_INTEGER + 2, 2 ** 53 + 1, 0.1 * 3, 9007199254740993, 1e300 * 1e10, -1e300 * 1e10, 0 / 0, (-7) % 3, 7 % -3, -7 >> 1, -7 >>> 28, 1 << 31, ~~3.9e9, parseInt("z", 36));

// Date with fixed time (TZ=UTC)
const dt = new Date(Date.UTC(2020, 1, 29, 13, 45, 30, 123));
p("date", dt.toISOString(), dt.getTime(), dt.getDay(), dt.toUTCString(), JSON.stringify(dt), new Date(0).toISOString(), new Date("2000-01-01T00:00:00Z").valueOf(), new Date(8.64e15 + 1).getTime(), Date.parse("2021-03-04"), dt.getTimezoneOffset());
p("date2", new Date(2021, 0, 31).toString(), new Date(1e12).toDateString(), new Date(2020, 0, 31, 0, 0).getMonth(), new Date(1700000000000).getUTCFullYear());

// exceptions
function thrower(n) { if (n === 0) throw new RangeError("deep"); return thrower(n - 1) + 1; }
let caught;
try { thrower(500); } catch (e) { caught = `${e.name}:${e.message}:${e instanceof RangeError}`; }
let fin = [];
function tf() { try { fin.push("try"); return "ret"; } finally { fin.push("finally"); } }
fin.push(tf());
let so; try { (function r() { r(); })(); } catch (e) { so = e.constructor.name + ":" + e.message; }
let te; try { null.x; } catch (e) { te = e.message; }
p("exceptions", caught, fin.join(","), so, te, (() => { try { JSON.parse("{bad"); } catch (e) { return e.name; } })());

// misc builtins: Map/Set/WeakMap/typed arrays/string ops/sorting/Symbols/labels/destructuring
const m = new Map([[1, "a"], ["1", "b"], [NaN, "n"]]); const st = new Set([3, 1, 3, 2]);
const ta = new Float64Array([3.5, -1, 2]); ta.sort(); const u8 = Uint8Array.from([250, 5, 260]);
const arr = Array.from({ length: 20 }, (_, i) => (i * 7919) % 31); arr.sort((a, b) => a - b);
const { x: xx = 5, ...rest } = { y: 2, z: 3 };
const sym = Symbol("tag");
p("misc", m.get(NaN), m.size, [...st].join(""), ta.join(","), u8.join(","), arr.join(","), xx, JSON.stringify(rest), sym.toString(), typeof sym, "ß".toUpperCase(), "İ".toLowerCase().length, "abc".at(-1), "a-b-c".replaceAll("-", "+"), [3, [4, [5]]].flat(Infinity).join(), Object.entries({ q: 1, r: 2 }).join(";"));
const dv = new DataView(new ArrayBuffer(16)); dv.setFloat64(0, Math.PI); dv.setBigInt64(8, -2n, true);
p("dataview", dv.getUint32(0).toString(16), dv.getUint32(4).toString(16), dv.getBigUint64(8, true), new Int16Array(new Uint8Array([1, 2, 3, 4]).buffer).join(","));
// tagged template, labels, getters, spread, optional chaining, nullish
const tag = (s, ...v) => s.raw.join("|") + v.join("/");
outer: for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) { if (j === 1) continue outer; if (i === 2) break outer; }
p("syntax", tag`a${1}b${2}c`, ({ a: { b: null } }).a?.b?.c ?? "nullish", [..."héllo"].reverse().join(""), Math.max(...[1, 9, 3]), `${[1, [2, 3]]}`, typeof globalThis, eval("1+1"), new Function("a", "b", "return a*b")(6, 7));
// GC pressure: lots of garbage, cycles, WeakRef (no observable finalization order)
let keep = []; for (let i = 0; i < 200000; i++) { const o = { i, s: "x" + i, self: null }; o.self = o; if (i % 1000 === 0) keep.push(o); }
p("gc", keep.length, keep[150].s, keep.reduce((a, o) => a + o.i, 0));
// string building and unicode
let sb = ""; for (let i = 0; i < 1000; i++) sb += String.fromCharCode(65 + (i % 26));
p("strings", sb.length, sb.slice(0, 30), "😀".length, [..."😀a"].length, "😀".codePointAt(0), encodeURIComponent("a b&ü"), decodeURIComponent("%E2%82%AC"), escape("ä"), "abc".localeCompare("abd"), "Straße".normalize("NFD").length, String.raw`\n`);
// sort stability and large arrays
const people = Array.from({ length: 50 }, (_, i) => ({ k: i % 5, i })); people.sort((a, b) => a.k - b.k);
p("sort", people.slice(0, 12).map((o) => o.i).join(","));

// let all jobs run, then print the job log
os.setTimeout(() => { p("jobs", log.join(" | ")); p("done", out.length); }, 0);
