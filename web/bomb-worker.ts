// Web Worker for bomb.html. Each "run" message is one complete process: a fresh instance of the translated bomb on a
// fresh in-memory file system, fed the given lines on standard input, recorded system call by system call.
//
// Nothing is kept between runs and nothing blocks, so this needs no SharedArrayBuffer (and no COOP/COEP headers):
// the page replays the solved lines plus the current guess every time.
import { LinuxHost } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";

export interface InitMsg { t: "init"; wasm: Uint8Array; elf: Uint8Array; meta: any; files: Record<string, string> }
export interface RunMsg { t: "run"; id: number; lines: string[] }
/** one system call; `phase` is 0 before the first prompt, `us` is microseconds since the process started */
export interface SysEvent { k: "sys"; nr: number; name: string; args: string; ret: string; failed: boolean; us: number; phase: number }
export interface TextEvent { k: "out" | "in"; text: string }
export interface RunResult { t: "done"; id: number; code: number; ms: number; events: (SysEvent | TextEvent)[]; failure?: string }
export type Reply = { t: "ready" } | RunResult | { t: "error"; id?: number; msg: string };

const NAMES: Record<number, string> = {
  29: "ioctl", 48: "faccessat", 56: "openat", 57: "close", 62: "lseek", 63: "read", 64: "write", 65: "readv", 66: "writev", 78: "readlinkat",
  79: "newfstatat", 80: "fstat", 93: "exit", 94: "exit_group", 96: "set_tid_address", 98: "futex", 99: "set_robust_list", 113: "clock_gettime",
  134: "rt_sigaction", 135: "rt_sigprocmask", 172: "getpid", 178: "gettid", 214: "brk", 215: "munmap", 222: "mmap", 226: "mprotect", 278: "getrandom",
};
const ERRNO: Record<number, string> = { 2: "ENOENT", 9: "EBADF", 13: "EACCES", 14: "EFAULT", 20: "ENOTDIR", 21: "EISDIR", 22: "EINVAL", 25: "ENOTTY", 38: "ENOSYS" };
const enc = new TextEncoder(), dec = new TextDecoder();
const post = (m: Reply) => (self as any).postMessage(m);

let mod: WebAssembly.Module, init: InitMsg;

/** bytes as a C string literal, cut after 48 bytes like strace does */
function quote(b: Uint8Array): string {
  let s = "";
  for (const c of b.subarray(0, 48)) {
    if (c === 10) s += "\\n";
    else if (c === 34 || c === 92) s += "\\" + String.fromCharCode(c);
    else if (c >= 32 && c < 127) s += String.fromCharCode(c);
    else s += "\\x" + c.toString(16).padStart(2, "0");
  }
  return `"${s}"${b.length > 48 ? "…" : ""}`;
}

function run(m: RunMsg): RunResult {
  const events: RunResult["events"] = [];
  let phase = 0;
  // like a terminal: one read(2) returns at most one line
  const lines = m.lines.map((l) => enc.encode(l + "\n"));
  let rest = new Uint8Array(0);
  const read = (max: number): Uint8Array => {
    if (!rest.length && lines.length) {
      rest = lines.shift()!;
      events.push({ k: "in", text: dec.decode(rest) });
    }
    const b = rest.subarray(0, max);
    rest = rest.subarray(b.length);
    return b;
  };
  const out = (b: Uint8Array) => {
    const text = dec.decode(b), prompt = /^\[(\d)\/4\]/.exec(text);
    if (prompt) phase = +prompt[1];
    events.push({ k: "out", text });
  };
  const host = new LinuxHost({
    elf: init.elf, meta: init.meta, argv: ["bomb"], cwd: "/", fs: new MemFs(init.files),
    stdin: { read }, stdout: out, stderr: out,
  });
  const bytes = (p: bigint, n: bigint) => host.u8.slice(Number(p), Number(p) + Number(n));
  const cstr = (p: bigint) => { const a = Number(p); return host.u8.slice(a, host.u8.indexOf(0, a)); };
  const hex = (v: bigint) => (v ? "0x" + v.toString(16) : "0");
  const int = (v: bigint) => String(BigInt.asIntN(32, v));
  const format = (nr: number, a: bigint[], r: bigint | null): string => {
    switch (nr) {
      case 56: return `${int(a[0]) === "-100" ? "AT_FDCWD" : int(a[0])}, ${quote(cstr(a[1]))}, ${["O_RDONLY", "O_WRONLY", "O_RDWR"][Number(a[2] & 3n)]}`;
      case 57: case 93: case 94: return int(a[0]);
      case 63: return `${int(a[0])}, ${r !== null && r > 0n ? quote(bytes(a[1], r)) : r === 0n ? '""' : hex(a[1])}, ${a[2]}`;
      case 64: return `${int(a[0])}, ${quote(bytes(a[1], a[2]))}, ${a[2]}`;
      case 96: return hex(a[0]);
      case 172: case 178: return "";
      case 214: return hex(a[0]);
      case 215: return `${hex(a[0])}, ${a[1]}`;
      default: return a.slice(0, nr === 222 ? 6 : 3).map(hex).join(", ");
    }
  };
  let t0 = 0;
  const record = (nr: number, a: bigint[], r: bigint | null, at: number) => {
    const failed = r !== null && r < 0n && r > -4096n;
    events.push({
      k: "sys", nr, name: NAMES[nr] ?? `syscall_${nr}`, args: format(nr, a, r), failed, us: Math.round((at - t0) * 1000), phase,
      ret: r === null ? "?" : failed ? `-1 ${ERRNO[Number(-r)] ?? `errno ${-r}`}` : nr === 222 || nr === 214 ? hex(r) : String(r),
    });
  };
  const sys = (nr: bigint, ...a: [bigint, bigint, bigint, bigint, bigint, bigint]): bigint => {
    const at = performance.now(), n = Number(nr), u = a.map((v) => BigInt.asUintN(64, v));
    if (n === 93 || n === 94) record(n, u, null, at); // does not return
    const before = phase;
    const r = host.sys(nr, ...a) as bigint; // stdin is synchronous, so this never is a Promise
    const isPrompt = phase !== before;
    record(n, u, r, at);
    if (isPrompt) (events.at(-1) as SysEvent).phase = phase;
    return r;
  };
  const start = performance.now();
  host.boot(new WebAssembly.Instance(mod, host.imports(sys)));
  t0 = performance.now();
  const code = host.run();
  return { t: "done", id: m.id, code, ms: performance.now() - start, events, failure: host.failure };
}

self.onmessage = async (ev: MessageEvent<InitMsg | RunMsg>) => {
  const m = ev.data;
  try {
    if (m.t === "init") {
      init = m;
      mod = await WebAssembly.compile(m.wasm as BufferSource);
      post({ t: "ready" });
    } else post(run(m));
  } catch (e) {
    post({ t: "error", id: m.t === "run" ? m.id : undefined, msg: e instanceof Error ? e.message : String(e) });
  }
};
