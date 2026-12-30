// Linux system-call host for tiru-translated static arm64 programs.
//
// Platform-neutral: no Node or DOM APIs. The same file runs in Node (host/node.ts), on a browser main thread
// (optionally with JSPI, so a blocking read(0) can suspend) and in a Web Worker (web/). File system calls go
// through an `FsLike` object with the shape of node:fs's synchronous API; Node passes node:fs itself, the browser
// passes the in-memory file system from host/memfs.ts.
//
// This is the union of the round 6 hosts (sqlite, jq, QuickJS, browser): about 60 system calls.

export interface Meta {
  entry: number; brk: number; regmem?: boolean; cooperative?: boolean;
  /** translated in PIC mode (shared object, PIE or dynamically linked executable): imports memory, table, registers */
  pic?: boolean; tbase?: number; text_lo?: number; text_hi?: number; interp?: boolean;
}

/** a translated ELF file: its compiled module and tiru's JSON output */
export interface GuestModule { mod: WebAssembly.Module; meta: Meta }

/** an ELF file placed in guest memory with its module instantiated */
export interface LoadedElf { path: string; base: number; lo: number; hi: number; inst: WebAssembly.Instance }

export interface StatLike {
  mode: number; size: number; ino: number | bigint; nlink: number; dev?: number | bigint; uid?: number; gid?: number;
  atimeMs: number; mtimeMs: number; ctimeMs: number;
  isDirectory(): boolean; isSymbolicLink(): boolean;
}

/** the subset of node:fs (sync API) the host uses. Errors are thrown as objects with a `code` like "ENOENT". */
export interface FsLike {
  constants: { O_RDONLY: number; O_WRONLY: number; O_RDWR: number; O_CREAT: number; O_EXCL: number; O_TRUNC: number; O_APPEND: number };
  openSync(path: string, flags: number, mode?: number): number;
  closeSync(fd: number): void;
  readSync(fd: number, buf: Uint8Array, off: number, len: number, pos: number | null): number;
  writeSync(fd: number, buf: Uint8Array, off: number, len: number, pos: number | null): number;
  fstatSync(fd: number): StatLike;
  statSync(path: string): StatLike;
  lstatSync(path: string): StatLike;
  ftruncateSync(fd: number, len: number): void;
  fsyncSync(fd: number): void;
  unlinkSync(path: string): void;
  rmdirSync(path: string): void;
  mkdirSync(path: string, opts: { mode: number }): unknown;
  renameSync(from: string, to: string): void;
  accessSync(path: string, mode: number): void;
  readdirSync(path: string): string[];
  readlinkSync(path: string): string;
  symlinkSync(target: string, path: string): void;
  utimesSync(path: string, atime: number, mtime: number): void;
}

/** stdin: bytes (a pipe that ends), a host file path read through `fs`, or a reader (may return a Promise only under JSPI) */
export type Stdin = { bytes: Uint8Array } | { path: string } | { read: (max: number) => Uint8Array | Promise<Uint8Array> };

export interface HostOptions {
  /** Optional resource limits for user-supplied browser programs. */
  limits?: { memory: number; output: number; calls: number; unsupported(n: number): void };
  elf: Uint8Array;
  meta: Meta;
  argv: string[];
  /** default: PATH=/bin HOME=/ TZ=UTC LC_ALL=C */
  env?: string[];
  fs?: FsLike;
  /** guest working directory, as a path understood by `fs` (relative paths in system calls resolve against it) */
  cwd?: string;
  stdout: (b: Uint8Array) => void;
  stderr?: (b: Uint8Array) => void;
  stdin?: Stdin;
  /** answer TCGETS/TIOCGWINSZ on fds 0-2 as a terminal (stdio becomes line-buffered in libc) */
  tty?: boolean;
  /** terminal size reported by TIOCGWINSZ when `tty` (default 24 x 80) */
  winsize?: { rows: number; cols: number };
  /** process CPU time in ns (CLOCK_PROCESS/THREAD_CPUTIME_ID, getrusage). Default: monotonic wall time */
  cpuNs?: () => bigint;
  /** CLOCK_MONOTONIC reports process CPU time too (in-guest benchmark timers then measure CPU) */
  cpuMonotonic?: boolean;
  /** block for ms milliseconds (nanosleep). Default: return at once */
  sleep?: (ms: number) => void;
  /** count system calls by number */
  trace?: boolean;
  /** log every system call to stderr */
  strace?: (line: string) => void;
  /** with a module built with --fntrace: dump the last N function entries on a trap */
  fntrace?: number;
  /** coverage probe hits (modules built with TIRU_COV) */
  onCoverage?: (pc: number) => void;
  /** print x0-x30 on a trap */
  regsOnTrap?: boolean;
  /** guest path prefix -> `fs` path, longest prefix wins (e.g. {"/lib": "<sysroot>/lib", "/usr": "<sysroot>/usr"}) */
  mounts?: Record<string, string>;
  /**
   * PIC guests: the translated module of an ELF file the process maps (its interpreter, and every library the
   * guest's own dynamic linker mmaps). `fsPath` is the file as `fs` names it. Required when meta.pic is set.
   */
  loadModule?: (elf: Uint8Array, fsPath: string) => GuestModule;
}

export class GuestExit { code: number; constructor(code: number) { this.code = code; } }
/** SYS_exit from a thread other than the first: unwinds that thread's nested run */
class ThreadExit {}
/** a host error that must end the guest rather than become an errno */
class Fatal extends Error {}
/** a thread created by clone, not yet run: its register file and CLONE_CHILD_CLEARTID address */
interface Thread { tid: number; regs: (number | bigint)[]; ctid: number }

const E = { FAULT: -14, PERM: -1, NOENT: -2, BADF: -9, NOMEM: -12, ACCES: -13, EXIST: -17, NOTDIR: -20, ISDIR: -21, INVAL: -22, NOTTY: -25, SPIPE: -29, RANGE: -34, NOSYS: -38, NOTEMPTY: -39, LOOP: -40 };
const ERRNO: Record<string, number> = { EPERM: E.PERM, ENOENT: E.NOENT, EBADF: E.BADF, EACCES: E.ACCES, EEXIST: E.EXIST, ENOTDIR: E.NOTDIR, EISDIR: E.ISDIR, EINVAL: E.INVAL, ENOTEMPTY: E.NOTEMPTY, ELOOP: E.LOOP };
const errno = (e: unknown, dflt = E.INVAL) => { const c = (e as { code?: string })?.code; return c && ERRNO[c] !== undefined ? ERRNO[c] : dflt; };
const BRK_LIMIT = 0x0d000000, STACK_TOP = 0x0f000000, STACK_SIZE = 8 << 20, MMAP_BASE = 0x10000000, MMAP_LIMIT = 0xf0000000;
// PIC guests: ELF files are placed in a code arena (one indirect-call table slot per 4 bytes from CODE_BASE, which
// must equal tiru's TBASE); the heap (brk) starts above it
const CODE_BASE = 0x00100000, CODE_LIMIT = 0x04000000, DYN_BRK = 0x04000000;
const MAP_FIXED = 0x10;
// register-file global types, as tiru's regtype(): x0-x30/sp i64, NZCV i32, vector low halves f64, high halves i64; pc, tpidr, fpcr, fpsr i64
const NGLOBAL = 104;
const regType = (g: number): "i64" | "i32" | "f64" => (g < 32 ? "i64" : g < 36 ? "i32" : g < 68 ? "f64" : "i64");
interface ElfInfo { etype: number; entry: number; phoff: number; phent: number; phnum: number; loads: { off: number; va: number; fsz: number; msz: number }[]; interp?: string; phdrVa: number }
/** program headers of an ELF64 file */
export function elfInfo(elf: Uint8Array): ElfInfo {
  const dv = new DataView(elf.buffer, elf.byteOffset, elf.byteLength);
  const etype = dv.getUint16(16, true), entry = Number(dv.getBigUint64(24, true)), phoff = Number(dv.getBigUint64(32, true));
  const phent = dv.getUint16(54, true), phnum = dv.getUint16(56, true);
  const loads: ElfInfo["loads"] = []; let interp: string | undefined; let phdrVa = -1;
  for (let i = 0; i < phnum; i++) {
    const o = phoff + i * phent, ty = dv.getUint32(o, true);
    const off = Number(dv.getBigUint64(o + 8, true)), va = Number(dv.getBigUint64(o + 16, true)), fsz = Number(dv.getBigUint64(o + 32, true)), msz = Number(dv.getBigUint64(o + 40, true));
    if (ty === 1) loads.push({ off, va, fsz, msz });
    if (ty === 3) interp = dec.decode(elf.subarray(off, off + fsz)).replace(/\0.*$/s, "");
    if (ty === 6) phdrVa = va;
  }
  if (phdrVa < 0) { const l = loads.find((l) => phoff >= l.off && phoff < l.off + l.fsz); phdrVa = l ? l.va + phoff - l.off : 0; }
  return { etype, entry, phoff, phent, phnum, loads, interp, phdrVa };
}
const AT_FDCWD = -100, AT_SYMLINK_NOFOLLOW = 0x100, AT_REMOVEDIR = 0x200, AT_EMPTY_PATH = 0x1000;
const O_DIRECTORY = 0o200000, O_TMPFILE = 0o20200000;
const S_IFCHR = 0o020000, S_IFIFO = 0o010000, S_IFDIR = 0o040000;
const enc = new TextEncoder(), dec = new TextDecoder();

/** an open file description; several fds share one after dup */
interface Pipe { bytes: Uint8Array; reader: Ofd; writer: Ofd }
interface Ofd { pipe?: Pipe; nonblock?: boolean; kind: "stdin" | "stdout" | "stderr" | "file" | "dir" | "pipe"; h: number; pos: number | null; path?: string; entries?: string[]; refs: number }

export function joinPath(base: string, p: string): string {
  if (p.startsWith("/")) return p;
  const parts = (base === "" ? [] : base.split("/")).concat(p.split("/"));
  const out: string[] = [];
  for (const s of parts) { if (s === "" || s === ".") { if (!out.length && base.startsWith("/")) out.push(""); continue; } if (s === ".." && out.length && out.at(-1) !== ".." && out.at(-1) !== "") out.pop(); else out.push(s); }
  const r = out.join("/"); return r === "" ? (base.startsWith("/") ? "/" : ".") : r;
}

export class LinuxHost {
  mem!: WebAssembly.Memory;
  ex!: Record<string, any>;
  u8!: Uint8Array;
  dv!: DataView;
  fds = new Map<number, Ofd>();
  brk0 = 0; brkCur = 0; mmapTop = MMAP_BASE; codeTop = CODE_BASE;
  /** PIC mode: shared table, register globals and the ELF files placed so far */
  tbl?: WebAssembly.Table; regs?: WebAssembly.Global[]; loaded: LoadedElf[] = [];
  freeMaps = new Map<number, number[]>();
  syscalls = 0;
  sysCount = new Map<number, number>();
  tmpSeq = 0;
  o: HostOptions;
  cwd: string;
  private stdinBuf: Uint8Array = new Uint8Array(0);
  // In synchronous mode, threads run to completion: clone records the new thread; when a thread would block on a
  // futex (or yields), a waiting thread runs inside that system call until it exits, with the caller's register
  // file saved and restored around it. No preemption: a thread that waits for a thread below it on the stack
  // (for example for a lock its creator holds) cannot make progress and ends the process with an error.
  private altStack?: { base: bigint; size: bigint; flags: number };
  private pipeBytes = 0;
  private cloexec = new Set<number>();
  private parked?: {
    poll: () => Promise<bigint> | undefined;
    wait: (addr: number, timeout: boolean, mask: number) => Promise<bigint>;
    wake: (addr: number, count: number, mask: number) => number;
  };
  private pending: Thread[] = []; private tid = 1; private nextTid = 2;
  constructor(o: HostOptions) {
    this.o = o; this.cwd = o.cwd ?? ".";
    this.fds.set(0, { kind: "stdin", h: -1, pos: null, refs: 1 });
    this.fds.set(1, { kind: "stdout", h: -1, pos: null, refs: 1 });
    this.fds.set(2, { kind: "stderr", h: -1, pos: null, refs: 1 });
    const si = o.stdin;
    if (si && "bytes" in si) this.stdinBuf = si.bytes;
    if (si && "path" in si) this.fds.set(0, { kind: "file", h: this.fsx.openSync(this.at(AT_FDCWD, si.path), this.fsx.constants.O_RDONLY), pos: 0, path: si.path, refs: 1 });
  }
  private get fsx(): FsLike { if (!this.o.fs) throw Object.assign(new Error("no file system"), { code: "ENOENT" }); return this.o.fs; }

  private refresh() { this.u8 = new Uint8Array(this.mem.buffer); this.dv = new DataView(this.mem.buffer); }
  private ensure(end: number) {
    if (this.o.limits && end > this.o.limits.memory) throw new Fatal("Guest memory limit reached");
    const cur = this.mem.buffer.byteLength / 65536; const need = Math.ceil(end / 65536) - cur;
    if (need > 0) { this.mem.grow(Math.min(Math.max(need, 4096), 65536 - cur)); this.refresh(); }
  }
  private cstr(p: number) { let e = p; while (this.u8[e]) e++; return dec.decode(this.u8.subarray(p, e)); }
  // All descriptors in [3, nextFd) are occupied. A high F_DUPFD minimum
  // must not advance this bound past a hole. dup also considers closed stdio.
  private nextFd = 3;
  private allocFd(min = 3) {
    let fd = min;
    while (fd < 3 && this.fds.has(fd)) fd++;
    if (fd < 3) return fd;
    fd = Math.max(fd, this.nextFd);
    while (this.fds.has(fd)) fd++;
    // The caller can still fail before inserting fd (e.g. readdirSync).
    if (min <= this.nextFd) this.nextFd = fd;
    return fd;
  }
  /** resolve a path argument relative to a directory fd */
  private at(dirfd: number, p: string) {
    if (p.startsWith("/")) return this.mounted(p);
    if (dirfd === AT_FDCWD) return joinPath(this.cwd, p);
    const d = this.fds.get(dirfd); return joinPath(d?.path ?? this.cwd, p);
  }
  /** apply the mount table to an absolute guest path */
  mounted(p: string): string {
    const m = this.o.mounts; if (!m) return p;
    let best = "";
    for (const k of Object.keys(m)) if ((p === k || p.startsWith(k.endsWith("/") ? k : k + "/")) && k.length > best.length) best = k;
    return best ? m[best] + p.slice(best.length) : p;
  }
  private putStat(p: number, st: Partial<StatLike> & { mode: number }) {
    const { u8, dv } = this; u8.fill(0, p, p + 128);
    const size = st.size ?? 0;
    dv.setBigUint64(p, BigInt(st.dev ?? 1), true); dv.setBigUint64(p + 8, BigInt(st.ino ?? 1), true);
    dv.setUint32(p + 16, st.mode, true); dv.setUint32(p + 20, st.nlink ?? 1, true);
    dv.setUint32(p + 24, st.uid ?? 0, true); dv.setUint32(p + 28, st.gid ?? 0, true);
    dv.setBigInt64(p + 48, BigInt(size), true); dv.setInt32(p + 56, 4096, true); dv.setBigInt64(p + 64, BigInt(Math.ceil(size / 512)), true);
    const ts = (off: number, ms = 0) => { dv.setBigInt64(p + off, BigInt(Math.floor(ms / 1000)), true); dv.setBigInt64(p + off + 8, BigInt(Math.round((((ms % 1000) + 1000) % 1000) * 1e6)), true); };
    ts(72, st.atimeMs); ts(88, st.mtimeMs); ts(104, st.ctimeMs);
  }
  private statFd(f: Ofd, p: number) {
    if (f.pipe) this.putStat(p, { mode: S_IFIFO | 0o600 });
    else if (f.kind === "stdin") this.putStat(p, { mode: (this.o.tty ? S_IFCHR | 0o620 : S_IFIFO | 0o600) });
    else if (f.kind === "stdout" || f.kind === "stderr") this.putStat(p, { mode: S_IFCHR | 0o620 });
    else if (f.kind === "dir") this.putStat(p, this.fsx.statSync(f.path!));
    else this.putStat(p, this.fsx.fstatSync(f.h));
  }
  private write(f: Ofd, p: number, len: number, at: number | null = null): number {
    if (f.pipe) return this.pipeIO(f, p, len, at, true);
    if (f.kind === "stdout" || f.kind === "stderr") {
      if (this.o.limits && (this.o.limits.output -= len) < 0) throw new Fatal("Terminal output exceeded 64 KiB");
      const b = this.u8.slice(p, p + len); if (f.kind === "stderr") (this.o.stderr ?? this.o.stdout)(b); else this.o.stdout(b); return len; }
    if (f.kind === "dir") return E.ISDIR;
    if (f.kind === "stdin") return E.BADF;
    const r = this.fsx.writeSync(f.h, this.u8, p, len, at ?? f.pos); if (at === null && f.pos !== null) f.pos += r; return r;
  }
  /** returns a number, or a Promise when stdin is an asynchronous reader */
  private read(f: Ofd, p: number, len: number, at: number | null = null): number | Promise<number> {
    if (f.pipe) return this.pipeIO(f, p, len, at, false);
    if (f.kind === "stdin") {
      const si = this.o.stdin;
      if (si && "read" in si) {
        const r = si.read(len);
        const put = (b: Uint8Array) => { const n = Math.min(b.length, len); new Uint8Array(this.mem.buffer).set(b.subarray(0, n), p); return n; };
        return r instanceof Promise ? r.then(put) : put(r);
      }
      const n = Math.min(len, this.stdinBuf.length); this.u8.set(this.stdinBuf.subarray(0, n), p); this.stdinBuf = this.stdinBuf.subarray(n); return n;
    }
    if (f.kind === "dir") return E.ISDIR;
    if (f.kind !== "file") return E.BADF;
    const r = this.fsx.readSync(f.h, this.u8, p, len, at ?? f.pos); if (at === null && f.pos !== null) f.pos += r; return r;
  }
  private iov(f: Ofd, p: number, cnt: number, isRead: boolean): number | Promise<number> {
    let tot = 0;
    const step = (i: number): number | Promise<number> => {
      for (; i < cnt; i++) {
        const base = Number(this.dv.getBigUint64(p + 16 * i, true)), len = Number(this.dv.getBigUint64(p + 16 * i + 8, true)); if (!len) continue;
        const r = isRead ? this.read(f, base, len) : this.write(f, base, len);
        if (r instanceof Promise) { const j = i; return r.then((n) => { if (n < 0) return tot || n; tot += n; return n < len ? tot : step(j + 1); }); }
        if (r < 0) return tot || r; tot += r; if (r < len) break;
        // musl's stdin readv puts the caller's buffer first and its own second: do not wait for the second once data arrived
        if (isRead && tot > 0 && (f.kind === "stdin" || (f.pipe && !f.pipe.bytes.length))) break;
      }
      return tot;
    };
    return step(0);
  }
  // Pipes are bounded and share endpoints across dup. A blocking operation
  // can run a pending thread, but cannot suspend the current Wasm activation.
  private pipeEvents(f: Ofd) {
    const { reader, writer, bytes } = f.pipe!;
    if (f === reader) return (bytes.length ? 1 : 0) | (writer.refs ? 0 : 16); // IN, HUP
    return (bytes.length <= 65536 - 4096 ? 4 : 0) | (reader.refs ? 0 : 8); // OUT, ERR
  }
  private pipeIO(f: Ofd, p: number, len: number, at: number | null, write: boolean): number {
    const pipe = f.pipe!;
    if (at !== null) return E.SPIPE;
    if (f !== (write ? pipe.writer : pipe.reader)) return E.BADF;
    if (!len) return 0;
    for (;;) {
      const b = pipe.bytes;
      if (write) {
        if (!pipe.reader.refs) return -32; // EPIPE
        const n = Math.min(len, 65536 - b.length);
        if (n && (n === len || len > 4096)) {
          if (!p || p + n > this.u8.length) return -14;
          if (this.o.limits && this.pipeBytes + n > (32 << 20)) return E.NOMEM;
          const next = new Uint8Array(b.length + n);
          next.set(b); next.set(this.u8.subarray(p, p + n), b.length); pipe.bytes = next; this.pipeBytes += n;
          return n;
        }
      } else {
        const n = Math.min(len, b.length);
        if (n) {
          if (!p || p + n > this.u8.length) return -14;
          this.u8.set(b.subarray(0, n), p); pipe.bytes = b.slice(n); this.pipeBytes -= n; return n;
        }
        if (!pipe.writer.refs) return 0;
      }
      if (f.nonblock) return -11;
      const t = this.pending.shift();
      if (!t) throw new Fatal("A pipe operation is waiting for another thread, but no thread can run.");
      this.runThread(t);
    }
  }
  private close(fd: number) {
    const f = this.fds.get(fd); if (!f) return E.BADF;
    this.fds.delete(fd); this.cloexec.delete(fd);
    if (fd >= 3 && fd < this.nextFd) this.nextFd = fd;
    if (--f.refs === 0) {
      if (f.kind === "file") this.fsx.closeSync(f.h);
      if (f.pipe?.reader === f) { this.pipeBytes -= f.pipe.bytes.length; f.pipe.bytes = new Uint8Array(); }
    }
    return 0;
  }
  private openat(dirfd: number, pathArg: string, fl: number, mode: number): number {
    const fs = this.fsx, C = fs.constants;
    const p = this.at(dirfd, pathArg);
    const acc = fl & 3;
    const flags = (acc === 0 ? C.O_RDONLY : acc === 1 ? C.O_WRONLY : C.O_RDWR) | (fl & 0o100 ? C.O_CREAT : 0) | (fl & 0o200 ? C.O_EXCL : 0) | (fl & 0o1000 ? C.O_TRUNC : 0) | (fl & 0o2000 ? C.O_APPEND : 0);
    if ((fl & O_TMPFILE) === O_TMPFILE) { // anonymous file in that directory: create, then unlink
      const tmp = joinPath(p, `.tiru-tmp-${this.tmpSeq++}-${Math.floor(Math.random() * 1e9)}`);
      const h = fs.openSync(tmp, C.O_RDWR | C.O_CREAT | C.O_EXCL, mode & 0o777); fs.unlinkSync(tmp);
      const fd = this.allocFd(); this.fds.set(fd, { kind: "file", h, pos: 0, refs: 1 }); return fd;
    }
    let st: StatLike | null = null; try { st = fs.statSync(p); } catch { /* new file */ }
    if (st?.isDirectory()) {
      if (acc !== 0) return E.ISDIR;
      const fd = this.allocFd(); this.fds.set(fd, { kind: "dir", h: -1, pos: 0, path: p, entries: [".", "..", ...fs.readdirSync(p)], refs: 1 }); return fd;
    }
    if (fl & O_DIRECTORY) return st ? E.NOTDIR : E.NOENT;
    const h = fs.openSync(p, flags, mode & 0o777);
    const fd = this.allocFd(); this.fds.set(fd, { kind: "file", h, pos: 0, path: p, refs: 1 }); return fd;
  }
  // MADV_DONTNEED must not zero file mappings. Track private anonymous
  // pages in the mmap arena, including partial unmaps and fixed replacements.
  private anonymous = new Uint8Array(0);
  private markPages(addr: number, len: number, anonymous: boolean) {
    const start = Math.max(0, (addr - MMAP_BASE) / 4096);
    const end = (Math.min(addr + len, MMAP_LIMIT) - MMAP_BASE) / 4096;
    if (start >= end) return;
    if (anonymous && end > this.anonymous.length) {
      const pages = new Uint8Array(Math.max(256, end, this.anonymous.length * 2));
      pages.set(this.anonymous); this.anonymous = pages;
    }
    this.anonymous.fill(+anonymous, start, end);
  }
  /** mmap: anonymous memory or a private copy of a file. MAP_FIXED places it at addr. In PIC mode an ELF file mapped
   *  from offset 0 (a dynamic linker loading a library) goes to the code arena and its translated module is instantiated. */
  private mmap(addr0: number, size: number, flags: number, fd: number, off: number): number {
    const len = Math.ceil(size / 4096) * 4096; let addr: number;
    const f = fd >= 0 ? this.fds.get(fd) : undefined;
    if (fd >= 0 && (!f || f.kind !== "file")) return E.BADF;
    let elf: Uint8Array | null = null;
    if (f && this.regs && off === 0 && !(flags & MAP_FIXED)) {
      const head = new Uint8Array(64);
      if (this.fsx.readSync(f.h, head, 0, 64, 0) === 64 && head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) {
        const sz = this.fsx.fstatSync(f.h).size; elf = new Uint8Array(sz); this.fsx.readSync(f.h, elf, 0, sz, 0);
      }
    }
    if (flags & MAP_FIXED) { addr = addr0; this.ensure(addr + len); this.u8.fill(0, addr, addr + len); }
    else if (elf) { addr = this.codeTop; if (addr + len > CODE_LIMIT) return E.NOMEM; this.codeTop = Math.ceil((addr + len) / 65536) * 65536; this.ensure(this.codeTop); this.u8.fill(0, addr, addr + len); }
    else {
      const fl = this.freeMaps.get(len);
      if (fl && fl.length) { addr = fl.pop()!; this.u8.fill(0, addr, addr + len); }
      else { addr = this.mmapTop; if (addr + len > MMAP_LIMIT) return E.NOMEM; this.mmapTop += len; this.ensure(this.mmapTop); }
    }
    this.markPages(addr, len, !f && (flags & 0x23) === 0x22);
    if (f) this.fsx.readSync(f.h, this.u8, addr, size, off);
    if (elf) {
      const info = elfInfo(elf);
      const minVa = Math.min(...info.loads.map((l) => l.va)) & ~4095;
      if (info.etype === 3) this.instantiate(elf, f!.path ?? `fd${fd}`, addr - minVa);
    }
    return addr;
  }

  /** the register file (raw global values; pc, tpidr, fpcr, fpsr included) */
  private regFile(): (number | bigint)[] { return Array.from({ length: NGLOBAL }, (_, g) => (this.regs ? this.regs[g].value : this.ex["g" + g].value)); }
  private setRegFile(v: (number | bigint)[]) { v.forEach((x, g) => { if (this.regs) this.regs[g].value = x; else this.ex["g" + g].value = x; }); }
  /** clone of a thread (CLONE_VM): record it with the caller's registers, the new stack and TLS, x0 = 0 */
  private clone(flags: number, stack: number, ptid: number, tls: number, ctid: number): number {
    if (!(flags & 0x100) || this.o.meta.regmem) return E.NOSYS; // no fork
    const tid = this.nextTid++; const regs = this.regFile();
    regs[0] = 0n; regs[31] = BigInt(stack); if (flags & 0x80000) regs[101] = BigInt(tls); // CLONE_SETTLS
    if (flags & 0x100000) this.dv.setInt32(ptid, tid, true); // CLONE_PARENT_SETTID
    if (flags & 0x1000000) this.dv.setInt32(ctid, tid, true); // CLONE_CHILD_SETTID
    this.pending.push({ tid, regs, ctid: flags & 0x200000 ? ctid : 0 }); // CLONE_CHILD_CLEARTID
    return tid;
  }
  /** run a pending thread to its SYS_exit, nested inside the current system call */
  private runThread(t: Thread) {
    const saved = this.regFile(), savedTid = this.tid, savedAlt = this.altStack;
    this.altStack = undefined;
    this.setRegFile(t.regs); this.tid = t.tid;
    try { this.ex.run(); } catch (e) {
      if (e instanceof GuestExit || e instanceof Fatal) throw e;
      // a crash in the thread ends the process; the system call that ran the thread must not turn it into an errno
      if (!(e instanceof ThreadExit)) throw new Fatal(`thread ${t.tid} at 0x${this.getReg(100).toString(16)}: ${e}`);
    } finally { this.setRegFile(saved); this.tid = savedTid; this.altStack = savedAlt; this.refresh(); }
    if (t.ctid) this.dv.setInt32(t.ctid, 0, true);
  }

  /** PIC mode: instantiate the translated module of an ELF file placed at `base` (shared memory, table, registers) */
  private instantiate(elf: Uint8Array, path: string, base: number): LoadedElf {
    if (!this.o.loadModule) throw new Error("PIC guest needs a loadModule option");
    const gm = this.o.loadModule(elf, path); const m = gm.meta;
    if (!m.pic || m.tbase !== CODE_BASE) throw new Error(`${path}: not translated in PIC mode for this host (tbase ${m.tbase})`);
    const lo = m.text_lo ?? 0, hi = m.text_hi ?? 0;
    const need = Math.ceil((base + hi - CODE_BASE) / 4) + 1;
    if (this.tbl!.length < need) this.tbl!.grow(need - this.tbl!.length);
    const env: Record<string, WebAssembly.ImportValue> = { sys: this.sys as unknown as WebAssembly.ImportValue, trap: this.trap, mem: this.mem, tbl: this.tbl! };
    this.regs!.forEach((g, i) => (env["g" + i] = g));
    env.base = new WebAssembly.Global({ value: "i64", mutable: false }, BigInt(base));
    env.toff = new WebAssembly.Global({ value: "i32", mutable: false }, (base - CODE_BASE) / 4);
    const inst = new WebAssembly.Instance(gm.mod, { env });
    const le = { path, base, lo: base + lo, hi: base + hi, inst }; this.loaded.push(le); return le;
  }

  /** copy an ELF file's PT_LOAD segments to memory at `base` (0 for a fixed-address executable) */
  private place(elf: Uint8Array, info: ElfInfo, base: number) {
    for (const l of info.loads) { this.ensure(base + l.va + l.msz); this.u8.fill(0, base + l.va, base + l.va + l.msz); this.u8.set(elf.subarray(l.off, l.off + l.fsz), base + l.va); }
  }
  private arena(info: ElfInfo): number {
    const lo = Math.min(...info.loads.map((l) => l.va)) & ~4095, hi = Math.max(...info.loads.map((l) => l.va + l.msz));
    const base = this.codeTop - lo; this.codeTop = Math.ceil((base + hi) / 65536) * 65536; return base;
  }

  /**
   * Start a PIC guest the way the kernel starts a dynamically linked program: place the executable (ET_DYN in the
   * code arena, ET_EXEC at its link address) and its interpreter (PT_INTERP, read through `fs` and the mounts), point
   * the auxiliary vector at both, and start in the interpreter. The guest's own (translated) dynamic linker then
   * loads, relocates and initialises everything else. A static PIE has no interpreter and starts at its own entry.
   */
  bootDynamic(main: GuestModule) {
    this.mem = new WebAssembly.Memory({ initial: 4096, maximum: 65536 }); this.refresh();
    this.tbl = new WebAssembly.Table({ element: "anyfunc", initial: 0 });
    this.regs = Array.from({ length: NGLOBAL }, (_, g) => new WebAssembly.Global({ value: regType(g), mutable: true }, regType(g) === "i64" ? 0n : 0));
    const elf = this.o.elf; const info = elfInfo(elf);
    const base = info.etype === 3 ? this.arena(info) : 0;
    this.place(elf, info, base);
    const exe = this.instantiateWith(main, elf, this.o.argv[0] ?? "main", base);
    let entry = base + info.entry, atBase = 0;
    if (info.interp) {
      const ip = this.mounted(info.interp); const st = this.fsx.statSync(ip); const ib = new Uint8Array(st.size);
      const h = this.fsx.openSync(ip, this.fsx.constants.O_RDONLY); try { this.fsx.readSync(h, ib, 0, st.size, 0); } finally { this.fsx.closeSync(h); }
      const ii = elfInfo(ib); atBase = this.arena(ii); this.place(ib, ii, atBase);
      this.instantiate(ib, ip, atBase); entry = atBase + ii.entry;
    }
    this.ex = exe.inst.exports as Record<string, any>;
    this.brk0 = this.brkCur = DYN_BRK;
    this.startStack(base + info.phdrVa, info.phent, info.phnum, base + info.entry, atBase, entry);
  }
  private instantiateWith(gm: GuestModule, elf: Uint8Array, path: string, base: number): LoadedElf {
    const save = this.o.loadModule; this.o.loadModule = () => gm;
    try { return this.instantiate(elf, path, base); } finally { this.o.loadModule = save; }
  }

  private getdents(f: Ofd, p: number, max: number) {
    let off = 0;
    while (f.entries!.length) {
      const nameS = f.entries![0]; const name = enc.encode(nameS); const reclen = (19 + name.length + 1 + 7) & ~7; if (off + reclen > max) break;
      let ino = 1, ty = 0;
      try { const st = this.fsx.lstatSync(joinPath(f.path!, nameS)); ino = Number(st.ino) || 1; ty = st.isDirectory() ? 4 : st.isSymbolicLink() ? 10 : 8; } catch { /* vanished */ }
      const q = p + off; this.dv.setBigUint64(q, BigInt(ino), true); this.dv.setBigInt64(q + 8, BigInt(off + reclen), true); this.dv.setUint16(q + 16, reclen, true); this.u8[q + 18] = ty;
      this.u8.set(name, q + 19); this.u8.fill(0, q + 19 + name.length, q + reclen); off += reclen; f.entries!.shift();
    }
    if (off === 0 && f.entries!.length) return E.INVAL;
    return off;
  }
  private clockNs(id: number): bigint {
    const wall = () => BigInt(Math.round(performance.now() * 1e6));
    const cpu = () => (this.o.cpuNs ? this.o.cpuNs() : wall());
    if (id === 0 || id === 5 || id === 8) return BigInt(Date.now()) * 1000000n; // REALTIME, REALTIME_COARSE, REALTIME_ALARM
    if (id === 2 || id === 3) return cpu(); // PROCESS_CPUTIME_ID, THREAD_CPUTIME_ID
    if (this.o.cpuMonotonic) return cpu();
    return wall();
  }

  /** The env.sys import can suspend on async stdin or a cooperative thread switch. */
  sys = (nr: bigint, a0: bigint, a1: bigint, a2: bigint, a3: bigint, a4: bigint, a5: bigint): bigint | Promise<bigint> => {
    const r = this.sys0(nr, a0, a1, a2, a3, a4, a5);
    if (this.o.strace) { const show = (v: bigint | Promise<bigint>) => this.o.strace!(`sys ${nr}(${[a0, a1, a2, a3].map((x) => x.toString(16)).join(", ")}) = ${v}`); if (r instanceof Promise) r.then(show); else show(r); }
    return r;
  };
  private sys0(nr: bigint, a0: bigint, a1: bigint, a2: bigint, a3: bigint, a4: bigint, a5: bigint): bigint | Promise<bigint> {
    this.syscalls++;
    if (this.o.limits && this.syscalls > this.o.limits.calls) throw new Fatal("System call limit reached");
    const n = Number(nr), x0 = Number(BigInt.asIntN(64, a0)), x1 = Number(BigInt.asUintN(64, a1)), x2 = Number(BigInt.asUintN(64, a2)), x3 = Number(BigInt.asUintN(64, a3));
    const d0 = Number(BigInt.asIntN(32, a0)); // a dirfd argument (AT_FDCWD is negative)
    if (this.o.trace) this.sysCount.set(n, (this.sysCount.get(n) ?? 0) + 1);
    const B = (v: number) => BigInt(v);
    const big = (r: number | Promise<number>) => (r instanceof Promise ? r.then(BigInt) : BigInt(r));
    const { u8, dv } = this;
    try {
      switch (n) {
        case 17: { const s = enc.encode((this.cwd.startsWith("/") ? this.cwd : "/") + "\0"); if (s.length > x1) return B(E.RANGE); u8.set(s, x0); return B(s.length); } // getcwd
        case 23: case 24: { // dup, dup3
          const f = this.fds.get(x0); if (!f) return B(E.BADF);
          let nf = n === 24 ? x1 : this.allocFd(0); if (n === 24) { if (nf === x0) return B(E.INVAL); if (this.fds.has(nf)) this.close(nf); }
          if (f.pipe && n === 24 && (x2 & 0x80000)) this.cloexec.add(nf);
          f.refs++; this.fds.set(nf, f); return B(nf);
        }
        case 25: { // fcntl: record locks are always granted (one process)
          const cmd = x1; const f = this.fds.get(x0); if (!f) return B(E.BADF);
          if (cmd === 0 || cmd === 1030) { const nf = this.allocFd(x2); if (f.pipe && cmd === 1030) this.cloexec.add(nf); f.refs++; this.fds.set(nf, f); return B(nf); } // F_DUPFD, F_DUPFD_CLOEXEC
          if (f.pipe) {
            if (cmd === 1) return B(+this.cloexec.has(x0));
            if (cmd === 2) { if (x2 & 1) this.cloexec.add(x0); else this.cloexec.delete(x0); return 0n; }
            if (cmd === 3) return B(+(f === f.pipe.writer) | (f.nonblock ? 2048 : 0));
            if (cmd === 4) { if (x2 & ~2051) return B(E.INVAL); f.nonblock = !!(x2 & 2048); return 0n; }
            if (cmd === 1032) return 65536n;
            return B(E.INVAL);
          }
          if (cmd === 1) return 1n; // F_GETFD: FD_CLOEXEC
          if (cmd === 3) return 2n; // F_GETFL: O_RDWR
          if (cmd === 5) { dv.setInt16(x2, 2, true); return 0n; } // F_GETLK: F_UNLCK
          return 0n;
        }
        case 29: { // ioctl
          if (this.o.tty && x0 >= 0 && x0 <= 2) {
            if (x1 === 0x5401) { u8.fill(0, x2, x2 + 36); return 0n; } // TCGETS: kernel termios is 36 bytes
            if (x1 === 0x5413) { dv.setUint16(x2, this.o.winsize?.rows ?? 24, true); dv.setUint16(x2 + 2, this.o.winsize?.cols ?? 80, true); dv.setUint32(x2 + 4, 0, true); return 0n; } // TIOCGWINSZ
          }
          return B(E.NOTTY);
        }
        case 34: { this.fsx.mkdirSync(this.at(d0, this.cstr(x1)), { mode: x2 & 0o777 }); return 0n; } // mkdirat
        case 35: { // unlinkat; musl's remove() expects EISDIR for a directory without AT_REMOVEDIR
          const p = this.at(d0, this.cstr(x1));
          if (x2 & AT_REMOVEDIR) this.fsx.rmdirSync(p); else { if (this.fsx.lstatSync(p).isDirectory()) return B(E.ISDIR); this.fsx.unlinkSync(p); }
          return 0n;
        }
        case 36: { this.fsx.symlinkSync(this.cstr(x0), this.at(Number(BigInt.asIntN(32, a1)), this.cstr(x2))); return 0n; } // symlinkat
        case 38: case 276: { this.fsx.renameSync(this.at(d0, this.cstr(x1)), this.at(Number(BigInt.asIntN(32, a2)), this.cstr(x3))); return 0n; } // renameat, renameat2
        case 46: { const f = this.fds.get(x0); if (!f || f.kind !== "file") return B(E.BADF); this.fsx.ftruncateSync(f.h, x1); return 0n; } // ftruncate
        case 48: case 439: { this.fsx.accessSync(this.at(d0, this.cstr(x1)), x2 & 7); return 0n; } // faccessat, faccessat2
        case 52: case 53: case 54: case 55: return 0n; // fchmod, fchmodat, fchownat, fchown
        case 56: return B(this.openat(d0, this.cstr(x1), x2, x3));
        case 57: return B(this.close(x0));
        case 59: { // pipe2
          if (x1 & ~(0x80000 | 2048)) return B(E.INVAL);
          if (x0 <= 0 || x0 + 8 > u8.length) return -14n;
          const endpoint = (): Ofd => ({ kind: "pipe", h: -1, pos: null, refs: 1, nonblock: !!(x1 & 2048) });
          const reader = endpoint(), writer = endpoint();
          reader.pipe = writer.pipe = { reader, writer, bytes: new Uint8Array() };
          for (const [i, f] of [reader, writer].entries()) {
            const fd = this.allocFd(0); this.fds.set(fd, f);
            if (x1 & 0x80000) this.cloexec.add(fd);
            dv.setInt32(x0 + 4 * i, fd, true);
          }
          return 0n;
        }
        case 61: { const f = this.fds.get(x0); if (!f) return B(E.BADF); if (f.kind !== "dir") return B(E.NOTDIR); return B(this.getdents(f, x1, x2)); } // getdents64
        case 62: { // lseek
          const f = this.fds.get(x0); if (!f) return B(E.BADF); if (f.pos === null) return B(E.SPIPE);
          const off = Number(BigInt.asIntN(64, a1));
          if (f.kind === "dir") { if (x2 === 0 && off === 0) { f.entries = [".", "..", ...this.fsx.readdirSync(f.path!)]; f.pos = 0; return 0n; } return B(E.INVAL); }
          const np = x2 === 0 ? off : x2 === 1 ? f.pos + off : x2 === 2 ? this.fsx.fstatSync(f.h).size + off : -1;
          if (np < 0) return B(E.INVAL); f.pos = np; return B(np);
        }
        case 63: { const f = this.fds.get(x0); if (!f) return B(E.BADF); return big(this.read(f, x1, x2)); }
        case 64: { const f = this.fds.get(x0); if (!f) return B(E.BADF); return B(this.write(f, x1, x2)); }
        case 65: case 66: { const f = this.fds.get(x0); if (!f) return B(E.BADF); return big(this.iov(f, x1, x2, n === 65)); }
        case 67: { const f = this.fds.get(x0); if (!f) return B(E.BADF); return big(this.read(f, x1, x2, Number(BigInt.asIntN(64, a3)))); } // pread64
        case 68: { const f = this.fds.get(x0); if (!f) return B(E.BADF); return B(this.write(f, x1, x2, Number(BigInt.asIntN(64, a3)))); } // pwrite64
        case 72: { // pselect6: stdin and files always count as readable (a read then blocks or returns), stdout/stderr/files as writable
          const nfds = Math.min(x0, 1024), sets = [x1, x2, x3, Number(BigInt.asUintN(64, a3))];
          let ready = 0;
          for (let k = 0; k < 3; k++) {
            const p = sets[k]; if (!p) continue;
            for (let fd = 0; fd < nfds; fd++) {
              const byte = p + (fd >> 3), bit = 1 << (fd & 7); if (!(u8[byte] & bit)) continue;
              const f = this.fds.get(fd);
              const ok = f?.pipe ? !!(this.pipeEvents(f) & [17, 12, 0][k]) : !!f && k < 2 && (k === 0 ? f.kind === "stdin" || f.kind === "file" : f.kind !== "stdin" && f.kind !== "dir");
              if (ok) ready++; else u8[byte] &= ~bit;
            }
          }
          if (!ready && sets[3] && this.o.sleep) { const ms = Number(dv.getBigInt64(sets[3], true)) * 1000 + Number(dv.getBigInt64(sets[3] + 8, true)) / 1e6; if (ms > 0) this.o.sleep(ms); }
          return B(ready);
        }
        case 73: { // ppoll: report buffered pipe data and peer closure
          let ready = 0;
          for (let i = 0; i < x1; i++) {
            const p = x0 + 8 * i, f = this.fds.get(dv.getInt32(p, true));
            const events = f?.pipe ? this.pipeEvents(f) & (dv.getUint16(p + 4, true) | 24) : 0;
            dv.setInt16(p + 6, events, true);
            if (events) ready++;
          }
          return B(ready);
        }
        case 78: { // readlinkat: real symlinks only
          const t = enc.encode(this.fsx.readlinkSync(this.at(d0, this.cstr(x1)))); const k = Math.min(t.length, x3); u8.set(t.subarray(0, k), x2); return B(k);
        }
        case 79: { // newfstatat
          const p = this.cstr(x1); const flags = x3;
          if (p === "" && flags & AT_EMPTY_PATH) { const f = this.fds.get(x0); if (!f) return B(E.BADF); this.statFd(f, x2); return 0n; }
          const q = this.at(d0, p); this.putStat(x2, flags & AT_SYMLINK_NOFOLLOW ? this.fsx.lstatSync(q) : this.fsx.statSync(q)); return 0n;
        }
        case 80: { const f = this.fds.get(x0); if (!f) return B(E.BADF); this.statFd(f, x1); return 0n; } // fstat
        case 82: case 83: { const f = this.fds.get(x0); if (!f) return B(E.BADF); if (f.kind === "file") this.fsx.fsyncSync(f.h); return 0n; } // fsync, fdatasync
        case 88: { // utimensat
          const p = this.at(d0, this.cstr(x1));
          const ts = (o: number) => Number(dv.getBigInt64(x2 + o, true)) + Number(dv.getBigInt64(x2 + o + 8, true)) / 1e9;
          if (x2) this.fsx.utimesSync(p, ts(0), ts(16)); else { const now = Date.now() / 1000; this.fsx.utimesSync(p, now, now); }
          return 0n;
        }
        case 93: if (this.tid !== 1) throw new ThreadExit(); throw new GuestExit(x0 & 0xff); // exit (a thread, or the process)
        case 94: throw new GuestExit(x0 & 0xff); // exit_group
        case 96: case 178: return B(this.tid); // set_tid_address, gettid
        case 172: return 1n; // getpid
        case 98: { // futex: a wait that would block runs a pending thread instead
          const op = x1 & 0x7f;
          if (this.parked) {
            if (x0 & 3) return B(E.INVAL);
            const mask = op === 9 || op === 10 ? Number(BigInt.asUintN(32, a5)) : -1;
            if (!mask) return B(E.INVAL);
            if (op === 1 || op === 10) return B(this.parked.wake(x0, x2, mask));
            if (op !== 0 && op !== 9) return B(E.NOSYS);
            if (dv.getInt32(x0, true) !== Number(BigInt.asIntN(32, a2))) return -11n;
            return this.parked.wait(x0, !!x3, mask);
          }
          if ((op === 0 || op === 9) && this.nextTid > 2) {
            if (dv.getInt32(x0, true) !== Number(BigInt.asIntN(32, a2))) return B(-11); // EAGAIN
            // Run the most recently created worker first. An earlier consumer
            // may otherwise wait for its producer and then for the parent.
            if (this.pending.length) { this.runThread(this.pending.pop()!); return 0n; }
            if (x3) return B(-110); // ETIMEDOUT
            throw new Fatal(`thread ${this.tid}: futex wait at 0x${x0.toString(16)} with no runnable thread (cooperative threads cannot wait for their creator)`);
          }
          return 0n;
        }
        case 124: { if (this.parked) return this.parked.poll() ?? 0n; const t = this.pending.shift(); if (t) this.runThread(t); return 0n; } // sched_yield
        case 220: return B(this.clone(x0, x1, x2, x3, Number(BigInt.asUintN(64, a4)))); // clone
        case 99: case 134: case 135: case 226: return 0n; // set_robust_list, rt_sigaction, rt_sigprocmask, mprotect
        case 233: { // madvise
          if (x0 & 4095) return B(E.INVAL);
          if (x2 <= 3 || x2 === 8) return 0n; // access hints and lazy MADV_FREE
          if (x2 !== 4) return B(E.INVAL);
          const start = (x0 - MMAP_BASE) / 4096, pages = Math.ceil(x1 / 4096);
          if (start < 0 || start + pages > this.anonymous.length ||
              this.anonymous.subarray(start, start + pages).includes(0)) return B(E.INVAL);
          u8.fill(0, x0, x0 + pages * 4096); return 0n;
        }
        case 101: case 115: { // nanosleep, clock_nanosleep
          const p = n === 101 ? x0 : x2; const ms = Number(dv.getBigInt64(p, true)) * 1000 + Number(dv.getBigInt64(p + 8, true)) / 1e6;
          if (ms > 0 && this.o.sleep) this.o.sleep(ms); return 0n;
        }
        case 113: { const t = this.clockNs(x0); dv.setBigInt64(x1, t / 1000000000n, true); dv.setBigInt64(x1 + 8, t % 1000000000n, true); return 0n; } // clock_gettime
        case 114: { if (x1) { dv.setBigInt64(x1, 0n, true); dv.setBigInt64(x1 + 8, 1n, true); } return 0n; } // clock_getres: 1 ns
        case 123: return B(E.NOSYS); // sched_getaffinity: libc falls back to one CPU
        case 132: { // sigaltstack, per thread. Signal delivery is still unsupported.
          if (x0 < 0 || x0 + 24 > u8.length || x1 + 24 > u8.length) return -14n;
          const old = this.altStack;
          const sp = old ? this.getReg(31) : 0n;
          const onStack = old && !(old.flags & 0x80000000) && sp > old.base && sp <= old.base + old.size;
          if (x0) {
            if (onStack) return B(E.PERM);
            const base = dv.getBigUint64(x0, true), flags = dv.getUint32(x0 + 8, true), size = dv.getBigUint64(x0 + 16, true);
            if ((flags & 0x7fffffff) > 2) return B(E.INVAL);
            if (!(flags & 2) && size < 5120n) return B(E.NOMEM);
            this.altStack = flags & 2 ? undefined : { base, size, flags: flags & 0x80000000 };
          }
          if (x1) {
            dv.setBigUint64(x1, old?.base ?? 0n, true);
            dv.setUint32(x1 + 8, onStack ? 1 : old?.flags ?? 2, true);
            dv.setBigUint64(x1 + 16, old?.size ?? 0n, true);
          }
          return 0n;
        }
        case 129: case 130: case 131: { // kill, tkill, tgkill to ourselves: a fatal signal ends the process like the kernel would
          const sig = Number(n === 131 ? a2 : a1) & 0x7f; if (sig === 0) return 0n;
          throw new GuestExit(128 + sig);
        }
        case 160: { // uname
          const f = (o: number, s: string) => { u8.fill(0, x0 + o, x0 + o + 65); u8.set(enc.encode(s), x0 + o); };
          f(0, "Linux"); f(65, "tiru"); f(130, "6.1.0"); f(195, "#1"); f(260, "aarch64"); f(325, ""); return 0n;
        }
        case 165: { // getrusage: process CPU time as user time
          const ns = this.clockNs(2); u8.fill(0, x1, x1 + 144);
          dv.setBigInt64(x1, ns / 1000000000n, true); dv.setBigInt64(x1 + 8, (ns % 1000000000n) / 1000n, true); return 0n;
        }
        case 169: { const t = BigInt(Date.now()) * 1000n; dv.setBigInt64(x0, t / 1000000n, true); dv.setBigInt64(x0 + 8, t % 1000000n, true); return 0n; } // gettimeofday
        case 174: case 175: case 176: case 177: return 0n; // getuid, geteuid, getgid, getegid
        case 214: { if (x0 >= this.brk0 && x0 <= BRK_LIMIT) { if (x0 > this.brkCur) u8.fill(0, this.brkCur, x0); this.brkCur = x0; } return B(this.brkCur); } // brk
        case 215: { if (x0 < MMAP_BASE) return 0n; const len = Math.ceil(x1 / 4096) * 4096; this.markPages(x0, len, false); if (!this.freeMaps.has(len)) this.freeMaps.set(len, []); this.freeMaps.get(len)!.push(x0); return 0n; } // munmap
        // mremap: libc falls back to mmap + copy. musl's pthread_getattr_np walks down the main stack
        // until the error is no longer ENOMEM, so pages below the stack have to report EFAULT.
        case 216: return B(x0 >= BRK_LIMIT && x0 < STACK_TOP - STACK_SIZE ? E.FAULT : E.NOMEM);
        case 222: return B(this.mmap(x0, x1, x3, Number(BigInt.asIntN(32, a4)), Number(a5)));
        case 261: { if (x0 === 0 && x1 === 3 && x3 !== 0) { dv.setBigUint64(x3, BigInt(STACK_SIZE), true); dv.setBigUint64(x3 + 8, 0xffffffffffffffffn, true); } return 0n; } // prlimit64 (RLIMIT_STACK: 8 MiB)
        case 278: { for (let i = 0; i < x1; i++) u8[x0 + i] = (i * 37 + 11) & 255; return B(x1); } // getrandom: deterministic
        case 293: return B(E.NOSYS); // rseq
        default: this.o.limits?.unsupported(n); return B(E.NOSYS);
      }
    } catch (e) {
      if (e instanceof GuestExit || e instanceof ThreadExit || e instanceof Fatal) throw e;
      return B(errno(e));
    }
  }

  trap = (pc: bigint) => {
    if (pc === -1n) return this.parked?.poll();
    if (pc >> 62n === 1n) { this.o.onCoverage?.(Number(pc & 0xffffffffn)); return; }
    const n = Number(pc); const l = this.loaded.find((l) => n >= l.base && n < l.hi);
    throw new Error(`guest trap at 0x${pc.toString(16)}${l ? ` (${l.path}+0x${(n - l.base).toString(16)})` : ""}`);
  };

  imports(sys: unknown = this.sys): WebAssembly.Imports { return { env: { sys: sys as WebAssembly.ImportValue, trap: this.trap } }; }

  /** copy the ELF image, build the initial stack, set sp and pc. Call after instantiation. */
  boot(inst: WebAssembly.Instance) {
    this.ex = inst.exports as Record<string, any>; this.mem = this.ex.mem; this.refresh();
    const elf = this.o.elf; const edv = new DataView(elf.buffer, elf.byteOffset, elf.byteLength);
    const phoff = Number(edv.getBigUint64(32, true)), phent = edv.getUint16(54, true), phnum = edv.getUint16(56, true);
    let firstLoad: number | null = null;
    for (let i = 0; i < phnum; i++) {
      const o = phoff + i * phent; if (edv.getUint32(o, true) !== 1) continue;
      const off = Number(edv.getBigUint64(o + 8, true)), va = Number(edv.getBigUint64(o + 16, true)), fsz = Number(edv.getBigUint64(o + 32, true));
      if (firstLoad === null) firstLoad = va - off; this.u8.set(elf.subarray(off, off + fsz), va);
    }
    this.brk0 = this.brkCur = Math.ceil(this.o.meta.brk / 4096) * 4096;
    this.startStack(firstLoad! + phoff, phent, phnum, this.o.meta.entry, 0, this.o.meta.entry);
  }
  /** initial stack (argv, envp, auxv) and registers; `pc` is where execution starts (the interpreter, if any) */
  private startStack(phdr: number, phent: number, phnum: number, entry: number, atBase: number, pc: number) {
    let sp = STACK_TOP; this.ensure(STACK_TOP);
    const push = (s: string) => { const b = enc.encode(s + "\0"); sp -= b.length; this.u8.set(b, sp); return sp; };
    const argv = this.o.argv.map(push);
    const envp = (this.o.env ?? ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C"]).map(push);
    const execfn = push(this.o.argv[0] ?? "");
    const plat = push("aarch64");
    sp -= 16; const rnd = sp; for (let i = 0; i < 16; i++) this.u8[rnd + i] = i * 17 + 3;
    // AT_PHDR AT_PHENT AT_PHNUM AT_PAGESZ AT_ENTRY AT_UID AT_EUID AT_GID AT_EGID AT_HWCAP(0) AT_HWCAP2(0) AT_PLATFORM AT_CLKTCK AT_SECURE AT_RANDOM AT_EXECFN
    // AT_BASE (7) only for PIC guests, so static guests see the exact stack layout they always did
    const aux = [[3, phdr], [4, phent], [5, phnum], [6, 4096], ...(this.regs ? [[7, atBase]] : []), [9, entry], [11, 0], [12, 0], [13, 0], [14, 0], [16, 0], [26, 0], [15, plat], [17, 100], [23, 0], [25, rnd], [31, execfn], [0, 0]];
    const words = [argv.length, ...argv, 0, ...envp, 0, ...aux.flat()];
    sp = (sp - words.length * 8) & ~15;
    words.forEach((w, i) => this.dv.setBigUint64(sp + 8 * i, BigInt(w), true));
    this.setReg(31, sp); this.setReg(100, pc);
  }
  setReg(n: number, v: number | bigint) { if (this.regs) this.regs[n].value = BigInt(v); else if (this.o.meta.regmem) this.dv.setBigUint64(0x200 + 8 * n, BigInt(v), true); else this.ex["g" + n].value = BigInt(v); }
  getReg(n: number): bigint { if (this.regs) return BigInt.asUintN(64, this.regs[n].value); return this.o.meta.regmem ? new DataView(this.mem.buffer).getBigUint64(0x200 + 8 * n, true) : BigInt.asUintN(64, this.ex["g" + n].value); }
  /** guest function calls so far (modules built with --count-calls) */
  guestCalls(): number | undefined { const g = this.ex.calls as WebAssembly.Global | undefined; return g ? Number(g.value) : undefined; }

  /** run synchronously to exit; returns the exit code (70 for a trap) */
  run(): number { try { this.ex.run(); return 0; } catch (e) { return this.onThrow(e); } finally { this.closeAll(); } }
  /** A static guest can use JSPI to park the actual Wasm stack at a futex.
   * Only one thread runs at a time. A wake makes another continuation ready,
   * and the switch happens after the current stack has suspended or exited. */
  async runCooperative(mod: WebAssembly.Module): Promise<number> {
    const W = WebAssembly as unknown as {
      Suspending?: new (f: unknown) => unknown;
      promising: (f: unknown) => () => Promise<void>;
    };
    if (!W.Suspending) throw new Error("Cooperative threads require WebAssembly JSPI support.");
    const imports = this.imports(new W.Suspending(this.sys));
    imports.env.trap = new W.Suspending(this.trap) as WebAssembly.ImportValue;
    this.boot(new WebAssembly.Instance(mod, imports));
    const start = W.promising(this.ex.run);
    const ready: (() => void)[] = [];
    const blocked: { addr: number; mask: number; timeout: boolean; resume: (v: bigint) => void }[] = [];
    let ctid = 0;
    try {
      return await new Promise<number>((resolve, reject) => {
        const wake = (addr: number, count: number, mask: number) => {
          let n = 0;
          for (let k = 0; k < blocked.length && n < count;) {
            const b = blocked[k];
            if (b.addr !== addr || !(mask & b.mask)) { k++; continue; }
            blocked.splice(k, 1); ready.push(() => b.resume(0n)); n++;
          }
          return n;
        };
        const next = () => {
          try {
            this.refresh();
            const t = this.pending.pop();
            if (t) {
              this.setRegFile(t.regs); this.tid = t.tid; ctid = t.ctid; this.altStack = undefined;
              begin(); return;
            }
            const resume = ready.shift();
            if (resume) { resume(); return; }
            const k = blocked.findIndex(b => b.timeout);
            if (k >= 0) { blocked.splice(k, 1)[0].resume(-110n); return; }
            reject(new Fatal("All threads are waiting on futexes. No thread can make progress."));
          } catch (e) { reject(e); }
        };
        const begin = () => {
          start().then(() => resolve(0), e => {
            if (!(e instanceof ThreadExit)) { reject(e); return; }
            this.refresh();
            if (ctid) { this.dv.setInt32(ctid, 0, true); wake(ctid, 1, -1); }
            next();
          }).catch(reject);
        };
        const wait = (addr: number, timeout: boolean, mask: number) => new Promise<bigint>(done => {
          const regs = this.regFile(), tid = this.tid, clear = ctid, alt = this.altStack;
          const resume = (v: bigint) => {
            this.setRegFile(regs); this.tid = tid; ctid = clear; this.altStack = alt; done(v);
          };
          if (addr === -1) ready.push(() => resume(0n));
          else blocked.push({ addr, timeout, mask, resume });
          queueMicrotask(next);
        });
        this.parked = { wake, wait, poll: () => this.pending.length || ready.length ? wait(-1, false, -1) : undefined };
        begin();
      });
    } catch (e) { return this.onThrow(e); }
    finally { this.parked = undefined; this.closeAll(); }
  }

  /** run under JSPI (sys may suspend) */
  async runAsync(): Promise<number> {
    const W = WebAssembly as unknown as { promising: (f: unknown) => () => Promise<void> };
    try { await W.promising(this.ex.run)(); return 0; } catch (e) { return this.onThrow(e); } finally { this.closeAll(); }
  }
  private closeAll() { for (const fd of [...this.fds.keys()]) { try { this.close(fd); } catch { /* ignore */ } } }
  failure?: string;
  private onThrow(e: unknown): number {
    if (e instanceof GuestExit) return e.code;
    this.failure = String(e);
    const where = (a: bigint) => { const n = Number(a); const l = this.loaded.find((l) => n >= l.base && n < l.hi); return `0x${a.toString(16)}${l ? ` (${l.path}+0x${(n - l.base).toString(16)})` : ""}`; };
    let msg = `[tiru] ${e}\n  pc=${where(this.getReg(100))} x30=${where(this.getReg(30))} sp=0x${this.getReg(31).toString(16)}\n`;
    if (this.o.regsOnTrap) msg += "  " + Array.from({ length: 31 }, (_, i) => `x${i}=${where(this.getReg(i))}`).join(" ") + "\n";
    const nt = this.o.fntrace ?? 0;
    if (nt) {
      const dv = new DataView(this.mem.buffer); const cur = dv.getUint32(0xff8, true);
      for (let k = nt; k >= 1; k--) { const j = (cur - k) & 0x1fff; msg += `  fn 0x${dv.getBigUint64(0x1000 + 16 * j, true).toString(16)} from 0x${dv.getBigUint64(0x1008 + 16 * j, true).toString(16)}\n`; }
    }
    (this.o.stderr ?? this.o.stdout)(enc.encode(msg)); return 70;
  }
}

/** compile-once helper: instantiate `mod` with a fresh host and run the guest to exit */
export function runGuest(mod: WebAssembly.Module, o: HostOptions): { code: number; host: LinuxHost } {
  const host = new LinuxHost(o);
  if (o.meta.pic) host.bootDynamic({ mod, meta: o.meta });
  else host.boot(new WebAssembly.Instance(mod, host.imports()));
  return { code: host.run(), host };
}
