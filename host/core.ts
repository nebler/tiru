// Linux system-call host for tiru-translated static arm64 programs.
//
// Platform-neutral: no Node or DOM APIs. The same file runs in Node (host/node.ts), on a browser main thread
// (optionally with JSPI, so a blocking read(0) can suspend) and in a Web Worker (web/). File system calls go
// through an `FsLike` object with the shape of node:fs's synchronous API; Node passes node:fs itself, the browser
// passes the in-memory file system from host/memfs.ts.
//
// This is the union of the round 6 hosts (sqlite, jq, QuickJS, browser): about 60 system calls.

export interface Meta { entry: number; brk: number; regmem?: boolean }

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
}

export class GuestExit { code: number; constructor(code: number) { this.code = code; } }

const E = { PERM: -1, NOENT: -2, BADF: -9, NOMEM: -12, ACCES: -13, EXIST: -17, NOTDIR: -20, ISDIR: -21, INVAL: -22, NOTTY: -25, SPIPE: -29, RANGE: -34, NOSYS: -38, NOTEMPTY: -39, LOOP: -40 };
const ERRNO: Record<string, number> = { EPERM: E.PERM, ENOENT: E.NOENT, EBADF: E.BADF, EACCES: E.ACCES, EEXIST: E.EXIST, ENOTDIR: E.NOTDIR, EISDIR: E.ISDIR, EINVAL: E.INVAL, ENOTEMPTY: E.NOTEMPTY, ELOOP: E.LOOP };
const errno = (e: unknown, dflt = E.INVAL) => { const c = (e as { code?: string })?.code; return c && ERRNO[c] !== undefined ? ERRNO[c] : dflt; };
const BRK_LIMIT = 0x0d000000, STACK_TOP = 0x0f000000, MMAP_BASE = 0x10000000, MMAP_LIMIT = 0xf0000000;
const AT_FDCWD = -100, AT_SYMLINK_NOFOLLOW = 0x100, AT_REMOVEDIR = 0x200, AT_EMPTY_PATH = 0x1000;
const O_DIRECTORY = 0o200000, O_TMPFILE = 0o20200000;
const S_IFCHR = 0o020000, S_IFIFO = 0o010000, S_IFDIR = 0o040000;
const enc = new TextEncoder(), dec = new TextDecoder();

/** an open file description; several fds share one after dup */
interface Ofd { kind: "stdin" | "stdout" | "stderr" | "file" | "dir"; h: number; pos: number | null; path?: string; entries?: string[]; refs: number }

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
  brk0 = 0; brkCur = 0; mmapTop = MMAP_BASE;
  freeMaps = new Map<number, number[]>();
  syscalls = 0;
  sysCount = new Map<number, number>();
  tmpSeq = 0;
  o: HostOptions;
  cwd: string;
  private stdinBuf: Uint8Array = new Uint8Array(0);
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
    const cur = this.mem.buffer.byteLength / 65536; const need = Math.ceil(end / 65536) - cur;
    if (need > 0) { this.mem.grow(Math.min(Math.max(need, 4096), 65536 - cur)); this.refresh(); }
  }
  private cstr(p: number) { let e = p; while (this.u8[e]) e++; return dec.decode(this.u8.subarray(p, e)); }
  private allocFd(min = 3) { let fd = min; while (this.fds.has(fd)) fd++; return fd; }
  /** resolve a path argument relative to a directory fd */
  private at(dirfd: number, p: string) {
    if (p.startsWith("/")) return p;
    if (dirfd === AT_FDCWD) return joinPath(this.cwd, p);
    const d = this.fds.get(dirfd); return joinPath(d?.path ?? this.cwd, p);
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
    if (f.kind === "stdin") this.putStat(p, { mode: (this.o.tty ? S_IFCHR | 0o620 : S_IFIFO | 0o600) });
    else if (f.kind === "stdout" || f.kind === "stderr") this.putStat(p, { mode: S_IFCHR | 0o620 });
    else if (f.kind === "dir") this.putStat(p, this.fsx.statSync(f.path!));
    else this.putStat(p, this.fsx.fstatSync(f.h));
  }
  private write(f: Ofd, p: number, len: number, at: number | null = null): number {
    if (f.kind === "stdout" || f.kind === "stderr") { const b = this.u8.slice(p, p + len); if (f.kind === "stderr") (this.o.stderr ?? this.o.stdout)(b); else this.o.stdout(b); return len; }
    if (f.kind === "dir") return E.ISDIR;
    if (f.kind === "stdin") return E.BADF;
    const r = this.fsx.writeSync(f.h, this.u8, p, len, at ?? f.pos); if (at === null && f.pos !== null) f.pos += r; return r;
  }
  /** returns a number, or a Promise when stdin is an asynchronous reader */
  private read(f: Ofd, p: number, len: number, at: number | null = null): number | Promise<number> {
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
        if (isRead && f.kind === "stdin" && tot > 0) break;
      }
      return tot;
    };
    return step(0);
  }
  private close(fd: number) {
    const f = this.fds.get(fd); if (!f) return E.BADF;
    this.fds.delete(fd);
    if (--f.refs === 0 && f.kind === "file") this.fsx.closeSync(f.h);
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

  /** the `env.sys` import. Returns bigint, or Promise<bigint> only for stdin reads from an asynchronous reader (JSPI). */
  sys = (nr: bigint, a0: bigint, a1: bigint, a2: bigint, a3: bigint, a4: bigint, a5: bigint): bigint | Promise<bigint> => {
    const r = this.sys0(nr, a0, a1, a2, a3, a4, a5);
    if (this.o.strace) { const show = (v: bigint | Promise<bigint>) => this.o.strace!(`sys ${nr}(${[a0, a1, a2, a3].map((x) => x.toString(16)).join(", ")}) = ${v}`); if (r instanceof Promise) r.then(show); else show(r); }
    return r;
  };
  private sys0(nr: bigint, a0: bigint, a1: bigint, a2: bigint, a3: bigint, a4: bigint, a5: bigint): bigint | Promise<bigint> {
    this.syscalls++;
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
          f.refs++; this.fds.set(nf, f); return B(nf);
        }
        case 25: { // fcntl: record locks are always granted (one process)
          const cmd = x1; const f = this.fds.get(x0); if (!f) return B(E.BADF);
          if (cmd === 0 || cmd === 1030) { const nf = this.allocFd(x2); f.refs++; this.fds.set(nf, f); return B(nf); } // F_DUPFD, F_DUPFD_CLOEXEC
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
              const ok = !!f && k < 2 && (k === 0 ? f.kind === "stdin" || f.kind === "file" : f.kind !== "stdin" && f.kind !== "dir");
              if (ok) ready++; else u8[byte] &= ~bit;
            }
          }
          if (!ready && sets[3] && this.o.sleep) { const ms = Number(dv.getBigInt64(sets[3], true)) * 1000 + Number(dv.getBigInt64(sets[3] + 8, true)) / 1e6; if (ms > 0) this.o.sleep(ms); }
          return B(ready);
        }
        case 73: { for (let i = 0; i < x1; i++) dv.setInt16(x0 + 8 * i + 6, 0, true); return 0n; } // ppoll: nothing pending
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
        case 93: case 94: throw new GuestExit(x0 & 0xff); // exit, exit_group
        case 96: case 172: case 178: return 1n; // set_tid_address, getpid, gettid
        case 98: case 99: case 124: case 134: case 135: case 226: case 233: return 0n; // futex, set_robust_list, sched_yield, rt_sigaction, rt_sigprocmask, mprotect, madvise
        case 101: case 115: { // nanosleep, clock_nanosleep
          const p = n === 101 ? x0 : x2; const ms = Number(dv.getBigInt64(p, true)) * 1000 + Number(dv.getBigInt64(p + 8, true)) / 1e6;
          if (ms > 0 && this.o.sleep) this.o.sleep(ms); return 0n;
        }
        case 113: { const t = this.clockNs(x0); dv.setBigInt64(x1, t / 1000000000n, true); dv.setBigInt64(x1 + 8, t % 1000000000n, true); return 0n; } // clock_gettime
        case 114: { if (x1) { dv.setBigInt64(x1, 0n, true); dv.setBigInt64(x1 + 8, 1n, true); } return 0n; } // clock_getres: 1 ns
        case 123: return B(E.NOSYS); // sched_getaffinity: libc falls back to one CPU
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
        case 215: { const len = Math.ceil(x1 / 4096) * 4096; if (!this.freeMaps.has(len)) this.freeMaps.set(len, []); this.freeMaps.get(len)!.push(x0); return 0n; } // munmap
        case 216: return B(E.NOMEM); // mremap: libc falls back to mmap + copy
        case 222: { // mmap: anonymous, or a private copy of a file
          const len = Math.ceil(x1 / 4096) * 4096; const fd = Number(BigInt.asIntN(32, a4)); let addr: number; const fl = this.freeMaps.get(len);
          if (fl && fl.length) { addr = fl.pop()!; this.u8.fill(0, addr, addr + len); }
          else { addr = this.mmapTop; if (addr + len > MMAP_LIMIT) return B(E.NOMEM); this.mmapTop += len; this.ensure(this.mmapTop); }
          if (fd >= 0) { const f = this.fds.get(fd); if (!f || f.kind !== "file") return B(E.BADF); this.fsx.readSync(f.h, this.u8, addr, x1, Number(a5)); }
          return B(addr);
        }
        case 261: { if (x0 === 0 && x1 === 3 && x3 !== 0) { dv.setBigUint64(x3, 8n << 20n, true); dv.setBigUint64(x3 + 8, 0xffffffffffffffffn, true); } return 0n; } // prlimit64 (RLIMIT_STACK: 8 MiB)
        case 278: { for (let i = 0; i < x1; i++) u8[x0 + i] = (i * 37 + 11) & 255; return B(x1); } // getrandom: deterministic
        case 293: return B(E.NOSYS); // rseq
        default: return B(E.NOSYS);
      }
    } catch (e) {
      if (e instanceof GuestExit) throw e;
      return B(errno(e));
    }
  }

  trap = (pc: bigint) => {
    if (pc >> 62n === 1n) { this.o.onCoverage?.(Number(pc & 0xffffffffn)); return; }
    throw new Error(`guest trap at 0x${pc.toString(16)}`);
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
    let sp = STACK_TOP;
    const push = (s: string) => { const b = enc.encode(s + "\0"); sp -= b.length; this.u8.set(b, sp); return sp; };
    const argv = this.o.argv.map(push);
    const envp = (this.o.env ?? ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C"]).map(push);
    const execfn = push(this.o.argv[0] ?? "");
    const plat = push("aarch64");
    sp -= 16; const rnd = sp; for (let i = 0; i < 16; i++) this.u8[rnd + i] = i * 17 + 3;
    // AT_PHDR AT_PHENT AT_PHNUM AT_PAGESZ AT_ENTRY AT_UID AT_EUID AT_GID AT_EGID AT_HWCAP(0) AT_HWCAP2(0) AT_PLATFORM AT_CLKTCK AT_SECURE AT_RANDOM AT_EXECFN
    const aux = [[3, firstLoad! + phoff], [4, phent], [5, phnum], [6, 4096], [9, this.o.meta.entry], [11, 0], [12, 0], [13, 0], [14, 0], [16, 0], [26, 0], [15, plat], [17, 100], [23, 0], [25, rnd], [31, execfn], [0, 0]];
    const words = [argv.length, ...argv, 0, ...envp, 0, ...aux.flat()];
    sp = (sp - words.length * 8) & ~15;
    words.forEach((w, i) => this.dv.setBigUint64(sp + 8 * i, BigInt(w), true));
    this.setReg(31, sp); this.setReg(100, this.o.meta.entry);
  }
  setReg(n: number, v: number | bigint) { if (this.o.meta.regmem) this.dv.setBigUint64(0x200 + 8 * n, BigInt(v), true); else this.ex["g" + n].value = BigInt(v); }
  getReg(n: number): bigint { return this.o.meta.regmem ? new DataView(this.mem.buffer).getBigUint64(0x200 + 8 * n, true) : BigInt.asUintN(64, this.ex["g" + n].value); }
  /** guest function calls so far (modules built with --count-calls) */
  guestCalls(): number | undefined { const g = this.ex.calls as WebAssembly.Global | undefined; return g ? Number(g.value) : undefined; }

  /** run synchronously to exit; returns the exit code (70 for a trap) */
  run(): number { try { this.ex.run(); return 0; } catch (e) { return this.onThrow(e); } finally { this.closeAll(); } }
  /** run under JSPI (sys may suspend) */
  async runAsync(): Promise<number> {
    const W = WebAssembly as unknown as { promising: (f: unknown) => () => Promise<void> };
    try { await W.promising(this.ex.run)(); return 0; } catch (e) { return this.onThrow(e); } finally { this.closeAll(); }
  }
  private closeAll() { for (const fd of [...this.fds.keys()]) { try { this.close(fd); } catch { /* ignore */ } } }
  private onThrow(e: unknown): number {
    if (e instanceof GuestExit) return e.code;
    let msg = `[tiru] ${e}\n  pc=0x${this.getReg(100).toString(16)} x30=0x${this.getReg(30).toString(16)} sp=0x${this.getReg(31).toString(16)}\n`;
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
  const inst = new WebAssembly.Instance(mod, host.imports());
  host.boot(inst);
  return { code: host.run(), host };
}
