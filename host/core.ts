// Linux system-call host for tiru-translated static arm64 programs.
//
// Platform-neutral: no Node or DOM APIs. The same file runs in Node (host/node.ts), on a browser main thread
// (optionally with JSPI, so a blocking read(0) can suspend) and in a Web Worker (web/). File system calls go
// through an `FsLike` object with the shape of node:fs's synchronous API; Node passes node:fs itself, the browser
// passes the in-memory file system from host/memfs.ts.
//
// This is the union of the round 6 hosts (sqlite, jq, QuickJS, browser): about 60 system calls.
import {
  AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW,
  CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_PROCESS_CPUTIME_ID, CLOCK_REALTIME, CLOCK_REALTIME_ALARM,
  CLOCK_REALTIME_COARSE, CLOCK_THREAD_CPUTIME_ID,
  DEFAULT_IGNORE_SIGNALS, E, EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE,
  EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLL_EVENT_SIZE,
  EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP,
  F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_GETLK, F_GETPIPE_SZ,
  F_SETFD, F_SETFL, F_SETLK, F_SETLKW, F_UNLCK, FD_CLOEXEC,
  FUTEX_CLOCK_REALTIME, FUTEX_CMD_MASK, FUTEX_CMP_REQUEUE, FUTEX_REQUEUE, FUTEX_WAIT, FUTEX_WAIT_BITSET,
  FUTEX_WAKE, FUTEX_WAKE_BITSET,
  GRND_INSECURE, GRND_NONBLOCK, GRND_RANDOM,
  GuestFault, IOV_MAX, MADV_DONTNEED, MADV_FREE, MADV_WILLNEED,
  MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MAP_TYPE,
  NSIG, O_ACCMODE, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_NONBLOCK,
  O_PATH, O_RDONLY, O_RDWR, O_TMPFILE, O_TRUNC, O_WRONLY,
  POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT,
  PROT_EXEC, PROT_READ, PROT_WRITE,
  RENAME_EXCHANGE, RENAME_NOREPLACE,
  S_IFCHR, S_IFIFO, SIG_BLOCK, SIG_DFL, SIG_IGN, SIG_SETMASK, SIG_UNBLOCK, SIGKILL, SIGSTOP,
  SLEEPABLE_CLOCKS, TIMER_ABSTIME, UTIME_NOW, UTIME_OMIT, VALID_CLOCKS,
  checkGuestRange, errno, i32, i64, modeToDirentType, readCString, readGuestBytes, readTimespec, u32, u64,
} from "./abi.ts";
import { CODE_BASE, CODE_LIMIT, CodeArena, MAX_TABLE_SLOTS, MMAP_BASE, MMAP_LIMIT, MmapAllocator, alignDown, alignUp } from "./arena.ts";
import { buildLazyStubModule, makeTableClearer, scanDynamicElf, type CrtNoopCheck } from "./lazy.ts";

export interface Meta {
  entry: number; brk: number; regmem?: boolean; cooperative?: boolean;
  /** translated in PIC mode (shared object, PIE or dynamically linked executable): imports memory, table, registers */
  pic?: boolean; tbase?: number; text_lo?: number; text_hi?: number; interp?: boolean;
}

/** a translated ELF file: its compiled module and tiru's JSON output */
export interface GuestModule { mod: WebAssembly.Module; meta: Meta }

/** an ELF file placed in guest memory with its module instantiated */
export interface LoadedElf { path: string; base: number; lo: number; hi: number; inst: WebAssembly.Instance }

/** a shared library reserved in CodeArena whose Wasm compilation/instantiation is deferred until first call */
interface PendingLazyElf {
  path: string;
  elf: Uint8Array | null;
  base: number;
  lo: number;
  hi: number;
  slotLo: number;
  slotHi: number;
  crtNoops: Map<number, CrtNoopCheck>;
  materialized: boolean;
}

export interface LazyStats {
  mapped: number;
  materialized: number;
  deferred: number;
  crtNoopsSkipped: number;
  materializedLibs: string[];
  deferredLibs: string[];
}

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
  lutimesSync?(path: string, atime: number, mtime: number): void;
  futimesSync?(fd: number, atime: number, mtime: number): void;
  /** take file times from the host's virtual clock while it runs (undefined: back to the platform clock) */
  useClock?(nowMs: (() => number) | undefined): void;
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
  /** resolved executable path reported by readlink("/proc/self/exe"); defaults to argv[0] resolved against initial cwd */
  exePath?: string;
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
  /**
   * Run on a virtual clock that starts at this time (ns since the epoch), so that every time the guest can read is the
   * same on each run and platform: all clocks, gettimeofday, CPU time (unless `cpuNs` is given) and the times of files
   * in an `fs` with `useClock` (MemFs; files created before the host take the time of MemFs's own `nowMs`).
   * Sleeps and timeouts advance it and do not block. Combine with `deterministicRng` for a fully repeatable run.
   */
  clockStartNs?: bigint;
  /**
   * How far each clock read by the guest advances the virtual clock (default 1 ms; 0n: only waiting advances it, which
   * includes a cooperative thread that yields, by 1 ms, while another is in a timed wait).
   */
  clockStepNs?: bigint;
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
   * Confine all guest path operations inside this root directory (resolving `..` and symlinks within the root).
   * Ignored when `unrestricted` is true.
   */
  root?: string;
  /** Explicitly opt out of `--root` path confinement (use mount-prefix overlay only). */
  unrestricted?: boolean;
  /**
   * Optional additional host directories accessible under their own absolute prefix even when `root` is set
   * (e.g., a host working directory passed by `runNode` for Alpine workloads). Symlinks inside each directory
   * cannot escape that directory.
   */
  allowedDirs?: string[];
  /** Opt in to deterministic pseudo-random bytes for `getrandom` and `AT_RANDOM` (default: platform CSPRNG). */
  deterministicRng?: boolean;
  /**
   * PIC guests: the translated module of an ELF file the process maps (its interpreter, and every library the
   * guest's own dynamic linker mmaps). `fsPath` is the file as `fs` names it. Required when meta.pic is set.
   */
  loadModule?: (elf: Uint8Array, fsPath: string) => GuestModule;
  /** optional callback invoked each time a PIC ELF/shared library is instantiated */
  onLoadLib?: (lib: LoadedElf) => void;
  /**
   * Defer compilation & instantiation of mmap'd shared libraries until their first non-noop call
   * (default: true for PIC guests). Set false to eagerly compile & instantiate every library on mmap.
   */
  lazy?: boolean;
}

export class GuestExit { code: number; constructor(code: number) { this.code = code; } }
/** SYS_exit from a thread other than the first: unwinds that thread's nested run */
class ThreadExit {}
/** a host error that must end the guest rather than become an errno */
class Fatal extends Error {}
/** a thread created by clone, not yet run: its register file, CLONE_CHILD_CLEARTID address, and signal mask */
interface Thread { tid: number; regs: (number | bigint)[]; ctid: number; sigMask: bigint }

/** kernel_sigaction stored per signal (32-byte arm64 ABI) */
interface SigAction { handler: bigint; flags: bigint; restorer: bigint; mask: bigint }

const BRK_LIMIT = 0x0d000000, STACK_TOP = 0x0f000000, STACK_SIZE = 8 << 20;
// PIC guests: ELF files are placed in a code arena (one indirect-call table slot per 4 bytes from CODE_BASE, which
// must equal tiru's TBASE); the heap (brk) starts above it
const DYN_BRK = 0x04000000;
const ELFCLASS64 = 2, ELFDATA2LSB = 1, ET_EXEC = 2, ET_DYN = 3, EM_AARCH64 = 183;
// register-file global types, as tiru's regtype(): x0-x30/sp i64, NZCV i32, vector low halves f64, high halves i64; pc, tpidr, fpcr, fpsr i64
const NGLOBAL = 104;
const regType = (g: number): "i64" | "i32" | "f64" => (g < 32 ? "i64" : g < 36 ? "i32" : g < 68 ? "f64" : "i64");
interface ElfInfo { etype: number; entry: number; phoff: number; phent: number; phnum: number; loads: { off: number; va: number; fsz: number; msz: number; exec: boolean }[]; interp?: string; phdrVa: number }
/** program headers of an ELF64 file */
export function elfInfo(elf: Uint8Array): ElfInfo {
  const dv = new DataView(elf.buffer, elf.byteOffset, elf.byteLength);
  const etype = dv.getUint16(16, true), entry = Number(dv.getBigUint64(24, true)), phoff = Number(dv.getBigUint64(32, true));
  const phent = dv.getUint16(54, true), phnum = dv.getUint16(56, true);
  const loads: ElfInfo["loads"] = []; let interp: string | undefined; let phdrVa = -1;
  for (let i = 0; i < phnum; i++) {
    const o = phoff + i * phent, ty = dv.getUint32(o, true);
    const off = Number(dv.getBigUint64(o + 8, true)), va = Number(dv.getBigUint64(o + 16, true)), fsz = Number(dv.getBigUint64(o + 32, true)), msz = Number(dv.getBigUint64(o + 40, true));
    if (ty === 1) loads.push({ off, va, fsz, msz, exec: (dv.getUint32(o + 4, true) & 1) !== 0 });
    if (ty === 3) interp = dec.decode(elf.subarray(off, off + fsz)).replace(/\0.*$/s, "");
    if (ty === 6) phdrVa = va;
  }
  if (phdrVa < 0) { const l = loads.find((l) => phoff >= l.off && phoff < l.off + l.fsz); phdrVa = l ? l.va + phoff - l.off : 0; }
  return { etype, entry, phoff, phent, phnum, loads, interp, phdrVa };
}
const enc = new TextEncoder(), dec = new TextDecoder();

/** an open file description; several fds share one after dup */
interface Pipe { bytes: Uint8Array; reader: Ofd; writer: Ofd; rev: number }
interface EventFd { count: bigint; semaphore: boolean; rev: number }
interface EpollEntry { fd: number; ofd: Ofd; events: number; data: bigint; oneshotDisabled: boolean; lastReady: number; lastRev: number }
interface Ofd {
  pipe?: Pipe;
  eventfd?: EventFd;
  epoll?: EpollEntry[];
  epollCursor?: number;
  nonblock?: boolean;
  statusFlags: number;
  kind: "stdin" | "stdout" | "stderr" | "file" | "dir" | "pipe" | "path" | "eventfd" | "epoll";
  h: number;
  pos: number | null;
  path?: string;
  /** guest-visible normalized path (used for dirfd resolution and fchdir) */
  guestPath?: string;
  /** opened with O_PATH | O_NOFOLLOW: a final symlink is the object itself */
  nofollow?: boolean;
  /** inode observed when a directory descriptor was opened (guards against path-swap attacks) */
  dirIno?: number | bigint;
  entries?: string[];
  dirCursor?: number;
  refs: number;
}

const MAX_EVENTFD_VAL = 0xfffffffffffffffen;
/** longest delay setTimeout accepts */
const MAX_TIMER_MS = 2 ** 31 - 1;
/** how long cooperative threads run before the event loop gets a turn, while one of them waits for stdin */
const IO_SLICE_MS = 16;

export function normalizePosix(p: string): string {
  const abs = p.startsWith("/");
  const out: string[] = [];
  for (const s of p.split("/")) {
    if (s === "" || s === ".") continue;
    if (s === "..") {
      if (out.length && out[out.length - 1] !== "..") out.pop();
      else if (!abs) out.push("..");
    } else {
      out.push(s);
    }
  }
  return abs ? "/" + out.join("/") : out.length ? out.join("/") : ".";
}

/**
 * Resolve a raw guest path component-by-component strictly inside `rootDir` without collapsing `..`
 * before symlink expansion (so `/lk/../who` with `/lk -> /x/y` resolves to `/x/who`, matching Linux).
 * Symlinks are expanded relative to `rootDir` (absolute targets reset to `rootDir` and `..` clamps at `/`),
 * preventing any host filesystem escape.
 */
export function resolveConfinedPath(
  fsx: Pick<FsLike, "lstatSync" | "readlinkSync">,
  rootDir: string,
  rawPath: string,
  followLast = true,
): { hostPath: string; guestPath: string } {
  const cleanRoot = rootDir.replace(/\/+$/, "") || "/";
  const joinRoot = (parts: string[]) => (parts.length ? (cleanRoot === "/" ? "/" : cleanRoot + "/") + parts.join("/") : cleanRoot);
  let resolved: string[] = [];
  const trailingSlash = rawPath.length > 1 && rawPath.endsWith("/");
  const queue = rawPath.split("/").filter(Boolean);
  let hops = 0;
  while (queue.length > 0) {
    const comp = queue.shift()!;
    if (comp === ".") continue;
    if (comp === "..") { resolved.pop(); continue; }
    const isLast = queue.length === 0;
    const cand = joinRoot([...resolved, comp]);
    if (!isLast || followLast || trailingSlash) {
      let st: StatLike | null = null;
      try { st = fsx.lstatSync(cand); } catch { /* absent */ }
      if (st?.isSymbolicLink()) {
        if (++hops > 40) throw Object.assign(new Error(`ELOOP: ${rawPath}`), { code: "ELOOP" });
        const target = fsx.readlinkSync(cand);
        if (target.startsWith("/")) {
          resolved = [];
          queue.unshift(...target.split("/").filter(Boolean));
        } else {
          queue.unshift(...target.split("/").filter(Boolean));
        }
        continue;
      }
      if (!isLast && st && !st.isDirectory()) {
        throw Object.assign(new Error(`ENOTDIR: ${rawPath}`), { code: "ENOTDIR" });
      }
    }
    resolved.push(comp);
  }
  return { hostPath: joinRoot(resolved), guestPath: "/" + resolved.join("/") };
}

export function joinPath(base: string, p: string): string {
  if (p.startsWith("/")) return normalizePosix(p);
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
  codeArena = new CodeArena(CODE_BASE, CODE_LIMIT);
  mmapAlloc = new MmapAllocator(MMAP_BASE, MMAP_LIMIT);
  /** PIC mode: shared table, register globals and the ELF files placed so far */
  tbl?: WebAssembly.Table; regs?: WebAssembly.Global[]; loaded: LoadedElf[] = [];
  private sysImport?: WebAssembly.ImportValue;
  private lazyLibs: PendingLazyElf[] = [];
  /**
   * Spans that hold a library's first, read-only mapping. Those in the code arena are translated once a code segment is
   * mapped over them. `pages` has what the guest has not unmapped yet; without any, the span is given back.
   */
  private reserved: { addr: number; len: number; base: number; path: string; inArena: boolean; pages: MmapAllocator }[] = [];
  private clearTable?: (start: number, len: number) => void;
  private crtNoopsSkipped = 0;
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
  private sigActions = new Map<number, SigAction>();
  private sigMask = 0n;
  private sigPending = 0n;
  private parked?: {
    /**
     * Let another thread run; undefined if none can. A caller that cannot go on by itself before `until` (see timerMs)
     * passes that. Threads whose timed wait ends earlier then count too, and undefined means that no thread will run.
     */
    poll: (until?: number) => Promise<bigint> | undefined;
    wait: (addr: number, timeoutMs: number | undefined, mask: number) => Promise<bigint>;
    wake: (addr: number, count: number, mask: number) => number;
    /** suspend this thread until a platform promise settles; the others run meanwhile */
    io: <T>(p: Promise<T>) => Promise<T>;
    /** whether a thread is suspended in `io` */
    inIo: () => boolean;
  };
  /** settles when the last asynchronous stdin read does (cooperative threads take turns) */
  private stdinTurn?: Promise<unknown>;
  private pending: Thread[] = []; private tid = 1; private nextTid = 2; private mainExitCode = 0;
  private mainCtid = 0;
  private drainDepth = 0;
  private rngSeq = 0;
  /** current time of the virtual clock, if `clockStartNs` asked for one */
  private virtualNs?: bigint;
  private readonly confinedRoot?: string;
  private readonly allowedDirs: string[];
  private readonly exePath: string;
  constructor(o: HostOptions) {
    this.o = o;
    this.confinedRoot = o.root && !o.unrestricted ? normalizePosix(o.root).replace(/\/+$/, "") || "/" : undefined;
    // Never grant host "/" as an allowed directory (fixes C1).
    this.allowedDirs = (o.allowedDirs ?? [])
      .map((d) => normalizePosix(d).replace(/\/+$/, ""))
      .filter((d) => d.length > 1 && d.startsWith("/"));
    this.cwd = o.cwd ?? (this.confinedRoot ? "/" : ".");
    const rawExe = o.exePath ?? o.argv?.[0] ?? "";
    this.exePath = rawExe
      ? rawExe.startsWith("/")
        ? normalizePosix(rawExe)
        : normalizePosix(joinPath(this.cwd.startsWith("/") ? this.cwd : "/", rawExe))
      : "";
    if (o.clockStartNs !== undefined) {
      if ((o.clockStepNs ?? 0n) < 0n) throw new RangeError("clockStepNs must not be negative");
      this.virtualNs = o.clockStartNs;
      o.fs?.useClock?.(() => this.wallMs());
    }
    this.fds.set(0, { kind: "stdin", h: -1, pos: null, refs: 1, statusFlags: O_RDONLY });
    this.fds.set(1, { kind: "stdout", h: -1, pos: null, refs: 1, statusFlags: O_WRONLY });
    this.fds.set(2, { kind: "stderr", h: -1, pos: null, refs: 1, statusFlags: O_WRONLY });
    const si = o.stdin;
    if (si && "bytes" in si) this.stdinBuf = si.bytes;
    // Host-provided stdin file path is opened directly (like shell redirection before execve).
    if (si && "path" in si) {
      const hostPath = si.path.startsWith("/") ? si.path : joinPath(this.cwd, si.path);
      this.fds.set(0, { kind: "file", h: this.fsx.openSync(hostPath, this.fsx.constants.O_RDONLY), pos: 0, path: hostPath, refs: 1, statusFlags: O_RDONLY });
    }
  }
  private get fsx(): FsLike { if (!this.o.fs) throw Object.assign(new Error("no file system"), { code: "ENOENT" }); return this.o.fs; }

  private refresh() { this.u8 = new Uint8Array(this.mem.buffer); this.dv = new DataView(this.mem.buffer); }
  private ensure(end: number) {
    if (end > 0x1_0000_0000) throw new Fatal("Guest memory exceeded 4 GiB");
    if (this.o.limits && end > this.o.limits.memory) throw new Fatal("Guest memory limit reached");
    const cur = this.mem.buffer.byteLength / 65536; const need = Math.ceil(end / 65536) - cur;
    if (need > 0) {
      const growBy = Math.min(Math.max(need, 4096), 65536 - cur);
      try { this.mem.grow(growBy); }
      catch (e) {
        if (growBy > need) this.mem.grow(need);
        else throw e;
      }
      this.refresh();
    }
  }
  private cstr(p: number | bigint): string {
    const s = readCString(this.u8, p);
    if (typeof s === "number") throw new GuestFault(s);
    return s;
  }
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
  /**
   * Resolve a raw path inside an explicitly allowed workspace directory `dir`.
   * If `..` or an absolute symlink escapes `dir`, fall back to `confinedRoot` so the host outside
   * `{confinedRoot, allowedDirs}` is never reachable.
   */
  private walkAllowedDir(dir: string, rawSub: string, followLast: boolean): { hostPath: string; guestPath: string } {
    const joinDir = (parts: string[]) => (parts.length ? dir + "/" + parts.join("/") : dir);
    let resolved: string[] = [];
    const trailingSlash = rawSub.length > 1 && rawSub.endsWith("/");
    const queue = rawSub.split("/").filter(Boolean);
    let hops = 0;
    while (queue.length > 0) {
      const comp = queue.shift()!;
      if (comp === ".") continue;
      if (comp === "..") {
        if (resolved.length === 0) {
          // Escaped above `dir`: continue resolution inside confinedRoot from dirname(dir).
          const parent = dir.slice(0, dir.lastIndexOf("/")) || "/";
          const rest = [parent, ...queue].join("/");
          return resolveConfinedPath(this.fsx, this.confinedRoot!, rest, followLast);
        }
        resolved.pop();
        continue;
      }
      const isLast = queue.length === 0;
      const cand = joinDir([...resolved, comp]);
      if (!isLast || followLast || trailingSlash) {
        let st: StatLike | null = null;
        try { st = this.fsx.lstatSync(cand); } catch { /* absent */ }
        if (st?.isSymbolicLink()) {
          if (++hops > 40) throw Object.assign(new Error(`ELOOP: ${rawSub}`), { code: "ELOOP" });
          const target = this.fsx.readlinkSync(cand);
          if (target.startsWith("/")) {
            const normTarget = normalizePosix(target);
            if (normTarget === dir || normTarget.startsWith(dir + "/")) {
              resolved = [];
              const sub = normTarget.slice(dir.length);
              queue.unshift(...sub.split("/").filter(Boolean));
            } else {
              const rest = queue.length ? target + "/" + queue.join("/") : target;
              return resolveConfinedPath(this.fsx, this.confinedRoot!, rest, followLast);
            }
          } else {
            queue.unshift(...target.split("/").filter(Boolean));
          }
          continue;
        }
        if (!isLast && st && !st.isDirectory()) {
          throw Object.assign(new Error(`ENOTDIR: ${rawSub}`), { code: "ENOTDIR" });
        }
      }
      resolved.push(comp);
    }
    const subGuest = resolved.length ? "/" + resolved.join("/") : "";
    return { hostPath: joinDir(resolved), guestPath: dir + subGuest };
  }

  /** resolve an already-prefixed raw guest path under `--root` confinement (preserving `..` after symlinks) */
  private resolveConfinedRaw(rawPath: string, followLast: boolean): { hostPath: string; guestPath: string } {
    const abs = rawPath.startsWith("/") ? rawPath : "/" + rawPath;
    // Check if the path begins inside one of the explicitly allowed workspace directories (longest match first).
    let bestDir = "";
    for (const dir of this.allowedDirs) {
      if ((abs === dir || abs.startsWith(dir + "/")) && dir.length > bestDir.length) bestDir = dir;
    }
    if (bestDir) {
      return this.walkAllowedDir(bestDir, abs.slice(bestDir.length), followLast);
    }
    return resolveConfinedPath(this.fsx, this.confinedRoot!, abs, followLast);
  }

  /** resolve a path argument relative to a directory fd, enforcing `--root` confinement when configured */
  private resolveAt(dirfd: number, p: string, followLast = true): { hostPath: string; guestPath: string } {
    let rawJoined: string;
    if (p.startsWith("/")) {
      rawJoined = p;
    } else if (dirfd === AT_FDCWD) {
      const base = this.cwd === "/" ? "" : this.cwd.replace(/\/+$/, "");
      rawJoined = p === "" ? this.cwd : (base === "" ? "/" + p : base + "/" + p);
    } else {
      const d = this.fds.get(dirfd);
      if (!d) throw Object.assign(new Error(`EBADF: ${dirfd}`), { code: "EBADF" });
      if (d.kind !== "dir" && d.kind !== "path") throw Object.assign(new Error(`ENOTDIR: ${dirfd}`), { code: "ENOTDIR" });
      const base = d.guestPath ?? (this.confinedRoot ? "/" : d.path ?? this.cwd);
      const cleanBase = base === "/" ? "" : base.replace(/\/+$/, "");
      rawJoined = p === "" ? base : (cleanBase === "" ? "/" + p : cleanBase + "/" + p);
    }
    if (this.confinedRoot) {
      return this.resolveConfinedRaw(rawJoined, followLast);
    }
    if (rawJoined.startsWith("/")) {
      const norm = normalizePosix(rawJoined);
      return { hostPath: this.mounted(norm), guestPath: norm };
    }
    const norm = normalizePosix(rawJoined);
    return { hostPath: norm, guestPath: norm };
  }
  /** resolve a path argument relative to a directory fd */
  private at(dirfd: number, p: string, followLast = true): string {
    return this.resolveAt(dirfd, p, followLast).hostPath;
  }
  /** Re-resolve an open directory/path descriptor safely through confinement (never trusting stale host paths). */
  private resolveOfdHostPath(f: Ofd, followLast: boolean): string {
    if (this.confinedRoot && f.guestPath !== undefined) {
      return this.resolveConfinedRaw(f.guestPath, followLast).hostPath;
    }
    return f.path!;
  }
  /** apply the mount table to an absolute guest path (normalizing `..` BEFORE prefix lookup) */
  mounted(p: string): string {
    if (this.confinedRoot) {
      return this.resolveConfinedRaw(p, true).hostPath;
    }
    const norm = normalizePosix(p);
    const m = this.o.mounts; if (!m) return norm;
    let best = "";
    for (const k of Object.keys(m)) {
      const kn = normalizePosix(k);
      if ((norm === kn || norm.startsWith(kn === "/" ? "/" : kn + "/")) && kn.length > best.length) best = k;
    }
    if (!best) return norm;
    const kn = normalizePosix(best);
    return m[best] + norm.slice(kn === "/" ? 0 : kn.length);
  }
  private fillRandom(dst: Uint8Array) {
    if (this.o.deterministicRng) {
      for (let i = 0; i < dst.length; i++) dst[i] = (this.rngSeq++ * 37 + 11) & 255;
      return;
    }
    const c = globalThis.crypto;
    if (!c || typeof c.getRandomValues !== "function") {
      throw new Fatal("Platform CSPRNG (globalThis.crypto.getRandomValues) is unavailable");
    }
    for (let off = 0; off < dst.length; off += 65536) {
      c.getRandomValues(dst.subarray(off, Math.min(off + 65536, dst.length)));
    }
  }
  private putStat(ptr: number | bigint, st: Partial<StatLike> & { mode: number }) {
    const p = checkGuestRange(this.u8, ptr, 128);
    if (p < 0) throw new GuestFault(p);
    const { u8, dv } = this; u8.fill(0, p, p + 128);
    const size = st.size ?? 0;
    dv.setBigUint64(p, BigInt(st.dev ?? 1), true); dv.setBigUint64(p + 8, BigInt(st.ino ?? 1), true);
    dv.setUint32(p + 16, st.mode, true); dv.setUint32(p + 20, st.nlink ?? 1, true);
    dv.setUint32(p + 24, st.uid ?? 0, true); dv.setUint32(p + 28, st.gid ?? 0, true);
    dv.setBigInt64(p + 48, BigInt(size), true); dv.setInt32(p + 56, 4096, true); dv.setBigInt64(p + 64, BigInt(Math.ceil(size / 512)), true);
    const ts = (off: number, ms = 0) => { dv.setBigInt64(p + off, BigInt(Math.floor(ms / 1000)), true); dv.setBigInt64(p + off + 8, BigInt(Math.round((((ms % 1000) + 1000) % 1000) * 1e6)), true); };
    ts(72, st.atimeMs); ts(88, st.mtimeMs); ts(104, st.ctimeMs);
  }
  private statFd(f: Ofd, ptr: number | bigint) {
    if (f.pipe) this.putStat(ptr, { mode: S_IFIFO | 0o600 });
    else if (f.kind === "eventfd" || f.kind === "epoll") this.putStat(ptr, { mode: 0o600 });
    else if (f.kind === "stdin") this.putStat(ptr, { mode: (this.o.tty ? S_IFCHR | 0o620 : S_IFIFO | 0o600) });
    else if (f.kind === "stdout" || f.kind === "stderr") this.putStat(ptr, { mode: S_IFCHR | 0o620 });
    else if (f.kind === "dir") {
      if (f.h >= 0) this.putStat(ptr, this.fsx.fstatSync(f.h));
      else this.putStat(ptr, this.fsx.statSync(this.resolveOfdHostPath(f, true)));
    }
    else if (f.kind === "path") this.putStat(ptr, this.statPathFd(f));
    else this.putStat(ptr, this.fsx.fstatSync(f.h));
  }
  /** stat the object an O_PATH descriptor refers to */
  private statPathFd(f: Ofd): StatLike {
    const p = this.resolveOfdHostPath(f, !f.nofollow);
    return f.nofollow ? this.fsx.lstatSync(p) : this.fsx.statSync(p);
  }
  private write(f: Ofd, ptr: number | bigint, len: number | bigint, at: number | null = null): number | Promise<number> {
    if (f.kind === "path" || f.kind === "stdin" || f.kind === "epoll") return E.BADF;
    if (at !== null) {
      if (at < 0) return E.INVAL;
      if (f.pipe || f.eventfd || f.kind === "stdout" || f.kind === "stderr") return E.SPIPE;
    }
    if (f.pipe) return this.pipeIO(f, ptr, Number(len), at, true);
    if (f.eventfd) return this.eventfdIO(f, ptr, Number(len), true);
    if (f.kind === "dir") return E.BADF;
    if (f.kind === "stdout" || f.kind === "stderr") {
      const b = readGuestBytes(this.u8, ptr, len);
      if (typeof b === "number") return b;
      if (this.o.limits && (this.o.limits.output -= b.length) < 0) throw new Fatal("Terminal output exceeded 64 KiB");
      if (f.kind === "stderr") (this.o.stderr ?? this.o.stdout)(b); else this.o.stdout(b);
      return b.length;
    }
    if ((f.statusFlags & O_ACCMODE) === O_RDONLY) return E.BADF;
    const p = checkGuestRange(this.u8, ptr, len);
    if (p < 0) return p;
    const nLen = Number(len);
    if (nLen === 0) return 0;
    if (at === null && (f.statusFlags & O_APPEND)) {
      // Write explicitly at current EOF so fcntl(F_SETFL, O_APPEND) works identically on nodeFs and MemFs (C5).
      const end = this.fsx.fstatSync(f.h).size;
      const r = this.fsx.writeSync(f.h, this.u8, p, nLen, end);
      f.pos = end + r;
      return r;
    }
    const r = this.fsx.writeSync(f.h, this.u8, p, nLen, at ?? f.pos);
    if (at === null && f.pos !== null) f.pos += r;
    return r;
  }
  /** returns a number, or a Promise when stdin is an asynchronous reader */
  private read(f: Ofd, ptr: number | bigint, len: number | bigint, at: number | null = null): number | Promise<number> {
    if (f.kind === "path" || f.kind === "epoll") return E.BADF;
    if (at !== null) {
      if (at < 0) return E.INVAL;
      if (f.pipe || f.eventfd || f.kind === "stdin" || f.kind === "stdout" || f.kind === "stderr") return E.SPIPE;
    }
    if (f.pipe) return this.pipeIO(f, ptr, Number(len), at, false);
    if (f.eventfd) return this.eventfdIO(f, ptr, Number(len), false);
    if (f.kind === "dir") return E.ISDIR;
    if (f.kind === "stdout" || f.kind === "stderr") return E.BADF;
    if (f.kind === "file" && (f.statusFlags & O_ACCMODE) === O_WRONLY) return E.BADF;
    const p = checkGuestRange(this.u8, ptr, len);
    if (p < 0) return p;
    const nLen = Number(len);
    if (nLen === 0) return 0;
    if (f.kind === "stdin") {
      const si = this.o.stdin;
      if (si && "read" in si) {
        const r = this.stdinTurn ? this.stdinTurn.then(() => si.read(nLen)) : si.read(nLen);
        const put = (b: Uint8Array) => {
          const n = Math.min(b.length, nLen);
          const cur = this.mem ? new Uint8Array(this.mem.buffer) : this.u8;
          cur.set(b.subarray(0, n), p);
          return n;
        };
        if (!(r instanceof Promise)) return put(r);
        if (!this.parked) return r.then(put);
        const turn = r.catch(() => {}).then(() => { if (this.stdinTurn === turn) this.stdinTurn = undefined; });
        this.stdinTurn = turn;
        return this.parked.io(r).then(put);
      }
      const n = Math.min(nLen, this.stdinBuf.length); this.u8.set(this.stdinBuf.subarray(0, n), p); this.stdinBuf = this.stdinBuf.subarray(n); return n;
    }
    const r = this.fsx.readSync(f.h, this.u8, p, nLen, at ?? f.pos); if (at === null && f.pos !== null) f.pos += r; return r;
  }
  private iov(f: Ofd, ptr: number | bigint, cnt: number, isRead: boolean): number | Promise<number> {
    if (cnt < 0 || cnt > IOV_MAX) return E.INVAL;
    if (cnt === 0) return 0;
    const p = checkGuestRange(this.u8, ptr, cnt * 16);
    if (p < 0) return p;
    const vecs: { base: bigint; len: bigint }[] = [];
    for (let i = 0; i < cnt; i++) {
      const base = this.dv.getBigUint64(p + 16 * i, true);
      const len = this.dv.getBigUint64(p + 16 * i + 8, true);
      vecs.push({ base, len });
    }
    let tot = 0;
    const step = (i: number): number | Promise<number> => {
      for (; i < vecs.length; i++) {
        const { base, len: lenBig } = vecs[i];
        if (lenBig === 0n) continue;
        const len = Number(lenBig);
        const r = isRead ? this.read(f, base, lenBig) : this.write(f, base, lenBig);
        if (r instanceof Promise) {
          const j = i;
          return r.then((n) => {
            if (n < 0) return tot || n;
            tot += n;
            if (n < len || (isRead && f.kind === "stdin" && tot > 0)) return tot;
            return step(j + 1);
          });
        }
        if (r < 0) return tot || r;
        tot += r;
        if (r < len) break;
        // musl's stdin readv puts the caller's buffer first and its own second: do not wait for the second once data arrived
        if (isRead && tot > 0) {
          if (f.kind === "stdin" && ((this.o.stdin && "read" in this.o.stdin) || this.stdinBuf.length === 0)) break;
          if (f.pipe && !f.pipe.bytes.length) break;
        }
      }
      return tot;
    };
    return step(0);
  }
  // Pipes are bounded and share endpoints across dup. A blocking operation
  // can run a pending thread, but cannot suspend the current Wasm activation.
  private pipeEvents(f: Ofd) {
    const { reader, writer, bytes } = f.pipe!;
    if (f === reader) return (bytes.length ? POLLIN : 0) | (writer.refs ? 0 : POLLHUP | EPOLLRDHUP);
    return (bytes.length <= 65536 - 4096 ? POLLOUT : 0) | (reader.refs ? 0 : POLLERR);
  }
  private fdRev(f: Ofd): number {
    if (f.pipe) return f.pipe.rev;
    if (f.eventfd) return f.eventfd.rev;
    return 0;
  }
  private fdReadyEvents(f: Ofd, depth = 0): number {
    if (f.pipe) return this.pipeEvents(f);
    if (f.eventfd) {
      const c = f.eventfd.count;
      return (c > 0n ? EPOLLIN : 0) | (c < MAX_EVENTFD_VAL ? EPOLLOUT : 0);
    }
    if (f.kind === "file") return EPOLLIN | EPOLLOUT;
    if (f.kind === "stdin") return (this.stdinBuf.length > 0 || (this.o.stdin && "read" in this.o.stdin) ? EPOLLIN : EPOLLHUP);
    if (f.kind === "stdout" || f.kind === "stderr") return EPOLLOUT;
    if (f.epoll && depth < 4) {
      for (const entry of f.epoll) {
        if (entry.oneshotDisabled) continue;
        const ev = this.fdReadyEvents(entry.ofd, depth + 1) & (entry.events | EPOLLERR | EPOLLHUP);
        if (ev) return EPOLLIN;
      }
      return 0;
    }
    return 0;
  }
  private eventfdIO(f: Ofd, ptr: number | bigint, len: number, write: boolean): number | Promise<number> {
    const efd = f.eventfd!;
    if (len < 8) return E.INVAL;
    const p = checkGuestRange(this.u8, ptr, 8);
    if (p < 0) return p;
    for (;;) {
      if (write) {
        const val = this.dv.getBigUint64(p, true);
        if (val === 0xffffffffffffffffn) return E.INVAL;
        if (efd.count + val <= MAX_EVENTFD_VAL) {
          efd.count += val;
          efd.rev++;
          return 8;
        }
      } else {
        if (efd.count > 0n) {
          const out = efd.semaphore ? 1n : efd.count;
          efd.count -= out;
          efd.rev++;
          this.dv.setBigUint64(p, out, true);
          return 8;
        }
      }
      if (f.nonblock) return E.AGAIN;
      if (this.parked) {
        const y = this.parked.poll(Infinity);
        if (!y) throw new Fatal("An eventfd operation is waiting for another thread, but no thread can run.");
        return y.then(() => this.eventfdIO(f, ptr, len, write));
      }
      const t = this.pending.shift();
      if (!t) throw new Fatal("An eventfd operation is waiting for another thread, but no thread can run.");
      this.runThread(t);
    }
  }
  private pipeIO(f: Ofd, ptr: number | bigint, len: number, at: number | null, write: boolean): number | Promise<number> {
    const pipe = f.pipe!;
    if (at !== null) return E.SPIPE;
    if (f !== (write ? pipe.writer : pipe.reader)) return E.BADF;
    if (!len) return 0;
    for (;;) {
      const b = pipe.bytes;
      if (write) {
        if (!pipe.reader.refs) return E.PIPE;
        const n = Math.min(len, 65536 - b.length);
        if (n && (n === len || len > 4096)) {
          const p = checkGuestRange(this.u8, ptr, n);
          if (p < 0) return p;
          if (this.o.limits && this.pipeBytes + n > (32 << 20)) return E.NOMEM;
          const next = new Uint8Array(b.length + n);
          next.set(b); next.set(this.u8.subarray(p, p + n), b.length); pipe.bytes = next; this.pipeBytes += n; pipe.rev++;
          return n;
        }
      } else {
        const n = Math.min(len, b.length);
        if (n) {
          const p = checkGuestRange(this.u8, ptr, n);
          if (p < 0) return p;
          this.u8.set(b.subarray(0, n), p); pipe.bytes = b.slice(n); this.pipeBytes -= n; pipe.rev++; return n;
        }
        if (!pipe.writer.refs) return 0;
      }
      if (f.nonblock) return E.AGAIN;
      if (this.parked) {
        const y = this.parked.poll(Infinity);
        if (!y) throw new Fatal("A pipe operation is waiting for another thread, but no thread can run.");
        return y.then(() => this.pipeIO(f, ptr, len, at, write));
      }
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
      if ((f.kind === "file" || f.kind === "dir") && f.h >= 0) this.fsx.closeSync(f.h);
      if (f.pipe) {
        f.pipe.rev++;
        if (f.pipe.reader === f) { this.pipeBytes -= f.pipe.bytes.length; f.pipe.bytes = new Uint8Array(); }
      }
      // Remove closed open file descriptions from any epoll interest lists.
      for (const other of this.fds.values()) {
        if (!other.epoll) continue;
        other.epoll = other.epoll.filter((entry) => entry.ofd !== f);
      }
    }
    return 0;
  }
  private openat(dirfd: number, pathArg: string, fl: number, mode: number): number {
    if (pathArg === "") return E.NOENT;
    const fs = this.fsx, C = fs.constants;
    const creatExcl = (fl & O_CREAT) !== 0 && (fl & O_EXCL) !== 0;
    const followLast = (fl & O_NOFOLLOW) === 0 && !creatExcl;
    const res = this.resolveAt(dirfd, pathArg, followLast);
    const p = res.hostPath;
    const acc = fl & O_ACCMODE;
    const statusFlags = acc | (fl & (O_APPEND | O_NONBLOCK | O_DIRECTORY | O_PATH));
    if (fl & O_PATH) {
      const st = (fl & O_NOFOLLOW) ? fs.lstatSync(p) : fs.statSync(p);
      if ((fl & O_DIRECTORY) && !st.isDirectory()) return E.NOTDIR;
      const fd = this.allocFd();
      this.fds.set(fd, { kind: "path", h: -1, pos: null, path: p, guestPath: res.guestPath, nofollow: !!(fl & O_NOFOLLOW), refs: 1, statusFlags });
      if (fl & O_CLOEXEC) this.cloexec.add(fd);
      return fd;
    }
    // Enforce O_NOFOLLOW before ANY open branch (including O_TMPFILE) so symlinks are never followed (C4).
    if (fl & O_NOFOLLOW) {
      let lst: StatLike | null = null;
      try { lst = fs.lstatSync(p); } catch { /* new file or missing */ }
      if (lst?.isSymbolicLink()) return E.LOOP;
    }
    if (creatExcl) {
      // O_CREAT | O_EXCL must return EEXIST on a dangling final symlink too.
      let lst: StatLike | null = null;
      try { lst = fs.lstatSync(p); } catch { /* absent */ }
      if (lst) return E.EXIST;
    }
    if ((fl & O_TMPFILE) === O_TMPFILE) { // anonymous file in that directory: create, then unlink
      if (acc === O_RDONLY) return E.INVAL;
      const dst = fs.statSync(p);
      if (!dst.isDirectory()) return E.NOTDIR;
      const tmp = joinPath(p, `.tiru-tmp-${this.tmpSeq++}-${Math.floor(Math.random() * 1e9)}`);
      const hostAcc = acc === O_WRONLY ? C.O_WRONLY : C.O_RDWR;
      const h = fs.openSync(tmp, hostAcc | C.O_CREAT | C.O_EXCL, mode & 0o777);
      try { fs.unlinkSync(tmp); } catch (e) { try { fs.closeSync(h); } catch { /* ignore */ } throw e; }
      const fd = this.allocFd();
      this.fds.set(fd, { kind: "file", h, pos: 0, refs: 1, statusFlags: statusFlags & ~O_DIRECTORY, nonblock: !!(fl & O_NONBLOCK) });
      if (fl & O_CLOEXEC) this.cloexec.add(fd);
      return fd;
    }
    let st: StatLike | null = null; try { st = fs.statSync(p); } catch { /* new file */ }
    if (st?.isDirectory()) {
      if (acc !== O_RDONLY || (fl & (O_CREAT | O_TRUNC))) return E.ISDIR;
      const entries = [".", "..", ...fs.readdirSync(p)];
      // Keep a real directory handle when supported so fstat/futimes follow the inode, not a stale path (C3).
      let dirH = -1;
      try { dirH = fs.openSync(p, C.O_RDONLY); } catch { /* custom FsLike without dir openSync */ }
      const fd = this.allocFd();
      this.fds.set(fd, {
        kind: "dir", h: dirH, pos: 0, path: p, guestPath: res.guestPath, dirIno: st.ino,
        entries, dirCursor: 0, refs: 1,
        statusFlags: O_RDONLY | (fl & (O_NONBLOCK | O_DIRECTORY)), nonblock: !!(fl & O_NONBLOCK),
      });
      if (fl & O_CLOEXEC) this.cloexec.add(fd);
      return fd;
    }
    if (fl & O_DIRECTORY) return st ? E.NOTDIR : E.NOENT;
    // Do not pass host O_APPEND; LinuxHost manages append position explicitly so F_SETFL toggling works on nodeFs (C5).
    const flags = (acc === O_RDONLY ? C.O_RDONLY : acc === O_WRONLY ? C.O_WRONLY : C.O_RDWR)
      | (fl & O_CREAT ? C.O_CREAT : 0) | (fl & O_EXCL ? C.O_EXCL : 0)
      | (fl & O_TRUNC ? C.O_TRUNC : 0);
    const h = fs.openSync(p, flags, mode & 0o777);
    const fd = this.allocFd();
    this.fds.set(fd, { kind: "file", h, pos: 0, path: p, guestPath: res.guestPath, refs: 1, statusFlags, nonblock: !!(fl & O_NONBLOCK) });
    if (fl & O_CLOEXEC) this.cloexec.add(fd);
    return fd;
  }
  /**
   * Check whether a 64-byte header is an arm64 little-endian ELF64 shared object (ET_DYN).
   */
  private isArm64SharedElf(head: Uint8Array): boolean {
    if (head.length < 64) return false;
    if (head[0] !== 0x7f || head[1] !== 0x45 || head[2] !== 0x4c || head[3] !== 0x46) return false;
    if (head[4] !== ELFCLASS64 || head[5] !== ELFDATA2LSB) return false;
    const hdv = new DataView(head.buffer, head.byteOffset, head.byteLength);
    return hdv.getUint16(16, true) === ET_DYN && hdv.getUint16(18, true) === EM_AARCH64;
  }
  /** the whole file behind `f`, if it is an arm64 ELF64 shared object */
  private readSharedElf(f: Ofd): Uint8Array | null {
    const head = new Uint8Array(64);
    if (this.fsx.readSync(f.h, head, 0, 64, 0) !== 64 || !this.isArm64SharedElf(head)) return null;
    const buf = new Uint8Array(this.fsx.fstatSync(f.h).size);
    return this.fsx.readSync(f.h, buf, 0, buf.length, 0) === buf.length ? buf : null;
  }
  /**
   * Whether a read-only mapping of `len` bytes from offset 0 looks like a dynamic linker reserving the address range
   * of a library whose first segment has no code (LLD's default --rosegment layout): it covers exactly the file's
   * PT_LOAD span. Returns the lowest page of that span, or null. Reading a library as data normally maps its file size.
   */
  private reservationVa(f: Ofd, len: number): number | null {
    const head = new Uint8Array(4096);
    const n = this.fsx.readSync(f.h, head, 0, head.length, 0);
    if (!this.isArm64SharedElf(head.subarray(0, n))) return null;
    let info: ElfInfo;
    try { info = elfInfo(head.subarray(0, n)); } catch { return null; } // program headers beyond the first page
    if (!info.loads.some((l) => l.exec)) return null;
    const lo = Math.min(...info.loads.map((l) => l.va)) & ~4095;
    return alignUp(Math.max(...info.loads.map((l) => l.va + l.msz)), 4096) - lo === len ? lo : null;
  }
  /** translate a library placed at `base`, now or on its first call */
  private addLibrary(elf: Uint8Array, path: string, base: number) {
    if (this.o.lazy !== false) this.registerLazy(elf, path, base);
    else this.instantiate(elf, path, base);
  }
  /**
   * mmap: anonymous memory or a private copy of a file. MAP_FIXED places it at addr. Anonymous mappings ignore `fd`.
   *
   * In PIC mode a dynamic linker loading an arm64 ELF64 ET_DYN file gets an address in CodeArena. It first maps the
   * whole span with the protection of the first segment, then the other segments over it with MAP_FIXED. If the first
   * segment has PROT_EXEC the library is translated right away. If not (LLD), the span is only reserved, and translated
   * when a segment with code is mapped over it, so mapping a library to read it never translates it.
   */
  private mmap(addr0: number, size: number, prot: number, flags: number, fd: number, off: number): number {
    if (size <= 0) return E.INVAL;
    const mapType = flags & MAP_TYPE;
    if (mapType !== MAP_PRIVATE && mapType !== MAP_SHARED) return E.INVAL;
    const len = alignUp(size, 4096);
    const isAnon = (flags & MAP_ANONYMOUS) !== 0;
    const isFixed = (flags & MAP_FIXED) !== 0;
    if (isFixed) {
      if ((addr0 & 4095) !== 0) return E.INVAL;
      if (addr0 < 0 || addr0 + len > 0x1_0000_0000) return E.NOMEM;
    }
    let f: Ofd | undefined;
    if (!isAnon) {
      if (off < 0 || (off & 4095) !== 0) return E.INVAL;
      f = this.fds.get(fd);
      if (!f || f.kind !== "file") return E.BADF;
      if ((f.statusFlags & O_ACCMODE) === O_WRONLY) return E.ACCES;
    }
    const isLibrary = f && this.regs && off === 0 && !isFixed;
    const elf = isLibrary && (prot & PROT_EXEC) !== 0 ? this.readSharedElf(f!) : null;
    if (elf) {
      const info = elfInfo(elf);
      if (!info.loads.length) return E.INVAL;
      const minVa = Math.min(...info.loads.map((l) => l.va)) & ~4095;
      const maxVa = Math.max(...info.loads.map((l) => l.va + l.msz));
      const spanLen = Math.max(len, maxVa - minVa);
      const addr = this.codeArena.alloc(spanLen, f!.path ?? "");
      if (addr === null) return E.NOMEM;
      try {
        try { this.ensure(addr + len); }
        catch (e) { if (e instanceof Fatal) throw e; this.codeArena.release(addr); this.codeTop = this.codeArena.top(); return E.NOMEM; }
        this.u8.fill(0, addr, addr + len);
        this.fsx.readSync(f!.h, this.u8, addr, size, off);
        this.addLibrary(elf, f!.path ?? "", addr - minVa);
        this.codeTop = this.codeArena.top();
        return addr;
      } catch (e) {
        this.codeArena.release(addr);
        this.codeTop = this.codeArena.top();
        throw e;
      }
    }
    const reserveVa = isLibrary && (prot & PROT_EXEC) === 0 && mapType === MAP_PRIVATE ? this.reservationVa(f!, len) : null;
    const reserve = (addr: number, inArena: boolean) => {
      const pages = new MmapAllocator(addr, addr + len);
      pages.mapFixed(addr, len, false, prot);
      this.reserved.push({ addr, len, base: addr - reserveVa!, path: f!.path ?? "", inArena, pages });
    };
    // A full arena is no reason to refuse reading the file: it then goes to the ordinary mmap area, like other files.
    const arenaAddr = reserveVa !== null ? this.codeArena.alloc(len, f!.path ?? "") : null;
    if (arenaAddr !== null) {
      try { this.ensure(arenaAddr + len); }
      catch (e) { this.codeArena.release(arenaAddr); if (e instanceof Fatal) throw e; return E.NOMEM; }
      this.u8.fill(0, arenaAddr, arenaAddr + len);
      this.fsx.readSync(f!.h, this.u8, arenaAddr, size, off);
      reserve(arenaAddr, true);
      this.codeTop = this.codeArena.top();
      return arenaAddr;
    }
    if (f && isFixed && (prot & PROT_EXEC) !== 0) {
      const k = this.reserved.findIndex((r) => addr0 >= r.addr && addr0 + len <= r.addr + r.len);
      const r = this.reserved[k], lib = r && this.readSharedElf(f);
      // the same segment of the same file as the dynamic linker would map here
      if (lib && f.path === r.path && elfInfo(lib).loads.some((l) => l.exec && r.base + alignDown(l.va, 4096) === addr0 && alignDown(l.off, 4096) === off)) {
        if (!r.inArena) return E.NOMEM; // code outside the arena cannot be called: fail dlopen, not the first call
        this.reserved.splice(k, 1);
        this.addLibrary(lib, r.path, r.base);
      }
    }
    if (isFixed) for (const r of this.reserved) r.pages.mapFixed(addr0, len, false, prot);
    const isPrivAnon = isAnon && mapType === MAP_PRIVATE;
    let addr: number;
    if (isFixed) {
      addr = addr0;
      try { this.ensure(addr + len); }
      catch (e) { if (e instanceof Fatal) throw e; return E.NOMEM; }
      this.u8.fill(0, addr, addr + len);
      this.mmapAlloc.mapFixed(addr, len, isPrivAnon, prot);
    } else {
      const a = this.mmapAlloc.alloc(len, isPrivAnon, prot);
      if (a === null) return E.NOMEM;
      addr = a;
      try {
        this.ensure(addr + len);
      } catch (e) {
        this.mmapAlloc.unmap(addr, len);
        if (e instanceof Fatal) throw e;
        return E.NOMEM;
      }
      this.u8.fill(0, addr, addr + len);
    }
    if (reserveVa !== null) reserve(addr, false);
    this.mmapTop = this.mmapAlloc.highestEnd();
    if (f) this.fsx.readSync(f.h, this.u8, addr, size, off);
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
    if (flags & 0x100000) { const p = checkGuestRange(this.u8, ptid, 4); if (p < 0) return p; this.dv.setInt32(p, tid, true); } // CLONE_PARENT_SETTID
    if (flags & 0x1000000) { const p = checkGuestRange(this.u8, ctid, 4); if (p < 0) return p; this.dv.setInt32(p, tid, true); } // CLONE_CHILD_SETTID
    this.pending.push({ tid, regs, ctid: flags & 0x200000 ? ctid : 0, sigMask: this.sigMask }); // CLONE_CHILD_CLEARTID
    return tid;
  }
  /** run a pending thread to its SYS_exit, nested inside the current system call */
  private runThread(t: Thread) {
    const saved = this.regFile(), savedTid = this.tid, savedAlt = this.altStack;
    const savedMask = this.sigMask, savedPending = this.sigPending;
    this.altStack = undefined;
    this.sigMask = t.sigMask;
    this.sigPending = 0n;
    this.setRegFile(t.regs); this.tid = t.tid;
    try { this.ex.run(); } catch (e) {
      if (e instanceof GuestExit || e instanceof Fatal) throw e;
      // a crash in the thread ends the process; the system call that ran the thread must not turn it into an errno
      if (!(e instanceof ThreadExit)) throw new Fatal(`thread ${t.tid} at 0x${this.getReg(100).toString(16)}: ${e}`);
    } finally {
      this.setRegFile(saved); this.tid = savedTid; this.altStack = savedAlt;
      this.sigMask = savedMask; this.sigPending = savedPending; this.refresh();
    }
    if (t.ctid) this.dv.setInt32(t.ctid, 0, true);
  }

  /** drain all pending cooperative threads iteratively (used on tid-1 SYS_exit) */
  private drainPending() {
    if (this.drainDepth > 0) return;
    this.drainDepth++;
    try {
      while (this.pending.length) {
        this.runThread(this.pending.shift()!);
      }
    } finally {
      this.drainDepth--;
    }
  }
  /** Grow the shared indirect-call table geometrically to avoid repeated reallocations per library. */
  private ensureTable(need: number, path: string) {
    if (need > MAX_TABLE_SLOTS) {
      throw new Fatal(`${path}: indirect-call table needs ${need} slots (limit ${MAX_TABLE_SLOTS})`);
    }
    if (this.tbl!.length < need) {
      const target = Math.min(MAX_TABLE_SLOTS, Math.max(need, this.tbl!.length * 2, 1 << 18));
      this.tbl!.grow(target - this.tbl!.length);
    }
  }

  /**
   * Register an mmap'd shared library for lazy compilation & instantiation:
   * installs minimal Wasm trampoline stubs for its external entry points in `this.tbl` without
   * calling `loadModule` (or compiling/instantiating the library's Wasm) until first real call.
   */
  private registerLazy(elf: Uint8Array, path: string, base: number) {
    const scan = scanDynamicElf(elf);
    const slots: number[] = [];
    const crtNoops = new Map<number, CrtNoopCheck>();
    let minSlot = Infinity, maxSlot = 0;
    for (let i = 0; i < scan.entries.length; i++) {
      const va = scan.entries[i];
      const slot = (base + va - CODE_BASE) / 4;
      if (slot < 0 || !Number.isInteger(slot)) continue;
      slots.push(slot);
      if (slot < minSlot) minSlot = slot;
      if (slot > maxSlot) maxSlot = slot;
      const chk = scan.crtNoops.get(va);
      if (chk) crtNoops.set(slot, chk);
    }
    if (!slots.length) {
      // No dynamic entry points to stub (e.g. minimal ELF without PT_DYNAMIC): instantiate eagerly.
      this.instantiate(elf, path, base);
      return;
    }
    const pending: PendingLazyElf = {
      path,
      elf,
      base,
      lo: base,
      hi: base + scan.maxExecVa,
      slotLo: minSlot,
      slotHi: maxSlot + 1,
      crtNoops,
      materialized: false,
    };
    this.lazyLibs.push(pending);
    this.ensureTable(maxSlot + 1, path);
    const stubWasm = buildLazyStubModule(slots);
    const stubMod = new WebAssembly.Module(stubWasm);
    new WebAssembly.Instance(stubMod, {
      env: {
        lazy: (slot: number) => this.onLazyCall(slot),
        tbl: this.tbl!,
      },
    });
  }

  /** Invoked by a lazy-stub function on first call into an unmaterialized shared library. */
  private onLazyCall(slot: number): number {
    let pending: PendingLazyElf | undefined;
    for (let i = 0; i < this.lazyLibs.length; i++) {
      const l = this.lazyLibs[i];
      if (!l.materialized && slot >= l.slotLo && slot < l.slotHi) { pending = l; break; }
    }
    if (!pending) return 1;
    const chk = pending.crtNoops.get(slot);
    if (chk) {
      this.refresh();
      if (chk.kind === "always") {
        this.crtNoopsSkipped++;
        this.setReg(100, this.getReg(30));
        return 0;
      }
      if (chk.kind === "ifGotZero" && this.dv.getBigUint64(pending.base + chk.gotVa, true) === 0n) {
        this.crtNoopsSkipped++;
        this.setReg(100, this.getReg(30));
        return 0;
      }
      if (
        chk.kind === "finiIfUnmaterialized" &&
        (chk.deregGotVa === undefined || this.dv.getBigUint64(pending.base + chk.deregGotVa, true) === 0n)
      ) {
        this.crtNoopsSkipped++;
        this.setReg(100, this.getReg(30));
        return 0;
      }
    }
    pending.materialized = true;
    const elfBytes = pending.elf!;
    pending.elf = null; // release ELF buffer once materialized
    if (pending.slotHi > pending.slotLo) {
      if (!this.clearTable) this.clearTable = makeTableClearer(this.tbl!);
      this.clearTable(pending.slotLo, pending.slotHi - pending.slotLo);
    }
    this.instantiate(elfBytes, pending.path, pending.base);
    return 1;
  }

  /** Statistics for lazy shared-library loading on this host instance. */
  lazyStats(): LazyStats {
    const materializedLibs = this.lazyLibs.filter((l) => l.materialized).map((l) => l.path);
    const deferredLibs = this.lazyLibs.filter((l) => !l.materialized).map((l) => l.path);
    return {
      mapped: this.lazyLibs.length,
      materialized: materializedLibs.length,
      deferred: deferredLibs.length,
      crtNoopsSkipped: this.crtNoopsSkipped,
      materializedLibs,
      deferredLibs,
    };
  }

  /** PIC mode: instantiate the translated module of an ELF file placed at `base` (shared memory, table, registers) */
  private instantiate(elf: Uint8Array, path: string, base: number): LoadedElf {
    try {
      if (!this.o.loadModule) throw new Fatal("PIC guest needs a loadModule option");
      const gm = this.o.loadModule(elf, path); const m = gm.meta;
      if (!m.pic || m.tbase !== CODE_BASE) throw new Fatal(`${path}: not translated in PIC mode for this host (tbase ${m.tbase})`);
      const lo = m.text_lo ?? 0, hi = m.text_hi ?? 0;
      const need = this.codeArena.tableSlotsNeeded(base + hi);
      this.ensureTable(need, path);
      const env: Record<string, WebAssembly.ImportValue> = { sys: this.sysImport ?? (this.sys as unknown as WebAssembly.ImportValue), trap: this.trap, mem: this.mem, tbl: this.tbl! };
      this.regs!.forEach((g, i) => (env["g" + i] = g));
      env.base = new WebAssembly.Global({ value: "i64", mutable: false }, BigInt(base));
      env.toff = new WebAssembly.Global({ value: "i32", mutable: false }, (base - CODE_BASE) / 4);
      const inst = new WebAssembly.Instance(gm.mod, { env });
      const le = { path, base, lo: base + lo, hi: base + hi, inst };
      this.loaded.push(le);
      this.o.onLoadLib?.(le);
      return le;
    } catch (e) {
      if (e instanceof Fatal) throw e;
      throw new Fatal(`failed to load ${path}: ${e}`);
    }
  }

  /** copy an ELF file's PT_LOAD segments to memory at `base` (0 for a fixed-address executable) */
  private place(elf: Uint8Array, info: ElfInfo, base: number) {
    for (const l of info.loads) { this.ensure(base + l.va + l.msz); this.u8.fill(0, base + l.va, base + l.va + l.msz); this.u8.set(elf.subarray(l.off, l.off + l.fsz), base + l.va); }
  }
  private placeInArena(info: ElfInfo, label: string): number {
    if (!info.loads.length) throw new Fatal(`${label}: ELF has no PT_LOAD segments`);
    const lo = Math.min(...info.loads.map((l) => l.va)) & ~4095;
    const hi = Math.max(...info.loads.map((l) => l.va + l.msz));
    if (info.etype === ET_DYN) {
      const addr = this.codeArena.alloc(hi - lo, label);
      if (addr === null) throw new Fatal(`code arena exhausted placing ${label} (${hi - lo} bytes)`);
      this.codeTop = this.codeArena.top();
      return addr - lo;
    }
    if (info.etype === ET_EXEC) {
      try { this.codeArena.reserve(lo, hi, label); } catch (e) { throw new Fatal(String(e)); }
      this.codeTop = this.codeArena.top();
      return 0;
    }
    throw new Fatal(`${label}: unsupported ELF e_type ${info.etype}`);
  }

  /**
   * Start a PIC guest the way the kernel starts a dynamically linked program: place the executable (ET_DYN in the
   * code arena, ET_EXEC reserved at its link address) and its interpreter (PT_INTERP, read through `fs` and the mounts),
   * point the auxiliary vector at both, and start in the interpreter. The guest's own (translated) dynamic linker then
   * loads, relocates and initialises everything else. A static PIE has no interpreter and starts at its own entry.
   */
  bootDynamic(main: GuestModule, sysImport?: WebAssembly.ImportValue) {
    this.sysImport = sysImport;
    this.mem = new WebAssembly.Memory({ initial: 4096, maximum: 65536 }); this.refresh();
    this.tbl = new WebAssembly.Table({ element: "anyfunc", initial: 0 });
    this.regs = Array.from({ length: NGLOBAL }, (_, g) => new WebAssembly.Global({ value: regType(g), mutable: true }, regType(g) === "i64" ? 0n : 0));
    const elf = this.o.elf; const info = elfInfo(elf);
    const exeName = this.o.argv[0] ?? "main";
    const base = this.placeInArena(info, exeName);
    this.place(elf, info, base);
    const exe = this.instantiateWith(main, elf, exeName, base);
    let entry = base + info.entry, atBase = 0;
    if (info.interp) {
      const ip = this.mounted(info.interp); const st = this.fsx.statSync(ip); const ib = new Uint8Array(st.size);
      const h = this.fsx.openSync(ip, this.fsx.constants.O_RDONLY); try { this.fsx.readSync(h, ib, 0, st.size, 0); } finally { this.fsx.closeSync(h); }
      const ii = elfInfo(ib); atBase = this.placeInArena(ii, ip); this.place(ib, ii, atBase);
      this.instantiate(ib, ip, atBase); entry = atBase + ii.entry;
    }
    this.ex = exe.inst.exports as Record<string, any>;
    this.brk0 = this.brkCur = Math.max(DYN_BRK, alignUp(this.codeArena.top(), 4096));
    this.startStack(base + info.phdrVa, info.phent, info.phnum, base + info.entry, atBase, entry);
  }
  private instantiateWith(gm: GuestModule, elf: Uint8Array, path: string, base: number): LoadedElf {
    const save = this.o.loadModule; this.o.loadModule = () => gm;
    try { return this.instantiate(elf, path, base); } finally { this.o.loadModule = save; }
  }

  /** Safely refresh a directory descriptor's path only if the confined path still refers to the same inode (C3). */
  private currentDirHostPath(f: Ofd): string | null {
    try {
      const p = this.resolveOfdHostPath(f, true);
      if (f.dirIno !== undefined) {
        const st = this.fsx.statSync(p);
        if (st.ino !== f.dirIno) return null;
      }
      return p;
    } catch {
      return null;
    }
  }

  private getdents(f: Ofd, ptr: number | bigint, max: number) {
    if (max <= 0) return E.INVAL;
    const p = checkGuestRange(this.u8, ptr, max);
    if (p < 0) return p;
    const entries = f.entries!;
    let cursor = f.dirCursor ?? 0;
    let off = 0;
    const curDir = this.currentDirHostPath(f);
    while (cursor < entries.length) {
      const nameS = entries[cursor]; const name = enc.encode(nameS); const reclen = (19 + name.length + 1 + 7) & ~7;
      if (off + reclen > max) break;
      let ino = 1, ty = 0;
      if (curDir !== null) {
        try {
          const child = nameS === "." ? curDir : nameS === ".." ? curDir : joinPath(curDir, nameS);
          const st = this.fsx.lstatSync(child);
          ino = Number(st.ino) || 1; ty = modeToDirentType(st.mode);
        } catch { /* vanished */ }
      }
      cursor++;
      const q = p + off;
      this.dv.setBigUint64(q, BigInt(ino), true);
      this.dv.setBigInt64(q + 8, BigInt(cursor), true);
      this.dv.setUint16(q + 16, reclen, true);
      this.u8[q + 18] = ty;
      this.u8.set(name, q + 19); this.u8.fill(0, q + 19 + name.length, q + reclen);
      off += reclen;
    }
    f.dirCursor = cursor;
    f.pos = cursor;
    if (off === 0 && cursor < entries.length) return E.INVAL;
    return off;
  }
  /** wall clock in ms, for file times; does not advance the virtual clock */
  private wallMs(): number { return this.virtualNs === undefined ? Date.now() : Number(this.virtualNs / 1_000_000n); }
  /** ms from an arbitrary origin, for deadlines; does not advance the virtual clock */
  private timerMs(): number { return this.virtualNs === undefined ? Date.now() : Number(this.virtualNs - this.o.clockStartNs!) / 1e6; }
  /** sleep: a virtual clock jumps ahead instead of blocking */
  private sleepMs(ms: number) {
    if (ms <= 0) return;
    if (this.virtualNs !== undefined) this.virtualNs += BigInt(Math.ceil(ms * 1e6));
    else this.o.sleep?.(ms);
  }
  /** sleep without holding up a thread that waits for stdin; undefined if no thread does */
  private sleepInIo(ms: number): Promise<bigint> | undefined {
    if (ms <= 0 || !this.o.sleep || this.virtualNs !== undefined || !this.parked?.inIo()) return undefined;
    return this.parked.io(new Promise<bigint>((done) => setTimeout(() => done(0n), Math.min(ms, MAX_TIMER_MS))));
  }
  /** ms until a futex wait times out: FUTEX_WAIT takes a duration, FUTEX_WAIT_BITSET a point in time */
  private futexTimeoutMs(op: number, ts: { sec: bigint; nsec: bigint }): number {
    let ns = ts.sec * 1_000_000_000n + ts.nsec;
    if ((op & FUTEX_CMD_MASK) === FUTEX_WAIT_BITSET) ns -= this.clockNs(op & FUTEX_CLOCK_REALTIME ? CLOCK_REALTIME : CLOCK_MONOTONIC, false);
    return ns > 0n ? Number(ns) / 1e6 : 0;
  }
  /** `tick`: the guest reads the clock, which advances a virtual one by clockStepNs */
  private clockNs(id: number, tick = true): bigint {
    const isCpu = id === CLOCK_PROCESS_CPUTIME_ID || id === CLOCK_THREAD_CPUTIME_ID;
    if (this.virtualNs !== undefined && !(isCpu && this.o.cpuNs)) {
      const t = this.virtualNs;
      if (tick) this.virtualNs += this.o.clockStepNs ?? 1_000_000n;
      return isCpu ? t - this.o.clockStartNs! : t;
    }
    const wall = () => BigInt(Math.round(performance.now() * 1e6));
    const cpu = () => (this.o.cpuNs ? this.o.cpuNs() : wall());
    if (id === CLOCK_REALTIME || id === CLOCK_REALTIME_COARSE || id === CLOCK_REALTIME_ALARM) return BigInt(Date.now()) * 1000000n;
    if (isCpu) return cpu();
    if (this.o.cpuMonotonic) return cpu();
    return wall();
  }
  private hasLiveTid(tid: number): boolean {
    return tid === this.tid || this.pending.some((t) => t.tid === tid);
  }
  private deliverSignal(sig: number): number {
    if (sig === 0) return 0;
    if (sig === SIGKILL) throw new GuestExit(128 + SIGKILL);
    if (sig === SIGSTOP) return 0;
    const act = this.sigActions.get(sig);
    const handler = act ? act.handler : SIG_DFL;
    if (handler === SIG_IGN) return 0;
    if (handler === SIG_DFL && DEFAULT_IGNORE_SIGNALS.has(sig)) return 0;
    const bit = 1n << BigInt(sig - 1);
    // Honor sigMask for both SIG_DFL and custom handlers; queue pending for delivery on unblock (I4).
    if (this.sigMask & bit) {
      this.sigPending |= bit;
      return 0;
    }
    if (handler === SIG_DFL) throw new GuestExit(128 + sig);
    return E.NOSYS;
  }
  /** Deliver any pending signals that are now unmasked (called when rt_sigprocmask unblocks signals, I4). */
  private flushPendingSignals(): void {
    const deliverable = this.sigPending & ~this.sigMask;
    if (!deliverable) return;
    for (let sig = 1; sig <= NSIG; sig++) {
      const bit = 1n << BigInt(sig - 1);
      if (!(deliverable & bit)) continue;
      this.sigPending &= ~bit;
      const act = this.sigActions.get(sig);
      const handler = act ? act.handler : SIG_DFL;
      if (handler === SIG_IGN) continue;
      if (handler === SIG_DFL) {
        if (DEFAULT_IGNORE_SIGNALS.has(sig)) continue;
        throw new GuestExit(128 + sig);
      }
      throw new Fatal(`signal ${sig} delivered to unsupported user handler 0x${handler.toString(16)}`);
    }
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
        case 17: { // getcwd
          const s = enc.encode((this.cwd.startsWith("/") ? this.cwd : "/") + "\0");
          if (x1 === 0) return B(E.INVAL);
          if (s.length > x1) return B(E.RANGE);
          const p = checkGuestRange(u8, a0, s.length); if (p < 0) return B(p);
          u8.set(s, p); return B(s.length);
        }
        case 19: { // eventfd2(initval, flags)
          const fl = u32(a1);
          if (fl & ~(EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE)) return B(E.INVAL);
          const nb = !!(fl & EFD_NONBLOCK);
          const fd = this.allocFd(0);
          this.fds.set(fd, {
            kind: "eventfd", h: -1, pos: null, refs: 1, nonblock: nb,
            statusFlags: O_RDWR | (nb ? O_NONBLOCK : 0),
            eventfd: { count: BigInt(u32(a0)), semaphore: !!(fl & EFD_SEMAPHORE), rev: 0 },
          });
          if (fl & EFD_CLOEXEC) this.cloexec.add(fd);
          return B(fd);
        }
        case 20: { // epoll_create1(flags)
          const fl = u32(a0);
          if (fl & ~EPOLL_CLOEXEC) return B(E.INVAL);
          const fd = this.allocFd(0);
          this.fds.set(fd, { kind: "epoll", h: -1, pos: null, refs: 1, statusFlags: O_RDWR, epoll: [], epollCursor: 0 });
          if (fl & EPOLL_CLOEXEC) this.cloexec.add(fd);
          return B(fd);
        }
        case 21: { // epoll_ctl(epfd, op, fd, event)
          const epfd = i32(a0), op = i32(a1), fd = i32(a2);
          const ep = this.fds.get(epfd);
          if (!ep) return B(E.BADF);
          if (ep.kind !== "epoll" || !ep.epoll) return B(E.INVAL);
          const target = this.fds.get(fd);
          if (!target) return B(E.BADF);
          if (fd === epfd || target === ep) return B(E.INVAL);
          // Linux rejects regular files, directories, and O_PATH descriptors with EPERM.
          if (target.kind === "file" || target.kind === "dir" || target.kind === "path") return B(E.PERM);
          // Key interest entries by (ofd, fd) so dup + close + fd-reuse never produces bogus EEXIST (I8).
          const idx = ep.epoll.findIndex((e) => e.fd === fd && e.ofd === target);
          if (op === EPOLL_CTL_DEL) {
            if (idx < 0) return B(E.NOENT);
            ep.epoll.splice(idx, 1);
            return 0n;
          }
          if (op !== EPOLL_CTL_ADD && op !== EPOLL_CTL_MOD) return B(E.INVAL);
          const p = checkGuestRange(u8, a3, EPOLL_EVENT_SIZE); if (p < 0) return B(p);
          const events = dv.getUint32(p, true);
          const data = dv.getBigUint64(p + 8, true);
          if (op === EPOLL_CTL_ADD) {
            if (idx >= 0) return B(E.EXIST);
            ep.epoll.push({ fd, ofd: target, events, data, oneshotDisabled: false, lastReady: 0, lastRev: -1 });
            return 0n;
          }
          if (idx < 0) return B(E.NOENT);
          ep.epoll[idx] = { fd, ofd: target, events, data, oneshotDisabled: false, lastReady: 0, lastRev: -1 };
          return 0n;
        }
        case 22: { // epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)
          const epfd = i32(a0), maxevents = i32(a2), timeout = i32(a3);
          const ep = this.fds.get(epfd);
          if (!ep) return B(E.BADF);
          if (ep.kind !== "epoll" || !ep.epoll) return B(E.INVAL);
          if (maxevents <= 0 || maxevents > 1_000_000) return B(E.INVAL);
          const outP = checkGuestRange(u8, a1, maxevents * EPOLL_EVENT_SIZE); if (outP < 0) return B(outP);
          if (a4 !== 0n) {
            if (Number(u64(a5)) !== 8) return B(E.INVAL);
            if (checkGuestRange(u8, a4, 8) < 0) return B(E.FAULT);
          }
          const scan = (): number => {
            const list = ep.epoll!;
            const len = list.length;
            if (len === 0) return 0;
            const start = (ep.epollCursor ?? 0) % len;
            let count = 0;
            let lastVisited = start;
            for (let step = 0; step < len; step++) {
              const i = (start + step) % len;
              lastVisited = i;
              const entry = list[i];
              if (entry.oneshotDisabled) continue;
              const raw = this.fdReadyEvents(entry.ofd);
              const matched = raw & (entry.events | EPOLLERR | EPOLLHUP);
              const rev = this.fdRev(entry.ofd);
              let report = 0;
              if (entry.events & EPOLLET) {
                const newlyReady = matched & ~entry.lastReady;
                if (matched && (newlyReady || rev !== entry.lastRev)) report = matched;
                entry.lastReady = matched;
                entry.lastRev = rev;
              } else {
                report = matched;
                entry.lastReady = matched;
                entry.lastRev = rev;
              }
              if (report) {
                const off = outP + count * EPOLL_EVENT_SIZE;
                this.dv.setUint32(off, report, true);
                this.dv.setUint32(off + 4, 0, true);
                this.dv.setBigUint64(off + 8, entry.data, true);
                if (entry.events & EPOLLONESHOT) entry.oneshotDisabled = true;
                count++;
                if (count >= maxevents) {
                  // Rotate start cursor so maxevents=1 never starves other ready fds.
                  ep.epollCursor = (lastVisited + 1) % len;
                  break;
                }
              }
            }
            return count;
          };
          const deadline = timeout > 0 ? this.timerMs() + timeout : 0;
          let yieldedZero = false;
          const waitStep = (): bigint | Promise<bigint> => {
            for (;;) {
              const ready = scan();
              if (ready > 0) return B(ready);
              if (this.parked) {
                if (timeout === 0) {
                  if (!yieldedZero) {
                    yieldedZero = true;
                    const y = this.parked.poll();
                    if (y) return y.then(() => B(scan()));
                  }
                  return 0n;
                }
                if (timeout > 0) {
                  if (this.timerMs() >= deadline) return 0n;
                  const y = this.parked.poll(deadline);
                  if (y) {
                    return y.then(() => {
                      const r = scan();
                      if (r > 0) return B(r);
                      if (this.timerMs() >= deadline) return 0n;
                      this.sleepMs(Math.min(1, deadline - this.timerMs()));
                      return waitStep();
                    });
                  }
                  this.sleepMs(deadline - this.timerMs());
                  return B(scan());
                }
                const y = this.parked.poll(Infinity);
                if (y) return y.then(() => waitStep());
                throw new Fatal("epoll_pwait blocked indefinitely with no runnable thread");
              }
              if (this.pending.length) {
                this.runThread(this.pending.shift()!);
                continue;
              }
              if (timeout === 0) return 0n;
              if (timeout > 0) {
                this.sleepMs(deadline - this.timerMs());
                return B(scan());
              }
              throw new Fatal("epoll_pwait blocked indefinitely with no runnable thread");
            }
          };
          return waitStep();
        }
        case 23: case 24: { // dup, dup3
          const fd0 = i32(a0);
          const f = this.fds.get(fd0); if (!f) return B(E.BADF);
          let nf: number;
          if (n === 24) {
            nf = i32(a1);
            const fl = u32(a2);
            if (fl & ~O_CLOEXEC) return B(E.INVAL);
            if (nf < 0 || nf > 65536) return B(E.BADF);
            if (nf === fd0) return B(E.INVAL);
            if (this.fds.has(nf)) this.close(nf);
            if (fl & O_CLOEXEC) this.cloexec.add(nf);
          } else {
            nf = this.allocFd(0);
          }
          f.refs++; this.fds.set(nf, f); return B(nf);
        }
        case 25: { // fcntl: record locks are always granted (one process)
          const fd0 = i32(a0), cmd = u32(a1);
          const f = this.fds.get(fd0); if (!f) return B(E.BADF);
          if (cmd === F_DUPFD || cmd === F_DUPFD_CLOEXEC) {
            const min = i32(a2); if (min < 0) return B(E.INVAL);
            const nf = this.allocFd(min);
            if (cmd === F_DUPFD_CLOEXEC) this.cloexec.add(nf);
            f.refs++; this.fds.set(nf, f); return B(nf);
          }
          if (cmd === F_GETFD) return B(this.cloexec.has(fd0) ? FD_CLOEXEC : 0);
          if (cmd === F_SETFD) { if (u32(a2) & FD_CLOEXEC) this.cloexec.add(fd0); else this.cloexec.delete(fd0); return 0n; }
          if (cmd === F_GETFL) return B(f.statusFlags);
          if (cmd === F_SETFL) {
            const fl = u32(a2);
            if (f.pipe) {
              if (fl & ~(O_NONBLOCK | O_ACCMODE)) return B(E.INVAL);
              f.nonblock = !!(fl & O_NONBLOCK);
              f.statusFlags = (f.statusFlags & ~O_NONBLOCK) | (fl & O_NONBLOCK);
              return 0n;
            }
            const mutable = O_APPEND | O_NONBLOCK;
            f.statusFlags = (f.statusFlags & ~mutable) | (fl & mutable);
            f.nonblock = !!(f.statusFlags & O_NONBLOCK);
            return 0n;
          }
          if (cmd === F_GETPIPE_SZ && f.pipe) return 65536n;
          if (cmd === F_GETLK) {
            const lp = checkGuestRange(u8, a2, 32); if (lp < 0) return B(lp);
            dv.setInt16(lp, F_UNLCK, true); return 0n;
          }
          if (cmd === F_SETLK || cmd === F_SETLKW) return 0n;
          return B(E.INVAL);
        }
        case 29: { // ioctl
          const fd0 = i32(a0);
          const f = this.fds.get(fd0); if (!f) return B(E.BADF);
          if (this.o.tty && (f.kind === "stdin" || f.kind === "stdout" || f.kind === "stderr")) {
            if (x1 === 0x5401) { const p = checkGuestRange(u8, a2, 36); if (p < 0) return B(p); u8.fill(0, p, p + 36); return 0n; } // TCGETS: kernel termios is 36 bytes
            if (x1 === 0x5413) { const p = checkGuestRange(u8, a2, 8); if (p < 0) return B(p); dv.setUint16(p, this.o.winsize?.rows ?? 24, true); dv.setUint16(p + 2, this.o.winsize?.cols ?? 80, true); dv.setUint32(p + 4, 0, true); return 0n; } // TIOCGWINSZ
          }
          return B(E.NOTTY);
        }
        case 34: { this.fsx.mkdirSync(this.at(d0, this.cstr(a1), false), { mode: u32(a2) & 0o777 }); return 0n; } // mkdirat
        case 35: { // unlinkat; musl's remove() expects EISDIR for a directory without AT_REMOVEDIR
          const p = this.at(d0, this.cstr(a1), false);
          if (u32(a2) & AT_REMOVEDIR) this.fsx.rmdirSync(p); else { if (this.fsx.lstatSync(p).isDirectory()) return B(E.ISDIR); this.fsx.unlinkSync(p); }
          return 0n;
        }
        case 36: { this.fsx.symlinkSync(this.cstr(a0), this.at(i32(a1), this.cstr(a2), false)); return 0n; } // symlinkat
        case 38: case 276: { // renameat, renameat2
          const flags = n === 276 ? u32(a4) : 0;
          if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE)) return B(E.INVAL);
          if ((flags & RENAME_NOREPLACE) && (flags & RENAME_EXCHANGE)) return B(E.INVAL);
          if (flags & RENAME_EXCHANGE) return B(E.NOSYS);
          const rawFrom = this.cstr(a1), rawTo = this.cstr(a3);
          const from = this.at(d0, rawFrom, false), to = this.at(i32(a2), rawTo, false);
          if (flags & RENAME_NOREPLACE) {
            let exists = false; try { this.fsx.lstatSync(to); exists = true; } catch { /* absent */ }
            if (exists) return B(E.EXIST);
          }
          // Path resolution drops a trailing slash, which only a directory may have.
          if ((rawFrom.endsWith("/") || rawTo.endsWith("/")) && !this.fsx.lstatSync(from).isDirectory()) return B(E.NOTDIR);
          this.fsx.renameSync(from, to); return 0n;
        }
        case 46: { // ftruncate
          const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF);
          if (f.kind !== "file" || (f.statusFlags & O_ACCMODE) === O_RDONLY) return B(E.INVAL);
          const len = i64(a1); if (len < 0n) return B(E.INVAL);
          this.fsx.ftruncateSync(f.h, Number(len)); return 0n;
        }
        case 48: case 439: {
          const nofollow = n === 439 && (u32(a3) & AT_SYMLINK_NOFOLLOW) !== 0;
          const p = this.at(d0, this.cstr(a1), !nofollow);
          if (nofollow) this.fsx.lstatSync(p); else this.fsx.accessSync(p, u32(a2) & 7);
          return 0n;
        } // faccessat, faccessat2
        case 49: { // chdir
          const raw = this.cstr(a0);
          if (!raw) return B(E.NOENT);
          const res = this.resolveAt(AT_FDCWD, raw, true);
          if (!this.fsx.statSync(res.hostPath).isDirectory()) return B(E.NOTDIR);
          this.cwd = res.guestPath;
          return 0n;
        }
        case 50: { // fchdir
          const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF);
          if (f.kind !== "dir" && !(f.kind === "path" && this.statPathFd(f).isDirectory())) return B(E.NOTDIR);
          this.cwd = f.guestPath ?? f.path!;
          return 0n;
        }
        case 52: case 55: { if (!this.fds.has(i32(a0))) return B(E.BADF); return 0n; } // fchmod, fchown
        case 53: case 54: { this.cstr(a1); return 0n; } // fchmodat, fchownat
        case 56: return B(this.openat(d0, this.cstr(a1), u32(a2), u32(a3)));
        case 57: return B(this.close(i32(a0)));
        case 59: { // pipe2
          const fl = u32(a1);
          if (fl & ~(O_CLOEXEC | O_NONBLOCK)) return B(E.INVAL);
          const p = checkGuestRange(u8, a0, 8); if (p < 0) return B(p);
          const nb = !!(fl & O_NONBLOCK);
          const reader: Ofd = { kind: "pipe", h: -1, pos: null, refs: 1, nonblock: nb, statusFlags: O_RDONLY | (nb ? O_NONBLOCK : 0) };
          const writer: Ofd = { kind: "pipe", h: -1, pos: null, refs: 1, nonblock: nb, statusFlags: O_WRONLY | (nb ? O_NONBLOCK : 0) };
          reader.pipe = writer.pipe = { reader, writer, bytes: new Uint8Array(), rev: 0 };
          for (const [i, f] of [reader, writer].entries()) {
            const fd = this.allocFd(0); this.fds.set(fd, f);
            if (fl & O_CLOEXEC) this.cloexec.add(fd);
            dv.setInt32(p + 4 * i, fd, true);
          }
          return 0n;
        }
        case 61: { const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF); if (f.kind !== "dir") return B(E.NOTDIR); return B(this.getdents(f, a1, u32(a2))); } // getdents64
        case 62: { // lseek
          const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF);
          if (f.kind === "path") return B(E.BADF);
          if (f.pos === null) return B(E.SPIPE);
          const off = Number(i64(a1)), whence = u32(a2);
          if (f.kind === "dir") {
            if (whence === 0 && off >= 0) {
              if (off === 0) {
                const curDir = this.currentDirHostPath(f);
                if (curDir !== null) f.entries = [".", "..", ...this.fsx.readdirSync(curDir)];
              }
              f.dirCursor = Math.min(off, f.entries!.length);
              f.pos = f.dirCursor;
              return B(f.pos);
            }
            return B(E.INVAL);
          }
          const np = whence === 0 ? off : whence === 1 ? f.pos + off : whence === 2 ? this.fsx.fstatSync(f.h).size + off : -1;
          if (np < 0) return B(E.INVAL); f.pos = np; return B(np);
        }
        case 63: { const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF); return big(this.read(f, a1, u64(a2))); }
        case 64: { const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF); return big(this.write(f, a1, u64(a2))); }
        case 65: case 66: { const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF); return big(this.iov(f, a1, i32(a2), n === 65)); }
        case 67: { const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF); return big(this.read(f, a1, u64(a2), Number(i64(a3)))); } // pread64
        case 68: { const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF); return big(this.write(f, a1, u64(a2), Number(i64(a3)))); } // pwrite64
        case 72: { // pselect6: stdin and files always count as readable (a read then blocks or returns), stdout/stderr/files as writable
          const nfds = Math.min(i32(a0), 1024);
          if (nfds < 0) return B(E.INVAL);
          const sets = [a1, a2, a3, a4];
          let ready = 0;
          for (let k = 0; k < 3; k++) {
            const sp = sets[k]; if (sp === 0n) continue;
            const nbytes = Math.ceil(nfds / 8);
            const p = checkGuestRange(u8, sp, nbytes); if (p < 0) return B(p);
            for (let fd = 0; fd < nfds; fd++) {
              const byte = p + (fd >> 3), bit = 1 << (fd & 7); if (!(u8[byte] & bit)) continue;
              const f = this.fds.get(fd);
              if (!f) return B(E.BADF);
              const ok = !!(this.fdReadyEvents(f) & [POLLIN | POLLHUP, POLLOUT | POLLERR, 0][k]);
              if (ok) ready++; else u8[byte] &= ~bit;
            }
          }
          if (!ready && sets[3] !== 0n && (this.o.sleep || this.virtualNs !== undefined)) {
            const ts = readTimespec(u8, dv, sets[3]);
            if (typeof ts === "number") return B(ts);
            const ms = Number(ts.sec) * 1000 + Number(ts.nsec) / 1e6;
            this.sleepMs(ms);
          }
          return B(ready);
        }
        case 73: { // ppoll: report buffered pipe data, peer closure, and ready regular files/stdio
          const nfds = Number(u64(a1));
          if (nfds > 0) {
            const base = checkGuestRange(u8, a0, nfds * 8); if (base < 0) return B(base);
          }
          let ready = 0;
          for (let i = 0; i < nfds; i++) {
            const p = x0 + 8 * i, fd = dv.getInt32(p, true), req = dv.getUint16(p + 4, true);
            if (fd < 0) { dv.setInt16(p + 6, 0, true); continue; }
            const f = this.fds.get(fd);
            const events = !f ? POLLNVAL : (this.fdReadyEvents(f) & (req | POLLERR | POLLHUP));
            dv.setInt16(p + 6, events, true);
            if (events) ready++;
          }
          return B(ready);
        }
        case 78: { // readlinkat: real symlinks only (do not follow final symlink!); also answer /proc/self/exe
          const bufSz = Number(u64(a3));
          const p = checkGuestRange(u8, a2, bufSz); if (p < 0) return B(p);
          const rawPath = this.cstr(a1);
          if (rawPath === "/proc/self/exe" || rawPath === "/proc/1/exe") {
            if (!this.exePath) return B(E.NOENT);
            const t = enc.encode(this.exePath);
            const k = Math.min(t.length, bufSz); u8.set(t.subarray(0, k), p); return B(k);
          }
          const t = enc.encode(this.fsx.readlinkSync(this.at(d0, rawPath, false)));
          const k = Math.min(t.length, bufSz); u8.set(t.subarray(0, k), p); return B(k);
        }
        case 79: { // newfstatat
          const p = this.cstr(a1); const flags = u32(a3);
          if (p === "" && flags & AT_EMPTY_PATH) { const f = this.fds.get(d0); if (!f) return B(E.BADF); this.statFd(f, a2); return 0n; }
          const nofollow = (flags & AT_SYMLINK_NOFOLLOW) !== 0;
          const q = this.at(d0, p, !nofollow);
          this.putStat(a2, nofollow ? this.fsx.lstatSync(q) : this.fsx.statSync(q)); return 0n;
        }
        case 80: { const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF); this.statFd(f, a1); return 0n; } // fstat
        case 82: case 83: { // fsync, fdatasync
          const f = this.fds.get(i32(a0)); if (!f) return B(E.BADF);
          if (f.pipe || f.kind === "stdin" || f.kind === "stdout" || f.kind === "stderr") return B(E.INVAL);
          if (f.kind === "path") return B(E.BADF);
          if (f.kind === "file") this.fsx.fsyncSync(f.h);
          // fsync(dirfd) makes the directory's entries durable, so `fs` has to see it. Real file systems that cannot
          // sync a directory handle say EINVAL or EBADF; the guest cannot do anything about that.
          if (f.kind === "dir" && f.h >= 0) {
            try { this.fsx.fsyncSync(f.h); }
            catch (e) { const c = (e as { code?: string })?.code; if (c !== "EINVAL" && c !== "EBADF") throw e; }
          }
          return 0n;
        }
        case 88: { // utimensat (handles NULL path via futimesSync, AT_SYMLINK_NOFOLLOW via lutimesSync; fixes C2 & C3)
          const nofollow = (u32(a3) & AT_SYMLINK_NOFOLLOW) !== 0;
          const nowSec = this.wallMs() / 1000;
          let aSec = 0n, aNsec = BigInt(UTIME_NOW), mSec = 0n, mNsec = BigInt(UTIME_NOW);
          if (a2 !== 0n) {
            const tp = checkGuestRange(u8, a2, 32); if (tp < 0) return B(tp);
            aSec = dv.getBigInt64(tp, true); aNsec = dv.getBigInt64(tp + 8, true);
            mSec = dv.getBigInt64(tp + 16, true); mNsec = dv.getBigInt64(tp + 24, true);
            const validNsec = (ns: bigint) => ns === BigInt(UTIME_NOW) || ns === BigInt(UTIME_OMIT) || (ns >= 0n && ns < 1_000_000_000n);
            if (!validNsec(aNsec) || !validNsec(mNsec)) return B(E.INVAL);
          }
          const computeTimes = (curSt: StatLike | null) => {
            const at = aNsec === BigInt(UTIME_NOW) ? nowSec : aNsec === BigInt(UTIME_OMIT) ? curSt!.atimeMs / 1000 : Number(aSec) + Number(aNsec) / 1e9;
            const mt = mNsec === BigInt(UTIME_NOW) ? nowSec : mNsec === BigInt(UTIME_OMIT) ? curSt!.mtimeMs / 1000 : Number(mSec) + Number(mNsec) / 1e9;
            return { at, mt };
          };
          if (a1 === 0n) {
            const f = this.fds.get(d0);
            if (!f) return B(E.BADF);
            if ((f.kind === "file" || f.kind === "dir") && f.h >= 0) {
              if (aNsec === BigInt(UTIME_OMIT) && mNsec === BigInt(UTIME_OMIT)) { this.fsx.fstatSync(f.h); return 0n; }
              const curSt = aNsec === BigInt(UTIME_OMIT) || mNsec === BigInt(UTIME_OMIT) ? this.fsx.fstatSync(f.h) : null;
              const { at, mt } = computeTimes(curSt);
              if (this.fsx.futimesSync) { this.fsx.futimesSync(f.h, at, mt); return 0n; }
              const p = f.kind === "dir" ? this.currentDirHostPath(f) : this.resolveOfdHostPath(f, true);
              if (!p) return B(E.NOENT);
              this.fsx.utimesSync(p, at, mt);
              return 0n;
            }
            if (f.kind === "dir" || f.kind === "path") {
              const p = f.kind === "dir" ? this.currentDirHostPath(f) : this.resolveOfdHostPath(f, false);
              if (!p) return B(E.NOENT);
              if (aNsec === BigInt(UTIME_OMIT) && mNsec === BigInt(UTIME_OMIT)) { this.fsx.lstatSync(p); return 0n; }
              const curSt = aNsec === BigInt(UTIME_OMIT) || mNsec === BigInt(UTIME_OMIT) ? this.fsx.lstatSync(p) : null;
              const { at, mt } = computeTimes(curSt);
              if (this.fsx.lutimesSync) this.fsx.lutimesSync(p, at, mt);
              else { if (this.fsx.lstatSync(p).isSymbolicLink()) return B(E.OPNOTSUPP); this.fsx.utimesSync(p, at, mt); }
              return 0n;
            }
            return B(E.INVAL);
          }
          const p = this.at(d0, this.cstr(a1), !nofollow);
          if (aNsec === BigInt(UTIME_OMIT) && mNsec === BigInt(UTIME_OMIT)) {
            if (nofollow) this.fsx.lstatSync(p); else this.fsx.statSync(p);
            return 0n;
          }
          let curSt: StatLike | null = null;
          if (aNsec === BigInt(UTIME_OMIT) || mNsec === BigInt(UTIME_OMIT)) {
            curSt = nofollow ? this.fsx.lstatSync(p) : this.fsx.statSync(p);
          }
          const { at, mt } = computeTimes(curSt);
          if (nofollow) {
            if (this.fsx.lutimesSync) this.fsx.lutimesSync(p, at, mt);
            else { if (this.fsx.lstatSync(p).isSymbolicLink()) return B(E.OPNOTSUPP); this.fsx.utimesSync(p, at, mt); }
          } else {
            this.fsx.utimesSync(p, at, mt);
          }
          return 0n;
        }
        case 93: { // exit (a thread, or tid 1 clearing its tid address and draining remaining threads before exit)
          if (this.tid !== 1) throw new ThreadExit();
          if (this.mainCtid) {
            const p = checkGuestRange(u8, this.mainCtid, 4);
            if (p > 0) dv.setInt32(p, 0, true);
          }
          if (this.parked) { this.mainExitCode = x0 & 0xff; throw new ThreadExit(); }
          this.drainPending();
          throw new GuestExit(x0 & 0xff);
        }
        case 94: throw new GuestExit(x0 & 0xff); // exit_group
        case 96: { // set_tid_address
          if (this.tid === 1) this.mainCtid = Number(u64(a0));
          return B(this.tid);
        }
        case 178: return B(this.tid); // gettid
        case 172: return 1n; // getpid
        case 98: { // futex: validate alignment/value even when single-threaded; a wait that would block runs a pending thread
          const op = u32(a1) & FUTEX_CMD_MASK;
          if (this.parked) {
            if (u64(a0) & 3n) return B(E.INVAL);
            const mask = op === FUTEX_WAIT_BITSET || op === FUTEX_WAKE_BITSET ? u32(a5) : -1;
            if (!mask) return B(E.INVAL);
            if (op === FUTEX_WAKE || op === FUTEX_WAKE_BITSET) return B(this.parked.wake(x0, u32(a2), mask));
            if (op !== FUTEX_WAIT && op !== FUTEX_WAIT_BITSET) return B(E.NOSYS);
            const p = checkGuestRange(u8, a0, 4); if (p < 0) return B(p);
            if (dv.getInt32(p, true) !== i32(a2)) return B(E.AGAIN);
            if (a3 === 0n) return this.parked.wait(p, undefined, mask);
            const ts = readTimespec(u8, dv, a3);
            return typeof ts === "number" ? B(ts) : this.parked.wait(p, this.futexTimeoutMs(u32(a1), ts), mask);
          }
          if (op === FUTEX_WAIT || op === FUTEX_WAIT_BITSET) {
            if (u64(a0) & 3n) return B(E.INVAL);
            const p = checkGuestRange(u8, a0, 4); if (p < 0) return B(p);
            if (op === FUTEX_WAIT_BITSET && u32(a5) === 0) return B(E.INVAL);
            if (dv.getInt32(p, true) !== i32(a2)) return B(E.AGAIN);
            let timeoutMs: number | undefined;
            if (a3 !== 0n) {
              const ts = readTimespec(u8, dv, a3);
              if (typeof ts === "number") return B(ts);
              timeoutMs = this.futexTimeoutMs(u32(a1), ts);
            }
            // Run the most recently created worker first. An earlier consumer
            // may otherwise wait for its producer and then for the parent.
            if (this.pending.length) { this.runThread(this.pending.pop()!); return 0n; }
            if (timeoutMs !== undefined) {
              if (this.virtualNs !== undefined) this.sleepMs(timeoutMs);
              return B(E.TIMEDOUT);
            }
            if (this.nextTid > 2) throw new Fatal(`thread ${this.tid}: futex wait at 0x${u64(a0).toString(16)} with no runnable thread (cooperative threads cannot wait for their creator)`);
            return 0n;
          }
          if (op === FUTEX_WAKE || op === FUTEX_WAKE_BITSET) {
            if (u64(a0) & 3n) return B(E.INVAL);
            if (op === FUTEX_WAKE_BITSET && u32(a5) === 0) return B(E.INVAL);
            return 0n;
          }
          if (op === FUTEX_REQUEUE || op === FUTEX_CMP_REQUEUE) return 0n;
          return B(E.NOSYS);
        }
        case 124: { if (this.parked) return this.parked.poll() ?? 0n; const t = this.pending.shift(); if (t) this.runThread(t); return 0n; } // sched_yield
        case 220: return B(this.clone(x0, x1, x2, x3, Number(u64(a4)))); // clone
        case 99: return 0n; // set_robust_list
        case 226: { // mprotect
          if (x0 & 4095) return B(E.INVAL);
          this.mmapAlloc.protect(x0, x1, u32(a2));
          return 0n;
        }
        case 134: { // rt_sigaction(sig, act, oldact, sigsetsize)
          const sig = i32(a0), sigsetsize = Number(u64(a3));
          if (sigsetsize !== 8 || sig < 1 || sig > NSIG) return B(E.INVAL);
          if (a1 !== 0n && (sig === SIGKILL || sig === SIGSTOP)) return B(E.INVAL);
          // Read new action BEFORE writing oldact so aliased in/out buffers work (I3).
          let nextAct: SigAction | undefined;
          if (a1 !== 0n) {
            const np = checkGuestRange(u8, a1, 32); if (np < 0) return B(np);
            nextAct = {
              handler: dv.getBigUint64(np, true),
              flags: dv.getBigUint64(np + 8, true),
              restorer: dv.getBigUint64(np + 16, true),
              mask: dv.getBigUint64(np + 24, true),
            };
          }
          const prev = this.sigActions.get(sig) ?? { handler: SIG_DFL, flags: 0n, restorer: 0n, mask: 0n };
          if (a2 !== 0n) {
            const op = checkGuestRange(u8, a2, 32); if (op < 0) return B(op);
            dv.setBigUint64(op, prev.handler, true);
            dv.setBigUint64(op + 8, prev.flags, true);
            dv.setBigUint64(op + 16, prev.restorer, true);
            dv.setBigUint64(op + 24, prev.mask, true);
          }
          if (nextAct) {
            this.sigActions.set(sig, nextAct);
            if (nextAct.handler === SIG_IGN || (nextAct.handler === SIG_DFL && DEFAULT_IGNORE_SIGNALS.has(sig))) {
              this.sigPending &= ~(1n << BigInt(sig - 1));
            }
          }
          return 0n;
        }
        case 135: { // rt_sigprocmask(how, set, oldset, sigsetsize)
          const how = i32(a0), sigsetsize = Number(u64(a3));
          if (sigsetsize !== 8) return B(E.INVAL);
          // Read input mask BEFORE writing oldset so aliased in/out buffers work (I3).
          let newMask: bigint | undefined;
          if (a1 !== 0n) {
            if (how !== SIG_BLOCK && how !== SIG_UNBLOCK && how !== SIG_SETMASK) return B(E.INVAL);
            const sp = checkGuestRange(u8, a1, 8); if (sp < 0) return B(sp);
            newMask = dv.getBigUint64(sp, true);
          }
          if (a2 !== 0n) {
            const op = checkGuestRange(u8, a2, 8); if (op < 0) return B(op);
            dv.setBigUint64(op, this.sigMask, true);
          }
          if (newMask !== undefined) {
            if (how === SIG_BLOCK) this.sigMask |= newMask;
            else if (how === SIG_UNBLOCK) this.sigMask &= ~newMask;
            else this.sigMask = newMask;
            // SIGKILL and SIGSTOP cannot be blocked
            this.sigMask &= ~((1n << BigInt(SIGKILL - 1)) | (1n << BigInt(SIGSTOP - 1)));
            // Deliver any pending signals that were just unmasked (I4).
            this.flushPendingSignals();
          }
          return 0n;
        }
        case 233: { // madvise
          if (x0 & 4095) return B(E.INVAL);
          if (x2 <= MADV_WILLNEED || x2 === MADV_FREE) return 0n; // access hints and lazy MADV_FREE
          if (x2 !== MADV_DONTNEED) return B(E.INVAL);
          const pages = Math.ceil(x1 / 4096);
          if (pages > 0 && !this.mmapAlloc.isAnonymousRange(x0, pages * 4096)) return B(E.INVAL);
          u8.fill(0, x0, x0 + pages * 4096); return 0n;
        }
        case 101: { // nanosleep(req, rem)
          const ts = readTimespec(u8, dv, a0);
          if (typeof ts === "number") return B(ts);
          const ms = Number(ts.sec) * 1000 + Number(ts.nsec) / 1e6;
          const io = this.sleepInIo(ms);
          if (io) return io;
          if (this.parked) {
            const deadline = ms > 0 ? this.timerMs() + ms : 0;
            const y = this.parked.poll();
            if (y) {
              return y.then(() => {
                const rem = deadline ? deadline - this.timerMs() : 0;
                this.sleepMs(rem);
                return 0n;
              });
            }
          }
          this.sleepMs(ms);
          return 0n;
        }
        case 115: { // clock_nanosleep(clockid, flags, req, rem)
          const clockId = i32(a0), flags = i32(a1);
          if (!VALID_CLOCKS.has(clockId)) return B(E.INVAL);
          if (!SLEEPABLE_CLOCKS.has(clockId)) return B(E.OPNOTSUPP);
          if (flags & ~TIMER_ABSTIME) return B(E.INVAL);
          const ts = readTimespec(u8, dv, a2);
          if (typeof ts === "number") return B(ts);
          const computeMs = () => {
            if (flags & TIMER_ABSTIME) {
              const targetNs = ts.sec * 1_000_000_000n + ts.nsec;
              const deltaNs = targetNs - this.clockNs(clockId, false);
              return deltaNs > 0n ? Number(deltaNs) / 1e6 : 0;
            }
            return Number(ts.sec) * 1000 + Number(ts.nsec) / 1e6;
          };
          const io = this.sleepInIo(computeMs());
          if (io) return io;
          if (this.parked) {
            const ms0 = computeMs();
            const deadline = (flags & TIMER_ABSTIME) ? 0 : (ms0 > 0 ? this.timerMs() + ms0 : 0);
            const y = this.parked.poll();
            if (y) {
              return y.then(() => {
                const rem = (flags & TIMER_ABSTIME) ? computeMs() : (deadline ? deadline - this.timerMs() : 0);
                this.sleepMs(rem);
                return 0n;
              });
            }
          }
          const ms = computeMs();
          this.sleepMs(ms);
          return 0n;
        }
        case 113: { // clock_gettime
          const clockId = i32(a0);
          if (!VALID_CLOCKS.has(clockId)) return B(E.INVAL);
          const tp = checkGuestRange(u8, a1, 16); if (tp < 0) return B(tp);
          const t = this.clockNs(clockId);
          dv.setBigInt64(tp, t / 1000000000n, true); dv.setBigInt64(tp + 8, t % 1000000000n, true); return 0n;
        }
        case 114: { // clock_getres
          const clockId = i32(a0);
          if (!VALID_CLOCKS.has(clockId)) return B(E.INVAL);
          if (a1 !== 0n) {
            const tp = checkGuestRange(u8, a1, 16); if (tp < 0) return B(tp);
            const res = clockId === CLOCK_REALTIME_COARSE || clockId === CLOCK_MONOTONIC_COARSE ? 1000000n : 1n;
            dv.setBigInt64(tp, 0n, true); dv.setBigInt64(tp + 8, res, true);
          }
          return 0n;
        }
        case 123: return B(E.NOSYS); // sched_getaffinity: libc falls back to one CPU
        case 132: { // sigaltstack, per thread. Signal delivery is still unsupported.
          if (a0 !== 0n && checkGuestRange(u8, a0, 24) < 0) return B(E.FAULT);
          if (a1 !== 0n && checkGuestRange(u8, a1, 24) < 0) return B(E.FAULT);
          const old = this.altStack;
          const sp = old ? this.getReg(31) : 0n;
          const onStack = old && !(old.flags & 0x80000000) && sp > old.base && sp <= old.base + old.size;
          if (a0 !== 0n) {
            if (onStack) return B(E.PERM);
            const base = dv.getBigUint64(x0, true), flags = dv.getUint32(x0 + 8, true), size = dv.getBigUint64(x0 + 16, true);
            if ((flags & 0x7fffffff) > 2) return B(E.INVAL);
            if (!(flags & 2) && size < 5120n) return B(E.NOMEM);
            this.altStack = flags & 2 ? undefined : { base, size, flags: flags & 0x80000000 };
          }
          if (a1 !== 0n) {
            dv.setBigUint64(x1, old?.base ?? 0n, true);
            dv.setUint32(x1 + 8, onStack ? 1 : old?.flags ?? 2, true);
            dv.setBigUint64(x1 + 16, old?.size ?? 0n, true);
          }
          return 0n;
        }
        case 129: { // kill(pid, sig)
          const pid = i32(a0), sig = i32(a1);
          if (sig < 0 || sig > NSIG) return B(E.INVAL);
          if (pid !== 1 && pid !== 0 && pid !== -1) return B(E.SRCH);
          return B(this.deliverSignal(sig));
        }
        case 130: { // tkill(tid, sig)
          const tid = i32(a0), sig = i32(a1);
          if (tid <= 0 || sig < 0 || sig > NSIG) return B(E.INVAL);
          if (!this.hasLiveTid(tid)) return B(E.SRCH);
          return B(this.deliverSignal(sig));
        }
        case 131: { // tgkill(tgid, tid, sig)
          const tgid = i32(a0), tid = i32(a1), sig = i32(a2);
          if (tgid <= 0 || tid <= 0 || sig < 0 || sig > NSIG) return B(E.INVAL);
          if (tgid !== 1 || !this.hasLiveTid(tid)) return B(E.SRCH);
          return B(this.deliverSignal(sig));
        }
        case 160: { // uname
          const p = checkGuestRange(u8, a0, 390); if (p < 0) return B(p);
          const f = (o: number, s: string) => { u8.fill(0, p + o, p + o + 65); u8.set(enc.encode(s), p + o); };
          f(0, "Linux"); f(65, "tiru"); f(130, "6.1.0"); f(195, "#1"); f(260, "aarch64"); f(325, ""); return 0n;
        }
        case 165: { // getrusage: process CPU time as user time
          const p = checkGuestRange(u8, a1, 144); if (p < 0) return B(p);
          const ns = this.clockNs(CLOCK_PROCESS_CPUTIME_ID); u8.fill(0, p, p + 144);
          dv.setBigInt64(p, ns / 1000000000n, true); dv.setBigInt64(p + 8, (ns % 1000000000n) / 1000n, true); return 0n;
        }
        case 169: { // gettimeofday(tv, tz)
          if (a0 !== 0n) {
            const p = checkGuestRange(u8, a0, 16); if (p < 0) return B(p);
            const t = this.clockNs(CLOCK_REALTIME) / 1000n;
            dv.setBigInt64(p, t / 1000000n, true); dv.setBigInt64(p + 8, t % 1000000n, true);
          }
          if (a1 !== 0n) {
            const zp = checkGuestRange(u8, a1, 8); if (zp < 0) return B(zp);
            u8.fill(0, zp, zp + 8);
          }
          return 0n;
        }
        case 174: case 175: case 176: case 177: return 0n; // getuid, geteuid, getgid, getegid
        case 214: { if (x0 >= this.brk0 && x0 <= BRK_LIMIT) { if (x0 > this.brkCur) { this.ensure(x0); this.u8.fill(0, this.brkCur, x0); } this.brkCur = x0; } return B(this.brkCur); } // brk
        case 215: { // munmap
          if ((x0 & 4095) !== 0 || x1 <= 0) return B(E.INVAL);
          this.mmapAlloc.unmap(x0, x1);
          // a library that was mapped only to read it, or that the dynamic linker gave up on
          this.reserved = this.reserved.filter((r) => {
            r.pages.unmap(x0, x1);
            if (r.pages.live().length) return true;
            if (r.inArena) { this.codeArena.release(r.addr); this.codeTop = this.codeArena.top(); }
            return false;
          });
          this.mmapTop = this.mmapAlloc.highestEnd();
          return 0n;
        }
        // mremap: libc falls back to mmap + copy. musl's pthread_getattr_np walks down the main stack
        // until the error is no longer ENOMEM, so pages below the stack have to report EFAULT.
        case 216: return B(x0 >= BRK_LIMIT && x0 < STACK_TOP - STACK_SIZE ? E.FAULT : E.NOMEM);
        case 222: return B(this.mmap(x0, x1, u32(a2), u32(a3), i32(a4), Number(u64(a5))));
        case 261: { // prlimit64
          const pid = i32(a0), res = u32(a1);
          if (pid !== 0 && pid !== 1) return B(E.SRCH);
          if (a3 !== 0n) {
            const p = checkGuestRange(u8, a3, 16); if (p < 0) return B(p);
            const RLIM_INF = 0xffffffffffffffffn;
            if (res === 3) { dv.setBigUint64(p, BigInt(STACK_SIZE), true); dv.setBigUint64(p + 8, RLIM_INF, true); }
            else if (res === 7) { dv.setBigUint64(p, 1024n, true); dv.setBigUint64(p + 8, 65536n, true); }
            else { dv.setBigUint64(p, RLIM_INF, true); dv.setBigUint64(p + 8, RLIM_INF, true); }
          }
          return 0n;
        }
        case 278: { // getrandom(buf, buflen, flags)
          const fl = u32(a2);
          if (fl & ~(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE)) return B(E.INVAL);
          const len = Number(u64(a1));
          const p = checkGuestRange(u8, a0, len); if (p < 0) return B(p);
          if (len > 0) this.fillRandom(u8.subarray(p, p + len));
          return B(len);
        }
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
    const n = Number(pc); const l = this.loaded.find((l) => n >= l.lo && n < l.hi);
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
      const off = Number(edv.getBigUint64(o + 8, true)), va = Number(edv.getBigUint64(o + 16, true));
      const fsz = Number(edv.getBigUint64(o + 32, true)), msz = Number(edv.getBigUint64(o + 40, true));
      if (va < 0 || msz < 0 || fsz < 0 || fsz > msz || va + msz > 0x1_0000_0000) {
        throw new Fatal(`static ELF PT_LOAD out of 32-bit address space: va=0x${va.toString(16)} msz=0x${msz.toString(16)}`);
      }
      if (off < 0 || off + fsz > elf.length) {
        throw new Fatal(`static ELF PT_LOAD out of file bounds: off=0x${off.toString(16)} fsz=0x${fsz.toString(16)}`);
      }
      if (firstLoad === null) firstLoad = va - off;
      this.ensure(va + msz);
      this.u8.fill(0, va, va + msz);
      this.u8.set(elf.subarray(off, off + fsz), va);
      if (va + msz > MMAP_BASE) this.mmapAlloc.mapFixed(va, msz, false, PROT_READ | PROT_WRITE | PROT_EXEC);
    }
    this.mmapTop = this.mmapAlloc.highestEnd();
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
    sp -= 16; const rnd = sp; this.fillRandom(this.u8.subarray(rnd, rnd + 16));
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
   * and the switch happens after the current stack has suspended or exited.
   *
   * A thread reading an asynchronous stdin is suspended until the platform has data, and the others go on. They then
   * leave the event loop a turn every IO_SLICE_MS, without which the data would never arrive, and timed waits last
   * their real time instead of expiring as soon as nothing else can run. A timed wait that is over always ends at the
   * next switch or poll, no matter how many other threads can run. */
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
    const blocked: { addr: number; mask: number; deadline?: number; resume: (v: bigint) => void }[] = [];
    let ctid = 0;
    let inIo = 0, idle = false, ended = false, sliceEnd = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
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
        /** index of the timed wait that ends first, or -1 */
        const earliest = () => blocked.reduce((k, b, i) => b.deadline !== undefined && (k < 0 || b.deadline < blocked[k].deadline!) ? i : k, -1);
        const expire = (k: number) => { const [b] = blocked.splice(k, 1); ready.push(() => b.resume(BigInt(E.TIMEDOUT))); };
        /** make the threads runnable whose timed wait is over */
        const expireDue = () => {
          for (let k = earliest(); k >= 0 && blocked[k].deadline! <= this.timerMs(); k = earliest()) expire(k);
        };
        const next = () => {
          if (ended) return;
          idle = false; clearTimeout(timer);
          try {
            this.refresh();
            expireDue();
            const t = this.pending.pop();
            if (t) {
              this.setRegFile(t.regs); this.tid = t.tid; ctid = t.ctid; this.altStack = undefined;
              this.sigMask = t.sigMask; this.sigPending = 0n;
              begin(); return;
            }
            const resume = ready.shift();
            if (resume) { resume(); return; }
            const k = earliest();
            if (k >= 0) {
              const ms = blocked[k].deadline! - this.timerMs();
              if (this.virtualNs !== undefined) this.sleepMs(ms);
              else if (inIo && ms > 0) { idle = true; timer = setTimeout(next, Math.min(ms, MAX_TIMER_MS)); return; }
              // With nothing else to run and no input to wait for, a timed wait on the real clock expires early.
              expire(k); ready.shift()!(); return;
            }
            if (inIo) { idle = true; return; }
            if (blocked.length === 0) { resolve(this.mainExitCode); return; }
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
        /** remember the running thread; the result makes it the running thread again */
        const save = () => {
          const regs = this.regFile(), tid = this.tid, clear = ctid, alt = this.altStack;
          const smask = this.sigMask, spend = this.sigPending;
          return () => {
            this.setRegFile(regs); this.tid = tid; ctid = clear; this.altStack = alt;
            this.sigMask = smask; this.sigPending = spend;
          };
        };
        /** switch threads once the current stack has suspended */
        const schedule = (turn = false) => {
          if (!inIo || !(turn || performance.now() >= sliceEnd)) { queueMicrotask(next); return; }
          setTimeout(() => { sliceEnd = performance.now() + IO_SLICE_MS; next(); }, 0);
        };
        const wait = (addr: number, timeoutMs: number | undefined, mask: number, turn = false) => new Promise<bigint>(done => {
          const restore = save();
          const resume = (v: bigint) => { restore(); done(v); };
          if (addr === -1) ready.push(() => resume(0n));
          else blocked.push({ addr, deadline: timeoutMs === undefined ? undefined : this.timerMs() + timeoutMs, mask, resume });
          schedule(turn);
        });
        const io = <T>(p: Promise<T>) => new Promise<T>((done, fail) => {
          const restore = save();
          const settle = (finish: () => void) => {
            inIo--;
            ready.push(() => { restore(); finish(); });
            if (idle) next();
          };
          inIo++;
          p.then((v) => settle(() => done(v)), (e) => settle(() => fail(e)));
          schedule();
        });
        const poll = (until?: number) => {
          // Yielding takes time too: otherwise a thread that yields until a timed wait ends would stop a virtual clock.
          if (this.virtualNs !== undefined && earliest() >= 0) this.virtualNs += this.o.clockStepNs || 1_000_000n;
          expireDue();
          if (until !== undefined && !inIo && !this.pending.length && !ready.length) {
            const k = earliest();
            if (k >= 0 && blocked[k].deadline! <= until) { this.sleepMs(blocked[k].deadline! - this.timerMs()); expire(k); }
          }
          if (this.pending.length || ready.length) return wait(-1, undefined, -1);
          // Alone: a thread that needs another one tries again after the event loop had a turn.
          if (inIo && (until !== undefined || performance.now() >= sliceEnd)) return wait(-1, undefined, -1, true);
          return undefined;
        };
        this.parked = { wake, wait, poll, io, inIo: () => inIo > 0 };
        begin();
      });
    } catch (e) { return this.onThrow(e); }
    finally { ended = true; clearTimeout(timer); this.parked = undefined; this.closeAll(); }
  }

  /** run under JSPI (sys may suspend) */
  async runAsync(): Promise<number> {
    const W = WebAssembly as unknown as { promising: (f: unknown) => () => Promise<void> };
    try { await W.promising(this.ex.run)(); return 0; } catch (e) { return this.onThrow(e); } finally { this.closeAll(); }
  }
  private closeAll() {
    for (const fd of [...this.fds.keys()]) { try { this.close(fd); } catch { /* ignore */ } }
    if (this.virtualNs !== undefined) this.o.fs?.useClock?.(undefined);
  }
  failure?: string;
  private onThrow(e: unknown): number {
    if (e instanceof GuestExit) return e.code;
    this.failure = String(e);
    const where = (a: bigint) => {
      const n = Number(a);
      const l = this.loaded.find((l) => n >= l.lo && n < l.hi) ?? this.lazyLibs.find((l) => !l.materialized && n >= l.lo && n < l.hi);
      return `0x${a.toString(16)}${l ? ` (${l.path}+0x${(n - l.base).toString(16)})` : ""}`;
    };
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
