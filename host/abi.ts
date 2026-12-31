// arm64 Linux ABI constants and checked guest memory helpers.
//
// Platform-neutral: no Node or DOM APIs (shared with browser builds).
// All constants match Linux uapi headers for aarch64 (arch/arm64/include/uapi/asm/* and include/uapi/asm-generic/*).

const dec = new TextDecoder();

/** Negative Linux errno values returned directly by syscalls. */
export const E = {
  PERM: -1,
  NOENT: -2,
  SRCH: -3,
  INTR: -4,
  IO: -5,
  NXIO: -6,
  TOOBIG: -7,
  NOEXEC: -8,
  BADF: -9,
  CHILD: -10,
  AGAIN: -11,
  NOMEM: -12,
  ACCES: -13,
  FAULT: -14,
  BUSY: -16,
  EXIST: -17,
  XDEV: -18,
  NODEV: -19,
  NOTDIR: -20,
  ISDIR: -21,
  INVAL: -22,
  NFILE: -23,
  MFILE: -24,
  NOTTY: -25,
  FBIG: -27,
  NOSPC: -28,
  SPIPE: -29,
  ROFS: -30,
  MLINK: -31,
  PIPE: -32,
  RANGE: -34,
  DEADLK: -35,
  NAMETOOLONG: -36,
  NOSYS: -38,
  NOTEMPTY: -39,
  LOOP: -40,
  NODATA: -61,
  OVERFLOW: -75,
  OPNOTSUPP: -95,
  TIMEDOUT: -110,
} as const;

export const ERRNO_MAP: Record<string, number> = {
  EPERM: E.PERM,
  ENOENT: E.NOENT,
  ESRCH: E.SRCH,
  EINTR: E.INTR,
  EIO: E.IO,
  ENXIO: E.NXIO,
  E2BIG: E.TOOBIG,
  ENOEXEC: E.NOEXEC,
  EBADF: E.BADF,
  ECHILD: E.CHILD,
  EAGAIN: E.AGAIN,
  EWOULDBLOCK: E.AGAIN,
  ENOMEM: E.NOMEM,
  EACCES: E.ACCES,
  EFAULT: E.FAULT,
  EBUSY: E.BUSY,
  EEXIST: E.EXIST,
  EXDEV: E.XDEV,
  ENODEV: E.NODEV,
  ENOTDIR: E.NOTDIR,
  EISDIR: E.ISDIR,
  EINVAL: E.INVAL,
  ENFILE: E.NFILE,
  EMFILE: E.MFILE,
  ENOTTY: E.NOTTY,
  EFBIG: E.FBIG,
  ENOSPC: E.NOSPC,
  ESPIPE: E.SPIPE,
  EROFS: E.ROFS,
  EMLINK: E.MLINK,
  EPIPE: E.PIPE,
  ERANGE: E.RANGE,
  EDEADLK: E.DEADLK,
  ENAMETOOLONG: E.NAMETOOLONG,
  ENOSYS: E.NOSYS,
  ENOTEMPTY: E.NOTEMPTY,
  ELOOP: E.LOOP,
  ENODATA: E.NODATA,
  EOVERFLOW: E.OVERFLOW,
  EOPNOTSUPP: E.OPNOTSUPP,
  ENOTSUP: E.OPNOTSUPP,
  ETIMEDOUT: E.TIMEDOUT,
};

/** Raised internally when a guest pointer or range is invalid; maps to E.FAULT in syscall dispatch. */
export class GuestFault extends Error {
  errno: number;
  constructor(errno: number = E.FAULT, msg = "EFAULT") {
    super(msg);
    this.errno = errno;
  }
}

export function errno(e: unknown, dflt: number = E.INVAL): number {
  if (e instanceof GuestFault) return e.errno;
  const c = (e as { code?: string })?.code;
  return c && ERRNO_MAP[c] !== undefined ? ERRNO_MAP[c] : dflt;
}

// ------------------------------------------------------------------ openat / fcntl (arm64 Linux)
export const O_ACCMODE = 0o3;
export const O_RDONLY = 0o0;
export const O_WRONLY = 0o1;
export const O_RDWR = 0o2;
export const O_CREAT = 0o100;
export const O_EXCL = 0o200;
export const O_NOCTTY = 0o400;
export const O_TRUNC = 0o1000;
export const O_APPEND = 0o2000;
export const O_NONBLOCK = 0o4000;
export const O_DSYNC = 0o10000;
// arm64-specific values (differ from x86_64!)
export const O_DIRECTORY = 0o40000;
export const O_NOFOLLOW = 0o100000;
export const O_DIRECT = 0o200000;
export const O_LARGEFILE = 0o400000;
export const O_CLOEXEC = 0o2000000;
export const O_PATH = 0o10000000;
export const O_TMPFILE = 0o20040000; // __O_TMPFILE (0o20000000) | O_DIRECTORY (0o40000)

export const AT_FDCWD = -100;
export const AT_SYMLINK_NOFOLLOW = 0x100;
export const AT_REMOVEDIR = 0x200;
export const AT_SYMLINK_FOLLOW = 0x400;
export const AT_EMPTY_PATH = 0x1000;

export const RENAME_NOREPLACE = 1;
export const RENAME_EXCHANGE = 2;
export const RENAME_WHITEOUT = 4;

export const F_DUPFD = 0;
export const F_GETFD = 1;
export const F_SETFD = 2;
export const F_GETFL = 3;
export const F_SETFL = 4;
export const F_GETLK = 5;
export const F_SETLK = 6;
export const F_SETLKW = 7;
export const F_DUPFD_CLOEXEC = 1030;
export const F_SETPIPE_SZ = 1031;
export const F_GETPIPE_SZ = 1032;
export const FD_CLOEXEC = 1;
export const F_RDLCK = 0;
export const F_WRLCK = 1;
export const F_UNLCK = 2;

// ------------------------------------------------------------------ stat / dirent
export const S_IFMT = 0o170000;
export const S_IFIFO = 0o010000;
export const S_IFCHR = 0o020000;
export const S_IFDIR = 0o040000;
export const S_IFBLK = 0o060000;
export const S_IFREG = 0o100000;
export const S_IFLNK = 0o120000;
export const S_IFSOCK = 0o140000;

export const DT_UNKNOWN = 0;
export const DT_FIFO = 1;
export const DT_CHR = 2;
export const DT_DIR = 4;
export const DT_BLK = 6;
export const DT_REG = 8;
export const DT_LNK = 10;
export const DT_SOCK = 12;

export function modeToDirentType(mode: number): number {
  switch (mode & S_IFMT) {
    case S_IFIFO: return DT_FIFO;
    case S_IFCHR: return DT_CHR;
    case S_IFDIR: return DT_DIR;
    case S_IFBLK: return DT_BLK;
    case S_IFREG: return DT_REG;
    case S_IFLNK: return DT_LNK;
    case S_IFSOCK: return DT_SOCK;
    default: return DT_UNKNOWN;
  }
}

// ------------------------------------------------------------------ mmap / mprotect / madvise
export const PROT_NONE = 0x0;
export const PROT_READ = 0x1;
export const PROT_WRITE = 0x2;
export const PROT_EXEC = 0x4;

export const MAP_SHARED = 0x01;
export const MAP_PRIVATE = 0x02;
export const MAP_TYPE = 0x0f;
export const MAP_FIXED = 0x10;
export const MAP_ANONYMOUS = 0x20;
export const MAP_FIXED_NOREPLACE = 0x100000;

export const MADV_NORMAL = 0;
export const MADV_RANDOM = 1;
export const MADV_SEQUENTIAL = 2;
export const MADV_WILLNEED = 3;
export const MADV_DONTNEED = 4;
export const MADV_FREE = 8;

// ------------------------------------------------------------------ signals
export const SIG_DFL = 0n;
export const SIG_IGN = 1n;
export const SIG_BLOCK = 0;
export const SIG_UNBLOCK = 1;
export const SIG_SETMASK = 2;

export const SIGKILL = 9;
export const SIGCHLD = 17;
export const SIGCONT = 18;
export const SIGSTOP = 19;
export const SIGURG = 23;
export const SIGWINCH = 28;
export const NSIG = 64;

/** Signals whose Linux default action is Ignore (or Continue, a no-op when not stopped). */
export const DEFAULT_IGNORE_SIGNALS: ReadonlySet<number> = new Set([SIGCHLD, SIGCONT, SIGURG, SIGWINCH]);

// ------------------------------------------------------------------ futex
export const FUTEX_WAIT = 0;
export const FUTEX_WAKE = 1;
export const FUTEX_REQUEUE = 3;
export const FUTEX_CMP_REQUEUE = 4;
export const FUTEX_WAIT_BITSET = 9;
export const FUTEX_WAKE_BITSET = 10;
export const FUTEX_PRIVATE_FLAG = 128;
export const FUTEX_CLOCK_REALTIME = 256;
export const FUTEX_CMD_MASK = 0x7f;

// ------------------------------------------------------------------ clocks & time
export const CLOCK_REALTIME = 0;
export const CLOCK_MONOTONIC = 1;
export const CLOCK_PROCESS_CPUTIME_ID = 2;
export const CLOCK_THREAD_CPUTIME_ID = 3;
export const CLOCK_MONOTONIC_RAW = 4;
export const CLOCK_REALTIME_COARSE = 5;
export const CLOCK_MONOTONIC_COARSE = 6;
export const CLOCK_BOOTTIME = 7;
export const CLOCK_REALTIME_ALARM = 8;
export const CLOCK_BOOTTIME_ALARM = 9;
export const CLOCK_TAI = 11;

export const TIMER_ABSTIME = 1;
export const UTIME_NOW = 0x3fffffff;
export const UTIME_OMIT = 0x3ffffffe;

export const VALID_CLOCKS: ReadonlySet<number> = new Set([
  CLOCK_REALTIME,
  CLOCK_MONOTONIC,
  CLOCK_PROCESS_CPUTIME_ID,
  CLOCK_THREAD_CPUTIME_ID,
  CLOCK_MONOTONIC_RAW,
  CLOCK_REALTIME_COARSE,
  CLOCK_MONOTONIC_COARSE,
  CLOCK_BOOTTIME,
  CLOCK_REALTIME_ALARM,
  CLOCK_BOOTTIME_ALARM,
  CLOCK_TAI,
]);

export const SLEEPABLE_CLOCKS: ReadonlySet<number> = new Set([
  CLOCK_REALTIME,
  CLOCK_MONOTONIC,
  CLOCK_PROCESS_CPUTIME_ID,
  CLOCK_BOOTTIME,
  CLOCK_REALTIME_ALARM,
  CLOCK_BOOTTIME_ALARM,
  CLOCK_TAI,
]);

// ------------------------------------------------------------------ poll / epoll / eventfd / random
export const POLLIN = 0x0001;
export const POLLPRI = 0x0002;
export const POLLOUT = 0x0004;
export const POLLERR = 0x0008;
export const POLLHUP = 0x0010;
export const POLLNVAL = 0x0020;
export const POLLRDNORM = 0x0040;
export const POLLWRNORM = 0x0100;
export const POLLRDHUP = 0x2000;

export const EPOLL_CLOEXEC = O_CLOEXEC;
export const EPOLL_CTL_ADD = 1;
export const EPOLL_CTL_DEL = 2;
export const EPOLL_CTL_MOD = 3;
export const EPOLLIN = 0x001;
export const EPOLLPRI = 0x002;
export const EPOLLOUT = 0x004;
export const EPOLLERR = 0x008;
export const EPOLLHUP = 0x010;
export const EPOLLRDHUP = 0x2000;
export const EPOLLEXCLUSIVE = 1 << 28;
export const EPOLLWAKEUP = 1 << 29;
export const EPOLLONESHOT = 1 << 30;
export const EPOLLET = 0x80000000;
/** On arm64 Linux, struct epoll_event is NOT packed: u32 events @ 0, pad @ 4, u64 data @ 8 (16 bytes). */
export const EPOLL_EVENT_SIZE = 16;

export const EFD_SEMAPHORE = 0o1;
export const EFD_NONBLOCK = O_NONBLOCK;
export const EFD_CLOEXEC = O_CLOEXEC;

export const GRND_NONBLOCK = 0x01;
export const GRND_RANDOM = 0x02;
export const GRND_INSECURE = 0x04;

export const IOV_MAX = 1024;
export const PATH_MAX = 4096;

// ------------------------------------------------------------------ ABI integer readers
export const i32 = (v: bigint): number => Number(BigInt.asIntN(32, v));
export const u32 = (v: bigint): number => Number(BigInt.asUintN(32, v));
export const i64 = (v: bigint): bigint => BigInt.asIntN(64, v);
export const u64 = (v: bigint): bigint => BigInt.asUintN(64, v);

// ------------------------------------------------------------------ Checked guest memory helpers
/**
 * Validate `[ptr, ptr + len)` against guest linear memory.
 * Returns the validated non-negative byte offset, or `E.FAULT` (-14) if invalid.
 * A zero-length range returns 0 (even for NULL) if `len === 0`; any non-zero access at address 0 or beyond `u8.length`
 * (including pointers with high bits set above 4 GiB) returns `E.FAULT`.
 */
export function checkGuestRange(u8: Uint8Array | undefined, ptr: number | bigint, len: number | bigint): number {
  const n = typeof len === "bigint" ? BigInt.asIntN(64, len) : BigInt(Math.trunc(len));
  if (n < 0n) return E.FAULT;
  if (n === 0n) return 0;
  if (!u8) return E.FAULT;
  const p = typeof ptr === "bigint" ? BigInt.asUintN(64, ptr) : ptr < 0 || !Number.isSafeInteger(ptr) ? -1n : BigInt(ptr);
  if (p <= 0n) return E.FAULT;
  const end = p + n;
  if (end > BigInt(u8.length)) return E.FAULT;
  return Number(p);
}

/**
 * Copy `len` bytes out of guest memory after bounds checking.
 * Returns a fresh `Uint8Array`, or `E.FAULT` (-14) on out-of-bounds / NULL access.
 */
export function readGuestBytes(u8: Uint8Array | undefined, ptr: number | bigint, len: number | bigint): Uint8Array | number {
  const n = typeof len === "bigint" ? BigInt.asIntN(64, len) : BigInt(Math.trunc(len));
  if (n < 0n) return E.FAULT;
  if (n === 0n) return new Uint8Array(0);
  const p = checkGuestRange(u8, ptr, n);
  if (p < 0) return p;
  return u8!.slice(p, p + Number(n));
}

/**
 * Copy `src` into guest memory after bounds checking.
 * Returns `src.length`, or `E.FAULT` (-14) on out-of-bounds / NULL access.
 */
export function writeGuestBytes(u8: Uint8Array | undefined, ptr: number | bigint, src: Uint8Array): number {
  if (src.length === 0) return 0;
  const p = checkGuestRange(u8, ptr, src.length);
  if (p < 0) return p;
  u8!.set(src, p);
  return src.length;
}

/**
 * Read a NUL-terminated UTF-8 C string from guest memory.
 * Returns the decoded string, `E.FAULT` (-14) if `ptr` is NULL/OOB or reaches the end of memory without NUL,
 * or `E.NAMETOOLONG` (-36) if no NUL appears within `maxLen` bytes.
 */
export function readCString(u8: Uint8Array | undefined, ptr: number | bigint, maxLen: number = PATH_MAX): string | number {
  if (!u8) return E.FAULT;
  const pBig = typeof ptr === "bigint" ? BigInt.asUintN(64, ptr) : ptr < 0 || !Number.isSafeInteger(ptr) ? -1n : BigInt(ptr);
  if (pBig <= 0n || pBig >= BigInt(u8.length)) return E.FAULT;
  const p = Number(pBig);
  const limit = Math.min(u8.length, p + maxLen + 1);
  let e = p;
  while (e < limit && u8[e] !== 0) e++;
  if (e === u8.length) return E.FAULT;
  if (u8[e] !== 0) return E.NAMETOOLONG;
  return dec.decode(u8.subarray(p, e));
}

/**
 * Read and validate a Linux `struct timespec` (16 bytes: i64 tv_sec, i64 tv_nsec).
 * Returns `{ sec, nsec }`, `E.FAULT` if unreadable, or `E.INVAL` if `tv_nsec` is outside `[0, 1e9)` or `tv_sec < 0`.
 */
export function readTimespec(
  u8: Uint8Array | undefined,
  dv: DataView | undefined,
  ptr: number | bigint,
  allowNegativeSec = false,
): { sec: bigint; nsec: bigint } | number {
  const p = checkGuestRange(u8, ptr, 16);
  if (p < 0) return p;
  const sec = dv!.getBigInt64(p, true);
  const nsec = dv!.getBigInt64(p + 8, true);
  if ((!allowNegativeSec && sec < 0n) || nsec < 0n || nsec >= 1_000_000_000n) return E.INVAL;
  return { sec, nsec };
}
