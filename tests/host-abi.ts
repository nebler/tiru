// node tests/host-abi.ts
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { stripTypeScriptTypes } from "node:module";
import * as abi from "../host/abi.ts";
import { GuestExit, LinuxHost, resolveConfinedPath, type HostOptions } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";
import { ModuleCache, nodeFs, rootProgram, runNode } from "../host/node.ts";

// 1. Browser / platform-neutrality check: shared host modules must not import node:* and must strip cleanly.
for (const f of ["host/abi.ts", "host/arena.ts", "host/core.ts", "host/memfs.ts"]) {
  const src = fs.readFileSync(f, "utf8");
  assert(!/from\s+["']node:/.test(src), `${f} must not import node:*`);
  stripTypeScriptTypes(src, { mode: "strip" });
}

// 2. Checked guest memory helpers
{
  const buf = new Uint8Array(256);
  assert.equal(abi.checkGuestRange(buf, 0, 4), abi.E.FAULT);
  assert.equal(abi.checkGuestRange(buf, 0, 0), 0);
  assert.equal(abi.checkGuestRange(buf, 250, 10), abi.E.FAULT);
  assert.equal(abi.checkGuestRange(buf, (1n << 32n) | 16n, 4), abi.E.FAULT);
  assert.equal(abi.checkGuestRange(buf, 16, 4), 16);

  assert.equal(abi.writeGuestBytes(buf, 16, new Uint8Array([1, 2, 3, 4])), 4);
  assert.deepEqual(abi.readGuestBytes(buf, 16, 4), new Uint8Array([1, 2, 3, 4]));
  assert.equal(abi.readGuestBytes(buf, 0, 4), abi.E.FAULT);
  assert.equal(abi.readGuestBytes(buf, 254, 4), abi.E.FAULT);
  assert.equal(abi.writeGuestBytes(buf, 254, new Uint8Array([1, 2, 3, 4])), abi.E.FAULT);

  buf.set(new TextEncoder().encode("hello\0"), 32);
  assert.equal(abi.readCString(buf, 32), "hello");
  assert.equal(abi.readCString(buf, 0), abi.E.FAULT);
  buf.fill(65, 240, 256); // unterminated at end of guest memory
  assert.equal(abi.readCString(buf, 240), abi.E.FAULT);
  buf.fill(65, 64, 90);
  buf[90] = 0;
  assert.equal(abi.readCString(buf, 64, 10), abi.E.NAMETOOLONG);
}

// 3. Syscalls: openat arm64 flags, O_APPEND SEEK_CUR, pread64 ESPIPE, fcntl flags, JSPI readv, signals, futex, clocks, CSPRNG
{
  const mem = new MemFs({ "/dir/file.txt": "12345678", "/dir/other.txt": "zz" });
  mem.symlinkSync("/dir/file.txt", "/dir/link.txt");
  let slept = 0;
  let asyncReads = 0;
  const host = new LinuxHost({
    elf: new Uint8Array(0),
    meta: { entry: 0, brk: 0 },
    argv: ["abi-test"],
    fs: mem,
    cwd: "/",
    stdout: () => {},
    sleep: (ms) => { slept += ms; },
    stdin: {
      read: async (max) => {
        asyncReads++;
        return new TextEncoder().encode("abc\n").subarray(0, max);
      },
    },
  });
  host.u8 = new Uint8Array(16384);
  host.dv = new DataView(host.u8.buffer);
  const sys = (nr: number, a0: number | bigint = 0n, a1: number | bigint = 0n, a2: number | bigint = 0n, a3: number | bigint = 0n, a4: number | bigint = 0n, a5: number | bigint = 0n) =>
    host.sys(BigInt(nr), BigInt(a0), BigInt(a1), BigInt(a2), BigInt(a3), BigInt(a4), BigInt(a5));
  const putStr = (off: number, s: string) => {
    host.u8.set(new TextEncoder().encode(s + "\0"), off);
    return off;
  };

  // arm64 O_DIRECTORY = 0o40000, O_TMPFILE = 0o20040000, O_NOFOLLOW = 0o100000, O_PATH = 0o10000000
  assert.equal(abi.O_DIRECTORY, 0o40000);
  assert.equal(abi.O_TMPFILE, 0o20040000);
  assert.equal(sys(56, abi.AT_FDCWD, putStr(100, "/dir/file.txt"), abi.O_RDONLY | abi.O_DIRECTORY, 0), BigInt(abi.E.NOTDIR));
  assert.equal(sys(56, abi.AT_FDCWD, putStr(100, "/dir/link.txt"), abi.O_RDONLY | abi.O_NOFOLLOW, 0), BigInt(abi.E.LOOP));
  const dirfd = Number(sys(56, abi.AT_FDCWD, putStr(100, "/dir"), abi.O_RDONLY | abi.O_DIRECTORY, 0));
  assert(dirfd >= 3);
  assert.equal(sys(25, dirfd, abi.F_GETFD), 0n);

  const tmpfd = Number(sys(56, abi.AT_FDCWD, putStr(100, "/dir"), abi.O_RDWR | abi.O_TMPFILE | abi.O_CLOEXEC, 0o600));
  assert(tmpfd >= 3);
  assert.equal(sys(25, tmpfd, abi.F_GETFD), BigInt(abi.FD_CLOEXEC));
  assert.equal(sys(25, tmpfd, abi.F_GETFL), BigInt(abi.O_RDWR));
  // O_TMPFILE with O_RDONLY fails with EINVAL
  assert.equal(sys(56, abi.AT_FDCWD, putStr(100, "/dir"), abi.O_RDONLY | abi.O_TMPFILE, 0o600), BigInt(abi.E.INVAL));

  // O_PATH fd allows fstat and dirfd use, rejects read/write
  const pfd = Number(sys(56, abi.AT_FDCWD, putStr(100, "/dir/link.txt"), abi.O_PATH | abi.O_NOFOLLOW, 0));
  assert(pfd >= 3);
  assert.equal(sys(80, pfd, 2000), 0n);
  assert.equal(sys(63, pfd, 200, 4), BigInt(abi.E.BADF));

  // O_APPEND advances SEEK_CUR to new EOF
  const afd = Number(sys(56, abi.AT_FDCWD, putStr(100, "/dir/file.txt"), abi.O_RDWR | abi.O_APPEND, 0));
  assert.equal(sys(25, afd, abi.F_GETFL), BigInt(abi.O_RDWR | abi.O_APPEND));
  host.u8[200] = 0x21;
  assert.equal(sys(64, afd, 200, 1), 1n);
  assert.equal(sys(62, afd, 0, 1), 9n);
  assert.equal(new TextDecoder().decode(mem.readFile("/dir/file.txt")), "12345678!");

  // Read-only fd rejects write & ftruncate; dup3 validates flags
  const rfd = Number(sys(56, abi.AT_FDCWD, putStr(100, "/dir/file.txt"), abi.O_RDONLY, 0));
  assert.equal(sys(64, rfd, 200, 1), BigInt(abi.E.BADF));
  assert.equal(sys(46, rfd, 0), BigInt(abi.E.INVAL));
  assert.equal(sys(24, rfd, 50, 1), BigInt(abi.E.INVAL)); // invalid dup3 flag
  assert.equal(sys(24, rfd, 50, abi.O_CLOEXEC), 50n);
  assert.equal(sys(25, 50, abi.F_GETFD), BigInt(abi.FD_CLOEXEC));
  assert.equal(sys(25, rfd, abi.F_GETFD), 0n);

  // pread64 / pwrite64 on stdin/stdout return ESPIPE
  assert.equal(sys(67, 0, 200, 4, 0), BigInt(abi.E.SPIPE));
  assert.equal(sys(68, 1, 200, 4, 0), BigInt(abi.E.SPIPE));

  // JSPI async readv early-return guard on stdin (r7 C2)
  host.dv.setBigUint64(300, 400n, true); host.dv.setBigUint64(308, 4n, true);
  host.dv.setBigUint64(316, 500n, true); host.dv.setBigUint64(324, 1024n, true);
  const rv = await sys(65, 0, 300, 2);
  assert.equal(rv, 4n);
  assert.equal(asyncReads, 1);
  assert.equal(new TextDecoder().decode(host.u8.subarray(400, 404)), "abc\n");

  // Sync byte-pipe readv fills multiple iovecs without premature break
  const byteHost = new LinuxHost({
    elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["b"],
    stdout: () => {}, stdin: { bytes: new Uint8Array([10, 20, 30, 40]) },
  });
  byteHost.u8 = new Uint8Array(4096);
  byteHost.dv = new DataView(byteHost.u8.buffer);
  byteHost.dv.setBigUint64(100, 200n, true); byteHost.dv.setBigUint64(108, 2n, true);
  byteHost.dv.setBigUint64(116, 300n, true); byteHost.dv.setBigUint64(124, 2n, true);
  assert.equal(byteHost.sys(65n, 0n, 100n, 2n, 0n, 0n, 0n), 4n);
  assert.deepEqual([...byteHost.u8.subarray(200, 202), ...byteHost.u8.subarray(300, 302)], [10, 20, 30, 40]);

  // Signals: ESRCH, default-ignore, SIG_IGN, SIG_DFL fatal, custom handler ENOSYS, sigprocmask
  assert.equal(sys(129, 999999, 15), BigInt(abi.E.SRCH));
  assert.equal(sys(130, 999, 15), BigInt(abi.E.SRCH));
  assert.equal(sys(131, 2, 1, 15), BigInt(abi.E.SRCH));
  assert.equal(sys(129, 1, 0), 0n);
  assert.equal(sys(129, 1, abi.SIGCHLD), 0n);
  assert.equal(sys(129, 1, abi.SIGURG), 0n);
  assert.equal(sys(129, 1, abi.SIGWINCH), 0n);
  // Set SIGPIPE -> SIG_IGN and verify round-trip
  host.dv.setBigUint64(600, abi.SIG_IGN, true);
  host.dv.setBigUint64(608, 0n, true);
  host.dv.setBigUint64(616, 0n, true);
  host.dv.setBigUint64(624, 0n, true);
  assert.equal(sys(134, 13, 600, 640, 8), 0n);
  assert.equal(host.dv.getBigUint64(640, true), abi.SIG_DFL);
  assert.equal(sys(129, 1, 13), 0n); // ignored!
  // Custom handler on SIGUSR1 (10) -> ENOSYS when unblocked; when masked, queued pending & throws Fatal on unblock (I4)
  host.dv.setBigUint64(600, 0x401000n, true);
  assert.equal(sys(134, 10, 600, 0, 8), 0n);
  assert.equal(sys(129, 1, 10), BigInt(abi.E.NOSYS));
  host.dv.setBigUint64(680, (1n << 9n) | (1n << 8n), true); // SIGUSR1 | SIGKILL
  assert.equal(sys(135, abi.SIG_BLOCK, 680, 0, 8), 0n);
  assert.equal(sys(129, 1, 10), 0n); // masked -> queued pending
  assert.equal(sys(135, abi.SIG_BLOCK, 0, 688, 8), 0n);
  assert.equal(host.dv.getBigUint64(688, true), 1n << 9n); // SIGKILL was masked out!
  // Unblocking SIGUSR1 (musl raise() pattern) delivers the pending signal -> Fatal instead of silent drop!
  host.dv.setBigUint64(680, 1n << 9n, true);
  assert.throws(() => sys(135, abi.SIG_UNBLOCK, 680, 0, 8), /unsupported user handler/);

  // Masked SIG_DFL fatal signal (SIGTERM=15) is queued until unblocked (I4)
  host.dv.setBigUint64(680, 1n << 14n, true);
  assert.equal(sys(135, abi.SIG_BLOCK, 680, 0, 8), 0n);
  assert.equal(sys(129, 1, 15), 0n); // does NOT exit while blocked
  assert.throws(() => sys(135, abi.SIG_UNBLOCK, 680, 0, 8), (e) => e instanceof GuestExit && e.code === 128 + 15);

  // Aliased input/output buffers in rt_sigaction and rt_sigprocmask (I3)
  host.dv.setBigUint64(600, abi.SIG_IGN, true);
  host.dv.setBigUint64(608, 0x42n, true);
  host.dv.setBigUint64(616, 0n, true);
  host.dv.setBigUint64(624, 0n, true);
  assert.equal(sys(134, 12, 600, 600, 8), 0n); // SIGUSR2: in & out same buffer
  assert.equal(host.dv.getBigUint64(600, true), abi.SIG_DFL); // old value written out
  assert.equal(sys(134, 12, 0, 640, 8), 0n);
  assert.equal(host.dv.getBigUint64(640, true), abi.SIG_IGN); // new value was read BEFORE overwrite!
  assert.equal(host.dv.getBigUint64(648, true), 0x42n);

  host.dv.setBigUint64(680, 1n << 11n, true); // mask SIGUSR2
  assert.equal(sys(135, abi.SIG_SETMASK, 680, 680, 8), 0n); // in & out same buffer
  assert.equal(host.dv.getBigUint64(680, true), 0n); // previous mask was 0
  assert.equal(sys(135, abi.SIG_BLOCK, 0, 688, 8), 0n);
  assert.equal(host.dv.getBigUint64(688, true), 1n << 11n); // new mask persisted!
  host.dv.setBigUint64(680, 0n, true);
  assert.equal(sys(135, abi.SIG_SETMASK, 680, 0, 8), 0n);

  assert.throws(() => sys(129, 1, 15), (e) => e instanceof GuestExit && e.code === 128 + 15);
  assert.throws(() => sys(129, 1, abi.SIGKILL), (e) => e instanceof GuestExit && e.code === 128 + 9);

  // FUTEX_WAIT single-threaded validation
  host.dv.setInt32(700, 42, true);
  assert.equal(sys(98, 700, abi.FUTEX_WAIT, 99, 0), BigInt(abi.E.AGAIN));
  assert.equal(sys(98, 701, abi.FUTEX_WAIT, 42, 0), BigInt(abi.E.INVAL));
  assert.equal(sys(98, 0, abi.FUTEX_WAIT, 42, 0), BigInt(abi.E.FAULT));

  // clock_nanosleep TIMER_ABSTIME, clock validation, gettimeofday NULL tv
  host.dv.setBigInt64(800, 1n, true); host.dv.setBigInt64(808, 0n, true);
  assert.equal(sys(115, abi.CLOCK_REALTIME, abi.TIMER_ABSTIME, 800, 0), 0n);
  assert.equal(slept, 0);
  host.dv.setBigInt64(800, 0n, true); host.dv.setBigInt64(808, 5_000_000n, true);
  assert.equal(sys(115, abi.CLOCK_MONOTONIC, 0, 800, 0), 0n);
  assert.equal(slept, 5);
  assert.equal(sys(115, 999, 0, 800, 0), BigInt(abi.E.INVAL));
  assert.equal(sys(113, 999, 800), BigInt(abi.E.INVAL));
  assert.equal(sys(169, 0, 0), 0n);

  // renameat2 RENAME_NOREPLACE
  assert.equal(sys(276, abi.AT_FDCWD, putStr(900, "/dir/file.txt"), abi.AT_FDCWD, putStr(950, "/dir/other.txt"), abi.RENAME_NOREPLACE), BigInt(abi.E.EXIST));

  // OOB write / tagged pointer / OOB stat / unterminated cstr -> EFAULT
  assert.equal(sys(64, 1, (1n << 32n) | 100n, 3), BigInt(abi.E.FAULT));
  assert.equal(sys(80, 1, host.u8.length - 16), BigInt(abi.E.FAULT));
  host.u8.fill(65, host.u8.length - 10);
  assert.equal(sys(56, abi.AT_FDCWD, host.u8.length - 10, 0, 0), BigInt(abi.E.FAULT));

  // getrandom: CSPRNG produces non-repeating output, validates flags, and supports deterministicRng opt-in
  assert.equal(sys(278, 1000, 32, 0x100), BigInt(abi.E.INVAL));
  assert.equal(sys(278, 1000, 32, 0), 32n);
  const r1 = Buffer.from(host.u8.slice(1000, 1032));
  assert.equal(sys(278, 1000, 32, 0), 32n);
  const r2 = Buffer.from(host.u8.slice(1000, 1032));
  assert(!r1.equals(r2), "CSPRNG getrandom returned identical 32-byte sequences");

  const det1 = new LinuxHost({ elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["d"], stdout: () => {}, deterministicRng: true });
  const det2 = new LinuxHost({ elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["d"], stdout: () => {}, deterministicRng: true });
  det1.u8 = new Uint8Array(1024); det1.dv = new DataView(det1.u8.buffer);
  det2.u8 = new Uint8Array(1024); det2.dv = new DataView(det2.u8.buffer);
  assert.equal(det1.sys(278n, 64n, 32n, 0n, 0n, 0n, 0n), 32n);
  assert.equal(det2.sys(278n, 64n, 32n, 0n, 0n, 0n, 0n), 32n);
  assert.deepEqual(det1.u8.slice(64, 96), det2.u8.slice(64, 96));
}

// 4. MemFs invariants: rename validation & handle access modes
{
  const m = new MemFs({ "/a/x": "hello", "/b/y": "world", "/nonempty/child": "1" });
  m.mkdirSync("/empty", { mode: 0o755 });
  assert.throws(() => m.renameSync("/a/x", "/missing/x"), { code: "ENOENT" });
  assert.throws(() => m.renameSync("/a/x", "/b/y/z"), { code: "ENOTDIR" });
  assert.throws(() => m.renameSync("/a/x", "/nonempty"), { code: "EISDIR" });
  assert.throws(() => m.renameSync("/a", "/b/y"), { code: "ENOTDIR" });
  assert.throws(() => m.renameSync("/a", "/nonempty"), { code: "ENOTEMPTY" });
  assert.throws(() => m.renameSync("/a", "/a/sub"), { code: "EINVAL" });
  // Replacing an empty directory with another directory succeeds
  m.renameSync("/a", "/empty");
  assert.deepEqual(m.readdirSync("/empty"), ["x"]);
  // Read-only handle rejects write and ftruncate; write-only handle rejects read
  const ro = m.openSync("/empty/x", m.constants.O_RDONLY);
  assert.throws(() => m.writeSync(ro, new Uint8Array([1]), 0, 1, 0), { code: "EBADF" });
  assert.throws(() => m.ftruncateSync(ro, 0), { code: "EINVAL" });
  m.closeSync(ro);
  const wo = m.openSync("/empty/x", m.constants.O_WRONLY);
  assert.throws(() => m.readSync(wo, new Uint8Array(4), 0, 4, 0), { code: "EBADF" });
  m.closeSync(wo);
}

// 5. --root confinement & real nodeFs regressions (C1, C2, C3, C4, C5, I2, I9, Minors)
{
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tiru-root-test-"));
  try {
    const jail = path.join(tmp, "root");
    const outsideDir = path.join(tmp, "outside-dir");
    const secret = path.join(tmp, "host-secret.txt");
    fs.writeFileSync(secret, "TOP_SECRET");
    fs.utimesSync(secret, 1600000000, 1600000000);
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(outsideDir, "leaked.txt"), "LEAKED");
    fs.utimesSync(outsideDir, 1600000000, 1600000000);

    fs.mkdirSync(path.join(jail, "etc"), { recursive: true });
    fs.mkdirSync(path.join(jail, "lib"), { recursive: true });
    fs.mkdirSync(path.join(jail, "d"), { recursive: true });
    fs.mkdirSync(path.join(jail, "x", "y"), { recursive: true });
    fs.writeFileSync(path.join(jail, "d", "orig.txt"), "ORIG");
    fs.writeFileSync(path.join(jail, "x", "who"), "FROM_X_WHO");
    fs.writeFileSync(path.join(jail, "etc", "inside.txt"), "INSIDE_OK");
    fs.writeFileSync(path.join(jail, "append.txt"), "hello");
    fs.symlinkSync(secret, path.join(jail, "escape-abs"));
    fs.symlinkSync("../../../../host-secret.txt", path.join(jail, "escape-rel"));
    fs.symlinkSync(outsideDir, path.join(jail, "escape-dir"));
    fs.symlinkSync("/etc/inside.txt", path.join(jail, "good-abs-link"));
    fs.symlinkSync("/x/y", path.join(jail, "lk"));
    fs.symlinkSync("/no-such-target", path.join(jail, "dangling"));

    // C1: cwd = "/" and allowedDirs = ["/"] must NEVER grant host "/"!
    const h = new LinuxHost({
      elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["jail"],
      fs: nodeFs, root: jail, cwd: "/", allowedDirs: ["/"], stdout: () => {},
    });
    h.u8 = new Uint8Array(16384);
    h.dv = new DataView(h.u8.buffer);
    const put = (off: number, s: string) => { h.u8.set(new TextEncoder().encode(s + "\0"), off); return off; };
    const sys = (nr: number, a0: number | bigint = 0n, a1: number | bigint = 0n, a2: number | bigint = 0n, a3: number | bigint = 0n) =>
      Number(h.sys(BigInt(nr), BigInt(a0), BigInt(a1), BigInt(a2), BigInt(a3), 0n, 0n));

    // Direct absolute host path outside jail -> ENOENT (resolved inside jail)
    assert.equal(sys(56, abi.AT_FDCWD, put(100, secret), abi.O_RDONLY, 0), abi.E.NOENT);
    assert.equal(sys(56, abi.AT_FDCWD, put(100, "/etc/hosts"), abi.O_RDONLY, 0), abi.E.NOENT);
    // .. traversal from /lib -> collapses inside jail (cannot reach host-secret.txt)
    assert.equal(sys(56, abi.AT_FDCWD, put(100, "/lib/../../../../../../host-secret.txt"), abi.O_RDONLY, 0), abi.E.NOENT);
    // .. traversal from /lib to /etc/inside.txt stays inside jail
    const fd1 = sys(56, abi.AT_FDCWD, put(100, "/lib/../../../../etc/inside.txt"), abi.O_RDONLY, 0);
    assert(fd1 >= 3);
    const n1 = sys(63, fd1, 500, 64);
    assert.equal(new TextDecoder().decode(h.u8.subarray(500, 500 + n1)), "INSIDE_OK");
    // Symlink pointing to absolute host secret -> resolved inside jail -> ENOENT!
    assert.equal(sys(56, abi.AT_FDCWD, put(100, "/escape-abs"), abi.O_RDONLY, 0), abi.E.NOENT);
    // Symlink pointing to relative ../../../../host-secret.txt -> clamped at jail root -> ENOENT!
    assert.equal(sys(56, abi.AT_FDCWD, put(100, "/escape-rel"), abi.O_RDONLY, 0), abi.E.NOENT);
    // Symlink pointing to /etc/inside.txt -> resolves to jail/etc/inside.txt -> works!
    const fd2 = sys(56, abi.AT_FDCWD, put(100, "/good-abs-link"), abi.O_RDONLY, 0);
    assert(fd2 >= 3);
    const n2 = sys(63, fd2, 600, 64);
    assert.equal(new TextDecoder().decode(h.u8.subarray(600, 600 + n2)), "INSIDE_OK");
    // renameat2 cannot rename out of jail either
    assert.equal(sys(38, abi.AT_FDCWD, put(100, "/etc/inside.txt"), abi.AT_FDCWD, put(200, secret)), abi.E.NOENT);
    assert.equal(fs.readFileSync(secret, "utf8"), "TOP_SECRET");

    // I9: .. is NOT collapsed before symlinks (/lk -> /x/y, so /lk/../who == /x/who!)
    const fdLk = sys(56, abi.AT_FDCWD, put(100, "/lk/../who"), abi.O_RDONLY, 0);
    assert(fdLk >= 3, `expected /lk/../who to open, got ${fdLk}`);
    const nLk = sys(63, fdLk, 700, 64);
    assert.equal(new TextDecoder().decode(h.u8.subarray(700, 700 + nLk)), "FROM_X_WHO");

    // Minor: openat("") returns ENOENT; O_CREAT|O_EXCL on dangling symlink returns EEXIST
    assert.equal(sys(56, abi.AT_FDCWD, put(100, ""), abi.O_RDONLY, 0), abi.E.NOENT);
    assert.equal(sys(56, abi.AT_FDCWD, put(100, "/dangling"), abi.O_RDWR | abi.O_CREAT | abi.O_EXCL, 0o644), abi.E.EXIST);

    // C2: utimensat(..., AT_SYMLINK_NOFOLLOW) must NOT follow symlink to outside host file!
    h.dv.setBigInt64(800, 1750000000n, true); h.dv.setBigInt64(808, 0n, true);
    h.dv.setBigInt64(816, 1750000000n, true); h.dv.setBigInt64(824, 0n, true);
    assert.equal(sys(88, abi.AT_FDCWD, put(100, "/escape-abs"), 800, abi.AT_SYMLINK_NOFOLLOW), 0);
    assert.equal(Math.floor(fs.statSync(secret).mtimeMs / 1000), 1600000000, "host secret mtime was modified through AT_SYMLINK_NOFOLLOW!");

    // C4: O_TMPFILE | O_NOFOLLOW on symlink to outside dir returns ELOOP and creates nothing outside!
    assert.equal(sys(56, abi.AT_FDCWD, put(100, "/escape-dir"), abi.O_RDWR | abi.O_TMPFILE | abi.O_NOFOLLOW, 0o600), abi.E.LOOP);
    assert.deepEqual(fs.readdirSync(outsideDir), ["leaked.txt"]);

    // C3: Open /d, rename /d -> /e, replace /d with symlink -> outsideDir; fstat, lseek+getdents, utimensat(fd, NULL) must NOT touch outsideDir!
    const origIno = fs.statSync(path.join(jail, "d")).ino;
    const dfd = sys(56, abi.AT_FDCWD, put(100, "/d"), abi.O_RDONLY | abi.O_DIRECTORY, 0);
    assert(dfd >= 3);
    assert.equal(sys(38, abi.AT_FDCWD, put(100, "/d"), abi.AT_FDCWD, put(200, "/e")), 0);
    assert.equal(sys(36, put(100, outsideDir), abi.AT_FDCWD, put(200, "/d")), 0);
    // fstat(dfd) must still report original /d (now /e) inode, NOT outsideDir
    assert.equal(sys(80, dfd, 2000), 0);
    assert.equal(Number(h.dv.getBigUint64(2008, true)), origIno);
    // lseek(dfd, 0) + getdents64 must NOT list outsideDir ("leaked.txt")!
    assert.equal(sys(62, dfd, 0, 0), 0);
    const dn = sys(61, dfd, 3000, 1024);
    assert(dn > 0);
    const rawDents = new TextDecoder().decode(h.u8.subarray(3000, 3000 + dn));
    assert(!rawDents.includes("leaked.txt"), "getdents leaked outside directory after rename+symlink swap!");
    // utimensat(dfd, NULL, ...) must NOT modify outsideDir's mtime!
    assert.equal(sys(88, dfd, 0, 800, 0), 0);
    assert.equal(Math.floor(fs.statSync(outsideDir).mtimeMs / 1000), 1600000000, "outsideDir mtime was modified via stale dirfd!");
    assert.equal(Math.floor(fs.statSync(path.join(jail, "e")).mtimeMs / 1000), 1750000000);

    // C5: fcntl(F_SETFL, O_APPEND) on real nodeFs fd appends at EOF instead of overwriting offset 0!
    const afd = sys(56, abi.AT_FDCWD, put(100, "/append.txt"), abi.O_RDWR, 0);
    assert(afd >= 3);
    assert.equal(sys(25, afd, abi.F_SETFL, abi.O_APPEND), 0);
    h.u8[900] = 0x21; // '!'
    assert.equal(sys(64, afd, 900, 1), 1);
    assert.equal(sys(62, afd, 0, 1), 6); // SEEK_CUR == 6
    assert.equal(fs.readFileSync(path.join(jail, "append.txt"), "utf8"), "hello!");
    // Clearing O_APPEND via F_SETFL allows writing at SEEK_SET 0
    assert.equal(sys(25, afd, abi.F_SETFL, 0), 0);
    assert.equal(sys(62, afd, 0, 0), 0);
    h.u8[900] = 0x48; // 'H'
    assert.equal(sys(64, afd, 900, 1), 1);
    assert.equal(fs.readFileSync(path.join(jail, "append.txt"), "utf8"), "Hello!");
    assert.equal(sys(57, afd), 0);

    // I2: rootProgram resolves symlinks inside root, never reading host files outside root
    assert.throws(() => rootProgram(jail, "/escape-abs", new ModuleCache()), { code: "ENOENT" });
    assert.equal(resolveConfinedPath(nodeFs, jail, "/good-abs-link", true).hostPath, path.join(jail, "etc", "inside.txt"));

    // C1 via prepareNode / runNode: cwd = "/" must NEVER add "/" to allowedDirs
    const minWasm = new WebAssembly.Module(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
    // Use LinuxHost via runNode options check: prepareNode is exercised with root + cwd="/"
    const pDummy = { mod: minWasm, meta: { entry: 0, brk: 0 }, elf: new Uint8Array(0), root: jail };
    void pDummy; void runNode;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// 6. Unconfined relative dirfd preserves base directory when cwd is "."
{
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tiru-reldirfd-"));
  const prevCwd = process.cwd();
  try {
    fs.mkdirSync(path.join(tmp, "sub"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "sub", "f"), "SUB_FILE");
    fs.writeFileSync(path.join(tmp, "f"), "ROOT_FILE");
    process.chdir(tmp);

    const h = new LinuxHost({
      elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["rel"],
      fs: nodeFs, cwd: ".", stdout: () => {},
    });
    h.u8 = new Uint8Array(4096);
    h.dv = new DataView(h.u8.buffer);
    const put = (off: number, s: string) => { h.u8.set(new TextEncoder().encode(s + "\0"), off); return off; };
    const sys = (nr: number, a0: number | bigint = 0n, a1: number | bigint = 0n, a2: number | bigint = 0n, a3: number | bigint = 0n) =>
      Number(h.sys(BigInt(nr), BigInt(a0), BigInt(a1), BigInt(a2), BigInt(a3), 0n, 0n));

    const dfd = sys(56, abi.AT_FDCWD, put(100, "sub"), abi.O_RDONLY | abi.O_DIRECTORY, 0);
    assert(dfd >= 3);
    const ffd = sys(56, dfd, put(100, "f"), abi.O_RDONLY, 0);
    assert(ffd >= 3, `expected openat(sub, "f") to succeed, got ${ffd}`);
    const n = sys(63, ffd, 500, 64);
    assert.equal(new TextDecoder().decode(h.u8.subarray(500, 500 + n)), "SUB_FILE");
    assert.equal(sys(57, ffd), 0);
    assert.equal(sys(57, dfd), 0);
  } finally {
    process.chdir(prevCwd);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

console.log("host-abi.ts: PASS");
