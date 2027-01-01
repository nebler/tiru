// Regression tests for host plumbing that other tests build on.
//
//   cargo build --release && node tests/host-plumbing.ts      (needs zig and, for the .so cases, programs/alpine/root)
//
// fsync of directories reaching FsLike, the virtual clock, libraries linked by LLD with its default --rosegment
// layout, fchdir on O_PATH descriptors, rename onto "missing/", cooperative threads during an asynchronous stdin read,
// and the worker pool's module cache and cooperative jobs.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import path from "node:path";
import * as abi from "../host/abi.ts";
import { CODE_BASE, MMAP_BASE } from "../host/arena.ts";
import { LinuxHost, elfInfo, type FsLike, type HostOptions } from "../host/core.ts";
import { Lru } from "../host/lru.ts";
import { MemFs } from "../host/memfs.ts";
import { ModuleCache, nodeFs, rootProgram, runNode, runNodeCooperative, sleep, type Program } from "../host/node.ts";
import { createRunner } from "../host/runner.ts";

const repo = path.resolve(import.meta.dirname, "..");
const tiru = process.env.TIRU_BIN ?? path.join(repo, "target", "release", "tiru");
const alpine = path.join(repo, "programs", "alpine", "root");
fs.mkdirSync(path.join(repo, "out"), { recursive: true });
const dir = fs.mkdtempSync(path.join(repo, "out", "plumbing-"));
const pass = (what: string) => console.log(`PASS ${what}`);
const code = (want: string) => (e: unknown) => (e as { code?: string }).code === want;

async function exec(cmd: string, args: string[]): Promise<string> {
  const p = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
  let out = "", err = "";
  p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (err += d));
  const [status] = await once(p, "close");
  assert.equal(status, 0, `${cmd} ${args.join(" ")}\n${err}`);
  return out;
}
/** compile C for arm64 musl */
async function cc(name: string, src: string, ...flags: string[]): Promise<string> {
  const out = path.join(dir, name), c = `${out}.src.c`;
  fs.writeFileSync(c, src);
  await exec(process.env.ZIG ?? "zig", ["cc", "-target", "aarch64-linux-musl", "-O2", c, "-o", out, ...flags]);
  return out;
}
async function translate(elf: string, ...flags: string[]): Promise<Program> {
  const meta = JSON.parse(await exec(tiru, [elf, "-o", `${elf}.wasm`, ...flags]));
  return { mod: new WebAssembly.Module(fs.readFileSync(`${elf}.wasm`)), meta, elf: fs.readFileSync(elf), exePath: "/prog" };
}

/** a host without a guest program, driven by system call number; strings are placed in guest memory */
function bareHost(o: Partial<HostOptions>) {
  const host = new LinuxHost({ elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["t"], stdout: () => {}, ...o });
  host.u8 = new Uint8Array(1 << 16); host.dv = new DataView(host.u8.buffer);
  let at = 4096;
  const sys = (nr: number, ...args: (number | string)[]): number => {
    const a = args.map((v) => {
      if (typeof v === "number") return BigInt(v);
      const b = new TextEncoder().encode(v + "\0"); host.u8.set(b, at); at += b.length; return BigInt(at - b.length);
    });
    const r = host.sys(BigInt(nr), a[0] ?? 0n, a[1] ?? 0n, a[2] ?? 0n, a[3] ?? 0n, a[4] ?? 0n, a[5] ?? 0n);
    assert(!(r instanceof Promise)); return Number(r);
  };
  const cwd = () => { const n = sys(17, 64, 1024); return new TextDecoder().decode(host.u8.subarray(64, 64 + n - 1)); };
  return { host, sys, cwd };
}
const SYS = { mkdirat: 34, renameat: 38, fchdir: 50, openat: 56, close: 57, fstat: 80, fsync: 82, fdatasync: 83, utimensat: 88, nanosleep: 101, clock_gettime: 113, gettimeofday: 169, munmap: 215, mmap: 222 };
const CWD = abi.AT_FDCWD;

// ------------------------------------------------------------------ fsync(dirfd)
{
  const mem = new MemFs({ "/d/f": "x" });
  const synced: string[] = [];
  const names = new Map<number, string>();
  let fail: string | undefined;
  const sim = new Proxy(mem, {
    get(t, k) {
      if (k === "openSync") return (p: string, fl: number, mode?: number) => { const h = t.openSync(p, fl, mode); names.set(h, p); return h; };
      if (k === "fsyncSync") return (h: number) => { synced.push(names.get(h)!); if (fail) throw Object.assign(new Error(fail), { code: fail }); t.fsyncSync(h); };
      const v = Reflect.get(t, k, t); return typeof v === "function" ? v.bind(t) : v;
    },
  }) as FsLike;
  const { sys } = bareHost({ fs: sim, cwd: "/" });
  const d = sys(SYS.openat, CWD, "/d", abi.O_RDONLY | abi.O_DIRECTORY), f = sys(SYS.openat, CWD, "/d/f", abi.O_RDWR);
  assert.equal(sys(SYS.fsync, f), 0);
  assert.equal(sys(SYS.fsync, d), 0);
  assert.equal(sys(SYS.fdatasync, d), 0);
  assert.deepEqual(synced, ["/d/f", "/d", "/d"]);
  // "cannot sync a directory" is not the guest's problem, an I/O error is; for a file both are
  fail = "EINVAL"; assert.equal(sys(SYS.fsync, d), 0); assert.equal(sys(SYS.fsync, f), abi.E.INVAL);
  fail = "EIO"; assert.equal(sys(SYS.fsync, d), abi.E.IO);
  assert.equal(sys(SYS.fsync, sys(SYS.openat, CWD, "/d", abi.O_PATH)), abi.E.BADF);

  const real = bareHost({ fs: nodeFs, cwd: dir });
  assert.equal(real.sys(SYS.fsync, real.sys(SYS.openat, CWD, ".", abi.O_RDONLY | abi.O_DIRECTORY)), 0);
  pass("fsync(dirfd) reaches FsLike (custom, MemFs, node:fs)");
}

// ------------------------------------------------------------------ fchdir
{
  fs.mkdirSync(path.join(dir, "usr/lib"), { recursive: true });
  fs.symlinkSync("lib", path.join(dir, "usr/link"));
  for (const confined of [true, false]) {
    const o = confined ? { root: dir } : { mounts: { "/usr": path.join(dir, "usr") } };
    const { sys, cwd } = bareHost({ fs: nodeFs, cwd: "/", ...o });
    const go = (p: string, fl: number) => sys(SYS.fchdir, sys(SYS.openat, CWD, p, fl));
    assert.equal(go("/usr/lib", abi.O_PATH | abi.O_DIRECTORY), 0); assert.equal(cwd(), "/usr/lib");
    assert.equal(go("/usr", abi.O_RDONLY | abi.O_DIRECTORY), 0); assert.equal(cwd(), "/usr"); // not the host path
    assert.equal(go("/usr/link", abi.O_PATH), 0);
    assert.equal(go("/usr/link", abi.O_PATH | abi.O_NOFOLLOW), abi.E.NOTDIR);
    // a directory opened relative to another descriptor keeps its guest path too
    const usr = sys(SYS.openat, CWD, "/usr", abi.O_RDONLY | abi.O_DIRECTORY);
    assert.equal(sys(SYS.fchdir, sys(SYS.openat, usr, "lib", abi.O_PATH | abi.O_DIRECTORY)), 0);
    assert.equal(cwd(), "/usr/lib");
  }
  const { sys } = bareHost({ fs: new MemFs({ "/f": "" }), cwd: "/" });
  assert.equal(sys(SYS.fchdir, sys(SYS.openat, CWD, "/f", abi.O_PATH)), abi.E.NOTDIR);
  assert.equal(sys(SYS.fchdir, 99), abi.E.BADF);
  pass("fchdir on O_PATH descriptors, with --root and with mounts");
}

// ------------------------------------------------------------------ rename(file, "missing/")
{
  const mem = new MemFs({ "/f": "x", "/d/k": "" });
  assert.throws(() => mem.renameSync("/f", "/missing/"), code("ENOTDIR"));
  assert.throws(() => mem.renameSync("/f", "/d/"), code("ENOTDIR"));
  assert.throws(() => mem.renameSync("/nope", "/missing/"), code("ENOENT"));
  mem.renameSync("/d", "/e/"); // a directory may have the slash
  assert.deepEqual(mem.readdirSync("/"), ["e", "f"]);
  fs.writeFileSync(path.join(dir, "f"), "x");
  for (const [fsx, cwd] of [[mem, "/"], [nodeFs, dir]] as [FsLike, string][]) {
    const { sys } = bareHost({ fs: fsx, cwd });
    assert.equal(sys(SYS.renameat, CWD, "f", CWD, "missing/"), abi.E.NOTDIR);
    assert.equal(sys(SYS.renameat, CWD, "f", CWD, "g"), 0);
    assert.equal(sys(SYS.mkdirat, CWD, "h", 0o755), 0);
    assert.equal(sys(SYS.renameat, CWD, "h", CWD, "i/"), 0);
  }
  pass('rename(file, "missing/") is ENOTDIR');
}

// ------------------------------------------------------------------ virtual clock, system call level
const T0 = 1_700_000_000_123_456_789n;
{
  const mem = new MemFs({ "/old": "" });
  const { host, sys } = bareHost({ fs: mem, cwd: "/", clockStartNs: T0, sleep: () => assert.fail("a virtual sleep must not block") });
  const ts = () => host.dv.getBigInt64(64, true) * 1_000_000_000n + host.dv.getBigInt64(72, true);
  const clock = (id: number) => { assert.equal(sys(SYS.clock_gettime, id, 64), 0); return ts(); };
  assert.equal(clock(abi.CLOCK_REALTIME), T0);
  assert.equal(clock(abi.CLOCK_MONOTONIC), T0 + 1_000_000n);
  assert.equal(sys(SYS.gettimeofday, 64, 0), 0);
  assert.equal(host.dv.getBigInt64(64, true) * 1_000_000n + host.dv.getBigInt64(72, true), (T0 + 2_000_000n) / 1000n);
  assert.equal(clock(abi.CLOCK_PROCESS_CPUTIME_ID), 3_000_000n);
  host.dv.setBigInt64(64, 3600n, true); host.dv.setBigInt64(72, 5n, true);
  assert.equal(sys(SYS.nanosleep, 64, 0), 0);
  const now = T0 + 4_000_000n + 3_600_000_000_005n;
  assert.equal(sys(SYS.openat, CWD, "/new", abi.O_CREAT | abi.O_WRONLY, 0o644), 3);
  assert.equal(mem.statSync("/new").mtimeMs, Number(now / 1_000_000n));
  assert.equal(sys(SYS.utimensat, CWD, "/old", 0, 0), 0); // UTIME_NOW
  assert.equal(mem.statSync("/old").mtimeMs, Number(now / 1_000_000n));
  assert.equal(clock(abi.CLOCK_REALTIME), now);

  const fixed = bareHost({ clockStartNs: 5n, clockStepNs: 0n });
  for (let i = 0; i < 2; i++) { fixed.sys(SYS.clock_gettime, 0, 64); assert.equal(fixed.host.dv.getBigInt64(72, true), 5n); }
  assert.throws(() => bareHost({ clockStartNs: 0n, clockStepNs: -1n }), RangeError);
  assert.equal(new MemFs({ "/a": "" }, Infinity, () => 42).statSync("/a").mtimeMs, 42);
  const real = bareHost({}), before = Date.now(); real.sys(SYS.clock_gettime, 0, 64);
  assert(Math.abs(Number(real.host.dv.getBigInt64(64, true)) * 1000 - before) < 5000); // the default is unchanged
  pass("virtual clock: system calls and MemFs times");
}

// ------------------------------------------------------------------ guests (compiled and translated in parallel)
const LIB = `
static int counter;
int data_tab[4] = {1, 2, 3, 4};
__attribute__((constructor)) static void init(void) { counter = 100; }
int bump(int n) { for (int i = 0; i < 4; i++) counter += data_tab[i] * n; return counter; }
`;
// argv: library, its PT_LOAD span, "map" or "load"
const LOADER = `
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
int main(int argc, char **argv) {
  size_t span = strtoul(argv[2], 0, 0);
  void *first = 0;
  for (int i = 0; i < 300; i++) { /* as data; 300 leaked spans of 200 KiB would fill the code arena */
    char head[256];
    int fd = open(argv[1], O_RDONLY);
    if (read(fd, head, sizeof head) != sizeof head) return 1;
    void *p = mmap(0, span, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED || memcmp(p, head, sizeof head)) return 2;
    if (first && p != first) return 3;
    first = p; munmap(p, span); close(fd);
  }
  if (!strcmp(argv[3], "map")) { puts("mapped"); return 0; }
  void *h = dlopen(argv[1], RTLD_NOW);
  if (!h) { puts(dlerror()); return 4; }
  int (*bump)(int) = (int (*)(int))dlsym(h, "bump");
  printf("%d", bump(1)); printf(" %d\\n", bump(2));
  return 0;
}`;
const CLOCK = `
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
static sem_t sem;
static void *worker(void *a) { struct timespec t = {5, 7}; nanosleep(&t, 0); return a; }
int main(void) {
  struct timespec t; struct timeval v; struct stat st; pthread_t th;
  for (int i = 0; i < 3; i++) { clock_gettime(i & 1, &t); printf("%ld.%09ld\\n", (long)t.tv_sec, t.tv_nsec); }
  gettimeofday(&v, 0); printf("%ld.%06ld %ld\\n", (long)v.tv_sec, (long)v.tv_usec, (long)clock());
  pthread_create(&th, 0, worker, 0); pthread_join(th, 0);
  sem_init(&sem, 0, 0); clock_gettime(CLOCK_REALTIME, &t); t.tv_sec += 60; printf("%d ", sem_timedwait(&sem, &t));
  clock_gettime(CLOCK_REALTIME, &t); printf("%ld.%09ld\\n", (long)t.tv_sec, t.tv_nsec);
  FILE *f = fopen("/log", "w"); fputs("x", f); fclose(f); stat("/log", &st);
  printf("%ld.%09ld %s", (long)st.st_mtim.tv_sec, st.st_mtim.tv_nsec, ctime(&st.st_mtim.tv_sec));
}`;
// A worker in a 50 ms sem_timedwait has to wake up although another thread can always run, or waits for it on a pipe.
// argv[1]: what the other thread does, argv[2]: "in" if the main thread reads stdin first
const TIMED = `
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <time.h>
#include <unistd.h>
static volatile int woke; static int p[2], ep; static long waited; static sem_t sem; static char mode;
static long now(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static void *timed(void *a) {
  struct timespec t; clock_gettime(CLOCK_REALTIME, &t);
  long from = t.tv_sec * 1000 + t.tv_nsec / 1000000;
  t.tv_nsec += 50000000; if (t.tv_nsec >= 1000000000) { t.tv_sec++; t.tv_nsec -= 1000000000; }
  while (sem_timedwait(&sem, &t) && errno != ETIMEDOUT) {}
  waited = now() - from; woke = 1; write(p[1], "x", 1);
  return a;
}
static void *other(void *a) {
  char c; struct epoll_event e;
  if (mode == 'y') while (!woke) sched_yield();
  if (mode == 'c') while (!woke) {}
  if (mode == 'p') read(p[0], &c, 1);
  if (mode == 'e') epoll_wait(ep, &e, 1, -1);
  if (mode == 'f') while (epoll_wait(ep, &e, 1, 20) == 0) {}
  return a;
}
int main(int argc, char **argv) {
  char b[8]; pthread_t t, u;
  mode = argv[1][0]; pipe(p); sem_init(&sem, 0, 0);
  struct epoll_event e = {EPOLLIN}; ep = epoll_create1(0); epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &e);
  pthread_create(&t, 0, timed, 0);
  if (argv[2][0] == 'i') {
    pthread_create(&u, 0, other, 0);
    read(0, b, sizeof b); printf("during read %d\\n", woke);
    pthread_join(u, 0);
  } else other(0);
  pthread_join(t, 0); printf("woke %s\\n", waited >= 49 && waited < 1000 ? "on time" : "at the wrong time");
  return 0;
}`;
// argv[1]: what the worker does while the main thread reads stdin
const REPL = `
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static volatile int stop; static volatile unsigned long n; static int p[2]; static sem_t sem, ping, pong; static char mode;
static void *worker(void *a) {
  char c;
  if (mode == 'p') { while (read(p[0], &c, 1) == 1) n++; return a; }
  if (mode == 'h') { for (int i = 0; i < 3; i++) { sem_wait(&ping); n++; sem_post(&pong); } return a; }
  while (!stop) {
    n++;
    struct timespec t = {0, 2000000};
    if (mode == 's') nanosleep(&t, 0);
    if (mode == 't') {
      clock_gettime(CLOCK_REALTIME, &t); t.tv_nsec += 2000000;
      if (t.tv_nsec >= 1000000000) { t.tv_sec++; t.tv_nsec -= 1000000000; }
      sem_timedwait(&sem, &t);
    }
  }
  return a;
}
int main(int argc, char **argv) {
  char b[64]; int r; pthread_t t;
  mode = argv[1][0]; pipe(p); sem_init(&sem, 0, 0); sem_init(&ping, 0, 0); sem_init(&pong, 0, 0);
  pthread_create(&t, 0, worker, 0);
  if (mode == 'h') for (int i = 0; i < 3; i++) { sem_post(&ping); sem_wait(&pong); }
  while ((r = read(0, b, sizeof b)) > 0) {
    printf("%.*s %d\\n", r - 1, b, n > 0); fflush(stdout);
    if (mode == 'p') write(p[1], "abc", 3);
    if (!memcmp(b, "stop", 4)) break;
  }
  stop = 1; close(p[1]); pthread_join(t, 0);
  puts("joined"); return 3;
}`;

const runner = createRunner(1);
try {
  const haveAlpine = fs.existsSync(path.join(alpine, "lib", "ld-musl-aarch64.so.1"));
  const [lib, loader, clockElf, repl, timedElf] = await Promise.all([
    cc("libro.so", LIB, "-shared", "-fPIC"),
    cc("loader", LOADER, "-dynamic"),
    cc("clock", CLOCK, "-static"),
    cc("repl", REPL, "-static"),
    cc("timed", TIMED, "-static"),
  ]);
  const [clockSync, clockCoop, replCoop, timedCoop] = await Promise.all([
    translate(clockElf), (async () => { fs.copyFileSync(clockElf, `${clockElf}2`); return translate(`${clockElf}2`, "--cooperative"); })(),
    translate(repl, "--cooperative"), translate(timedElf, "--cooperative"),
  ]);

  // ---------------------------------------------------------------- virtual clock, whole programs
  for (const [name, prog, run] of [["nested", clockSync, runNode], ["cooperative", clockCoop, runNodeCooperative]] as const) {
    const outputs: string[] = [];
    for (let i = 0; i < 2; i++) {
      const mem = new MemFs();
      const t = performance.now();
      const r = await run(prog, { argv: ["clock"], cwd: "/", extra: { fs: mem, clockStartNs: T0, deterministicRng: true } });
      assert.equal(r.code, 0, r.stderr.toString());
      assert(performance.now() - t < 4000, "65 virtual seconds must not take real time");
      outputs.push(r.stdout.toString() + mem.statSync("/log").mtimeMs);
      await new Promise((done) => setTimeout(done, 20)); // a different real time for the second run
    }
    assert.equal(outputs[0], outputs[1]);
    const lines = outputs[0].split("\n");
    assert.deepEqual(lines.slice(0, 3), ["1700000000.123456789", "1700000000.124456789", "1700000000.125456789"], name);
    assert.match(lines[4], /^-1 1700000065\./, `${name}: 5 s asleep and a 60 s timeout have passed`);
  }
  pass("virtual clock: identical output across runs, sleeps and timeouts take no real time");

  // ---------------------------------------------------------------- libraries linked by LLD
  const info = elfInfo(fs.readFileSync(lib));
  const first = info.loads.reduce((a, b) => (a.va < b.va ? a : b));
  assert(!first.exec && info.loads.some((l) => l.exec), "zig's LLD no longer separates read-only data: this test needs --rosegment");
  const span = Math.ceil(Math.max(...info.loads.map((l) => l.va + l.msz)) / 4096) * 4096;
  {
    const { host, sys } = bareHost({ fs: nodeFs, cwd: dir });
    Object.assign(host, { mem: new WebAssembly.Memory({ initial: 4096, maximum: 65536 }), regs: [] }); // as in bootDynamic
    host.u8 = new Uint8Array(host.mem.buffer); host.dv = new DataView(host.mem.buffer);
    const fd = sys(SYS.openat, CWD, "libro.so", abi.O_RDONLY);
    const map = () => sys(SYS.mmap, 0, span, abi.PROT_READ, abi.MAP_PRIVATE, fd, 0);
    const at = map(), page = 4096;
    const free = () => assert.deepEqual(host.codeArena.occupied(), []), held = () => assert.equal(host.codeArena.occupied().length, 1);
    assert.equal(at, CODE_BASE); held();
    assert.equal(sys(SYS.munmap, at, span - 1), 0); free(); // the length is rounded up to pages
    for (const parts of [[[0, page], [page, span - page]], [[2 * page, span], [0, 2 * page]], [[page, page], [0, 2 * page], [page, span]]]) {
      assert.equal(map(), at);
      for (const [off, len] of parts) { held(); assert.equal(sys(SYS.munmap, at + off, len), 0); }
      free();
    }
    assert.equal(map(), at);
    sys(SYS.munmap, at, page);
    assert.equal(sys(SYS.mmap, at, page, abi.PROT_READ, abi.MAP_PRIVATE | abi.MAP_ANONYMOUS | abi.MAP_FIXED, -1, 0), at);
    sys(SYS.munmap, at + page, span - page); held(); // the first page is in use again
    sys(SYS.munmap, at, page); free();

    // a full arena: reading the library still works, loading it fails cleanly
    while (host.codeArena.alloc(65536, "full") !== null) { /* fill */ }
    const data = map();
    assert(data >= MMAP_BASE, `mapped at ${data}`);
    const file = fs.readFileSync(lib);
    assert(file.equals(host.u8.subarray(data, data + file.length)));
    const text = info.loads.find((l) => l.exec)!;
    const exec = () => sys(SYS.mmap, data + (text.va & -page), page, abi.PROT_READ | abi.PROT_EXEC, abi.MAP_PRIVATE | abi.MAP_FIXED, fd, text.off & -page);
    assert.equal(exec(), abi.E.NOMEM);
    pass("reserved library spans: partial munmap, full code arena");
  }
  if (!haveAlpine) console.log("SKIP shared library cases: programs/alpine/root missing (node programs/alpine.ts)");
  else {
    const cache = new ModuleCache();
    const root = { ...rootProgram(alpine, "/usr/bin/lua5.4", cache), exePath: loader, elf: fs.readFileSync(loader) };
    const main = cache.load(root.elf, loader);
    for (const lazy of [true, false]) {
      for (const what of ["map", "load"]) {
        const loads: string[] = [];
        const prog: Program = { ...root, ...main, loadModule: (elf, p) => { loads.push(path.basename(p)); return cache.load(elf, p); } };
        const r = runNode(prog, { argv: [loader, lib, String(span), what], cwd: dir, extra: { lazy } });
        const label = `${what}, lazy=${lazy}`;
        assert.equal(r.stdout.toString(), what === "map" ? "mapped\n" : "110 130\n", `${label}: ${r.stderr}`);
        assert.equal(r.code, 0, label);
        assert.deepEqual(loads.filter((l) => l === "libro.so"), what === "map" ? [] : ["libro.so"], label);
        const placed = r.host.codeArena.occupied().filter((s) => s.label === lib);
        assert.equal(placed.length, what === "map" ? 0 : 1, label);
        if (what === "load") assert(placed[0].lo >= CODE_BASE && placed[0].hi < MMAP_BASE);
      }
    }
    pass("dlopen of an LLD --rosegment library; mapping its whole span read-only does not translate it");

    const py = `
import mmap
with open('/usr/lib/libbz2.so.1', 'rb') as f:
    data = f.read()
    m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
    print(m[:4], m[:] == data)
`;
    const loads: string[] = [], mapped: string[] = [];
    const python = rootProgram(alpine, "/usr/bin/python3", cache);
    python.loadModule = (elf, p) => { loads.push(path.basename(p)); return cache.load(elf, p); };
    const r = runNode(python, { argv: ["python3", "-c", py], extra: { onLoadLib: (l) => mapped.push(path.basename(l.path)) } });
    assert.equal(r.stdout.toString(), "b'\\x7fELF' True\n", r.stderr.toString());
    const st = r.host.lazyStats();
    for (const names of [loads, mapped, st.deferredLibs, st.materializedLibs]) assert(!names.some((n) => n.includes("libbz2")), String(names));
    pass("Python's read-only mmap of libbz2.so.1 does not translate it");
  }

  // ---------------------------------------------------------------- cooperative threads during read(0)
  const session = async (mode: string, delay: number, extra: Partial<HostOptions> = {}) => {
    const lines = ["one\n", "stop\n"];
    let open = 0, out = "";
    const host = new LinuxHost({
      ...replCoop, argv: ["repl", mode], sleep, stdout: (b) => { out += Buffer.from(b); }, ...extra,
      stdin: { read: async () => {
        assert.equal(++open, 1, "one read at a time");
        await new Promise((done) => setTimeout(done, delay));
        open--; return Buffer.from(lines.shift() ?? "");
      } },
    });
    const cpu = process.cpuUsage();
    let timer: NodeJS.Timeout;
    const late = new Promise<never>((_, fail) => { timer = setTimeout(() => fail(new Error(`${mode}: hangs, output ${JSON.stringify(out)}`)), 15000); });
    const exit = await Promise.race([host.runCooperative(replCoop.mod), late]).finally(() => clearTimeout(timer));
    const used = process.cpuUsage(cpu);
    return { exit, out, cpuMs: (used.user + used.system) / 1000 };
  };
  // a busy loop must leave the event loop room to deliver the input; the others switch in system calls
  for (const mode of ["compute", "sleep", "timed", "handshake"]) {
    const r = await session(mode, 40);
    assert.equal(r.out, "one 1\nstop 1\njoined\n", `${mode}: the worker has to run while the prompt is open`);
    assert.equal(r.exit, 3, mode);
  }
  // the worker waits on a pipe that only the reading thread fills: neither a deadlock error nor a hang
  assert.equal((await session("pipe", 40)).out, "one 0\nstop 1\njoined\n");
  // an open prompt with all workers waiting does not spin (the worker sleeps 2 ms at a time)
  const idle = await session("timed", 400);
  assert(idle.cpuMs < 600, `idle prompt used ${idle.cpuMs} ms CPU in 800 ms`);
  pass("cooperative threads run during an asynchronous stdin read");

  // ---------------------------------------------------------------- timed waits while other threads can run
  const timedRun = async (mode: string, where: "in" | "-", delay: number, extra: Partial<HostOptions> = {}) => {
    let out = "", timer: NodeJS.Timeout;
    const put = (b: Uint8Array) => { out += Buffer.from(b); };
    const host = new LinuxHost({
      ...timedCoop, argv: ["timed", mode, where], sleep, stdout: put, stderr: put, ...extra,
      // also ends a guest that never lets the event loop run, which a timer could not
      limits: { memory: 768 << 20, output: 65536, calls: 3_000_000, unsupported() {} },
      stdin: { read: () => new Promise((done) => setTimeout(() => done(Buffer.from("x")), delay)) },
    });
    const late = new Promise<string>((done) => { timer = setTimeout(() => done("hangs"), 8000); });
    const exit = await Promise.race([host.runCooperative(timedCoop.mod), late]).finally(() => clearTimeout(timer));
    return `${exit} ${out}`;
  };
  for (const mode of ["yield", "compute", "pipe", "epoll", "finite epoll"]) {
    assert.equal(await timedRun(mode, "-", 0), "0 woke on time\n", mode);
    assert.equal(await timedRun(mode, "in", 200), "0 during read 1\nwoke on time\n", `${mode}, stdin open`);
    // stdin returns first: what is left are the timed wait and a thread that depends on it
    assert.equal(await timedRun(mode, "in", 10), "0 during read 0\nwoke on time\n", `${mode}, stdin done`);
    // a yielding thread must not stop a virtual clock, also one that only sleeps advance
    for (const clockStepNs of [undefined, 0n]) {
      assert.equal(await timedRun(mode, "-", 0, { clockStartNs: T0, clockStepNs }), "0 woke on time\n", `${mode}, virtual clock, step ${clockStepNs}`);
    }
  }
  pass("timed waits expire while other threads yield, compute or wait for them");

  // ---------------------------------------------------------------- worker pool
  const lru = new Lru<number>(64, 1000);
  for (let i = 0; i < 64; i++) lru.set(`m${i}`, i, 10);
  assert.equal(lru.get("m0"), 0); // used again: m1 is now the oldest
  lru.set("m64", 64, 10);
  assert.deepEqual([lru.get("m0"), lru.get("m1"), lru.length, lru.size], [0, undefined, 64, 640]);
  lru.set("big", 1, 900); // evicts by size until it fits
  assert.deepEqual([lru.length, lru.size, lru.get("m0"), lru.get("m2")], [11, 1000, 0, undefined]);
  lru.set("big", 2, 100); // replacing does not count twice
  assert.deepEqual([lru.length, lru.size, lru.get("big")], [11, 200, 2]);
  pass("module cache: 64 entries, least recently used first");

  const job = { program: repl, args: ["handshake"], stdin: Buffer.from("stop\n") };
  const nested = await runner.run(job);
  assert.equal(nested.code, 70); assert.match(nested.stderr.toString(), /no runnable thread/);
  const coop = await runner.run({ ...job, cooperative: true });
  assert.equal(coop.stdout.toString(), "stop 1\njoined\n", coop.stderr.toString()); assert.equal(coop.code, 3);
  assert.equal((await runner.run(job)).code, 70, "the two translations are cached separately");
  const pic = await runner.run({ program: loader, cooperative: true });
  assert.equal(pic.code, 125); assert.match(pic.stderr.toString(), /static/);
  pass("worker pool runs cooperative jobs");
} finally {
  await runner.close();
  fs.rmSync(dir, { recursive: true, force: true });
}
console.log("host-plumbing.ts: PASS");
