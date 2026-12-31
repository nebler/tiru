// node tests/host-epoll.ts
import assert from "node:assert/strict";
import * as abi from "../host/abi.ts";
import { LinuxHost } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";

const mem = new MemFs({ "/data.txt": "hello" });
const host = new LinuxHost({
  elf: new Uint8Array(0),
  meta: { entry: 0, brk: 0 },
  argv: ["epoll-test"],
  fs: mem,
  cwd: "/",
  stdout: () => {},
});
host.u8 = new Uint8Array(16384);
host.dv = new DataView(host.u8.buffer);
const sys = (nr: number, a0: number | bigint = 0n, a1: number | bigint = 0n, a2: number | bigint = 0n, a3: number | bigint = 0n, a4: number | bigint = 0n, a5: number | bigint = 0n) =>
  Number(host.sys(BigInt(nr), BigInt(a0), BigInt(a1), BigInt(a2), BigInt(a3), BigInt(a4), BigInt(a5)));
const putEvent = (off: number, events: number, data: bigint) => {
  host.dv.setUint32(off, events, true);
  host.dv.setUint32(off + 4, 0, true);
  host.dv.setBigUint64(off + 8, data, true);
  return off;
};
const readEvent = (off: number) => ({
  events: host.dv.getUint32(off, true),
  data: host.dv.getBigUint64(off + 8, true),
});

// 1. epoll_create1 flags & CLOEXEC
assert.equal(sys(20, 1), abi.E.INVAL);
const epfd = sys(20, abi.EPOLL_CLOEXEC);
assert(epfd >= 3);
assert.equal(sys(25, epfd, abi.F_GETFD), abi.FD_CLOEXEC);

// 2. Error handling on epoll_ctl and epoll_pwait
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, epfd, putEvent(100, abi.EPOLLIN, 1n)), abi.E.INVAL); // self
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, 999, putEvent(100, abi.EPOLLIN, 1n)), abi.E.BADF);
assert.equal(sys(21, epfd, abi.EPOLL_CTL_DEL, 1, 0), abi.E.NOENT);
assert.equal(sys(22, epfd, 200, 0, 0, 0, 0), abi.E.INVAL); // maxevents <= 0
assert.equal(sys(22, epfd, 0, 4, 0, 0, 0), abi.E.FAULT); // NULL events ptr
assert.equal(sys(22, epfd, 200, 4, 0, 100, 4), abi.E.INVAL); // wrong sigsetsize

// 3. Pipe + eventfd + regular file level-triggered readiness
assert.equal(sys(59, 64, abi.O_NONBLOCK), 0);
const pr = host.dv.getInt32(64, true);
const pw = host.dv.getInt32(68, true);
const efd = sys(19, 0, abi.EFD_NONBLOCK | abi.EFD_SEMAPHORE);
assert(efd >= 3);
host.u8.set(new TextEncoder().encode("/data.txt\0"), 120);
const fileFd = sys(56, abi.AT_FDCWD, 120, abi.O_RDONLY, 0);
assert(fileFd >= 3);

assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, pr, putEvent(100, abi.EPOLLIN, 0xaaaabbbbccccddddn)), 0);
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, pr, putEvent(100, abi.EPOLLIN, 1n)), abi.E.EXIST);
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, efd, putEvent(100, abi.EPOLLIN, 0x2222n)), 0);
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, fileFd, putEvent(100, abi.EPOLLIN, 0x3333n)), 0);

// Regular file is immediately ready; pipe and eventfd are not yet ready
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 1);
assert.deepEqual(readEvent(400), { events: abi.EPOLLIN, data: 0x3333n });
assert.equal(sys(21, epfd, abi.EPOLL_CTL_DEL, fileFd, 0), 0);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 0);

// Write to pipe and eventfd (semaphore mode: add 2, two reads of 1 each)
host.u8.set([1, 2, 3, 4], 500);
assert.equal(sys(64, pw, 500, 4), 4);
host.dv.setBigUint64(512, 2n, true);
assert.equal(sys(64, efd, 512, 8), 8);

assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 2);
assert.deepEqual(readEvent(400), { events: abi.EPOLLIN, data: 0xaaaabbbbccccddddn });
assert.deepEqual(readEvent(416), { events: abi.EPOLLIN, data: 0x2222n });

// Drain eventfd in semaphore mode: first read returns 1 (still readable), second returns 1 (now empty)
assert.equal(sys(63, efd, 520, 8), 8);
assert.equal(host.dv.getBigUint64(520, true), 1n);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 2);
assert.equal(sys(63, efd, 520, 8), 8);
assert.equal(host.dv.getBigUint64(520, true), 1n);
assert.equal(sys(63, efd, 520, 8), abi.E.AGAIN);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 1); // only pipe remains ready

// 4. Edge-triggered (EPOLLET) and EPOLLONESHOT behavior
assert.equal(sys(21, epfd, abi.EPOLL_CTL_MOD, pr, putEvent(100, abi.EPOLLIN | abi.EPOLLET, 0x99n)), 0);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 1); // fires once
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 0); // does not refire without new write
assert.equal(sys(64, pw, 500, 2), 2);            // new write triggers edge!
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 1);

assert.equal(sys(21, epfd, abi.EPOLL_CTL_MOD, pr, putEvent(100, abi.EPOLLIN | abi.EPOLLONESHOT, 0x77n)), 0);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 1);
assert.deepEqual(readEvent(400), { events: abi.EPOLLIN, data: 0x77n });
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 0); // disabled after oneshot!
// Re-arm via EPOLL_CTL_MOD
assert.equal(sys(21, epfd, abi.EPOLL_CTL_MOD, pr, putEvent(100, abi.EPOLLIN | abi.EPOLLONESHOT, 0x78n)), 0);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 1);
assert.deepEqual(readEvent(400), { events: abi.EPOLLIN, data: 0x78n });

// 5. Closing writer reports EPOLLHUP; closing reader removes it from epoll interest list
assert.equal(sys(21, epfd, abi.EPOLL_CTL_MOD, pr, putEvent(100, abi.EPOLLIN, 0x55n)), 0);
assert.equal(sys(63, pr, 600, 16), 6); // drain pipe
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 0);
assert.equal(sys(57, pw), 0); // close writer
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 1);
assert((readEvent(400).events & abi.EPOLLHUP) !== 0);
assert.equal(sys(57, pr), 0); // close last fd of reader -> auto-removed from epoll
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 0);

console.log("host-epoll.ts: PASS");
