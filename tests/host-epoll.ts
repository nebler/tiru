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

// 3. Regular files return EPERM; pipe + eventfd level-triggered readiness
assert.equal(sys(59, 64, abi.O_NONBLOCK), 0);
const pr = host.dv.getInt32(64, true);
const pw = host.dv.getInt32(68, true);
const efd = sys(19, 0, abi.EFD_NONBLOCK | abi.EFD_SEMAPHORE);
assert(efd >= 3);
host.u8.set(new TextEncoder().encode("/data.txt\0"), 120);
const fileFd = sys(56, abi.AT_FDCWD, 120, abi.O_RDONLY, 0);
assert(fileFd >= 3);

// Linux rejects epoll_ctl(ADD) on regular files with EPERM
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, fileFd, putEvent(100, abi.EPOLLIN, 0x3333n)), abi.E.PERM);

assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, pr, putEvent(100, abi.EPOLLIN, 0xaaaabbbbccccddddn)), 0);
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, pr, putEvent(100, abi.EPOLLIN, 1n)), abi.E.EXIST);
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, efd, putEvent(100, abi.EPOLLIN, 0x2222n)), 0);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 0);

// Write to pipe and eventfd (semaphore mode: add 2, two reads of 1 each)
host.u8.set([1, 2, 3, 4], 500);
assert.equal(sys(64, pw, 500, 4), 4);
host.dv.setBigUint64(512, 2n, true);
assert.equal(sys(64, efd, 512, 8), 8);

assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 2);
assert.deepEqual(readEvent(400), { events: abi.EPOLLIN, data: 0xaaaabbbbccccddddn });
assert.deepEqual(readEvent(416), { events: abi.EPOLLIN, data: 0x2222n });

// maxevents=1 rotates start cursor so consecutive waits visit both ready fds without starvation
assert.equal(sys(22, epfd, 400, 1, 0, 0, 0), 1);
const first = readEvent(400).data;
assert.equal(sys(22, epfd, 400, 1, 0, 0, 0), 1);
const second = readEvent(400).data;
assert.notEqual(first, second, "maxevents=1 starved the second ready fd");

// Drain eventfd in semaphore mode: first read returns 1 (still readable), second returns 1 (now empty)
assert.equal(sys(63, efd, 520, 8), 8);
assert.equal(host.dv.getBigUint64(520, true), 1n);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 2);
assert.equal(sys(63, efd, 520, 8), 8);
assert.equal(host.dv.getBigUint64(520, true), 1n);
assert.equal(sys(63, efd, 520, 8), abi.E.AGAIN);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 1); // only pipe remains ready

// 3b. I7: eventfd exact BigInt overflow bound 0xfffffffffffffffen
const efdMax = sys(19, 0, abi.EFD_NONBLOCK);
assert(efdMax >= 3);
host.dv.setBigUint64(512, 0xfffffffffffffffen, true);
assert.equal(sys(64, efdMax, 512, 8), 8);
host.dv.setBigUint64(512, 1n, true);
assert.equal(sys(64, efdMax, 512, 8), abi.E.AGAIN); // cannot exceed 0xfffffffffffffffen!
// And EPOLLOUT is not reported when count === 0xfffffffffffffffen
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, efdMax, putEvent(100, abi.EPOLLOUT, 0x8888n)), 0);
assert.equal(sys(22, epfd, 400, 4, 0, 0, 0), 1); // only pipe is ready, NOT efdMax EPOLLOUT
assert.equal(sys(21, epfd, abi.EPOLL_CTL_DEL, efdMax, 0), 0);
assert.equal(sys(57, efdMax), 0);

// 3c. I8: epoll entries keyed by (ofd, fd): dup + close + fd reuse does not cause bogus EEXIST
assert.equal(sys(59, 64, abi.O_NONBLOCK), 0);
const p2r = host.dv.getInt32(64, true);
const p2w = host.dv.getInt32(68, true);
const dupR = sys(23, p2r);
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, p2r, putEvent(100, abi.EPOLLIN, 0x1010n)), 0);
assert.equal(sys(57, p2r), 0); // old ofd still alive via dupR!
assert.equal(sys(59, 64, abi.O_NONBLOCK), 0);
const p3r = host.dv.getInt32(64, true); // reuses fd number p2r!
const p3w = host.dv.getInt32(68, true);
assert.equal(p3r, p2r);
assert.equal(sys(21, epfd, abi.EPOLL_CTL_ADD, p3r, putEvent(100, abi.EPOLLIN, 0x2020n)), 0);
assert.equal(sys(57, dupR), 0);
assert.equal(sys(57, p2w), 0);
assert.equal(sys(57, p3r), 0);
assert.equal(sys(57, p3w), 0);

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

// 6. I6: epoll_pwait and blocking eventfd integrate with cooperative mode (`parked`)
{
  const coopHost = new LinuxHost({
    elf: new Uint8Array(0), meta: { entry: 0, brk: 0 }, argv: ["coop-ep"], stdout: () => {},
  });
  coopHost.u8 = new Uint8Array(8192);
  coopHost.dv = new DataView(coopHost.u8.buffer);
  const csys = (nr: number, a0: number | bigint = 0n, a1: number | bigint = 0n, a2: number | bigint = 0n, a3: number | bigint = 0n, a4: number | bigint = 0n, a5: number | bigint = 0n) =>
    coopHost.sys(BigInt(nr), BigInt(a0), BigInt(a1), BigInt(a2), BigInt(a3), BigInt(a4), BigInt(a5));
  const cep = Number(csys(20, 0));
  const cefd = Number(csys(19, 0, 0)); // blocking eventfd
  coopHost.dv.setUint32(100, abi.EPOLLIN, true);
  coopHost.dv.setBigUint64(108, 0xabcdefn, true);
  assert.equal(csys(21, cep, abi.EPOLL_CTL_ADD, cefd, 100), 0n);

  // Simulate cooperative scheduler: polling wakes a writer that writes 3n to cefd
  let polls = 0;
  (coopHost as unknown as { parked: unknown }).parked = {
    poll: () => {
      if (polls++ > 0) return undefined;
      return Promise.resolve().then(() => {
        coopHost.dv.setBigUint64(300, 3n, true);
        assert.equal(csys(64, cefd, 300, 8), 8n);
        return 0n;
      });
    },
    wait: () => Promise.resolve(0n),
    wake: () => 0,
  };
  const evCount = await csys(22, cep, 400, 4, -1, 0, 0);
  assert.equal(evCount, 1n);
  assert.equal(coopHost.dv.getBigUint64(408, true), 0xabcdefn);
  // Drain cefd (now 0), then blocking read suspends via parked.poll() and succeeds after writer writes 5n
  assert.equal(csys(63, cefd, 500, 8), 8n);
  assert.equal(coopHost.dv.getBigUint64(500, true), 3n);
  polls = 0;
  const rd = await csys(63, cefd, 500, 8);
  assert.equal(rd, 8n);
  assert.equal(coopHost.dv.getBigUint64(500, true), 3n);

  // Two cooperative threads polling epoll_pwait with timeout=0 and timeout=5 must NOT livelock
  let peerPolls = 0;
  (coopHost as unknown as { parked: unknown }).parked = {
    poll: () => {
      peerPolls++;
      return Promise.resolve(0n);
    },
    wait: () => Promise.resolve(0n),
    wake: () => 0,
  };
  const r0 = await csys(22, cep, 400, 4, 0, 0, 0);
  assert.equal(r0, 0n);
  assert.equal(peerPolls, 1, "timeout=0 should yield at most once when nothing is ready");

  const t0 = Date.now();
  const r5 = await csys(22, cep, 400, 4, 5, 0, 0);
  const elapsed = Date.now() - t0;
  assert.equal(r5, 0n);
  assert(elapsed < 1000, `timeout=5 took too long (${elapsed}ms)`);
}

console.log("host-epoll.ts: PASS");
