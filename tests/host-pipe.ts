// node tests/host-pipe.ts
import assert from "node:assert/strict";
import { LinuxHost, type HostOptions } from "../host/core.ts";

const host = new LinuxHost({ meta: {} } as HostOptions);
host.u8 = new Uint8Array(8192);
const dv = host.dv = new DataView(host.u8.buffer);
const call = (nr: number, a: number, b = 0, c = 0) =>
  Number(host.sys(BigInt(nr), BigInt(a), BigInt(b), BigInt(c), 0n, 0n, 0n));

assert.equal(call(59, 16, 1), -22);
assert.equal(call(59, 16, 0x80800), 0);
const r = dv.getInt32(16, true), w = dv.getInt32(20, true);
assert.equal(call(25, r, 1), 1);
assert.equal(call(25, w, 3), 2049);
assert.equal(call(63, r, 40, 4), -11);
assert.equal(call(64, r, 40, 4), -9);
assert.equal(call(67, r, 40, 4), -29);
host.u8.set([1, 2, 3, 4], 32);
assert.equal(call(64, w, 32, 4), 4);
dv.setInt32(64, r, true); dv.setUint16(68, 1, true);
assert.equal(call(73, 64, 1), 1);
assert.equal(dv.getUint16(70, true), 1);
const dup = call(23, w);
assert.equal(call(25, dup, 1), 0);
assert.equal(call(57, w), 0);
assert.equal(call(63, r, 40, 2), 2);
assert.equal(call(63, r, 42, 4), 2);
assert.deepEqual([...host.u8.slice(40, 44)], [1, 2, 3, 4]);
assert.equal(call(63, r, 40, 1), -11);
assert.equal(call(57, dup), 0);
assert.equal(call(63, r, 40, 1), 0);
assert.equal(call(59, 16), 0);
assert.equal(call(57, dv.getInt32(16, true)), 0);
assert.equal(call(64, dv.getInt32(20, true), 32, 4), -32);

// Query, enable, query and disable the alternate signal stack.
assert.equal(call(132, 0, 80), 0);
assert.equal(dv.getInt32(88, true), 2);
dv.setBigUint64(128, 1024n, true);
assert.equal(call(132, 128), -12);
dv.setBigUint64(144, 6144n, true);
assert.equal(call(132, 128), 0);
host.ex = { g31: { value: 4096n } };
assert.equal(call(132, 80, 160), -1);
assert.equal(call(132, 0, 160), 0);
assert.equal(dv.getUint32(168, true), 1);
host.ex.g31.value = 8192n;
assert.equal(call(132, 80, 160), 0);
assert.equal(dv.getBigUint64(160, true), 1024n);
assert.equal(dv.getBigUint64(176, true), 6144n);
assert.equal(call(132, 0, 160), 0);
assert.equal(dv.getUint32(168, true), 2);

// A partial unmap must prevent a later discard from zeroing an unrelated page.
host.mem = new WebAssembly.Memory({ initial: 1 });
const addr = Number(host.sys(222n, 0n, 8192n, 3n, 0x22n, -1n, 0n));
host.u8.fill(42, addr, addr + 8192);
assert.equal(call(233, addr, 1, 4), 0);
assert.equal(host.u8[addr + 4095], 0);
assert.equal(host.u8[addr + 4096], 42);
assert.equal(call(215, addr + 4096, 4096), 0);
assert.equal(call(233, addr, 8192, 4), -22);
assert.equal(host.u8[addr + 4096], 42);
