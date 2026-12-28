// node tests/host-fd.ts
import assert from "node:assert/strict";
import { LinuxHost, type HostOptions } from "../host/core.ts";

const host = new LinuxHost({} as HostOptions);
const call = (nr: number, a: number, b = 0, c = 0) =>
  Number(host.sys(BigInt(nr), BigInt(a), BigInt(b), BigInt(c), 0n, 0n, 0n));
const dup = () => call(23, 1);
const close = (fd: number) => assert.equal(call(57, fd), 0);

for (let fd = 3; fd < 2048; fd++) assert.equal(dup(), fd);
close(12);
close(8);
assert.equal(call(25, 1, 1030, 2049), 2049);
assert.equal(call(25, 1, 0, 10), 12);
assert.equal(dup(), 8);
assert.equal(dup(), 2048);
assert.equal(dup(), 2050);
close(0);
assert.equal(call(24, 1, 10), 10);
assert.equal(dup(), 0);
assert.equal(dup(), 2051);
close(9);
assert.equal(call(24, 1, 9), 9);
assert.equal(dup(), 2052);
