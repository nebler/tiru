// node tests/host-mremap.ts
// The loop musl's pthread_getattr_np uses to measure the main thread's stack must end at 8 MiB.
import assert from "node:assert/strict";
import { LinuxHost, type HostOptions } from "../host/core.ts";

const host = new LinuxHost({} as HostOptions);
const mremap = (addr: number) => Number(host.sys(216n, BigInt(addr), 4096n, 8192n, 0n, 0n, 0n));
const top = 0x0f000000;
let size = 4096;
while (size < 64 << 20 && mremap(top - size - 4096) === -12) size += 4096;
assert.equal(size, 8 << 20);
assert.equal(mremap(top - size - 4096), -14);
assert.equal(mremap(0x10000000), -12);
