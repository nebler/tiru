// cargo build --release && node tests/thread-crash.ts
// A thread that crashes ends the whole process on Linux (brk raises SIGTRAP). It must not come back to the
// parent as an error number of the system call that happened to run the thread.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";

const dir = fs.mkdtempSync("target/thread-crash-");
try {
  for (const wait of ["pthread_detach(t); sched_yield()", "pthread_join(t, 0)"]) {
    fs.writeFileSync(dir + "/t.c", `
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
static void *worker(void *a) { __asm__ volatile("brk #1"); return a; }
int main(void) {
  pthread_t t;
  pthread_create(&t, 0, worker, 0);
  ${wait};
  puts("survived");
}`);
    execFileSync(process.env.ZIG ?? "zig", ["cc", "-target", "aarch64-linux-musl", "-O2", "-static", dir + "/t.c", "-o", dir + "/t"]);
    fs.writeFileSync(dir + "/t.json", execFileSync("target/release/tiru", [dir + "/t", "-o", dir + "/t.wasm"]));
    const r = spawnSync(process.execPath, ["host/node.ts", dir + "/t.wasm", dir + "/t.json", dir + "/t"], { encoding: "utf8", timeout: 10000 });
    assert.equal(r.stdout, "", wait);
    assert.equal(r.status, 70, wait);
    assert.match(r.stderr, /thread 2 at 0x[0-9a-f]+: .*guest trap/, wait);
  }
} finally { fs.rmSync(dir, { recursive: true, force: true }); }
