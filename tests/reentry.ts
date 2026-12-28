// cargo build --release && node tests/reentry.ts
// Force enough re-entries to overflow a recursive implementation. The first loop starts
// at an indirectly called function's entry, the second is split off after a prologue.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";

const dir = fs.mkdtempSync("target/reentry-");
const elf = dir + "/loops";
try {
  fs.writeFileSync(elf + ".s", `
.global _start
_start:
  mov x0, #20000
  adr x9, first
  blr x9
  bl second
  sub x0, x0, #42
  mov x8, #93
  svc #0
first:
  .rept 40
  cbz x0, done
  .endr
  sub x0, x0, #1
  b first
done:
  mov x0, #41
  ret
second:
  mov x1, #20000
again:
  .rept 40
  cbz x1, finish
  .endr
  sub x1, x1, #1
  b again
finish:
  add x0, x0, #1
  ret
`);
  execFileSync(process.env.ZIG ?? "zig", ["cc", "-target", "aarch64-linux-musl", "-nostdlib", "-static", elf + ".s", "-o", elf]);
  const meta = execFileSync("target/release/tiru", [elf, "-o", elf + ".wasm", "--no-tailcalls", "--reentry-period", "1", "--count-calls"]);
  assert.equal(JSON.parse(meta.toString()).reentry_funcs, 2);
  fs.writeFileSync(elf + ".json", meta);
  const r = spawnSync(process.execPath, ["host/node.ts", elf + ".wasm", elf + ".json", elf],
    { encoding: "utf8", env: { ...process.env, TIRU_TIME: "1" }, timeout: 10000 });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(JSON.parse(r.stderr.trim().split("\n").at(-1)!).guestCalls >= 40000);
} finally {
  fs.rmSync(dir, { recursive: true });
}
