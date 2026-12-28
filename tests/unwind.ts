// cargo build --release && node tests/unwind.ts
// The same activation catches every transfer. A recursive implementation
// overflows even at a few thousand iterations. Also test a catch following
// an unconditional throw, which can look like a noreturn function.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const dir = fs.mkdtempSync("target/unwind-");
const zig = process.env.ZIG ?? "zig";
const root = "programs/alpine/root";
const target = ["-target", "aarch64-linux-musl", "-O2"];
try {
  fs.writeFileSync(dir + "/jump.c", `
#include <setjmp.h>
#include <stdio.h>
static jmp_buf env;
__attribute__((noinline)) static void jump(void) { longjmp(env, 1); }
int main(void) {
  volatile long sum = 0, i = 0;
  while (i < 1000000) {
    if (!setjmp(env)) jump();
    else sum += i++;
  }
  printf("%ld\\n", sum);
}`);
  fs.writeFileSync(dir + "/catch.cc", `
#include <stdio.h>
__attribute__((noinline)) void fail(int n) { throw n; }
__attribute__((noinline)) int one(int i) {
  try { fail(i); } catch (int n) { return n; }
  return -1;
}
int main() {
  long sum = 0;
  for (int i = 0; i < 100000; ++i) {
    try { fail(i); } catch (int n) { sum += n; }
  }
  printf("%ld %d\\n", sum, one(42));
}`);
  for (const dynamic of [false, true]) {
    const link = dynamic ? ["-dynamic", "-fPIE", "-pie"] : ["-static"];
    if (dynamic && !fs.existsSync(root + "/usr/lib/libstdc++.so.6")) {
      console.log("Alpine root unavailable, skipping dynamic unwind probes"); continue;
    }
    for (const [file, expected] of [["jump.c", "499999500000"], ["catch.cc", "4999950000 42"]]) {
      const elf = dir + "/probe";
      const cpp = file.endsWith(".cc");
      if (dynamic && cpp) {
        execFileSync(zig, ["cc", ...target, "-fPIE", "-fexceptions", "-c", dir + "/" + file, "-o", elf + ".o"]);
        execFileSync(zig, ["cc", ...target, ...link, elf + ".o", root + "/usr/lib/libstdc++.so.6", root + "/usr/lib/libgcc_s.so.1", "-o", elf]);
      } else execFileSync(zig, [cpp ? "c++" : "cc", ...target, ...link, dir + "/" + file, "-o", elf]);
      for (const flag of ["", "--no-tailcalls"]) {
        const bin = path.resolve(dir, "translate" + flag);
        fs.writeFileSync(bin, `#!/bin/sh\nexec target/release/tiru "$@" ${flag}\n`, { mode: 0o755 });
        let args = ["--root", root, elf];
        if (!dynamic) {
          fs.writeFileSync(elf + ".json", execFileSync(bin, [elf, "-o", elf + ".wasm"]));
          args = [elf + ".wasm", elf + ".json", elf];
        }
        const output = execFileSync(process.execPath, ["--stack_size=256", "host/node.ts", ...args], {
          env: { ...process.env, TIRU_BIN: bin, TIRU_CACHE: dir + "/cache" + flag }, encoding: "utf8", timeout: 120000,
        });
        assert.equal(output.trim(), expected);
        console.log(file, dynamic ? "dynamic" : "static", flag, output.trim());
      }
    }
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
