// node tests/host-cache.ts
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ModuleCache } from "../host/node.ts";

// Minimal valid WebAssembly module (8 bytes: magic + version)
const MIN_WASM = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tiru-cache-test-"));
try {
  const cacheDir = path.join(tmp, "cache");
  const logFile = path.join(tmp, "invocations.log");
  const fakeTiru = path.join(tmp, "fake-tiru.sh");

  // Fake translator script: writes valid minimal Wasm to -o <out>, prints JSON containing the input's content + env
  fs.writeFileSync(
    fakeTiru,
    `#!/bin/sh
set -eu
src="$1"
out="$3"
payload=$(cat "$src")
printf '%s|%s|%s\\n' "$payload" "\${TIRU_COV:-}" "\${UNRELATED_HOST_VAR:-}" >> ${JSON.stringify(logFile)}
node -e 'const fs=require("fs"); fs.writeFileSync(process.argv[1], Buffer.from([0,97,115,109,1,0,0,0]));' "$out"
printf '{"entry":0,"brk":0,"pic":true,"tbase":1048576,"payload":"%s","cov":"%s","noise":"%s"}\\n' "$payload" "\${TIRU_COV:-}" "\${UNRELATED_HOST_VAR:-}"
`,
    { mode: 0o755 },
  );

  // 1. Atomic writes + no stale path:length memo when bytes change with same length & same path
  const cache = new ModuleCache(cacheDir, fakeTiru, {
    PATH: process.env.PATH,
    UNRELATED_HOST_VAR: "should-be-scrubbed",
  });
  const elfA = Buffer.from("AAAA1234");
  const elfB = Buffer.from("BBBB1234"); // same length as elfA!
  assert.equal(elfA.length, elfB.length);

  const gmA = cache.load(elfA, "/same/path/libfoo.so");
  const gmB = cache.load(elfB, "/same/path/libfoo.so");
  assert.equal((gmA.meta as unknown as Record<string, string>).payload, "AAAA1234");
  assert.equal((gmB.meta as unknown as Record<string, string>).payload, "BBBB1234");
  // Unrelated host env var was scrubbed before spawning tiru
  assert.equal((gmA.meta as unknown as Record<string, string>).noise, "");
  // Cache hit reuses in-memory module without re-invoking fake-tiru
  const invocationsBefore = fs.readFileSync(logFile, "utf8").trim().split("\n").length;
  assert.equal(invocationsBefore, 2);
  const gmA2 = cache.load(elfA, "/same/path/libfoo.so");
  assert.equal(gmA2.mod, gmA.mod);
  assert.equal(fs.readFileSync(logFile, "utf8").trim().split("\n").length, 2);

  // Verify no leftover .tmp files in cache directory
  const files = fs.readdirSync(cacheDir);
  assert(!files.some((f) => f.endsWith(".tmp")), `unexpected temp files: ${files.join(", ")}`);

  // 2. Synthetic path "fd3" must NEVER read a file named "fd3" in cwd!
  const cwdFd3 = path.join(tmp, "fd3");
  fs.writeFileSync(cwdFd3, "POISONED_CWD_FILE");
  const prevCwd = process.cwd();
  process.chdir(tmp);
  try {
    const gmAnon = cache.load(Buffer.from("REAL_ANON_BYTES"), "fd3");
    assert.equal((gmAnon.meta as unknown as Record<string, string>).payload, "REAL_ANON_BYTES");
  } finally {
    process.chdir(prevCwd);
  }

  // 3. Translator-affecting env vars (TIRU_COV) hash file CONTENTS (I10) and are forwarded
  const covFile = path.join(tmp, "cov.txt");
  fs.writeFileSync(covFile, "0x1000\n");
  const covCache = new ModuleCache(cacheDir, fakeTiru, {
    PATH: process.env.PATH,
    TIRU_COV: covFile,
  });
  const eNorm = cache.entry(elfA, "x");
  const eCov1 = covCache.entry(elfA, "x");
  assert.notEqual(eNorm.wasm, eCov1.wasm);
  assert.notEqual(eNorm.json, eCov1.json);
  const gmCov = covCache.load(elfA, "/same/path/libfoo.so");
  assert.equal((gmCov.meta as unknown as Record<string, string>).cov, covFile);
  // Changing the contents of the TIRU_COV file at the same path MUST produce a new cache key!
  fs.writeFileSync(covFile, "0x2000\n");
  const eCov2 = covCache.entry(elfA, "x");
  assert.notEqual(eCov1.wasm, eCov2.wasm);

  // 3b. Failed translation and invalid JSON clean up temp .wasm files
  const badTiru = path.join(tmp, "bad-tiru.sh");
  fs.writeFileSync(
    badTiru,
    `#!/bin/sh
out="$3"
printf 'partial' > "$out"
echo "not-json"
`,
    { mode: 0o755 },
  );
  const badCache = new ModuleCache(cacheDir, badTiru, { PATH: process.env.PATH });
  assert.throws(() => badCache.load(Buffer.from("BAD_JSON_ELF"), "/bad.so"));
  assert(!fs.readdirSync(cacheDir).some((f) => f.endsWith(".tmp")), "failed finish left temp files behind");

  // 4. prune() deletes entries from other tiru builds while keeping current entries & ignoring .tmp files
  const staleHash = "0".repeat(64);
  const staleWasm = path.join(cacheDir, `${staleHash}-oldstamp.wasm`);
  const staleJson = path.join(cacheDir, `${staleHash}-oldstamp.json`);
  const inflightTmp = path.join(cacheDir, `${staleHash}-oldstamp.wasm.123.abc.tmp`);
  fs.writeFileSync(staleWasm, MIN_WASM);
  fs.writeFileSync(staleJson, "{}");
  fs.writeFileSync(inflightTmp, MIN_WASM);
  const pruned = cache.prune();
  assert.equal(pruned, 2);
  assert(!fs.existsSync(staleWasm));
  assert(!fs.existsSync(staleJson));
  assert(fs.existsSync(inflightTmp), "prune must not delete in-flight .tmp files");
  assert(fs.existsSync(eNorm.wasm), "prune must keep current stamp entries");
  assert(fs.existsSync(eCov1.wasm), "prune must keep current stamp env-tagged entries");
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log("host-cache.ts: PASS");
