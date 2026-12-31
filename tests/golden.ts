// Golden output hashes: the translator is deterministic, so a refactoring must leave every output byte unchanged.
//
//   node tests/golden.ts               build tiru, translate the static guests with --map, compare with crates/tiru/golden.json
//   node tests/golden.ts --update      record the current output (after an intended change of the generated code)
//   node tests/golden.ts --no-build    use target/release/tiru (or $TIRU_BIN) as it is
//
// Hashed per guest: the ELF file (the guests are built or fetched by programs/fetch.ts, and another build of a guest
// cannot be compared), the Wasm module, the --map address map, and the statistics on stdout without the two fields
// that depend on the run (the milliseconds and the input path).
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { programsBin, root } from "./cases.ts";

const GUESTS = ["lua", "sqlite3", "jq", "qjs", "ngqjs"];
const goldenFile = path.join(root, "crates", "tiru", "golden.json");

interface Hashes { elf: string; wasm: string; map: string; stats: string }

const sha256 = (b: Uint8Array | string) => crypto.createHash("sha256").update(b).digest("hex");

function translate(tiru: string, guest: string, dir: string): Hashes {
  const elf = path.join(programsBin, `${guest}.guest`);
  const wasm = path.join(dir, `${guest}.wasm`), map = path.join(dir, `${guest}.map.json`);
  const r = spawnSync(tiru, [elf, "-o", wasm, "--map", map], { encoding: "utf8", maxBuffer: 1 << 26 });
  if (r.status !== 0) throw new Error(`tiru failed on ${elf}: ${r.stderr || r.error}`);
  const mapBytes = fs.readFileSync(map);
  JSON.parse(mapBytes.toString()); // the map must at least be valid JSON
  const stats = Object.entries(JSON.parse(r.stdout) as Record<string, unknown>).filter(([k]) => !k.startsWith("ms_") && k !== "file");
  return { elf: sha256(fs.readFileSync(elf)), wasm: sha256(fs.readFileSync(wasm)), map: sha256(mapBytes), stats: sha256(JSON.stringify(stats)) };
}

const args = process.argv.slice(2);
const unknown = args.filter((a) => !["--update", "--no-build"].includes(a));
if (unknown.length) { console.error(`unknown argument ${unknown[0]}\nusage: node tests/golden.ts [--update] [--no-build]`); process.exit(2); }
const missing = GUESTS.filter((g) => !fs.existsSync(path.join(programsBin, `${g}.guest`)));
if (missing.length) { console.error(`missing programs in ${programsBin}: ${missing.join(", ")}\nrun: node programs/fetch.ts`); process.exit(1); }
if (!args.includes("--no-build")) {
  const b = spawnSync("cargo", ["build", "--release", "-q", "-p", "tiru"], { cwd: root, stdio: "inherit" });
  if (b.status !== 0) process.exit(1);
}

const tiru = process.env.TIRU_BIN ?? path.join(root, "target", "release", "tiru");
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tiru-golden-"));
try {
  const got = Object.fromEntries(GUESTS.map((g) => [g, translate(tiru, g, dir)]));
  if (args.includes("--update")) {
    fs.writeFileSync(goldenFile, JSON.stringify(got, null, 2) + "\n");
    console.log(`recorded ${GUESTS.length} guests in ${path.relative(root, goldenFile)}`);
  } else {
    const want = JSON.parse(fs.readFileSync(goldenFile, "utf8")) as Record<string, Hashes>;
    let bad = 0;
    for (const g of GUESTS) {
      if (got[g].elf !== want[g]?.elf) { bad++; console.log(`  ${g.padEnd(8)} FAIL  another build of the guest than the recorded one: cannot compare`); continue; }
      const differ = (["wasm", "map", "stats"] as const).filter((k) => got[g][k] !== want[g][k]);
      if (differ.length) bad++;
      console.log(`  ${g.padEnd(8)} ${differ.length ? `FAIL  ${differ.join(", ")} differ` : `ok    wasm ${got[g].wasm.slice(0, 16)}`}`);
    }
    if (bad) { console.log(`${bad}/${GUESTS.length} guests differ from ${path.relative(root, goldenFile)}`); process.exitCode = 1; }
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
