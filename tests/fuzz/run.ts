// Runs translated fuzz programs in one Node process (used by `tiru-fuzz`, see docs/testing.md).
//
//   node tests/fuzz/run.ts <list file>
//
// Each line of the list file is the path of a guest ELF `<base>.elf`; tiru's output must be at `<base>.wasm` and
// `<base>.json`. Writes the guest's stdout to `<base>.tiru` and "<exit code>\n<stderr>" to `<base>.tiru.code`, one
// program at a time, so a driver that kills this process after a timeout knows which program hung.
import fs from "node:fs";
import { loadProgram, runNode } from "../../host/node.ts";

const list = fs.readFileSync(process.argv[2], "utf8").split("\n").filter(Boolean);
for (const elf of list) {
  const base = elf.replace(/\.elf$/, "");
  let code = -1, out: Buffer = Buffer.alloc(0), err = "";
  try {
    const p = loadProgram(`${base}.wasm`, `${base}.json`, elf);
    const r = runNode(p, { argv: [elf], stdin: { bytes: new Uint8Array(0) } });
    code = r.code; out = r.stdout; err = r.stderr.toString();
  } catch (e) {
    err = String((e as Error).stack ?? e);
  }
  fs.writeFileSync(`${base}.tiru`, out);
  fs.writeFileSync(`${base}.tiru.code`, `${code}\n${err}`);
}
