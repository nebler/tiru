// Prepare the browser demo's inputs in out/web/: translated Lua with an address map, a stripped ELF image
// (the host only needs PT_LOAD bytes) and an llvm-objdump listing for the map viewer.
//   node web/prepare.ts   (after programs/fetch.ts and cargo build --release)
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const out = path.join(root, "out", "web"); fs.mkdirSync(out, { recursive: true });
const elf = path.join(process.env.TIRU_PROGRAMS ?? path.join(root, "programs", "bin"), "lua.guest");
const tiru = path.join(root, "target", "release", "tiru");
const run = (cmd: string, args: string[]) => spawnSync(cmd, args, { maxBuffer: 1 << 28 });
const tool = (name: string) => [process.env.LLVM_BIN, ...fs.readdirSync("/opt/homebrew/opt", { withFileTypes: true }).filter((d) => d.name.startsWith("llvm")).map((d) => `/opt/homebrew/opt/${d.name}/bin`)]
  .filter(Boolean).map((d) => path.join(d!, name)).find((p) => fs.existsSync(p)) ?? name;

const t = run(tiru, [elf, "-o", path.join(out, "lua.wasm"), "--map", path.join(out, "lua.map.json")]);
if (t.status !== 0) { console.error(t.stderr.toString()); process.exit(1); }
fs.writeFileSync(path.join(out, "lua.json"), t.stdout);
const s = run(tool("llvm-strip"), ["-o", path.join(out, "lua.elf"), elf]);
if (s.status !== 0) { console.log("llvm-strip not found; using the unstripped ELF"); fs.copyFileSync(elf, path.join(out, "lua.elf")); }
const d = run(tool("llvm-objdump"), ["-d", "--no-show-raw-insn", elf]);
if (d.status === 0) fs.writeFileSync(path.join(out, "lua.dis.txt"), d.stdout); else console.log("llvm-objdump not found; the map viewer will show addresses only");
for (const f of fs.readdirSync(out)) console.log(`out/web/${f}  ${fs.statSync(path.join(out, f)).size} bytes`);
