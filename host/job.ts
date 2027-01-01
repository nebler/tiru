import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { parentPort } from "node:worker_threads";
import { resolveConfinedPath, type GuestModule } from "./core.ts";
import { Lru } from "./lru.ts";
import { MemFs } from "./memfs.ts";
import { ModuleCache, nodeFs, runNode, runNodeCooperative, sysrootMounts } from "./node.ts";
import { failure, type Job } from "./runner.ts";

const MAX_MODULE_BYTES = 128 << 20;
// A Python program can map dozens of libraries. Each run asks for them in the same order, so evicting the oldest
// entry instead of the least recently used one would throw out libpython first.
const modules = new Lru<GuestModule>(64, MAX_MODULE_BYTES);
let deadline = 0;
function load(elf: Uint8Array, name: string, cooperative = false): GuestModule {
  // A fresh disk index avoids ModuleCache's per-process path/length shortcut.
  const cache = new ModuleCache();
  const flags = cooperative ? ["--cooperative"] : [];
  const e = cache.entry(elf, name, flags);
  const hit = modules.get(e.wasm);
  if (hit) return hit;
  if (!fs.existsSync(e.wasm) || !fs.existsSync(e.json)) {
    fs.mkdirSync(cache.dir, { recursive: true });
    const dir = fs.mkdtempSync(path.join(cache.dir, "translate-"));
    try {
      // Never reopen the original path after hashing. Publish complete files only.
      const src = path.join(dir, "input");
      const wasm = path.join(dir, "module");
      const json = path.join(dir, "meta");
      fs.writeFileSync(src, elf);
      const { env } = cache.translatorEnv();
      const r = spawnSync(cache.tiru, [src, "-o", wasm, ...flags], {
        timeout: Math.max(1, deadline - Date.now()), killSignal: "SIGKILL", maxBuffer: 64 << 20, env,
      });
      if (r.error) throw r.error;
      if (r.status !== 0) throw Error(`translation failed for ${name}: ${r.stderr.toString().slice(0, 512)}`);
      fs.writeFileSync(json, r.stdout);
      fs.renameSync(wasm, e.wasm);
      fs.renameSync(json, e.json);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
  const size = fs.statSync(e.wasm).size + fs.statSync(e.json).size;
  if (size > MAX_MODULE_BYTES) throw Error("module too large");
  const gm = { mod: new WebAssembly.Module(fs.readFileSync(e.wasm)), meta: JSON.parse(fs.readFileSync(e.json, "utf8")) };
  modules.set(e.wasm, gm, size);
  return gm;
}

async function execute(j: Job) {
  deadline = Date.now() + (j.timeoutMs ?? 30000);
  const output = j.outputBytes ?? 8 << 20;
  const memory = j.memoryMiB ?? 768;
  if (![256, 512, 768].includes(memory) || !Number.isInteger(output) || output < 0 || output > 8 << 20)
    throw Error("invalid limits");
  if (j.root && !j.hostFiles || j.hostFiles && j.files) throw Error("incompatible file policy");
  const absRoot = j.root ? path.resolve(j.root) : undefined;
  const mounts = absRoot ? sysrootMounts(absRoot) : undefined;
  const cwd = j.cwd ?? (absRoot ? "/" : j.hostFiles ? process.cwd() : "/");
  const file = absRoot && j.program.startsWith("/")
    ? resolveConfinedPath(nodeFs, absRoot, j.program, true).hostPath : path.resolve(j.program);
  const st = fs.statSync(file);
  if (!st.isFile() || st.size > 64 << 20) throw Error("expected a regular ELF up to 64 MiB");
  const elf = fs.readFileSync(file);
  const main = load(elf, file, j.cooperative);
  if (j.cooperative && main.meta.pic) throw Error("cooperative threads need a static, non-PIE program");
  const p = { ...main, elf, root: absRoot, mounts, loadModule: (lib: Uint8Array, path: string) => load(lib, path) };
  const limits = { memory: memory << 20, output, calls: 2_000_000, unsupported() {} };
  const start = process.threadCpuUsage();
  const cpuNs = () => {
    const t = process.threadCpuUsage(start);
    return BigInt(t.user + t.system) * 1000n;
  };
  const run = main.meta.cooperative ? runNodeCooperative : runNode;
  const { code, stdout, stderr } = await run(p, {
    argv: [j.argv0 ?? j.program, ...j.args ?? []], cwd, tty: j.tty,
    env: j.env ?? ["PATH=/bin", "HOME=/", "TZ=UTC", "LC_ALL=C"],
    stdin: { bytes: j.stdin ?? new Uint8Array() },
    extra: { limits, cpuNs, fs: j.hostFiles ? nodeFs : new MemFs(j.files, 32 << 20) },
  });
  if (limits.output < 0) return failure("output limit exceeded", 70);
  return { code, stdout, stderr };
}

parentPort!.on("message", async (j: Job) => {
  try { parentPort!.postMessage(await execute(j)); }
  catch (e) { parentPort!.postMessage(failure(String(e).slice(0, 1024))); }
});
