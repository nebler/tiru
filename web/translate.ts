// Runs only in the disposable guest worker. Reject invalid ranges before they
// reach the Rust parser. Its linear memory and the worker lifetime are bounded too.
import { compileWasm, versioned } from "./net.ts";
const MiB = 1 << 20;
function validate(bytes: Uint8Array) {
  const malformed = new Error("This ELF is truncated or malformed. Try a complete Linux executable.");
  if (bytes.length < 4) throw new Error("This isn’t an ELF file. Choose an arm64 Linux executable.");
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  const u16 = (p: number) => v.getUint16(p, true);
  const u32 = (p: number) => v.getUint32(p, true);
  const u64 = (p: number) => Number(v.getBigUint64(p, true));
  if ([0xfeedface, 0xfeedfacf, 0xcafebabe, 0xcafebabf].some(n => n === u32(0) || n === v.getUint32(0)))
    throw new Error("This is a macOS binary. Choose a Linux build for arm64.");
  if (u32(0) !== 0x464c457f) throw new Error("This isn’t an ELF file. Choose an arm64 Linux executable.");
  if (bytes[4] === 1) throw new Error("This is a 32-bit ELF. Use a 64-bit arm64 build.");
  if (bytes.length < 64 || bytes[4] !== 2) throw malformed;
  if (bytes[5] !== 1) throw new Error("Only little-endian arm64 programs are supported.");
  if (u16(18) === 62) throw new Error("This program is x86-64. Look for an arm64 or aarch64 Linux build.");
  if (u16(18) !== 183) throw new Error("This ELF targets another processor. Choose arm64 (aarch64).");
  if (![2, 3].includes(u16(16))) throw new Error("Choose a Linux executable, not an object file.");
  const ph = u64(32), count = u16(56), entry = u64(24);
  if (u16(52) !== 64 || u16(54) !== 56 || count > 256 || ph + count * 56 > bytes.length) throw malformed;
  if (u16(60) && (u16(58) !== 64 || u64(40) + u16(60) * 64 > bytes.length)) throw malformed;
  let executable = false, needed = false;
  for (let i = 0; i < count; i++) {
    const p = ph + i * 56, type = u32(p), off = u64(p + 8), va = u64(p + 16), size = u64(p + 32), mem = u64(p + 40);
    if (off + size > bytes.length) throw malformed;
    if (type === 3) {
      if (!size || size > 4096) throw malformed;
      const loader = new TextDecoder().decode(bytes.subarray(off, off + size)).split("\0")[0];
      throw new Error(`Dynamically linked program. It needs ${loader || "a Linux loader"}. Choose a statically linked build.`);
    }
    if (type === 2) {
      for (let j = off; j + 16 <= off + size && u64(j); j += 16) if (u64(j) === 1) needed = true;
    }
    if (type !== 1) continue;
    if (size > mem) throw malformed;
    if (va + mem > 192 * MiB) throw new Error("The program’s memory image is too large for this tab.");
    if ((u32(p + 4) & 1) && entry >= va && entry + 4 <= va + size) executable = true;
  }
  if (needed) throw new Error("This program needs shared libraries. Choose a statically linked build.");
  if (!entry || !executable || entry % 4) throw new Error("Missing or invalid entry point. Choose an executable, not a shared library.");
}

export async function translate(file: File | string, progress: (stage: string, size?: number) => void, cooperative = false) {
  const blob = typeof file === "string" ? await fetch(versioned(`data/${file}/prog.elf`)).then(r => {
    if (!r.ok) throw new Error("Couldn’t load the example. Try again.");
    return r.blob();
  }) : file;
  progress("Checking ELF", blob.size);
  if (blob.size > 16 * MiB) throw new Error("This file is too large. Choose a program up to 16 MiB.");
  const elf = new Uint8Array(await blob.arrayBuffer());
  validate(elf);
  progress("Loading translator");
  let wasm!: Uint8Array, meta: any;
  const { mod } = await compileWasm("tiru.wasm");
  const instance = await WebAssembly.instantiate(mod, { env: {
    result(p: number, n: number, j: number, len: number) {
      const buf = e.memory.buffer;
      wasm = new Uint8Array(buf, p, n).slice();
      meta = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, j, len)));
    },
  } });
  const e = instance.exports as unknown as { memory: WebAssembly.Memory; input(len: number): number; compile(cooperative: number): void };
  progress("Translating arm64 to Wasm");
  const start = performance.now();
  try {
    const p = e.input(elf.length);
    new Uint8Array(e.memory.buffer, p, elf.length).set(elf);
    e.compile(+cooperative);
  } catch {
    throw new Error("Translation stopped. The ELF may be malformed or exceed the translator’s 512 MiB memory limit.");
  }
  return { wasm, meta, elf, ms: performance.now() - start, peak: e.memory.buffer.byteLength };
}
