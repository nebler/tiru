// The simulated disk behind crash.html: a two-tier file system that can lose, tear or reorder writes.
//
// `live` is what the running program sees (the page cache). `durable` is what is on the platter: file contents get
// there only through fsync. Every call that changes storage is logged and numbered; the log is deterministic, so
// (operation index, fault kind) names one exact crash.
//
// The model, stated so it can be argued with:
//   - File data becomes durable when that file is fsynced, and not before.
//   - A new file's directory entry becomes durable with the file's first fsync (what ext4 and XFS do in practice).
//   - rename and unlink are durable at once, as if the metadata journal had committed. Data they refer to is not.
//   - fsync is honest: when it returns 0, the bytes are on the disk. Lying drives are out of scope.
import { GuestExit, type FsLike, type StatLike } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";

export type FaultKind = "power_loss" | "torn_write" | "reordered_write" | "enospc" | "eio";
export type OpKind = "write" | "fsync" | "truncate" | "rename" | "unlink" | "open_trunc";

/** one storage-changing system call, as the guest issued it */
export interface StorageOp {
  index: number;
  kind: OpKind;
  /** Linux name of the call, e.g. "pwrite64" */
  syscall: string;
  path: string;
  /** rename target */
  to?: string;
  offset?: number;
  length?: number;
  /** first bytes of a write */
  preview?: number[];
}

export interface Fault { kind: FaultKind; opIndex: number }

/** what had become of an operation when the machine stopped */
export type Fate = "durable" | "lost" | "torn" | "failed" | "cached";

/** file path -> contents; a disk at rest */
export type DiskImage = Map<string, Uint8Array>;

export const FAULT_KINDS: readonly FaultKind[] = ["power_loss", "torn_write", "reordered_write", "enospc", "eio"];
const PREVIEW_BYTES = 32;
/** exit status of a guest stopped by a power cut (128 + SIGKILL) */
const POWER_CUT_EXIT = 137;

/** whether `kind` is a thing that can happen to this operation */
export function faultApplies(kind: FaultKind, op: StorageOp): boolean {
  switch (kind) {
    case "power_loss": return true;
    case "torn_write": return op.kind === "write" && (op.length ?? 0) > 1;
    case "reordered_write": return op.kind !== "fsync";
    case "enospc": return op.kind === "write" || op.kind === "truncate";
    case "eio": return op.kind !== "open_trunc";
  }
}

/** the fate of operations 0..fault.opIndex under `fault` */
export function opFates(ops: StorageOp[], fault: Fault): Fate[] {
  const k = fault.opIndex;
  const fates: Fate[] = [];
  const names: (string | null)[] = [];
  for (const op of ops.slice(0, k)) {
    if (op.kind === "fsync") {
      for (let i = 0; i < fates.length; i++) if (names[i] === op.path && fates[i] === "cached") fates[i] = "durable";
    }
    if (op.kind === "rename") for (let i = 0; i < names.length; i++) if (names[i] === op.path) names[i] = op.to!;
    names.push(op.path);
    fates.push(op.kind === "write" || op.kind === "truncate" || op.kind === "open_trunc" ? "cached" : "durable");
  }
  if (fault.kind === "power_loss" || fault.kind === "reordered_write") {
    for (let i = 0; i < k; i++) if (fates[i] === "cached") fates[i] = "lost";
  } else if (fault.kind === "torn_write") {
    for (let i = 0; i < k; i++) fates[i] = "durable"; // everything before the torn write was written back
  }
  fates.push(fault.kind === "power_loss" ? "lost" : fault.kind === "torn_write" ? "torn" : fault.kind === "reordered_write" ? "durable" : "failed");
  return fates;
}

/** the one moment every simulated machine lives in, so that no result depends on when it ran */
export const EPOCH_MS = 1_700_000_000_000;
/** how much a file system may allocate before writes get ENOSPC; SQL from a link must not fill the browser's memory */
const DISK_BUDGET = 32 << 20;
/** MemFs, with the clock for file times that newer hosts accept as a third argument (older ones ignore it) */
const Disk = MemFs as new (files?: Record<string, Uint8Array | string>, budget?: number, nowMs?: () => number) => MemFs;

export function mount(disk: DiskImage): MemFs {
  const fs = new Disk({}, DISK_BUDGET, () => EPOCH_MS);
  for (const [p, data] of disk) fs.writeFile(p, data.slice());
  return fs;
}

export function snapshot(fs: MemFs): DiskImage {
  const disk: DiskImage = new Map();
  const walk = (dir: string) => {
    for (const name of fs.readdirSync(dir)) {
      const p = dir === "/" ? `/${name}` : `${dir}/${name}`;
      const st = fs.lstatSync(p);
      if (st.isDirectory()) walk(p);
      else if (!st.isSymbolicLink()) disk.set(p, fs.readFile(p).slice());
    }
  };
  walk("/");
  return disk;
}

const errno = (code: string, path: string) => Object.assign(new Error(`${code}: ${path}`), { code });

export class CrashSimFs implements FsLike {
  constants: FsLike["constants"];
  ops: StorageOp[] = [];
  /** the operation the fault hit, once it has */
  hit?: StorageOp;
  /** Linux name of the system call being served; the worker sets it before each call */
  syscall = "";
  private live: MemFs;
  private durable: MemFs;
  private fault?: Fault;
  private crashed?: DiskImage;
  /** open handle -> current path, or null once the file has been unlinked or replaced */
  private paths = new Map<number, string | null>();

  constructor(disk: DiskImage, fault?: Fault) {
    this.live = mount(disk);
    this.durable = mount(disk);
    this.constants = this.live.constants;
    this.fault = fault;
  }

  /** the disk the next boot finds: the crash image, or the files as the guest left them if it ran to its exit */
  disk(): DiskImage { return this.crashed ?? snapshot(this.live); }

  /**
   * Log an operation and apply the fault if this is its target. A power cut does not return.
   * `persist` carries out the operation, whole or in part, on the file system it is given.
   */
  private step(op: Omit<StorageOp, "index" | "syscall">, persist: (fs: MemFs, part: number) => void): void {
    const rec: StorageOp = { index: this.ops.length, syscall: this.syscall, ...op };
    this.ops.push(rec);
    const f = this.fault;
    if (!f || f.opIndex !== rec.index) return;
    if (!faultApplies(f.kind, rec)) throw new Error(`${f.kind} does not apply to operation #${rec.index} (${rec.kind})`);
    this.hit = rec;
    switch (f.kind) {
      case "enospc": throw errno("ENOSPC", rec.path);
      case "eio": throw errno("EIO", rec.path);
      case "power_loss": break;
      case "torn_write": this.land(persist, this.live, 0.5); break;
      case "reordered_write": this.land(persist, this.durable, 1); break;
    }
    this.crashed = snapshot(f.kind === "torn_write" ? this.live : this.durable);
    throw new GuestExit(POWER_CUT_EXIT);
  }

  /** carry out an operation at the moment of a power cut; if the simulated disk is full, it just never lands */
  private land(persist: (fs: MemFs, part: number) => void, fs: MemFs, part: number) { try { persist(fs, part); } catch { /* lost */ } }

  /** run `use` on the file at `path`, creating it if this disk has never seen it */
  private at(fs: MemFs, path: string, use: (fd: number) => void) {
    const fd = fs.openSync(path, fs.constants.O_RDWR | fs.constants.O_CREAT);
    try { use(fd); } finally { fs.closeSync(fd); }
  }

  openSync(p: string, flags: number, mode?: number): number {
    const C = this.constants;
    let path = p, exists = true;
    try { path = this.live.realpath(p); this.live.statSync(path); } catch { exists = false; }
    if (exists && flags & C.O_TRUNC) {
      this.step({ kind: "open_trunc", path, length: 0 }, (fs) => this.at(fs, path, (fd) => fs.ftruncateSync(fd, 0)));
    }
    const fd = this.live.openSync(p, flags, mode);
    this.paths.set(fd, path);
    return fd;
  }
  closeSync(fd: number): void { this.live.closeSync(fd); this.paths.delete(fd); }

  writeSync(fd: number, buf: Uint8Array, off: number, len: number, pos: number | null): number {
    const path = this.paths.get(fd);
    if (path) {
      const at = pos ?? this.live.fstatSync(fd).size;
      this.step({ kind: "write", path, offset: at, length: len, preview: [...buf.subarray(off, off + Math.min(len, PREVIEW_BYTES))] },
        (fs, part) => this.at(fs, path, (h) => fs.writeSync(h, buf, off, Math.floor(len * part), at)));
    }
    return this.live.writeSync(fd, buf, off, len, pos);
  }
  ftruncateSync(fd: number, len: number): void {
    const path = this.paths.get(fd);
    if (path) this.step({ kind: "truncate", path, length: len }, (fs) => this.at(fs, path, (h) => fs.ftruncateSync(h, len)));
    this.live.ftruncateSync(fd, len);
  }
  fsyncSync(fd: number): void {
    const path = this.paths.get(fd);
    if (path) this.step({ kind: "fsync", path }, () => {});
    this.live.fsyncSync(fd);
    if (this.live.fstatSync(fd).isDirectory()) return; // its entries are durable already in this model
    if (path) this.durable.writeFile(path, this.live.readFile(path).slice());
  }

  renameSync(from: string, to: string): void {
    // A call that is going to fail changes nothing, so it must not be logged or reach the disk.
    const src = this.live.lstatSync(from);
    this.live.statSync(to.slice(0, to.lastIndexOf("/")) || "/");
    let dst: StatLike | undefined;
    try { dst = this.live.lstatSync(to); } catch { /* a new name */ }
    if (from === to || (dst && dst.isDirectory() !== src.isDirectory())) { this.live.renameSync(from, to); return; }
    this.step({ kind: "rename", path: from, to }, () => this.renameDurable(from, to));
    this.live.renameSync(from, to);
    this.renameDurable(from, to);
    for (const [fd, p] of this.paths) if (p === to) this.paths.set(fd, null); else if (p === from) this.paths.set(fd, to);
  }
  /** A source that was never fsynced has a directory entry but no data yet: the classic zero-length file. */
  private renameDurable(from: string, to: string) {
    try { this.durable.lstatSync(from); } catch { this.durable.writeFile(from, new Uint8Array(0)); }
    this.durable.renameSync(from, to);
  }
  unlinkSync(path: string): void {
    if (this.live.lstatSync(path).isDirectory()) { this.live.unlinkSync(path); return; } // fails; see renameSync
    const drop = (fs: MemFs) => { try { fs.unlinkSync(path); } catch { /* never reached the disk */ } };
    this.step({ kind: "unlink", path }, drop);
    this.live.unlinkSync(path);
    drop(this.durable);
    for (const [fd, p] of this.paths) if (p === path) this.paths.set(fd, null);
  }

  mkdirSync(p: string, o: { mode: number }): void {
    this.live.mkdirSync(p, o);
    this.durable.mkdirSync(p, o);
  }
  rmdirSync(p: string): void {
    this.live.rmdirSync(p);
    try { this.durable.rmdirSync(p); } catch { /* same */ }
  }
  symlinkSync(target: string, p: string): void { this.live.symlinkSync(target, p); }
  readSync(fd: number, buf: Uint8Array, off: number, len: number, pos: number | null): number { return this.live.readSync(fd, buf, off, len, pos); }
  fstatSync(fd: number): StatLike { return this.live.fstatSync(fd); }
  statSync(p: string): StatLike { return this.live.statSync(p); }
  lstatSync(p: string): StatLike { return this.live.lstatSync(p); }
  accessSync(p: string, mode: number): void { this.live.accessSync(p, mode); }
  readdirSync(p: string): string[] { return this.live.readdirSync(p); }
  readlinkSync(p: string): string { return this.live.readlinkSync(p); }
  utimesSync(p: string, at: number, mt: number): void { this.live.utimesSync(p, at, mt); }
  lutimesSync(p: string, at: number, mt: number): void { this.live.lutimesSync(p, at, mt); }
  futimesSync(fd: number, at: number, mt: number): void { this.live.futimesSync(fd, at, mt); }
}
