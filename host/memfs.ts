// In-memory file system with the node:fs-shaped interface host/core.ts expects (FsLike).
// Used by the browser pages (web/) and by the suite to exercise the browser code path in Node.
// Paths are absolute ("/a/b") or relative to "/", resolved component-by-component with full POSIX symlink
// expansion for intermediate components (and the final component unless nofollow).
import type { FsLike, StatLike } from "./core.ts";

interface Node { link?: string; dir: boolean; data: Uint8Array; size: number; mode: number; ino: number; mtimeMs: number; atimeMs: number; ctimeMs: number }
const err = (code: string, p: string) => Object.assign(new Error(`${code}: ${p}`), { code });

export class MemFs implements FsLike {
  constants = { O_RDONLY: 0, O_WRONLY: 1, O_RDWR: 2, O_CREAT: 0o100, O_EXCL: 0o200, O_TRUNC: 0o1000, O_APPEND: 0o2000 };
  private nodes = new Map<string, Node>();
  private open = new Map<number, { node: Node; append: boolean; access: number }>();
  private nextFd = 1000; private nextIno = 2;
  private budget = Infinity;
  private clock = () => Date.now();
  private readonly ownClock: boolean;
  /** `nowMs`: the clock for file times (default Date.now, or the virtual clock of the host using this file system) */
  constructor(files: Record<string, Uint8Array | string> = {}, budget = Infinity, nowMs?: () => number) {
    this.budget = budget;
    this.ownClock = nowMs !== undefined;
    if (nowMs) this.clock = nowMs;
    this.nodes.set("/", this.mk(true));
    const enc = new TextEncoder();
    for (const [p, d] of Object.entries(files)) this.writeFile(p, typeof d === "string" ? enc.encode(d) : d);
  }
  useClock(nowMs: (() => number) | undefined) { if (!this.ownClock) this.clock = nowMs ?? (() => Date.now()); }
  private mk(dir: boolean, data = new Uint8Array(0)): Node { const t = this.clock(); return { dir, data, size: data.length, mode: dir ? 0o040755 : 0o100644, ino: this.nextIno++, mtimeMs: t, atimeMs: t, ctimeMs: t }; }
  private parent(p: string) { const i = p.lastIndexOf("/"); return i <= 0 ? "/" : p.slice(0, i); }
  /**
   * Resolve a path component-by-component like POSIX path_lookupat:
   * - Intermediate components must exist and resolve to directories (otherwise ENOENT / ENOTDIR).
   * - Symlinks are expanded in intermediate components and, when `followLast` or a trailing slash is
   *   present, in the final component (up to 40 hops, else ELOOP).
   * - A trailing slash on an existing non-directory throws ENOTDIR.
   */
  private resolvePath(p: string, followLast = true, checkTrailingNonDir = true): string {
    if (p === "") throw err("ENOENT", p);
    let trailingSlash = p.length > 1 && p.endsWith("/");
    let resolved: string[] = [];
    const queue = p.split("/").filter(Boolean);
    let hops = 0;
    while (queue.length > 0) {
      const comp = queue.shift()!;
      if (comp === ".") continue;
      if (comp === "..") { resolved.pop(); continue; }
      const isLast = queue.length === 0;
      const cand = "/" + [...resolved, comp].join("/");
      const n = this.nodes.get(cand);
      if (!isLast) {
        if (!n) throw err("ENOENT", p);
        if (n.link !== undefined) {
          if (++hops > 40) throw err("ELOOP", p);
          const linkParts = n.link.split("/").filter(Boolean);
          if (n.link.startsWith("/")) resolved = [];
          queue.unshift(...linkParts);
          continue;
        }
        if (!n.dir) throw err("ENOTDIR", p);
        resolved.push(comp);
      } else {
        if (n && n.link !== undefined && (followLast || trailingSlash)) {
          if (++hops > 40) throw err("ELOOP", p);
          const linkTrailing = n.link.length > 1 && n.link.endsWith("/");
          if (linkTrailing) trailingSlash = true;
          const linkParts = n.link.split("/").filter(Boolean);
          if (n.link.startsWith("/")) resolved = [];
          if (linkParts.length === 0 && n.link.startsWith("/")) break;
          queue.unshift(...linkParts);
          continue;
        }
        if (checkTrailingNonDir && trailingSlash && n && !n.dir) throw err("ENOTDIR", p);
        resolved.push(comp);
      }
    }
    return "/" + resolved.join("/");
  }
  /** Resolve parent directory components (creating missing directories and following existing dir symlinks). */
  private resolveOrCreateParent(p: string): { dir: string; leaf: string } {
    const parts = p.split("/").filter(Boolean);
    if (parts.length === 0) throw err("EISDIR", p);
    const leaf = parts.pop()!;
    let resolved: string[] = [];
    const queue = [...parts];
    let hops = 0;
    while (queue.length > 0) {
      const comp = queue.shift()!;
      if (comp === ".") continue;
      if (comp === "..") { resolved.pop(); continue; }
      const cand = "/" + [...resolved, comp].join("/");
      const n = this.nodes.get(cand);
      if (!n) {
        this.nodes.set(cand, this.mk(true));
        resolved.push(comp);
      } else if (n.link !== undefined) {
        if (++hops > 40) throw err("ELOOP", p);
        if (n.link.startsWith("/")) resolved = [];
        queue.unshift(...n.link.split("/").filter(Boolean));
      } else if (!n.dir) {
        throw err("ENOTDIR", p);
      } else {
        resolved.push(comp);
      }
    }
    return { dir: "/" + resolved.join("/"), leaf };
  }
  /** canonical normalized path with all symlinks resolved */
  realpath(p: string): string { return this.resolvePath(p, true); }
  /** the node at p; symbolic links in intermediate components (and the last unless `nofollow`) are followed */
  private get(p: string, nofollow = false) {
    const q = this.resolvePath(p, !nofollow);
    const n = this.nodes.get(q);
    if (!n) throw err("ENOENT", p);
    return n;
  }
  /** create a file (resolving existing directory symlinks and auto-creating missing parent directories) */
  writeFile(p: string, data: Uint8Array) {
    const { dir, leaf } = this.resolveOrCreateParent(p);
    const q = dir === "/" ? "/" + leaf : dir + "/" + leaf;
    this.nodes.set(q, this.mk(false, data));
  }
  /** create a symbolic link (resolving existing directory symlinks and auto-creating missing parent directories) */
  writeSymlink(target: string, p: string) {
    const { dir, leaf } = this.resolveOrCreateParent(p);
    const q = dir === "/" ? "/" + leaf : dir + "/" + leaf;
    const n = this.mk(false); n.link = target; n.mode = 0o120777;
    this.nodes.set(q, n);
  }
  readFile(p: string): Uint8Array { const n = this.get(p); return n.data.subarray(0, n.size); }
  private stat(n: Node): StatLike { const sz = n.link !== undefined ? n.link.length : n.dir ? 4096 : n.size; return { mode: n.mode, size: sz, ino: n.ino, nlink: 1, atimeMs: n.atimeMs, mtimeMs: n.mtimeMs, ctimeMs: n.ctimeMs, isDirectory: () => n.dir, isSymbolicLink: () => n.link !== undefined }; }
  private fd(h: number) { const f = this.open.get(h); if (!f) throw err("EBADF", String(h)); return f; }
  private grow(n: Node, end: number) {
    if (end > n.data.length) {
      const capacity = Math.max(end, n.data.length * 2, 4096);
      if (capacity > this.budget) throw err("ENOSPC", "file storage limit");
      this.budget -= capacity;
      const b = new Uint8Array(capacity); b.set(n.data.subarray(0, n.size)); n.data = b; }
    if (end > n.size) { n.data.fill(0, n.size, end); n.size = end; }
  }

  openSync(p: string, flags: number, mode = 0o644) {
    const trailingSlash = p.length > 1 && p.endsWith("/");
    const q = this.resolvePath(p, true); let n = this.nodes.get(q); const C = this.constants;
    const access = flags & 3;
    if (n && flags & C.O_CREAT && flags & C.O_EXCL) throw err("EEXIST", p);
    if (!n) {
      if (!(flags & C.O_CREAT)) throw err("ENOENT", p);
      if (trailingSlash) throw err("EISDIR", p);
      const par = this.nodes.get(this.parent(q)); if (!par) throw err("ENOENT", p); if (!par.dir) throw err("ENOTDIR", p);
      n = this.mk(false); n.mode = 0o100000 | (mode & 0o777); this.nodes.set(q, n);
    }
    if (n.dir && access !== C.O_RDONLY) throw err("EISDIR", p);
    if (flags & C.O_TRUNC) {
      if (n.dir) throw err("EISDIR", p);
      if (access === C.O_RDONLY) throw err("EINVAL", p);
      n.size = 0;
    }
    const h = this.nextFd++; this.open.set(h, { node: n, append: !!(flags & C.O_APPEND), access }); return h;
  }
  closeSync(h: number) { this.fd(h); this.open.delete(h); }
  readSync(h: number, buf: Uint8Array, off: number, len: number, pos: number | null) {
    const f = this.fd(h);
    if (f.access === this.constants.O_WRONLY) throw err("EBADF", String(h));
    if (pos === null) throw err("ESPIPE", String(h));
    const { node } = f;
    const k = Math.max(0, Math.min(len, node.size - pos)); buf.set(node.data.subarray(pos, pos + k), off); return k;
  }
  writeSync(h: number, buf: Uint8Array, off: number, len: number, pos: number | null) {
    const f = this.fd(h);
    if (f.access === this.constants.O_RDONLY) throw err("EBADF", String(h));
    const at = f.append || pos === null ? f.node.size : pos;
    this.grow(f.node, at + len); f.node.data.set(buf.subarray(off, off + len), at); f.node.mtimeMs = this.clock(); return len;
  }
  fstatSync(h: number) { return this.stat(this.fd(h).node); }
  statSync(p: string) { return this.stat(this.get(p)); }
  lstatSync(p: string) { return this.stat(this.get(p, true)); }
  ftruncateSync(h: number, len: number) {
    const f = this.fd(h);
    if (f.access === this.constants.O_RDONLY) throw err("EINVAL", String(h));
    if (len < 0) throw err("EINVAL", String(h));
    const n = f.node;
    if (len > n.size) this.grow(n, len); else n.size = len;
  }
  fsyncSync(h: number) { this.fd(h); }
  unlinkSync(p: string) { const q = this.resolvePath(p, false); const n = this.nodes.get(q); if (!n) throw err("ENOENT", p); if (n.dir) throw err("EISDIR", p); this.nodes.delete(q); }
  rmdirSync(p: string) {
    const q = this.resolvePath(p, false); const n = this.nodes.get(q); if (!n) throw err("ENOENT", p); if (!n.dir) throw err("ENOTDIR", p);
    if (q === "/") throw err("EBUSY", p);
    if (this.readdirSync(q).length) throw err("ENOTEMPTY", p); this.nodes.delete(q);
  }
  mkdirSync(p: string, opts: { mode: number }) {
    const q = this.resolvePath(p, false, false); if (this.nodes.has(q)) throw err("EEXIST", p);
    const par = this.nodes.get(this.parent(q));
    if (!par) throw err("ENOENT", p);
    if (!par.dir) throw err("ENOTDIR", p);
    const n = this.mk(true); n.mode = 0o040000 | (opts.mode & 0o777); this.nodes.set(q, n);
  }
  renameSync(a: string, b: string) {
    const qa = this.resolvePath(a, false);
    const qb = this.resolvePath(b, false);
    const node = this.nodes.get(qa);
    if (!node) throw err("ENOENT", a);
    const dstParent = this.nodes.get(this.parent(qb));
    if (!dstParent) throw err("ENOENT", b);
    if (!dstParent.dir) throw err("ENOTDIR", b);
    if (!node.dir && b.endsWith("/")) throw err("ENOTDIR", b);
    if (qa === qb) return;
    if (node.dir && (qb === qa || qb.startsWith(qa + "/"))) throw err("EINVAL", b);
    const existing = this.nodes.get(qb);
    if (existing) {
      if (node.dir && !existing.dir) throw err("ENOTDIR", b);
      if (!node.dir && existing.dir) throw err("EISDIR", b);
      if (node.dir && existing.dir) {
        if (this.readdirSync(qb).length) throw err("ENOTEMPTY", b);
        this.nodes.delete(qb);
      }
    }
    // Only directories need their descendants moved. Keep open handles
    // pointing at the same node, even when replacing an existing name.
    if (!node.dir) { this.nodes.delete(qa); this.nodes.set(qb, node); return; }
    for (const [k, v] of [...this.nodes]) if (k === qa || k.startsWith(qa + "/")) { this.nodes.delete(k); this.nodes.set(qb + k.slice(qa.length), v); }
  }
  accessSync(p: string, _mode: number) { this.get(p); }
  readdirSync(p: string) {
    const q = this.resolvePath(p, true); const n = this.nodes.get(q); if (!n) throw err("ENOENT", p); if (!n.dir) throw err("ENOTDIR", p);
    const pre = q === "/" ? "/" : q + "/";
    return [...this.nodes.keys()].filter((k) => k !== q && k.startsWith(pre) && !k.slice(pre.length).includes("/")).map((k) => k.slice(pre.length)).sort();
  }
  readlinkSync(p: string): string { const n = this.get(p, true); if (n.link === undefined) throw err("EINVAL", p); return n.link; }
  symlinkSync(target: string, p: string) {
    const q = this.resolvePath(p, false); if (this.nodes.has(q)) throw err("EEXIST", p);
    const par = this.nodes.get(this.parent(q));
    if (!par) throw err("ENOENT", p);
    if (!par.dir) throw err("ENOTDIR", p);
    const n = this.mk(false); n.link = target; n.mode = 0o120777; this.nodes.set(q, n);
  }
  utimesSync(p: string, at: number, mt: number) { const n = this.get(p); n.atimeMs = at * 1000; n.mtimeMs = mt * 1000; }
  lutimesSync(p: string, at: number, mt: number) { const n = this.get(p, true); n.atimeMs = at * 1000; n.mtimeMs = mt * 1000; }
  futimesSync(h: number, at: number, mt: number) { const n = this.fd(h).node; n.atimeMs = at * 1000; n.mtimeMs = mt * 1000; }
}
