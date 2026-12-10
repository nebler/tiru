// Fetch and build the test programs into programs/bin/ (git-ignored).
//
//   node programs/fetch.ts                     build everything that is missing (downloads are sha256-checked)
//   node programs/fetch.ts --force             rebuild everything
//   node programs/fetch.ts --import <dir>      copy the round 6 binaries from a round6/ folder instead
//                                              (their sha256 must match programs/manifest.json)
//   node programs/fetch.ts --only lua,neon     restrict to some programs
//   TIRU_PROGRAMS=<dir>                        write to <dir> instead of programs/bin (tests/suite.ts reads the same variable)
//
// Needs: zig 0.16 (clang 21, musl) for the arm64 Linux guests, the system C compiler for macOS natives,
// cargo with the aarch64-unknown-linux-musl target for the NEON test, and curl + tar for downloads.
//
// Every guest is a static arm64 Linux ELF. Natives (<name>.native) are only used by the benchmark for ratios.
// Rebuilt binaries need not be byte-identical to the round 6 ones (paths end up in debug info); the suite compares
// program output, which does not depend on that. The suite prints which build it ran against.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const here = import.meta.dirname;
const root = path.resolve(here, "..");
const bin = process.env.TIRU_PROGRAMS ?? path.join(here, "bin"), build = path.join(here, "build"), dl = path.join(build, "dl");
const manifest: Record<string, { round6: string; note?: string }> = JSON.parse(fs.readFileSync(path.join(here, "manifest.json"), "utf8")).guests;

const args = process.argv.slice(2);
const force = args.includes("--force");
const importDir = args.includes("--import") ? args[args.indexOf("--import") + 1] : undefined;
const only = args.includes("--only") ? args[args.indexOf("--only") + 1].split(",") : undefined;

const sha256 = (f: string) => crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
function sh(cmd: string, argv: string[], cwd: string, env: Record<string, string> = {}) {
  console.log(`  $ ${cmd} ${argv.map((a) => (/\s/.test(a) ? JSON.stringify(a) : a)).join(" ")}`);
  const r = spawnSync(cmd, argv, { cwd, stdio: ["ignore", "inherit", "inherit"], env: { ...process.env, ...env } });
  if (r.status !== 0) throw new Error(`${cmd} failed (exit ${r.status}${r.error ? ", " + r.error.message : ""})`);
}
function download(url: string, want: string): string {
  fs.mkdirSync(dl, { recursive: true });
  const f = path.join(dl, path.basename(new URL(url).pathname));
  if (!fs.existsSync(f) || sha256(f) !== want) sh("curl", ["-fsSL", "-o", f, url], dl);
  const got = sha256(f);
  if (got !== want) throw new Error(`${url}: sha256 ${got}, expected ${want}`);
  return f;
}
function unpack(archive: string, dirName: string): string {
  const d = path.join(build, dirName);
  if (!fs.existsSync(d)) {
    if (archive.endsWith(".zip")) sh("unzip", ["-q", "-o", archive, "-d", build], build);
    else sh("tar", ["-xf", archive, "-C", build], build);
  }
  return d;
}
const guestCC = ["cc", "-target", "aarch64-linux-musl", "-static", "-g"];
const zig = process.env.ZIG ?? "zig";
const nativeCC = process.env.CC ?? "cc";

type Recipe = () => void;
const recipes: Record<string, Recipe> = {
  lua() {
    const src = path.join(unpack(download("https://www.lua.org/ftp/lua-5.4.7.tar.gz", "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30"), "lua-5.4.7"), "src");
    const files = fs.readdirSync(src).filter((f) => f.endsWith(".c") && f !== "luac.c");
    sh(zig, [...guestCC, "-O2", "-DLUA_USE_POSIX", "-o", path.join(bin, "lua.guest"), ...files, "-lm"], src);
    sh(nativeCC, ["-O2", "-DLUA_USE_MACOSX", "-o", path.join(bin, "lua.native"), ...files, "-lm"], src);
  },
  sqlite3() {
    const src = unpack(download("https://sqlite.org/2026/sqlite-amalgamation-3540100.zip", "0a9c8e34352dad46006aa82836d5383bff9dc6bc9ce5a60553c05aa30e6ad1f9"), "sqlite-amalgamation-3540100");
    const flags = ["-O2", "-DSQLITE_THREADSAFE=0", "-DSQLITE_OMIT_LOAD_EXTENSION", "-DSQLITE_ENABLE_MATH_FUNCTIONS"];
    sh(zig, [...guestCC, ...flags, "-o", path.join(bin, "sqlite3.guest"), "shell.c", "sqlite3.c", "-lm"], src);
    sh(nativeCC, [...flags, "-o", path.join(bin, "sqlite3.native"), "shell.c", "sqlite3.c", "-lm"], src);
  },
  jq() {
    // the official static glibc release binary, unmodified (jq's tests are vendored in tests/jq/upstream)
    fs.copyFileSync(download("https://github.com/jqlang/jq/releases/download/jq-1.8.1/jq-linux-arm64", "6bc62f25981328edd3cfcfe6fe51b073f2d7e7710d7ef7fcdac28d4e384fc3d4"), path.join(bin, "jq.guest"));
    fs.chmodSync(path.join(bin, "jq.guest"), 0o755);
  },
  qjs() {
    const src = unpack(download("https://bellard.org/quickjs/quickjs-2025-04-26.tar.xz", "2f20074c25166ef6f781f381c50d57b502cb85d470d639abccebbef7954c83bf"), "quickjs-2025-04-26");
    const flags = ["-O2", "-fwrapv", "-funsigned-char", "-D_GNU_SOURCE", '-DCONFIG_VERSION="2025-04-26"'];
    const lib = ["quickjs.c", "dtoa.c", "libregexp.c", "libunicode.c", "cutils.c", "quickjs-libc.c"];
    // repl.c is generated from repl.js by a host qjsc, as in the Makefile
    sh(nativeCC, [...flags, '-DCONFIG_CC="cc"', '-DCONFIG_PREFIX="/usr/local"', "-o", "host-qjsc", "qjsc.c", ...lib, "-lm"], src);
    sh("./host-qjsc", ["-s", "-c", "-o", "repl.c", "-m", "repl.js"], src);
    const files = ["qjs.c", ...lib, "repl.c"];
    sh(zig, [...guestCC, ...flags, "-o", path.join(bin, "qjs.guest"), ...files, "-lm"], src);
    sh(nativeCC, [...flags, "-o", path.join(bin, "qjs.native"), ...files, "-lm"], src);
  },
  ngqjs() {
    const src = unpack(download("https://github.com/quickjs-ng/quickjs/archive/refs/tags/v0.10.1.tar.gz", "4e917eea3bb6051a0551fdd3aac45199ff705fa08920c15b824a08c5fbb032e4"), "quickjs-0.10.1");
    const flags = ["-O2", "-fwrapv", "-funsigned-char", "-D_GNU_SOURCE"];
    const files = ["qjs.c", "quickjs.c", "libregexp.c", "libunicode.c", "cutils.c", "quickjs-libc.c", "xsum.c", "gen/repl.c", "gen/standalone.c"];
    sh(zig, [...guestCC, ...flags, "-o", path.join(bin, "ngqjs.guest"), ...files, "-lm"], src);
    sh(nativeCC, [...flags, "-o", path.join(bin, "ngqjs.native"), ...files, "-lm"], src);
  },
  neontest() {
    const crate = path.join(root, "tests/neon");
    sh("cargo", ["build", "--release", "--target", "aarch64-unknown-linux-musl"], crate);
    fs.copyFileSync(path.join(crate, "target/aarch64-unknown-linux-musl/release/neontest"), path.join(bin, "neontest.guest"));
    if (process.arch === "arm64") { sh("cargo", ["build", "--release"], crate); fs.copyFileSync(path.join(crate, "target/release/neontest"), path.join(bin, "neontest.native")); }
  },
};
// round 6 file names inside the round6/ folder
const round6: Record<string, string[]> = {
  lua: ["browser/bin/lua.guest", "browser/bin/lua.native"], sqlite3: ["sqlite/bin/sqlite3.guest", "sqlite/bin/sqlite3.native"],
  jq: ["jq/bin/jq-rel.guest"], qjs: ["quickjs/bin/qjs.guest", "quickjs/bin/qjs.native"], ngqjs: ["quickjs/bin/ngqjs.guest", "quickjs/bin/ngqjs.native"],
};

fs.mkdirSync(bin, { recursive: true });
let failed = 0;
for (const name of Object.keys(recipes)) {
  if (only && !only.includes(name)) continue;
  const guest = path.join(bin, `${name}.guest`);
  if (fs.existsSync(guest) && !force) { console.log(`${name}: present (${sha256(guest).slice(0, 12)})`); continue; }
  try {
    if (importDir && round6[name]) {
      for (const rel of round6[name]) fs.copyFileSync(path.join(importDir, rel), path.join(bin, `${name}${path.extname(rel)}`));
      const got = sha256(guest);
      if (got !== manifest[name].round6) throw new Error(`imported ${name}.guest has sha256 ${got}, manifest says ${manifest[name].round6}`);
      console.log(`${name}: imported from round 6 (${got.slice(0, 12)})`);
    } else {
      console.log(`${name}: building`);
      recipes[name]();
      const got = sha256(guest);
      console.log(`${name}: built ${got.slice(0, 12)}${manifest[name]?.round6 === got ? " (identical to round 6)" : ""}`);
    }
  } catch (e) { failed++; console.error(`${name}: FAILED: ${(e as Error).message}`); }
}
process.exitCode = failed ? 1 : 0;
