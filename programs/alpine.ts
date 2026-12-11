// Fetch stock Alpine Linux aarch64 packages into a guest root file system for the dynamic-linking tests.
//
//   node programs/alpine.ts [--force]
//
// Everything runs in Docker (arm64 Alpine, image pinned by digest); nothing downloaded runs on the host:
//   1. `apk add` the packages, export /lib, /usr/lib, /usr/bin and /etc to programs/alpine/root/ (git-ignored)
//   2. build the small C test programs of tests/shlib/src with Alpine's gcc into root/usr/local/{bin,lib}
//   3. write programs/alpine/manifest.json: package versions and the sha256 of every exported ELF file
//
// The packages are whatever the Alpine 3.22 repository serves today, so a later fetch may get newer builds. The
// native reference outputs (tests/record-native.ts alpine) are recorded by running these exact files in Docker,
// and the suite prints a warning if the files differ from the ones in tests/alpine/files.json.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ALPINE_IMAGE = "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f";
export const PACKAGES = ["jq", "sqlite", "lua5.4", "python3"];
const here = import.meta.dirname;
const dir = path.join(here, "alpine"), root = path.join(dir, "root");
const src = path.resolve(here, "..", "tests", "shlib", "src");

function docker(args: string[], script: string) {
  console.log(`  $ docker run ${ALPINE_IMAGE} sh -c '${script.slice(0, 100)}${script.length > 100 ? "…" : ""}'`);
  const r = spawnSync("docker", ["run", "--rm", "--platform", "linux/arm64", ...args, ALPINE_IMAGE, "sh", "-ec", script], { stdio: ["ignore", "inherit", "inherit"] });
  if (r.status !== 0) throw new Error(`docker failed (exit ${r.status})`);
}

export function elfFiles(r: string): string[] {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) { const fd = fs.openSync(p, "r"); const b = Buffer.alloc(4); fs.readSync(fd, b, 0, 4, 0); fs.closeSync(fd); if (b.toString("latin1") === "\x7fELF") out.push(p); }
    }
  };
  walk(r); return out.sort();
}

function main() {
  const force = process.argv.includes("--force");
  if (fs.existsSync(path.join(root, "lib", "ld-musl-aarch64.so.1")) && !force) { console.log(`${root} exists (use --force to refetch)`); return; }
  fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(root, { recursive: true });
  // 1. runtime packages: export exactly the files the installed packages own (apk info -L), plus their versions
  docker(["-v", `${dir}:/out`], [
    `apk add --no-cache ${PACKAGES.join(" ")} >/dev/null`,
    `apk info -v 2>/dev/null | sort > /out/packages.txt`,
    // the container holds only these packages and their dependencies: export the directories wholesale
    `tar -C / -cf - lib usr/lib usr/bin usr/share/terminfo etc | tar -C /out/root -xf -`,
  ].join("\n"));
  // 2. test programs, built with the distribution's own compiler (PIE by default)
  docker(["-v", `${root}:/out`, "-v", `${src}:/src:ro`], [
    "apk add --no-cache gcc g++ musl-dev >/dev/null",
    "mkdir -p /out/usr/local/bin /out/usr/local/lib && cd /src",
    "gcc -O2 -fPIC -shared -o /out/usr/local/lib/libdemo.so libdemo.c",
    "gcc -O2 -fPIC -shared -o /out/usr/local/lib/libplugin.so plugin.c -L/out/usr/local/lib -ldemo",
    "gcc -O2 -o /out/usr/local/bin/demo main.c -L/out/usr/local/lib -ldemo",
    "gcc -O2 -static-pie -o /out/usr/local/bin/demo-static-pie spie.c libdemo.c",
    "gcc -O2 -no-pie -o /out/usr/local/bin/demo-nopie main.c -L/out/usr/local/lib -ldemo",
    "g++ -O2 -fPIC -shared -o /out/usr/local/lib/libshapes.so shapes.cc",
    "g++ -O2 -o /out/usr/local/bin/cxxdemo cxxmain.cc -L/out/usr/local/lib -lshapes",
  ].join("\n"));
  fs.mkdirSync(path.join(root, "etc"), { recursive: true });
  const files = Object.fromEntries(elfFiles(root).map((f) => ["/" + path.relative(root, f), crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex")]));
  fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify({ image: ALPINE_IMAGE, packages: fs.readFileSync(path.join(dir, "packages.txt"), "utf8").trim().split("\n"), elf: files }, null, 1) + "\n");
  console.log(`${Object.keys(files).length} ELF files in ${root}`);
}

if (import.meta.main) main();
