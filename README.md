# tiru

tiru translates **static arm64 Linux ELF executables to WebAssembly ahead of time**, and runs them on a small
Linux system-call host written in TypeScript (Node or a browser tab). No emulator, no LLVM: one Rust program with no
dependencies decodes A64 instruction words, recovers functions and control flow, and emits Wasm bytes directly.

It runs unmodified Lua 5.4, the sqlite3 shell, the official `jq-linux-arm64` release binary (static glibc) and two
QuickJS engines with output byte-identical to the same ELFs on native arm64 Linux (or under unkernel).

It also runs **dynamically linked programs from stock Alpine packages** (jq + libjq + oniguruma, sqlite3 +
libsqlite3 + readline, Lua 5.4, CPython 3.12 with `dlopen`ed extension modules and OpenSSL, C++ with libstdc++
exceptions): every ELF file is translated once into its own position-independent module, and the guest's own musl
`ld.so` loads and relocates them. See [docs/shared-libraries.md](docs/shared-libraries.md).

## Layout

| Path | What |
|---|---|
| `crates/tiru/` | the translator: `src/lift.rs` (A64 decoder + Wasm emitter, also the register use/def analysis), `src/main.rs` (ELF loading, function discovery, jump tables, structuring, irreducible-loop repair, register dataflow, module assembly), `src/tests.rs` |
| `crates/tiru-fuzz/` | differential fuzzers: random A64 instruction sequences and random C programs, native arm64 Linux vs translated (see `docs/testing.md`) |
| `host/core.ts` | platform-neutral Linux host: memory image, stack/auxv, brk/mmap, about 60 system calls; file calls go through an `fs`-shaped interface |
| `host/node.ts` | Node adapter (real files via `node:fs`, CPU clocks) and command-line runner |
| `host/memfs.ts` | in-memory file system for the browser |
| `web/` | browser demo: Lua REPL (Worker + `Atomics.wait`, or JSPI), arm64 ↔ Wasm per-instruction map viewer, dev server |
| `programs/` | `fetch.ts` builds/downloads the guest programs into `programs/bin/` (git-ignored); `manifest.json` has the round 6 hashes; `alpine.ts` fetches Alpine aarch64 packages in Docker into `programs/alpine/root/` (git-ignored) |
| `docs/` | `shared-libraries.md`: PIC translation, loading through the guest's ld.so, what works |
| `web/` | the showcase site: the four programs in the browser (Worker + `Atomics.wait`, or JSPI), in-page correctness checks, the arm64 ↔ Wasm translation view, a race against unkernel; `build.ts` builds it into `out/site/`, `serve.ts` serves it, `check.ts` drives it headless |
| `programs/` | `fetch.ts` builds/downloads the guest programs into `programs/bin/` (git-ignored); `manifest.json` has the round 6 hashes |
| `tests/` | the differential suite (`suite.ts`), its cases and recorded reference outputs, the NEON inline-asm test crate (`tests/neon`), the benchmark (`bench.ts`) |

## Build and run

Needs Rust (1.85+), Node 24 (runs `.ts` directly), and to build the guests: zig 0.16, the system C compiler,
`rustup target add aarch64-unknown-linux-musl`, curl and tar/unzip. Docker is only needed to re-record native
reference outputs.

```sh
cargo build --release
node programs/fetch.ts                    # builds lua, sqlite3, qjs, ngqjs, neontest; downloads jq (sha256-pinned)
                                          # or: node programs/fetch.ts --import <dir>

target/release/tiru programs/bin/lua.guest -o out/lua.wasm > out/lua.json
node host/node.ts out/lua.wasm out/lua.json programs/bin/lua.guest -e 'print(_VERSION)'
```

Dynamically linked programs from an unpacked root file system (modules are translated on first use into
`out/modcache`):

```sh
node programs/alpine.ts                   # Docker: Alpine 3.22 aarch64 jq, sqlite, lua5.4, python3 + test programs
node host/node.ts --root programs/alpine/root /usr/bin/python3 -c 'import json; print(json.dumps([1, 2]))'
```

`tiru --help`-style usage is printed when run without arguments. Useful flags: `--map out.json` (guest pc → Wasm
offset map), `--no-names`, `--count-calls`, `--fntrace`; ablations `--trust-abi`, `--dispatch`, `--no-irr-fix`,
`--no-share-tables`, `--eager-flush`, `--no-reentry` (no loop functions), `--reentry-period N` (default 4096),
`--no-summaries` (no call summaries). Host knobs are listed at the top of `host/node.ts` (`TIRU_TIME`, `TIRU_TTY`,
`TIRU_STRACE`, …).

Node strips the host's TypeScript on every start, about 0.15 s CPU; `export NODE_COMPILE_CACHE=~/.cache/node`
(any directory) caches that, and a whole `jq -n 1` then takes about 0.12 s CPU instead of 0.26 s.

Browser demo: `node web/prepare.ts && node web/serve.ts`, then open `http://127.0.0.1:8737/web/` (REPL) or
`/web/map.html?fn=luaV_execute`. `node web/check.ts` is a headless smoke test if `playwright-core` is available.
### The showcase site

```sh
node web/build.ts             # translates sqlite3, jq, lua, qjs into out/site/ with address maps, disassembly, test data
node web/serve.ts             # http://127.0.0.1:8737/  (127.0.0.1 only; sends COOP/COEP)
node web/check.ts [--shots]   # headless: every program, the in-page checks, the translation view, the race
```

`out/site/` is plain static files (about 90 MB, mostly the per-function map shards; each program loads only when
used). It can go on any static host. Interactive prompts need a blocking `read(0)`; two ways are built in:

- **Worker + `Atomics.wait`** (default when the page is cross-origin isolated): needs the headers
  `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`. `serve.ts` sends them;
  `out/site/_headers` sets them on Netlify / Cloudflare Pages.
- **JSPI on the main thread** (`?stdin=jspi`, and the fallback without those headers): `env.sys` is a
  `WebAssembly.Suspending` import, so no headers are needed, but the tab is busy while the guest computes.

Batch runs (jq, the checks) use a Worker without shared memory and work either way. The race panel loads unkernel's
browser build from `vendor/unkernel/` if `build.ts` found it (`UNKERNEL_DIR`, default jom's `node_modules`);
otherwise it shows the recorded numbers. `tiru --map` (format version 2) is what the translation view reads:
per-instruction guest pc → Wasm offset, glue spans (register flush/reload, return-pc check, entry loads), blocks with
successors and loop headers, and resolved jump tables. Verified in Chrome 159, Playwright's Firefox and WebKit
(`node web/check.ts --browser=firefox|webkit`); screenshots in `web/screenshots/`.

## The differential suite

```sh
node tests/suite.ts            # builds tiru, translates all programs, runs every group in parallel worker threads
node tests/suite.ts --only jq-upstream,neon --no-build
TIRU_FLAGS="--reentry-period 1" node tests/suite.ts    # extra translator flags, e.g. re-enter on every back-edge
node tests/suite.ts --browser   # also builds the site and runs its headless browser check (needs playwright-core)
cargo test && cargo clippy --all-targets
```

Guests run in-process: one compiled module per program, a fresh instance per guest process. Current result, on the
round 6 binaries and on binaries rebuilt from source by `programs/fetch.ts` alike:

| group | checks | reference |
|---|---|---|
| `lua` | Lua `t1.lua` (float formatting, libm, pcall/error via longjmp, coroutines, string.pack, …) | round 6 output, = unkernel and native after masking one heap pointer |
| `sqlite` | 110-line SQL script; two-process on-file database (WAL, ATTACH, VACUUM, savepoints): stdout, stderr, exit codes, file sizes, md5 of both DB files | outputs and md5s computed inside unkernel running the same ELF |
| `jq-upstream` | jq 1.8.1's own `--run-tests` suites: 838 tests in 7 files | native arm64 passes the same 838 |
| `jq-diff` | 69 cases over GitHub event JSON (paths, regex, dates, number formatting, errors, flags): stdout, stderr, exit code | the same ELF on native arm64 Linux (Docker), recorded in round 6 |
| `quickjs-bellard`, `quickjs-ng` | t1.js plus the engines' own test files (8 + 23 cases) | the same ELFs on native arm64 Linux (Docker), `tests/record-native.ts` |
| `browser-host` | Lua and the sqlite file database through `host/memfs.ts` (the browser path) | as above |
| `neon` | 116 NEON instructions × 6 inputs in inline asm, one line per result | the program run natively on the Mac; the first 510 lines are round 6's recording |
| `fuzz` | 256 fixed-seed random instruction-sequence cases and 5 regressions, 50 compiled random C programs (6 seeds at -O0..-O3, the programs of the bugs the fuzzers found); needs zig | the same ELFs on native arm64 Linux (Docker), `node tests/record-native.ts fuzz` |
| `startup` | budgets from the translator's statistics (largest `br_table`, largest function, loop functions present, jq code size) and a whole `jq -n 1` process under 1.2 s CPU | regression guard for startup time |

All **1978 / 1978** checks pass. A failure prints where the output first differs. The fuzzers behind the `fuzz` group
run with a time budget: `target/release/tiru-fuzz all --time 600` (details, and the bugs they found, in
`docs/testing.md`).
| `neon` | 120 NEON instructions × 6 inputs in inline asm, one line per result | the program run natively on the Mac; the first 510 lines are round 6's recording |
| `alpine` | stock Alpine programs, dynamically linked: a PIE/.so/dlopen/TLS demo, non-PIE, static PIE, C++ exceptions across a .so, Lua, CPython, the sqlite tests | the same files natively in arm64 Alpine (Docker), `tests/record-native.ts alpine` |
| `alpine-jq` | Alpine's jq 1.8.2 (libjq, oniguruma): the 838 upstream tests and the 69 jq-diff cases | as above |

All **2592 / 2592** checks pass (the `alpine` groups need `node programs/alpine.ts` first). A failure prints where
the output first differs.

## Performance baseline

`node tests/bench.ts --write` records `tests/bench-baseline.md`. Numbers are CPU time on a shared, loaded Mac;
compare ratios. In short: translated code runs **3.6–5.8× native** in steady state and **4.5–6.2×** for a whole cold
process (before the startup work: 5.4–12.9×). A whole `jq -n 1` takes 0.26 s CPU (it was 2.95 s). What is left
between cold and warm is mostly TurboFan compiling the hot functions of sqlite3 and QuickJS (0.4–0.9 s). Two
things in the translator matter most for that: big interpreter loops become **loop functions** that tail-call
themselves every 4096 back-edges (Wasm has no on-stack replacement, so a loop that runs for the whole activation
would otherwise stay in Liftoff code), and jump tables switch on the guest's table index (V8's compile time grows
faster than linearly in br_table size).

## Current limits

- **Dynamic linking through the guest's own ld.so** (musl tested): see docs/shared-libraries.md for its limits.
- **Threads are cooperative**: a new thread runs to completion when another would block in `futex`; no preemption.
  No `fork`, `exec`, signals or `popen`. `ldaxr/stlxr` are plain loads/stores. Self-signals with a fatal default end the process with 128+signal.
- **Host semantics are minimal.** One process, `mmap` of files copies the bytes (no shared mappings), record locks
  are always granted, `ppoll` reports nothing pending, `getrandom` is deterministic, no sockets, no `/proc`.
- **NEON coverage is what real programs needed** (glibc and musl string routines, clang autovectorisation in
  sqlite and QuickJS). SVE, MTE, MOPS and `dc zva` are unsupported; glibc only selects them through HWCAP bits the
  host does not advertise. Vector registers are two i64 halves, converted to `v128` per operation.
- **FP:** scalar ops match ARM on arm64 hosts; fused multiply-add uses relaxed SIMD and NaN payloads follow the host
  CPU, so x86-64 hosts may differ. Rounding modes and FP exception flags are not modelled.
- **Speed vs building from source:** about 2–3.5× slower than the same program compiled from source to Wasm on
  the same engine, mostly because guest registers cross calls through Wasm globals (calling-convention recovery is
  the known fix, not built; direct calls already skip registers the callee provably does not touch) and because
  translated functions are large and compile slowly in V8. Against an
  emulator (unkernel's JIT) it is 4–9× faster.
- Guest addresses are wrapped to 32 bits; programs that tag high pointer bits break.
- Run-time code generation (JITs) cannot be translated ahead of time.

## History

Built in rounds of experiments (round 5: the translator on Lua; round 6: sqlite3, jq, QuickJS and the browser in
four separate copies). This repository merges the four round 6 copies; see `git log` for what each merge kept.
