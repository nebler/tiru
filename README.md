# tiru

tiru translates **static arm64 Linux ELF executables to WebAssembly ahead of time**, and runs them on a small
Linux system-call host written in TypeScript (Node or a browser tab). No emulator, no LLVM: one Rust program with no
dependencies decodes A64 instruction words, recovers functions and control flow, and emits Wasm bytes directly.

It runs unmodified Lua 5.4, the sqlite3 shell, the official `jq-linux-arm64` release binary (static glibc) and two
QuickJS engines with output byte-identical to the same ELFs on native arm64 Linux (or under unkernel).

## Layout

| Path | What |
|---|---|
| `crates/tiru/` | the translator: `src/lift.rs` (A64 decoder + Wasm emitter, also the register use/def analysis), `src/main.rs` (ELF loading, function discovery, jump tables, structuring, irreducible-loop repair, register dataflow, module assembly), `src/tests.rs` |
| `crates/tiru-fuzz/` | differential fuzzers: random A64 instruction sequences and random C programs, native arm64 Linux vs translated (see `docs/testing.md`) |
| `host/core.ts` | platform-neutral Linux host: memory image, stack/auxv, brk/mmap, about 60 system calls; file calls go through an `fs`-shaped interface |
| `host/node.ts` | Node adapter (real files via `node:fs`, CPU clocks) and command-line runner |
| `host/memfs.ts` | in-memory file system for the browser |
| `web/` | browser demo: Lua REPL (Worker + `Atomics.wait`, or JSPI), arm64 ↔ Wasm per-instruction map viewer, dev server |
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

`tiru --help`-style usage is printed when run without arguments. Useful flags: `--map out.json` (guest pc → Wasm
offset map), `--no-names`, `--count-calls`, `--fntrace`; ablations `--trust-abi`, `--dispatch`, `--no-irr-fix`,
`--no-share-tables`, `--eager-flush`. Host knobs are listed at the top of `host/node.ts` (`TIRU_TIME`, `TIRU_TTY`,
`TIRU_STRACE`, …).

Browser demo: `node web/prepare.ts && node web/serve.ts`, then open `http://127.0.0.1:8737/web/` (REPL) or
`/web/map.html?fn=luaV_execute`. `node web/check.ts` is a headless smoke test if `playwright-core` is available.

## The differential suite

```sh
node tests/suite.ts            # builds tiru, translates all programs, runs every group in parallel worker threads
node tests/suite.ts --only jq-upstream,neon --no-build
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

All **1961 / 1961** checks pass. A failure prints where the output first differs. The fuzzers behind the `fuzz` group
run with a time budget: `target/release/tiru-fuzz all --time 600` (details, and the bugs they found, in
`docs/testing.md`).

## Performance baseline

`node tests/bench.ts --write` records `tests/bench-baseline.md`. Numbers are CPU time on a shared, loaded Mac;
compare ratios. In short: translated code runs **3.8–5.9× native** in steady state (5.4–12.9× for a whole cold process), and V8's tier-up and compile
of large translated modules add a lot for short runs (jq is the worst case).

## Current limits

- **Static executables only.** No dynamic linking, `dlopen` or shared objects (PIE analysis works, loading does not).
- **No threads, `fork`, `exec`, signals or `popen`.** `clone` is not implemented; `ldaxr/stlxr` are plain
  loads/stores (valid for one thread). Self-signals with a fatal default end the process with 128+signal.
- **Host semantics are minimal.** One process, `mmap` of files copies the bytes (no shared mappings), record locks
  are always granted, `ppoll` reports nothing pending, `getrandom` is deterministic, no sockets, no `/proc`.
- **NEON coverage is what real programs needed** (glibc and musl string routines, clang autovectorisation in
  sqlite and QuickJS). SVE, MTE, MOPS and `dc zva` are unsupported; glibc only selects them through HWCAP bits the
  host does not advertise. Vector registers are two i64 halves, converted to `v128` per operation.
- **FP:** scalar ops match ARM on arm64 hosts; fused multiply-add uses relaxed SIMD and NaN payloads follow the host
  CPU, so x86-64 hosts may differ. Rounding modes and FP exception flags are not modelled.
- **Speed vs building from source:** about 2–3.5× slower than the same program compiled from source to Wasm on
  the same engine, mostly because guest registers cross calls through Wasm globals (calling-convention recovery is
  the known fix, not built) and because translated functions are large and compile slowly in V8. Against an
  emulator (unkernel's JIT) it is 4–9× faster.
- Guest addresses are wrapped to 32 bits; programs that tag high pointer bits break.
- Run-time code generation (JITs) cannot be translated ahead of time.

## History

Built in rounds of experiments (round 5: the translator on Lua; round 6: sqlite3, jq, QuickJS and the browser in
four separate copies). This repository merges the four round 6 copies; see `git log` for what each merge kept.
