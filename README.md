# tiru

tiru translates **arm64 Linux ELF executables and shared objects to WebAssembly ahead of time**, and runs them on a
small Linux system-call host written in TypeScript (Node or a browser tab). No emulator, no LLVM: one Rust program with no
dependencies decodes A64 instruction words, recovers functions and control flow, and emits Wasm bytes directly.

It runs unmodified Lua 5.4, the sqlite3 shell, the official `jq-linux-arm64` release binary (static glibc) and two
QuickJS engines with output byte-identical to the same ELFs on native arm64 Linux (or under unkernel).

It also runs **dynamically linked programs from stock Alpine packages** (jq + libjq + oniguruma, sqlite3 +
libsqlite3 + readline, Lua 5.4, CPython 3.12 with `dlopen`ed extension modules and OpenSSL, C++ with libstdc++
exceptions): every ELF file is translated into its own position-independent module, and the guest's own musl `ld.so`
loads and relocates them. This also works in a browser tab: the site runs Alpine's Lua, and
`tests/browser-shlib.ts` checks Alpine's jq there too. A library is compiled when the program first calls into it, so
those that it never calls cost next to nothing. Libraries linked by GNU ld and by LLD (tested with `zig cc`) both load.
See [docs/shared-libraries.md](docs/shared-libraries.md).

**Static Go programs** (tested with Go 1.27, `CGO_ENABLED=0`, also stripped) run with `--cooperative`: goroutines,
channels, stack growth, `defer`/`recover`, timers.

The **showcase site** (`web/`) runs sqlite3, jq, Lua and QuickJS in a browser tab: interactive prompts, a jq
playground, jq's 838 upstream tests and the other suite checks in-page, a side-by-side arm64 ↔ Wasm translation view,
a live race against an emulator, and Alpine's dynamically linked Lua. Two more pages:

- `crash.html`, the **Browser Crash-Consistency Explorer**: cuts the power or fails the disk at each write and fsync of an
  unmodified sqlite3, then starts it again on what survived.
- `bomb.html`, the **Interactive AArch64 Binary Bomb Lab**: a binary to defuse while watching its arm64 code, the
  translated Wasm and its system calls.

Correctness is checked by a differential suite against native
runs (most of its 8434 checks are single output lines of one SIMD test program) and by two differential fuzzers (`crates/tiru-fuzz`).

## Layout

| Path | What |
|---|---|
| `crates/tiru/` | the dependency-free translator: a library (`src/lib.rs` has the phases), a thin CLI (`src/main.rs`, `cli.rs`) and the browser's Wasm entry (`src/browser.rs`); see [How it translates](#how-it-translates) |
| `crates/tiru-fuzz/` | differential fuzzers: random A64 instruction sequences and random C programs, native arm64 Linux vs translated (see `docs/testing.md`) |
| `host/` | platform-neutral Linux host (`core.ts`, typed arm64 ABI in `abi.ts`, `CodeArena`/`MmapAllocator` in `arena.ts`, on-demand libraries in `lazy.ts`, in-memory `memfs.ts`), Node adapter + atomic module cache (`node.ts`), and warm worker-pool runner (`runner.ts`, `job.ts`, `service.ts`) |
| `programs/` | `fetch.ts` builds/downloads the guest programs into `programs/bin/` (git-ignored); `manifest.json` has the round 6 hashes; `alpine.ts` fetches Alpine aarch64 packages in Docker into `programs/alpine/root/` (git-ignored) |
| `docs/` | `shared-libraries.md`: PIC translation, loading through the guest's ld.so, what works; `testing.md`: the suite, the fuzzers and the bugs they found |
| `web/` | the showcase site: the static programs and Alpine packages in the browser (Worker + `Atomics.wait`, or JSPI), in-page correctness checks, the arm64 ↔ Wasm translation view, a race against unkernel, a page for your own program (`try.html`), `crash.html` and `bomb.html`; `build.ts` builds it into `out/site/`, `serve.ts` serves it, `check.ts` drives it headless |
| `tests/` | the differential suite (`suite.ts`, groups in `groups.ts`), its cases and recorded reference outputs, the NEON inline-asm test crate (`tests/neon`), the fuzz group's fixed seeds and regressions (`tests/fuzz`), the Alpine cases (`tests/alpine`, `tests/shlib`), the benchmarks (`bench.ts`, `bench-alpine.ts`) |

## How it translates

1. **Read and discover** (`elf.rs`, `eh_frame.rs`, `scan.rs`, `discover.rs`): functions come from symbols, unwind tables,
   Go's `.gopclntab` and the calls in the code.
2. **Decode once** (`arch/a64/`): each instruction word becomes an `arch::a64::Insn`. Its registers, flags and control
   flow, and later the Wasm for it, are derived from that, not from the word.
3. **Jump tables** (`tables.rs`): each function is run forwards on abstract values until nothing changes, which tells
   what a `br` can jump to. The generated code still compares the actual address.
4. **Registers** (`dataflow.rs`, `abi.rs`): guest registers are Wasm locals within a function. Arguments and results of
   direct calls (x0–x8, x30, d0–d7 and x0, x1, d0, after the AAPCS64 calling convention) are Wasm parameters and
   results. Everything else goes through the register file, also for programs that do not follow the convention.
5. **Emit** (`emit.rs`, `reentry.rs`, `module.rs`, `wasm.rs`): Wasm bytes, without LLVM or Binaryen.

## Build and run

Needs Rust (1.85+), Node 24 (runs `.ts` directly), and to build the guests: zig 0.16, the system C compiler,
`rustup target add aarch64-unknown-linux-musl`, curl and tar/unzip. Docker is only needed to re-record native
reference outputs.

```sh
cargo build --release
node programs/fetch.ts                    # builds lua, sqlite3, qjs, ngqjs, neontest; downloads jq (sha256-pinned)
                                          # or: node programs/fetch.ts --import <dir with prebuilt binaries>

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

For repeatable runs the host library takes `clockStartNs`, a virtual clock that every time the guest can read comes from
(and that sleeps advance without waiting), and `deterministicRng`; see `HostOptions` in `host/core.ts`.

For repeated batch jobs see [the worker pool, Unix service and Rust client](docs/repeat-runs.md).

### The showcase site

```sh
rustup target add wasm32-unknown-unknown  # once, for the in-tab translator
node web/build.ts             # translates sqlite3, jq, lua, qjs into out/site/ with address maps, disassembly, test data
node web/serve.ts             # http://127.0.0.1:8737/  (127.0.0.1 only; sends COOP/COEP)
node web/check.ts [--shots]   # headless: every program, the in-page checks, the translation view, the race
                              # needs playwright-core: npm i -D playwright-core, or PLAYWRIGHT=<path to the package>
```

Open `http://127.0.0.1:8737/try.html` to drop a static arm64 Linux executable or run an example.
The translator itself is compiled to Wasm by `web/build.ts`. Translation and execution happen in a fresh
Worker, with no upload. Examples use the stripped ELF images already shipped with the site. Arguments support
quotes and backslash escaping. Stdin is a finite pipe and optional files appear in `/` for that run only.
Downloads contain the translated module. Like CLI output, it needs the ELF image, metadata and Tiru host to run.

The page limits programs to 16 MiB, input files to 32 files totalling 16 MiB, and the whole job to 30 seconds.
The translator and guest each have a 512 MiB linear memory budget. Guest file growth has a 32 MiB allocation
budget and terminal output is limited to 64 KiB. These limits apply to the drop-in page only.
Set `TIRU_CHECK_FD` and `TIRU_CHECK_JUST` to paths to static arm64 releases to include real file search and recipe listing in `node web/check.ts`.
Use `node web/build.ts --pages` for HTML, CSS and TypeScript changes after a full build.

`out/site/` is plain static files (about 90 MB, mostly the per-function map shards; each program loads only when
used). It can go on any static host. Interactive prompts need a blocking `read(0)`; two ways are built in:

- **Worker + `Atomics.wait`** (default when the page is cross-origin isolated): needs the headers
  `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`. `serve.ts` sends them;
  `out/site/_headers` sets them on Netlify / Cloudflare Pages.
- **JSPI on the main thread** (`?stdin=jspi`, and the fallback without those headers): `env.sys` is a
  `WebAssembly.Suspending` import, so no headers are needed, but the tab is busy while the guest computes.

Batch runs (jq, the checks) use a Worker without shared memory and work either way. The race panel loads unkernel's
browser build from `vendor/unkernel/` if `build.ts` found it (`UNKERNEL_DIR`, default `node_modules/unkernel`);
otherwise it shows the recorded numbers. `tiru --map` (format version 2) is what the translation view reads:
per-instruction guest pc → Wasm offset, glue spans (register flush/reload, return-pc check, entry loads), blocks with
successors and loop headers, and resolved jump tables; loop functions appear as `<name>.loop`. Verified in Chrome
(`node web/check.ts`, all checks including jq's 838 upstream tests and the race), and on the showcase branch in
Playwright's Firefox and WebKit (`--browser=firefox|webkit`). `--shots` writes screenshots to `web/screenshots/`
(git-ignored). `node tests/browser-shlib.ts` checks the dynamically linked programs against the Node host.

## The differential suite

```sh
node programs/fetch.ts --force --only neontest  # refresh older cached NEON fixtures after an update
node tests/suite.ts            # builds tiru, translates all programs, runs every group in parallel worker threads
node tests/suite.ts --only jq-upstream,neon --no-build
TIRU_FLAGS="--reentry-period 1" node tests/suite.ts    # extra translator flags, e.g. re-enter on every back-edge
node tests/suite.ts --browser  # also builds the site and runs its headless browser check (needs playwright-core)
cargo test --workspace         # 132 unit tests
cargo clippy --workspace --all-targets
node tests/unwind.ts           # repeated longjmp and C++ throws with a 256 KiB Node stack
node tests/host-pipe.ts        # pipes, sigaltstack and anonymous memory discard
node tests/host-plumbing.ts    # directory fsync, virtual clock, LLD libraries, threads during read(0), worker pool
node tests/go-smoke.ts         # static Go programs; needs Go
node tests/lazy-shlib.ts       # libraries compiled on first call behave like libraries compiled when mapped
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
| `neon` | 1,033 instruction cases × 6 inputs in inline asm, one line per result | the program run natively on the Mac; the first 510 lines are round 6's recording |
| `fuzz` | 256 fixed-seed random instruction-sequence cases and 6 regressions, 85 compiled C programs (6 seeds and regressions at -O0..-O3, -Os and -Oz, plus 7 seeds at -O1); needs zig | native Linux recordings and two arm64 macOS regressions (see [testing](docs/testing.md)) |
| `startup` | budgets from the translator's statistics (largest `br_table`, largest function, loop functions present, jq code size) and a whole `jq -n 1` process under 1.2 s CPU | regression guard for startup time |
| `alpine` | stock Alpine programs, dynamically linked: a PIE/.so/dlopen/TLS demo, non-PIE, static PIE, C++ exceptions across a .so, Lua, CPython, the sqlite tests | the same files natively in arm64 Alpine (Docker), `tests/record-native.ts alpine` |
| `alpine-jq` | Alpine's jq 1.8.2 (libjq, oniguruma): the 838 upstream tests and the 69 jq-diff cases | as above |

All **8434 / 8434** checks pass (lua 1, sqlite 10, jq-upstream 838, jq-diff 69, browser-host 5, quickjs 8 + 23,
neon 6198, fuzz 347, startup 17, alpine 11, alpine-jq 907). The `alpine` groups need `node programs/alpine.ts` first
(Docker); the `fuzz` group needs zig. A failure prints where the output first differs.

### Fuzzers

```sh
target/release/tiru-fuzz insn --time 300   # random A64 instruction sequences, native arm64 Linux (Docker) vs translated
target/release/tiru-fuzz cfg --time 300    # random C programs at -O0..-O3, -Os, -Oz (zig cc), same comparison
target/release/tiru-fuzz all --time 600    # both, half the budget each
```

Failures are minimised and written under the output directory; `docs/testing.md` has the options, the design, and
the 18 bugs found so far (15 by the fuzzers, 3 by merging the branches and running the Alpine packages). The
budget is wall time as Rust's `Instant` measures it, which on macOS stops while the machine sleeps.

## Performance baseline

`tests/bench-baseline.md` has one table for everything (static programs and the dynamically linked Alpine packages),
recorded with `node tests/bench.ts -n 3` and `node tests/bench-alpine.ts`: CPU time, minimum of 3 runs, on a shared and
loaded Mac, so compare ratios. It dates from 11 December 2026, before calls passed arguments as Wasm values. At that
time: translated code runs **3.7–5.9× native** in steady state and
**4.7–6.3×** for a whole cold process (one noisy 8.1×); dynamically linked packages 4–8× (every cross-library call is
an indirect call through the shared table). A whole `jq -n 1` takes 0.25 s CPU (2.95 s before the startup work).
What is left between cold and warm is mostly TurboFan compiling the hot functions of sqlite3 and QuickJS (0.4–0.9 s).
Two things in the translator matter most for that: big interpreter loops become **loop functions** that tail-call
themselves every 4096 back-edges (Wasm has no on-stack replacement, so a loop that runs for the whole activation
would otherwise stay in Liftoff code), and jump tables switch on the guest's table index (V8's compile time grows
faster than linearly in br_table size). With `--no-tailcalls`, a small loop in the caller re-enters the loop
function at the same interval without growing the Wasm stack.

## Current limits

**tiru is experimental.** While six major miscompilation bugs and dozens of ELF/host edge cases have been fixed and
pinned by tests, it is not formally verified—don't use it where a silent wrong answer would be costly. **It is also
not an OS-level security sandbox:** `--root` confines guest paths and symlinks within the root directory and
`getrandom`/`AT_RANDOM` use the platform CSPRNG by default (opt-in deterministic mode for tests), but the Node host
runs guests in-process without kernel/cgroups isolation, so don't run untrusted binaries in production without an OS
sandbox around it.

- **Dynamic linking is musl only.** The guest's own `ld-musl` loads libraries; glibc's `ld.so` is untested. On Node each
  new ELF is translated on first use (1.5–3.5 s per MB of text). The site ships the translated modules of its Alpine
  programs; `try.html` takes static programs only. Code that is generated at run time, such as the closures Python's
  `ctypes` needs, traps. Details and the remaining gaps in docs/shared-libraries.md.
- **Not every jump table can be recovered.** A `br` that stays unresolved becomes an indirect jump that traps if its
  target is not a function entry or a known label (docs/testing.md has the bugs the fuzzers found in this area).
- **Go** programs need `--cooperative`. cgo programs need an external static link; if one is fully stripped and does not
  have Go 1.27's `.go.module` section, its function addresses are a guess and it may trap.
- **Threads are cooperative.** By default a thread runs to completion when another blocks in `futex`.
  For static programs with worker pools, enable **Cooperative threads** on the Try page or translate with
  `--cooperative` and use the Node CLI, or set `cooperative: true` on a worker pool job. This mode requires
  WebAssembly JSPI. It parks Wasm stacks on futex waits and polls for runnable workers every 4096 iterations of a loop.
  Workers also run while another thread waits for an asynchronous stdin, such as a prompt. The synchronous `runNode`
  API still uses nested execution. There is no parallel execution or general preemption.
  Timed waits can expire early when no other thread can run. In the default mode a blocking pipe needs a peer that can
  run to completion.
  Pipes hold up to 64 KiB. Blocking reads and writes need a runnable peer. The host tracks alternate signal stacks.
  No `fork`, `exec`, signal delivery or `popen`. `ldaxr/stlxr` are plain loads/stores. Self-signals with a fatal default end the process with 128+signal.
- **Host semantics are minimal.** One process, `mmap` of files copies the bytes (no shared mappings), record locks
  are always granted, `epoll`/`eventfd`/`ppoll` cover pipes and eventfds, no sockets, no `/proc`.
- **Advanced SIMD** includes widening and narrowing, saturated and rounded integer arithmetic, indexed
  multiplies, byte permutations, lane and structure memory operations, FP comparisons and conversions.
  Gaps include half-precision conversion, round-to-odd, extended FP multiply and FP reciprocal estimates
  and steps. Saturation does not update FPSR.QC. SVE, MTE, MOPS and `dc zva` are unavailable.
- **FP:** scalar ops match ARM on arm64 hosts; fused multiply-add uses relaxed SIMD and NaN payloads follow the host
  CPU, so x86-64 hosts may differ. Rounding modes and FP exception flags are not modelled.
- **Speed vs building from source:** about 2–3.5× slower than the same program compiled from source to Wasm on
  the same engine when last measured (before calls passed arguments as Wasm values). Indirect calls, calls between
  libraries and registers outside the signature still go through Wasm globals, and translated functions are large and
  compile slowly in V8. Against an emulator (unkernel's JIT) it is 4–9× faster.
- Guest addresses are wrapped to 32 bits; programs that tag high pointer bits break.
- Run-time code generation (JITs) cannot be translated ahead of time.

## History

Built in rounds of experiments (round 5: the translator on Lua; round 6: sqlite3, jq, QuickJS and the browser).
After that, four branches were developed in parallel and merged into main in the order `fuzz`, `startup`, `shlib`,
`showcase` (merge commits keep each branch's history; their messages say how the conflicts were resolved).

## Licence

MIT, see [LICENSE](LICENSE). Vendored tests keep their own licences, see [THIRD-PARTY.md](THIRD-PARTY.md).
