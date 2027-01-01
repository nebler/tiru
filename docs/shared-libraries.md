# Shared libraries: running unmodified dynamically linked Alpine packages

Status (merged into main): stock Alpine 3.22 aarch64 packages run through tiru with output byte-identical to the
same files running natively on arm64 Linux. That covers jq 1.8.2 (`libjq`, `libonig`), the sqlite3 3.49.2 shell
(`libsqlite3`, `libreadline`, `libncursesw`), Lua 5.4.7 (`liblua`), CPython 3.12.16 (`libpython`, extension
modules loaded with `dlopen`, OpenSSL's `libcrypto`, `libmpdec`), and C++ through `libstdc++`/`libgcc_s` with
exceptions. In every case the dynamic linker is musl's own `ld-musl-aarch64.so.1`, translated like any other file.
`node tests/suite.ts` runs 2922 checks; 918 of them (groups `alpine` and `alpine-jq`) run dynamically linked
programs (see "What works").

Prior art: elfconv, the only other ahead-of-time ELF to Wasm translator, supports static binaries only
("No support for Linux shared objects"). As far as I know this is the first AOT translator that runs real shared
objects, and it does so without a translate-time linker.

## The design in one paragraph

Each ELF file (executable, `ld.so`, every library) is translated **once, on its own, into its own Wasm module**,
in position-independent ("PIC") mode. The host plays the kernel: on `execve` it places the executable and its
`PT_INTERP` in memory and starts the translated `ld.so`. From then on **the guest's own dynamic linker does all the
loading**: it opens libraries, `mmap`s them, applies relocations, sets up TLS, runs constructors and calls
`main`. The host notices when an ELF file is mapped and instantiates that file's module at the chosen base. All
modules of a process share one linear memory, one indirect-call table and one register file, so a guest address
means the same thing in every module and cross-library calls, PLT stubs and function pointers need no special
handling.

## Design questions and the answers chosen

### Who loads: the guest's `ld.so`, translated (not host emulation)

On musl, `ld-musl-aarch64.so.1` *is* `libc.so`. Emulating the loader in the host would mean re-creating musl's
private state (its DSO list, TLS layout, `__libc` fields, `dlopen`/`dlsym` tables) from outside. Running the real
loader gets all of that, and `dlopen`, `dlsym`, `dl_iterate_phdr`, symbol interposition, `RTLD_*` semantics,
`$ORIGIN` and `LD_LIBRARY_PATH`, for free, and it is exactly what runs natively. The host's job shrinks to what the
kernel does at `execve`:

- place the executable (ET_DYN: in the code arena; ET_EXEC: at its link address) and the interpreter named by
  `PT_INTERP` (read through the guest file system);
- build the stack with `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_BASE` (interpreter base), `AT_ENTRY`, …;
- start at the interpreter's entry. A static PIE has no interpreter and starts at its own entry; musl's `rcrt1`
  relocates itself.

`ld.so` then relocates itself (`_dlstart_c`), loads `DT_NEEDED` libraries with `open` + `mmap`, applies relocations,
initialises TLS and jumps to the program's entry through `br` (an indirect tail call).

### One Wasm module per ELF file, not linking at translate time

A library is translated once and the same module serves every program that uses it (the module cache is keyed by
the file's sha256 and the translator build). Linking at translate time would need symbol resolution, interposition
and `dlopen` re-implemented in the translator, and would re-translate libc into every program. The cost of separate
modules is that every cross-library call is an indirect call (it already is natively: through the PLT).

When the guest `mmap`s an ELF file from offset 0 (what musl's `map_library` does first, for the whole span of the
file), the host:

1. allocates the span in the code arena (below), so the module can sit at a table offset;
2. computes `base = address − lowest PT_LOAD vaddr`;
3. looks up the file's translated module (`loadModule` option; Node: the cache, translating on a miss);
4. grows the shared table and instantiates the module with `base` and `toff = (base − 0x100000)/4`.

musl then maps the remaining segments with `MAP_FIXED` (supported now) and zeroes `.bss`. Instantiation runs no guest
code, so it does not matter that relocations come later.

### Position independence: link-time addresses in the analysis, `+ base` in the emitted code

Everything the translator *analyses* stays in link-time addresses (function discovery, jump tables, constants).
In PIC mode the *emitted* code adds the imported immutable global `base` wherever a value is a code or data address
derived from the pc:

| A64 form | emitted |
|---|---|
| `adr`, `adrp` | `i64.const link_addr; global.get base; i64.add` |
| `ldr` (literal), `ldr`/`prfm` literal forms | address `link_addr + base` |
| `bl` (the value written to x30) and the return check after every call | `base + a + 4` |
| jump tables (`br` through a resolved table) | index = `(target − (base + table_lo)) / 4` |
| tail jump or trap to an unknown target, syscall `pc` | `base + target` |

Relocations are never applied by the translator: they are data, and `ld.so` applies them in guest memory at run
time (`R_AARCH64_RELATIVE`, `GLOB_DAT`, `JUMP_SLOT`, `ABS64`, `TPREL64`, `TLSDESC`, …). The translator only *reads*
them to find code: targets of `RELATIVE` relocations and defined function symbols in `.dynsym` become function
entry points.

### Cross-module calls and indirect calls: one table keyed by guest address

All PIC modules import:

- `env.mem`: the one linear memory of the process (guest address = Wasm address, as before);
- `env.tbl`: the one `funcref` table. Slot `k` stands for guest address `0x100000 + 4k`; each module places its
  functions with one active element segment per function at `toff + entry/4` (an extended constant expression);
- `env.g0` … `env.g103`: the register file (x0–x30, sp, NZCV, V0–V31 halves, pc, tpidr_el0, fpcr, fpsr), as mutable
  imported globals;
- `env.base`, `env.toff`: where this file was placed.

With that, nothing cross-module is special:

- **PLT stubs** (`adrp x16; ldr x17, [x16, #got]; add; br x17`) are ordinary functions ending in an indirect tail
  call: `return_call_indirect` on the table slot of the GOT value that `ld.so` wrote.
- **Function pointers across libraries** (`qsort` calling back into the executable, `atexit`, C++ vtables, Python
  method tables) are guest addresses; `blr` looks them up in the shared table.
- **Returns** use tiru's existing protocol: `ret` stores x30 in the `pc` global and returns; the caller compares it
  with the return address it expected (`base + a + 4`) and otherwise returns too. This works the same across
  modules, and gives `longjmp` and C++ unwinding across libraries for free (frames that do not match unwind).
- `ld.so`'s final `br` to the program's entry, `dlsym` results and TLS descriptor calls are all table lookups.

Layout of the 4 GiB guest address space for PIC programs:

| range | use |
|---|---|
| `0x0010_0000`–`0x0400_0000` | code arena: the executable, `ld.so` and every mapped ELF file, 64 KiB aligned (the table covers only the part in use) |
| `0x0400_0000`–`0x0d00_0000` | `brk` heap |
| … `0x0f00_0000` | initial stack |
| `0x1000_0000`– | anonymous and file `mmap`s |

Static executables (ET_EXEC without `PT_INTERP`) are translated exactly as before: own memory, table and globals,
table slot 0 at their text start. `--no-pic` forces that mode.

### TLS

Done by the guest. `tpidr_el0` is one of the shared globals; `ld.so` computes the static TLS layout, writes
`TPREL` relocations, and fills TLS descriptors with its own `__tlsdesc_static` / `__tlsdesc_dynamic` (which therefore
must be entry points: found from `adrp`+`add` pairs up to 15 instructions apart). Local-exec TLS in the executable,
TLSDESC in a library, and dynamic TLS of a `dlopen`ed library are all in `tests/shlib`.

### `dlopen`

Works with no extra code: `dlopen` reaches the same `mmap` path, and the Node host translates a file it has not
seen on first use (1.5–3.5 s per MB of arm64 text with the current translator). CPython loads its extension modules (`_json`, `_hashlib` → libcrypto,
`_decimal` → libmpdec, …) this way.

### Threads (needed by jq 1.8.2's test runner)

Cooperative and run-to-completion, enough for "create threads, then join them": the instruction after an `svc`
with `x8 = SYS_clone` is an entry point; the host's `clone` (CLONE_VM only) records the new thread's register file
(caller's registers, new sp and TLS, x0 = 0). When any thread would block in `futex` wait (or calls
`sched_yield`), a pending thread runs, nested inside that system call, until its `SYS_exit`; then the caller's
registers are restored and `CLONE_CHILD_CLEARTID` is honoured. There is no preemption: a thread that waits for a
thread below it on the stack (for example for a lock its creator holds) cannot progress, and the host stops with an
error instead of hanging.

### C++ exceptions

The unwinder (`libgcc_s`) enters a landing pad with an indirect branch after restoring registers. Landing pads are
listed in each FDE's LSDA (`.gcc_except_table`); the translator parses the call-site tables and makes every pad an
entry point. Frames between the throw and the catch unwind through the return-pc check, as for `longjmp`.

## Translator changes found necessary by stock packages

GCC `-O2` output from a distribution stressed the analysis more than the clang builds did:

- jump tables whose base was **spilled to a stack slot** (`str x0, [sp, #off]` … `ldr x0, [sp, #off]`) and an
  `adrp`/`add` pair split by other instructions (oniguruma);
- **direct-threaded code** that jumps through a plain `ldr x0, [xN]` (oniguruma's `match_at` keeps label addresses
  in its compiled program): the label-set fallback now accepts that load too;
- `adrp`/`add` pairs up to 15 instructions apart when looking for address-taken code (`ld.so`'s TLS descriptors);
- **multi-register `TBL`** (2–4 table registers) in libpython, added with four NEON differential cases recorded
  natively.

## What works

`node tests/suite.ts` (after `node programs/alpine.ts`): 2592 / 2592 checks.

| group | checks | what |
|---|---|---|
| `alpine` | 11 | `demo` (PIE + `libdemo.so` + `dlopen(libplugin.so)`: exported data, function pointers in relocated data, TLS of three kinds, constructors/destructors, interposition, callbacks, `qsort`, `longjmp` across modules, `errno`), the same as non-PIE, a static PIE, `cxxdemo` (C++ exceptions thrown in `libshapes.so`, unwinding destructors, RTTI, iostreams), Lua 5.4 `t1.lua` and `-v`, CPython 3.12 `py1.py` (re, json, hashlib/OpenSSL, collections, datetime, struct, decimal, fractions, exceptions), sqlite3 `t1.sql` and the two-process on-file database test (WAL, ATTACH, VACUUM) plus md5 of the resulting files |
| `alpine-jq` | 907 | jq 1.8.2 running jq 1.8.1's own `--run-tests` files (838 tests, including the library API and pthread tests at the end) and the 69 `jq-diff` cases |

The references are recorded by `node tests/record-native.ts alpine`, which runs the same cases in an arm64 Alpine
container with the fetched root's `/lib` and `/usr` mounted, so native and translated runs use byte-identical
files (`tests/alpine/files.json`; the suite warns if the fetched files differ). Natively jq 1.8.2 passes 512/522 of
the 1.8.1 `jq.test` and 9/10 of `base64.test`; the translated run reproduces those outputs byte for byte, including
the failures. Lua's `t1.lua` prints one heap pointer, masked on both sides (as in the static `lua` group).

Everything else in the root translates; 119 + 2 ELF files, 23 MB of arm64 text. Running other programs:

```sh
node programs/alpine.ts                     # Docker: fetch the packages, build tests/shlib/src with Alpine's gcc/g++
node host/node.ts --root programs/alpine/root /usr/bin/python3 -c 'print(1)'
node host/node.ts --root programs/alpine/root /usr/bin/jq -n '[1,2]|add'
```

## Performance

`node tests/bench-alpine.ts --write` → `tests/bench-alpine.md` (all native runs in Docker's arm64 Linux VM;
different compilers and versions on the two sides, so compare each ratio with its own native run):

| program | benchmark | native CPU ms static / dynamic | tiru CPU ms (whole process) static / dynamic | tiru warm CPU ms static / dynamic | tiru ÷ native static / dynamic | warm ÷ native static / dynamic |
|---|---|---|---|---|---|---|
| lua | bench.lua | 1890 / 2130 | 12380 / 14340 | 6477 / 8106 | 6.55× / 6.73× | 3.43× / 3.81× |
| sqlite3 | compute.sql | 410 / 690 | 2900 / 3540 | 1415 / 2491 | 7.07× / 5.13× | 3.45× / 3.61× |
| jq | reduce range(2000000) | 690 / 900 | 9420 / 7900 | 3232 / 6272 | 13.65× / 8.78× | 4.68× / 6.97× |
| python3 | py1.py (stdlib, dlopen'ed extensions) | – / 40 | – / 28460 | – / 3851 | – / 711.50× | – / 96.27× |
| jq | startup: jq -n 1 | <10 / <10 | 3520 / 470 | 76 / 64 | – / – | – / – |

(2026-12-10, Apple M4 Pro, Node 24.22, min of 3 runs, machine shared with other jobs: compare ratios.)

Reading:

- **Steady state** (warm): Lua and sqlite run at about the same multiple of native as the static builds (3.8× vs
  3.4×, 3.6× vs 3.5×). jq is worse dynamically linked (7.0× vs 4.7×); jq's VM calls `malloc`/`free` and other libc
  functions constantly, and each of those now goes through a PLT stub and a `return_call_indirect` into another
  module. Other likely costs: the register file is made of *imported* mutable globals (an extra indirection per
  access in V8; static modules define their own) and every `adrp` adds a `global.get base`. These were not measured
  separately.
- **Whole process**: dominated by V8 compiling modules. Small programs start faster than the static builds (jq -n 1:
  0.47 s vs 3.5 s CPU, since only the mapped libraries are compiled and they are smaller than the static glibc jq),
  but CPython is slow to start: 28 s CPU for the first process (libpython alone is 12.6 MB of Wasm) and 3.9 s in a
  warm process, against 40 ms natively. CPython's start-up executes a lot of code once (unmarshalling and running
  the stdlib's bytecode) and that code runs in V8's baseline tier. This is the main practical problem for large
  programs; see next steps.

Translation (all 121 files of the root, `tests/suite.ts` output): 23.2 MB of arm64 text → 61.8 MB of Wasm (2.7×,
like the static builds), 17.5 s of translator CPU, 5.2 s wall in parallel. The largest are libpython (566 k
instructions, 4.2 MB → 12.6 MB, 14 s), libstdc++ (4.9 s) and libsqlite3 (2.2 s); most libraries take well under
0.5 s. The slow cases are the discovery loop restarting on every new entry point (a known translator issue), not
the PIC mode.

## What does not work / limits

- **Threads are cooperative**, without preemption (see above). Programs whose threads wait for each other in
  both directions (worker pools, producer/consumer) will stop with a "futex wait with no runnable thread" error.
- **No `fork`/`exec`**, signals or `popen` (unchanged): no subprocesses, no shell scripts.
- **Code arena of 63 MB**: the executable plus every mapped library must fit below `0x0400_0000`. Enough for
  everything here; `dlopen` of very many large libraries would run out.
  `dlclose` never frees arena space or table slots.
- **Modules from foreign files are trusted to be what they claim**: the cache key is the file's sha256, but the
  host instantiates whatever the cache holds for that key.
- **Lazy compilation of libraries** is supported via `host/lazy.ts` (`tests/lazy-shlib.ts`): a mapped library's
  Wasm module can be compiled and instantiated on first call into its address range rather than eagerly at `mmap`.
- **Browser dynamic linking** is supported (`tests/browser-shlib.ts` and the Alpine tab on `web/index.html`):
  `ld-musl`, shared libraries, and `dlopen` run in-browser over `MemFs`, including translating PIC `.so` modules
  in-tab via `tiru.wasm`.
- `ifunc` (`R_AARCH64_IRELATIVE`) in shared objects is untested (musl does not support it; glibc does).
- glibc-based distributions: the design is libc-agnostic (glibc's `ld.so` is an ordinary ELF too) but only musl was
  tried.

## Next steps

1. Measure where the dynamic-vs-static gap comes from (imported globals vs PLT indirection vs `base` adds), then
   either define the register file in the executable's module and import it only in libraries, or move it to
   linear memory (which the round 5 notes found to be as fast).
2. Direct calls through the PLT: when a library is instantiated, the host knows every GOT entry; a second-stage
   "prelink" could patch PLT stubs into direct `call`s per process (or translate with a known load base).
3. Preemptive threads with JSPI (suspend a thread in `futex`, resume another) instead of run-to-completion.
4. Lazy per-library compilation (`WebAssembly.compileStreaming` + compile on first call) to cut startup for
   CPython-sized programs, and caching compiled modules across processes.
5. Run the browser demo with a dynamically linked program (ship ld.so + libs as precompiled modules in MemFs).
6. Try a glibc-based distribution (Debian arm64) to test the "libc-agnostic" claim.
