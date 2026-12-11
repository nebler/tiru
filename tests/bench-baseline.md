# Baseline performance

Recorded by `node tests/bench.ts -n 3`. 2026-12-11T00:01Z, Apple M4 Pro, Node v24.22.0, min of 3 runs, 1-min load average 6.8–12.7.
"warm" runs the same compiled module three times in one process and takes the best CPU of runs 2–3 (TurboFan tier-up done); it excludes compile. "tiru" is the whole process with V8's default flags, compile included.

| program | benchmark | native CPU ms | tiru CPU ms (V8 default, whole process) | tiru warm CPU ms (steady state) | tiru ÷ native | warm ÷ native |
|---|---|---|---|---|---|---|
| lua | bench.lua (5 rows x 3 reps) | 1470 (macOS) | 6590 | 6126 | 4.48× | 4.17× |
| sqlite3 | compute.sql (Mandelbrot CTE + 200k printf) | 350 (macOS) | 2180 | 1327 | 6.23× | 3.79× |
| jq | reduce range(2000000) (bytecode VM) | 528 (Linux VM) | 3210 | 3064 | 6.08× | 5.80× |
| qjs | bench.js, 10 benchmarks x 1 | 580 (macOS) | 2940 | 2065 | 5.07× | 3.56× |
| ngqjs | bench.js, 10 benchmarks x 1 | 600 (macOS) | 3100 | 2166 | 5.17× | 3.61× |

## Startup work (branch `startup`): before and after

Same host, same machine, measured back to back: modules from the translator before the branch (`d3e6ad9`) and
after it. The Mac was loaded (1-min load average 7–13, other agents compiling), so absolute numbers are higher
than in the previous recording (2026-12-10T22:56Z: lua 10880 / 5743, sqlite3 1640 / 890, jq 4420 / 2035, qjs
2010 / 1391, ngqjs 2040 / 1452); compare within a row. Native times move with the load too (jq's Docker VM most).

| program | whole process before | whole process after | warm before | warm after | whole ÷ warm before | whole ÷ warm after |
|---|---|---|---|---|---|---|
| lua | 12430 | 6590 | 6645 | 6126 | 1.87 | 1.08 |
| sqlite3 | 3030 | 2180 | 1456 | 1327 | 2.08 | 1.64 |
| jq | 8640 | 3210 | 3318 | 3064 | 2.60 | 1.05 |
| qjs | 3380 | 2940 | 2321 | 2065 | 1.46 | 1.42 |
| ngqjs | 3430 | 3100 | 2361 | 2166 | 1.45 | 1.43 |

(CPU ms, min of 3; before table at 2026-12-10T23:58Z, load 8.7–12.7.) Warm speed did not get worse: 7–11% faster.

`jq -n 1`, whole process, V8 default flags, min of 3: **2.95 s → 0.26 s CPU** (user+sys). Of the 0.26 s, about
0.15 s is Node stripping the host's TypeScript; with `NODE_COMPILE_CACHE` set it is **0.12 s**.

What changed, in order of effect:

- **jq's jump tables** (GCC puts the switch range check in a predecessor; tiru read 1024 entries, the garbage became
  bogus targets): br_tables of up to 65k entries, 12 s of TurboFan for one function, 2.7 s for `jq_next` paid at
  every exit. Bounded from the predecessor's check: 4905 → 2596 functions, eager TurboFan of the module 35.6 → 3.6
  CPU s.
- **Loop functions**: an interpreter loop that runs for the whole activation never left Liftoff code (no on-stack
  replacement in Wasm). The dispatch loop is now its own Wasm function that tail-calls itself every 4096
  back-edges, so it picks up TurboFan code: lua's whole-process time went from 1.9× to 1.1× its warm time.
- **Jump tables switch on the guest's table index** (one br_table entry per table entry, not per 4 bytes of code):
  sqlite3's largest br_table 9590 → 348 entries, TurboFan of its VDBE loop about −35%.
- **Smaller code**: local.tee peephole, loads/stores without address temporaries, the return check against the x30
  local, locals numbered by use. Code section over the whole branch: lua 1.22 → 1.05 MB, sqlite3 5.65 → 5.00, jq
  5.00 → 3.99, qjs 3.32 → 2.94, ngqjs 3.67 → 3.27 (−11 to −20%).
- **Call summaries** (registers a direct callee may read/write): −10% register reloads, small.

Remaining gap: sqlite3 and the QuickJS engines still pay 0.4–0.9 s of TurboFan for their hot functions in a short
run (V8 compiles in background threads, which counts as process CPU). QuickJS's shared dispatch table keeps 10k
entries because some of its computed-goto sites load from a table tiru cannot identify (label sets).
