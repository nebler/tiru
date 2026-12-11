# Performance baseline (merged main)

Recorded 2026-12-11T08:19–08:26Z on the merged tree (fuzz + startup + shlib + showcase), Apple M4 Pro, Node
v24.22.0. **CPU time** (user+sys) of whole processes, **minimum of 3 runs**. The Mac was shared and loaded (1-min load
average 3.5–7.9, other agents running), so absolute milliseconds move by tens of percent between runs, native ones
included; compare ratios within a row. Static rows: `node tests/bench.ts -n 3`; dynamic rows: `node tests/bench-alpine.ts`.

- **whole** = `node host/node.ts …` with V8's default flags: what a user gets, Wasm compile and tier-up included.
- **warm** = the same compiled module run 3 times in one process, best CPU of runs 2–3 (TurboFan done, compile excluded).
- **native** = the same source built for macOS (lua, sqlite3, qjs, ngqjs), or the same ELF in Docker's arm64 Linux VM
  (jq, and every dynamic row).
- **dynamic** = stock Alpine 3.22 packages (gcc -O2, musl `ld.so` + shared libraries, each ELF its own PIC module).
  Different compiler and version than the static build, so compare each row with its own native run.

| program | build | benchmark | native CPU ms | tiru whole CPU ms | tiru warm CPU ms | whole ÷ native | warm ÷ native |
|---|---|---|---|---|---|---|---|
| lua | static | bench.lua (5 rows x 3 reps) | 1370 (macOS) | 6430 | 6032 | 4.69× | 4.40× |
| sqlite3 | static | compute.sql (Mandelbrot CTE + 200k printf) | 330 (macOS) | 1770 | 1301 | 5.36× | 3.94× |
| jq | static (release binary, glibc) | reduce range(2000000) | 505 (Linux VM) | 3160 | 1857 | 6.26× | 3.68× |
| qjs | static | bench.js, 10 benchmarks x 1 | 310 (macOS) | 1790 | 1326 | 5.77× | 4.28× |
| ngqjs | static | bench.js, 10 benchmarks x 1 | 390 (macOS) | 3160 | 2310 | 8.10× | 5.92× |
| lua | dynamic (liblua) | bench.lua | 2030 (Linux VM) | 8370 | 8040 | 4.12× | 3.96× |
| sqlite3 | dynamic (libsqlite3) | compute.sql | 570 (Linux VM) | 2680 | 2060 | 4.70× | 3.61× |
| jq | dynamic (libjq, oniguruma) | reduce range(2000000) | 760 (Linux VM) | 6310 | 5951 | 8.30× | 7.83× |
| python3 | dynamic (libpython, dlopen'ed extensions) | py1.py (stdlib) | 30 (Linux VM) | 1120 | 315 | 37× | 10.5× |
| jq | static / dynamic | startup: `jq -n 1` | <10 | 250 / 300 | 28 / 46 | – | – |

Noise check: a second run of qjs and ngqjs right after gave native 520 / 600 ms, whole 2990 / 3150, warm 2216 / 2311,
i.e. 5.75× / 5.25× whole and 4.26× / 3.85× warm. The ngqjs ratio in the table is inflated by a fast native run.

In short: steady state **3.7–5.9× native** for the static programs (4–8× dynamic, where every cross-library call is a
`call_indirect` through the shared table), and **4.7–6.3× for a whole cold process** (8.1× ngqjs, see above). The
interpreter loops run as loop functions that re-enter every 4096 back-edges, so whole-process times are close to warm
ones for lua and jq; sqlite3 and the QuickJS engines still spend 0.4–0.9 s in TurboFan in a short run. The python3
row is dominated by start-up (instantiating libpython and the extension modules from the module cache).

## History

| date | tree | lua whole / warm | sqlite3 | jq | qjs | ngqjs | note |
|---|---|---|---|---|---|---|---|
| 2026-12-10T22:56Z | main `d3e6ad9` (before the branches) | 10880 / 5743 | 1640 / 890 | 4420 / 2035 | 2010 / 1391 | 2040 / 1452 | load 9.8–28.9 |
| 2026-12-11T00:01Z | branch `startup` | 6590 / 6126 | 2180 / 1327 | 3210 / 3064 | 2940 / 2065 | 3100 / 2166 | load 6.8–12.7 |
| 2026-12-11T08:19Z | merged main | 6430 / 6032 | 1770 / 1301 | 3160 / 1857 | 1790 / 1326 | 3160 / 2310 | load 3.5–7.9 (table above) |

CPU ms; absolute values track the machine's load more than the code. Measured back to back on the `startup` branch
(same load): whole-process ÷ warm went from 1.87 → 1.08 (lua), 2.08 → 1.64 (sqlite3), 2.60 → 1.05 (jq), and a whole
`jq -n 1` from 2.95 s → 0.26 s CPU (0.12 s with `NODE_COMPILE_CACHE`), from bounding GCC jump tables by the range
check in a predecessor, loop functions, guest-index table dispatch, smaller code and call summaries. The static vs
dynamic comparison (`tests/bench-alpine.md`, first recorded on the `shlib` branch) is folded into the table above.
