# Baseline performance

Recorded by `node tests/bench.ts --write`. 2026-12-10T22:56Z, Apple M4 Pro, Node v24.22.0, min of 3 runs, 1-min load average 9.8–28.9.
"warm" runs the same compiled module three times in one process and takes the best CPU of runs 2–3 (TurboFan tier-up done); it excludes compile. "tiru" is the whole process with V8's default flags, compile included.

| program | benchmark | native CPU ms | tiru CPU ms (V8 default, whole process) | tiru warm CPU ms (steady state) | tiru ÷ native | warm ÷ native |
|---|---|---|---|---|---|---|
| lua | bench.lua (5 rows x 3 reps) | 1450 (macOS) | 10880 | 5743 | 7.50× | 3.96× |
| sqlite3 | compute.sql (Mandelbrot CTE + 200k printf) | 230 (macOS) | 1640 | 890 | 7.13× | 3.87× |
| jq | reduce range(2000000) (bytecode VM) | 343 (Linux VM) | 4420 | 2035 | 12.89× | 5.93× |
| qjs | bench.js, 10 benchmarks x 1 | 350 (macOS) | 2010 | 1391 | 5.74× | 3.97× |
| ngqjs | bench.js, 10 benchmarks x 1 | 380 (macOS) | 2040 | 1452 | 5.37× | 3.82× |
