# Static vs dynamically linked builds

Recorded by `node tests/bench-alpine.ts`. 2026-12-11T08:25Z (merged main), Apple M4 Pro, Node v24.22.0, min of 3 runs, CPU time, 1-min load average 5.9–7.9. The consolidated table with the static programs is in `tests/bench-baseline.md`.
Static = programs/bin (zig cc / clang, static musl; jq: the static glibc release binary 1.8.1). Dynamic = stock Alpine 3.22 packages (gcc -O2, musl ld.so + shared libraries; jq 1.8.2, sqlite3 with libsqlite3.so 3.49.2, Lua 5.4.7, CPython 3.12.16). Native runs: Docker's arm64 Linux VM. Different compilers and versions, so compare each column's ratio to its own native run.

| program | benchmark | native CPU ms static / dynamic | tiru CPU ms (whole process) static / dynamic | tiru warm CPU ms static / dynamic | tiru ÷ native static / dynamic | warm ÷ native static / dynamic |
|---|---|---|---|---|---|---|
| lua | bench.lua | 1800 / 2030 | 6480 / 8370 | 6138 / 8040 | 3.60× / 4.12× | 3.41× / 3.96× |
| sqlite3 | compute.sql | 320 / 570 | 1800 / 2680 | 1318 / 2060 | 5.63× / 4.70× | 4.12× / 3.61× |
| jq | reduce range(2000000) | 500 / 760 | 3210 / 6310 | 2937 / 5951 | 6.42× / 8.30× | 5.87× / 7.83× |
| python3 | py1.py (stdlib, dlopen'ed extensions) | – / 30 | – / 1120 | – / 315 | – / 37.33× | – / 10.49× |
| jq | startup: jq -n 1 | <10 / <10 | 250 / 300 | 28 / 46 | – / – | – / – |
