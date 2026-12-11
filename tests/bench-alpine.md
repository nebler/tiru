# Static vs dynamically linked builds

Recorded by `node tests/bench-alpine.ts --write`. 2026-12-10T23:57Z, Apple M4 Pro, Node v24.22.0, min of 3 runs, 1-min load average 7.5–18.7.
Static = programs/bin (zig cc / clang, static musl; jq: the static glibc release binary 1.8.1). Dynamic = stock Alpine 3.22 packages (gcc -O2, musl ld.so + shared libraries; jq 1.8.2, sqlite3 with libsqlite3.so 3.49.2, Lua 5.4.7, CPython 3.12.16). Native runs: Docker's arm64 Linux VM. Different compilers and versions, so compare each column's ratio to its own native run.

| program | benchmark | native CPU ms static / dynamic | tiru CPU ms (whole process) static / dynamic | tiru warm CPU ms static / dynamic | tiru ÷ native static / dynamic | warm ÷ native static / dynamic |
|---|---|---|---|---|---|---|
| lua | bench.lua | 1890 / 2130 | 12380 / 14340 | 6477 / 8106 | 6.55× / 6.73× | 3.43× / 3.81× |
| sqlite3 | compute.sql | 410 / 690 | 2900 / 3540 | 1415 / 2491 | 7.07× / 5.13× | 3.45× / 3.61× |
| jq | reduce range(2000000) | 690 / 900 | 9420 / 7900 | 3232 / 6272 | 13.65× / 8.78× | 4.68× / 6.97× |
| python3 | py1.py (stdlib, dlopen'ed extensions) | – / 40 | – / 28460 | – / 3851 | – / 711.50× | – / 96.27× |
| jq | startup: jq -n 1 | <10 / <10 | 3520 / 470 | 76 / 64 | – / – | – / – |
