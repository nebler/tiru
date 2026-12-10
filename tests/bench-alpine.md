# Static vs dynamically linked builds

Recorded by `node tests/bench-alpine.ts --write`. 2026-12-10T23:34Z, Apple M4 Pro, Node v24.22.0, min of 3 runs, 1-min load average 6.1–9.4.
Static = programs/bin (zig cc / clang, static musl; jq: the static glibc release binary 1.8.1). Dynamic = stock Alpine 3.22 packages (gcc -O2, musl ld.so + shared libraries; jq 1.8.2). Native runs: Docker's arm64 Linux VM. Different compilers and versions, so compare each column's ratio to its own native run.

| program | benchmark | native CPU ms static / dynamic | tiru CPU ms (whole process) static / dynamic | tiru warm CPU ms static / dynamic | tiru ÷ native static / dynamic | warm ÷ native static / dynamic |
|---|---|---|---|---|---|---|
| lua | bench.lua | 1270 / 1420 | 7210 / 9310 | 3960 / 5027 | 5.68× / 6.56× | 3.12× / 3.54× |
| sqlite3 | compute.sql | 210 / 370 | 1510 / 1870 | 827 / 1437 | 7.19× / 5.05× | 3.94× / 3.88× |
| jq | reduce range(2000000) | 330 / 510 | 4450 / 5830 | 3117 / 6957 | 13.48× / 11.43× | 9.45× / 13.64× |
| jq | startup: jq -n 1 | <10 / <10 | 3750 / 410 | 68 / 67 | – / – | – / – |
