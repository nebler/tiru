# Repeated batch jobs

Use a persistent Node process for short jobs. Build with Cargo and use Node 24.6 or newer
(for TypeScript and thread CPU clocks). Run these commands from the repository root with
the guest files installed as described in the README.

```sh
cargo build --release -j 4
mkdir -p out
export TIRU_SOCKET=out/tiru.sock
TIRU_WORKERS=4 node host/service.ts &
server=$!
# Wait for "listening on out/tiru.sock".
target/release/tiru-run programs/bin/lua.guest -e 'print(_VERSION)' </dev/null
printf '{"x":42}\n' | target/release/tiru-run programs/bin/jq.guest .x
target/release/tiru-run --root programs/alpine/root /usr/bin/python3 -c 'print(1)' </dev/null
kill "$server"
wait "$server"
```

The client reads stdin through EOF before submitting. Redirect it from /dev/null for
commands with no input. Output arrives at exit, stdout followed by stderr. Both streams
are binary and keep their separate contents. There is no terminal interaction or
interleaved output. Arguments and paths are UTF-8. Use a short absolute socket path in a
private directory when switching directories. A normal shutdown removes the socket.
After a forced shutdown, check that the daemon is gone before removing a stale socket.

The client passes its working directory. It supports TIRU_ARGV0, TIRU_TTY, TIRU_ENV
(comma-separated additions to PATH=/bin, HOME=/, TZ=UTC and LC_ALL=C), and TIRU_TIMEOUT_MS.
The exit status is the guest's low byte. Timeouts return 124, transport, queue and setup
failures 125, guest traps and resource violations during execution 70. Signals that kill
the client close its socket and cancel outstanding work. They do not run guest signal
handlers. Guest file writes already made on the host remain.

## Library

```ts
import { createRunner } from "./host/runner.ts";

const runner = createRunner(4, 16); // workers, waiting slots
try {
  const { code, stdout, stderr } = await runner.run({
    program: "programs/bin/lua.guest",
    args: ["script.lua"],
    cwd: "/work",
    files: { "/work/script.lua": "io.write(io.read('a'))" },
    env: ["HOME=/work"], stdin: Buffer.from([0, 255]),
    timeoutMs: 5000, memoryMiB: 512, outputBytes: 65536,
  });
  process.stdout.write(stdout);
  process.stderr.write(stderr);
  process.exitCode = code;
} finally {
  await runner.close();
}
```

Pass an AbortSignal as the second argument to run to cancel (130). Close cancels pending
work. The program itself is read from the host, relative to the runner process. By
default the guest sees a new in-memory filesystem seeded from files. File changes are
discarded. For Alpine set root to the host sysroot directory, program to e.g.
/usr/bin/python3, and hostFiles to true.

## Trust and limits

Only run trusted guests. The socket is Unix-only, mode 0600. The CLI enables hostFiles,
which gives the guest the daemon user's filesystem access. cwd is a starting directory
and root mounts /lib, /usr and /etc. Neither confines filesystem access. There is no
isolation from other processes modifying files, no rollback and no cross-job file locks.
Keep the cache and socket directory private. Worker threads share one OS process.
Engine crashes, process-wide memory exhaustion and blocking native filesystem calls
can still affect the daemon. A worker can be terminated in a Wasm loop. A synchronous
native operation may delay its replacement. This is not a security sandbox.

Each worker retains up to 64 compiled modules in an LRU cache (128 MiB of Wasm and metadata before
compilation). Every run reads and hashes ELF contents including dynamically loaded
libraries. The disk cache uses the normal TIRU_CACHE and TIRU_BIN settings and the
translator size/mtime stamp. A cache miss translates a private copy. Avoid modifying
ELFs in place during reads, use atomic replacement. Disk entries persist until removed.
Every invocation creates a LinuxHost, memory, registers, table, globals and descriptors
from scratch. Only compilation and engine optimization carry over.

Default limits are 4 lazy workers, 16 waiting jobs, 32 connections, a 30 s deadline
including queueing and translation (maximum 120 s), 768 MiB guest address limit
(also accepts 256 or 512), 2 million syscalls, 8 MiB each for stdin, initial files and combined
output, 32 MiB MemFs growth, 128 KiB request header and 64 MiB main ELF. Wasm code,
tables, transient copies, the translator and host filesystem are outside guest memory
accounting. The V8 old generation limit is 384 MiB per worker. No hard RSS limit.
Pass `cooperative: true` on a job (or in the socket header) to enable cooperative
scheduling for static multi-threaded programs.

## Verification

Run `node tests/runner.ts` with Alpine installed. Run `node tests/suite.ts` normally
and again with `TIRU_TEST_SOCKET=out/tiru.sock node tests/suite.ts` against a running
service. The browser MemFs and cold startup guards still test their original paths.
Use a default translator build without TIRU_FLAGS for the service comparison.

For the macOS benchmark, use an otherwise idle daemon started with TIRU_WORKERS=8,
after the normal suite has translated the guests. Run e.g.
`PID=$server WIDTHS=1,4,8 python3 tests/repeat.py lua cold,cache,native,service`.
Guest choices are lua, jq, sqlite3, qjs and python. Each JSON line reports a wave
of concurrent clients, including individual latencies and aggregate CPU. Divide
wave CPU by client count for amortized CPU. The script alternates modes, warms the
service and compile cache and verifies every reply. CPU is wait4 for the children
plus the daemon's process-wide CPU delta, including background work since the prior
service wave. Use a separate run for initial translation and daemon startup.
