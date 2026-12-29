"""macOS end-to-end benchmark. See docs/repeat-runs.md for setup.

Each JSON line records guest, mode, concurrency cap, total jobs, wave offset,
wall ms, total CPU ms, daemon RSS MiB and individual client latencies in ms.
"""
import concurrent.futures as cf
import ctypes as ct
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

lib = ct.CDLL(None)
scale = (ct.c_uint32 * 2)()
lib.mach_timebase_info(ct.byref(scale))


def usage(pid):
    # Darwin rusage_info_v0 starts with uuid[16], user/system ticks, wakeups,
    # pageins, wired size, resident size, physical footprint.
    r = (ct.c_uint64 * 32)()
    if lib.proc_pid_rusage(pid, 0, ct.byref(r)) != 0:
        raise RuntimeError(f"cannot get daemon CPU for PID {pid}")
    return (r[2] + r[3]) * scale[0] / scale[1] / 1e6, r[8] / 2**20


args = dict(lua=["-e", "print(1)"], jq=["-n", "1"], sqlite3=[":memory:", "select 1;"],
            qjs=["-e", "print(1)"], python=["-c", "print(1)"])


def one(command, env):
    start = time.monotonic_ns()
    p = sp.Popen(command, stdin=sp.DEVNULL, stdout=sp.PIPE, env=env)
    output = p.stdout.read()
    _, status, u = os.wait4(p.pid, 0)
    p.returncode = os.waitstatus_to_exitcode(status)
    elapsed = (time.monotonic_ns() - start) / 1e6
    assert status == 0 and output == b"1\n", (command, status, output)
    return elapsed, (u.ru_utime + u.ru_stime) * 1000


def run(name, modes, pid):
    native = f"programs/bin/{name}.native"
    guest = (["--root", "programs/alpine/root", "/usr/bin/python3"] if name == "python"
             else [f"programs/bin/{name}.guest"])
    cold = ["node", os.getenv("BASE_HOST", "host/node.ts")]
    if name != "python":
        cold.extend([f"out/{name}.wasm", f"out/{name}.json"])
    cold.extend(guest)
    commands = dict(cold=cold, cache=cold, service=["target/release/tiru-run"] + guest, native=[native])
    if not Path(native).exists():
        modes = [m for m in modes if m != "native"]
    env = dict(os.environ)
    env.pop("NODE_COMPILE_CACHE", None)
    cached = dict(env, NODE_COMPILE_CACHE="out/node-cache")
    if "cache" in modes:
        one(cold + args[name], cached)
    with cf.ThreadPoolExecutor(8) as pool:
        for width in map(int, os.getenv("WIDTHS", "1,4,8").split(",")):
            if "service" in modes:
                for _ in range(3):
                    warm = [pool.submit(one, commands["service"] + args[name], env) for _ in range(width)]
                    for job in warm:
                        job.result()
                last = usage(pid)[0]
            for n in [1, 8, 100]:
                for start in range(0, n, width):
                    for mode in modes:
                        before = last if mode == "service" else 0
                        t = time.monotonic_ns()
                        jobs = [pool.submit(one, commands[mode] + args[name], cached if mode == "cache" else env)
                                for _ in range(min(width, n - start))]
                        results = [job.result() for job in jobs]
                        wall = (time.monotonic_ns() - t) / 1e6
                        after, rss = usage(pid) if mode == "service" else (0, 0)
                        if mode == "service":
                            # Include background CPU between service waves.
                            last = after
                        cpu = after - before + sum(x[1] for x in results)
                        print(json.dumps([name, mode, width, n, start, wall, cpu, rss,
                                          [x[0] for x in results]]), flush=True)
                    modes = modes[::-1]


if __name__ == "__main__":
    run(sys.argv[1], sys.argv[2].split(","), int(os.environ.get("PID", 0)))
