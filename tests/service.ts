// Optional differential-suite transport. Use relative socket names on macOS,
// whose sockaddr_un may be shorter than the absolute checkout path.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { alpineRoot, root, type Run } from "./cases.ts";

export function serviceRun(program: string, r: Run, alpine = false) {
  const cmd = path.join(root, "target/release/tiru-run");
  const socket = path.resolve(process.env.TIRU_TEST_SOCKET!);
  const env = {
    ...process.env, TIRU_SOCKET: path.relative(r.cwd, socket),
    TIRU_ENV: (r.env ?? []).slice(4).join(","), TIRU_ARGV0: r.argv0 ?? program,
    TIRU_TIMEOUT_MS: "120000",
  };
  if (r.tty) Object.assign(env, { TIRU_TTY: "1" });
  const result = spawnSync(cmd, [...(alpine ? ["--root", alpineRoot] : []), program, ...r.args], {
    env, cwd: r.cwd, input: r.stdinFile ? fs.readFileSync(r.stdinFile) : Buffer.alloc(0), maxBuffer: 8 << 20,
  });
  if (result.error) throw result.error;
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}
