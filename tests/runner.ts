import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { once } from "node:events";
import { spawn, spawnSync } from "node:child_process";
import { createRunner } from "../host/runner.ts";

const lua = "programs/bin/lua.guest";
const script = (s: string) => ({ program: lua, args: ["-e", s] });
const ok = script("print(17)");
fs.mkdirSync("out", { recursive: true });
const dir = fs.mkdtempSync("out/test-runner-");
const runner = createRunner(1, 1);
try {
  const dirty = await runner.run({
    ...script(`assert(os.getenv('SECRET')=='yes')
      global=string.rep('x', 1000000)
      handle=assert(io.open('leak','w'));handle:write(global);io.stdout:close()`),
    env: ["SECRET=yes"], files: { "/seed": "one" },
  });
  assert.equal(dirty.code, 0, dirty.stderr.toString());
  const clean = await runner.run(script(`assert(not global and not os.getenv('SECRET'))
    assert(not io.open('leak') and not io.open('seed')); print(17)`));
  assert.equal(clean.stdout.toString(), "17\n", clean.stderr.toString());

  const binary = Buffer.from([0, 255, 13, 10, 128]);
  const echo = script("io.write(io.read('a'));io.stderr:write('oops');os.exit(23)");
  const r = await runner.run({ ...echo, stdin: binary });
  assert.deepEqual(r.stdout, binary);
  assert.equal(r.stderr.toString(), "oops");
  assert.equal(r.code, 23);
  const large = await runner.run({ ...script("io.write(string.rep('X', 10000000))"), outputBytes: 512 });
  assert.equal(large.code, 70);
  assert.match(large.stderr.toString(), /output limit/);

  // Replace bytes in place without changing length, name or mtime.
  const file = path.join(dir, "same");
  const bytes = fs.readFileSync(lua);
  const i = bytes.indexOf("Lua 5.4");
  assert(i >= 0);
  fs.writeFileSync(file, bytes);
  const stat = fs.statSync(file);
  const version = { program: file, args: ["-v"] };
  const old = await runner.run(version);
  for (let at = i; at >= 0; at = bytes.indexOf("Lua 5.4", at+1)) bytes.write("Lxx", at);
  fs.writeFileSync(file, bytes);
  fs.utimesSync(file, stat.atime, stat.mtime);
  const changed = await runner.run(version);
  assert.match(old.stdout.toString(), /Lua 5.4/);
  assert.match(changed.stdout.toString(), /Lxx 5.4/);

  const crash = await runner.run({ program: "/usr/bin/python3", root: "programs/alpine/root",
    args: ["-c", "import os; os.abort()"], hostFiles: true });
  assert.equal(crash.code, 134, crash.stderr.toString());
  const stuck = runner.run({ ...script("while true do end"), timeoutMs: 200 });
  const queued = runner.run(ok);
  assert.match((await runner.run(ok)).stderr.toString(), /queue full/);
  assert.equal((await stuck).code, 124);
  assert.equal((await queued).stdout.toString(), "17\n");

  const parallel = createRunner(2);
  try {
    const loop = parallel.run({ ...script("while true do end"), timeoutMs: 2000 });
    const good = await parallel.run(ok);
    assert.equal(good.stdout.toString(), "17\n");
    assert.equal((await loop).code, 124);
    assert.equal((await parallel.run(ok)).code, 0);
  } finally { await parallel.close(); }

  const rss: number[] = [];
  for (let n = 1; n <= 1000; n++) {
    assert.equal((await runner.run(ok)).stdout.toString(), "17\n");
    if (n % 100 === 0) rss.push(Math.round(process.memoryUsage.rss() / 2**20));
  }
  console.log("RSS MiB every 100 runs", rss);
  assert(Math.max(...rss.slice(5)) < Math.max(...rss.slice(0, 5)) + 48);

  const socket = path.join(dir, "service.sock");
  const env = { ...process.env, TIRU_SOCKET: socket, TIRU_WORKERS: "1" };
  const service = spawn(process.execPath, ["host/service.ts"], { env });
  try {
    await once(service.stderr!, "data");
    assert.equal(fs.statSync(socket).mode & 0o777, 0o600);
    const client = "target/release/tiru-run";
    const reply = spawnSync(client, [lua, ...echo.args], { env, input: binary });
    assert.equal(reply.status, 23, reply.stderr.toString());
    assert.deepEqual(reply.stdout, binary);
    assert.equal(reply.stderr.toString(), "oops");
    const child = spawn(client, [lua, "-e", "while true do end"], { env, stdio: "ignore" });
    await new Promise(resolve => setTimeout(resolve, 200));
    child.kill("SIGINT");
    assert.deepEqual(await once(child, "exit"), [null, "SIGINT"]);
    const next = spawnSync(client, [lua, ...ok.args], { env, timeout: 5000, input: "" });
    assert.equal(next.stdout.toString(), "17\n", next.stderr.toString());
  } finally { service.kill(); await once(service, "exit"); }
} finally {
  await runner.close();
  fs.rmSync(dir, { recursive: true, force: true });
}
