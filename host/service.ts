// One request per connection. u32 LE header size, JSON header, exact stdin bytes.
// Reply: u32 LE status, stdout size, stderr size, then the two byte strings.
import fs from "node:fs";
import net from "node:net";
import { createRunner, failure, type Job, type Result } from "./runner.ts";

const socket = process.env.TIRU_SOCKET ?? "out/tiru.sock";
const runner = createRunner(Number(process.env.TIRU_WORKERS ?? 4));
const server = net.createServer(s => {
  const controller = new AbortController();
  s.on("error", () => s.destroy());
  s.on("close", () => controller.abort());
  s.setTimeout(10000, () => s.destroy());
  let pending = Buffer.alloc(0), size = 0, pos = 0, job: Job | undefined;
  function reply(r: Result) {
    if (s.destroyed) return;
    s.setTimeout(10000);
    const header = Buffer.alloc(12);
    header.writeUInt32LE(r.code >>> 0);
    header.writeUInt32LE(r.stdout.length, 4);
    header.writeUInt32LE(r.stderr.length, 8);
    s.write(header);
    s.write(r.stdout);
    s.end(r.stderr);
  }
  function receive(data: Buffer) {
    try {
      if (!job) {
        pending = Buffer.concat([pending, data]);
        if (pending.length < 4) return;
        const n = pending.readUInt32LE();
        if (n > 128 << 10) throw Error("oversized header");
        if (pending.length < n + 4) return;
        const header = JSON.parse(pending.toString("utf8", 4, n + 4));
        size = header.size;
        if (!Number.isInteger(size) || size < 0 || size > 8 << 20) throw Error("invalid stdin size");
        job = { ...header, stdin: Buffer.alloc(size) };
        data = pending.subarray(n + 4);
        pending = Buffer.alloc(0);
      }
      job!.stdin!.set(data, pos);
      pos += data.length;
      if (pos === size) {
        s.off("data", receive);
        s.setTimeout(0);
        runner.run(job!, controller.signal).then(reply, e => reply(failure(String(e))));
      }
    } catch { s.destroy(); }
  }
  s.on("data", receive);
});
server.maxConnections = 32;
// Bind privately even during the interval before chmod. Don't unlink another daemon.
const mask = process.umask(0o177);
server.listen(socket, () => {
  fs.chmodSync(socket, 0o600);
  process.umask(mask);
  console.error(`listening on ${socket}`);
});
for (const sig of ["SIGINT", "SIGTERM"] as const) process.once(sig, () => {
  server.close();
  void runner.close();
});
