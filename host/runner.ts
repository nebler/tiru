// One outstanding job per isolate. Terminating an isolate discards its module cache too.
import { Worker } from "node:worker_threads";

export interface Job {
  program: string;
  args?: string[];
  argv0?: string;
  stdin?: Uint8Array;
  env?: string[];
  cwd?: string;
  files?: Record<string, Uint8Array | string>;
  /** Allow unrestricted Node filesystem access. Required for an Alpine root. */
  hostFiles?: boolean;
  root?: string;
  tty?: boolean;
  timeoutMs?: number;
  outputBytes?: number;
  memoryMiB?: number;
  /** translate a static program with `tiru --cooperative` and switch threads at futex waits and in loops (JSPI) */
  cooperative?: boolean;
}
export interface Result { code: number; stdout: Buffer; stderr: Buffer }
interface Request {
  job: Job;
  finish: (r: Result) => void;
  worker?: Worker;
}
export function failure(message: string, code = 125): Result {
  return { code, stdout: Buffer.alloc(0), stderr: Buffer.from(`tiru: ${message}\n`) };
}

export function createRunner(parallel = 4, backlog = 16) {
  if (!Number.isInteger(parallel) || parallel < 1 || parallel > 32 ||
      !Number.isInteger(backlog) || backlog < 0 || backlog > 256) throw Error("invalid pool size");
  const pool = new Set<Worker>(), active = new Map<Worker, Request>(), queue: Request[] = [];
  let closed = false;

  function dispatch() {
    while (!closed && queue.length) {
      let w = [...pool].find(w => !active.has(w));
      if (!w) {
        if (pool.size >= parallel) return;
        const worker = new Worker(new URL("./job.ts", import.meta.url), {
          resourceLimits: { stackSizeMb: 64, maxOldGenerationSizeMb: 384 }, trackUnmanagedFds: true,
        });
        pool.add(worker);
        worker.on("message", (r: Result) => {
          const req = active.get(worker);
          if (!req || !req.worker) return;
          active.delete(worker);
          req.finish({ code: r.code, stdout: Buffer.from(r.stdout), stderr: Buffer.from(r.stderr) });
          dispatch();
        });
        let reason = "worker exited";
        worker.on("error", err => { reason = String(err); });
        worker.on("exit", () => {
          pool.delete(worker);
          active.get(worker)?.finish(failure(reason));
          active.delete(worker);
          dispatch();
        });
        w = worker;
      }
      const req = queue.shift()!;
      active.set(w, req);
      req.worker = w;
      w.postMessage(req.job);
    }
  }

  async function run(job: Job, signal?: AbortSignal): Promise<Result> {
    if (closed) throw Error("runner closed");
    if (signal?.aborted) return failure("cancelled", 130);
    if (queue.length + active.size >= parallel + backlog) return failure("queue full");
    const timeout = job.timeoutMs ?? 30000;
    if (!Number.isInteger(timeout) || timeout < 1 || timeout > 120000) return failure("invalid timeout");
    if ((job.stdin?.byteLength ?? 0) > 8 << 20) return failure("stdin exceeds 8 MiB");
    const { files, stdin, ...header } = job;
    if (Buffer.byteLength(JSON.stringify(header)) > 128 << 10) return failure("arguments too large");
    let bytes = 0;
    for (const [name, value] of Object.entries(files ?? {})) {
      bytes += Buffer.byteLength(name) + Buffer.byteLength(value);
      if (bytes > 8 << 20) return failure("input files exceed 8 MiB");
    }
    // Snapshot queued inputs, including mutable byte arrays.
    const copy = { ...structuredClone(header), stdin: stdin && Uint8Array.from(stdin),
      files: files && Object.fromEntries(Object.entries(files).map(([k, v]) =>
        [k, typeof v === "string" ? v : Uint8Array.from(v)])) };
    return new Promise(resolve => {
      function cancel() { stop(failure("cancelled", 130)); }
      function stop(result: Result) {
        if (req.worker) {
          void req.worker.terminate();
          req.worker = undefined; // keep slot occupied until exit, ignore late replies
        } else queue.splice(queue.indexOf(req), 1);
        req.finish(result);
      }
      const timer = setTimeout(() => stop(failure("timed out", 124)), timeout);
      const req: Request = { job: copy, finish(result) {
        clearTimeout(timer);
        signal?.removeEventListener("abort", cancel);
        resolve(result);
      } };
      signal?.addEventListener("abort", cancel, { once: true });
      queue.push(req);
      dispatch();
    });
  }
  async function close() {
    closed = true;
    for (const req of queue.splice(0)) req.finish(failure("runner closed"));
    await Promise.all([...pool].map(w => w.terminate()));
  }
  return { run, close };
}
