// End-to-end tests for real static arm64 Linux Go binaries translated by tiru (`--cooperative`).
//
//   node tests/go-smoke.ts
//
// Compiles multiple real Go programs with `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build` (both
// unstripped and `-ldflags="-s -w"` stripped), translates them with `target/release/tiru --cooperative`,
// runs them on Node (`host/core.ts` with both real fs and `MemFs`), and compares stdout/stderr/exit
// byte-for-byte against running the same Go sources natively on the host.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { LinuxHost } from "../host/core.ts";
import { MemFs } from "../host/memfs.ts";
import { nodeFs, sleep } from "../host/node.ts";

const root = path.resolve(import.meta.dirname, "..");
const tiru = process.env.TIRU_BIN ?? path.join(root, "target", "release", "tiru");

if (!fs.existsSync(tiru)) {
  console.error(`tiru binary missing at ${tiru}: run \`cargo build --release\``);
  process.exit(1);
}
const goCheck = spawnSync("go", ["version"], { encoding: "utf8" });
if (goCheck.status !== 0) {
  console.error("go toolchain not found in PATH");
  process.exit(1);
}
console.log(`using ${goCheck.stdout.trim()}`);

interface GoCase {
  name: string;
  src: string;
  strip?: boolean;
  argv?: string[];
  stdin?: string;
  useMemFs?: boolean;
  expectExit?: number;
  /** optional custom assertion instead of native byte-for-byte compare (e.g. timing/os.Executable path) */
  check?: (got: { code: number; stdout: string; stderr: string }) => void;
}

const CASES: GoCase[] = [
  {
    name: "hello + fmt + arithmetic",
    src: `package main
import "fmt"
func main() {
	sum := 0
	for i := 1; i <= 100; i++ {
		sum += i
	}
	fmt.Printf("hello from Go on tiru! %d %d\\n", 6*7, sum)
}
`,
  },
  {
    name: "deep recursion (stack growth) + panic/defer/recover (stripped)",
    strip: true,
    src: `package main
import "fmt"
func deepSum(n int) int {
	var pad [64]byte
	pad[0] = byte(n)
	if n <= 0 {
		return int(pad[0])
	}
	return n + deepSum(n-1)
}
func recoverPanic(msg string) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = fmt.Sprintf("caught:%v", r)
		}
	}()
	panic(msg)
}
func recoverIndex() (ok bool) {
	defer func() {
		if recover() != nil {
			ok = true
		}
	}()
	s := []int{1, 2, 3}
	_ = s[10]
	return false
}
// Regression (C1): optimized nil-map write where \`bl runtime.deferreturn\` sits after \`ret\`
// and is reachable only via \`_func.deferreturn\` in .gopclntab.
func nilMapRecover(k string) (s string) {
	defer func() {
		s = fmt.Sprint(recover())
	}()
	var m map[string]int
	m[k] = 1
	return "no"
}
func main() {
	fmt.Println("deepSum:", deepSum(600))
	fmt.Println("recoverPanic:", recoverPanic("boom-on-tiru"))
	fmt.Println("recoverIndex:", recoverIndex())
	fmt.Println("nilMapRecover:", nilMapRecover("k"))
}
`,
  },
  {
    name: "goroutines + channels + WaitGroup + Mutex + atomic (stripped)",
    strip: true,
    src: `package main
import (
	"fmt"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
)
func main() {
	// 1. Fan-out / fan-in buffered channel + Gosched
	ch := make(chan int, 4)
	var wg sync.WaitGroup
	var total atomic.Int64
	var mu sync.Mutex
	var got []int
	for w := 1; w <= 10; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			runtime.Gosched()
			sq := id * id
			total.Add(int64(sq))
			ch <- sq
		}(w)
	}
	go func() {
		wg.Wait()
		close(ch)
	}()
	for v := range ch {
		mu.Lock()
		got = append(got, v)
		mu.Unlock()
	}
	sort.Ints(got)
	fmt.Println("squares:", got, "sum:", total.Load())

	// 2. Unbuffered ping-pong channel across goroutines
	ping := make(chan int)
	pong := make(chan int)
	go func() {
		for x := range ping {
			pong <- x*3 + 1
		}
		close(pong)
	}()
	pp := 0
	for i := 1; i <= 25; i++ {
		ping <- i
		pp += <-pong
	}
	close(ping)
	fmt.Println("pingpong:", pp)
}
`,
  },
  {
    name: "stdlib: json + regexp + sort + sha256 + math/big + gzip (stripped)",
    strip: true,
    stdin: "alpha\nbeta\ngamma\n",
    argv: ["-mode=strict"],
    src: `package main
import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"regexp"
	"sort"
	"strings"
)
type Item struct {
	Name  string \`json:"name"\`
	Score int    \`json:"score"\`
}
func main() {
	mode := flag.String("mode", "default", "mode")
	flag.Parse()

	sc := bufio.NewScanner(os.Stdin)
	var lines []string
	for sc.Scan() {
		lines = append(lines, strings.ToUpper(sc.Text()))
	}

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(strings.Join(lines, ",")))
	_ = zw.Close()
	zr, _ := gzip.NewReader(bytes.NewReader(gz.Bytes()))
	unpacked, _ := io.ReadAll(zr)
	_ = zr.Close()

	items := []Item{{"charlie", 30}, {"alice", 95}, {"bob", 70}}
	sort.Slice(items, func(i, j int) bool { return items[i].Score > items[j].Score })
	jb, _ := json.Marshal(items)
	var roundtrip []Item
	_ = json.Unmarshal(jb, &roundtrip)

	re := regexp.MustCompile(\`[a-z]+=[0-9]+\`)
	matches := re.FindAllString("a=1 skip b=42 c=999", -1)
	sum := sha256.Sum256(unpacked)
	bigVal := new(big.Int).Exp(big.NewInt(2), big.NewInt(128), nil)

	fmt.Printf("mode=%s unpacked=%s json=%s n=%d matches=%v sha=%s big=%s\\n",
		*mode, string(unpacked), string(jb), len(roundtrip), matches,
		hex.EncodeToString(sum[:8]), bigVal.String())
}
`,
  },
  {
    name: "timers + context.WithTimeout + os.Executable + MemFs + non-zero exit (stripped)",
    strip: true,
    useMemFs: true,
    expectExit: 42,
    src: `package main
import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"
)
func main() {
	if err := os.WriteFile("/work.txt", []byte("written-in-memfs"), 0644); err != nil {
		fmt.Fprintln(os.Stderr, "write:", err)
		os.Exit(1)
	}
	data, err := os.ReadFile("/work.txt")
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(1)
	}
	t0 := time.Now()
	time.Sleep(12 * time.Millisecond)
	slept := time.Since(t0) >= 8*time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Millisecond)
	defer cancel()
	<-ctx.Done()

	exeBefore, exeBeforeErr := os.Executable()
	if err := os.Chdir("/tmp"); err != nil {
		fmt.Fprintln(os.Stderr, "chdir:", err)
		os.Exit(1)
	}
	exeAfter, exeAfterErr := os.Executable()
	out := map[string]any{
		"file":      string(data),
		"slept":     slept,
		"timedOut":  ctx.Err() == context.DeadlineExceeded,
		"exeBefore": exeBefore,
		"exeAfter":  exeAfter,
		"exeOk":     exeBeforeErr == nil && exeAfterErr == nil && exeBefore == "/bin/go-memfs" && exeAfter == "/bin/go-memfs",
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	os.Exit(42)
}
`,
    check(got) {
      assert.equal(got.code, 42, `expected exit 42, stderr=${got.stderr}`);
      const parsed = JSON.parse(got.stdout.trim());
      assert.equal(parsed.file, "written-in-memfs");
      assert.equal(parsed.slept, true);
      assert.equal(parsed.timedOut, true);
      assert.equal(parsed.exeOk, true, `unexpected exe: before=${parsed.exeBefore} after=${parsed.exeAfter}`);
    },
  },
];

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tiru-go-smoke-"));
try {
  for (let i = 0; i < CASES.length; i++) {
    const tc = CASES[i];
    const dir = path.join(tmp, `case-${i}`);
    fs.mkdirSync(dir, { recursive: true });
    const srcPath = path.join(dir, "main.go");
    const elfPath = path.join(dir, "prog.elf");
    const wasmPath = path.join(dir, "prog.wasm");
    fs.writeFileSync(srcPath, tc.src);

    // Build static arm64 Linux ELF
    const buildArgs = ["build", ...(tc.strip ? ["-ldflags=-s -w"] : []), "-o", elfPath, srcPath];
    const br = spawnSync("go", buildArgs, {
      env: { ...process.env, CGO_ENABLED: "0", GOOS: "linux", GOARCH: "arm64" },
      encoding: "utf8",
    });
    assert.equal(br.status, 0, `go build (linux/arm64) failed for ${tc.name}: ${br.stderr}`);

    // Translate with tiru --cooperative
    const t0 = performance.now();
    const tr = spawnSync(tiru, ["--cooperative", elfPath, "-o", wasmPath], { maxBuffer: 1 << 26, encoding: "utf8" });
    const xlateMs = performance.now() - t0;
    assert.equal(tr.status, 0, `tiru failed for ${tc.name}: ${tr.stderr}`);
    const meta = JSON.parse(tr.stdout);
    const elf = fs.readFileSync(elfPath);
    const mod = new WebAssembly.Module(fs.readFileSync(wasmPath));

    // Run on Tiru (cooperative JSPI host)
    const outBuf: Uint8Array[] = [];
    const errBuf: Uint8Array[] = [];
    const fsImpl = tc.useMemFs ? new MemFs({ "/tmp/.keep": "", "/bin/.keep": "" }) : nodeFs;
    // Regression (I7): pass relative argv[0] with cwd="/bin" so /proc/self/exe must resolve
    // against initial cwd and stay "/bin/go-memfs" even after guest os.Chdir("/tmp").
    const argv0 = tc.useMemFs ? "./go-memfs" : elfPath;
    const host = new LinuxHost({
      elf,
      meta,
      argv: [argv0, ...(tc.argv ?? [])],
      env: ["PATH=/bin", "HOME=/", "TMPDIR=/tmp", "TZ=UTC", "LC_ALL=C"],
      fs: fsImpl,
      cwd: tc.useMemFs ? "/bin" : dir,
      stdin: { bytes: Buffer.from(tc.stdin ?? "") },
      stdout: (b) => outBuf.push(b.slice()),
      stderr: (b) => errBuf.push(b.slice()),
      sleep,
    });
    const r0 = performance.now();
    const code = await host.runCooperative(mod);
    const runMs = performance.now() - r0;
    const got = {
      code,
      stdout: Buffer.concat(outBuf).toString("utf8"),
      stderr: Buffer.concat(errBuf).toString("utf8"),
    };

    if (tc.check) {
      tc.check(got);
    } else {
      // Build and run natively on host for byte-for-byte differential check
      const nativePath = path.join(dir, "prog.native");
      const nb = spawnSync("go", ["build", "-o", nativePath, srcPath], { encoding: "utf8" });
      assert.equal(nb.status, 0, `native go build failed: ${nb.stderr}`);
      const nr = spawnSync(nativePath, tc.argv ?? [], {
        input: tc.stdin ?? "",
        encoding: "utf8",
      });
      assert.equal(got.code, tc.expectExit ?? nr.status, `${tc.name}: exit mismatch (got ${got.code}, want ${nr.status}): ${got.stderr}`);
      assert.equal(got.stdout, nr.stdout, `${tc.name}: stdout mismatch`);
      assert.equal(got.stderr, nr.stderr, `${tc.name}: stderr mismatch`);
    }

    console.log(
      `PASS [${i + 1}/${CASES.length}] ${tc.name}  (exit=${got.code}, ${meta.funcs} funcs, ${(meta.wasm_bytes / 1e6).toFixed(2)} MB wasm, xlate=${xlateMs.toFixed(0)}ms, run=${runMs.toFixed(0)}ms)`,
    );
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log("go-smoke.ts: ALL PASSED");
