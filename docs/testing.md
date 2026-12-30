# Testing tiru

tiru is tested differentially: the same static arm64 Linux ELF runs natively (arm64 Linux in Docker,
`node:24-bookworm-slim`) and translated by tiru on the Node host, and the outputs must be byte-identical.

| layer | what | command |
|---|---|---|
| program suite | Lua, sqlite3, jq, two QuickJS engines, the NEON inline-asm test | `node tests/suite.ts` |
| fixed-seed fuzz cases | 262 instruction-sequence cases (incl. 6 regressions) and 85 compiled C programs (incl. regressions) | `node tests/suite.ts --only fuzz` (part of the full suite) |
| instruction fuzzer | random A64 sequences, minimised on failure | `tiru-fuzz insn --time 300` |
| control-flow fuzzer | random C programs at -O0..-O3, -Os and -Oz, reduced on failure | `tiru-fuzz cfg --time 300` |
| both | half the budget each | `tiru-fuzz all --time 600` |
| unit tests | lifter decoder coverage, generator invariants, LLVM cross-check of the generator | `cargo test` |

The program suite only exercises what Lua, sqlite, jq and QuickJS happen to execute. The fuzzers reach the rest: every
instruction form the lifter claims to lift, with edge-case operands, and control flow that compilers produce from
unusual source (computed goto, irreducible loops, tail-merged dispatch, setjmp/longjmp).

Requirements: Docker with `node:24-bookworm-slim` for arm64 (the native reference), Node 24, zig 0.16 (`zig` on
`PATH` or `ZIG=...`) for the control-flow fuzzer and the suite's C programs, and `cargo build --release`.

## The instruction fuzzer

```sh
cargo build --release
target/release/tiru-fuzz insn --time 300                    # 5 minutes, random seed (printed)
target/release/tiru-fuzz insn --seed 7 --rounds 3           # reproducible run
target/release/tiru-fuzz insn --only fp,fpconv --len 8      # restrict to classes: int flags branch ldst atomic fp fpconv simd simdldst
target/release/tiru-fuzz insn --repro 0x835a1247564e01fb --len 5    # rerun and minimise one case
target/release/tiru-fuzz insn --repro 5 --words 10000060,eb02003f   # run raw words on the initial state of case seed 5
```

**Generation** (`crates/tiru-fuzz/src/gen.rs`). One generator per encoding class of `crates/tiru/src/lift.rs`:
integer data processing (add/sub with every operand form, logical, move wide, bitfield, extr, adr/adrp, variable
shifts, rbit/rev/clz/cls, multiply-add/-long/-high, divide including by zero and INT_MIN/-1, tpidr_el0), flag setters
and users (adds/subs/ands/bics, adc/sbc(s), ccmp/ccmn, csel family with all 16 conditions, mrs nzcv), forward
branches (b.cond, cbz/cbnz, tbz/tbnz, b), loads and stores (unsigned/unscaled offset, pre/post-index, register offset
with every extend, all sizes and sign extensions, FP/SIMD b/h/s/d/q, prfm), pairs (ldp/stp/ldnp/stnp/ldpsw, integer
and FP), literal loads, exclusives (ldxr/stxr pairs, ldar/stlr), LSE atomics (ldadd/ldclr/ldeor/ldset/swp with all
orderings and sizes), CAS, scalar FP (arithmetic, fmaxnm/fminnm, fused multiply-add, fsqrt, conversions, all fcvt*
rounding modes, fixed point, fcmp/fccmp/fcsel, fmov immediate and between register files), and the NEON subset
(three-same, permutes, tbl/ext, two-register misc, across-lanes, three-different, shifts by immediate, modified
immediates, dup/umov/smov/ins, by-element fmul, the scalar d-register forms, structure loads/stores incl.
post-index by register).

Every instruction is generated as an encoding plus LLVM-syntax text; `tiru-fuzz selfcheck --n 30000` assembles the
text with zig's LLVM assembler and compares encodings (0 differences; also a `cargo test`). Initial values favour
edge cases: 0, ±1, INT_MIN/MAX of both widths, powers of two, values with garbage upper halves; for FP signed zeros,
infinities, quiet and signalling NaNs with payloads, subnormals, halfway cases and conversion limits.

**Register roles.** Two or three *pointer* registers hold addresses inside the case's 512-byte memory region and
change only through address writeback; two *index* registers hold fixed small values (register-offset addressing,
post-index by register); everything else (x0-x30, v0-v31, NZCV) is random and free. The generator tracks pointer
offsets so every access stays in the region and is aligned where the architecture requires it (exclusives, atomics).
Unpredictable encodings are never generated (writeback with Rt = Rn, load pairs with Rt = Rt2, stxr status = Rt/Rn).

**Harness** (`harness.rs`). A batch is one static ELF (no libc) with one function per case: save x30, point sp at the
case's output block, set NZCV (`cmp xzr, xzr; ccmp xzr, #0, #nzcv, ne`), load q0-q31 and x0-x30, run the sequence,
store x0-x30, NZCV and q0-q31, and write the 768-byte register record and the memory region to stdout. Default run:
4 ELFs x 64 cases of 1-32 instructions per round, about 600 cases per second. Natively the ELFs run in one container
(`exec.rs`), translated in one Node process (`tests/fuzz/run.ts`).

**Failures.** A differing case is first rerun alone. Failing alone, it is minimised by delta debugging over the
sequence (remove chunks of n/2 ... 1 instructions; all candidates of a round go into one ELF, so a round costs one
Docker and one Node run), keeping memory accesses valid and exclusive pairs intact. The report (`out/fuzz/insn/
failures/<seed>.txt`) lists the original and minimised sequence and every differing register, flag, vector lane and
memory byte with its initial value. A case that passes alone is rerun in its batch: passing then means native
nondeterminism (a store-exclusive can fail spuriously when the CPU is interrupted between ldxr and stxr) and is
counted as flaky, not failing.

## The control-flow fuzzer

```sh
target/release/tiru-fuzz cfg --time 300                     # random seed, 8 programs x 6 levels per round
target/release/tiru-fuzz cfg --seed 4 --progs 6 --opt O1,O2
target/release/tiru-fuzz cfg --repro 0x01f6b0103fe7fba1     # rerun one program; on failure reduce it
TIRU_BIN=/path/to/older/tiru target/release/tiru-fuzz cfg --repro ...   # reduce against another build
```

`cgen.rs` writes random C programs (2-6 functions of nested statements) built to stress control-flow recovery:
dense `switch`es (jump tables) and sparse ones (compare trees), two-entry `goto` loops (irreducible CFGs),
computed-goto dispatch through label tables (interpreter style), direct, indirect (function-pointer table) and tail
calls, recursion, setjmp/longjmp across frames, variadic calls, structs passed and returned by value, double and
float arithmetic, local arrays. Programs are free of undefined behaviour by construction (unsigned 64-bit arithmetic,
masked shifts, guarded division and float-to-int conversion, loops bounded by constants or a decrementing counter,
recursion bounded by a depth argument and a global call budget); zig's -O0 build includes UBSan, so a generator slip
shows up as a native abort and is reported as a generator error, not a tiru failure. Each program prints one line
per top-level call and a checksum, and exits with the checksum's low bits; stdout and exit code are compared.

A failing program is reduced statement by statement: statements have ids, and the program is regenerated from the
same seed with a set of ids left out (the random stream is unchanged, so the rest stays identical). Delta debugging
over the ids, 64 candidates per round compiled 4 at a time, takes a 3000-line program to a few dozen lines.

## Fixed-seed runs in the suite

`tiru-fuzz suite-gen <dir>` writes the suite's programs: 4 ELFs x 64 instruction cases (seed 1), `regress.elf` with
the minimised sequences of the bugs below (`crates/tiru-fuzz/src/regress.rs`), and 6 small C programs (seeds 1-6).
The `fuzz` group of `tests/suite.ts` (`tests/fuzz/group.ts`) compiles the C programs and the reduced bug programs in
`tests/fuzz/regress/` at -O0..-O3, -Os and -Oz, translates and runs everything, and compares with `tests/fuzz/expected.json`:
a hash per instruction-case record (and of each ELF, so a generator change is reported as such) and the native
stdout and exit code of each C program (identical at every level, checked when recording). After changing a
generator or adding a regression, re-record natively with `node tests/record-native.ts fuzz`.

The two outlined-call regressions were initially checked on arm64 macOS. `outlined-strnlen.c`
uses `-fno-builtin` so it calls musl, and expects `min(len, max)` for every pair. `outlined-flags.c`
uses A64 assembly to keep the direct, nested and tail calls independent of compiler heuristics.
The size builds also exercise longjmp in stripped musl binaries, where tiru recognises setjmp
by its stores of x19-x30 and SP.

## Bugs found

| # | found by | bug | fix |
|---|---|---|---|
| 1 | insn | `csinc`/`csinv` with both operands `zr` and condition AL/NV took the cset/csetm shortcut and returned 1/-1 instead of 0 | `lift: csinc/csinv ...` |
| 2 | insn | `fnmadd` negated the fused result instead of the operands: wrong sign of the default NaN from inf*0 and of exact zero sums | `lift: fnmadd ...` |
| 3 | insn | `fmaxnm`/`fminnm` returned the number for a *signalling* NaN operand; only a quiet NaN gives way | `lift: fmaxnm/fminnm ...` |
| 4 | insn | condition flags were dropped across a split point (an address-taken label inside a function) when a `cbz`/`tbz` preceded the flag use: `flags_live_at` scanned straight-line code only | `Pass condition flags across a split point ...` |
| 5 | cfg | `goto *tbl[k]` with a constant k (`ldr x, [base, #8k]; br x`) was not recognised as a table jump: trap "null function" | `Resolve constant-index loads from label tables` |
| 6 | cfg | a computed-goto target loaded long before its `br` (beyond the 40-instruction window, across calls) left the `br` unresolved: trap | `Give every unresolved br in a function with address-taken labels the label set` |
| 7 | cfg | a label table spanning more than 65520 instruction slots produced a `br_table` V8 rejects: the module failed to compile | `Dispatch very wide jump tables with compares` |
| 8 | suite (fixed-seed cfg) | clang tail-merges the dispatch code of two computed gotos; the table base was taken from the fall-through path only, so the other table's labels were missing: trap | `Find jump-table bases along every path ...`, `Leave label tables with a non-local base to the label-set fallback` |
| 9 | cfg | a switch target spilled to the stack and reloaded before the `br` (`str x11, [sp, #8]; ... ldp x8, x26, [sp]; br x26`) was lost: trap | `Follow switch targets through stack spill slots` |
| 10 | cfg | a hoisted switch-table base copied between registers (`mov x25, x24`) inside a loop was not followed, and a search that found nothing on one path failed as if it had found a conflict: trap | `Table bases: follow register copies ...` |
| 11 | cfg | a spilled switch target reloaded more than 40 instructions above the `br`, or computed ~70 instructions before its spill: trap | `Find spilled switch targets reloaded far from their computation` |
| 12 | cfg | a hoisted table base copied back and forth between two registers in a loop exhausted the bounded copy-following: trap | `Table bases: follow register copies as a search state, not by recursion` |
| 13 | cfg | a switch target computed long before its `br` and kept in a register; a table bound taken from a compare of an unrelated register truncated the table: trap | `Switch tables: union fallback for far-computed targets, uncertain bounds` |
| 14 | cfg | `cmhi`/`cmhs` on 64-bit lanes (clang's autovectorised unsigned 64-bit compares) were not lifted: trap | `lift: cmhi/cmhs on 64-bit lanes` |
| 15 | merge (alpine) | a table load that overwrites its own index (`ldrh w1, [x23, w1, uxtw #1]`, GCC) made the in-window range check "uncertain", so the table was read past its end | `Merge branch 'shlib'` (window_state) |
| 16 | merge (alpine) | a hoisted table base defined above a loop that another path from the function entry bypasses: the path search reported a conflict and the `br` fell back to an indirect jump (Alpine sqlite3's printf): trap | `Merge branch 'shlib'` (const_at) |
| 17 | merge (alpine) | a table base spilled once to `[sp, #off]` and reloaded far away, across branches (libcrypto's BIO printf, reached by CPython): trap | `Merge branch 'shlib'` (fn_slot_const) |
| 18 | cfg | vector `scvtf`/`ucvtf`, `fsqrt`, `fcmeq`/`fcmge`/`fcmgt`, `fcvtzs`/`fcvtzu` (2d and 4s; clang autovectorised a floating-point loop at -O1..-O3) were not lifted: trap | `lift: vector fp conversions, fsqrt, fp compares` |

Bugs 15-17 showed up when the fuzz, startup and shlib branches' jump-table changes were merged; the `alpine` group (sqlite3 tests, CPython's py1.py) is their regression. Each fuzzer fix has a regression: bugs 1-4, 14 and 18 as raw sequences in `regress.rs`, 5-9 as C programs in `tests/fuzz/regress/`; 10-13 and 18 by the generated programs that found them, compiled at -O1 by the suite (`CFG_SEEDS` in `regress.rs`; each traps on the build before its fix).

Bugs 5-13 are all one theme: tiru recovers jump tables by pattern-matching the code above each `br`, and clang at
-O1..-O3 on large functions produces shapes the program suite never showed (tail-merged dispatch, spills, copies,
hoisting across loops). A `br` that stays unresolved becomes an indirect tail call, which traps when the target is a
label rather than a function. Each fix makes the recogniser follow one more shape; the label-set fallback (any
address-taken label of the function) covers computed gotos whose table cannot be pinned down.

## Reading the lifter

Besides fuzzing, `crates/tiru/src/lift.rs` was read for semantic slips; each suspicion was turned into generated or
hand-written cases:

- **Flags.** adds/subs C and V for both widths (C = unsigned carry/no-borrow, V from the sign of `(a^r)&(b^r)` or
  `(a^b)&(a^r)`), adcs/sbcs with carry-in (64-bit via two carry terms, 32-bit via a 33-bit sum), ands/bics clearing
  C and V, ccmp/fccmp, and the fused-condition shortcuts (each of the 14 conditions after sub, add, logic and fcmp
  setters, including the unordered cases): all correct; the `flags` and `fp` classes run them on edge values. The
  cset/csetm shortcut was wrong for AL/NV (bug 1). Flags across split points were dropped (bug 4).
- **Shifts.** Variable shifts by >= width wrap modulo the width in both A64 and Wasm; immediate forms reject
  out-of-range amounts; extr, bitfield moves (all immr/imms combinations), rbit/rev/cls: correct.
- **Extensions.** ldrsb/ldrsh/ldrsw to w and x, extended-register operands (uxtb..sxtx with shifts 0-4), smov/umov,
  sshll/ushll, scvtf on w registers: correct.
- **Division.** udiv/sdiv by zero give 0, INT_MIN / -1 gives INT_MIN: correct.
- **FP.** fcvt* saturate and map NaN to 0 (Wasm trunc_sat matches), frinta/fcvta round half away from zero, fixed-point
  scaling is exact, fmax/fmin/fneg/fabs propagate NaN payloads as the arm64 host does. fmaxnm/fminnm mishandled
  signalling NaNs (bug 3); fnmadd negated the result instead of the operands (bug 2).
- **Memory ordering.** ldar/stlr/ldaxr/stlxr and the LSE atomics are lowered as plain loads and stores, which is
  sufficient for the single-threaded guests tiru supports; the store-exclusive always succeeds (no monitor).

## Not covered, or intentionally different

- **FPCR is never written.** tiru does not model rounding modes, flush-to-zero or default-NaN mode (README); FPSR
  cumulative exception flags are not compared.
- **Store-exclusive without a load-exclusive** fails natively but succeeds in tiru (one thread, no monitor). The
  generator only emits adjacent ldxr/stxr pairs and never branches between them.
- **`msr nzcv`, system registers other than tpidr_el0/fpcr/fpsr** are not lifted and not generated.
- **NZCV across `svc`**: the kernel preserves the flags, tiru's dataflow treats a system call as clobbering them; no
  compiler keeps flags live across a system call (the asm wrappers clobber "cc"), so this is not fuzzed.
- **NaN payloads** are compared bit-exactly, which holds on arm64 hosts (V8 uses the hardware instructions); on an
  x86-64 host they would differ.
- The control-flow fuzzer covers what clang emits for its C subset; hand-written assembly (glibc's string routines,
  longjmp itself) is covered by the program suite only.
