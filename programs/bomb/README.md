# The binary bomb

`bomb.c` is the guest program of `web/bomb.html`: four phases, one line of standard input each, all solvable from the
arm64 disassembly. It uses only musl libc and `arm_neon.h`.

```sh
zig cc -target aarch64-linux-musl -O2 -static -o bomb.elf programs/bomb/bomb.c
target/release/tiru bomb.elf -o prog.wasm --map map.raw.json > meta.json
printf 'a\n' | node host/node.ts prog.wasm meta.json bomb.elf; echo $?      # 11: phase 1 went off
```

| Exit status | Meaning |
|---|---|
| 0 | all four phases defused |
| 10 + n | phase n went off |
| 20 + n | standard input ended while phase n was waiting |

The page never blocks on input. Every guess is a new process that gets the solved lines and the guess, and the exit
status says how far it got. That takes about a millisecond and needs no `SharedArrayBuffer`.

The page reads `out/site/data/bomb/`: `prog.wasm`, `prog.elf` (stripped), `meta.json`, and `map.json` with
`{ "funcs": [...] }` in the record format of the `map/*.json` shards. `check.ts` drives the built page in a real browser:

```sh
PLAYWRIGHT=<path to playwright-core> node programs/bomb/check.ts
```

<details><summary>Spoilers: what each phase does</summary>

| Phase | Input | Why |
|---|---|---|
| 1 | `a64c0ded` | `ror`, `eor`, then three bit fields packed in base 4093 by two `madd`s. Every step can be undone. |
| 2 | `defcon` | Each letter a–p runs one instruction through a jump table. Starting at 1, six letters must give 1337. Of the 16<sup>6</sup> programs only `defcon` and `defocn` do. |
| 3 | `simd goes brrrr!` | NEON xors each byte with 0x5a, rotates it left by 3 and compares with 16 bytes in `.rodata`. |
| 4 | `31337` | The number in `/etc/bomb.key` (31336 on the page) plus `getpid()`, which is always 1 under tiru. On a real kernel the process ID differs on every run. |

</details>
