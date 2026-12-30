// Arm A64 BR uses the computed address. Linux AArch64 svc 93 exits with w0.
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { strict as assert } from 'node:assert'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

function check(body: string, expected: number, ...flags: string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'tiru-control-'))
  try {
    const elf = dir + '/test'
    writeFileSync(elf + '.s', '.text\n.global _start\n_start:\n' + body + '\n')
    execFileSync('zig', ['cc', '-target', 'aarch64-linux-musl', '-nostdlib', '-static', elf + '.s', '-o', elf])
    const meta = execFileSync(process.env.TIRU_BIN || 'target/release/tiru', [elf, '-o', elf+'.wasm', ...flags])
    writeFileSync(elf+'.json', meta)
    const result = spawnSync(process.execPath, ['host/node.ts', elf+'.wasm', elf+'.json', elf], {timeout: 5000})
    assert.equal(result.status, expected, body + result.stderr)
    return JSON.parse(meta.toString())
  } finally { rmSync(dir, {recursive:true, force:true}) }
}

const shared = `
  mov x1, #1
  mov w0, #1
  cbz x1, .Ldispatch2
  cmp w0, #1
  b.hi .Lcase1
  adr x10, .Ltable
  ldr x11, [x10, w0, uxtw #3]
  br x11
.Ldispatch2:
  cmp w0, #1
  b.hi .Lcase1
  adr x10, .Ltable
  ldr x11, [x10, w0, uxtw #3]
  br x11
.Lcase0:
  cbz x1, .Ldispatch2
  mov w0, #7
  b .Lexit
.Lcase1:
  mov w0, #42
.Lexit:
  mov x8, #93
  svc #0
.section .rodata
.balign 8
.Ltable:
  .quad .Lcase0, .Lcase1
`
check(shared, 42)
assert.equal(check(shared, 42, '--no-share-tables').dispatch_funcs, 0)

// Linux restores PSTATE after getpid.
check(`cmp xzr, xzr
mov x8, #172
svc #0
cset w0, eq
mov x8, #93
svc #0`, 1)

// Change slot zero after translation. The loaded address must win.
check(shared.replace('.rodata', '.data').replace('mov w0, #1', `
  adr x9, .Ltable
  ldr x8, [x9, #8]
  str x8, [x9]
  mov w0, #0`), 42)

// Arm FPCR.RMode 01 requests rounding toward positive infinity.
check(`mov x0, #0x400000
msr fpcr, x0
mov w0, #0
mov x8, #93
svc #0`, 70)
