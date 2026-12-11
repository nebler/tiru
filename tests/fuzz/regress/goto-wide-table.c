// A computed-goto table whose labels are more than 65520 instructions apart (found by `tiru-fuzz cfg` in a large
// generated function, seed 0xf893a2eefb32555e at -O0). tiru dispatched it with one br_table slot per instruction
// address, which V8 rejects ("invalid table count (> max br_table size)"): the whole module failed to compile.
// The distance is made with 70000 nops of inline assembly.
#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) static uint64_t run(unsigned n) {
  static void *const T[] = { &&L0, &&L1 };
  uint64_t v = n; unsigned k = n;
  goto *T[k & 1];
L0:
  __asm__ volatile(".rept 70000\n nop\n .endr" : "+r"(v));
  v = v * 6364136223846793005ull + 1442695040888963407ull;
  if (k-- == 0) return v;
  goto *T[(v >> 7) & 1];
L1:
  v ^= 0x5555;
  if (k-- == 0) return v;
  goto *T[(v >> 9) & 1];
}
int main(void) {
  uint64_t h = 0;
  for (unsigned i = 0; i < 6; i++) { uint64_t x = run(i * 3 + 1); h ^= x; printf("%u %016llx\n", i, (unsigned long long)x); }
  return (int)(h & 63);
}
