// The target of a computed goto is loaded from its label table long before the `br` (more than tiru's 40-instruction
// look-back window, across calls), as `tiru-fuzz cfg` found in generated interpreter-style loops (seed
// 0x58bc3cb37bc7b2b3 at -O1). tiru left the `br` unresolved and treated it as an indirect tail call to a label that
// is not a function (trap: null function).
#include <stdint.h>
#include <stdio.h>
static volatile uint64_t sink;
__attribute__((noinline)) static uint64_t work(uint64_t v, uint64_t k) { sink = v; return v * 0x9e3779b97f4a7c15ull + k; }
__attribute__((noinline)) static uint64_t run(uint64_t a, unsigned n) {
  static void *const T[] = { &&L0, &&L1, &&L2 };
  uint64_t v = a;
  void *next = T[a % 3];
#define W v = work(v, 1); v ^= v >> 29; v += 0x1234567; v = v * 3 + (v >> 11); v ^= v << 7; v -= v >> 3;
  W W W W W W W W
  goto *next;
L0:
  next = T[(v >> 13) % 3];
  W W W W W W W W
  if (--n == 0) return v;
  goto *next;
L1:
  next = T[(v >> 17) % 3];
  W W W W W W
  if (--n == 0) return v ^ 1;
  goto *next;
L2:
  next = T[(v >> 23) % 3];
  W W W W
  if (--n == 0) return v ^ 2;
  goto *next;
}
int main(void) {
  uint64_t h = 0;
  for (unsigned i = 0; i < 8; i++) { uint64_t x = run(i * 0x1111111111ull + 5, 3 + i * 7); h ^= x; printf("%u %016llx\n", i, (unsigned long long)x); }
  return (int)(h & 63);
}
