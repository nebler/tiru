// Reduced by `tiru-fuzz cfg` (seed 0x382ff84cb27281e9, -O1): inside the loop of label C42_0 clang knows s45 == 0
// at the first dispatch and compiles `goto *T45[s45 % 4]` to `ldr x20, [x5]; br x20` (a constant-index load from
// the label table). tiru only recognised register-offset table loads; the br became an indirect tail call to a
// label that is not a function (trap: null function).
#include <stdint.h>
#include <stdio.h>
static uint64_t g[8] = { 1, 2, 3, 0xdeadbeef, 0x8000000000000000ull, 5, 0xffffffffffffffffull, 7 };
static unsigned long fuel;
static uint64_t mix(uint64_t h, uint64_t v) { h ^= v + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2); return h * 0xff51afd7ed558ccdull; }
static uint64_t div_u(uint64_t x, uint64_t y) { return y ? x / y : x; }
static uint64_t div_s(uint64_t x, uint64_t y) { int64_t a = (int64_t)x, b = (int64_t)y; if (b == 0 || (a == INT64_MIN && b == -1)) return x; return (uint64_t)(a / b); }
static uint64_t clz(uint64_t x) { return x ? (uint64_t)__builtin_clzll(x) : 64; }
static uint64_t f0(uint64_t, uint64_t, unsigned);
uint64_t f1(uint64_t, uint64_t, unsigned);
static uint64_t f2(uint64_t, uint64_t, unsigned);
static uint64_t (*const fp[3])(uint64_t, uint64_t, unsigned) = { f0, f1, f2 };
static uint64_t f0(uint64_t a, uint64_t b, unsigned d) {
  uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };
  if (fuel == 0) return a ^ b ^ 0; fuel--;
  if (d) return fp[h % 3]((uint64_t)(uint32_t)(v1 | b), v1, d - 1);
  return h + v0 + v1 + v2 + v3 + loc[5];
}
uint64_t f1(uint64_t a, uint64_t b, unsigned d) {
  uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };
  if (fuel == 0) return a ^ b ^ 1; fuel--;
  return h ^ (v0 + v1) ^ (v2 * v3) ^ loc[1] ^ loc[7];
}
static uint64_t f2(uint64_t a, uint64_t b, unsigned d) {
  uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };
  if (fuel == 0) return a ^ b ^ 2; fuel--;
  { static void *const T42[] = { &&C42_0, &&C42_1, &&C42_2 };
  unsigned u42 = 12; uint64_t s42 = div_s(clz(v2), a);
  goto *T42[s42 % 3];
  C42_0:
    for (unsigned i43 = 0; i43 < 3; i43++) {
      { static void *const T45[] = { &&C45_0, &&C45_1, &&C45_2, &&C45_3 };
      unsigned u45 = 3; uint64_t s45 = (uint64_t)((int64_t)(uint64_t)(int8_t)g[4] >> (div_u(v0, b) & 63));
      goto *T45[s45 % 4];
      C45_0:
        s45 = s45 * 13132606526965947811ull + 0 + v3;
        if (--u45 == 0) goto E45;
        goto *T45[(s45 >> 32) % 4];
      C45_1:
        s45 = s45 * 10775693427301534935ull + 1 + v2;
        if (--u45 == 0) goto E45;
        goto *T45[(s45 >> 28) % 4];
      C45_2:
        s45 = s45 * 10874702118744490701ull + 2 + v1;
        if (--u45 == 0) goto E45;
        goto *T45[(s45 >> 37) % 4];
      C45_3:
        s45 = s45 * 1292152734706543995ull + 3 + v3;
        if (--u45 == 0) goto E45;
        goto *T45[(s45 >> 32) % 4];
      E45: ; }
      if (((v1 + v0) ^ (uint64_t)(int8_t)v2) == g[1]) continue;
      v3 += i43;
    }
    s42 = s42 * 220544006721595619ull + 0 + v1;
    if (--u42 == 0) goto E42;
    goto *T42[(s42 >> 7) % 3];
  C42_1:
    s42 = s42 * 3293922872699761095ull + 1 + v1;
    if (--u42 == 0) goto E42;
    goto *T42[(s42 >> 34) % 3];
  C42_2:
    s42 = s42 * 2183254391772996133ull + 2 + v3;
    if (--u42 == 0) goto E42;
    goto *T42[(s42 >> 4) % 3];
  E42: ; }
  if (d) return f1(((uint64_t)(uint16_t)(loc[2] * 3 + v1) >> (div_u(a, v2) & 63)), (uint64_t)((v3 ? v0 : loc[0]) < (uint64_t)((int64_t)v1 >> (v2 & 63))), d - 1);
  return h ^ v0 ^ v1 ^ v2 ^ v3 ^ loc[3];
}
int main(void) {
  uint64_t h = 0;
  fuel = 1957; { uint64_t x = f0(34ull, 2943209123ull, 3); h = mix(h, x); printf("4 %016llx\n", (unsigned long long)x); }
  fuel = 326; { uint64_t x = f2(1ull, 10ull, 4); h = mix(h, x); printf("5 %016llx\n", (unsigned long long)x); }
  for (int i = 0; i < 8; i++) h = mix(h, g[i]);
  printf("g %016llx\n", (unsigned long long)h);
  return (int)(h & 63);
}
