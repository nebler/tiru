// Reduced by `tiru-fuzz cfg` (seed 0x01f6b0103fe7fba1, -O1). For the switch in f3 clang computes the case address
// (adr + ldrh + add), spills it to the stack and reloads it before the br: 'str x11, [sp, #8]; ... ldp x8, x26, [sp];
// br x26', or reloads it in another block much later. tiru lost the value through memory and treated the br as an
// indirect tail call to a case label (trap: null function). The table recogniser now follows stack slots.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <setjmp.h>
#include <stdarg.h>
#include <math.h>
static uint64_t g[8] = { 1, 2, 3, 0xdeadbeef, 0x8000000000000000ull, 5, 0xffffffffffffffffull, 7 };
static unsigned long fuel;
static jmp_buf jbs[8];
static volatile int jdepth, jval;
struct S { uint64_t p, q, r; };
static uint64_t mix(uint64_t h, uint64_t v) { h ^= v + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2); return h * 0xff51afd7ed558ccdull; }
static uint64_t div_u(uint64_t x, uint64_t y) { return y ? x / y : x; }
static uint64_t mod_u(uint64_t x, uint64_t y) { return y ? x % y : y; }
static uint64_t div_s(uint64_t x, uint64_t y) { int64_t a = (int64_t)x, b = (int64_t)y; if (b == 0 || (a == INT64_MIN && b == -1)) return x; return (uint64_t)(a / b); }
static uint64_t rotl(uint64_t x, uint64_t s) { s &= 63; return s ? (x << s) | (x >> (64 - s)) : x; }
static uint64_t clz(uint64_t x) { return x ? (uint64_t)__builtin_clzll(x) : 64; }
static uint64_t d2u(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static uint64_t f2u(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static int64_t f2i(double d) { return (d > -9.0e18 && d < 9.0e18) ? (int64_t)d : 0; }
__attribute__((noinline)) static uint64_t vsum(int n, ...) { va_list ap; va_start(ap, n); uint64_t s = 0; for (int i = 0; i < n; i++) s = s * 31 + va_arg(ap, uint64_t); va_end(ap); return s; }
__attribute__((noinline)) static struct S mk(uint64_t x, uint64_t y) { struct S s = { x, y, x * 3 ^ y }; return s; }
__attribute__((noinline)) static uint64_t take(struct S s) { return s.p * 7 + s.q * 13 + s.r; }
uint64_t f0(uint64_t, uint64_t, unsigned);
static uint64_t f1(uint64_t, uint64_t, unsigned);
static uint64_t f2(uint64_t, uint64_t, unsigned);
static uint64_t f3(uint64_t, uint64_t, unsigned);
uint64_t f4(uint64_t, uint64_t, unsigned);
uint64_t f5(uint64_t, uint64_t, unsigned);
static uint64_t (*const fp[6])(uint64_t, uint64_t, unsigned) = { f0, f1, f2, f3, f4, f5 };
uint64_t f0(uint64_t a, uint64_t b, unsigned d) {
  uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };
  if (fuel == 0) return a ^ b ^ 0; fuel--;
  return h ^ (v0 + v1) ^ (v2 * v3) ^ loc[1] ^ loc[7];
}
static uint64_t f1(uint64_t a, uint64_t b, unsigned d) {
  uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };
  if (fuel == 0) return a ^ b ^ 1; fuel--;
  if (d) return f3((1ull | (7ull & loc[7])), 54310336762ull, d - 1);
  return h ^ v0 ^ v1 ^ v2 ^ v3 ^ loc[3];
}
static uint64_t f2(uint64_t a, uint64_t b, unsigned d) {
  uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };
  if (fuel == 0) return a ^ b ^ 2; fuel--;
  if (d) return f3((uint64_t)(int32_t)(uint64_t)(uint16_t)(g[3] * 3 + v2), mod_u(b, 0xffffffffffffffffull), d - 1);
  return h ^ v0 ^ v1 ^ v2 ^ v3 ^ loc[3];
}
static uint64_t f3(uint64_t a, uint64_t b, unsigned d) {
  uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };
  if (fuel == 0) return a ^ b ^ 3; fuel--;
  if (jdepth < 8) {
    int k = jdepth++;
    if (setjmp(jbs[k]) == 0) { g[0] ^= f0(((uint64_t)(477684775309911ull < loc[2]) >> ((6ull << (v2 & 63)) & 63)), ((uint64_t)(int32_t)5380376479439183ull * 2ull), d); jdepth = k; }
    else { jdepth = k; g[1] += (uint64_t)jval * 0x1234567ull; h ^= (uint64_t)jval; }
  }
  switch (((d ? fp[(g[7]) % 6]((11ull), g[7], d - 1) : 11ull)) % 12) {
  case 0:
    if (vsum(3, (uint64_t)__builtin_popcountll(a), 0x5555555555555555ull, a) < (0x123456789abcdefull >> (b & 63))) {
      v0 ^= d ? fp[5](loc[0], (uint64_t)(int32_t)(495175ull & a), d - 1) : 0;
    }
    break;
  case 1:
  case 2:
    break;
  case 3:
  case 4:
    { unsigned w84 = 5; while (w84--) {
      loc[(div_s(1ull, 0x8000000000000000ull)) & 7] = (g[5] & mk((uint64_t)(uint16_t)(100ull * 3 + 130594683ull), 0xffffffffffffffffull).r);
      if (7ull & 1) break;
    } }
    break;
  case 5:
    { unsigned w85 = 4; while (w85--) {
      { struct S s = mk(v2, div_u(rotl(g[2], loc[7]), a)); h = mix(h, take(s)); }
      if ((clz(loc[0]) - (uint64_t)__builtin_popcountll(a)) < g[0]) break;
    } }
  case 6:
    break;
  case 7:
    { struct S s = mk((div_u(v0, v2) * div_u(0x80000000ull, loc[2])), (v1 ? a : (loc[6] ^ g[2]))); h = mix(h, take(s)); }
    break;
  case 8:
    switch ((b) % 11) {
    case 0:
      { struct S s = mk(v2, ((uint64_t)((int64_t)g[1] >> (0x7fffffffffffffffull & 63)) ? (v1 >> (v2 & 63)) : div_u(b, a))); h = mix(h, take(s)); }
    case 1:
    case 2:
      break;
    case 3:
    case 4:
      break;
    case 5:
      break;
    case 6:
    case 7:
      break;
    case 8:
      break;
    case 9:
      break;
    default:
    }
    break;
  case 9:
    switch (((uint64_t)(int32_t)(uint64_t)(a < v1)) % 5) {
    case 0:
      break;
    case 1:
      break;
    case 2:
      break;
    case 3:
    case 4:
      { static void *const T98[] = { &&C98_0, &&C98_1, &&C98_2, &&C98_3 };
      unsigned u98 = 3; uint64_t s98 = 2ull;
      goto *T98[s98 % 4];
      C98_0:
        h = mix(h, a);
        s98 = s98 * 17130118735611924521ull + 0 + v1;
        if (--u98 == 0) goto E98;
        goto *T98[(s98 >> 37) % 4];
      C98_1:
        s98 = s98 * 12596553991945114179ull + 1 + v0;
        if (--u98 == 0) goto E98;
        goto *T98[(s98 >> 27) % 4];
      C98_2:
        s98 = s98 * 2925394718341302229ull + 2 + v0;
        if (--u98 == 0) goto E98;
        goto *T98[(s98 >> 23) % 4];
      C98_3:
        s98 = s98 * 5405408878757248127ull + 3 + v0;
        if (--u98 == 0) goto E98;
        goto *T98[(s98 >> 12) % 4];
      E98: ; }
      break;
    default:
    }
    if (jdepth > 0 && (clz(2147999291159ull) & 3) == 0) { jval = (int)(clz(2147999291159ull) & 15) + 1; longjmp(jbs[jdepth - 1], jval); }
  case 10:
    h = mix(h, (uint64_t)(uint16_t)((uint64_t)(uint16_t)(g[2] * 3 + loc[0]) * 3 + (g[3] >> (g[4] & 63))));
    break;
  case 11:
    { static void *const T102[] = { &&C102_0, &&C102_1, &&C102_2, &&C102_3 };
    unsigned u102 = 13; uint64_t s102 = (uint64_t)(uint16_t)(mod_u(a, 1ull) * 3 + div_s(g[3], a));
    goto *T102[s102 % 4];
    C102_0:
      { static void *const T103[] = { &&C103_0, &&C103_1 };
      unsigned u103 = 13; uint64_t s103 = ((v0 | g[3]) - (a << (g[5] & 63)));
      goto *T103[s103 % 2];
      C103_0:
        loc[((uint64_t)(v0 < a)) & 7] ^= v1;
        s103 = s103 * 13493482517147821751ull + 0 + v0;
        if (--u103 == 0) goto E103;
        goto *T103[(s103 >> 23) % 2];
      C103_1:
        s103 = s103 * 13033110123008622593ull + 1 + v3;
        if (--u103 == 0) goto E103;
        goto *T103[(s103 >> 3) % 2];
      E103: ; }
      s102 = s102 * 14701925226042741689ull + 0 + v1;
      if (--u102 == 0) goto E102;
      goto *T102[(s102 >> 9) % 4];
    C102_1:
      s102 = s102 * 7116991629549688859ull + 1 + v3;
      if (--u102 == 0) goto E102;
      goto *T102[(s102 >> 31) % 4];
    C102_2:
      s102 = s102 * 10837753488507648293ull + 2 + v3;
      if (--u102 == 0) goto E102;
      goto *T102[(s102 >> 38) % 4];
    C102_3:
      s102 = s102 * 3156641583633985577ull + 3 + v1;
      if (--u102 == 0) goto E102;
      goto *T102[(s102 >> 6) % 4];
    E102: ; }
    break;
  default:
    h = mix(h, div_u((uint64_t)(uint16_t)(g[3] * 3 + 107ull), (v2 - loc[7])));
  }
  { static void *const T104[] = { &&C104_0, &&C104_1, &&C104_2 };
  unsigned u104 = 19; uint64_t s104 = (uint64_t)(uint16_t)((54546375287675ull << (g[4] & 63)) * 3 + (v0 ? v2 : b));
  goto *T104[s104 % 3];
  C104_0:
    s104 = s104 * 9602531799157507119ull + 0 + v2;
    if (--u104 == 0) goto E104;
    goto *T104[(s104 >> 36) % 3];
  C104_1:
    s104 = s104 * 3658593127435970219ull + 1 + v1;
    if (--u104 == 0) goto E104;
    goto *T104[(s104 >> 4) % 3];
  C104_2:
    s104 = s104 * 14053234573845409769ull + 2 + v3;
    if (--u104 == 0) goto E104;
    goto *T104[(s104 >> 17) % 3];
  E104: ; }
  return h ^ (v0 + v1) ^ (v2 * v3) ^ loc[1] ^ loc[7];
}
uint64_t f4(uint64_t a, uint64_t b, unsigned d) {
  uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };
  if (fuel == 0) return a ^ b ^ 4; fuel--;
  if (d) return fp[h % 6]((v0 * div_s(v3, 0x5555555555555555ull)), v1, d - 1);
  return h + v0 + v1 + v2 + v3 + loc[5];
}
uint64_t f5(uint64_t a, uint64_t b, unsigned d) {
  uint64_t v0 = a, v1 = b, v2 = a ^ 0x9e3779b97f4a7c15ull, v3 = d, h = 0; uint64_t loc[8] = { a, b, 1, 2, 3, 4, 5, 6 };
  if (fuel == 0) return a ^ b ^ 5; fuel--;
  if (d) return f2((loc[6] << ((uint64_t)(uint32_t)b & 63)), (uint64_t)(uint32_t)mk(6658003670313340ull, a).r, d - 1);
  return h ^ v0 ^ v1 ^ v2 ^ v3 ^ loc[3];
}
int main(void) {
  uint64_t h = 0;
  fuel = 2590; { uint64_t x = f2(2230966248035347600ull, 104503962ull, 2); h = mix(h, x); printf("0 %016llx\n", (unsigned long long)x); }
  for (int i = 0; i < 8; i++) h = mix(h, g[i]);
  printf("g %016llx\n", (unsigned long long)h);
  return (int)(h & 63);
}
