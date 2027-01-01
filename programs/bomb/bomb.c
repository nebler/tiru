// A four-phase binary bomb for arm64 Linux. Every phase can be solved by reading its A64 disassembly.
// Spoilers: this file, and README.md next to it. web/bomb.html runs the translated binary.
//
//   zig cc -target aarch64-linux-musl -O2 -static -o bomb.elf bomb.c
//
// One line of standard input per phase. Exit status:
//   0        all four phases defused
//   10 + n   phase n went off
//   20 + n   standard input ended while phase n was waiting (the page replays solved lines, then stops here)
#include <arm_neon.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define NOINLINE __attribute__((noinline))
// keep a value in a register, so the next step stays a separate instruction
#define KEEP(x) __asm__("" : "+r"(x))

// ------------------------------------------------------------------ output: one write(2) per line
static char line_out[160];
static unsigned line_len;

static NOINLINE void put(const char *s) {
  while (*s && line_len < sizeof line_out) line_out[line_len++] = *s++;
}
static NOINLINE void put_hex(uint32_t v) {
  char b[11] = "0x";
  for (int i = 0; i < 8; i++) {
    uint32_t d = (v >> (28 - 4 * i)) & 15;
    b[2 + i] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
  }
  b[10] = 0;
  put(b);
}
static NOINLINE void flush(void) {
  if (write(1, line_out, line_len) < 0) _exit(70);
  line_len = 0;
}

/** `saw` is the value that failed the comparison. The caller's address says which check it was. */
static NOINLINE __attribute__((noreturn)) void explode_bomb(int phase, uint32_t saw) {
  char n[2] = {(char)('0' + phase), 0};
  put("BOOM! phase ");
  put(n);
  put(" saw ");
  put_hex(saw);
  put(", explode_bomb called from ");
  put_hex((uint32_t)(uintptr_t)__builtin_return_address(0));
  put("\n");
  flush();
  _exit(10 + phase);
}

// ------------------------------------------------------------------ input: lines of at most 63 bytes
static char in_buf[256];
static unsigned in_pos, in_len;

/** read one line, without its newline and padded with zeros; 0 at end of input */
static NOINLINE int read_line(char out[64]) {
  unsigned n = 0;
  memset(out, 0, 64);
  for (;;) {
    if (in_pos == in_len) {
      ssize_t r = read(0, in_buf, sizeof in_buf);
      if (r <= 0) return n > 0;
      in_pos = 0;
      in_len = (unsigned)r;
    }
    char c = in_buf[in_pos++];
    if (c == '\n') return 1;
    if (n < 63) out[n++] = c;
  }
}

/** up to 8 hexadecimal digits; anything else ends the number */
static NOINLINE uint32_t parse_hex(const char *s) {
  uint32_t v = 0;
  for (int i = 0; i < 8; i++) {
    uint32_t c = (unsigned char)s[i], d;
    if (c - '0' < 10) d = c - '0';
    else if ((c | 32) - 'a' < 6) d = (c | 32) - 'a' + 10;
    else break;
    v = v << 4 | d;
  }
  return v;
}

static NOINLINE uint32_t parse_dec(const char *s) {
  uint32_t v = 0;
  while ((unsigned char)(*s - '0') < 10) v = v * 10 + (uint32_t)(*s++ - '0');
  return v;
}

// ------------------------------------------------------------------ phase 1: ror, eor, ubfx, madd (every step can be undone)
NOINLINE void phase_1_bitfield(const char *line) {
  uint32_t x = parse_hex(line);
  x = x >> 12 | x << 20;
  KEEP(x);
  x ^= 0x00ff00ff;
  KEEP(x);
  uint32_t low = x & 0xfff, mid = x >> 12 & 0xfff, high = x >> 24;
  KEEP(low);
  KEEP(mid);
  KEEP(high);
  uint32_t mixed = (high * 4093 + mid) * 4093 + low;
  if (mixed != 0xddd2250b) explode_bomb(1, mixed);
}

// ------------------------------------------------------------------ phase 2: a 16-instruction machine in one switch
NOINLINE void phase_2_jumptable(const char *program) {
  uint32_t acc = 1;
  for (int i = 0; i < 6; i++) {
    switch (program[i]) {
      case 'a': acc = ~acc; break;
      case 'b': acc = __builtin_bswap32(acc); break;
      case 'c': acc <<= 2; break;
      case 'd': acc += 12; break;
      case 'e': acc *= acc; break;
      case 'f': acc -= 2; break;
      case 'g': acc ^= 0xff; break;
      case 'h': acc >>= 1; break;
      case 'i': acc += acc >> 4; break;
      case 'j': acc = __builtin_bitreverse32(acc); break;
      case 'k': acc = acc >> 8 | acc << 24; break;
      case 'l': acc &= 0xff; break;
      case 'm': acc *= 3; break;
      case 'n': acc |= 1; break;
      case 'o': acc += acc; break;
      case 'p': acc ^= acc >> 16; break;
      default: explode_bomb(2, (unsigned char)program[i]);
    }
  }
  if (acc != 1337) explode_bomb(2, acc);
}

// ------------------------------------------------------------------ phase 3: sixteen bytes at once
NOINLINE void phase_3_neon(const char *line) {
  static const uint8_t want[16] = {0x49, 0x99, 0xb9, 0xf1, 0xd3, 0xe9, 0xa9, 0xf9,
                                   0x49, 0xd3, 0xc1, 0x41, 0x41, 0x41, 0x41, 0xdb};
  uint8x16_t v = vld1q_u8((const uint8_t *)line);
  v = veorq_u8(v, vdupq_n_u8(0x5a));
  v = vorrq_u8(vshlq_n_u8(v, 3), vshrq_n_u8(v, 5));
  uint8x16_t same = vceqq_u8(v, vld1q_u8(want));
  uint32_t lanes = vaddvq_u8(vshrq_n_u8(same, 7));
  if (lanes != 16) explode_bomb(3, lanes);
}

// ------------------------------------------------------------------ phase 4: ask the kernel
NOINLINE void phase_4_syscall(const char *line) {
  char key[32] = {0};
  int fd = open("/etc/bomb.key", O_RDONLY);
  if (fd < 0) explode_bomb(4, (uint32_t)fd);
  if (read(fd, key, sizeof key - 1) <= 0) explode_bomb(4, 0);
  close(fd);
  uint32_t guess = parse_dec(line);
  if (guess != parse_dec(key) + (uint32_t)getpid()) explode_bomb(4, guess);
}

static void (*const phases[4])(const char *) = {phase_1_bitfield, phase_2_jumptable, phase_3_neon, phase_4_syscall};
static const char *const prompts[4] = {
  "[1/4] eight hex digits > ",
  "[2/4] six-letter program > ",
  "[3/4] sixteen characters > ",
  "[4/4] a number only this process knows > ",
};
static const char *const defused[4] = {"PHASE 1 DEFUSED\n", "PHASE 2 DEFUSED\n", "PHASE 3 DEFUSED\n", "PHASE 4 DEFUSED\n"};

int main(void) {
  char line[64];
  for (int i = 0; i < 4; i++) {
    put(prompts[i]);
    flush();
    if (!read_line(line)) return 21 + i;
    phases[i](line);
    put(defused[i]);
    flush();
  }
  put("ALL 4 PHASES DEFUSED!\n");
  flush();
  return 0;
}
