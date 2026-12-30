// With -Os and -fno-builtin, Zig 0.16's musl strnlen calls an outlined
// helper ending in cmp; ret, then uses EQ in csel. A missing Z returned 0.
#include <stdio.h>
#include <string.h>

char b[64];
volatile int L = 8;

int main(void) {
    for (int len = 0; len <= 20; len++) {
        for (int max = 0; max <= 20; max += 4) {
            memset(b, 0, sizeof b);
            memset(b, 'x', len);
            int r = strnlen(b, max + (L - 8));
            int want = len < max ? len : max;
            if (r != want) printf("strnlen len %d max %d: got %d want %d\n", len, max, r, want);
        }
    }
    puts("done");
}
