// Keep the call shapes even when LLVM changes its outlining decisions.
// Input: Z from the caller. Output: C from the comparison inside the leaf.
// Call the leaf both directly and via a nested call ending in a tail jump.
#include <stdio.h>

__attribute__((naked, noinline)) static int outlined(int n) {
    __asm__(
        "mov x15, x30\n"
        "mov x8, #3\n"
        "mov x17, #5\n"
        "cmp w0, #1\n"
        "bl 1f\n"
        "adc w0, w9, wzr\n"  // Z + C
        "cmp w0, #2\n"
        "bl 2f\n"
        "adc w0, w9, w10\n"  // Z + (3+5) + C
        "ret x15\n"
        "2: mov x16, x30\n"
        "bl 3f\n"
        "mov x30, x16\n"
        "ret\n"
        "3: b 1f\n"
        "1: cset w9, eq\n"
        "add w10, w8, w17\n"
        "cmp w0, #1\n"
        "ret\n");
}

// An output written on just one path must preserve the input on the other.
__attribute__((naked, noinline)) static int partial(int n) {
    __asm__(
        "mov x15, x30\n"
        "mov w12, #42\n"
        "bl 1f\n"
        "mov w0, w12\n"
        "ret x15\n"
        "1: cbz w0, 2f\n"
        "mov w12, #7\n"
        "2: ret\n");
}

int main(void) {
    for (int i = 0; i < 3; i++) printf("%d\n", outlined(i));
    for (int i = 0; i < 2; i++) printf("%d\n", partial(i));
}
