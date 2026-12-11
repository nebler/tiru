// Test library for tiru's shared-object support: exported data and functions, function pointers in relocated data,
// thread-local storage (TLS descriptors), constructors/destructors, callbacks into the executable, symbol
// interposition, longjmp across modules, and libc use through the PLT.
#include <errno.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int demo_counter = 40;                 // exported data (the executable takes a copy relocation or a GOT entry)
const char *demo_names[] = { "alpha", "beta", "gamma" };   // pointers in data: R_AARCH64_RELATIVE
static __thread int tls_calls = 7;     // TLS in a shared object: TLSDESC / general dynamic
__thread char tls_buf[16] = "tls-init";

static int twice(int x) { return 2 * x; }
static int square(int x) { return x * x; }
int (*demo_ops[])(int) = { twice, square };   // local function pointers in data

__attribute__((constructor)) static void demo_init(void) { printf("libdemo: constructor (counter=%d)\n", demo_counter); }
__attribute__((destructor)) static void demo_fini(void) { printf("libdemo: destructor (tls_calls=%d)\n", tls_calls); fflush(stdout); }

// interposable: the executable defines its own demo_hook, and calls from inside the library must reach that one
int demo_hook(int x) { return -x; }
int demo_call_hook(int x) { return demo_hook(x) + 1000; }

int demo_apply(int (*f)(int, void *), int n, void *ctx) {
  int s = 0;
  for (int i = 0; i < n; i++) s += f(i, ctx);
  tls_calls++;
  return s;
}
int demo_op(int k, int x) { tls_calls++; return demo_ops[k & 1](x); }
int demo_tls(void) { return tls_calls; }

static int cmp_desc(const void *a, const void *b) { return *(const int *)b - *(const int *)a; }
void demo_sort(int *v, int n) { qsort(v, n, sizeof *v, cmp_desc); }

void demo_jump(jmp_buf *jb, int v) { longjmp(*jb, v); }

const char *demo_errno(void) { errno = 0; FILE *f = fopen("/nonexistent/file", "r"); if (f) fclose(f); return strerror(errno); }

double demo_parse(const char *s) { return strtod(s, NULL) * 1.5; }
