// a static PIE: no interpreter, self-relocating (musl rcrt1), same library code linked in
#include <setjmp.h>
#include <stdio.h>
int demo_apply(int (*f)(int, void *), int n, void *ctx);
int demo_op(int k, int x);
int demo_tls(void);
int demo_call_hook(int x);
void demo_sort(int *v, int n);
void demo_jump(jmp_buf *jb, int v);
const char *demo_errno(void);
double demo_parse(const char *s);
extern const char *demo_names[];
static int cb(int i, void *ctx) { return i + *(int *)ctx; }
int main(void) {
  int k = 2;
  printf("static-pie: apply=%d op=%d,%d tls=%d hook=%d names=%s\n", demo_apply(cb, 5, &k), demo_op(0, 4), demo_op(1, 4), demo_tls(), demo_call_hook(2), demo_names[2]);
  int v[] = { 2, 8, 4 }; demo_sort(v, 3);
  jmp_buf jb; volatile int n = 0; if (setjmp(jb) < 2) { n++; demo_jump(&jb, n); }
  printf("sorted=%d %d %d jumps=%d errno=%s parse=%.2f\n", v[0], v[1], v[2], n, demo_errno(), demo_parse("4"));
  return 0;
}
