// demo: a PIE that links libdemo.so and dlopen()s libplugin.so
#include <dlfcn.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

extern int demo_counter;
extern const char *demo_names[];
extern __thread char tls_buf[16];
int demo_apply(int (*f)(int, void *), int n, void *ctx);
int demo_op(int k, int x);
int demo_tls(void);
int demo_call_hook(int x);
void demo_sort(int *v, int n);
void demo_jump(jmp_buf *jb, int v);
const char *demo_errno(void);
double demo_parse(const char *s);

int demo_hook(int x) { return x * 3; }   // interposes libdemo's definition
static __thread int main_tls = 5;        // TLS in the executable: local exec

static int cb(int i, void *ctx) { return i * *(int *)ctx; }

int main(int argc, char **argv) {
  printf("argc=%d argv1=%s\n", argc, argc > 1 ? argv[1] : "-");
  printf("counter=%d names=%s,%s,%s\n", demo_counter, demo_names[0], demo_names[1], demo_names[2]);
  demo_counter += 2;
  int k = 3;
  printf("apply=%d op0=%d op1=%d tls=%d\n", demo_apply(cb, 10, &k), demo_op(0, 21), demo_op(1, 12), demo_tls());
  printf("hook=%d\n", demo_call_hook(7));
  int v[] = { 5, 1, 9, 3, 7 }; demo_sort(v, 5);
  printf("sorted=%d %d %d %d %d\n", v[0], v[1], v[2], v[3], v[4]);
  jmp_buf jb; volatile int rounds = 0;
  int r = setjmp(jb);
  if (r < 3) { rounds++; demo_jump(&jb, r + 1); }
  printf("longjmp rounds=%d r=%d\n", rounds, r);
  printf("errno: %s\n", demo_errno());
  printf("parse=%.3f\n", demo_parse("2.5e1"));
  main_tls += 1; strcat(tls_buf, "+main");
  printf("main_tls=%d tls_buf=%s\n", main_tls, tls_buf);
  void *h = dlopen("libplugin.so", RTLD_NOW);
  if (!h) { printf("dlopen failed: %s\n", dlerror()); return 1; }
  int (*pe)(int) = (int (*)(int))dlsym(h, "plugin_entry");
  printf("plugin_entry=%d %d\n", pe(4), pe(6));
  printf("dlsym missing: %s\n", dlsym(h, "no_such_symbol") ? "found?" : "null");
  printf("dlopen missing: %s\n", dlopen("libmissing.so", RTLD_NOW) ? "loaded?" : "null");
  printf("counter=%d tls=%d\n", demo_counter, demo_tls());
  return 3;
}
