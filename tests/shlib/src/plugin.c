// dlopen()ed at run time by demo: its own TLS, constructor, and a call back into libdemo
#include <stdio.h>
extern int demo_counter;
int demo_op(int k, int x);
static __thread int plugin_tls = 100;
__attribute__((constructor)) static void plugin_init(void) { printf("plugin: constructor (demo_counter=%d)\n", demo_counter); }
int plugin_entry(int x) { plugin_tls += x; return demo_op(1, x) + plugin_tls; }
