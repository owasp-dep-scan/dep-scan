#include <string.h>
__attribute__((noinline)) void consume(const char *p) {
    volatile char c = p[0];
    (void)c;
}
void Run(const char *in) {
    char buf[16];
    memcpy(buf, in, 256);
    consume(buf);
}
void query(const char *in) {
    char buf[16];
    memcpy(buf, in, 256);
    consume(buf);
}
void sub_add(const char *in) {
    char buf[16];
    memcpy(buf, in, 256);
    consume(buf);
}
