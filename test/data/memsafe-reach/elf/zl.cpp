#include <cstring>
__attribute__((noinline)) void consume(const char *p) {
    volatile char c = p[0];
    (void)c;
}
namespace zlib {
void inflate_bad(const char *in) {
    char buf[16];
    memcpy(buf, in, 256);
    consume(buf);
}
}
