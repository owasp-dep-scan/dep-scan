#include <string.h>
__attribute__((noinline, visibility("hidden"))) int hidden_overflow(const char *in) {
    char buf[16];
    memcpy(buf, in, 64);
    return buf[0];
}
int exported_wrap(const char *in) { return hidden_overflow(in); }
