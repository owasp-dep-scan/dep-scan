#include <string.h>
__attribute__((noinline)) int ov_live(const char *in) {
    char buf[16];
    memset(buf, in[0], sizeof buf);
    memcpy(buf, "0123456789abcdef0123456789", 27);
    return buf[0];
}
__attribute__((noinline)) int ov_dead(const char *in) {
    char buf[16];
    memset(buf, in[0], sizeof buf);
    memcpy(buf, "0123456789abcdef0123456789", 27);
    return buf[0];
}
__attribute__((noinline)) int ov_declared(const char *in) {
    char buf[16];
    memset(buf, in[0], sizeof buf);
    memcpy(buf, "0123456789abcdef0123456789", 27);
    return buf[0];
}
