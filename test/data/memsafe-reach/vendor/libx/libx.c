#include <string.h>
#include <stdlib.h>
int libx_parse(const char *in) {
    char buf[16];
    memcpy(buf, in, 64);
    return buf[0];
}
int libx_unused(const char *in) {
    char buf[16];
    memcpy(buf, in, 64);
    return buf[0];
}
