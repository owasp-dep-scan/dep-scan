#include <stdlib.h>
#include <string.h>
#include <stdio.h>
char *gets(char *s);
__attribute__((noinline)) int bad_double_free(const char *name, int fail) {
    char *copy = malloc(64);
    if (copy == NULL) return -1;
    strncpy(copy, name, 63); copy[63] = 0;
    if (fail) { free(copy); }
    free(copy);
    return 0;
}
__attribute__((noinline)) int bad_overflow(void) {
    char buf[16];
    memset(buf, 0, sizeof buf);
    memcpy(buf, "0123456789abcdef0123456789", 27);
    return buf[0];
}
__attribute__((noinline)) int bad_gets(void) {
    char buf[16];
    return gets(buf) != NULL;
}
__attribute__((noinline)) int good_clean(int x) {
    char *p = malloc(32);
    if (!p) return -1;
    p[0] = (char)x; int r = p[0]; free(p); return r;
}
