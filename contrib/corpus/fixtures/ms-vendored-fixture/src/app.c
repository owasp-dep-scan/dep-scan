#include <stdlib.h>

/* Labelled: MS-ALLOC-002 use after free in the application's own code, at
   high confidence. The finding carries no component: the application owns
   this file, and no vendored path covers it. */
char probe_after_release(int size) {
    char *buf = (char *)malloc((size_t)size);
    if (!buf) {
        return '\0';
    }
    buf[0] = 'a';
    free(buf);
    return buf[0];
}
