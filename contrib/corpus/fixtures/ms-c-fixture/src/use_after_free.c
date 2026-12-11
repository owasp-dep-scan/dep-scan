#include <stdlib.h>

/* Labelled: MS-ALLOC-002 use after free, at high confidence. */
char probe_after_release(int size) {
    char *buf = (char *)malloc((size_t)size);
    if (!buf) {
        return '\0';
    }
    buf[0] = 'a';
    free(buf);
    return buf[0];
}
