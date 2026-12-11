#include <stdlib.h>

/* Labelled: MS-ALLOC-001 double free, one finding at each of the two
   releases, at high confidence. */
void release_twice(int size) {
    char *buf = (char *)malloc((size_t)size);
    if (!buf) {
        return;
    }
    free(buf);
    free(buf);
}
