#include <stdlib.h>

/* Negative control: allocated, used, released once, never touched again.
   The allocation size is uncontrolled (MS-ALLOC-008 reports it at low), so
   the default-confidence run this suite checks finds nothing; a run asked
   for low confidence finds that one rule here, on this file only. */
char release_once(int size) {
    char *buf = (char *)malloc((size_t)size);
    if (!buf) {
        return '\0';
    }
    buf[0] = 'a';
    char first = buf[0];
    free(buf);
    return first;
}
