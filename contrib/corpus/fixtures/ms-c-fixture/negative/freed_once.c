#include <stdlib.h>
#include <string.h>

/* Negative control: a buffer of a fixed size is allocated, filled within
   its bounds, read, released once and never touched again. No finding may
   fire here at any confidence. */
char release_once(void) {
    char *buf = (char *)malloc(16);
    if (!buf) {
        return '\0';
    }
    memset(buf, 'a', 16);
    char first = buf[0];
    free(buf);
    return first;
}
