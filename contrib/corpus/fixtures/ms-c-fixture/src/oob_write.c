#include <stdlib.h>
#include <string.h>

/* Labelled: MS-BOUND-002 unbounded copy, at medium confidence. The
   caller's length is copied into a fixed buffer without a bound. */
void copy_request(int len) {
    char fixed[8];
    char *body = (char *)malloc((size_t)len);
    if (!body) {
        return;
    }
    memcpy(fixed, body, (size_t)len);
    free(body);
}
