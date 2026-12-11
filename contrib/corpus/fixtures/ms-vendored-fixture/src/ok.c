#include <string.h>

/* Negative control: the same copy, bounded. No finding may fire here;
   any finding on a negative control fails the suite. */
void copy_checked(const char *body, size_t len) {
    char fixed[8];
    if (body && len > 0 && len <= sizeof(fixed)) {
        memcpy(fixed, body, len);
    }
}
