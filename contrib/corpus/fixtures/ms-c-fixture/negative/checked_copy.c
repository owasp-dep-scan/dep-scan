#include <string.h>

/* Negative control: the same copy, bounded by the destination. No finding
   may fire here; any finding on a negative control fails the suite. */
void copy_request_checked(const char *body, size_t len) {
    char fixed[8];
    if (body && len > 0 && len <= sizeof(fixed)) {
        memcpy(fixed, body, len);
    }
}
