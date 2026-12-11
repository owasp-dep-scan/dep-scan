#include <cstring>

/* Negative control: the same copy, bounded by the destination. No finding
   may fire here; any finding on a negative control fails the suite. */
void bounded_copy(const char *in, std::size_t len) {
    char fixed[8];
    if (in && len > 0 && len <= sizeof(fixed)) {
        memcpy(fixed, in, len);
    }
}
