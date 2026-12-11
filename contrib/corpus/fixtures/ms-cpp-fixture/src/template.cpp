#include <cstddef>
#include <cstring>

/* Labelled: the instances of one template share one unbounded copy. With
   the EDG front end (edg-fallback, when edga is installed) atom prints the
   finding once with an instances list naming each instance's template
   arguments, and dep-scan maps that to one finding with the
   atom:instances property, never grouping instances itself. With the CDT
   front end this file yields the finding without an instances list, and
   the same assertion except the property holds. */
template <typename T>
std::size_t overfill(char *out, const char *in) {
    char staged[8];
    std::memcpy(staged, in, 64);
    for (std::size_t i = 0; i < 8; ++i) {
        out[i] = staged[i];
    }
    return sizeof(staged);
}

void run_all(char *a, const char *b) {
    (void)overfill<int>(a, b);
}
