#include <string.h>

/* Labelled: MS-BOUND-002 unbounded copy, at medium confidence, inside the
   vendored copy of a library. The scan's BOM names vendor/sqlite-amalg as
   the vendored path of pkg:generic/sqlite-amalgamation@3.0.0, and the
   finding carries that component's purl, atom's own when the BOM reached
   atom and dep-scan's vendored-path attribution otherwise. */
void vendored_copy(const char *in, int len) {
    char fixed[8];
    memcpy(fixed, in, (size_t)len);
}
