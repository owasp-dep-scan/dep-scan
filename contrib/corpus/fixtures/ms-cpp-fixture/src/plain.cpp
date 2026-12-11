#include <cstring>

/* Labelled: MS-BOUND-006 out-of-bounds write from an unbounded copy, at
   medium confidence. */
void plain_overflow(const char *in) {
    char fixed[8];
    memcpy(fixed, in, 64);
}
