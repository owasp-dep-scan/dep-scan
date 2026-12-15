#include <string.h>
#include <stdlib.h>
extern int libx_parse(const char *in);
int handler(const char *input) {
    return libx_parse(input);
}
int main(void) { return handler("x"); }
