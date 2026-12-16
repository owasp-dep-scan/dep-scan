#include <string.h>
void handler(const char *s) { char b[8]; strcpy(b, s); }
void dead_entry(const char *s) { char d[8]; strcpy(d, s); }
int main(int argc, char **argv) {
    const char *first = argv[0];
    handler(first);
    return argc;
}
