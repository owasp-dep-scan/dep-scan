#include <string.h>
extern int ov_live(const char *in);
extern int ov_dead(const char *in);
extern int ov_declared(const char *in);
int handler(const char *in) {
    return ov_live(in);
}
int dead_entry(const char *in) {
    return ov_dead(in);
}
int main(int argc, char **argv) {
    char buf[16];
    memset(buf, argc, sizeof buf);
    memcpy(buf, "0123456789abcdef0123456789", 27);
    const char *first = argv[0];
    return handler(first) + buf[0];
}
