extern int handler(const char *in);
int main(int argc, char **argv) {
    const char *first = argv[0];
    return handler(first) + argc;
}
