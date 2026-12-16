void consume(const char *in) {
    volatile char c = in[0];
    (void)c;
}
