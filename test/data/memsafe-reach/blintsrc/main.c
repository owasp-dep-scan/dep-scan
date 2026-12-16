extern int bad_overflow(void);
extern int bad_gets(void);
int handler(void) {
    return bad_overflow();
}
int unused_entry(void) {
    return bad_gets();
}
int main(void) { return handler(); }
