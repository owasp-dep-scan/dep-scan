extern int ov_live(const char *in);
extern int ov_dead(const char *in);
int api_parse(const char *in) {
    return ov_live(in);
}
