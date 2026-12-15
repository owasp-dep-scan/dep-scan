/* Copies into fixed stack buffers through libc calls.
 *
 * In a binary, each defect is visible at the call site: the destination is a
 * frame slot, and the size argument is either a constant larger than that
 * slot, a value derived from the source, or absent (an unbounded copy). The
 * good twins pass the same calls with sizes that fit. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* glibc and newer C libraries stop declaring gets() in C11 mode; the symbol is
 * still exported, which is how old code keeps calling it. */
extern char *gets(char *s);

__attribute__((noinline)) void consume(const char *p)
{
    volatile char c = p[0];
    (void)c;
}

void bad_memcpy_large_const(const char *in)
{
    char buf[16];
    memcpy(buf, in, 256); /* @expect cwe=121 kind=stack-buffer-overflow sink=memcpy needs=frame-layout */
    consume(buf);
}

void bad_memcpy_small_const(const char *in)
{
    char buf[16];
    memcpy(buf, in, 48); /* @expect cwe=121 kind=stack-buffer-overflow sink=memcpy needs=frame-layout inlined-copy */
    consume(buf);
}

void good_memcpy_exact(const char *in)
{
    char buf[16];
    memcpy(buf, in, sizeof(buf)); /* @nofinding */
    consume(buf);
}

void bad_strcpy_param(const char *in)
{
    char buf[24];
    strcpy(buf, in); /* @expect cwe=120 kind=unbounded-copy sink=strcpy */
    consume(buf);
}

void good_strcpy_literal(void)
{
    char buf[24];
    strcpy(buf, "fits in the buffer"); /* @nofinding */
    consume(buf);
}

void bad_strcat_param(const char *in)
{
    char buf[32] = "prefix:";
    strcat(buf, in); /* @expect cwe=120 kind=unbounded-copy sink=strcat */
    consume(buf);
}

void bad_sprintf_param(const char *name, int id)
{
    char buf[16];
    sprintf(buf, "%s-%d", name, id); /* @expect cwe=120 kind=unbounded-format sink=sprintf */
    consume(buf);
}

void good_snprintf_sizeof(const char *name, int id)
{
    char buf[16];
    snprintf(buf, sizeof(buf), "%s-%d", name, id); /* @nofinding */
    consume(buf);
}

void bad_snprintf_size_too_big(const char *name)
{
    char buf[16];
    snprintf(buf, 64, "%s", name); /* @expect cwe=121 kind=size-exceeds-buffer sink=snprintf needs=frame-layout */
    consume(buf);
}

void bad_read_count_too_big(int fd)
{
    char buf[64];
    ssize_t got = read(fd, buf, 128); /* @expect cwe=121 kind=size-exceeds-buffer sink=read needs=frame-layout */
    if (got > 0)
        consume(buf);
}

void good_read_sizeof(int fd)
{
    char buf[64];
    ssize_t got = read(fd, buf, sizeof(buf)); /* @nofinding */
    if (got > 0)
        consume(buf);
}

void bad_fgets_size_too_big(FILE *fp)
{
    char line[32];
    if (fgets(line, 64, fp) != NULL) /* @expect cwe=121 kind=size-exceeds-buffer sink=fgets needs=frame-layout */
        consume(line);
}

void good_fgets_sizeof(FILE *fp)
{
    char line[32];
    if (fgets(line, sizeof(line), fp) != NULL) /* @nofinding */
        consume(line);
}

void bad_strncpy_source_length(const char *in)
{
    char buf[32];
    strncpy(buf, in, strlen(in)); /* @expect cwe=805 kind=size-from-source sink=strncpy needs=dataflow */
    buf[sizeof(buf) - 1] = 0;
    consume(buf);
}

void good_strncpy_dest_size(const char *in)
{
    char buf[32];
    strncpy(buf, in, sizeof(buf) - 1); /* @nofinding */
    buf[sizeof(buf) - 1] = 0;
    consume(buf);
}

void bad_strncat_whole_size(const char *in)
{
    char buf[32] = "id=";
    strncat(buf, in, sizeof(buf)); /* @expect cwe=787 kind=strncat-size sink=strncat needs=frame-layout */
    consume(buf);
}

void good_strncat_remaining(const char *in)
{
    char buf[32] = "id=";
    strncat(buf, in, sizeof(buf) - strlen(buf) - 1); /* @nofinding */
    consume(buf);
}

void bad_scanf_unbounded(void)
{
    char word[32];
    if (scanf("%s", word) == 1) /* @expect cwe=120 kind=unbounded-scan sink=scanf */
        consume(word);
}

void good_scanf_width(void)
{
    char word[32];
    if (scanf("%31s", word) == 1) /* @nofinding */
        consume(word);
}

void bad_gets(void)
{
    char line[80];
    if (gets(line) != NULL) /* @expect cwe=242 kind=dangerous-function sink=gets */
        consume(line);
}
