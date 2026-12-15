/* Soundness traps for the detectors: look-alikes that must stay silent
 * and near-identical defects that must fire.
 *
 * A realloc overwrite is a leak only when the overwritten variable is
 * the sole reference to the old block. A frame address that escaped
 * and was then replaced by a heap pointer on every path is not freed
 * storage. A NULL guard on a copy of the allocation result guards
 * the result; a guard on some other value does not. A copy into a
 * struct member is bounded by the enclosing object, and a copy
 * length past a single-source extent uses the saved-register bound. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) void consume_trap(const char *p)
{
    volatile char c = p[0];
    (void)c;
}

char *bad_realloc_sole_reference(char *buf, size_t n)
{
    buf = realloc(buf, n); /* @expect cwe=401 kind=realloc-leak sink=realloc */
    if (buf == NULL)
        return NULL;
    return buf;
}

char *good_realloc_second_reference(char *buf, size_t n)
{
    char *alias = buf;
    buf = realloc(buf, n); /* @nofinding a second reference keeps the old block reachable */
    if (buf == NULL)
        return alias;
    return buf;
}

void good_free_replaced_by_heap(int flag)
{
    char buf[16];
    char *p = buf;
    consume_trap(buf);
    if (flag)
        p = malloc(16);
    else
        p = malloc(32);
    free(p); /* @nofinding every path replaces the frame address with a heap pointer */
}

void good_null_guard_on_copy(size_t n)
{
    char *p = malloc(n + 16);
    char *q = p;
    if (q == NULL) /* @nofinding the guard compares a copy of the result itself */
        return;
    p[0] = 0;
    free(p);
}

void bad_null_guard_on_other_value(size_t n)
{
    char *p = malloc(n + 16);
    if (n == 0)
        return;
    p[0] = 0; /* @expect cwe=690 kind=unchecked-alloc sink=store */
    free(p);
}

struct trap_item {
    int id;
    char name[28];
};

void good_struct_member_copy(const char *in)
{
    struct trap_item item;
    memcpy(item.name, in, 28); /* @nofinding the member copy fits the enclosing object */
    consume_trap(item.name);
}

void bad_struct_member_copy(const char *in)
{
    struct trap_item item;
    memcpy(item.name, in, 40); /* @expect cwe=121 kind=stack-buffer-overflow sink=memcpy */
    consume_trap(item.name);
}

void bad_single_source_bound(const char *in)
{
    char buf[16];
    memcpy(buf, in, 24); /* @expect cwe=121 kind=stack-buffer-overflow sink=memcpy extent from one source only at -O0: the saved-register bound covers it there */
    consume_trap(buf);
}

/* A pointer compare against the object's own inline buffer frees only
 * a pointer that has left it; the interior address never reaches the
 * free on a real path. */
struct trap_inline {
    char *p;
    char buf[16];
};

void good_inline_buffer_free(const char *src)
{
    struct trap_inline *s = malloc(sizeof *s);
    if (s == NULL)
        return;
    s->p = s->buf;
    memcpy(s->p, src, 8);
    if (s->p != s->buf)
        free(s->p); /* @nofinding the compare frees only a pointer that left the inline buffer */
    free(s);
}

/* One allocation site that runs twice names two blocks; each is freed
 * once. */
void good_loop_site_frees(void)
{
    char *blocks[2];
    for (int i = 0; i < 2; i++) {
        blocks[i] = malloc(8);
        if (blocks[i] == NULL)
            return;
    }
    consume_trap(blocks[0]);
    consume_trap(blocks[1]);
    free(blocks[0]);
    free(blocks[1]); /* @nofinding two blocks from one allocation site, each freed once */
}

/* A callee handed the pointer's address may replace it, so the second
 * free releases whatever the callee stored. */
__attribute__((noinline)) void refill_trap(char **slot)
{
    *slot = malloc(8);
}

void good_free_refilled_through_address(void)
{
    char *p = malloc(8);
    free(p);
    refill_trap(&p);
    free(p); /* @nofinding the callee replaced the pointer through its address */
}

#if defined(__ELF__) || defined(__APPLE__)
/* The C++ runtime's operators by their mangled names, so a C fixture
 * can pair them with malloc and free. */
void *_Znam(size_t size);
void _ZdaPv(void *block);
void _ZdlPv(void *block);

/* Each branch frees with the family that branch allocated from. */
void good_family_per_branch(int flag)
{
    char *p;
    if (flag)
        p = _Znam(10);
    else
        p = malloc(10);
    if (p == NULL)
        return;
    consume_trap(p);
    if (flag)
        _ZdaPv(p); /* @nofinding the branch that allocated with new[] releases with delete[] */
    else
        free(p); /* @nofinding the branch that allocated with malloc releases with free */
}

/* The allocation reaches the release on every path, past a join. */
void bad_family_after_join(int flag)
{
    char *p = _Znam(8);
    if (flag)
        consume_trap(p);
    _ZdlPv(p); /* @expect cwe=762 kind=mismatched-dealloc sink=operator-delete */
}

/* A FORTIFY call whose object size is unknown ((size_t)-1) bounds
 * nothing; -O0 keeps the call. */
void *__memcpy_chk(void *dst, const void *src, size_t len, size_t dst_len);

void good_chk_unknown_object_size(char *dst, const char *src)
{
    __memcpy_chk(dst, src, 10, (size_t)-1); /* @nofinding an unknown object size bounds nothing */
}
#endif
