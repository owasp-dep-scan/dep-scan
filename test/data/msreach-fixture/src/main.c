#include <stdlib.h>
#include <string.h>

static void copy_name(char *out, const char *name)
{
	char buf[8];
	strcpy(buf, name);
	strcpy(out, buf);
}

/* The batch worker nothing calls in this tree. */
static void batch_worker(const char *payload)
{
	char *heap = malloc(4);
	if (!heap)
		return;
	strcpy(heap, payload);
	free(heap);
}

int main(int argc, char **argv)
{
	char out[16];
	if (argc < 2)
		return 1;
	const char *first = argv[1];
	copy_name(out, first);
	return 0;
}
