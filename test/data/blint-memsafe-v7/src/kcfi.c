typedef int (*op_t)(int);
static int add_one(int x) { return x + 1; }
static int twice(int x) { return x * 2; }
op_t table[2] = {add_one, twice};
int run(int which, int value) { return table[which & 1](value); }
