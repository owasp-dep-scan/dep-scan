#include <string.h>
void handler(char*s){char b[8];strcpy(b,s);}
int main(int c,char**v){handler(v[0]);return 0;}
