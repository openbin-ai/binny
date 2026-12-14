#include <stdio.h>
#include <string.h>
void check(char *s) { char buf[16]; strcpy(buf, s); printf("got %s\n", buf); }
int main(void) { char in[512]; if (!fgets(in, sizeof in, stdin)) return 1; in[strcspn(in, "\n")] = 0; check(in); return 0; }
