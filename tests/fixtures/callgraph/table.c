typedef int (*handler)(int);
struct entry { const char *name; handler fn; };
int only_declared(int);
int in_table(int x) { return x; }
int returned(int x) { return x; }
int never_used(int x) { return x; }
static struct entry table[] = { { "a", in_table } };
handler user(void) { return returned; }
int small(void) { return 1; }
