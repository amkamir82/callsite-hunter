/* Guards that are enough, guards that aren't, and sites that something else makes safe. The
 * invented rule: fill(buf, n) must not be called with n > 1000 (or with n == 0). */
#include <stddef.h>
typedef unsigned short u16;
typedef unsigned char byte;
struct box { u16 width; size_t length; int (*store)(char *, size_t); };
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#define FILL_FROM(unused, b, n) { if ((b)[0] != 0) fill(b, n); }
#define ROOM 500
#define HUGE_ROOM 5000
static const size_t room_limit = 800;

void fill(char *b, size_t n);
int get(size_t *n);
int get_old(size_t *n);
void use(size_t n);
u16 read_u16(const byte *p) { return (u16)(p[0] | p[1] << 8); }

void guard_same(char *b, size_t n) { if (n > 1000) return; fill(b, n); }
void guard_stricter(char *b, size_t n) { if (n > ROOM) return; fill(b, n); }
void guard_const(char *b, size_t n) { if (n > room_limit) return; fill(b, n); }
void guard_looser(char *b, size_t n) { if (n > HUGE_ROOM) return; fill(b, n); }
void guard_wrong_way(char *b, size_t n) { if (n < 10) return; fill(b, n); }
void guard_then_changed(char *b, size_t n) { if (n < 1) return; n--; fill(b, n); }
void guard_clamp(char *b, size_t n) { if (n > 1000) n = 1000; fill(b, n); }
void guard_clamp_half(char *b, size_t n, int c) { if (c) n = 1000; fill(b, n); }
void guard_copy(char *b, size_t n) { size_t m = n * 2; if (m > 1000) return; fill(b, n * 2); }
void guard_other_call(char *b, size_t n) { if (read_u16((byte *) b + n) == 0) return; fill(b, n); }
void min_macro(char *b, size_t n) { fill(b, MIN(n, ROOM)); }
void min_underflow(char *b, size_t n) { if (n < 1) return; n--; fill(b, MIN(n - 1, 9000)); }
void type_limit(char *b, const byte *p) { fill(b, p[0] + 3); }
void type_too_wide(char *b, const byte *p) { fill(b, read_u16(p)); }
void wraps(char *b, unsigned w, unsigned h) { fill(b, w * h); }
void macro_call(char *b, size_t n) { if (n > 1000) return; FILL_FROM(0, b, n) }

/* helpers */
int too_large(size_t n) { if (n > 1000) return 1; return 0; }
int too_large_loose(size_t n) { if (n == 7) return 1; return 0; }
void helper_enough(char *b, size_t n) { if (too_large(n)) return; fill(b, n); }
void helper_not_enough(char *b, size_t n) { if (too_large_loose(n)) return; fill(b, n); }

/* callees that check for themselves */
int store_limit(char *b, size_t n) { if (n > 4000) return -1; fill(b, n); return 0; }
int store_same(char *b, size_t n) { if (n > 1000) return -1; fill(b, n); return 0; }
int store_null(char *b, size_t n) { if (b == NULL || n == 0) return -1; fill(b, n); return 0; }
int store_by_pointer(struct box *x, char *b, size_t n) { return x->store(b, n); }
void setup(struct box *x) { x->store = store_limit; }
int call_limit_tested(char *b, size_t n) { if (store_limit(b, n) < 0) return -1; return 0; }
void call_limit_untested(char *b, size_t n) { store_limit(b, n); }
void call_same(char *b, size_t n) { store_same(b, n); }
int call_null(char *b, size_t n) { if (store_null(b, n) < 0) return -1; return 0; }
int call_pointer(struct box *x, char *b, size_t n) { if (store_by_pointer(x, b, n) < 0) return -1; return 0; }

/* outputs */
void out_result(void) { size_t n; if (get(&n) != 1) return; use(n + 1); }
void out_result_ignored(void) { size_t n; get(&n); use(n + 1); }
void out_guard(void) { size_t n; get(&n); if (n > 1000) return; use(n + 1); }
void out_guard_loose(void) { size_t n; get(&n); if (n > HUGE_ROOM) return; use(n + 1); }
