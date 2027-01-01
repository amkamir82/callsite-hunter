/* Guards that are enough, guards that aren't, and sites that something else makes safe. The
 * invented rule: fill(buf, n) must not be called with n > 1000 (or with n == 0). */
#include <stddef.h>
typedef unsigned short u16;
typedef unsigned char byte;
struct box { u16 width; size_t length; int (*store)(char *, size_t); int (*other)(char *, size_t); };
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

/* a fix that computes a size in another way: `3 * n` -> `4 * n`, `n` -> `n + extra` */
void *reserve(size_t n);
void size_old(size_t w) { use_block(reserve(3 * w)); }
void size_new(size_t w) { use_block(reserve(4 * w)); }
void size_through_variable(size_t w) { size_t need = 3 * w; use_block(reserve(need)); }
void size_unrelated(size_t w) { use_block(reserve(w)); }
void size_plain(size_t rows) { use_block(reserve(rows)); }
void size_plain_extra(size_t rows, size_t extra) { use_block(reserve(rows)); use(extra); }

/* a fix that only widens a product */
void widen_wraps(char *b, int w, int h) { fill(b, w * h); }
void widen_small(char *b, const byte *p) { fill(b, p[0] * p[1]); }

/* a clamp at a limit only the fixed function knows */
void room_any_limit(char *b, size_t n, size_t left) { if (n > left) n = left; memcpy(b, b + 1, n); }
void room_no_limit(char *b, const char *s, size_t n) { memcpy(b, s, n); }
void room_made_for_it(const char *s, size_t n) { char *p = malloc(n + 1); memcpy(p, s, n); }
void room_after_start(const char *s, size_t k, size_t n) { char *p = malloc(k + n); memcpy(p + k, s, n); }
void room_start_forgotten(const char *s, size_t k, size_t n) { char *p = malloc(n); memcpy(p + k, s, n); }

/* values a reader returns; the fix limits one of them */
size_t read_count(const byte *p);
void count_as_size(const byte *p) { size_t n = read_count(p); use_block(malloc(n * 2)); }
void count_limited(const byte *p) { size_t n = read_count(p); if (n > ROOM) return; use_block(malloc(n)); }
void count_as_data(const byte *p, struct box *x) { size_t n = read_count(p); if (n == 7) x->length = 1; }

/* static functions: what all their callers pass */
static void small_only(char *b, size_t n) { fill(b, n); }
void small_caller_a(char *b) { small_only(b, 10); }
void small_caller_b(char *b, const byte *p) { small_only(b, p[0]); }
static void one_unknown(char *b, size_t n) { fill(b, n); }
void unknown_caller_a(char *b) { one_unknown(b, 10); }
void unknown_caller_b(char *b, size_t n) { one_unknown(b, n); }
static int in_table(char *b, size_t n) { fill(b, n); return 0; }
void table_caller(struct box *x, char *b) { x->other = in_table; in_table(b, 10); }
void shared_function(char *b, size_t n) { fill(b, n); }
void shared_caller(char *b) { shared_function(b, 10); }

/* tests of something computed from a value are no tests of the value */
int read_char(const byte *p);
int is_blank(int c);
void char_end_tested(const byte *p) { int c = read_char(p); if (c == -1) return; use(c); }
void char_other_tested(const byte *p) { int c = read_char(p); if (c == 9) use(1); use(c); }
void char_class_tested(const byte *p) { int c = read_char(p); if (is_blank(c)) return; use(c); }
void char_bit_tested(const byte *p) { int c = read_char(p); if ((c & 1) == 0) return; use(c); }
void count_in_table(const byte *p, int *table) { size_t n = read_count(p); use(*(table + n)); }

/* checks inside the callee that say nothing about the product the fix limits */
#define ANY_SIZE 0x7fffffffffffffff
int grid(char *b, size_t w, size_t h) { if (w > 4000 || h > 4000) return -1; fill(b, w * h); return 0; }
int roomy(char *b, size_t n) { if (n > ANY_SIZE) return -1; fill(b, n); return 0; }
int call_grid(char *b, size_t w, size_t h) { if (grid(b, w, h) < 0) return -1; return 0; }
int call_roomy(char *b, size_t n) { if (roomy(b, n) < 0) return -1; return 0; }

/* a check that comes too late */
struct box *make_box(void);
void open_box(struct box *x);
void box_checked(void) { struct box *x = make_box(); if (x == NULL) return; open_box(x); }
void box_checked_late(void) { struct box *x = make_box(); open_box(x); if (x == NULL) return; use(1); }
void box_next_round(int n) {
  struct box *x = NULL;
  while (n-- > 0) { if (x == NULL) { x = make_box(); x->length = 1; } }
}
