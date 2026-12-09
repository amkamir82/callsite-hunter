/* Call sites for tests/test_match.py: each function is one case. */
#include <stdio.h>
#define ReadOK(f, b, n) (gdGetBuf(b, n, f) == n)
#define CHUNK 4096
#define gdMaxColors 256

int gdGetBuf(void *buf, int size, void *ctx);
int gdGetWord(int *result, void *ctx);
void *gdMalloc(unsigned long size);
void use(int v);
void parse(char *buf, int n);

int ret_ignored(void *ctx, char *buf) { gdGetBuf(buf, 10, ctx); return 0; }
int ret_checked(void *ctx, char *buf) { if (gdGetBuf(buf, 10, ctx) != 10) return -1; return 0; }
int ret_macro(void *ctx, char *buf) { if (!ReadOK(ctx, buf, 6)) return -1; return 0; }
int ret_other(void *ctx, char *buf) { if (gdGetBuf(buf, 10, ctx) <= 0) return -1; return 0; }
int ret_sizeof(void *ctx) { unsigned char h[18]; if (gdGetBuf(h, sizeof(h), ctx) < 18) return -1; return h[0]; }
int ret_later(void *ctx, char *buf)
{
	int n = gdGetBuf(buf, CHUNK, ctx);
	if (n < 0) return -1;
	use(1);
	if (n != CHUNK) return -1;
	return 0;
}
int ret_count(void *ctx, char *buf) { int n = gdGetBuf(buf, 64, ctx); parse(buf, n); return 0; }
int ret_returned(void *ctx, char *buf) { return gdGetBuf(buf, 10, ctx); }
int ret_unchecked(void *ctx, char *buf) { int n = gdGetBuf(buf, 64, ctx); n = n * 2; use(n); return 0; }
struct reader { int size; };
int ret_field(void *ctx, char *buf, struct reader *r) { r->size = gdGetBuf(buf, 64, ctx); return 0; }
int ret_nested(void *ctx, char *buf, int on) { int s = 0; if (on) { int got; got = gdGetBuf(buf, 10, ctx); if (got != 10) s = -1; } return s; }

int scan_ok(const char *s) { int a, b; if (sscanf(s, "%d %d", &a, &b) != 2) return -1; return a + b; }
int scan_short(const char *s) { int a, b, c; if (sscanf(s, "%d %d %d", &a, &b, &c) != 2) return -1; return a; }

int create(int sx) { if (sx <= 0 || sx > 10000) return -1; use(sx); return 0; }
int out_checked(void *ctx) { int n; if (!gdGetWord(&n, ctx)) return -1; if (n > gdMaxColors) return -1; use(n); return 0; }
int out_unchecked(void *ctx) { int n; if (!gdGetWord(&n, ctx)) return -1; use(n); return 0; }
int out_index(void *ctx, int *table) { int n; if (!gdGetWord(&n, ctx)) return -1; return table[n]; }
int out_copied(void *ctx, int *px) { int n; if (!gdGetWord(&n, ctx)) return -1; *px = n; return 0; }
int out_cast(void *ctx, int *t) { char c; if (!gdGetWord((int *)&c, ctx)) return -1; return t[c]; }
int out_param(int *sx, void *ctx) { if (!gdGetWord(sx, ctx)) return -1; return 0; }
int out_overwritten(void *ctx, int *t, int k)
{
	int n, i;
	for (i = 0; i < 4; i++) {
		if (k) { if (!gdGetWord(&n, ctx)) n = 0; }
		else { n = 1; n = n + t[0]; }
		t[i] = n;
	}
	return 0;
}
int out_loop(void *ctx, int *t) { int n, i; if (!gdGetWord(&n, ctx)) return -1; for (i = 0; i < n; i++) t[i] = 0; return 0; }
int out_to_checker(void *ctx) { int n; if (!gdGetWord(&n, ctx)) return -1; return create(n); }

void *alloc_guarded(int w, int h) { if (w <= 0 || h <= 0 || w > 1000 || h > 1000) return 0; return gdMalloc(w * 4 * h); }
void *alloc_unguarded(int w, int h) { return gdMalloc(w * 4 * h); }
void *alloc_one_factor(int n) { return gdMalloc(n * sizeof(int)); }
void *alloc_constant(void) { return gdMalloc(sizeof(long) * 5 * gdMaxColors); }
void *alloc_derived(int w, int h) { int size; if (w > 1000 || h > 1000) return 0; size = w * h; return gdMalloc(size * 4 * h); }
void fatal_error(const char *msg) __attribute__((noreturn));
#define BAIL(msg) fatal_error(msg)
void *alloc_bail(int w, int h) { if (w > 1000 || h > 1000) BAIL("too big"); return gdMalloc(w * 4 * h); }
void *alloc_if_before(int w, int h) { if (w > 1000) use(w); return gdMalloc(w * 4 * h); }
