/* callsite-hunter probe runtime, included into files that have a probe.
 *
 * CSH_MODE (environment) picks what a probe does:
 *   unset   nothing visible: the fuzzer sees the hit as a new branch and keeps the input
 *   log     print "CSH reach <id>" / "CSH hit <id>" on stderr, once per process
 *   abort   like log, then abort() on a hit, so the fuzzer files the input as a crash
 */
#ifndef CSH_PROBE_H
#define CSH_PROBE_H

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CSH_MAX_PROBES 4096

static int csh_mode_ = -1;
static unsigned char csh_said_[CSH_MAX_PROBES][2];

static int csh_mode(void)
{
	if (csh_mode_ < 0) {
		const char *m = getenv("CSH_MODE");
		csh_mode_ = !m ? 0 : !strcmp(m, "abort") ? 2 : !strcmp(m, "log") ? 1 : 0;
	}
	return csh_mode_;
}

static void csh_say(int id, int what)
{
	if (id >= 0 && id < CSH_MAX_PROBES && !csh_said_[id][what]) {
		csh_said_[id][what] = 1;
		fprintf(stderr, "CSH %s %d\n", what ? "hit" : "reach", id);
	}
}

static __attribute__((unused)) void csh_reach(int id)
{
	if (csh_mode())
		csh_say(id, 0);
}

static __attribute__((unused, noinline)) void csh_hit(int id)
{
	int mode = csh_mode();
	if (mode)
		csh_say(id, 1);
	if (mode == 2)
		abort();
}

/* Does the product of n factors (passed as long long) overflow an integer type of this
 * size and signedness, or is a factor negative? */
static __attribute__((unused)) int csh_mul_overflows(size_t size, int is_signed, int n, ...)
{
	va_list ap;
	unsigned __int128 product = 1, max;
	int bad = 0;

	va_start(ap, n);
	for (int i = 0; i < n; i++) {
		long long f = va_arg(ap, long long);
		if (f < 0 || __builtin_mul_overflow(product, (unsigned __int128)f, &product))
			bad = 1;
	}
	va_end(ap);
	if (size >= 16)
		max = is_signed ? ~(unsigned __int128)0 >> 1 : ~(unsigned __int128)0;
	else
		max = is_signed ? ((unsigned __int128)1 << (size * 8 - 1)) - 1
				: ((unsigned __int128)1 << (size * 8)) - 1;
	return bad || product > max;
}

#endif
