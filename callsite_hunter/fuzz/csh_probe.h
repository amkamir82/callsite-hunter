/* callsite-hunter probe runtime, included into files that have a probe.
 *
 * CSH_MODE (environment) picks what a probe does:
 *   unset   nothing visible: the fuzzer sees the hit as a new branch and keeps the input
 *   log     print "CSH reach <finding>" / "CSH hit <finding>.<condition>" on stderr, once each
 *   abort   like log, then abort() on a hit, so the fuzzer files the input as a crash
 *
 * CSH_FAULT=<finding> makes that finding's call report failure the first time it runs. Only
 * calls instrumented with a failure value ask (verify --inject-failure).
 */
#ifndef CSH_PROBE_H
#define CSH_PROBE_H

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CSH_MAX_PROBES 4096
#define CSH_MAX_CONDITIONS 16

static int csh_mode_ = -1;
static unsigned char csh_said_[CSH_MAX_PROBES][CSH_MAX_CONDITIONS + 1];

static int csh_mode(void)
{
	if (csh_mode_ < 0) {
		const char *m = getenv("CSH_MODE");
		csh_mode_ = !m ? 0 : !strcmp(m, "abort") ? 2 : !strcmp(m, "log") ? 1 : 0;
	}
	return csh_mode_;
}

/* 1 the first time this process asks about this message */
static int csh_first(int id, int what)
{
	if (id < 0 || id >= CSH_MAX_PROBES || what > CSH_MAX_CONDITIONS || csh_said_[id][what])
		return 0;
	csh_said_[id][what] = 1;
	return 1;
}

static __attribute__((unused)) void csh_reach(int id)
{
	if (csh_mode() && csh_first(id, 0))
		fprintf(stderr, "CSH reach %d\n", id);
}

static __attribute__((unused, noinline)) void csh_hit(int id, int condition)
{
	int mode = csh_mode();
	if (mode && csh_first(id, condition + 1))
		fprintf(stderr, "CSH hit %d.%d\n", id, condition);
	if (mode == 2)
		abort();
}

/* Should this call report failure instead of running? Once per process, for one finding. The
 * flag is weak, so a header compiled into several files still shares one. */
__attribute__((weak)) int csh_fault_done_;

static __attribute__((unused, noinline)) int csh_fault(int id)
{
	const char *wanted = getenv("CSH_FAULT");
	if (csh_fault_done_ || !wanted || atoi(wanted) != id)
		return 0;
	csh_fault_done_ = 1;
	fprintf(stderr, "CSH fault %d\n", id);
	return 1;
}

/* Does converting the integer v to type T change it? (8 is a floating type: not compared) */
#define csh_cut(T, v) (__builtin_classify_type(v) != 8 && __builtin_classify_type((T)0) != 8 \
		       && (__typeof__(v))(T)(v) != (v))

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
