#include "toy.h"
#include <stdlib.h>

static int lookup(int number) { return number * 2; }

int index_entry(int number)
{
	return lookup(number);
}

int index_open(const unsigned char *data, size_t size)
{
	static int times;
	if (size > 0 && data[0] == 'Z' && ++times == 3)	/* needs earlier inputs: no replay shows it */
		abort();
	if (size > (size_t)1 << 40)	/* never: the call graph promises more than the code does */
		return index_entry(data[0]);
	return 0;
}

int misc_run(const unsigned char *data, size_t size)
{
	return size > 1 && data[0] == 'I' ? index_entry(data[1]) : 0;
}

int bare_run(const unsigned char *data, size_t size)
{
	return size ? note_set(&(struct page){1, 0}, data[0]) : 0;
}
