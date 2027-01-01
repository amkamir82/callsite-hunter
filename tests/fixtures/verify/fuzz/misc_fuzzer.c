#include "toy.h"

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
	misc_run(data, size);
	return 0;
}
