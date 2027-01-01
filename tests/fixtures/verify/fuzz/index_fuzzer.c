#include "toy.h"

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
	index_open(data, size);
	return 0;
}
