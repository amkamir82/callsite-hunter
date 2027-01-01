#include "toy.h"

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
	bare_run(data, size);
	return 0;
}
