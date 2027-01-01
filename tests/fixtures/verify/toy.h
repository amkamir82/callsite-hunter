/* An invented library with known mistakes, for tests/test_verify_docker.py. */
#include <stddef.h>

struct page { int width; int note; };

struct page *page_clone(const struct page *from);
unsigned char *pixels_new(unsigned int size);
unsigned char *pages_reserve(size_t size);
int page_read(unsigned char *to, int size, const unsigned char *data, size_t left);
int note_set(struct page *p, int note);
int page_run(const unsigned char *data, size_t size);

int index_entry(int number);
int index_open(const unsigned char *data, size_t size);
int misc_run(const unsigned char *data, size_t size);
int bare_run(const unsigned char *data, size_t size);
