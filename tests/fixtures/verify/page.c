#include "toy.h"
#include <stdlib.h>
#include <string.h>

struct page *page_clone(const struct page *from)
{
	struct page *p = malloc(sizeof(*p));
	if (p == NULL)
		return NULL;
	*p = *from;
	return p;
}

unsigned char *pixels_new(unsigned int size) { return malloc(size ? size : 1); }
unsigned char *pages_reserve(size_t size) { return malloc(size); }

int page_read(unsigned char *to, int size, const unsigned char *data, size_t left)
{
	int n = left < (size_t)size ? (int)left : size;
	memcpy(to, data, n);
	return n;
}

int note_set(struct page *p, int note) { p->note = note; return note; }

static int copy_unchecked(const struct page *from)
{
	struct page *copy = page_clone(from);
	copy->width += 1;	/* no check: page_clone may return NULL */
	int width = copy->width;
	free(copy);
	return width;
}

static int copy_checked(const struct page *from)
{
	struct page *copy = page_clone(from);
	if (copy == NULL)
		return -1;
	free(copy);
	return 0;
}

static int scale(unsigned long w, unsigned long h)
{
	unsigned char *pixels = pixels_new((unsigned short)(w * h));
	memset(pixels, 0, w * h < 70000 ? w * h : 70000);	/* the size was cut to 16 bits */
	int first = pixels[0];	/* used, or the compiler removes the buffer */
	free(pixels);
	return first;
}

static int legend(const unsigned char *data, size_t size)
{
	static const int colors[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	return size > 1 ? colors[data[1] & 15] : 0;	/* another mistake: 8 colors, 16 numbers */
}

static int header(const unsigned char *data, size_t size)
{
	unsigned char head[8] = {0};
	page_read(head, 8, data, size);	/* a short read goes unnoticed */
	return head[0] + legend(data, size);
}

static int reserve(size_t size)
{
	unsigned char *all = pages_reserve(size);
	all[0] = 1;	/* no check: large sizes fail */
	free(all);
	return 0;
}

int page_run(const unsigned char *data, size_t size)
{
	struct page p = {3, 0};
	if (size < 5)
		return 0;
	switch (data[0]) {
	case 'C': return copy_unchecked(&p);
	case 'K': return copy_checked(&p);
	case 'S': return scale(data[1] << 8 | data[2], data[3] << 8 | data[4]);
	case 'H': return header(data + 1, size - 1);
	case 'R': return reserve(((size_t)data[1] << 24 | data[2] << 16 | data[3] << 8 | data[4]) << 7);
	case 'N': return note_set(&p, data[1]);
	}
	return 0;
}
