OBJS = page.o index.o
libtoy.a: $(OBJS)
	ar rcs $@ $(OBJS)
%.o: %.c toy.h
	$(CC) $(CFLAGS) -c -o $@ $<
