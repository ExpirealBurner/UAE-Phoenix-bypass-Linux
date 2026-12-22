CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -fPIC
LDFLAGS ?= -shared -ldl -lpthread

all: drover.so

drover.so: src/drover.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	rm -f drover.so

.PHONY: all clean
