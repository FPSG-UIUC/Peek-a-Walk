GCC=clang
FLAGS=-O2 -g -Wno-error=int-conversion -Wno-error=incompatible-function-pointer-types
HEADERS=-I../util/util.h -I../bunnyhop/bunnyhop.h

.PHONY: all clean

SRCS = $(wildcard *.c)
PROGS = $(patsubst %.c,%,$(SRCS))

all: $(PROGS)

%: %.c
	$(GCC) $(FLAGS) $(HEADERS) ../util/util.c ../bunnyhop/bunnyhop.c -o $@.out $^

clean: 
	rm -f *.out
	rm -f *.o
	rm -f *.expanded.c
