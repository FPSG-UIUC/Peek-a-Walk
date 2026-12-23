GCC=clang
FLAGS=-O2 -g -Wno-error=int-conversion -Wno-error=incompatible-function-pointer-types

all: cache_measurements evict_lib

.PHONY: evict_lib
evict_lib:
	$(MAKE) -C evict_lib

cache_measurements: cache_measurements.c 
	$(GCC) $(FLAGS) cache_measurements.c  -o cache_measurements.out

clean: 
	rm -f *.out
	rm -f *.o
	rm -f *.expanded.c
	$(MAKE) -C evict_lib clean