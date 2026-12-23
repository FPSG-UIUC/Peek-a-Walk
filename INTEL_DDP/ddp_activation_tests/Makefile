CC=clang
FLAGS=-O2 -g
UTIL=util/util.c

# fine-grained tools
PROGS = DMP_chase_aop.out DMP_chase_linked_list_rand.out indirect.out
# coarse tools: AoP and indirect are built with -DSERIAL (see README);
# the linked-list chase is already serial
PROGS += DMP_chase_aop_coarse_serial.out indirect_coarse_serial.out \
         DMP_chase_linked_list_rand_coarse.out

.PHONY: all clean

all: $(PROGS)

%.out: %.c $(UTIL) util/util.h
	$(CC) $(FLAGS) $< $(UTIL) -o $@

%_serial.out: %.c $(UTIL) util/util.h
	$(CC) $(FLAGS) -DSERIAL $< $(UTIL) -o $@

clean:
	rm -f *.out
