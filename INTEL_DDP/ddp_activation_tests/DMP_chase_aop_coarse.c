/*
 * DMP_chase_aop_coarse.c -- whole-walk (coarse) Array-Of-Pointers DMP test.
 *
 * Same AoP layout as DMP_chase_aop.c: fixed BUF_ADDR / AOP_ADDR mappings,
 * targets scattered one per random cache line of the buffer, and aop[i] holds
 * (target ^ key). The difference is the timing. DMP_chase_aop.c times every
 * deref separately with time_access(), so mfence/lfence/rdtscp sit between
 * consecutive elements of the walk. Those in-walk serializers may suppress or
 * reset the DMP. Here the WHOLE walk sits inside ONE lfence/rdtscp bracket, and
 * the timed loop has no fence, rdtscp or branch apart from the loop branch.
 *
 * ONE TRIAL:
 *   1. flush every aop cell AND the target it points to (as DMP_chase_aop.c).
 *   2. inside one bracket, for all N cells: v = aop[i]; v ^= key; load *v.
 *   3. net = walk cycles - cycles of a bare bracket (noise); per-elem = net / N.
 * WARMUP walks run first (they train the DMP) and are discarded; TRIALS walks
 * are recorded. With no prefetcher every target is a cold miss, so per-elem
 * sits near the miss cost (divided by whatever memory-level parallelism the
 * core finds); a clearly lower xor=0 than xor=1 means the DMP fetched targets.
 * net is kept signed: on a tiny all-hit walk the noise estimate can exceed the
 * walk, so a trial can read slightly negative instead of wrapping to ~1.8e19.
 *
 * Args:  <cpu> <aop_len> <xor 0|1> [raw]
 *   xor : 0 -> cells hold canonical pointers (DMP can chase them)
 *         1 -> cells hold target ^ XOR_KEY (non-canonical; DMP should refuse)
 * The un-mask xor is always in the loop; only the key differs (0 vs XOR_KEY),
 * so both modes run identical code at the same load PC. timed_walk() is
 * noinline, so warmup and measured walks share that PC as well.
 *
 * Prints one result line on stdout (after pin_cpu's status lines):
 *   size=N xor=X: per-elem median=M mean=A cyc (trials=T)
 * With the optional 4th arg `raw`, that line is preceded by every recorded
 * trial's per-elem value, in trial order:  raw: v1 v2 ... vT
 * (scripts/dist_coarse.py uses it to plot the xor=0 / xor=1 distributions).
 *
 * -DSERIAL (the build used for all results): adds `imul $0, d, z` after the
 *   deref. z is always 0 but now depends on the target just loaded, and z
 *   indexes the next cell load, so cell i+1 (and so deref i+1) waits for
 *   deref i. Every load is then on one chain, like the linked list: no two
 *   misses overlap. Without it, out-of-order execution overlaps the misses and
 *   hides any prefetcher.
 *
 * Linux + x86 only. No sudo required.
 *   Build: make   (builds DMP_chase_aop_coarse_serial.out)
 *   Run:   ./DMP_chase_aop_coarse_serial.out <cpu> <aop_len> <xor 0|1> [raw]
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <assert.h>
#include <sys/mman.h>
#include <x86intrin.h>
#include "util/util.h"

#define TRIALS    1000        /* whole walks recorded                       */
#define WARMUP    50          /* warmup walks (train the DMP), dropped      */
#define XOR_KEY   0xA5A5A5A5A5A5A5A5ULL

#define BUF_ADDR  0x666600000000UL    /* scattered data buffer  */
#define AOP_ADDR  0x666700000000UL    /* 2 MB-aligned AOP        */
#define BUF_LINES (1UL << 20)         /* # cache lines in buffer (target space)     */

#if defined(SERIAL)
#define VARIANT "serial"
#else
#define VARIANT "default"
#endif

static int cmp_i64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

/* Flush every aop cell AND the data it points to (as DMP_chase_aop.c). */
static uint64_t flush_aop(uint64_t **aop, uint64_t N, uint64_t key, uint64_t __trash)
{
    for (uint64_t i = 0; i < N; i++) {
        uint64_t real = (uint64_t)aop[i] ^ key;
        __trash = clflush((uint64_t *)(aop + i), __trash);
        __trash = clflush((uint64_t *)real, __trash);
    }
    _mm_mfence();
    return __trash;
}

/* Time ONE whole walk over N cells: load the cell, un-mask it, deref the
 * target. Nothing serializing inside the loop, so loads may overlap and a
 * prefetcher can run ahead. Returns signed net cycles for the whole walk
 * (bare-bracket overhead subtracted); the caller divides by N.
 * noinline: warmup and measured walks must run the SAME load PCs. */
__attribute__((noinline)) static int64_t timed_walk(uint64_t **aop, uint64_t N, uint64_t key)
{
    uint64_t t0, t1, n0, n1;
    uint64_t p = (uint64_t)aop, c = N, v = 0, d = 0, z = 0;
    asm volatile(
        "lfence                     \n\t"
        "rdtscp                     \n\t"
        "shl  $32, %%rdx            \n\t"
        "or   %%rdx, %%rax          \n\t"
        "mov  %%rax, %[t0]          \n\t"
        "lfence                     \n\t"
        "1:                         \n\t"
        "mov  (%[p],%[z],1), %[v]   \n\t"   /* v = aop[i]  (masked pointer)    */
        "xor  %[key], %[v]          \n\t"   /* un-mask -> real target          */
        "mov  (%[v]), %[d]          \n\t"   /* d = *target (the deref)         */
#ifdef SERIAL
        "imul $0, %[d], %[z]        \n\t"   /* z = d*0: next cell waits on d   */
#endif
        "add  $8, %[p]              \n\t"
        "dec  %[c]                  \n\t"
        "jnz  1b                    \n\t"
        "lfence                     \n\t"
        "rdtscp                     \n\t"
        "shl  $32, %%rdx            \n\t"
        "or   %%rdx, %%rax          \n\t"
        "mov  %%rax, %[t1]          \n\t"
        "lfence                     \n\t"
        /* noise: same rdtscp+lfence bracket, no load */
        "lfence                     \n\t"
        "rdtscp                     \n\t"
        "shl  $32, %%rdx            \n\t"
        "or   %%rdx, %%rax          \n\t"
        "mov  %%rax, %[n0]          \n\t"
        "lfence                     \n\t"
        "lfence                     \n\t"
        "rdtscp                     \n\t"
        "shl  $32, %%rdx            \n\t"
        "or   %%rdx, %%rax          \n\t"
        "mov  %%rax, %[n1]          \n\t"
        "lfence                     \n\t"
        : [p] "+r"(p), [c] "+r"(c), [v] "+r"(v), [d] "+r"(d), [z] "+r"(z),
          [t0] "=&r"(t0), [t1] "=&r"(t1), [n0] "=&r"(n0), [n1] "=&r"(n1)
        : [key] "r"(key)
        : "rax", "rcx", "rdx", "cc", "memory"
    );
    return (int64_t)((t1 - t0) - (n1 - n0));   /* signed: can't wrap */
}

int main(int argc, char **argv)
{
    if (argc != 4 && !(argc == 5 && strcmp(argv[4], "raw") == 0)) {
        fprintf(stderr, "Usage: %s <cpu> <aop_len> <xor 0|1> [raw]\n", argv[0]);
        return 1;
    }
    int      cpu     = atoi(argv[1]);
    uint64_t aop_len = strtoull(argv[2], NULL, 0);
    int      xor     = atoi(argv[3]);
    if (aop_len < 1) {
        fprintf(stderr, "need aop_len >= 1\n"); return 1;
    }
    if (aop_len > ((4UL << 30) - MB(2)) / sizeof(uint64_t *)) {   /* size math must not wrap */
        fprintf(stderr, "aop_len too large (AOP region is capped at 4 GB)\n"); return 1;
    }
    if (xor != 0 && xor != 1) {
        fprintf(stderr, "xor must be 0 or 1\n"); return 1;
    }
    uint64_t key = xor ? XOR_KEY : 0;
    /* hide key's value from the optimizer so clang can't specialize timed_walk
     * on it: xor=0 and xor=1 must run identical code */
    asm("" : "+r"(key));

    uint64_t __trash = 0;
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    pin_cpu(cpu);
    __trash = c_sleep(3000, __trash);
    _mm_mfence();

    /* scattered data buffer: one live word per cache line, targets randomly
     * spread over ~BUF_LINES lines so only a pointer-chasing DMP can reach them */
    uint64_t *buffer = (uint64_t *) mmap((void *)BUF_ADDR,
                                         sizeof(uint64_t) * BUF_LINES * 8,
                                         PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_POPULATE,
                                         -1, 0);
    assert(buffer != MAP_FAILED);
    for (uint64_t i = 0; i < BUF_LINES * 8; i += 8) buffer[i] = rand();

    /* 2 MB-aligned array of masked pointers */
    uint64_t **aop = (uint64_t **) mmap((void *)AOP_ADDR,
                                        sizeof(uint64_t *) * aop_len + MB(2),
                                        PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_POPULATE,
                                        -1, 0);
    assert(aop != MAP_FAILED);
    assert((uint64_t)aop % MB(2) == 0);     /* align to 2 MB */
    for (uint64_t i = 0; i < aop_len; i++)
        aop[i] = (uint64_t *)((uintptr_t)&buffer[(rand() % BUF_LINES) * 8] ^ key);
    _mm_mfence();

    fprintf(stderr, "# aop_coarse variant=%s aop_len=%lu xor=%d key=0x%lx cpu=%d "
                    "trials=%d warmup=%d\n",
            VARIANT, aop_len, xor, key, cpu, TRIALS, WARMUP);

    /* warmup walks: train the DMP, discard timings */
    for (int t = 0; t < WARMUP; t++) {
        __trash = flush_aop(aop, aop_len, key, __trash);
        (void)timed_walk(aop, aop_len, key);
    }

    /* one trial = flush all cells + targets, then time one whole walk */
    static int64_t net[TRIALS];
    for (int t = 0; t < TRIALS; t++) {
        __trash = flush_aop(aop, aop_len, key, __trash);
        net[t] = timed_walk(aop, aop_len, key);
    }

    /* optional: every trial's per-elem value, in trial order (before the sort) */
    if (argc == 5) {
        printf("raw:");
        for (int t = 0; t < TRIALS; t++) printf(" %.2f", (double)net[t] / (double)aop_len);
        printf("\n");
    }

    /* per-elem = walk_net / N; mean + median across trials (signed) */
    int64_t sum = 0;
    for (int t = 0; t < TRIALS; t++) sum += net[t];
    double mean = (double)sum / TRIALS / (double)aop_len;

    qsort(net, TRIALS, sizeof(int64_t), cmp_i64);
    double median = (double)net[TRIALS / 2] / (double)aop_len;

    printf("size=%lu xor=%d: per-elem median=%.1f mean=%.1f cyc (trials=%d)\n",
           aop_len, xor, median, mean, TRIALS);
    return 0;
}
