/*
 * indirect_coarse.c -- whole-walk (coarse) indirect / base+index DMP test.
 *
 * Same Y/Z layout and fixed addresses as indirect.c: Y (BUF_ADDR) is a 64 MB
 * buffer with one live word per cache line, Z (IDX_ADDR, 2 MB aligned) holds
 * word indices 8*(rand() % 2^20) so every Y[Z[i]] lands on its own random line.
 * The walk is the indirect.c gadget with the consumer load always on: load
 * Z[i], then Y[Z[i]] -- the double-dereference the DMP trains on.
 *
 * The difference is the timing. indirect.c fences inside the gadget (mfence
 * before every consumer load) and times one planted target with time_access().
 * Here the WHOLE walk sits inside ONE lfence/rdtscp bracket, and the timed loop
 * has no fence, rdtscp or branch apart from the loop branch. There is no planted target and no
 * base/attack alternation: the question is whether the walk as a whole speeds
 * up when the DMP can read the indices.
 *
 * ONE TRIAL:
 *   1. flush every Z entry AND the Y line it indexes (as indirect.c).
 *   2. inside one bracket, for all N indices: v = Z[i]; v ^= key; d |= Y[v].
 *   3. net = walk cycles - cycles of a bare bracket (noise); per-elem = net / N.
 * WARMUP walks run first (they train the DMP) and are discarded; TRIALS walks
 * are recorded. net is kept signed: on a tiny all-hit walk the noise estimate
 * can exceed the walk, so a trial can read slightly negative instead of
 * wrapping to ~1.8e19.
 *
 * Args:  <cpu> <num_indices> <xor 0|1> [raw]
 *   xor : 0 -> Z holds plain indices (DMP can compute Y + 8*Z[i])
 *         1 -> Z holds idx ^ XOR_KEY (DMP should not find a valid Y address)
 * indirect.c has no xor mode; this one mirrors the pointer tools. With
 * XOR_KEY = 0xA5A5A5A5A5A5A5A5 and idx < 2^23, Y + s*(idx ^ key) is
 * non-canonical for every scale s in {1,2,4,8} (top 16 bits 0xA5A6 / 0x4B4B /
 * 0x9696 / 0x2D2D), and even its low 48 bits fall >= 45 TiB away from Y -- so the
 * masked value can't form a valid Y address. The un-mask xor is always in the
 * loop; only the key differs (0 vs XOR_KEY), so both modes run identical code
 * at the same load PCs. timed_walk() is noinline, so warmup and measured walks
 * share those PCs as well. Z is filled from the unseeded rand(), as in
 * indirect.c, so xor=0 and xor=1 runs walk the same index sequence.
 *
 * Prints one result line on stdout (after pin_cpu's status lines):
 *   size=N xor=X: per-elem median=M mean=A cyc (trials=T)
 * With the optional 4th arg `raw`, that line is preceded by every recorded
 * trial's per-elem value, in trial order:  raw: v1 v2 ... vT
 * (scripts/dist_coarse.py uses it to plot the xor=0 / xor=1 distributions).
 *
 * -DSERIAL (the build used for all results): adds `imul $0, d, z` after the
 *   consumer load. z is always 0 but now depends on the Y value just loaded,
 *   and z indexes the next Z load, so Z[i+1] (and so Y[Z[i+1]]) waits for
 *   Y[Z[i]]. Every load is then on one chain, like the linked list: no two
 *   misses overlap. Without it, out-of-order execution overlaps the misses and
 *   hides any prefetcher.
 *
 * Linux + x86 only. No sudo required.
 *   Build: make   (builds indirect_coarse_serial.out)
 *   Run:   ./indirect_coarse_serial.out <cpu> <num_indices> <xor 0|1> [raw]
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

#define TRIALS   1000        /* whole walks recorded                       */
#define WARMUP   50          /* warmup walks (train the DMP), dropped      */
#define XOR_KEY  0xA5A5A5A5A5A5A5A5ULL

#define BUF_ADDR 0x666600000000UL    /* scattered data buffer Y        */
#define IDX_ADDR 0x666700000000UL    /* 2 MB-aligned index array Z     */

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

/* Flush the walked window: both Y[Z[j]] and Z[j] (as indirect.c). */
static uint64_t flush_walk(uint64_t *buf, uint64_t *indexes, uint64_t N,
                           uint64_t key, uint64_t __trash)
{
    for (uint64_t j = 0; j < N; j++) {
        __trash = clflush(&buf[indexes[j] ^ key], __trash);
        __trash = clflush(&indexes[j], __trash);
    }
    _mm_mfence();
    return __trash;
}

/* Time ONE whole walk over N indices: load Z[i], un-mask it, then the
 * consumer load Y[Z[i]] (OR'd into d, as indirect.c's gadget). Nothing
 * serializing inside the loop, so loads may overlap and a prefetcher can run
 * ahead. Returns signed net cycles for the whole walk (bare-bracket overhead
 * subtracted); the caller divides by N.
 * noinline: warmup and measured walks must run the SAME load PCs. */
__attribute__((noinline)) static int64_t timed_walk(uint64_t *buf, uint64_t *indexes,
                                                    uint64_t N, uint64_t key)
{
    uint64_t t0, t1, n0, n1;
    uint64_t p = (uint64_t)indexes, c = N, v = 0, d = 0, z = 0;
    asm volatile(
        "lfence                     \n\t"
        "rdtscp                     \n\t"
        "shl  $32, %%rdx            \n\t"
        "or   %%rdx, %%rax          \n\t"
        "mov  %%rax, %[t0]          \n\t"
        "lfence                     \n\t"
        "1:                         \n\t"
        "mov  (%[p],%[z],1), %[v]   \n\t"   /* v = Z[i]  (masked index)        */
        "xor  %[key], %[v]          \n\t"   /* un-mask -> real index           */
        "or   (%[y],%[v],8), %[d]   \n\t"   /* d |= Y[Z[i]]  (consumer load)   */
#ifdef SERIAL
        "imul $0, %[d], %[z]        \n\t"   /* z = d*0: next Z load waits on d */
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
        : [y] "r"(buf), [key] "r"(key)
        : "rax", "rcx", "rdx", "cc", "memory"
    );
    return (int64_t)((t1 - t0) - (n1 - n0));   /* signed: can't wrap */
}

int main(int argc, char **argv)
{
    if (argc != 4 && !(argc == 5 && strcmp(argv[4], "raw") == 0)) {
        fprintf(stderr, "Usage: %s <cpu> <num_indices> <xor 0|1> [raw]\n", argv[0]);
        return 1;
    }
    int      cpu = atoi(argv[1]);
    uint64_t N   = strtoull(argv[2], NULL, 0);
    int      xor = atoi(argv[3]);
    /* the cap keeps the index-array size math from wrapping (as indirect.c) */
    const uint64_t max_idx = ((4UL << 30) - MB(2)) / sizeof(uint64_t);
    if (N < 1 || N >= max_idx) {
        fprintf(stderr, "need 1 <= num_indices < %lu\n", max_idx);
        return 1;
    }
    if (xor != 0 && xor != 1) {
        fprintf(stderr, "xor must be 0 or 1\n"); return 1;
    }
    uint64_t key = xor ? XOR_KEY : 0;
    /* hide key's value from the optimizer so clang can't specialize timed_walk
     * on it: xor=0 and xor=1 must run identical code */
    asm("" : "+r"(key));

    /* init ourselves */
    uint64_t __trash = 0;
    pin_cpu(cpu);
    __trash = c_sleep(3000, __trash);
    _mm_mfence();

    /* data buffer Y: one live word per cache line, spread over buffer_size lines
     * so only a pointer-chasing DMP (not a spatial prefetcher) can reach them */
    uint64_t buffer_size = 1 << 20;
    uint64_t *training_buffer = (uint64_t *) mmap((void *)BUF_ADDR,
                                                  sizeof(uint64_t) * buffer_size * 8,
                                                  PROT_READ | PROT_WRITE,
                                                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_POPULATE,
                                                  -1, 0);
    assert(training_buffer != MAP_FAILED);
    for (uint64_t i = 0; i < buffer_size * 8; i += 8)
        training_buffer[i] = rand();

    /* index array Z: each entry 8*line so Y[Z[i]] lands on its own cache line;
     * stored masked (idx ^ key) */
    uint64_t *training_idx = (uint64_t *) mmap((void *)IDX_ADDR,
                                               sizeof(uint64_t) * N + MB(2),
                                               PROT_READ | PROT_WRITE,
                                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_POPULATE,
                                               -1, 0);
    assert(training_idx != MAP_FAILED);
    assert((uint64_t)training_idx % MB(2) == 0);     /* align to 2 MB */
    for (uint64_t i = 0; i < N; i++)
        training_idx[i] = (8 * (rand() % buffer_size)) ^ key;
    _mm_mfence();

    fprintf(stderr, "# indirect_coarse variant=%s N=%lu xor=%d key=0x%lx cpu=%d "
                    "trials=%d warmup=%d\n",
            VARIANT, N, xor, key, cpu, TRIALS, WARMUP);

    /* warmup walks: train the DMP, discard timings */
    for (int t = 0; t < WARMUP; t++) {
        __trash = flush_walk(training_buffer, training_idx, N, key, __trash);
        (void)timed_walk(training_buffer, training_idx, N, key);
    }

    /* one trial = flush Z and the Y targets, then time one whole walk */
    static int64_t net[TRIALS];
    for (int t = 0; t < TRIALS; t++) {
        __trash = flush_walk(training_buffer, training_idx, N, key, __trash);
        net[t] = timed_walk(training_buffer, training_idx, N, key);
    }

    /* optional: every trial's per-elem value, in trial order (before the sort) */
    if (argc == 5) {
        printf("raw:");
        for (int t = 0; t < TRIALS; t++) printf(" %.2f", (double)net[t] / (double)N);
        printf("\n");
    }

    /* per-elem = walk_net / N; mean + median across trials (signed) */
    int64_t sum = 0;
    for (int t = 0; t < TRIALS; t++) sum += net[t];
    double mean = (double)sum / TRIALS / (double)N;

    qsort(net, TRIALS, sizeof(int64_t), cmp_i64);
    double median = (double)net[TRIALS / 2] / (double)N;

    printf("size=%lu xor=%d: per-elem median=%.1f mean=%.1f cyc (trials=%d)\n",
           N, xor, median, mean, TRIALS);
    return 0;
}
