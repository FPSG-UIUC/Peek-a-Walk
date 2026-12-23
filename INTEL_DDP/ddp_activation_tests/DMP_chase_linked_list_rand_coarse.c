/*
 * DMP_chase_linked_list_rand_coarse.c
 *
 * Whole-walk (coarse) DMP pointer-chase over the RANDOMIZED + SCATTERED linked
 * list of DMP_chase_linked_list_rand.c: N nodes, each on a distinct random
 * cache line of a 64 MB pool, linked into one random N-cycle (Sattolo), next at
 * offset 0 and stored as next ^ key. A stride/stream/adjacent-line prefetcher
 * cannot reach the next node -- only a pointer-chasing DMP can.
 *
 * The difference is the timing. DMP_chase_linked_list_rand.c times every hop
 * separately (mfence/lfence/rdtscp around each next-pointer load), so
 * serializing instructions sit inside the chase and may suppress or reset the
 * DMP. Here the WHOLE chase sits inside ONE lfence/rdtscp bracket: the timed
 * loop has no fence, rdtscp or branch apart from the loop branch.
 *
 * ONE TRIAL:
 *   1. flush every node from cache (all N nodes cold; one node per 64B line).
 *   2. chase all N hops from `start` inside one bracket: p = *p; p ^= key.
 *   3. net = chase cycles - cycles of a bare bracket (noise); per-elem = net / N.
 * WARMUP chases run first (they train the DMP) and are discarded; TRIALS
 * chases are recorded. A pointer chase is inherently serial, so with no
 * prefetcher every hop is a full cold miss; per-elem dropping toward the hit
 * latency at xor=0 (but not xor=1) means the DMP fetched nodes ahead.
 * net is kept signed: on a tiny all-hit chase the noise estimate can exceed the
 * chase, so a trial can read slightly negative instead of wrapping to ~1.8e19.
 *
 * Args:  <cpu> <num_nodes> <xor 0|1> [raw]
 *   xor : 0 -> canonical next-pointers (DMP can chase them)
 *         1 -> next ^ XOR_KEY (non-canonical bytes; DMP should refuse to chase)
 * The un-mask xor is always in the loop; only the key differs (0 vs XOR_KEY),
 * so both modes run identical code at the same load PC. timed_walk() is
 * noinline, so warmup and measured chases share that PC as well.
 *
 * Prints one result line on stdout (after pin_cpu's status lines):
 *   size=N xor=X: per-elem median=M mean=A cyc (trials=T)
 * With the optional 4th arg `raw`, that line is preceded by every recorded
 * trial's per-elem value, in trial order:  raw: v1 v2 ... vT
 * (scripts/dist_coarse.py uses it to plot the xor=0 / xor=1 distributions).
 *
 * No -DSERIAL build: a chase is already serial.
 *
 * Linux + x86 only. No sudo required.
 *   Build: make   (builds DMP_chase_linked_list_rand_coarse.out)
 *   Run:   ./DMP_chase_linked_list_rand_coarse.out <cpu> <num_nodes> <xor 0|1> [raw]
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

#define TRIALS     1000        /* full-cycle chases recorded                 */
#define WARMUP     50          /* warmup chases (train the DMP), dropped     */
#define XOR_KEY    0xA5A5A5A5A5A5A5A5ULL   /* flips high bits -> non-canonical */
#define POOL_LINES (1UL << 20) /* 64 MB pool of 64B lines; nodes placed sparsely */

#define VARIANT "default"

/* Sattolo's algorithm: a single N-cycle (not just any permutation). */
static void build_cycle(uint64_t *perm, uint64_t N)
{
    for (uint64_t i = 0; i < N; i++) perm[i] = i;
    for (uint64_t i = N - 1; i > 0; i--) {
        uint64_t j = (((uint64_t)rand() << 31) ^ (uint64_t)rand()) % i;
        uint64_t t = perm[i]; perm[i] = perm[j]; perm[j] = t;
    }
}

/* Flush every node line so the next chase starts fully cold. */
static void flush_nodes(uint64_t **addr, uint64_t N)
{
    for (uint64_t i = 0; i < N; i++)
        _mm_clflush(addr[i]);
    _mm_mfence();
}

static int cmp_i64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

/* Time ONE whole chase of N hops. Nothing serializing inside the loop, so a
 * prefetcher can run ahead. Returns signed net cycles for the whole chase
 * (bare-bracket overhead subtracted); the caller divides by N.
 * noinline: warmup and measured chases must run the SAME chase load PC. */
__attribute__((noinline)) static int64_t timed_walk(uint64_t *start, uint64_t N, uint64_t key)
{
    uint64_t t0, t1, n0, n1;
    uint64_t p = (uint64_t)start, c = N;
    asm volatile(
        "lfence                \n\t"
        "rdtscp                \n\t"
        "shl  $32, %%rdx       \n\t"
        "or   %%rdx, %%rax     \n\t"
        "mov  %%rax, %[t0]     \n\t"
        "lfence                \n\t"
        "1:                    \n\t"
        "mov  (%[p]), %[p]     \n\t"     /* p = *p  (next node, masked)     */
        "xor  %[key], %[p]     \n\t"     /* recover real pointer (sym.)     */
        "dec  %[c]             \n\t"
        "jnz  1b               \n\t"
        "lfence                \n\t"
        "rdtscp                \n\t"
        "shl  $32, %%rdx       \n\t"
        "or   %%rdx, %%rax     \n\t"
        "mov  %%rax, %[t1]     \n\t"
        "lfence                \n\t"
        /* noise: same rdtscp+lfence bracket, no load */
        "lfence                \n\t"
        "rdtscp                \n\t"
        "shl  $32, %%rdx       \n\t"
        "or   %%rdx, %%rax     \n\t"
        "mov  %%rax, %[n0]     \n\t"
        "lfence                \n\t"
        "lfence                \n\t"
        "rdtscp                \n\t"
        "shl  $32, %%rdx       \n\t"
        "or   %%rdx, %%rax     \n\t"
        "mov  %%rax, %[n1]     \n\t"
        "lfence                \n\t"
        : [p] "+r"(p), [c] "+r"(c), [t0] "=&r"(t0), [t1] "=&r"(t1),
          [n0] "=&r"(n0), [n1] "=&r"(n1)
        : [key] "r"(key)
        : "rax", "rcx", "rdx", "cc", "memory"
    );
    return (int64_t)((t1 - t0) - (n1 - n0));   /* signed: can't wrap */
}

int main(int argc, char **argv)
{
    if (argc != 4 && !(argc == 5 && strcmp(argv[4], "raw") == 0)) {
        fprintf(stderr, "Usage: %s <cpu> <num_nodes> <xor 0|1> [raw]\n", argv[0]);
        return 1;
    }
    int      cpu  = atoi(argv[1]);
    uint64_t N    = strtoull(argv[2], NULL, 0);
    int      xor  = atoi(argv[3]);
    if (N < 2)             { fprintf(stderr, "need num_nodes >= 2\n"); return 1; }
    if (N > POOL_LINES / 2){ fprintf(stderr, "num_nodes too large for a sparse pool\n"); return 1; }
    if (xor != 0 && xor != 1) { fprintf(stderr, "xor must be 0 or 1\n"); return 1; }

    uint64_t key = xor ? XOR_KEY : 0;
    /* hide key's value from the optimizer so clang can't specialize timed_walk
     * on it: xor=0 and xor=1 must run identical code */
    asm("" : "+r"(key));

    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    pin_cpu(cpu);
    _mm_mfence();

    /* large pool; nodes go on distinct random lines so the node set is sparse
     * and only a pointer-chaser (not a spatial HW prefetcher) can reach them */
    char *pool = (char *) mmap(NULL, (size_t)POOL_LINES * 64,
                               PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(pool != MAP_FAILED);

    uint64_t **addr = malloc(N * sizeof(uint64_t *));   /* node line addresses  */
    char      *used = calloc(POOL_LINES, 1);            /* line-occupancy map    */
    uint64_t  *perm = malloc(N * sizeof(uint64_t));
    if (!addr || !used || !perm) { fprintf(stderr, "alloc failed\n"); return 3; }

    /* pick N distinct random lines */
    for (uint64_t i = 0; i < N; i++) {
        uint64_t line;
        do { line = (((uint64_t)rand() << 31) ^ (uint64_t)rand()) % POOL_LINES; }
        while (used[line]);
        used[line] = 1;
        addr[i] = (uint64_t *)(pool + line * 64);
    }
    free(used);

    /* RANDOM ring: follow the Sattolo cycle perm[k] -> perm[k+1], next at
     * offset 0 of each node line, masked with key. */
    build_cycle(perm, N);
    for (uint64_t k = 0; k < N; k++) {
        uint64_t *here = addr[perm[k]];
        uint64_t *next = addr[perm[(k + 1) % N]];
        here[0] = (uint64_t)next ^ key;
    }
    uint64_t *start = addr[perm[0]];
    free(perm);
    _mm_mfence();

    fprintf(stderr, "# rand_coarse variant=%s N=%lu xor=%d key=0x%lx cpu=%d "
                    "trials=%d warmup=%d\n",
            VARIANT, N, xor, key, cpu, TRIALS, WARMUP);

    /* warmup chases: train the DMP, discard timings */
    for (int t = 0; t < WARMUP; t++) {
        flush_nodes(addr, N);
        (void)timed_walk(start, N, key);
    }

    /* one trial = flush the whole list, then time one whole chase */
    static int64_t net[TRIALS];
    for (int t = 0; t < TRIALS; t++) {
        flush_nodes(addr, N);
        net[t] = timed_walk(start, N, key);
    }

    /* optional: every trial's per-elem value, in trial order (before the sort) */
    if (argc == 5) {
        printf("raw:");
        for (int t = 0; t < TRIALS; t++) printf(" %.2f", (double)net[t] / (double)N);
        printf("\n");
    }

    /* per-elem = chase_net / N; mean + median across trials (signed) */
    int64_t sum = 0;
    for (int t = 0; t < TRIALS; t++) sum += net[t];
    double mean = (double)sum / TRIALS / (double)N;

    qsort(net, TRIALS, sizeof(int64_t), cmp_i64);
    double median = (double)net[TRIALS / 2] / (double)N;

    printf("size=%lu xor=%d: per-elem median=%.1f mean=%.1f cyc (trials=%d)\n",
           N, xor, median, mean, TRIALS);

    free(addr);
    munmap(pool, (size_t)POOL_LINES * 64);
    return 0;
}
