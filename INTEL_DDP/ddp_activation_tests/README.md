# Overview

These experiments test whether a newer Intel CPU has an active Data-Dependent Prefetcher (DDP/DMP), and which memory access patterns activate it. They were run on bare-metal Linux on:

| CPU | Platform | Launch | P-core | E-core | Cores |
|---|---|---|---|---|---|
| Core Ultra 5 235 | Arrow Lake-S | Jan 2025 | Lion Cove | Skymont | 6P + 8E |

### Access patterns tested

- **Array of pointers (AoP).** The program streams through an array of pointers and dereferences each element; a DDP runs ahead and dereferences upcoming elements.
- **Pointer chasing.** Each loaded value is the address of the next load (`p = p->next`), as in linked lists and trees. A DDP must dereference recursively across multiple levels.
- **Indirect.** Values loaded from one array are indices into another (`B[A[i]]`). A DDP must infer the target array's base address and element size to compute each prefetch address.

### XOR control

Every experiment except `indirect.c` (which uses base/attack trials instead) takes an `xor` argument:

- `xor=0`: memory holds real canonical pointers or indices.
- `xor=1`: memory holds the value XORed with a key that makes it non-canonical. The program un-masks it before use, so it does exactly the same work, but a DDP that reads memory contents as addresses can't follow it.

Both modes run identical code on the same layout. A speedup at `xor=0` but not `xor=1` can only come from hardware reading memory contents as addresses.

### Common structure

- Targets are spread over a 64 MB buffer, one per random cache line, so stride, stream and adjacent-line prefetchers can't predict them.
- Buffers are mapped at fixed virtual addresses (`0x666600000000`, `0x666700000000`), with the pointer / index array 2 MB aligned.
- Each experiment pins itself to the logical CPU given as its first argument. `pin_cpu` (in `util/`) prints whether the pin took effect, and adds a `nice(-20)` boost when run with sudo. Root is optional; it only lowers noise.

# Building and Usage

```
make
```

builds the six binaries below. The Python scripts in `scripts/` drive the sweeps; run them on the test machine. Their output goes to `scripts/results/`, which is git-ignored.

`util/` holds the timing helpers these results were collected with (`pin_cpu`, `time_access`, `clflush`, `c_sleep`). They are the same as `../util`, plus pin verification.

# Experiments

## Fine-grained (time one element)

## DMP_chase_aop.c
Array-of-pointers test. Builds a 2 MB-aligned array `aop[]` whose entries point to random lines in the 64 MB buffer. Each trial flushes every `aop[i]` and every target, then walks the array: load `aop[i]`, un-mask it, then time the first touch of its target. Reports the average latency at index `dist`. If that is fast with `xor=0` and slow with `xor=1`, the DDP ran ahead of the walk and dereferenced `aop[dist]` before the program reached it.

### Inputs
- `cpu` — logical CPU to pin to
- `aop_len` — number of pointers in `aop[]`
- `dist` — index whose target is reported
- `xor` — `0` canonical pointers, `1` masked pointers (control)

## DMP_chase_linked_list_rand.c
Pointer-chasing test. Places each node on a distinct random line in a 64 MB pool and links them into one random cycle using Sattolo's algorithm, which defeats spatial prefetchers. Runs 50 warm-up chases, then 1000 trials. Each trial flushes all nodes, then chases the cycle, timing only the load of each node's `next` field. Reports the average latency at hop `dest`. A fast hop means that node was prefetched before the chase reached it.

### Inputs
- `cpu` — logical CPU to pin to
- `num_nodes` — number of nodes in the cycle
- `dest` — hop whose latency is reported
- `xor` — `0` canonical `next` pointers, `1` masked (control)

## indirect.c
Indirect (base + index) test, adapted from `../paper_experiments/indirect.c`. Builds an index array `Z` whose values select random lines in the data buffer `Y`. The gadget walks `Z[i]` and does the consumer load `Y[Z[i]]`, with an `mfence` before each consumer load. A target index is planted at `Z[training_size + test_ptr_offset]`, outside the walked window, so the program never loads it. After training, it times `Y[target]`. A hit means the DDP read an index the program never touched and computed `&Y[Z[k]]` ahead of the walk.

Base trials (`NULL` planted) alternate with attack trials, and the run aborts on an assert if a base trial ever hits.

### Inputs
- `cpu` — logical CPU to pin to
- `training_size` — number of indices walked
- `test_ptr_offset` — how far past the walked window the target index is planted

## Coarse-grained (time the whole walk)

Instead of timing one element, each coarse test times a whole walk inside a single `lfence`/`rdtscp` bracket, with nothing serializing in the loop. They are much noisier, but they don't depend on choosing the right index or distance, so they double-check a null result.

All three run 50 warm-up walks, then 1000 trials. Each trial flushes the structure, times one whole walk and records `(walk cycles − empty-bracket cycles) / N` per element. They print the median and mean per element; with `raw`, they also print every trial's value, which `scripts/dist_coarse.py` uses.

The AoP and indirect tests are built with `-DSERIAL` (`*_serial.out`). This adds `imul $0, d, z` after each target load: `z` is always 0, but it depends on the target just loaded and feeds the address of the next load. So element `i+1` can't load until target `i` arrives, and no two target misses overlap. Without it, out-of-order execution overlaps the misses and hides any prefetcher.

## DMP_chase_aop_coarse.c (`DMP_chase_aop_coarse_serial.out`)
Same layout as `DMP_chase_aop.c`: a 2 MB-aligned `aop[]` whose cells point to random lines of a 64 MB buffer, each stored as `target ^ key`. Each trial flushes every cell and every target, then times the whole walk: load `aop[i]`, un-mask it, load the target.

### Inputs
- `cpu` — logical CPU to pin to
- `aop_len` — number of pointers walked (N)
- `xor` — `0` canonical pointers, `1` masked pointers (control)
- `raw` (optional) — also print every trial's per-element value

## DMP_chase_linked_list_rand_coarse.c
Same layout as `DMP_chase_linked_list_rand.c`: each node on its own random line of a 64 MB pool, all linked into one random cycle, with `next` stored as `next ^ key`. Each trial flushes all nodes from a separate address list (so the flush never reads the pointers), then times all N hops: `p = *p; p ^= key`. A chase is serial by nature, so it has no `-DSERIAL` build.

### Inputs
- `cpu` — logical CPU to pin to
- `num_nodes` — number of hops (N)
- `xor` — `0` canonical `next` pointers, `1` masked (control)
- `raw` (optional) — also print every trial's per-element value

## indirect_coarse.c (`indirect_coarse_serial.out`)
Same layout as `indirect.c`: `Y` is a 64 MB buffer with one live word per line, and `Z` (2 MB-aligned) holds indices `8 × (rand() % 2^20)`, stored as `idx ^ key`. Each trial flushes every `Z` entry and the `Y` line it indexes, then times the whole walk: `v = Z[i]; v ^= key; load Y[v]`, with no `mfence`. There is no planted target: it asks whether the walk itself gets faster. At `xor=1`, `Y + s·idx` is non-canonical for every scale `s`, so a DDP can't form a valid address. `Z` is filled from the unseeded `rand()`, so every run walks the same index sequence.

### Inputs
- `cpu` — logical CPU to pin to
- `num_indices` — number of indices walked (N)
- `xor` — `0` plain indices, `1` masked indices (control)
- `raw` (optional) — also print every trial's per-element value

## Scripts

## scripts/sweep_aop.py
Runs `DMP_chase_aop.out` for `xor=0` and `xor=1` on each given core and reports `diff = xor1 − xor0` (clearly positive means the DDP prefetched that index). It runs two tests, one run at a time:
1. a size sweep over `aop_len`, timing the last index;
2. a distance sweep over `dist` at a fixed `aop_len`.

The ranges are set at the top of the file. Results are saved to `results/aop_sweep_<time>.csv`.

### Inputs
- cores to sweep, e.g. `python3 sweep_aop.py 0 6`

## scripts/sweep_rand.py
Same as `sweep_aop.py`, for `DMP_chase_linked_list_rand.out`: a size sweep over `num_nodes`, then a hop sweep over `dest`.

### Inputs
- cores to sweep, e.g. `python3 sweep_rand.py 0 6`

## scripts/dist_coarse.py
Runs one coarse tool 20 times per mode at one size and core, alternating `xor=0` / `xor=1` so slow drift (frequency, temperature) hits both modes equally. Each run records 1000 walks with `raw`. It saves `results/dist_<tool>_n<size>_c<core>_<time>.csv` and plots the two per-walk histograms. Pick the tool (`aop`, `rand` or `indirect`) with `TOOL` at the top of the file. Without matplotlib it still saves the CSV, so you can record on the test machine and plot elsewhere with `--plot`.

### Inputs
- `core` `size`, e.g. `python3 dist_coarse.py 4 500`
- `--plot <csv>` — re-plot a saved CSV

## scripts/make_figs.py
Rebuilds `images/ultra5_coarse_speedup.png` from the `dist_*.csv` files in `scripts/results/core_ultra5_235/`.

# Results

## DDP control bits

Intel exposes two architectural DDP controls:
- `DDP_CTRL`, `CPUID.(EAX=7,ECX=2):EDX[3]`: read-only. It says the processor supports the `DDPD_U` control.
- `DDPD_U`, `IA32_SPEC_CTRL` (MSR `0x48`) bit 8: software-writable. When 1, the DDP is disabled in user mode.

`DDP_CTRL` = 0 on bare metal with current microcode means the core has no DDP. `DDP_CTRL` = 1 means the control is supported; a DDP may or may not be present.

| CPU | Core type | Microarchitecture | DDP_CTRL | DDPD_U |
|---|---|---|---|---|
| Core Ultra 5 235 | P-core | Lion Cove | 1 | 0 |
| Core Ultra 5 235 | E-core | Skymont | 1 | 0 |

## Fine-grained results

For AoP and linked list, every logical CPU (6 P-cores, Lion Cove; 8 E-cores, Skymont) is swept with structure size 500 and timed index 350, for `xor=0` and `xor=1`. For indirect, `training_size` = 64 and `test_ptr_offset` = 0, and the plot shows the median attack-trial latency.

![Ultra 5 per-CPU patterns](images/ultra5_per_cpu.png)

- **AoP:** no DDP effect (396 vs 382).
- **Random linked list:** no DDP effect (436 vs 432).
- **Indirect:** the target was never prefetched (0 of 10,000 trials, all 14 CPUs).

**Distance sweeps** on a P-core (cpu0) and an E-core (cpu6):
- (a) AoP with `aop_len` = 500, sweeping `dist`
- (b) random linked list with 500 nodes, sweeping `dest`
- (c) indirect with `training_size` = 64, sweeping `test_ptr_offset`

Every point stays at miss latency, so no distance produces a prefetch on either core type.

![Ultra 5 distance sweeps](images/ultra5_distance_sweep.png)

**Hit vs. miss latency.** P- and E-cores show the same latencies above, so we checked that they have the same miss penalty. A simple loop timed the same line 10,000 times on every core, first after touching it (L1 hit), then after `clflush` (miss from memory). L1 hit median is 2 cycles everywhere; miss median is 363 cycles on P-cores and 367 on E-cores. This matches the latencies in the plots above.

![Ultra 5 hit vs miss](images/ultra5_hit_miss.png)

## Coarse-grained results

Each configuration is 20 runs × 1000 walks per mode, with `xor=0` and `xor=1` runs alternated. Each dot is the mean per-run speedup of `xor=0` over `xor=1`, with a 95% CI.

![Ultra 5 coarse speedup by configuration](images/ultra5_coarse_speedup.png)

**No DDP effect.** AoP serial, indirect serial and linked list, at N = 100–1000 on cores 4 (P) and 13 (E): `xor=0` and `xor=1` agree to within ±0.3% everywhere. Every element costs a full miss (≈400 cycles), and neither mode has a single fast walk.

## Conclusion

On the Core Ultra 5 235, all documented DDP disable mechanisms (`DDPD_U`, SSBD and DOITM) were inactive during testing, and both core types enumerate `DDP_CTRL`. Nevertheless, none of the three access patterns produced a measurable prefetch, at fine or coarse grain, on P- or E-cores. Either the Arrow Lake DDP requires activation conditions these tests don't exercise, or the enumerated control does not correspond to an active DDP on this part.

This holds for these access patterns only: all targets are spread over 64 MB (≈16K 4 KB pages), so a DDP that drops prefetches on TLB misses would also look absent here.
