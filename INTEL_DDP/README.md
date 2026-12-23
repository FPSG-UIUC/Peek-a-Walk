# Intel DDP Reverse Engineering

The code here was used to characterize the behavior of Intel's Data-Memory Dependent Prefetcher (DDP/DMP) as overviewed in Section 5 of the paper.


# Source Code Overview
Each folder has its own README that explains each experiment, its usage, and its results in more depth :)

Most files are the original source code written by `Alan Wang / urd00m` for the paper, with some clean up. All files marked with `[N]` are from `JonathanSHJ` and were used in post-paper RE efforts on newer Intel CPUs.

- `paper_experiments`
    - `prefetch_distance.c`
    - `training_len_flush.c` `[N]`
    - `pc.c`
    - `indirect.c`
    - `linked_list.c`
    - `scripts` (all `[N]`)
        - `indirect_sweep.py`
        - `linked_list_sweep.py`
        - `pc_sweep.py`
        - `prefetch_distance.py`
        - `training_len_sweep.py`
        - `images/`
        - `results.MD`
    - `Makefile`
    - `README.md`

- `ddp_mitigation_tests`
    - `aslr.c`
    - `doitm.c`
    - `pku.c`
    - `poc.c`
    - `primeprobe.c`
    - `process.c`
    - `slh_all.c`
    - `thread.c`
    - `transient_activation.c`
    - `transient_training.c`
    - `syscall_test.c` `[N]`
    - `dmp_shared.h` `[N]`
    - `smt_victim.c` `[N]`
    - `smt_attacker.c` `[N]`
    - `Makefile`
    - `README.md`

- `ddp_activation_tests` (all `[N]`, Core Ultra 5 235)
    - `DMP_chase_aop.c`, `DMP_chase_aop_coarse.c`
    - `DMP_chase_linked_list_rand.c`, `DMP_chase_linked_list_rand_coarse.c`
    - `indirect.c`, `indirect_coarse.c`
    - `util/`
    - `scripts/`
    - `images/`
    - `Makefile`
    - `README.md`

- `bunnyhop`
    - `bunnyhop.c/.h`
    - `README`

- `EvictionLibrary`
    - `evict_lib`
        - `Makefile`
        - `evict_algorithm.c/.h`
        - `test_l1.c`
        - `util.c/.h`
        - `evict_set.h`
    - `cache_measurements.c`
    - `plot.ipynb`
    - `README.md`

- `util`
    - `util.c/.h`

- `Makefile`
- `README.md`

# Building and Usage
Run `make` in this folder (`INTEL_DDP/`). Do not run `make` at the repository root: the root Makefile also builds folders that are not part of this addendum.

The code relies on integer/pointer casts that clang 16+ reports as errors by default. The Makefiles pass `-Wno-error=int-conversion` so the build works on both older and newer clang.

Most experiments need root (for `setpriority(-20)`, MSR access, or fixed-address mappings) and are only meaningful on bare-metal Intel hardware. Python sweep scripts live in `paper_experiments/scripts/` and should be run from that folder.
