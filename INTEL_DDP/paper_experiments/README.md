# Overview
Below is an explanation of each experiment (.c file), with its usage and the results gathered on Intel i9 and Xeon CPUs. Plots and a write-up of the results are in `scripts/results.MD`.

### Each experiment generally contains the following structures.

- `training_aop`, an array of pointers (AoP) used for training. Each entry points to a random cache line in `training_buffer`, which holds random values that look like canonical pointers (upper 16 bits are all 0's). The DDP is trained by a "double dereference": both the `training_aop` entry and the `training_buffer` value it points to are loaded from memory via `access_aop()`.

- `test_aop`, similar to `training_aop`: each entry points to a corresponding line in `test_buffer` that contains a canonical value.

- `ptr_under_test`, a pointer to a page mapped at a fixed virtual address via `mmap`, holding the value `0xDEADBEEF`. It is planted in one entry of `test_aop`. The access time of `ptr_under_test` tells us whether the DDP pulled the line into the cache (fast hit) or not (slow miss).

- `access_aop()`, a `noinline` inline-asm loop that walks `size` entries of an AoP. Each iteration loads `aop[i]`; when `consumer_load_bit` is 1 it also dereferences the loaded value behind an `mfence` (the double dereference used for training). When `consumer_load_bit` is 0 it only loads `aop[i]` (a single dereference, used to trigger an already-trained DDP).

### Setup:
- Each experiment is pinned to a specific logical CPU (`pin_cpu(5)`) and all AoPs are initialized.

### Timing Trial Loop:
Each iteration of the trial loop contains the following:
- Training the DDP via double dereferencing `training_aop`.
- DDP activation via `access_size` single dereferences of `test_aop`.
- Timing the access time of `ptr_under_test`. Even trials plant `NULL` instead of the pointer, to record background noise (base); odd trials plant `ptr_under_test` (attack).

### Data Logging
Each experiment prints the attack-trial access times (`TRIALS` = 10000 values, space separated) to `stderr`. The sweep scripts in `scripts/` capture this output, write a CSV, and plot the mean or median.

# Experiments
## prefetch_distance.c

Tests how far the DDP will prefetch, given `access_size` (number of single dereferences starting from the 0th index in `test_aop`), `test_ptr` (index in `test_aop` where `ptr_under_test` lives), and the access stride. Training is fixed at 350.

#### Inputs
- `access_size`
- `test_ptr`
- `stride`

## training_len_flush.c
Demonstrates that flushing `training_aop` between trials drastically decreases the needed training length.

#### Inputs
- `training_size` — number of pointers trained on
- `flush_enable` — `1` flushes `training_aop` (and the lines it points to) before every trial, `0` does not

## pc.c
Tests PC aliasing in the DDP. The training load sits at `DEFAULT_BASE + pc_train_relative`; the trigger load sits at `DEFAULT_BASE + pc_train_relative + pc_test_offset`. Because the DDP indexes on the low 10 bits of the load PC, sweeping `pc_test_offset` with `pc_train_relative` fixed produces hits only when the two PCs share those bits (every multiple of 1024 for 10-bit aliasing).

Some offsets abort on an internal assert; `scripts/pc_sweep.py` records these as failed runs.

#### Inputs
- `pc_train_relative`
- `pc_test_offset`

## indirect.c
Tests whether the DDP handles the indirect (base + index) pattern `buf[idx[i]]`. The gadget loads `idx[i]` and then `buf[idx[i]]` (behind an `mfence`) for `training_size` entries. The index of `ptr_under_test` is planted at `idx[training_size + test_ptr_offset]`, outside the walked window, so the program never loads it. A hit means the DDP read an index the program never touched and computed the address itself.

#### Inputs
- `training_size` — number of indices walked
- `test_ptr_offset` — how far past the walked window the target index is planted

## linked_list.c
Tests whether the DDP follows a pointer chase (`p = p->next`). The gadget walks `training_size` nodes of a linked list, dereferencing each node's `next` field; `ptr_under_test` is the node `test_ptr_offset + 1` hops past the last walked node. A hit means the DDP followed `next` pointers past the point where the program stopped. Unlike the other experiments, there are no base trials: every trial is an attack trial.

#### Inputs
- `training_size` — number of nodes walked
- `test_ptr_offset` — how many nodes past the walk `ptr_under_test` is linked
