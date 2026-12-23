## Results

Some of the images below were produced by earlier versions of the scripts provided here; the provided scripts should give a similar result.

### Xeon DDP Gap
During our testing on the Intel Xeon Gold 5512U (which has a slightly newer core than the i9), we found that the Xeon DDP has a prefetch gap, shown below in a `prefetch_distance.c` sweep over `access_size`, `test_ptr` and stride (yellow = hit).

![Xeon prefetch distance](images/Xeon_prefetch_distance.png)

For stride 1, there is a prefetch gap at `test_ptr` 17–24, where the i9 would have fetched. This 8-entry gap shows up on every stride: for stride 2 the gap is 34–48 (fetching resumes at 50), and for stride 3 it is 51–72 (fetching resumes at 75).

### Shorter training length (i9)
Section 5 of the paper states that the DDP needs about 300 training pointers. If `training_aop` is flushed from the cache before each trial (`training_len_flush.c`, `flush_enable` = 1), so that the stream is exposed to the DDP again, the needed training on the i9 drops to **19** pointers (about 16× fewer). Without the flush, no training size from 0 to 50 produces a hit.

![training length, flush vs no flush](images/training_len_flush_mean_with_sys_call.png)

The plot above is the current version of `training_len_flush.c`, which calls `usleep(0)` after the flush to reset DDP state (see `ddp_mitigation_tests/syscall_test.c`). An earlier version without that syscall is in `images/training_len_flush_mean.png`. It shows the same 19-pointer threshold, but with noisier hits (≈ 85 cycles).

### Other sweeps
| Experiment | Plot |
|---|---|
| `prefetch_distance.c` | `images/prefetch_distance_heatmap.png`, `images/prefetch_distance_mean_all.png`, `images/prefetch_distance_mean_s1.png` |
| `pc.c` | `images/pc_mean.png` |
| `indirect.c` | `images/indirect_mean.png` |
| `linked_list.c` | `images/ll_mean.png` |
