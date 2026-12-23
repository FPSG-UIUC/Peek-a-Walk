#!/usr/bin/env python3
"""
Sweep DMP_chase_linked_list_rand.out on one or more cores, with and without
XOR masking, and report the difference.

DMP_chase_linked_list_rand.out usage:
    ./DMP_chase_linked_list_rand.out <cpu> <num_nodes> <dest> <xor 0|1>
It prints "... hop[<dest>] avg=<cycles> raw cyc ..." on stdout: the average
latency of loading the <dest>-th node of a randomly scattered linked list,
over 1000 trials.
  xor=0: canonical next-pointers -> the DMP can chase them -> fast if prefetched
  xor=1: masked next-pointers    -> the DMP can't chase them -> stays slow
diff = xor1 - xor0 (cycles). Clearly positive = the DMP prefetched that hop.
The tool reports RAW cycles (timer overhead included); the overhead is the same
for both runs, so it cancels out of the diff.

Two tests per core. Everything runs one at a time, never in parallel, so runs
don't disturb each other's timing:
  1. size sweep: num_nodes over SIZES, measuring hop SIZE_SWEEP_PTR.
  2. ptr sweep:  num_nodes fixed at FIXED_SIZE, dest over PTRS.

Usage (cores as a list, with or without brackets):
    python3 sweep_rand.py 0 15
    python3 sweep_rand.py "[0, 15]"
sudo is optional; it only adds pin_cpu's nice(-20) boost (less noise).
Results print as they come in and are saved to results/rand_sweep_<time>.csv
next to this script (cols: test, core, size, ptr, xor0, xor1, diff).
Build the binaries first (`make` in INTEL_DDP/ddp_activation_tests).
"""
import csv, os, re, subprocess, sys, time

# ------------------------------------------------------------------ EDIT ME
HERE           = os.path.dirname(os.path.abspath(__file__))
BINARY         = os.path.join(HERE, "..", "DMP_chase_linked_list_rand.out")
SIZES          = list(range(2, 301))     # test 1: num_nodes values (tool needs >= 2)
SIZE_SWEEP_PTR = -1                      # test 1: hop measured; -1 = last (size-1), as in Python
FIXED_SIZE     = 300                     # test 2: num_nodes
PTRS           = list(range(0, 300))     # test 2: dest values (each < FIXED_SIZE)
TIMEOUT        = 300                     # seconds allowed per run
# -------------------------------------------------------------------------

AVG_RE = re.compile(r"avg=(-?[0-9.]+)")


def parse_cores(args):
    text = " ".join(args).replace("[", " ").replace("]", " ").replace(",", " ")
    try:
        cores = [int(t) for t in text.split()]
    except ValueError:
        cores = []
    if not cores:
        raise SystemExit(f'usage: {sys.argv[0]} <core> [core ...]   e.g.  0 15   or   "[0, 15]"')
    return cores


def run_once(core, size, ptr, xor):
    """Average latency (cycles) from one run, or None if the run failed."""
    cmd = [BINARY, str(core), str(size), str(ptr), str(xor)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        print(f"    timeout: {' '.join(cmd)}")
        return None
    m = AVG_RE.search(r.stdout)
    if r.returncode != 0 or not m:
        lines = (r.stderr + r.stdout).strip().splitlines()
        print(f"    failed (rc={r.returncode}): {' '.join(cmd)}: {lines[-1] if lines else ''}")
        return None
    if "WARNING: requested CPU" in r.stdout:
        print(f"    warning: pinning to core {core} did not take effect")
    return float(m.group(1))


def point(fh, w, test, core, size, ptr):
    x0 = run_once(core, size, ptr, 0)
    x1 = run_once(core, size, ptr, 1)
    diff = x1 - x0 if x0 is not None and x1 is not None else None
    f = lambda v: "" if v is None else f"{v:.1f}"
    print(f"  {test:<4} core={core:<3} size={size:<4} ptr={ptr:<4} "
          f"xor0={f(x0):>8} xor1={f(x1):>8} diff={f(diff):>8}")
    w.writerow([test, core, size, ptr, f(x0), f(x1), f(diff)])
    fh.flush()                       # keep results if the sweep is interrupted


def main():
    cores = parse_cores(sys.argv[1:])
    allowed = os.sched_getaffinity(0)
    if any(c not in allowed for c in cores):
        raise SystemExit(f"cores {[c for c in cores if c not in allowed]} not available; "
                         f"this machine allows {sorted(allowed)}")
    if not os.access(BINARY, os.X_OK):
        raise SystemExit(f"{BINARY} not found; run `make` in INTEL_DDP/ddp_activation_tests first.")
    if any(not 0 <= p < FIXED_SIZE for p in PTRS):
        raise SystemExit("every PTRS value must be in [0, FIXED_SIZE)")

    out_dir = os.path.join(HERE, "results")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, time.strftime("rand_sweep_%Y%m%d_%H%M%S.csv"))
    print(f"cores {cores}: {len(SIZES)} sizes + {len(PTRS)} ptrs per core, "
          f"each run with xor 0 and 1 -> {out}")

    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["test", "core", "size", "ptr", "xor0", "xor1", "diff"])
        for core in cores:
            label = "last" if SIZE_SWEEP_PTR == -1 else SIZE_SWEEP_PTR
            print(f"== core {core}: size sweep (ptr = {label})")
            for size in SIZES:
                ptr = size + SIZE_SWEEP_PTR if SIZE_SWEEP_PTR < 0 else SIZE_SWEEP_PTR
                if 0 <= ptr < size:
                    point(fh, w, "size", core, size, ptr)
            print(f"== core {core}: ptr sweep (size = {FIXED_SIZE})")
            for ptr in PTRS:
                point(fh, w, "ptr", core, FIXED_SIZE, ptr)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
