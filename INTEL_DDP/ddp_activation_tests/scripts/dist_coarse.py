#!/usr/bin/env python3
"""
Record the per-walk latency distribution of one coarse tool at one size, for
xor=0 and xor=1, over several runs, and overlay the two histograms.

Each run of a coarse tool times 1000 whole walks (after 50 warmup walks). With
its `raw` argument it also prints every walk's cycles per element. This script
runs the tool RUNS times per mode, alternating xor=0 / xor=1 so slow drift
(frequency, temperature, background load) hits both modes equally. It pools
all walks per mode and plots one histogram per mode, median marked:
  xor=0: canonical pointers -> the DMP can chase them
  xor=1: masked pointers    -> the DMP can't
Two separated humps = the DMP changes the speed of the whole walk.

Each value averages N loads, so the humps get close to bell-shaped at large N,
but expect a right tail (interrupts and other noise). The script plots the
real histogram rather than fitting a Gaussian.

Usage:
    python3 dist_coarse.py <core> <size>      # record, then plot
    python3 dist_coarse.py --plot <csv>       # re-plot a saved CSV
Data: results/dist_<tool>_n<size>_c<core>_<time>.csv next to this script
(cols: tool, size, core, run, xor, trial, per_elem); the plot is saved next to
it as .png and .pdf. Plotting needs matplotlib. Without it the CSV is still
saved, so you can record on the test machine and plot elsewhere with --plot.
sudo is optional; it only adds pin_cpu's nice(-20) boost (less noise).
Build the binaries first (`make` in INTEL_DDP/ddp_activation_tests).
"""
import csv, os, statistics, subprocess, sys, time

# ------------------------------------------------------------------ EDIT ME
HERE    = os.path.dirname(os.path.abspath(__file__))
TOOL    = "aop"          # "aop", "rand" or "indirect"
RUNS    = 20             # runs per xor mode; each run records 1000 walks
TIMEOUT = 600            # seconds allowed per run
CLIP    = (0.5, 99.5)    # plot x-range, in percentiles of all walks (outliers counted, not drawn)
# -------------------------------------------------------------------------

BINARIES = {"aop": "DMP_chase_aop_coarse_serial",
            "rand": "DMP_chase_linked_list_rand_coarse",
            "indirect": "indirect_coarse_serial"}
SUFFIX = "" if TOOL == "rand" else "_serial"   # names the CSV: dist_aop_serial_..., dist_rand_...
MODES = {0: ("xor=0  canonical pointers", "#2a78d6"),     # blue
         1: ("xor=1  masked pointers",    "#eb6834")}     # orange
INK, INK_2, GRID = "#0b0b0b", "#52514e", "#e4e3df"


def run_once(binary, core, size, xor):
    """Per-elem cycles of every recorded walk in one run, or None if it failed."""
    cmd = [binary, str(core), str(size), str(xor), "raw"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        print(f"    timeout: {' '.join(cmd)}")
        return None
    raw = [l for l in r.stdout.splitlines() if l.startswith("raw:")]
    if r.returncode != 0 or not raw:
        lines = (r.stderr + r.stdout).strip().splitlines()
        print(f"    failed (rc={r.returncode}): {' '.join(cmd)}: {lines[-1] if lines else ''}")
        return None
    if "WARNING: requested CPU" in r.stdout:
        print(f"    warning: pinning to core {core} did not take effect")
    return [float(v) for v in raw[0].split()[1:]]


def record(core, size):
    if TOOL not in BINARIES:
        raise SystemExit(f"TOOL must be one of {sorted(BINARIES)}")
    if core not in os.sched_getaffinity(0):
        raise SystemExit(f"core {core} not available; this machine allows {sorted(os.sched_getaffinity(0))}")
    binary = os.path.join(HERE, "..", BINARIES[TOOL] + ".out")
    if not os.access(binary, os.X_OK):
        raise SystemExit(f"{binary} not found; run `make` in INTEL_DDP/ddp_activation_tests first.")

    tool = TOOL + SUFFIX
    out_dir = os.path.join(HERE, "results")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, f"dist_{tool}_n{size}_c{core}_" + time.strftime("%Y%m%d_%H%M%S") + ".csv")
    print(f"{tool} size={size} core={core}: {RUNS} runs per xor mode -> {out}")

    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["tool", "size", "core", "run", "xor", "trial", "per_elem"])
        for run in range(RUNS):
            for xor in (0, 1):                       # alternate: drift hits both modes
                vals = run_once(binary, core, size, xor)
                if vals is None:
                    continue
                w.writerows([tool, size, core, run, xor, t, f"{v:.2f}"] for t, v in enumerate(vals))
                fh.flush()                           # keep data if interrupted
                print(f"  run {run + 1:>3}/{RUNS} xor={xor}: median {statistics.median(vals):8.1f} cyc/elem")
    return out


def load(path):
    vals, runs, meta = {0: [], 1: []}, {0: set(), 1: set()}, None
    with open(path, newline="") as fh:
        for row in csv.DictReader(fh):
            x = int(row["xor"])
            vals[x].append(float(row["per_elem"]))
            runs[x].add(row["run"])
            meta = meta or (row["tool"], row["size"], row["core"])
    return vals, {x: len(r) for x, r in runs.items()}, meta


def plot(path):
    vals, nruns, meta = load(path)
    if not vals[0] or not vals[1]:
        raise SystemExit(f"{path}: need data for both xor=0 and xor=1")
    tool, size, core = meta
    med = {x: statistics.median(v) for x, v in vals.items()}
    for x, v in vals.items():
        print(f"xor={x}: {len(v):>6} walks ({nruns[x]} runs)  median {med[x]:8.1f}  "
              f"mean {statistics.mean(v):8.1f}  stdev {statistics.stdev(v):7.1f} cyc/elem")
    print(f"median diff (xor1 - xor0): {med[1] - med[0]:.1f} cyc/elem")

    try:
        import matplotlib
        matplotlib.use("Agg")                        # no display needed
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError:
        print(f"matplotlib not installed; data is in {path}.\n"
              f"Plot it on any machine with matplotlib:  python3 dist_coarse.py --plot <that csv>")
        return

    both = np.array(vals[0] + vals[1])
    lo, hi = np.percentile(both, CLIP)
    bins = np.linspace(lo, hi, 81)
    hidden = int(((both < lo) | (both > hi)).sum())

    plt.rcParams.update({"font.size": 9, "axes.edgecolor": INK_2, "axes.labelcolor": INK,
                         "xtick.color": INK_2, "ytick.color": INK_2})
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    for x, (label, color) in MODES.items():
        v = np.array(vals[x])
        wts = np.full(len(v), 1.0 / len(v))          # y = fraction of that mode's walks
        ax.hist(v, bins=bins, weights=wts, histtype="stepfilled", color=color, alpha=0.18, lw=0)
        ax.hist(v, bins=bins, weights=wts, histtype="step", color=color, lw=2,
                label=f"{label}  (median {med[x]:.1f}, dashed)")
        ax.axvline(med[x], color=color, ls="--", lw=1.5)

    ax.set_xlabel("cycles per element (one whole walk / N)")
    ax.set_ylabel("fraction of walks")
    ax.set_title(f"{tool}, N={size}, core {core}: {nruns[0]}+{nruns[1]} runs, "
                 f"{len(vals[0])}+{len(vals[1])} walks\n"
                 f"median diff (xor1 - xor0) = {med[1] - med[0]:.1f} cyc/elem",
                 color=INK, fontsize=9, loc="left")
    ax.grid(axis="y", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.legend(frameon=False, loc="upper left", bbox_to_anchor=(0, -0.2), ncol=1, fontsize=8)
    if hidden:
        fig.text(0.99, 0.01, f"{hidden} outlier walks outside the {CLIP[0]}-{CLIP[1]} percentile range not drawn",
                 ha="right", va="bottom", color=INK_2, fontsize=7)
    fig.tight_layout()

    base = os.path.splitext(path)[0]
    for ext in (".png", ".pdf"):
        fig.savefig(base + ext, dpi=200, facecolor="white", bbox_inches="tight")
    print(f"plot: {base}.png and {base}.pdf")


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--plot":
        plot(args[1])
        return
    usage = f"usage: {sys.argv[0]} <core> <size>   |   {sys.argv[0]} --plot <csv>"
    if len(args) != 2:
        raise SystemExit(usage)
    try:
        core, size = int(args[0]), int(args[1])
    except ValueError:
        raise SystemExit(usage)
    plot(record(core, size))


if __name__ == "__main__":
    main()
