#!/usr/bin/env python3
"""Coarse-test figure: xor=0 speedup per configuration on the Core Ultra 5 235 (dist_* data)."""
import csv, glob, os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "results")         # scripts/results/ (holds core_ultra5_235/; git-ignored)
OUT = os.path.join(HERE, "..", "images")

INK, INK_2, GRID = "#0b0b0b", "#52514e", "#e4e3df"
MACHINES = {"core_ultra5_235": "Core Ultra 5 235"}
TOOLS = {"aop_serial": "AoP serial", "indirect_serial": "indirect serial", "rand": "linked list",
         "aop": "AoP parallel"}

plt.rcParams.update({"font.size": 9, "axes.edgecolor": INK_2, "axes.labelcolor": INK,
                     "xtick.color": INK_2, "ytick.color": INK_2, "axes.titlesize": 9})


def style(ax, grid_axis="x"):
    ax.grid(axis=grid_axis, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)


def load(path):
    """-> meta, {xor: {run: np.array(per_elem in trial order)}}"""
    runs, meta = {0: {}, 1: {}}, None
    with open(path) as fh:
        for r in csv.DictReader(fh):
            meta = (r["tool"], int(r["size"]), int(r["core"]))
            runs[int(r["xor"])].setdefault(int(r["run"]), []).append(float(r["per_elem"]))
    return meta, {x: {k: np.array(v) for k, v in d.items()} for x, d in runs.items()}


files = []
for m in MACHINES:
    for f in sorted(glob.glob(os.path.join(DATA, m, "dist_*.csv"))):
        meta, runs = load(f)
        if meta:
            files.append((m, meta, runs, os.path.basename(f)))

# ---------- speedup at xor=0 per config, paired by run, 95% CI ----------
rows = []
for m, (tool, n, core), runs, fn in files:
    if tool == "aop":                         # parallel build: insensitive by design
        continue
    d = [100 * (np.median(runs[1][k]) - np.median(runs[0][k])) / np.median(runs[1][k])
         for k in runs[0] if k in runs[1]]
    d = np.array(d)
    rows.append((m, tool, n, core, d.mean(), 1.96 * d.std(ddof=1) / np.sqrt(len(d)), fn))
order = {"aop_serial": 0, "indirect_serial": 1, "rand": 2}
fig, ax = plt.subplots(1, 1, figsize=(4.6, 4.6))
for m in MACHINES:
    rr = sorted([r for r in rows if r[0] == m], key=lambda r: (order[r[1]], r[2], r[3], r[6]))
    seen = {}
    labels = []
    for i, (_, tool, n, core, mean, ci, fn) in enumerate(rr):
        key = (tool, n, core)
        seen[key] = seen.get(key, 0) + 1
        dup = sum(1 for r in rr if (r[1], r[2], r[3]) == key) > 1
        labels.append(f"{TOOLS[tool]}  N={n}  core {core}" + (f"  #{seen[key]}" if dup else ""))
        ax.plot([mean - ci, mean + ci], [i, i], color=INK_2, lw=2, solid_capstyle="round")
        ax.plot(mean, i, "o", color=INK, ms=5)
    ax.axvline(0, color=INK_2, lw=1, ls="--")
    ax.set_yticks(range(len(rr)))
    ax.set_yticklabels(labels, fontsize=8)
    ax.invert_yaxis()
    ax.set_title(MACHINES[m], loc="left", color=INK)
    ax.set_xlabel("xor=0 speedup (%)")
    style(ax)
ax.set_xlim(-25, 25)
fig.suptitle("Median per-run speedup at xor=0, mean ± 95% CI over 20 paired runs\n"
             "(0 = no effect; CIs are narrower than the dots; a DMP that prefetched\n"
             "most targets would sit far off the right edge, at roughly +50% or more)",
             x=0.01, ha="left", fontsize=9, color=INK)
fig.tight_layout()
fig.savefig(os.path.join(OUT, "ultra5_coarse_speedup.png"), dpi=200, facecolor="white", bbox_inches="tight")

for r in rows:
    print("%-16s %-16s N=%-5d core %-3d speedup %6.2f%% ± %5.2f  %s" % r)
