#!/usr/bin/env python3
"""Generate publication-grade 2-panel chart for EIP-8563 (KECCAKF1600, 0x21)
ZK-EVM DoS coupling (EIP-7667) and Hegota PQ calldata-floor dominance."""

from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets" / "eip8563_keccakf_analysis.png"
OUT.parent.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "axes.edgecolor": "#CBD5E1",
    "axes.linewidth": 0.9,
    "grid.color": "#E2E8F0",
    "grid.linestyle": "--",
    "grid.linewidth": 0.7,
})

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.8, 5.9), dpi=220)
fig.patch.set_facecolor("white")

# ---------------------------------------------------------------------------
# Panel A: 180M-gas Glamsterdam Block Worst-Case Keccak-f[1600] Permutations
# & leanVM M4 Max Keccak-GKR Proving Time (700,527 perms/s, CPU-only)
# ---------------------------------------------------------------------------
labels_a = [
    "KECCAK256\ncurrent (W=6)\n25.5 gas/perm",
    "KECCAKF1600\nprovisional (60)\n62.0 gas/perm",
    "5x ZK-EVM\ncoupled (126)\n128.0 gas/perm",
    "EIP-7667\ncoupled (253)\n255.0 gas/perm",
]
perms_m = [7.059, 2.903, 1.406, 0.706]  # millions of perms per 180M-gas block
leanvm_s = [p * 1e6 / 700_527 for p in perms_m]  # seconds on M4 Max CPU-only
colors_a = ["#94A3B8", "#2563EB", "#0EA5E9", "#059669"]

x_a = np.arange(len(labels_a))
bars_a = ax1.bar(x_a, perms_m, width=0.56, color=colors_a, edgecolor="#1E293B", linewidth=0.8, zorder=3)

ax1.set_title(
    "A. 180M-Gas Glamsterdam Block Worst-Case Keccak Ceiling\n(vs. leanVM M4 Max CPU-Only Keccak-GKR @ 700.5k perms/s)",
    fontsize=11.0, fontweight="bold", color="#0F172A", pad=12,
)
ax1.set_ylabel("Worst-Case Keccak-f[1600] Perms / 180M Block (Millions)", fontsize=9.8, color="#1E293B")
ax1.set_xticks(x_a)
ax1.set_xticklabels(labels_a, fontsize=8.8, color="#1E293B")
ax1.set_ylim(0, 8.6)
ax1.yaxis.grid(True, zorder=0)
ax1.spines["top"].set_visible(False)
ax1.spines["right"].set_visible(False)

for bar, p, sec in zip(bars_a, perms_m, leanvm_s):
    ax1.text(
        bar.get_x() + bar.get_width() / 2,
        p + 0.18,
        f"{p:.2f}M perms\n({sec:.2f}s GKR)",
        ha="center", va="bottom", fontsize=8.7, fontweight="bold", color="#0F172A",
    )

# Callout box highlighting the 2.43x safer today vs. 4.11x EIP-7667 bypass cliff
ax1.annotate(
    "Today (W=6): 60 gas is 2.43x SAFER\nthan KECCAK256.\n\nIf EIP-7667 (W=60) lands without\nraising 0x21: 60 gas BYPASSES\nEIP-7667 by 4.11x (2.90M vs 0.71M)!",
    xy=(1.28, 2.65),
    xytext=(1.75, 5.25),
    fontsize=8.3,
    color="#7F1D1D",
    bbox=dict(boxstyle="round,pad=0.5", facecolor="#FEF2F2", edgecolor="#DC2626", linewidth=1.0),
    arrowprops=dict(arrowstyle="->", color="#DC2626", lw=1.3, connectionstyle="arc3,rad=-0.18"),
    zorder=5,
)

# ---------------------------------------------------------------------------
# Panel B: Hegota PQ Workloads: Execution Gas / Glamsterdam 64 gas/B Floor
# across g_kf = 60, 126 (5x), and 253 (EIP-7667)
# ---------------------------------------------------------------------------
labels_b = [
    "SHAKE256-320\n32-lvl Merkle\n(32p, 1.35KB)",
    "leanSPHINCS-160\nSHAKE256 port\n(920p, 6.77KB)",
    "SLH-DSA-SHAKE\n128s (Yul)\n(2.17kp, 7.86KB)",
    "SLH-DSA-SHAKE\n192s (Yul)\n(3.12kp, 16.2KB)",
    "SLH-DSA-SHAKE\n256s (Yul)\n(4.48kp, 29.8KB)",
]
# Ratios: exec_gas / glamsterdam_calldata_floor (exact from Rust harness)
r60 = [6754 / 107528, 193200 / 445408, 584806 / 514784, 840087 / 1050336, 1205927 / 1918688]
r126 = [8866 / 107528, 253920 / 445408, 728290 / 514784, 1046205 / 1050336, 1501805 / 1918688]
r253 = [12930 / 107528, 370760 / 445408, 1004388 / 514784, 1442826 / 1050336, 2071146 / 1918688]

x_b = np.arange(len(labels_b))
w = 0.27

b1 = ax2.bar(x_b - w, r60, width=w, label="g_kf = 60 (EIP-8563 provisional)", color="#2563EB", edgecolor="#1E293B", linewidth=0.7, zorder=3)
b2 = ax2.bar(x_b, r126, width=w, label="g_kf = 126 (5x ZK-EVM coupled)", color="#0EA5E9", edgecolor="#1E293B", linewidth=0.7, zorder=3)
b3 = ax2.bar(x_b + w, r253, width=w, label="g_kf = 253 (EIP-7667 coupled)", color="#059669", edgecolor="#1E293B", linewidth=0.7, zorder=3)

ax2.axhline(1.0, color="#DC2626", linestyle="--", linewidth=1.4, zorder=4)
ax2.text(
    -0.38,
    1.10,
    "1.0x = Glamsterdam 64 gas/B floor\n(below line: execution is free on L1)",
    fontsize=8.0,
    fontweight="bold",
    color="#DC2626",
    bbox=dict(boxstyle="round,pad=0.3", facecolor="white", edgecolor="#FECACA", alpha=0.95),
    zorder=5,
)

ax2.set_title(
    "B. PQ Verifier Execution Gas vs. Glamsterdam Calldata Floor\n(Measured SHAKE256-320 EVM + 150/209 glue/perm Yul Verifiers)",
    fontsize=11.0, fontweight="bold", color="#0F172A", pad=12,
)
ax2.set_ylabel("Execution Gas / Calldata Floor Ratio (x)", fontsize=9.8, color="#1E293B")
ax2.set_xticks(x_b)
ax2.set_xticklabels(labels_b, fontsize=8.3, color="#1E293B")
ax2.set_ylim(0, 2.35)
ax2.yaxis.grid(True, zorder=0)
ax2.spines["top"].set_visible(False)
ax2.spines["right"].set_visible(False)
ax2.legend(loc="upper right", fontsize=8.2, frameon=True, facecolor="white", edgecolor="#CBD5E1")

for bars in (b1, b2, b3):
    for bar in bars:
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            h + 0.035,
            f"{h:.2f}x",
            ha="center", va="bottom", fontsize=6.9, fontweight="bold", color="#0F172A",
        )

fig.suptitle(
    "EIP-8563 (KECCAKF1600, 0x21): ZK-EVM Coupling Invariant (g_kf >= ceil(17W/4) - 2) & Hegota PQ Sensitivity",
    fontsize=12.4, fontweight="bold", color="#0F172A", y=0.985,
)
plt.tight_layout(rect=[0, 0, 1, 0.94])
fig.savefig(OUT, dpi=220, facecolor="white")
print("Saved chart to", OUT)
