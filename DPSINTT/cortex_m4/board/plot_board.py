"""Figure: DPSI-NTT v2 speed-up over the PQClean reference on the real NUCLEO-L4R5ZI vs the emulator.
Reads ..\\results_board\\board_ref_vs_dpsi.csv, writes ..\\results_board\\graphs\\board_speedup.png/.pdf"""
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt                                       # noqa: E402

RES = Path(__file__).resolve().parent.parent / "results_board"
LABEL = {"ntt_raw": "Forward NTT", "poly_ntt": "Forward NTT + output reduce", "invntt": "Inverse NTT",
         "basemul_acc_k2": "Base mult. + accumulate (k=2)", "poly_mul_k2_full": "Full product row (k=2)",
         "kem_keygen": "ML-KEM-512 keygen", "kem_encaps": "ML-KEM-512 encaps", "kem_decaps": "ML-KEM-512 decaps"}
SERIES = [("speedup_16mhz", "Board, 16 MHz, 0 wait states", "#0072B2"),
          ("speedup_120mhz", "Board, 120 MHz, 5 wait states + ART cache", "#E69F00"),
          ("speedup_emulator_mid", "Emulator estimate (Unicorn, mid model)", "#8C8C8C")]

rows = list(csv.DictReader(open(RES / "board_ref_vs_dpsi.csv")))[::-1]
fig, ax = plt.subplots(figsize=(7.2, 4.6), dpi=200)
h = 0.26
for k, (col, name, color) in enumerate(SERIES):
    for i, r in enumerate(rows):
        if not r[col]:
            continue
        v = float(r[col])
        y = i + (1 - k) * h
        ax.barh(y, v - 1, left=1, height=h - 0.03, color=color, label=name)
        if k < 2:
            ax.text(v + 0.015, y, f"{v:.2f}x", va="center", fontsize=6.5, color="#333333")
ax.axvline(1, color="#333333", lw=0.8)
ax.set_yticks(range(len(rows)), [LABEL[r["name"]] for r in rows], fontsize=8)
ax.set_xlabel("Speed-up of DPSI-NTT v2 over the PQClean reference C (cycles ref / cycles DPSI)", fontsize=8)
ax.set_xlim(1, 2.2)
ax.tick_params(axis="x", labelsize=7)
ax.grid(axis="x", color="#DDDDDD", lw=0.5)
ax.set_axisbelow(True)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
hs, ls = ax.get_legend_handles_labels()
seen = {}
for hh, ll in zip(hs, ls):
    seen.setdefault(ll, hh)
ax.legend(seen.values(), seen.keys(), fontsize=7, loc="lower right", frameon=False)
ax.set_title("Kyber-512 on a real STM32L4R5ZI (Cortex-M4): DPSI-NTT v2 vs reference", fontsize=9)
fig.tight_layout()
(RES / "graphs").mkdir(parents=True, exist_ok=True)
fig.savefig(RES / "graphs" / "board_speedup.png")
fig.savefig(RES / "graphs" / "board_speedup.pdf")
print("wrote", RES / "graphs" / "board_speedup.png")
