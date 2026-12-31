"""Computes the energy table of the paper from review_energy_pairs.csv (E = 3.3 V x mean current x time of one run)."""
import csv
from pathlib import Path
from statistics import mean

HZ = {"16mhz": 16e6, "120mhz": 120e6}
g = {}
for r in csv.DictReader(open(Path(__file__).resolve().parent / "review_energy_pairs.csv")):
    g.setdefault((r["clock"], r["operation"], r["variant"], r["turn"]), []).append(r)


def turn(rs):
    ma = mean(float(r["current_mA"]) for r in rs)
    cyc = sum(int(r["cycles_total"]) for r in rs) / sum(int(r["runs"]) for r in rs) - int(rs[0]["copy_cycles_subtracted"])
    return ma, cyc, 3.3 * ma * cyc / HZ[rs[0]["clock"]] * 1e3


print("clock,operation,current_ref_mA,current_dpsi_mA,energy_ref_uJ,energy_dpsi_uJ,energy_saved_%,time_saved_%")
for c, o in dict.fromkeys(k[:2] for k in g):
    a, b = ([mean(x) for x in zip(*(turn(v) for k, v in g.items() if k[:3] == (c, o, p)))] for p in ("ref", "dpsi"))
    print(f"{c},{o},{a[0]:.3f},{b[0]:.3f},{a[2]:.2f},{b[2]:.2f},{100 * (1 - b[2] / a[2]):.1f},{100 * (1 - b[1] / a[1]):.1f}")
