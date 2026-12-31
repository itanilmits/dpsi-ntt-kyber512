"""Extra board measurements for the TCSST revision. Copy this folder to DPSINTT\\cortex_m4\\board_review and run it with
the same Python that you used for run_dpsintt_board.py:

    ..\\..\\..\\.venv-qiskit\\Scripts\\python.exe run_review_board.py            (all tests, no meter needed)
    ..\\..\\..\\.venv-qiskit\\Scripts\\python.exe run_review_board.py --ct       (only the timing-leak test)
    ..\\..\\..\\.venv-qiskit\\Scripts\\python.exe run_review_board.py --energy   (needs a DC milliampere meter on JP5)
        options: --clock 16mhz|120mhz  --variant ref|dpsi  --ops invbked  --reps 5  --settle 5  --selftest
    ..\\..\\..\\.venv-qiskit\\Scripts\\python.exe run_review_board.py --energy-pairs     (the two programs alternately; used in the paper)
    ..\\..\\..\\.venv-qiskit\\Scripts\\python.exe run_review_board.py --energy-summary   (summaries from saved readings)

Results go to DPSINTT\\cortex_m4\\results_review\\."""
import csv
import math
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "board"))
import run_dpsintt_board as rd                                       # noqa: E402

bb, rb = rd.bb, rd.rb
rd.HERE, rd.BUILD = HERE, HERE / "build"
RES = HERE.parent / "results_review"
HZ = {"16mhz": 16e6, "120mhz": 120e6}
VDD = 3.3


def units(variant, clock, energy=False, ct=False):
    base = [x for x in ORIG(variant, clock) if x[0].name not in ("dpsintt_board_main.c", "kat_main.c")]
    return base + [(HERE / "dpsintt_review_main.c", ["-std=gnu99", f'-DVARIANT="{variant}"'] + (["-DENERGY"] if energy else []) + (["-DCTONLY"] if ct else []))]


ORIG = rd.units


def signed(h):
    v = int(h, 16)
    return v - (1 << 64) if v >> 63 else v


def moments(n, base, s, q):
    mean = base + s / n
    return mean, math.sqrt(max(0.0, (q - s * s / n) / (n - 1)))


def parse(lines):
    stat, ct = {}, {}
    for l in lines:
        p = l.split(",")
        if p[0] == "S":
            n, mn, p50, p95, p99, mx, base = map(int, p[2:9])
            mean, sd = moments(n, base, signed(p[9]), int(p[10], 16))
            stat[p[1]] = dict(n=n, min=mn, median=p50, p95=p95, p99=p99, max=mx, mean=mean, sd=sd,
                              ci95_half_width=1.962 * sd / math.sqrt(n))
        elif p[0] == "T":
            n, mn, mx, base = map(int, p[3:7])
            ct.setdefault(p[1], {})[int(p[2])] = (n, mn, mx, *moments(n, base, signed(p[7]), int(p[8], 16)))
    return stat, ct


def welch(a, b):
    d = math.sqrt(a[4] ** 2 / a[0] + b[4] ** 2 / b[0])
    return 0.0 if a[3] == b[3] else (float("inf") if d == 0 else (a[3] - b[3]) / d)


def wcsv(name, rows):
    with open(RES / name, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def summarise(logs):
    s_rows, t_rows, sp = [], [], []
    for (v, c), lines in logs.items():
        if "CHECK PASS" not in lines:
            sys.exit(f"{v} {c}: the board check did not pass")
        stat, ct = parse(lines)
        for k, r in stat.items():
            s_rows.append({"variant": v, "clock": c, "name": k, **{a: round(b, 2) for a, b in r.items()}})
        for k, r in ct.items():
            t = welch(r[0], r[1])
            t_rows.append({"variant": v, "clock": c, "name": k, "n_fixed": r[0][0], "n_random": r[1][0],
                           "min": min(r[0][1], r[1][1]), "max": max(r[0][2], r[1][2]),
                           "mean_fixed": round(r[0][3], 3), "mean_random": round(r[1][3], 3), "welch_t": round(t, 3),
                           "below_4.5": abs(t) < 4.5})
    for c in HZ:
        a, b = (parse(logs[v, c])[0] for v in ("ref", "dpsi"))
        for k in a:
            r = a[k]["mean"] / b[k]["mean"]
            e = 1.962 * r * math.sqrt((a[k]["sd"] / a[k]["mean"]) ** 2 / a[k]["n"] + (b[k]["sd"] / b[k]["mean"]) ** 2 / b[k]["n"])
            sp.append({"clock": c, "name": k, "speedup_of_means": round(r, 4), "ci95_low": round(r - e, 4), "ci95_high": round(r + e, 4)})
    wcsv("review_statistics.csv", s_rows)
    wcsv("review_timing_leak_test.csv", t_rows)
    wcsv("review_speedup_ci.csv", sp)
    for r in t_rows:
        print(r)
    for r in sp:
        print(r)


EOPS = {"i": "idle_busy_loop", "n": "poly_ntt", "v": "invntt", "b": "basemul_acc_k2",
        "k": "kem_keygen", "e": "kem_encaps", "d": "kem_decaps"}
METER_ERR_MA = 0.5                     # 200 mA DC range: about +-0.5 mA


def arg(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def ask_mA(prompt):
    while True:
        t = input(prompt).strip().replace(",", ".")
        try:
            return float(t)
        except ValueError:
            print("      please type a number, for example 13.4")


def energy(port):
    """Meter stays in JP5 the whole time (the board is powered through it, flashing works through it too).
    For every firmware and operation: REPS times { start the operation, wait SETTLE s, you type the reading, stop }.
    Every reading is appended to review_energy_readings.csv at once; summaries are rewritten after each firmware."""
    import serial
    reps, settle = int(arg("--reps", 5)), float(arg("--settle", 5))
    variants = [arg("--variant", None)] if "--variant" in sys.argv else rd.VARIANTS
    clocks = [arg("--clock", None)] if "--clock" in sys.argv else list(rd.CLOCKS)
    ops = {k: EOPS[k] for k in arg("--ops", "".join(EOPS))}
    selftest = "--selftest" in sys.argv          # no meter: check the serial flow only, readings = 0
    if selftest:
        reps, settle = 1, 1.0
    rd.BUILD = HERE / "build_energy"
    rd.units = lambda a, b: units(a, b, energy=True)
    raw = RES / ("selftest_energy_readings.csv" if selftest else "review_energy_readings.csv")
    fields = ["variant", "clock", "operation", "reading", "current_mA", "runs", "cycles_total", "copy_cycles_subtracted",
              "cycles_per_run"]
    old = [r for r in csv.DictReader(open(raw))] if raw.exists() else []
    print(f"\nMeter: DC mA, 200m range, on JP5. Keep the two clips apart. {reps} readings per operation, "
          f"type each one about {settle:.0f} s after the prompt appears.\n")
    for v in variants:
        for c in clocks:
            # a rerun replaces only the operations that are measured again
            old = [r for r in old if not (r["variant"] == v and r["clock"] == c and r["operation"] in ops.values())]
            elf = rd.build(v, c)
            rb.flash(elf.with_suffix(".bin"))
            time.sleep(2)
            new = []
            with serial.Serial(rb.find_port(), 115200, timeout=1) as s:
                t0, copy = time.time(), 0
                while True:
                    l = s.readline().decode("ascii", "replace").strip()
                    if l == "READY":
                        s.write(b"s")
                    if l.startswith("#COPY,"):
                        copy = int(l.split(",")[1])
                        print(f"  512-byte input copy before poly_ntt / invntt: {copy} cycles (subtracted)")
                    if l.startswith("#ENERGY"):
                        print(" ", l)
                        break
                    if time.time() - t0 > 30:
                        sys.exit("no answer from the board - press the black RESET button and run again")
                for k, name in ops.items():
                    rep = 1
                    while rep <= reps:
                        while s.readline().decode("ascii", "replace").strip() != "#SELECT":
                            pass
                        s.write(k.encode())
                        time.sleep(settle)
                        ma = 0.0 if selftest else ask_mA(f"  [{v} {c}] {name}  reading {rep}/{reps}  -> mA: ")
                        s.write(b".")
                        while not (l := s.readline().decode("ascii", "replace").strip()).startswith("E,"):
                            pass
                        _, _, n, tot = l.split(",")
                        n, tot = int(n), int(tot, 16)
                        if tot >= 59.5 * HZ[c]:          # the operation had stopped by itself: the meter showed the waiting board
                            print("      TOO LATE - this number is NOT saved. Same reading again: look at the meter now.")
                            continue
                        cp = copy if k in "nv" else 0
                        new.append({"variant": v, "clock": c, "operation": name, "reading": rep, "current_mA": ma,
                                    "runs": n, "cycles_total": tot, "copy_cycles_subtracted": cp,
                                    "cycles_per_run": round(tot / n - cp, 1)})
                        rep += 1
                        if selftest:
                            print("   ", new[-1])
                s.write(b"q")
            old += [{k_: str(x) for k_, x in r.items()} for r in new]
            with open(raw, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=fields)
                w.writeheader()
                w.writerows(old)
            if not selftest:
                energy_summary(old)
    if not selftest:
        print("\nDone. Results:", RES / "review_energy.csv", "and", RES / "review_energy_ref_vs_dpsi.csv")


def energy_pairs(port):
    """--energy-pairs: the two programs are measured alternately (ref, dpsi, dpsi, ref), so that a slow drift of the meter or
    the board affects both alike. 2 readings per operation and turn. Every reading is saved at once in
    review_energy_pairs.csv; after a stop the same command goes on where it ended."""
    import serial
    raw = RES / "review_energy_pairs.csv"
    fields = ["time", "clock", "turn", "variant", "operation", "reading", "current_mA", "runs", "cycles_total", "copy_cycles_subtracted"]
    done = list(csv.DictReader(open(raw))) if raw.exists() else []
    plan = [("16mhz", "invbked"), ("120mhz", "iked")]
    total, reps, settle = sum(4 * 2 * len(o) for _, o in plan), 2, float(arg("--settle", 8))
    have = {(d["clock"], int(d["turn"]), d["operation"], int(d["reading"])) for d in done}
    rd.BUILD = HERE / "build_energy"
    rd.units = lambda a, b: units(a, b, energy=True)
    print(f"\n{total} readings, {len(have)} already saved. Wait until the number is steady, then type it.\n")
    for c, ops in plan:
        for turn, v in enumerate(("ref", "dpsi", "dpsi", "ref"), 1):
            todo = [(k, n) for k in ops for n in range(1, reps + 1) if (c, turn, EOPS[k], n) not in have]
            if not todo:
                continue
            elf = rd.build(v, c)
            rb.flash(elf.with_suffix(".bin"))
            time.sleep(2)
            with serial.Serial(rb.find_port(), 115200, timeout=1) as s:
                t0, copy = time.time(), 0
                while True:
                    l = s.readline().decode("ascii", "replace").strip()
                    if l == "READY":
                        s.write(b"s")
                    if l.startswith("#COPY,"):
                        copy = int(l.split(",")[1])
                    if l.startswith("#ENERGY"):
                        if f"variant={v} " not in l + " ":
                            sys.exit(f"wrong program on the board: {l}")
                        break
                    if time.time() - t0 > 30:
                        sys.exit("no answer from the board - press the black RESET button and run again")
                while todo:
                    k, n_ = todo[0]
                    while s.readline().decode("ascii", "replace").strip() != "#SELECT":
                        pass
                    s.write(k.encode())
                    time.sleep(settle)
                    ma = ask_mA(f"  ({len(have) + 1}/{total}) [{c}, turn {turn}, {v}] {EOPS[k]}  -> mA: ")
                    s.write(b".")
                    while not (l := s.readline().decode("ascii", "replace").strip()).startswith("E,"):
                        pass
                    _, _, n, tot = l.split(",")
                    n, tot = int(n), int(tot, 16)
                    if tot >= 59.5 * HZ[c]:
                        print("      TOO LATE - this number is NOT saved. Same reading again: look at the meter now.")
                        continue
                    new = not raw.exists()
                    with open(raw, "a", newline="") as f:
                        w = csv.writer(f)
                        if new:
                            w.writerow(fields)
                        w.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), c, turn, v, EOPS[k], n_, ma, n, tot, copy if k in "nv" else 0])
                    have.add((c, turn, EOPS[k], n_))
                    todo.pop(0)
                s.write(b"q")
    print("\nALL DONE. Saved in", raw)


def energy_summary(raw):
    """review_energy.csv (one row per firmware and operation) and review_energy_ref_vs_dpsi.csv."""
    from statistics import mean, stdev
    groups = {}
    for r in raw:
        groups.setdefault((r["variant"], r["clock"], r["operation"]), []).append(r)
    summ = {}
    for (v, c, op), rs in groups.items():
        ma = [float(r["current_mA"]) for r in rs]
        cyc = sum(int(r["cycles_total"]) for r in rs) / sum(int(r["runs"]) for r in rs) - int(rs[0]["copy_cycles_subtracted"])
        t = cyc / HZ[c]
        summ[v, c, op] = {"variant": v, "clock": c, "operation": op, "readings": len(ma),
                          "current_mA_mean": round(mean(ma), 3), "current_mA_sd": round(stdev(ma), 3) if len(ma) > 1 else 0.0,
                          "current_mA_min": min(ma), "current_mA_max": max(ma), "supply_V": VDD,
                          "power_mW": round(VDD * mean(ma), 3), "cycles_per_run": round(cyc, 1),
                          "time_per_run_us": round(t * 1e6, 3),
                          "energy_per_run_uJ": round(VDD * mean(ma) * 1e-3 * t * 1e6, 4),
                          "energy_meter_error_uJ": round(VDD * METER_ERR_MA * 1e-3 * t * 1e6, 4)}
    for (v, c, op), r in summ.items():         # energy above the CPU-busy baseline of the same firmware
        idle = summ.get((v, c, EOPS["i"]))
        r["energy_above_idle_uJ"] = (round(VDD * (r["current_mA_mean"] - idle["current_mA_mean"]) * 1e-3 * r["time_per_run_us"], 4)
                                     if idle and op != EOPS["i"] else "")
    rows = sorted(summ.values(), key=lambda r: (r["clock"], list(EOPS.values()).index(r["operation"]), r["variant"]))
    wcsv("review_energy.csv", rows)
    cmp = []
    for c in HZ:
        for op in EOPS.values():
            a, b = summ.get(("ref", c, op)), summ.get(("dpsi", c, op))
            if not (a and b):
                continue
            di = b["current_mA_mean"] - a["current_mA_mean"]
            ea, eb = a["energy_per_run_uJ"], b["energy_per_run_uJ"]
            ta, tb = a["time_per_run_us"], b["time_per_run_us"]
            ia, ib = a["current_mA_mean"], b["current_mA_mean"]
            e = METER_ERR_MA
            lo = ((ia - e) * ta) / ((ib + e) * tb) if ib + e > 0 else float("nan")
            hi = ((ia + e) * ta) / ((ib - e) * tb) if ib - e > 0 else float("inf")
            cmp.append({"clock": c, "operation": op, "current_ref_mA": ia, "current_dpsi_mA": ib,
                        "current_difference_mA": round(di, 3),
                        "current": "about the same" if abs(di) < METER_ERR_MA else ("dpsi higher" if di > 0 else "dpsi lower"),
                        "time_ref_us": ta, "time_dpsi_us": tb, "speedup_time": round(ta / tb, 4),
                        "energy_ref_uJ": ea, "energy_dpsi_uJ": eb,
                        "energy_ratio_ref_over_dpsi": round(ea / eb, 4) if eb else "",
                        "ratio_low_meter_error": round(lo, 4), "ratio_high_meter_error": round(hi, 4),
                        "energy_saving_percent": round(100 * (1 - eb / ea), 2) if ea else ""})
    if cmp:
        wcsv("review_energy_ref_vs_dpsi.csv", cmp)
        for r in cmp:
            print(f"  {r['clock']:6} {r['operation']:15} I {r['current_ref_mA']:.2f} -> {r['current_dpsi_mA']:.2f} mA ({r['current']}), "
                  f"E {r['energy_ref_uJ']:.3f} -> {r['energy_dpsi_uJ']:.3f} uJ, ratio {r['energy_ratio_ref_over_dpsi']}")


def main():
    RES.mkdir(exist_ok=True)
    port = None if "--no-run" in sys.argv else rb.find_port()
    if "--energy-summary" in sys.argv:          # recompute the two summaries from the saved readings
        return energy_summary(list(csv.DictReader(open(RES / "review_energy_readings.csv"))))
    if "--energy-pairs" in sys.argv:
        return energy_pairs(port)
    if "--energy" in sys.argv:
        return energy(port)
    logs = {}
    for v in rd.VARIANTS:
        for c in rd.CLOCKS:
            log = RES / f"review_{v}_{c}.log"
            ctlog = RES / f"review_ct_{v}_{c}.log"
            only = "--ct" in sys.argv
            if port:
                rd.units = lambda a, b: units(a, b, ct=only)
                elf = rd.build(v, c)
                print(f"\n=== {v} {c}: running on {port}")
                rb.flash(elf.with_suffix(".bin"))
                (ctlog if only else log).write_text("\n".join(rb.capture(port, timeout=5400)) + "\n")
            logs[v, c] = log.read_text().splitlines()
            if ctlog.exists():         # the separate timing-leak run replaces the T lines
                t = ctlog.read_text().splitlines()
                if "CHECK PASS" not in t:
                    sys.exit(f"{v} {c}: the board check did not pass")
                logs[v, c] = [l for l in logs[v, c] if not l.startswith("T,")] + [l for l in t if l.startswith("T,")]
    summarise(logs)
    print("\nDone. Please send the folder", RES)


if __name__ == "__main__":
    main()
