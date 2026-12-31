"""DPSINTT on the real NUCLEO-L4R5ZI: Real Kyber-512 (PQClean reference C) vs Kyber-512 with DPSI-NTT v2.

Builds 4 firmwares (ref / dpsi  x  16 MHz 0 WS / 120 MHz 5 WS + ART caches), flashes each by
drag-and-drop, captures the serial output and writes ..\\results_board\\:
    board_<variant>_<clock>.log       raw serial output
    board_correctness.csv             KAT vs QEMU, on-board polynomial checks, KEM decaps / rejection
    board_cycles.csv                  DWT cycles (min / median / max of 101) and time in us
    board_ref_vs_dpsi.csv             speed-up per function and KEM operation, board vs emulator
    board_vs_emulator.csv             16 MHz board cycles vs Unicorn estimate (low / mid / high)
    board_stack.csv                   stack high-water marks vs emulator
    board_code_size.csv               firmware and NTT function sizes
    graphs\\board_speedup.png

    ..\\..\\..\\.venv-qiskit\\Scripts\\python.exe run_dpsintt_board.py [--no-build] [--no-run]
"""
import csv
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CM4 = HERE.parent
ROOT = CM4.parent.parent
NUC = ROOT / "NUCLEO_L4R5ZI"
sys.path.insert(0, str(NUC))
import build_board as bb                                              # noqa: E402
import run_board as rb                                                # noqa: E402

dpb = bb.dpb
BUILD = HERE / "build"
RES = CM4 / "results_board"
EMU = CM4 / "results"
VARIANTS = ["ref", "dpsi"]
CLOCKS = {"16mhz": [], "120mhz": ["-DCLOCK_120MHZ"]}
LABEL = {"ref": "Real Kyber-512 (PQClean reference C)", "dpsi": "Kyber-512 with DPSI-NTT v2"}
CLOCK_LABEL = {"16mhz": "16 MHz, 0 wait states", "120mhz": "120 MHz, 5 wait states + ART cache"}
EMU_FUNC = {"ntt_raw": "NTT (forward, raw)", "poly_ntt": "poly_ntt (forward + output reduction)",
            "invntt": "inverse NTT (incl. scaling)", "basemul_acc_k2": "base multiplication + accumulate, k = 2"}
EMU_KEM = {"kem_keygen": "keygen", "kem_encaps": "encaps", "kem_decaps": "decaps"}
NAMES = ["ntt_raw", "poly_ntt", "invntt", "basemul_acc_k2", "poly_mul_k2_full",
         "kem_keygen", "kem_encaps", "kem_decaps"]


def units(variant, clock):
    kem = [(CM4 / "dpsi" / f.name if variant == "dpsi" and f.name in dpb.DPSI_FILES else f, ["-std=c99"])
           for f in sorted(dpb.KEM.glob("*.c"))]
    return kem + [
        (dpb.PQ / "common" / "fips202.c", ["-std=c99"]),
        (CM4 / "app" / "kat_main.c", ["-std=c99", "-Dmain=kat_main", f'-DVARIANT="{variant}"']),
        (NUC / "platform" / "platform_nucleo.c", ["-std=gnu99", *CLOCKS[clock]]),
        (HERE / "dpsintt_board_main.c", ["-std=gnu99", f'-DVARIANT="{variant}"']),
    ]


def build(variant, clock):
    name = f"dpsintt_{variant}_{clock}"
    obj = BUILD / f"obj_{name}"
    obj.mkdir(parents=True, exist_ok=True)
    objs = []
    for src, flags in units(variant, clock):
        o = obj / (src.parent.name + "_" + src.name + ".o")
        r = bb.run([dpb.CC, *bb.BASE, *flags, *bb.INC, "-c", str(src), "-o", str(o)])
        for line in r.stderr.splitlines():
            if "warning" in line:
                print("  ", line)
        objs.append(str(o))
    elf = BUILD / f"{name}.elf"
    bb.run([dpb.CC, *dpb.CPU, *objs, "-nostartfiles", "-T", str(NUC / "platform" / "stm32l4r5zi.ld"),
            "--specs=nano.specs", "--specs=nosys.specs",
            f"-Wl,--gc-sections,-Map={BUILD / (name + '.map')}", "-o", str(elf)])
    bb.run([bb.OBJCOPY, "-O", "binary", str(elf), str(elf.with_suffix(".bin"))])
    (BUILD / f"{name}.lst").write_text(bb.run([dpb.OBJDUMP, "-d", "--no-show-raw-insn", str(elf)]).stdout)
    print(f"built {name}: " + bb.run([dpb.SIZE, str(elf)]).stdout.strip().splitlines()[-1])
    return elf


def code_size(elf):
    text, data, bss = (int(x) for x in bb.run([dpb.SIZE, str(elf)]).stdout.splitlines()[-1].split()[:3])
    nm = bb.run([dpb.tool("arm-none-eabi-nm"), "-S", "--size-sort", str(elf)]).stdout
    sym = {}
    for line in nm.splitlines():
        p = line.split()
        if len(p) == 4:
            sym[p[3]] = int(p[1], 16)
    g = lambda s: sym.get("PQCLEAN_MLKEM512_CLEAN_" + s, 0)            # noqa: E731
    return {"flash_bytes": text + data, "ram_static_bytes": data + bss, "ntt_bytes": g("ntt"),
            "invntt_bytes": g("invntt"), "basemul_bytes": g("basemul"),
            "polyvec_basemul_acc_bytes": g("polyvec_basemul_acc_montgomery")}


def parse(lines, variant):
    out = {"poly": {}, "peak": {}, "bench": {}, "stack": {}}
    for l in lines:
        p = l.split(",")
        if p[0] == "POLY":
            out["poly"][p[1]] = (int(p[2]), int(p[3]))
        elif p[0] == "PEAK":
            out["peak"][p[1]] = int(p[2])
        elif p[0] == "KEM":
            out["kem"] = tuple(int(x) for x in p[1:4])
        elif p[0] == "BENCH":
            out["bench"][p[1]] = tuple(int(x) for x in p[2:6])
        elif p[0] == "STACK":
            out["stack"][p[1]] = int(p[2])
    out["exit"] = int(next(l for l in lines if l.startswith("#EXIT")).split()[1])
    out["check"] = "CHECK PASS" in lines
    out["acr"] = next(l for l in lines if l.startswith("#FLASH_ACR")).split()[1]
    out["overhead"] = int(next(l for l in lines if l.startswith("#OVERHEAD")).split()[1])
    kat = lines[lines.index("#KAT") + 1:lines.index("#POLY")]
    emu = [l.rstrip() for l in (EMU / f"qemu_{variant}.log").read_text().splitlines()]
    emu = [l for l in emu if l and not l.startswith("exit")]
    out["kat_lines"] = len(kat)
    out["kat_identical"] = kat == emu
    out["kat_pass"] = "RESULT PASS" in kat
    return out


def wcsv(path, rows_):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows_[0]))
        w.writeheader()
        w.writerows(rows_)


def analyse(res, sizes):
    hz = {"16mhz": 16e6, "120mhz": 120e6}
    corr, cyc, sp, cmp_, stk, cs = [], [], [], [], [], []
    for (v, c), r in res.items():
        corr.append({"variant": LABEL[v], "clock": CLOCK_LABEL[c], "flash_acr": r["acr"],
                     "kat_tests": 25, "kat_lines_identical_to_qemu": r["kat_identical"], "kat_result_pass": r["kat_pass"],
                     "poly_mul_k2_tests": r["poly"]["mul_k2"][0], "poly_mul_k2_exact": r["poly"]["mul_k2"][1],
                     "ntt_invntt_roundtrip_tests": r["poly"]["ntt_inv_roundtrip"][0],
                     "ntt_invntt_roundtrip_exact": r["poly"]["ntt_inv_roundtrip"][1],
                     "roundtrip_unreduced_input_exact_info": r["poly"]["ntt_inv_roundtrip_unreduced_input"][1],
                     "peak_abs_after_poly_ntt": r["peak"]["after_poly_ntt"],
                     "peak_abs_after_basemul_acc": r["peak"]["after_basemul_acc"],
                     "peak_abs_after_invntt": r["peak"]["after_invntt"],
                     "kem_tests": r["kem"][0], "kem_decaps_ok": r["kem"][1], "kem_tampered_rejected": r["kem"][2],
                     "all_checks_pass": r["check"] and r["exit"] == 0})
        for n in NAMES:
            mn, md, mx = r["bench"][n][1:]
            cyc.append({"variant": LABEL[v], "clock": CLOCK_LABEL[c], "name": n, "runs": r["bench"][n][0],
                        "cycles_min": mn, "cycles_median": md, "cycles_max": mx,
                        "time_us_median": round(md / hz[c] * 1e6, 1)})
    emu_f = {(r["variant"], r["function"]): r for r in csv.DictReader(open(EMU / "m4_functions.csv"))}
    emu_k = {(r["variant"], r["operation"]): r for r in csv.DictReader(open(EMU / "m4_kem.csv"))}

    def emu_row(v, n):
        return emu_f.get((LABEL[v], EMU_FUNC.get(n))) or emu_k.get((LABEL[v], EMU_KEM.get(n)))

    for n in NAMES:
        row = {"name": n}
        for c in CLOCKS:
            a, b = res[("ref", c)]["bench"][n][2], res[("dpsi", c)]["bench"][n][2]
            row[f"ref_cycles_{c}"], row[f"dpsi_cycles_{c}"] = a, b
            row[f"speedup_{c}"] = round(a / b, 3)
            row[f"saved_us_{c}"] = round((a - b) / hz[c] * 1e6, 1)
        er, ed = emu_row("ref", n), emu_row("dpsi", n)
        row["speedup_emulator_mid"] = round(float(er["cycles_mid"]) / float(ed["cycles_mid"]), 3) if er else ""
        sp.append(row)
        for v in VARIANTS:
            e = emu_row(v, n)
            if e is None:
                continue
            md = res[(v, "16mhz")]["bench"][n][2]
            lo, mid, hi = (float(e[k]) for k in ("cycles_low", "cycles_mid", "cycles_high"))
            cmp_.append({"variant": LABEL[v], "name": n, "board_16mhz_median": md, "emulator_low": round(lo),
                         "emulator_mid": round(mid), "emulator_high": round(hi),
                         "board_over_emulator_mid": round(md / mid, 3),
                         "within_emulator_range": lo <= md <= hi,
                         "wait_state_cost_120mhz_vs_16mhz": round(res[(v, "120mhz")]["bench"][n][2] / md, 3)})
    for v in VARIANTS:
        for n, b in res[(v, "16mhz")]["stack"].items():
            e = emu_k.get((LABEL[v], EMU_KEM.get(n))) or emu_f.get((LABEL[v], EMU_FUNC.get(n)))
            stk.append({"variant": LABEL[v], "name": n, "board_stack_bytes": b,
                        "board_stack_bytes_120mhz": res[(v, "120mhz")]["stack"][n],
                        "emulator_stack_bytes": round(float(e["stack_bytes"])) if e else ""})
        cs.append({"variant": LABEL[v], **sizes[v]})
    RES.mkdir(exist_ok=True)
    wcsv(RES / "board_correctness.csv", corr)
    wcsv(RES / "board_cycles.csv", cyc)
    wcsv(RES / "board_ref_vs_dpsi.csv", sp)
    wcsv(RES / "board_vs_emulator.csv", cmp_)
    wcsv(RES / "board_stack.csv", stk)
    wcsv(RES / "board_code_size.csv", cs)
    return corr, sp, cmp_, stk, cs


def main():
    elfs = {}
    for v in VARIANTS:
        for c in CLOCKS:
            elfs[(v, c)] = BUILD / f"dpsintt_{v}_{c}.elf"
            if "--no-build" not in sys.argv:
                build(v, c)
    sizes = {v: code_size(elfs[(v, "16mhz")]) for v in VARIANTS}
    RES.mkdir(exist_ok=True)
    res = {}
    port = None if "--no-run" in sys.argv else rb.find_port()
    for (v, c), elf in elfs.items():
        log = RES / f"board_{v}_{c}.log"
        if port:
            print(f"\n=== {v} @ {c} on {port}")
            rb.flash(elf.with_suffix(".bin"))
            lines = rb.capture(port, timeout=1800)
            log.write_text("\n".join(lines) + "\n")
        lines = log.read_text().splitlines()
        res[(v, c)] = parse(lines, v)
    corr, sp, cmp_, stk, cs = analyse(res, sizes)
    for r in corr:
        print({k: r[k] for k in ("variant", "clock", "kat_lines_identical_to_qemu", "poly_mul_k2_exact",
                                 "ntt_invntt_roundtrip_exact", "kem_decaps_ok", "kem_tampered_rejected",
                                 "all_checks_pass")})
    for r in sp:
        print(f"{r['name']:18s} 16MHz {r['ref_cycles_16mhz']:>9,} -> {r['dpsi_cycles_16mhz']:>9,} "
              f"{r['speedup_16mhz']:.3f}x | 120MHz {r['ref_cycles_120mhz']:>9,} -> {r['dpsi_cycles_120mhz']:>9,} "
              f"{r['speedup_120mhz']:.3f}x | emulator {r['speedup_emulator_mid']}")


if __name__ == "__main__":
    main()
