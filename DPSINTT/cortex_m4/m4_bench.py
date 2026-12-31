"""
Cortex-M4 measurements with the Unicorn emulator, on the SAME firmware ELFs that QEMU runs.

For each variant (ref = PQClean ML-KEM-512 reference C, dpsi = DPSI-NTT v2) it calls the
compiled Thumb-2 functions directly and records
  * exact executed-instruction count
  * estimated cycles from the Cortex-M4 TRM instruction timings (low / mid / high model,
    because no emulator is cycle-accurate; see CYCLE MODEL below)
  * peak stack use (stack painting)
  * dynamic number of Montgomery and Barrett reductions (calls into reduce.c)
  * correctness: NTT / inverse NTT / fused base multiplication vs a Python FIPS 203 model on
    random and worst-case inputs, and the full KEM vs kyber-py (byte-identical)

    python m4_bench.py [--kem-seeds 20] [--poly-tests 1000]
Outputs: results/m4_*.csv, results/graphs/m4_*.png
"""
import argparse
import bisect
import csv
import hashlib
import random
import re
import struct
from collections import Counter
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_BLOCK
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_SP, UC_ARM_REG_LR, UC_CPU_ARM_CORTEX_M4)
from kyber_py.ml_kem import ML_KEM_512

HERE = Path(__file__).resolve().parent
BUILD, RES = HERE / "build", HERE / "results"
GRAPHS = RES / "graphs"
P = "PQCLEAN_MLKEM512_CLEAN_"
Q = 3329
R_MOD = pow(2, 16, Q)
R_INV = pow(2, -16, Q)

CODE_BASE, CODE_SIZE = 0x00000000, 4 << 20
RAM_BASE, RAM_SIZE = 0x20000000, 4 << 20
IO_BASE = 0x20300000                       # argument buffers
STACK_TOP = RAM_BASE + RAM_SIZE
PAINT_LO = STACK_TOP - (128 << 10)          # 128 KB painted stack window
RET_ADDR = CODE_BASE + CODE_SIZE - 0x100    # call returns here -> emulation stops

# ------------------------------------------------------------------ CYCLE MODEL
# Cortex-M4 Technical Reference Manual, Table 3-1 (zero-wait-state memory assumed).
#   default 1; MLA/MLS 2; other multiplies (incl. SMULxy/SMLAxy/SMULL/SMLAL) 1;
#   SDIV/UDIV 2..12; LDR/STR single 2, but N neighbouring single loads/stores N+1;
#   LDRD/STRD 3; LDM/STM/PUSH/POP 1+N; TBB/TBH 2; taken branch adds P = 1..3 (pipeline refill);
#   IT 0..1 (may fold).
# low  = pipelined loads, P=1, IT folded, DIV 2
# mid  = pipelined loads, P=2, IT 1,      DIV 7
# high = every load/store 2, P=3, IT 1,   DIV 12
PENALTY = {"low": 1, "mid": 2, "high": 3}


def _nregs(ops):
    m = re.search(r"\{([^}]*)\}", ops)
    if not m:
        return 1
    n = 0
    for part in m.group(1).split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-")
            n += int(b.strip().lstrip("r")) - int(a.strip().lstrip("r")) + 1
        else:
            n += 1
    return n


def classify(mn, ops):
    """-> (kind, base cost) ; kind in mem/multi/other"""
    base = mn.split(".")[0]
    if base in ("ldrd", "strd"):
        return "other", 3
    if base.startswith(("ldm", "stm", "push", "pop")):
        return "other", 1 + _nregs(ops)
    if base.startswith(("ldr", "str")):
        return "mem", 2
    if base in ("mla", "mls"):
        return "other", 2
    if base in ("sdiv", "udiv"):
        return "div", 7
    if base in ("tbb", "tbh"):
        return "other", 2
    if re.fullmatch(r"it[te]{0,3}", base):
        return "it", 1
    return "other", 1


class Firmware:
    def __init__(self, variant):
        self.variant = variant
        elf = (BUILD / f"kyber_{variant}.elf").read_bytes()
        self.segments = self._load_segments(elf)
        self.sym, self.size = {}, {}
        for line in (BUILD / f"kyber_{variant}.sym").read_text().splitlines():
            parts = line.split()
            if len(parts) == 4:
                self.sym[parts[3]] = int(parts[0], 16) & ~1
                self.size[parts[3]] = int(parts[1], 16)
        self.insn_addr, self.insn_info = [], []
        for line in (BUILD / f"kyber_{variant}.lst").read_text().splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\s+([a-z][\w.]*)\s*(.*)$", line)
            if m:
                self.insn_addr.append(int(m.group(1), 16))
                self.insn_info.append(classify(m.group(2), m.group(3)))
        self.block_cache = {}
        self.uc = self._make_uc()

    @staticmethod
    def _load_segments(elf):
        assert elf[:4] == b"\x7fELF" and elf[4] == 1, "ELF32 expected"
        phoff, = struct.unpack_from("<I", elf, 28)
        phentsize, phnum = struct.unpack_from("<HH", elf, 42)
        segs = []
        for i in range(phnum):
            p_type, off, vaddr, _paddr, filesz, _memsz, _flags, _align = struct.unpack_from(
                "<8I", elf, phoff + i * phentsize)
            if p_type == 1 and filesz:
                segs.append((vaddr, elf[off:off + filesz]))
        return segs

    def _make_uc(self):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
        uc.mem_map(CODE_BASE, CODE_SIZE)
        uc.mem_map(RAM_BASE, RAM_SIZE)
        for vaddr, data in self.segments:
            uc.mem_write(vaddr, data)
        uc.mem_write(RET_ADDR, b"\x00\xbe" * 8)          # bkpt (never executed)
        uc.hook_add(UC_HOOK_BLOCK, self._on_block)
        return uc

    # ---------------------------------------------------------------- block accounting
    def _block_cost(self, addr, size):
        key = (addr, size)
        c = self.block_cache.get(key)
        if c is None:
            i = bisect.bisect_left(self.insn_addr, addr)
            j = bisect.bisect_left(self.insn_addr, addr + size)
            low = mid = high = 0
            prev_mem = False
            for kind, cost in self.insn_info[i:j]:
                if kind == "mem":
                    piped = 1 if prev_mem else 2
                    low += piped; mid += piped; high += 2
                elif kind == "it":
                    mid += 1; high += 1
                elif kind == "div":
                    low += 2; mid += 7; high += 12
                else:
                    low += cost; mid += cost; high += cost
                prev_mem = kind == "mem"
            c = (j - i, low, mid, high)
            self.block_cache[key] = c
        return c

    def _on_block(self, uc, address, size, _):
        n, lo, mi, hi = self._block_cost(address, size)
        self.n_insn += n
        self.cyc[0] += lo; self.cyc[1] += mi; self.cyc[2] += hi
        if address != self.prev_end:
            self.taken += 1
        self.prev_end = address + size
        if address in self.watch:
            self.calls[self.watch[address]] += 1

    # ---------------------------------------------------------------- calling
    def call(self, fname, *args):
        uc = self.uc
        uc.mem_write(PAINT_LO, b"\xa5" * (STACK_TOP - PAINT_LO))
        for reg, val in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            uc.reg_write(reg, val)
        uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
        uc.reg_write(UC_ARM_REG_LR, RET_ADDR | 1)
        self.n_insn, self.cyc, self.taken, self.calls = 0, [0, 0, 0], 0, Counter()
        self.prev_end = None
        # reductions are counted as calls into reduce.c; with LTO they are inlined (count = 0)
        self.watch = {} if "lto" in BUILD.name else {
            self.sym[s]: k for s, k in ((P + "montgomery_reduce", "montgomery"),
                                        (P + "barrett_reduce", "barrett")) if s in self.sym}
        uc.emu_start(self.sym[fname] | 1, RET_ADDR, timeout=0, count=0)
        self.taken += 1                                   # the final return
        stack = uc.mem_read(PAINT_LO, STACK_TOP - PAINT_LO)
        used = next((len(stack) - i for i, b in enumerate(stack) if b != 0xA5), 0)
        lo, mi, hi = (self.cyc[k] + self.taken * PENALTY[m] for k, m in enumerate(("low", "mid", "high")))
        return {"instructions": self.n_insn, "cycles_low": lo, "cycles_mid": mi, "cycles_high": hi,
                "stack_bytes": used, "montgomery": self.calls["montgomery"], "barrett": self.calls["barrett"]}

    def write16(self, addr, vals):
        self.uc.mem_write(addr, struct.pack(f"<{len(vals)}h", *vals))

    def read16(self, addr, n):
        return list(struct.unpack(f"<{n}h", self.uc.mem_read(addr, 2 * n)))

    def write(self, addr, data):
        self.uc.mem_write(addr, bytes(data))

    def read(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))


# ------------------------------------------------------------------ FIPS 203 model (host)
def _br7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETA = [pow(17, _br7(i), Q) for i in range(128)]


def ntt_model(f):
    f = [x % Q for x in f]
    k = 1
    ln = 128
    while ln >= 2:
        for s in range(0, 256, 2 * ln):
            z = ZETA[k]; k += 1
            for j in range(s, s + ln):
                t = z * f[j + ln] % Q
                f[j + ln] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        ln //= 2
    return f


def intt_model(f):
    f = [x % Q for x in f]
    k = 127
    ln = 2
    while ln <= 128:
        for s in range(0, 256, 2 * ln):
            z = ZETA[k]; k -= 1
            for j in range(s, s + ln):
                t = f[j]
                f[j] = (t + f[j + ln]) % Q
                f[j + ln] = z * (f[j + ln] - t) % Q
        ln *= 2
    return [x * 3303 % Q for x in f]


def basemul_model(a, b):
    out = [0] * 256
    for i in range(64):
        for p, z in ((0, ZETA[64 + i]), (1, -ZETA[64 + i])):
            o = 4 * i + 2 * p
            a0, a1, b0, b1 = a[o], a[o + 1], b[o], b[o + 1]
            out[o] = (a0 * b0 + a1 * b1 * z) % Q
            out[o + 1] = (a0 * b1 + a1 * b0) % Q
    return out


# ------------------------------------------------------------------ experiments
def poly_correctness(fws, n_tests, seed):
    A, B, C = IO_BASE, IO_BASE + 0x1000, IO_BASE + 0x2000
    rows = []
    for name, fw in fws.items():
        rng = random.Random(seed)                          # identical inputs for every variant
        stats = {"ntt": [0, 0], "invntt": [0, 0], "basemul_acc_k2": [0, 0]}
        for t in range(n_tests):
            # forward NTT: inputs in [0, q) (decompressed) - worst case all q-1
            x = [Q - 1] * 256 if t == 0 else [rng.randrange(Q) for _ in range(256)]
            fw.write16(A, x); fw.call(P + "ntt", A); y = fw.read16(A, 256)
            stats["ntt"][0] += [v % Q for v in y] == ntt_model(x)
            stats["ntt"][1] = max(stats["ntt"][1], max(map(abs, y)))
            # inverse NTT: inputs |x| <= q/2 (output of the reduced base multiplication)
            x = ([1664] * 256 if t == 0 else [-1664, 1664] * 128 if t == 1 else
                 [rng.randint(-1664, 1664) for _ in range(256)])
            fw.write16(A, x); fw.call(P + "invntt", A); y = fw.read16(A, 256)
            stats["invntt"][0] += [v % Q for v in y] == [v * R_MOD % Q for v in intt_model(x)]
            stats["invntt"][1] = max(stats["invntt"][1], max(map(abs, y)))
            # fused base multiplication, k = 2: one operand |x| <= 4095, other |x| <= 26624
            a = [4095] * 512 if t == 0 else [rng.randint(0, 4095) for _ in range(512)]
            b = [26624] * 512 if t == 0 else [rng.randint(-26624, 26624) for _ in range(512)]
            fw.write16(A, a); fw.write16(B, b)
            fw.call(P + "polyvec_basemul_acc_montgomery", C, A, B); y = fw.read16(C, 256)
            exp = [(u + v) * R_INV % Q for u, v in zip(basemul_model(a[:256], b[:256]),
                                                       basemul_model(a[256:], b[256:]))]
            stats["basemul_acc_k2"][0] += [v % Q for v in y] == exp
            stats["basemul_acc_k2"][1] = max(stats["basemul_acc_k2"][1], max(map(abs, y)))
        for fn, (ok, peak) in stats.items():
            rows.append({"variant": name, "function": fn, "tests": n_tests, "exact_mod_q": ok,
                         "max_abs_output": peak, "int16_safe": peak <= 32767})
    return rows


def kem_tests(fws, n_seeds):
    PK, SK, CT, SS, COINS = IO_BASE, IO_BASE + 0x400, IO_BASE + 0xC00, IO_BASE + 0x1000, IO_BASE + 0x1100
    perf = {name: {op: [] for op in ("keygen", "encaps", "decaps")} for name in fws}
    corr = {name: Counter() for name in fws}
    for i in range(n_seeds):
        coins = hashlib.shake_128(b"DPSINTT-M4" + bytes([i])).digest(96)
        ek, dk = ML_KEM_512._keygen_internal(coins[:32], coins[32:64])
        K, c = ML_KEM_512._encaps_internal(ek, coins[64:])
        for name, fw in fws.items():
            fw.write(COINS, coins)
            perf[name]["keygen"].append(fw.call(P + "crypto_kem_keypair_derand", PK, SK, COINS))
            pk, sk = fw.read(PK, 800), fw.read(SK, 1632)
            perf[name]["encaps"].append(fw.call(P + "crypto_kem_enc_derand", CT, SS, PK, COINS + 64))
            ct, ss = fw.read(CT, 768), fw.read(SS, 32)
            perf[name]["decaps"].append(fw.call(P + "crypto_kem_dec", SS, CT, SK))
            ss2 = fw.read(SS, 32)
            bad = bytearray(ct); bad[0] ^= 1
            fw.write(CT, bad); fw.call(P + "crypto_kem_dec", SS, CT, SK)
            ss3 = fw.read(SS, 32)
            cc = corr[name]
            cc["ek"] += pk == ek; cc["dk"] += sk == dk; cc["ct"] += ct == c; cc["K"] += ss == K
            cc["decaps"] += ss2 == K; cc["reject"] += ss3 != K
    return perf, corr


def mean(xs):
    return sum(xs) / len(xs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kem-seeds", type=int, default=20)
    ap.add_argument("--poly-tests", type=int, default=1000)
    ap.add_argument("--build", default="build", help="firmware folder (build or build_lto)")
    ap.add_argument("--results", default="results", help="output folder")
    args = ap.parse_args()
    global BUILD, RES, GRAPHS
    BUILD, RES = HERE / args.build, HERE / args.results
    GRAPHS = RES / "graphs"
    RES.mkdir(exist_ok=True); GRAPHS.mkdir(parents=True, exist_ok=True)
    fws = {"ref": Firmware("ref"), "dpsi": Firmware("dpsi")}
    label = {"ref": "Real Kyber-512 (PQClean reference C)", "dpsi": "Kyber-512 with DPSI-NTT v2"}

    # 1. function-level correctness
    rows = poly_correctness(fws, args.poly_tests, 2026)
    write_csv("m4_correctness_poly.csv", rows)
    for r in rows:
        print(f"{r['variant']:5} {r['function']:16} exact {r['exact_mod_q']}/{r['tests']}  max|out| {r['max_abs_output']}")

    # 2. function-level cost (one representative input; the code is constant-time)
    rng = random.Random(7)
    A, B, C = IO_BASE, IO_BASE + 0x1000, IO_BASE + 0x2000
    fn_rows = []
    funcs = [("ntt", "NTT (forward, raw)", lambda fw: fw.call(P + "ntt", A)),
             ("poly_ntt", "poly_ntt (forward + output reduction)", lambda fw: fw.call(P + "poly_ntt", A)),
             ("invntt", "inverse NTT (incl. scaling)", lambda fw: fw.call(P + "invntt", A)),
             ("basemul_acc", "base multiplication + accumulate, k = 2",
              lambda fw: fw.call(P + "polyvec_basemul_acc_montgomery", C, A, B))]
    xs = [rng.randrange(Q) for _ in range(512)]
    small = [rng.randint(-1664, 1664) for _ in range(256)]
    for key, desc, fn in funcs:
        for name, fw in fws.items():
            fw.write16(A, small if key == "invntt" else xs); fw.write16(B, xs)
            r = fn(fw)
            code = (fw.size.get(P + key, 0) + (fw.size.get(P + "dpsi_basemul_acc", 0) + fw.size.get(P + "poly_basemul_montgomery", 0)
                                                 if key == "basemul_acc" else 0))
            fn_rows.append({"function": desc, "variant": label[name], **r, "code_bytes": code})
    write_csv("m4_functions.csv", fn_rows)

    # 3. KEM correctness + cost
    perf, corr = kem_tests(fws, args.kem_seeds)
    kem_rows, corr_rows = [], []
    for name in fws:
        c = corr[name]
        corr_rows.append({"variant": label[name], "seeds": args.kem_seeds, "ek_identical_fips203": c["ek"],
                          "dk_identical_fips203": c["dk"], "ciphertext_identical_fips203": c["ct"],
                          "shared_key_identical_fips203": c["K"], "decaps_recovers_key": c["decaps"],
                          "tampered_ct_rejected": c["reject"]})
        for op, runs in perf[name].items():
            row = {"operation": op, "variant": label[name]}
            for k in ("instructions", "cycles_low", "cycles_mid", "cycles_high", "stack_bytes", "montgomery", "barrett"):
                row[k] = round(mean([r[k] for r in runs]), 1)
            row["instructions_min"] = min(r["instructions"] for r in runs)
            row["instructions_max"] = max(r["instructions"] for r in runs)
            kem_rows.append(row)
    for op in ("keygen", "encaps", "decaps"):
        ref = next(r for r in kem_rows if r["operation"] == op and "Real" in r["variant"])
        for r in kem_rows:
            if r["operation"] == op:
                r["speedup_mid_vs_ref"] = round(ref["cycles_mid"] / r["cycles_mid"], 4)
                r["instr_change_pct"] = round(100 * (r["instructions"] / ref["instructions"] - 1), 2)
    for r in fn_rows:
        ref = next(x for x in fn_rows if x["function"] == r["function"] and "Real" in x["variant"])
        r["speedup_mid_vs_ref"] = round(ref["cycles_mid"] / r["cycles_mid"], 4)
        r["instr_change_pct"] = round(100 * (r["instructions"] / ref["instructions"] - 1), 2)
    write_csv("m4_functions.csv", fn_rows)
    write_csv("m4_kem.csv", kem_rows)
    write_csv("m4_correctness_kem.csv", corr_rows)

    sizes = []
    for name, fw in fws.items():
        text = sum(len(d) for a, d in fw.segments if a < RAM_BASE)
        sizes.append({"variant": label[name], "firmware_flash_bytes": text,
                      "ntt_bytes": fw.size.get(P + "ntt", 0), "invntt_bytes": fw.size.get(P + "invntt", 0),
                      "basemul_bytes": fw.size.get(P + "dpsi_basemul_acc", 0) + fw.size.get(P + "poly_basemul_montgomery", 0)
                      + fw.size.get(P + "polyvec_basemul_acc_montgomery", 0) + fw.size.get(P + "basemul", 0)})
    write_csv("m4_code_size.csv", sizes)

    for r in corr_rows:
        print(r)
    print(f"\n{'function / operation':42} {'variant':38} {'instr':>9} {'cyc(mid)':>9} {'stack':>6} {'mont':>6} {'barr':>6} {'speedup':>7}")
    for r in fn_rows + kem_rows:
        print(f"{r.get('function', r.get('operation')):42} {r['variant']:38} {r['instructions']:>9} "
              f"{r['cycles_mid']:>9} {r['stack_bytes']:>6} {r['montgomery']:>6} {r['barrett']:>6} {r['speedup_mid_vs_ref']:>7}")
    for s in sizes:
        print(s)
    plot(fn_rows, kem_rows)


def write_csv(name, rows):
    with open(RES / name, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def plot(fn_rows, kem_rows):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    ink, muted, grid = "#191919", "#666666", "#e6e6e6"
    colors = ["#257de0", "#f47230"]
    plt.rcParams.update({"font.size": 10, "axes.edgecolor": "#c8c8c8", "axes.labelcolor": muted,
                         "xtick.color": muted, "ytick.color": muted, "text.color": ink})
    fig, axes = plt.subplots(1, 2, figsize=(13, 4.8), gridspec_kw={"width_ratios": [4, 3]})
    panels = [(axes[0], fn_rows, "function", "Polynomial arithmetic (per call)",
               ["NTT (forward, raw)", "poly_ntt (forward + output reduction)", "inverse NTT (incl. scaling)",
                "base multiplication + accumulate, k = 2"],
               ["forward NTT", "forward NTT\n+ output reduce", "inverse NTT", "base mult. +\naccumulate (k=2)"], 1e3, "thousand cycles"),
              (axes[1], kem_rows, "operation", "ML-KEM-512", ["keygen", "encaps", "decaps"],
               ["Key generation", "Encapsulation", "Decapsulation"], 1e6, "million cycles")]
    for ax, rows, key, title, order, ticks, scale, unit in panels:
        variants = list(dict.fromkeys(r["variant"] for r in rows))
        w = 0.38
        for vi, v in enumerate(variants):
            ys = [next(r for r in rows if r[key] == o and r["variant"] == v) for o in order]
            mids = [y["cycles_mid"] / scale for y in ys]
            lo = [m - y["cycles_low"] / scale for m, y in zip(mids, ys)]
            hi = [y["cycles_high"] / scale - m for m, y in zip(mids, ys)]
            xs = [i + (vi - 0.5) * (w + 0.02) for i in range(len(order))]
            ax.bar(xs, mids, w, color=colors[vi], label=v, zorder=2)
            ax.errorbar(xs, mids, yerr=[lo, hi], fmt="none", ecolor=muted, capsize=3, lw=1, zorder=3)
            for x, m, h, y in zip(xs, mids, hi, ys):
                txt = f"{m:.1f}" if scale == 1e3 else f"{m:.3f}"
                if vi == 1:
                    txt += f"\n{y['speedup_mid_vs_ref']:.2f}x"
                ax.text(x, m + h + max(mids) * 0.02, txt, ha="center", va="bottom", fontsize=8, color=ink)
        ax.set_xticks(range(len(order)), ticks)
        ax.set_title(title, loc="left", fontsize=11, color=ink)
        ax.set_ylabel(f"estimated {unit}")
        ax.grid(axis="y", color=grid, zorder=0)
        ax.spines[["top", "right"]].set_visible(False)
        ax.set_ylim(0, ax.get_ylim()[1] * 1.15)
    axes[0].legend(frameon=False, loc="upper left")
    fig.suptitle("ARM Cortex-M4 (Unicorn emulation): estimated cycles, bars = mid model, whiskers = low-high model",
                 x=0.01, ha="left", fontsize=12, color=ink)
    fig.tight_layout()
    fig.savefig(GRAPHS / "m4_cycles.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    main()
