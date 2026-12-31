"""Binary-level constant-time verification of the Cortex-M4 firmware that ran on the NUCLEO-L4R5ZI.

Leakage model (the same as ct-verif, Almeida et al., USENIX Security 2016): the attacker sees the sequence of
executed instructions (control flow) and every memory address accessed. Added for the Cortex-M4: the operands of
UDIV/SDIV (2-12 cycles, data dependent) and the condition of predicated (IT-block) loads and stores.

Method: symbolic execution of the compiled ARM Thumb-2 code (angr 10, VEX lifter) on the exact ELF files that were
flashed (DPSINTT/cortex_m4/board/build/dpsintt_<ref|dpsi>_16mhz.elf). Every secret input byte is an unconstrained
symbolic variable ("for all secret values"); public inputs are concrete. Any symbolic value is therefore
secret-dependent (taint = symbolic). At every
    conditional exit / indirect jump        -> guard and target must not be secret-dependent
    load / store                            -> address (and predicate condition) must not be secret-dependent
    UDIV / SDIV                             -> operands must not be secret-dependent
To keep the expressions small, a secret-dependent value written to a register or memory is replaced by a fresh
secret variable once its expression depth exceeds DEPTH. This over-approximates the information flow (it can only add
reports, never remove one), so a function with zero reports is constant-time in this model for ALL secret inputs.

Exploration is complete: a run ends only when the single path returns; any fork is itself a reported violation.

Run:  ..\\..\\..\\.venv-qiskit\\Scripts\\python.exe ct_verify_binary.py [--quick]
Out:  ..\\results_ct_verify\\ct_verify_results.csv, ct_verify.log
"""
import csv
import hashlib
import logging
import subprocess
import sys
import time
from pathlib import Path

import angr
from angr import claripy as cl
import capstone

HERE = Path(__file__).resolve().parent
CM4 = HERE.parent
ROOT = CM4.parent.parent
BUILD = CM4 / "board" / "build"
RES = CM4 / "results_ct_verify"
GCC_DIR = Path(r"C:\Program Files\Arm\GNU Toolchain mingw-w64-x86_64-arm-none-eabi")
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning)
logging.getLogger("angr").setLevel(logging.ERROR)
logging.getLogger("cle").setLevel(logging.ERROR)
logging.getLogger("pyvex").setLevel(logging.ERROR)

SENT = 0x0FFF0000                       # return sentinel (unmapped)
SP = 0x2008F000
BUF = 0x20040000                        # scratch area for arguments
DEPTH = 6
PFX = "PQCLEAN_MLKEM512_CLEAN_"


def gcc_tool(name):
    for p in GCC_DIR.rglob(name + ".exe"):
        return str(p)
    return name


class Checker:
    def __init__(self, elf):
        self.elf = Path(elf)
        self.p = angr.Project(str(elf), auto_load_libs=False, load_options={"main_opts": {"base_addr": 0}})
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
        self.md.skipdata = True                 # do not stop at literal pools inside .text
        self.hook_divisions()

    def sym(self, name):
        s = self.p.loader.find_symbol(name)
        if s is None:
            raise KeyError(name)
        return s.rebased_addr

    # ---------------------------------------------------------------- divisions
    def hook_divisions(self):
        self.ndiv = 0
        obj = self.p.loader.main_object
        for sec in obj.sections:
            if not sec.is_executable or sec.memsize == 0:
                continue
            code = self.p.loader.memory.load(sec.vaddr, sec.memsize)
            for ins in self.md.disasm(code, sec.vaddr):
                if ins.mnemonic in ("udiv", "sdiv"):
                    self.ndiv += 1
                    rd, rn, rm = [x.strip() for x in ins.op_str.split(",")]
                    self.p.hook(ins.address | 1, self.div_hook(ins.mnemonic, rd, rn, rm, ins.address), length=ins.size)

    def div_hook(self, mnem, rd, rn, rm, addr):
        def h(state):
            a, b = getattr(state.regs, rn), getattr(state.regs, rm)
            if self.secret(a) or self.secret(b):
                self.violation(state, f"{mnem} with secret operand", addr)
            if mnem == "udiv":
                r = cl.If(b == 0, cl.BVV(0, 32), a.UDiv(b) if hasattr(a, "UDiv") else a / b)
            else:
                r = cl.If(b == 0, cl.BVV(0, 32), a.SDiv(b))
            setattr(state.regs, rd, r)
        return h

    # ---------------------------------------------------------------- taint helpers
    @staticmethod
    def secret(e):
        return e is not None and not isinstance(e, (int, bool)) and e.symbolic      # any unknown value counts as secret

    def fresh(self, e):
        self.nfresh += 1
        return cl.BVS(f"sec_t{self.nfresh}", e.size())

    def violation(self, state, kind, addr=None):
        addr = state.addr if addr is None else addr
        key = (kind, addr & ~1)
        if key not in self.viol:
            fn = self.p.loader.find_symbol(addr & ~1, fuzzy=True)
            self.viol[key] = fn.name if fn else "?"

    # ---------------------------------------------------------------- breakpoints
    def install(self, st):
        def on_exit(s):
            g, t = s.inspect.exit_guard, s.inspect.exit_target
            if self.secret(g):
                self.violation(s, "secret-dependent branch", s.scratch.ins_addr or s.addr)
            if self.secret(t):
                self.violation(s, "secret-dependent jump target", s.scratch.ins_addr or s.addr)

        def on_read(s):
            if self.secret(s.inspect.mem_read_address):
                self.violation(s, "secret-dependent load address", s.scratch.ins_addr or s.addr)
            if self.secret(s.inspect.mem_read_condition):
                self.violation(s, "secret-predicated load", s.scratch.ins_addr or s.addr)

        def on_write(s):
            if self.secret(s.inspect.mem_write_address):
                self.violation(s, "secret-dependent store address", s.scratch.ins_addr or s.addr)
            if self.secret(s.inspect.mem_write_condition):
                self.violation(s, "secret-predicated store", s.scratch.ins_addr or s.addr)
            e = s.inspect.mem_write_expr
            if self.secret(e) and e.depth > DEPTH:
                s.inspect.mem_write_expr = self.fresh(e)

        def on_reg(s):
            e = s.inspect.reg_write_expr
            if self.secret(e) and e.depth > DEPTH:
                s.inspect.reg_write_expr = self.fresh(e)

        st.inspect.b("exit", when=angr.BP_BEFORE, action=on_exit)
        st.inspect.b("mem_read", when=angr.BP_BEFORE, action=on_read)
        st.inspect.b("mem_write", when=angr.BP_BEFORE, action=on_write)
        st.inspect.b("reg_write", when=angr.BP_BEFORE, action=on_reg)

    # ---------------------------------------------------------------- one verification run
    def run(self, func, args, secrets, public=(), declassify=None, max_steps=10_000_000):
        """args: list of ints (pointers / values) or claripy BVs for r0..r3.
        secrets: list of (addr, nbytes, name); public: list of (addr, bytes)."""
        self.viol, self.nfresh = {}, 0
        opts = {angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY, angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS,
                angr.options.LAZY_SOLVES}
        st = self.p.factory.call_state(self.sym(func), *args, ret_addr=SENT | 1, add_options=opts)
        st.regs.sp = SP
        for a, data in public:
            st.memory.store(a, data)
        for a, n, name in secrets:
            st.memory.store(a, cl.BVS("sec_" + name, 8 * n))
        if declassify:
            declassify(self, st)
        self.install(st)
        sm = self.p.factory.simulation_manager(st)
        t0, steps, maxact = time.time(), 0, 1
        while sm.active and steps < max_steps:
            sm.step()
            steps += 1
            sm.move("active", "done", lambda s: (s.addr & ~1) == (SENT & ~1))
            maxact = max(maxact, len(sm.active))
            if len(sm.active) > 8:                     # forked on secret data: already reported, stop
                break
        blocks = 0
        done = sm.stashes.get("done", [])
        if done:
            blocks = len(done[0].history.bbl_addrs)
        errored = [str(e.error)[:120] for e in sm.errored]
        return {"function": func, "completed": bool(done) and not sm.active and not errored,
                "paths_returned": len(done), "max_parallel_paths": maxact, "basic_blocks_executed": blocks,
                "violations": len(self.viol), "violation_detail": "; ".join(f"{k[0]} at 0x{k[1]:x} ({v})" for k, v in
                                                                             sorted(self.viol.items(), key=lambda x: x[0][1])),
                "errors": "; ".join(errored), "seconds": round(time.time() - t0, 1),
                "constant_time": bool(done) and not self.viol and not errored and not sm.active}, done


# -------------------------------------------------------------------- experiments
def poly_jobs():
    a, b, c = BUF, BUF + 0x1000, BUF + 0x2000
    P, PV = 512, 1024                          # poly / polyvec bytes (k = 2)
    return [
        ("ntt", [a], [(a, P, "poly")]),
        ("invntt", [a], [(a, P, "poly")]),
        ("poly_ntt", [a], [(a, P, "poly")]),
        ("poly_invntt_tomont", [a], [(a, P, "poly")]),
        ("polyvec_basemul_acc_montgomery", [c, a, b], [(a, PV, "a"), (b, PV, "b")]),
        ("poly_reduce", [a], [(a, P, "poly")]),
        ("poly_tomont", [a], [(a, P, "poly")]),
        ("poly_add", [c, a, b], [(a, P, "a"), (b, P, "b")]),
        ("poly_sub", [c, a, b], [(a, P, "a"), (b, P, "b")]),
        ("poly_tomsg", [c, a], [(a, P, "poly")]),
        ("poly_frommsg", [c, a], [(a, 32, "msg")]),
        ("poly_compress", [c, a], [(a, P, "poly")]),
        ("polyvec_compress", [c, a], [(a, PV, "polyvec")]),
        ("poly_tobytes", [c, a], [(a, P, "poly")]),
        ("poly_frombytes", [c, a], [(a, 384, "bytes")]),
        ("poly_cbd_eta1", [c, a], [(a, 192, "prf")]),
        ("poly_cbd_eta2", [c, a], [(a, 128, "prf")]),
        ("verify", [a, b, 768], [(a, 768, "x"), (b, 768, "y")]),
        ("cmov", [a, b, 32, cl.BVS("sec_flag", 32)], [(a, 32, "x"), (b, 32, "y")]),
    ]


def kem_jobs(seed=0):
    """Full ML-KEM-512 operations. Secrets symbolic, public values concrete (one sampled public input)."""
    from kyber_py.ml_kem import ML_KEM_512
    d = hashlib.sha3_256(b"ct-verify-d%d" % seed).digest()
    z = hashlib.sha3_256(b"ct-verify-z%d" % seed).digest()
    m = hashlib.sha3_256(b"ct-verify-m%d" % seed).digest()
    ek, dk = ML_KEM_512._keygen_internal(d, z)
    _, ctx = ML_KEM_512._encaps_internal(ek, m)
    CT, SS, PK, SK, CO = BUF, BUF + 0x400, BUF + 0x800, BUF + 0x1000, BUF + 0x1800
    rho = hashlib.sha3_512(d + bytes([2])).digest()[:32]

    def declass_rho(chk, st):
        """FIPS 203 publishes rho (the matrix seed) in ek: make it public where gen_matrix reads it
        (ct-verif's 'declassify' annotation). Only the keygen needs it."""
        gm = chk.sym(PFX + "gen_matrix") & ~1
        chk.declassified = 0

        def at_block(s):
            if (s.inspect.address & ~1) == gm:            # entry of gen_matrix(a, seed, transposed): r1 = seed
                s.memory.store(s.regs.r1, rho)
                chk.declassified += 1
        st.inspect.b("irsb", when=angr.BP_BEFORE, action=at_block)

    return [
        ("crypto_kem_keypair_derand", [PK, SK, CO], [(CO, 64, "d_z")], [], declass_rho),
        ("crypto_kem_enc_derand", [CT, SS, PK, CO], [(CO, 32, "m")], [(PK, ek)], None),
        ("crypto_kem_dec", [SS, CT, SK], [(SK, 768, "s_hat"), (SK + 1600, 32, "z")],
         [(CT, ctx), (SK + 768, dk[768:1600])], None),
        ("KeccakF1600_StatePermute", [BUF], [(BUF, 200, "keccak_state")], [], None),
    ]


def controls():
    """Compile leaky_controls.c with the firmware's compiler and flags and check that the checker catches the leaks."""
    out = HERE / "build"
    out.mkdir(exist_ok=True)
    elf = out / "leaky_controls.elf"
    flags = ["-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft", "-O3", "-ffunction-sections"]
    subprocess.run([gcc_tool("arm-none-eabi-gcc"), *flags, "-nostdlib", "-nostartfiles", "-Wl,-e,leak_branch",
                    "-Wl,-Ttext=0x08000000", "-Wl,--no-gc-sections", str(HERE / "leaky_controls.c"), "-o", str(elf)],
                   check=True)
    chk = Checker(elf)
    rows = []
    for f in ["leak_branch", "leak_pred_store", "leak_table", "leak_div", "leak_loop", "leak_pred_load", "leak_call",
              "ok_csub", "ok_scan"]:       # ok_it_select depends on the compiler version (branch or IT-predicated move)
        args = [cl.BVS("sec_a", 32)] + ([cl.BVS("sec_b", 32)] if f == "leak_div" else [BUF] if f in ("leak_pred_store", "leak_pred_load") else [])
        r, _ = chk.run(f, args, [])
        r["expected"] = "leak" if f.startswith("leak") else "constant-time"
        r["detected_correctly"] = (r["violations"] > 0) == f.startswith("leak")
        rows.append(r)
        print(f"  control {f:12s} violations={r['violations']} -> {'OK' if r['detected_correctly'] else 'WRONG'}  {r['violation_detail']}")
    return rows, chk.ndiv


def main():
    quick = "--quick" in sys.argv
    RES.mkdir(exist_ok=True)
    rows = []
    print("== controls (must catch every leak_*, pass every ok_*)")
    crow, _ = controls()
    for r in crow:
        rows.append({"build": "controls", **r})
    for variant in ("ref", "dpsi"):
        elf = BUILD / f"dpsintt_{variant}_16mhz.elf"
        chk = Checker(elf)
        print(f"\n== {variant}: {elf.name}  ({chk.ndiv} UDIV/SDIV in the image, all hooked)")
        jobs = [(f, a, s, [], None) for f, a, s in poly_jobs()]
        if not quick:
            jobs += kem_jobs()
        for f, args, sec, pub, decl in jobs:
            name = f if f.startswith("Keccak") else PFX + f
            r, _ = chk.run(name, args, sec, pub, decl)
            r["function"] = f
            rows.append({"build": variant, **r, "expected": "constant-time", "detected_correctly": r["constant_time"]})
            print(f"  {f:34s} CT={r['constant_time']!s:5s} viol={r['violations']} blocks={r['basic_blocks_executed']:>7} "
                  f"{r['seconds']:>7}s {r['violation_detail']} {r['errors']}", flush=True)
            with open(RES / "ct_verify_results.csv", "w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows(rows)


if __name__ == "__main__":
    main()
