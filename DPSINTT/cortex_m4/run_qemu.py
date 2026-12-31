"""
Run the ML-KEM-512 firmware on QEMU's Cortex-M4 board (mps2-an386) and verify every test
against kyber-py (FIPS 203) on the host:  SHA3-256 of ek, dk, ciphertext, and the shared key.

    python run_qemu.py          -> results/qemu_kat.csv, results/qemu_<variant>.log
"""
import csv
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

from kyber_py.ml_kem import ML_KEM_512

HERE = Path(__file__).resolve().parent
BUILD, RES = HERE / "build", HERE / "results"
QEMU = shutil.which("qemu-system-arm") or r"C:\Program Files\qemu\qemu-system-arm.exe"


def host_expected(i):
    coins = hashlib.shake_128(b"DPSINTT-KAT" + bytes([i])).digest(96)
    d, z, m = coins[:32], coins[32:64], coins[64:]
    ek, dk = ML_KEM_512._keygen_internal(d, z)
    K, c = ML_KEM_512._encaps_internal(ek, m)
    h = lambda x: hashlib.sha3_256(x).hexdigest()
    return h(ek), h(dk), h(c), K.hex()


def run(variant):
    cmd = [QEMU, "-M", "mps2-an386", "-cpu", "cortex-m4", "-nographic", "-monitor", "none",
           "-serial", "none", "-semihosting-config", "enable=on,target=native",
           "-kernel", str(BUILD / f"kyber_{variant}.elf")]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    (RES / f"qemu_{variant}.log").write_text(r.stdout + r.stderr)
    return r.returncode, (r.stdout + r.stderr).splitlines()    # semihosting -> stderr on Windows


def main():
    global BUILD, RES
    if len(sys.argv) > 1:                       # python run_qemu.py build_lto results_lto
        BUILD, RES = HERE / sys.argv[1], HERE / sys.argv[2]
    RES.mkdir(exist_ok=True)
    rows, ok_all = [], True
    for variant in ("ref", "dpsi"):
        code, lines = run(variant)
        tests = [l.split() for l in lines if l[:1].isdigit()]
        res = {"variant": variant, "qemu_exit_code": code, "tests": len(tests),
               "firmware_result": next((l.split()[1] for l in lines if l.startswith("RESULT")), "none")}
        n_ek = n_dk = n_c = n_k = n_dec = n_rej = 0
        for t in tests:
            ek, dk, c, K = host_expected(int(t[0]))
            n_ek += t[1] == ek; n_dk += t[2] == dk; n_c += t[3] == c; n_k += t[4] == K
            n_dec += t[5] == "1"; n_rej += t[6] == "1"
        res.update(ek_match_fips203=n_ek, dk_match_fips203=n_dk, ciphertext_match_fips203=n_c,
                   shared_key_match_fips203=n_k, decaps_ok=n_dec, tampered_rejected=n_rej)
        ok = code == 0 and len(tests) > 0 and all(res[k] == len(tests) for k in
                                                  ("ek_match_fips203", "dk_match_fips203", "ciphertext_match_fips203",
                                                   "shared_key_match_fips203", "decaps_ok", "tampered_rejected"))
        res["pass"] = ok
        ok_all &= ok
        rows.append(res)
        print(res)
    with open(RES / "qemu_kat.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("QEMU KAT:", "PASS" if ok_all else "FAIL")
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
