"""
Build ML-KEM-512 firmware for ARM Cortex-M4 (QEMU mps2-an386 / Unicorn):
  build/kyber_ref.elf   PQClean ML-KEM-512 reference C ("real Kyber-512")
  build/kyber_dpsi.elf  same code with DPSI-NTT v2 (dpsi/ntt.c, poly.c, polyvec.c, indcpa.c)
Also writes the disassembly (.lst, used by the cycle model), map files and symbol sizes.

    python build.py [-O3|-O2|-Os]
"""
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PQ = HERE / "pqclean"
KEM = PQ / "ml-kem-512"
BUILD = HERE / "build"

GCC_DIRS = [Path(r"C:\Program Files\Arm\GNU Toolchain mingw-w64-x86_64-arm-none-eabi")]


def tool(name):
    found = shutil.which(name)
    if found:
        return found
    for base in GCC_DIRS:
        hits = sorted(base.glob(f"*/bin/{name}.exe"))
        if hits:
            return str(hits[-1])
    sys.exit(f"{name} not found - install the Arm GNU Toolchain")


CC, OBJDUMP, NM, SIZE = (tool(t) for t in ("arm-none-eabi-gcc", "arm-none-eabi-objdump",
                                          "arm-none-eabi-nm", "arm-none-eabi-size"))
CPU = ["-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft"]
DPSI_FILES = {"ntt.c", "poly.c", "polyvec.c", "indcpa.c"}


def sources(variant):
    srcs = []
    for f in sorted(KEM.glob("*.c")):
        if variant == "dpsi" and f.name in DPSI_FILES:
            srcs.append(HERE / "dpsi" / f.name)
        else:
            srcs.append(f)
    srcs += [PQ / "common" / "fips202.c", HERE / "platform" / "platform.c", HERE / "app" / "kat_main.c"]
    return srcs


# functions the Unicorn harness calls directly; with LTO they must keep an out-of-line copy
KEEP = ["ntt", "invntt", "poly_ntt", "polyvec_basemul_acc_montgomery", "crypto_kem_keypair_derand",
        "crypto_kem_enc_derand", "crypto_kem_dec"]


def build(variant, opt="-O3", lto=False):
    BUILD.mkdir(exist_ok=True)
    elf = BUILD / f"kyber_{variant}.elf"
    extra = (["-flto", *(f"-Wl,--undefined=PQCLEAN_MLKEM512_CLEAN_{k}" for k in KEEP)] if lto else [])
    cmd = [CC, *CPU, opt, *extra, "-std=c99", "-g", "-Wall", "-Wextra", "-Wno-unused-parameter",
           "-ffunction-sections", "-fdata-sections", "-fno-builtin-printf",
           f'-DVARIANT="{variant}"', "-I", str(KEM), "-I", str(PQ / "common"),
           "-I", str(HERE / "platform"),
           *map(str, sources(variant)),
           "-nostartfiles", "-T", str(HERE / "platform" / "mps2_an386.ld"),
           "--specs=nano.specs", "--specs=nosys.specs",
           f"-Wl,--gc-sections,-Map={BUILD / f'kyber_{variant}.map'}", "-o", str(elf)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"build {variant} failed:\n{r.stderr}")
    warn = [l for l in r.stderr.splitlines() if "warning" in l and "is not implemented" not in l]
    for l in warn:
        print("  ", l)
    (BUILD / f"kyber_{variant}.lst").write_text(
        subprocess.run([OBJDUMP, "-d", "--no-show-raw-insn", str(elf)], capture_output=True, text=True).stdout)
    (BUILD / f"kyber_{variant}.sym").write_text(
        subprocess.run([NM, "-S", "--size-sort", "-C", str(elf)], capture_output=True, text=True).stdout)
    print(subprocess.run([SIZE, str(elf)], capture_output=True, text=True).stdout.strip().splitlines()[-1])
    return elf


if __name__ == "__main__":
    lto = "--lto" in sys.argv
    opts = [a for a in sys.argv[1:] if a.startswith("-O")]
    opt = opts[0] if opts else "-O3"
    if lto:
        BUILD = HERE / "build_lto"
    print(f"gcc: {CC}\nflags: {' '.join(CPU)} {opt}{' -flto' if lto else ''} -> {BUILD.name}\n"
          "   text    data     bss     dec     hex filename")
    for v in ("ref", "dpsi"):
        build(v, opt, lto)
