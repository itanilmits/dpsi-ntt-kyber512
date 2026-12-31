"""Helper functions (compiler flags, build steps) used by DPSINTT/cortex_m4/board/run_dpsintt_board.py."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DP = ROOT / "DPSINTT" / "cortex_m4"
sys.path.insert(0, str(DP))
import build as dpb                                                   # noqa: E402

KEM, PQ = dpb.KEM, dpb.PQ
BUILD = HERE / "build"
OBJCOPY = dpb.tool("arm-none-eabi-objcopy")
INC = ["-I", str(HERE / "platform"), "-I", str(KEM), "-I", str(PQ / "common")]   # board platform.h first
BASE = [*dpb.CPU, "-O3", "-g", "-Wall", "-Wextra", "-ffunction-sections", "-fdata-sections"]


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"FAILED: {' '.join(map(str, cmd))}\n{r.stderr}")
    return r


def build(variant):
    obj_dir = BUILD / f"obj_{variant}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    objs = []
    for src, flags in units(variant):
        o = obj_dir / (src.parent.name + "_" + src.name + ".o")
        r = run([dpb.CC, *BASE, *flags, *INC, "-c", str(src), "-o", str(o)])
        for line in r.stderr.splitlines():
            if "warning" in line:
                print("  ", line)
        objs.append(str(o))
    elf = BUILD / f"nucleo_{variant}.elf"
    run([dpb.CC, *dpb.CPU, *objs, "-nostartfiles", "-T", str(HERE / "platform" / "stm32l4r5zi.ld"),
         "--specs=nano.specs", "--specs=nosys.specs",
         f"-Wl,--gc-sections,-Map={BUILD / f'nucleo_{variant}.map'}", "-o", str(elf)])
    run([OBJCOPY, "-O", "binary", str(elf), str(elf.with_suffix(".bin"))])
    (BUILD / f"nucleo_{variant}.lst").write_text(
        run([dpb.OBJDUMP, "-d", "--no-show-raw-insn", str(elf)]).stdout)
    print(run([dpb.SIZE, str(elf)]).stdout.strip().splitlines()[-1])
    return elf.with_suffix(".bin")


if __name__ == "__main__":
    print("   text    data     bss     dec     hex filename")
    for v in sys.argv[1:] or ["ref", "dpsi"]:
        build(v)
