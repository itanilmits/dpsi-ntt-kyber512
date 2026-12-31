# DPSI-NTT for ML-KEM-512 (Kyber-512) on the ARM Cortex-M4

Portable C code, board firmware, tests, logs and results for the paper
"Reducing the Computational Overhead of Kyber-512 on ARM Cortex-M4 IoT Devices Using a Dedekind Psi-Based Number Theoretic Transform".

## Contents

| Folder | Contents |
|---|---|
| `DPSINTT/cortex_m4/dpsi` | The four files of DPSI-NTT: `ntt.c`, `poly.c`, `polyvec.c`, `indcpa.c` |
| `DPSINTT/cortex_m4/pqclean` | Reference code, unchanged |
| `DPSINTT/cortex_m4/app`, `platform`, `build.py`, `run_qemu.py`, `m4_bench.py` | Known-answer test program and emulator setup |
| `DPSINTT/cortex_m4/board` | Board program and the script that builds, loads, runs and evaluates it. `board/build` holds the two 16 MHz programs that ran on the board |
| `DPSINTT/cortex_m4/results_board` | Raw serial logs and tables of the board (101 runs, Tables 6 and 7 of the paper) |
| `DPSINTT/cortex_m4/results_review` | Results of the extra board tests: statistics of 1,000 runs, speed-up intervals, timing test, energy |
| `DPSINTT/cortex_m4/results` | Emulator outputs, reduction counts |
| `DPSINTT/cortex_m4/board_review` | Extra board tests: 1,000 runs with fresh keys, confidence intervals, 95th and 99th percentile, fixed-versus-random timing test, energy |
| `DPSINTT/cortex_m4/ct_verify`, `results_ct_verify` | Symbolic verification of the board programs with angr: no secret-dependent branch, address or division |
| `NUCLEO_L4R5ZI` | Start-up code, linker script, loader for the board |
| `checks` | PC checks: bounds, NIST vectors, 100,000 comparisons for three security levels, algorithms of the paper in Python, secret tracking with Valgrind, traces |

## Versions

- Reference: PQClean `crypto_kem/ml-kem-*/clean`, commit `36708dbfea24c00d8dc08caece546da18756c1ab` (5 March 2025), which PQClean took from pq-crystals/kyber commit `10b478fc3cc4ff6215eb0b6a11bd758bf0929cbd`
- NIST vectors: usnistgov/ACVP-Server commit `3adf0837732eab0f801b387692b2db2166687208` (reduced to one line per test in `checks/acvp_vectors.txt`)
- Board compiler: Arm GNU Toolchain, arm-none-eabi-gcc 16.2.1, `-mcpu=cortex-m4 -mthumb -mfloat-abi=soft -O3 -ffunction-sections -fdata-sections`
- Clock: 16 MHz, 0 wait states; 120 MHz (`-DCLOCK_120MHZ`), 5 wait states, prefetch and caches on
- QEMU 11.2.0 (mps2-an386), Unicorn 2.1.4

## Repeat the PC checks (Linux, under one minute without the 100,000 comparisons)

    sh checks/run_checks.sh 2000      # quick
    sh checks/run_checks.sh           # as in the paper, 100,000 key exchanges for each level

## Repeat the board measurements (Windows, Python 3 with pyserial)

    cd DPSINTT/cortex_m4/board
    python run_dpsintt_board.py

    cd ../board_review
    python run_review_board.py              # about 50 minutes
    python run_review_board.py --ct         # only the timing test, about 30 minutes
    python run_review_board.py --energy-pairs   # needs a DC milliampere meter on jumper JP5

## Seeds

All board tests use fixed seeds. They are written in `app/kat_main.c`, `board/dpsintt_board_main.c` and `board_review/dpsintt_review_main.c`. The PC checks set their seeds in `cmpk.c`, `bound.c`, `trace.py` and `pseudo.py`.

## Rules for using DPSI-NTT

Replace the four files together. `invntt` needs inputs with size at most 1,664, and `poly_ntt` returns values with size up to 26,624. Inside ML-KEM both rules are met.

## Limits

This is research code. It has no masking, and power leakage was not measured. Do not use it to protect real data where an attacker can get close to the device.

## Licences

The PQClean files keep their own licence (see `LICENSE` in the ml-kem folders). The new code is under the MIT License (see `LICENSE` in the main folder).
