DPSINTT on ARM Cortex-M4 (emulated) - Real Kyber-512 vs Kyber-512 with DPSI-NTT v2
===================================================================================

1. TOOLS (installed 2026-12-24)
-------------------------------
Arm GNU Toolchain 16.2.Rel1   arm-none-eabi-gcc 16.2.1 (winget Arm.GnuArmEmbeddedToolchain)
QEMU 11.2.0                   qemu-system-arm, board mps2-an386 = ARM MPS2 + AN386 (Cortex-M4)
Unicorn 2.1.4                 Python CPU emulator, CPU model Cortex-M4 (in ..\..\.venv-qiskit)
PQClean ML-KEM-512 "clean"    reference C implementation of FIPS 203 (pqclean\, unmodified)
Compiler flags                -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -O3
                              (+ -flto for the robustness build)

2. WHAT IS COMPARED
-------------------
build\kyber_ref.elf    PQClean ML-KEM-512 reference C  = "Real Kyber-512" on the M4
build\kyber_dpsi.elf   identical except 4 files in dpsi\ (DPSI-NTT v2):
   dpsi\ntt.c       I1 radix-4 forward and inverse NTT (2 layers per pass)
                    I6 16-bit schedule: inverse reduces only the layer-4 sums
                       (128 Barrett) instead of every sum (896 Barrett)
                    I2 inverse scaling merged into the last layer (zf = 1397)
                    I5 fused multiply-accumulate: one Montgomery per output coefficient
   dpsi\poly.c      lazy forward NTT output (no 256 Barrett reductions; bound 26,624)
   dpsi\polyvec.c   A_hat o s_hat uses the fused multiply-accumulate
   dpsi\indcpa.c    keygen reduces s_hat before packing it (the only consumer needing it)
Note: the reference forward NTT already follows the DPSI forward schedule (products
reduced, sums not), so the forward NTT gain comes from radix-4 (I1) only.

3. HOW TO RUN (from DPSINTT\cortex_m4, Python = ..\..\.venv-qiskit\Scripts\python.exe)
--------------------------------------------------------------------------------------
python build.py                     build ref + dpsi firmware  -> build\
python run_qemu.py                  25 KATs on QEMU Cortex-M4 vs kyber-py -> results\qemu_kat.csv
python m4_bench.py                  Unicorn: correctness + instructions/cycles/stack -> results\m4_*.csv
python build.py --lto               same with link-time optimisation -> build_lto\
python run_qemu.py build_lto results_lto
python m4_bench.py --build build_lto --results results_lto

4. RESULTS (-O3; LTO in brackets)
---------------------------------
Correctness
  QEMU mps2-an386, 25 tests:   ek, dk, ciphertext, shared key identical to FIPS 203
                               (kyber-py) 25/25 for both builds; decaps 25/25; tampered
                               ciphertext rejected 25/25. Same for the LTO builds.
  Unicorn, 20 seeds:           full KEM byte-identical to kyber-py 20/20, both builds.
  Unicorn, 1000 inputs each:   NTT, inverse NTT, fused base multiplication (k = 2) exact
                               mod q 1000/1000 incl. worst-case inputs; peak |value| 12,646
                               (NTT), 1,803 (inverse) - all within int16.

Polynomial arithmetic per call (instructions exact; cycles = mid estimate)
                                    ref instr  dpsi instr  ref cyc  dpsi cyc  speed-up
  forward NTT                         20,455     16,090    29,973    21,586   1.39x (1.69x)
  forward NTT + output reduce         24,300     16,091    35,876    21,589   1.66x (2.02x)
  inverse NTT (incl. scaling)         37,742     19,303    52,926    25,816   2.05x (2.07x)
  base mult. + accumulate, k = 2      27,051     16,602    41,066    22,779   1.80x (2.15x)
Reductions per call (measured, calls into reduce.c)
  forward NTT + reduce     ref 896 Montgomery + 256 Barrett   dpsi 896 + 0
  inverse NTT              ref 1152 + 896                     dpsi 1024 + 128
  base mult. acc. (k = 2)  ref 1280 + 256                     dpsi 512 + 256

ML-KEM-512 (mean of 20 seeds)
             ref instr   dpsi instr   ref cycles   dpsi cycles  speed-up mid [low-high model]
  keygen       647,659      601,624      867,237      785,667   1.10x [1.09-1.10]  (LTO 1.10x)
  encaps       731,821      628,739      986,771      822,326   1.20x [1.19-1.20]  (LTO 1.15x)
  decaps       883,318      734,930    1,201,835      963,418   1.25x [1.23-1.25]  (LTO 1.20x)
  Reductions per KEM: decaps 13,312 + 6,656 -> 9,728 + 2,560 (Montgomery + Barrett).
  Stack: identical (keygen 6.1 KB, encaps 8.6 KB, decaps 9.4 KB).
  Flash: firmware 13,908 -> 15,004 bytes (+1,096 B, +7.9 %), from radix-4 code.
  The KEM gain is smaller than the per-function gain because SHAKE-128/256 (matrix
  generation, sampling, hashing) is unchanged and takes most of the KEM time.

5. LIMITATIONS - STATE THESE IN THE PAPER
-----------------------------------------
- Emulated, not measured on hardware. Instruction counts are exact; cycles are ESTIMATES
  from the Cortex-M4 TRM timing table (zero-wait-state memory). The low/mid/high models
  bound branch-refill, load pipelining, IT folding and division timing; speed-ups agree
  to within 2 % across the three models. Real flash wait states (e.g. STM32F407 at
  168 MHz) will change absolute cycles.
- For publishable cycle counts, run the same build\*.elf sources on a real board
  (STM32F4-Discovery or NUCLEO-L4R5ZI) with the DWT cycle counter - the code is unchanged.
  DONE 2026-12-28 on NUCLEO-L4R5ZI: results_board\README_board.txt (board within 0.89-1.03x of
  the mid estimate; speed-ups within 4 % of the emulator; at 120 MHz / 5 WS the KEM gain is
  1.07/1.13/1.17x).
- Baseline is the portable reference C, not the hand-written assembly of pqm4; DPSI-NTT's
  gain over an assembly-optimised NTT has not been measured.
- The forward-NTT gain is from radix-4 (I1); the DPSI reduction schedule contributes in the
  inverse NTT, the skipped output reduction and the fused base multiplication.
- No energy, side-channel or timing-leakage analysis; both builds are constant-time C by
  construction (no secret-dependent branches were added), but this was not tested.
