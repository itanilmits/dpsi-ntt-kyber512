DPSINTT ON REAL HARDWARE - NUCLEO-L4R5ZI (STM32L4R5ZI, ARM Cortex-M4)
=====================================================================
Run 2026-12-28. Real Kyber-512 (PQClean ML-KEM-512 reference C) vs Kyber-512 with DPSI-NTT v2
(dpsi\ntt.c, poly.c, polyvec.c, indcpa.c). The crypto sources are exactly the ones measured in
QEMU / Unicorn (..\results\); only the board platform layer differs
(NUCLEO_L4R5ZI\platform\platform_nucleo.c, stm32l4r5zi.ld). Compiler: arm-none-eabi-gcc 16.2.1,
-mcpu=cortex-m4 -mthumb -mfloat-abi=soft -O3.

Run again (board on USB, from DPSINTT\cortex_m4\board):
    ..\..\..\.venv-qiskit\Scripts\python.exe run_dpsintt_board.py      (~22 min, flashes 4 firmwares)
    ..\..\..\.venv-qiskit\Scripts\python.exe plot_board.py

Two clock settings, both builds in each:
  16 MHz  : HSI16, 0 flash wait states, FLASH_ACR 0x600 (same zero-wait assumption as the emulator)
  120 MHz : PLL, voltage range 1 boost, 5 wait states + ART prefetch/I-cache/D-cache, FLASH_ACR 0x705
            (the deployment clock of this part)
Cycles = DWT_CYCCNT, minus the 9-cycle measurement overhead; median of 101 runs, fresh random
inputs each run (min/max in board_cycles.csv; spread <= 0.05 % at 16 MHz and <= 1.6 % at 120 MHz except keygen, which varies with the
rejection sampling of the matrix A).


1. CORRECTNESS ON THE BOARD (board_correctness.csv) - all PASS, both builds, both clocks
  - 25 FIPS 203 known-answer tests: output lines byte-identical to the QEMU logs
    (..\results\qemu_<variant>.log), which were checked against kyber-py.
  - 1,004 polynomial products A0*B0 + A1*B1 (1,000 random, coefficients in (-q, q), plus all q-1,
    all -(q-1), alternating, zero) through 4 poly_ntt + basemul_acc + invntt, compared with a
    schoolbook negacyclic product mod q computed on the board: 1004/1004 exact.
  - NTT -> reduce -> inverse NTT round trip: 1004/1004 exact.
  - 100 fresh ML-KEM-512 key pairs: decapsulation recovers the key 100/100, a ciphertext with one
    random bit flipped is implicitly rejected 100/100.
  - Largest |coefficient| seen: after poly_ntt ref 1,664 / DPSI 12,860 (lazy output, bound 26,624),
    after basemul_acc 1,664 / 1,664, after inverse NTT 1,679 / 1,827 - all within int16.

  INPUT CONTRACT (found on the board, informational): the DPSI inverse NTT requires |input| <= q/2
  (ntt.c header). Fed the unreduced poly_ntt output directly, invntt(ntt(a)) is wrong for DPSI
  (2/1004 exact, only the zero/trivial inputs) but right for the reference (1004/1004), because the
  reference reduces every sum. Inside ML-KEM this never happens: the inverse NTT only ever receives
  basemul_acc output, which is Barrett-reduced, so the KEM is unaffected (KATs identical). It must
  be stated if DPSI-NTT is offered as a general drop-in NTT. First run with that test counted as a
  failure: first_run_roundtrip_test_unreduced\ (all cycle numbers identical to the final run).


2. CYCLES (board_cycles.csv, board_ref_vs_dpsi.csv)
                                  16 MHz, 0 WS                     120 MHz, 5 WS + cache      emulator
                               ref        DPSI    speed-up      ref        DPSI    speed-up   (mid)
  forward NTT               28,689      20,464     1.40x      28,869      20,631     1.40x    1.39x
  forward NTT + reduce      33,571      20,465     1.64x      33,751      20,637     1.64x    1.66x
  inverse NTT               47,279      23,960     1.97x      47,449      24,132     1.97x    2.05x
  base mult. + acc. (k=2)   38,785      21,961     1.77x      38,890      22,056     1.76x    1.80x
  full product row (k=2)   220,355     127,804     1.72x     221,322     129,139     1.71x      -
  ML-KEM-512 keygen        896,658     811,307     1.105x  1,326,598   1,239,613     1.070x   1.104x
  ML-KEM-512 encaps      1,001,008     843,027     1.187x  1,416,070   1,256,688     1.127x   1.200x
  ML-KEM-512 decaps      1,213,269     982,409     1.235x  1,629,268   1,397,508     1.166x   1.247x
  keygen+encaps+decaps   3,110,935   2,636,743     1.180x  4,371,936   3,893,809     1.123x

  Time per operation:   16 MHz  keygen 56.0 -> 50.7 ms, encaps 62.6 -> 52.7 ms, decaps 75.8 -> 61.4 ms
                        120 MHz keygen 11.05 -> 10.33 ms, encaps 11.80 -> 10.47 ms, decaps 13.58 -> 11.65 ms

  Board vs emulator (board_vs_emulator.csv, 16 MHz): board / emulator-mid = 0.89-1.03;
  13 of 14 values inside the emulator low-high range (reference inverse NTT 47,279 is 0.6 % below
  the low model). Speed-ups agree with the emulator within 4 %.

  Flash wait states (120 MHz): the polynomial functions cost only +0.3-0.8 % more cycles (their small
  loops stay in the ART cache), but the whole KEM costs +34-53 % more cycles, most likely because
  the large SHAKE/Keccak code and the matrix generation miss the cache (not separately measured).
  Since DPSI-NTT only speeds up the polynomial part, the KEM speed-up falls from 1.10/1.19/1.24x at
  0 WS to 1.07/1.13/1.17x at 120 MHz. Report both; the 120 MHz numbers are what a deployed device sees.


3. MEMORY (board_stack.csv, board_code_size.csv)
  Stack high-water marks (painted stack): keygen 6,064 B, encaps 8,728 B, decaps 9,536 B - identical
  for both builds. They are exactly 64 B below the emulator values because the method leaves the
  64 B just below the caller's stack pointer unpainted, i.e. they agree with the emulator.
  Base multiplication + accumulate: ref 516 B, DPSI 40 B (no temporary polynomial).
  Flash: 20,864 -> 21,960 B (+1,096 B, same as the emulator; NTT 160 -> 632 B, inverse 232 -> 708 B
  from the radix-4 code). Static RAM unchanged.


4. WHAT THIS MEANS FOR THE MANUSCRIPT
  - The Cortex-M4 numbers can now be called measured on hardware (STM32L4R5ZI), not only emulated.
  - Claim per function: forward NTT 1.40x, inverse NTT 1.97x, base multiplication 1.77x, full
    product 1.72x; per KEM 1.10-1.24x at zero wait states and 1.07-1.17x at 120 MHz.
  - The baseline is portable reference C, not pqm4 assembly; the gain over an assembly NTT is not
    measured. No power/side-channel measurement (needs a scope or ChipWhisperer).
  - State the inverse-NTT input contract (|x| <= q/2) next to the lazy-reduction claim.


5. FILES
  board_<ref|dpsi>_<16mhz|120mhz>.log   raw serial output of each run
  board_correctness.csv  board_cycles.csv  board_ref_vs_dpsi.csv  board_vs_emulator.csv
  board_stack.csv  board_code_size.csv  graphs\board_speedup.png/.pdf
  Sources: ..\board\dpsintt_board_main.c (firmware), run_dpsintt_board.py (build/flash/analyse),
  plot_board.py; build output in ..\board\build\.
