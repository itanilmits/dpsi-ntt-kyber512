review_<variant>_<clock>.log       1,000 runs with a new key pair for every run (S lines: used in the paper)
review_ct_<variant>_<clock>.log    fixed-versus-random timing test (T lines: sums, H lines: every cycle count that occurred)
review_statistics.csv, review_speedup_ci.csv, review_timing_leak_test.csv   evaluation

Note: the T lines in review_<variant>_<clock>.log come from a first version of the timing test and are not used. In that
version the two groups ran different set-up code (a struct copy or a random fill) directly before the timer. This shifted the
two groups by about 1 cycle at 16 MHz and up to about 80 cycles at 120 MHz, in the reference and in DPSI-NTT. In the present version both groups run
the same code before the timer, and the shift is gone.

review_energy_pairs.csv       energy test used in the paper: 88 readings, order reference, DPSI-NTT, DPSI-NTT, reference
evaluate_energy_pairs.py      computes the energy table of the paper from it
review_energy_readings.csv    earlier energy test, not used for the table: DPSI-NTT at 16 MHz is incomplete, and the two programs
                              were not measured in turns. Its currents of the reference at 16 MHz are up to 0.4 mA higher.
