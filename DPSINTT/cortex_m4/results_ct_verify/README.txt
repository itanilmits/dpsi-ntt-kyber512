Symbolic verification of the board programs board/build/dpsintt_ref_16mhz.elf and dpsintt_dpsi_16mhz.elf
Tool: angr 10.0.10, capstone 5.0.9, kyber-py (test data). Script: ../ct_verify/ct_verify_binary.py (about 1.5 hours; --quick: about 10 minutes)

Rule: no branch, jump target, load or store address, division operand, or condition of a conditional load or store may depend on a secret.
Every secret byte is a free symbol. A function passes if its single path returns without a report.
ct_verify_results.csv, ct_verify.log   first run (values whose name starts with "sec" are secret)
ct_verify_strict.log                   second run on another computer: every unknown value counts as secret. Same result.

Public by definition: the seed rho of the matrix, which is part of the public key. Without this, the public sampling loop of gen_matrix is reported.
Limits: the processor model of angr has to be trusted. The complete phases were verified for all secrets but for one public key and one ciphertext.
This says nothing about power or electromagnetic leakage. ct-verif itself was not used.
