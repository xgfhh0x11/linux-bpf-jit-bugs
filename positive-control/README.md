# Positive control for the back ends with no finding

The harness found nothing on m68k, riscv64 and s390x ([`no-finding`](../no-finding/)).
A clean run means little unless the test is able to fail there. This directory
shows that it is: each of the three JITs was broken in two known ways, and the
same test images were run again.

## Mutants

| Back end | Shift mutant | Tail call mutant |
|---|---|---|
| s390x | revert of `4d8c247f1a21` (the real fix that masks 32-bit shift counts) | revert of `e4094d56c559` (the real fix for the empty slot) |
| m68k | the count of a 32-bit shift is masked with 63, not 31 | the counter is stored before the empty slot check |
| riscv64 | a 32-bit left shift uses the 64-bit instruction | the counter is stored before the empty slot check |

The exact changes are in `mutants/` as diffs against `204d9a62039b`.

## Result

Three boots per kernel, with the same result each time. "Shift" is the number of mismatching runs of the shift
battery (150 programs, 132600 runs). "Tail call" is the number of bad cases among
the 102 tail call cases.

| Back end | Kernel | Shift | Tail call |
|---|---|---|---|
| s390x | control | 0 | 0 |
| s390x | shift mutant | 6515 | 0 |
| s390x | tail call mutant | 0 | 3 |
| m68k | control | 0 | 0 |
| m68k | shift mutant | 6515 | 0 |
| m68k | tail call mutant | 0 | 3 |
| riscv64 | control | 0 | 0 |
| riscv64 | shift mutant | 3239 | 0 |
| riscv64 | tail call mutant | 0 | 3 |

The control is the unmodified kernel built again from the same tree. Each mutant
is caught by its own test and by no other. On riscv64 only the left shift was
changed, so the count is lower.

## Files and method

- `logs/<arch>_<kernel>_<test>_boot<n>.log` -- 54 console logs. The line `V3-TOTAL ...
  MISMATCH=` (hex) gives the shift result and `AT-TOTAL ... tc_bad_cases=` (hex)
  the tail call result. Carriage returns were removed.
- The test images are the ones of [`harness`](../harness/) (`v3` and `at`).
- Kernels: `204d9a62039b` with the configurations of the earlier runs. s390x and
  m68k were built with gcc 11, riscv64 with clang 20.
- Emulators: QEMU 10.2.4 for s390x (see `no-finding/s390x` for why), QEMU 6.2 for
  m68k (`-M virt -cpu m68040`) and riscv64 (`-M virt`).

## Limits

Two of the five kinds of bug were injected. This
shows that the harness can detect these two kinds on these three back ends. It
does not show that it would detect other bugs: it did not find the powerpc64 load
bug in [`in-tree-tests`](../in-tree-tests/).
