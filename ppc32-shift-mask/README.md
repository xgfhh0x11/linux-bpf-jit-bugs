# powerpc32 BPF JIT: 32-bit shift-by-register count not masked

## Summary
The powerpc32 JIT emits a bare `slw`/`srw`/`sraw` for `BPF_ALU | LSH/RSH/ARSH |
BPF_X`. These take the count from the low six bits, so when bit 5 of the count
is set the result is zero (or sign-filled for `sraw`) instead of the value
shifted by the count masked with 31, as RFC 9669 §4.1 and the interpreter
require. The 64-bit shift-by-register forms are synthesised from word shifts and
are not affected. This is the powerpc32 counterpart of bug #1 (powerpc64).

## Reproducer
`../ppc64-shift-mask/repro/shift_matrix.c` covers both arches; build it with
`-m32 -mbig-endian -mcpu=powerpc` for powerpc32 (see that directory's README).

## Evidence
Three boots on QEMU mac99/G4, `pmac32_defconfig` + BPF JIT, base `204d9a62039b`:
30 of 78 ALU32 cases differed before the fix, none after; the 78 ALU64 cases
never differed. Boot logs before the fix:
`../ppc64-shift-mask/evidence/ppc32_before_boot*.log`. After the fix:
`evidence/ppc32_after_boot*.log` (this patch alone) and
`evidence/ppc32_series_boot*.log` (the whole v3 series). Each of the six ends in
`SUMMARY ALU32 diff=0/78 ALU64 diff=0/78 interp_vs_rfc=0 errors=0`. The name of
the build machine was replaced in these six logs.

## Status
Submitted upstream (v3 2/2), tested by Josef Schlehofer, not merged:
https://lore.kernel.org/bpf/20261229001500.742424-1-utkuerol71@gmail.com/
Fixes: `51c66ad849a7`
