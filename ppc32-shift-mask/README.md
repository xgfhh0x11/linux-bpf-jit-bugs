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

## History of the rule

This JIT was not wrong when it was written. Until 2021 a shift by a count at or
above the width was implementation-defined in BPF, and the JITs emitted the plain
machine instruction. The interpreter has masked the count since June 2021
(`28131e9d9333`), the kernel's ISA document has defined the mask since May 2023
(`8819495a754e`), and RFC 9669 has required it since October 2024. The JITs were
not changed at any of these steps. The s390 JIT was fixed in October 2026
(`4d8c247f1a21`); this patch does the same here. The `Fixes:` tag names the commit
that added the code, which was written before the rule.

## Status
Submitted upstream (v3 2/2), tested by Josef Schlehofer, not merged:
https://lore.kernel.org/bpf/20261229001500.742424-1-utkuerol71@gmail.com/
Fixes: `51c66ad849a7`
