# riscv32: 64-bit shift by register: count not masked, and overwritten when dst == src

The count of a 64-bit shift by register is not masked with 63. In addition, RSH and ARSH with dst == src overwrite the count before the high word is shifted.

## Evidence

1166 of 12150 checks differ from the interpreter before the fix and none after, in three boots each.

## Reproducer

See `repro/`.

## History of the rule

This JIT was not wrong when it was written. Until 2021 a shift by a count at or
above the width was implementation-defined in BPF, and the JITs emitted the plain
machine instruction. The interpreter has masked the count since June 2021
(`28131e9d9333`), the kernel's ISA document has defined the mask since May 2023
(`8819495a754e`), and RFC 9669 has required it since October 2024. The JITs were
not changed at any of these steps. The s390 JIT was fixed in October 2026
(`4d8c247f1a21`); this patch does the same here. The `Fixes:` tag names the commit
that added the code, which was written before the rule. This applies to the
missing mask only: the count that is overwritten when dst == src was wrong from the
start.

## Status

Posted, not merged: [PATCH bpf (list search)](https://lore.kernel.org/bpf/?q=s%3Ariscv+s%3AMask+s%3Ashift+s%3AALU64)

Fixes: `5f316b65e99f`
