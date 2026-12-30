# x86-32: 64-bit shift by register: count not masked

The count of a 64-bit shift by register is not masked with 63, so a count of 64 takes the path for counts of 32 and more.

## Evidence

960 of 12150 checks differ before the fix and none after, in three boots each. The after logs are from v2; v3 changes only comments.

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
that added the code, which was written before the rule.

## Status

Posted, not merged: [v3](https://lore.kernel.org/bpf/20261229174307.1031274-1-utkuerol71@gmail.com/)

Fixes: `03f5781be2c7`
