# riscv32: 64-bit shift by register: count not masked, and overwritten when dst == src

The count of a 64-bit shift by register is not masked with 63. In addition, RSH and ARSH with dst == src overwrite the count before the high word is shifted.

## Evidence

1166 of 12150 checks differ from the interpreter before the fix and none after, in three boots each.

## Reproducer

See `repro/`.

## Status

Under review, not merged: [PATCH bpf (list search)](https://lore.kernel.org/bpf/?q=s%3Ariscv+s%3AMask+s%3Ashift+s%3AALU64)

Fixes: `5f316b65e99f`
