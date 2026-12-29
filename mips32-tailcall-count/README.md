# mips32: tail call to an empty slot uses up the tail call limit

The JIT counts a tail call before it knows that the slot holds a program, so a call to an empty slot uses up one of the 33 allowed tail calls. The interpreter counts only calls that succeed. The limit is reached too early, never too late.

## Evidence

`M2` is 33 calls to an empty slot and then a valid one: 0xb2 (missed) before, 0xcc after. `CHAIN` shows that the limit is still 33 (0x21).

## Reproducer

See `repro/`.

## Status

Under review, not merged: [v2](https://lore.kernel.org/bpf/20261229194206.1132404-1-utkuerol71@gmail.com/)

Fixes: `eb63cfcd2ee8`
