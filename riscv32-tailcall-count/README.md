# riscv32: tail call to an empty slot uses up the tail call limit

The JIT counts a tail call before it knows that the slot holds a program, so a call to an empty slot uses up one of the 33 allowed tail calls. The interpreter counts only calls that succeed. The limit is reached too early, never too late.

## Evidence

`M2` is 33 calls to an empty slot and then a valid one: the JIT returns 0xb2 (target missed) before the fix and 0xcc after, like the interpreter.

## Reproducer

See `repro/`.

## Status

Under review, not merged: [v3](https://lore.kernel.org/bpf/20261229193303.1130041-1-utkuerol71@gmail.com/)

Fixes: `ebf7f6f0a6cd`
