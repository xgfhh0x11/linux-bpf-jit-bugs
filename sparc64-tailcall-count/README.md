# sparc64: tail call to an empty slot uses up the tail call limit

The JIT counts a tail call before it knows that the slot holds a program, so a call to an empty slot uses up one of the 33 allowed tail calls. The interpreter counts only calls that succeed. The limit is reached too early, never too late.

## Evidence

`M2` returns 0xb2 (target missed) before the fix and 0xcc after, in three boots each.

## Reproducer

See `repro/`.

## Status

Under review, not merged: [PATCH bpf](https://lore.kernel.org/bpf/20261229193418.1130257-1-utkuerol71@gmail.com/)

Fixes: `7a12b5031c6b`
