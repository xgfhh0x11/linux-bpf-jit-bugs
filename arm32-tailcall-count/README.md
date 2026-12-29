# arm32: tail call to an empty slot uses up the tail call limit

The JIT counts a tail call before it knows that the slot holds a program, so a call to an empty slot uses up one of the 33 allowed tail calls. The interpreter counts only calls that succeed. The limit is reached too early, never too late.

## Evidence

With 33, 34 and 40 calls to an empty slot before a valid one, the JIT misses the target before the fix and reaches it after, in three boots each.

## Reproducer

See `repro/`.

## Status

Under review, not merged: [PATCH bpf](https://lore.kernel.org/bpf/20261229223725.1655672-1-utkuerol71@gmail.com/)

Fixes: `39c13c204bb1`
