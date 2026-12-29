# mips64: failed tail calls (empty slot or bad index) use up the tail call limit

The JIT counts a tail call before it knows that the slot holds a program, so a call to an empty slot uses up one of the 33 allowed tail calls. The interpreter counts only calls that succeed. The limit is reached too early, never too late. On mips64 an out-of-bounds index is counted as well.

## Evidence

`M2` (empty slot) and `M3OOB` (bad index) return 0xb2 and 0xb4 before the fix and 0xcc after. `CHAIN` shows that the limit is still 33 (0x21).

## Reproducer

See `repro/`.

## Status

Under review, not merged: [PATCH bpf](https://lore.kernel.org/bpf/20261229193316.1130140-1-utkuerol71@gmail.com/)

Fixes: `fbc802de6b10`
