# mips32: 64-bit shift with dst == src

The low word of dst is written before the last use of the shift count. With dst == src the count is overwritten and the high word is shifted by a wrong amount. Counts below 32 are affected.

## Evidence

55 mismatches before (`MISMATCH=00000037`), none after, one boot each.

## Reproducer

The test programs are in [`../harness`](../harness).

## Status

Under review, not merged: [1/2](https://lore.kernel.org/bpf/20261229223714.1655609-1-utkuerol71@gmail.com/)

Fixes: `eb63cfcd2ee8`
