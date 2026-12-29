# powerpc32: 64-bit right shift with dst == src

The low word of dst is written before the last use of the shift count. With dst == src the count is overwritten and the high word is shifted by a wrong amount. The same patch fixes a second bug: when a MOV is merged into the shift (r1 = r2; r1 >>= r3), a count of 32 or more shifts the stale high word of dst. The posted commit message does not mention it yet.

## Evidence

105 mismatches before (`MISMATCH=00000069`), none after. Merged MOV: 248 of 576 right shifts are wrong before (`BAD=000000f8`), none after. Three boots each.

## Reproducer

The test programs are in [`../harness`](../harness).

## Status

Under review, not merged: [2/3](https://lore.kernel.org/bpf/20261229224323.1656722-1-utkuerol71@gmail.com/)

Fixes: `51c66ad849a7`
