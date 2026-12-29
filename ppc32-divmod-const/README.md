# powerpc32: 64-bit division and modulo by a constant: wrong shift and rounding

Unsigned division by a power of two uses an arithmetic shift, a negative immediate is negated instead of being treated as a divisor close to 2^64, and signed division rounds down instead of towards zero. The result can be outside of the range that the verifier tracks. An out-of-bounds access was not demonstrated.

## Evidence

2405 mismatches before (`MISMATCH=00000965`), none after, in three boots each. The program that compares the verifier's range with the JIT value is held until the fix is merged, as for `ppc32-mov-fold`.

## Reproducer

The test programs are in [`../harness`](../harness).

## Status

Under review, not merged: [1/3](https://lore.kernel.org/bpf/20261229224323.1656722-1-utkuerol71@gmail.com/)

Fixes: `51c66ad849a7`, `8ecf3c1dab1c`
