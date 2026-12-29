# sparc64: tail call index compared as 64 bits

The tail call index is a u32, but the JIT compares the whole 64-bit register with max_entries. A valid index with a non-zero high word falls through instead of reaching the target. No out-of-bounds access is possible.

## Evidence

See the `hi=` lines for index 1, one boot each. The before kernel already had the `sparc64-tailcall-count` fix and the after kernel did not, so the `EMPTY-THEN-VALID` differences in the after log are that other bug.

## Reproducer

The test programs are in [`../harness`](../harness).

## Status

Under review, not merged: [2/2](https://lore.kernel.org/bpf/20261229223656.1655556-1-utkuerol71@gmail.com/)

Fixes: `7a12b5031c6b`
