# mips64: tail call index compared as 64 bits

The tail call index is a u32, but the JIT compares the whole 64-bit register with max_entries. A valid index with a non-zero high word falls through instead of reaching the target. No out-of-bounds access is possible.

## Evidence

See the `hi=` lines for index 1: the JIT misses the target before the fix and reaches it after, in three boots each. The `EMPTY-` and `OOB-THEN-VALID` differences in all logs are the separate bug `mips64-tailcall-count`, which these kernels do not fix.

## Reproducer

The test programs are in [`../harness`](../harness).

## Status

Under review, not merged: [2/2](https://lore.kernel.org/bpf/20261229223714.1655609-1-utkuerol71@gmail.com/)

Fixes: `fbc802de6b10`
