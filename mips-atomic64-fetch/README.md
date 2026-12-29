# mips64: `atomic64_fetch_*()` return only 32 bits (kernel-wide, not a JIT bug)

ATOMIC_FETCH_OP() declares its temporaries as int for the 64-bit functions too, so the returned old value is truncated to 32 bits and sign extended. The value in memory is correct. The BPF interpreter uses these functions, which is how it was found, but every user of the return value is affected.

## Evidence

clang 20: 2160 bad results before (`BAD=00000870`), none after, in three boots each. With GCC 10 this test shows no difference; the patch explains why GCC is still affected. The `kunit` logs are the kernel's own Landlock ID tests, which fail before and pass after. The remaining tail call differences in these logs belong to `mips64-tailcall-count` and `mips64-tailcall-index`.

## Reproducer

The test programs are in [`../harness`](../harness).

## Status

Under review, not merged: [PATCH](https://lore.kernel.org/linux-mips/20261229224315.1656672-1-utkuerol71@gmail.com/)

Fixes: `a38ee6bb14a4`
