# powerpc32: sign-extending load leaves a stale high word

The high word of a BPF_MEMSX load is written only if the verifier does not insert zero extensions. The verifier never extends these loads, so the high word keeps its old value.

## Evidence

240 mismatches before (`MISMATCH=000000f0`), none after, in three boots each. BPF_PROBE_MEMSX was not tested.

## Reproducer

The test programs are in [`../harness`](../harness).

## Status

Under review, not merged: [3/3](https://lore.kernel.org/bpf/20261229224323.1656722-1-utkuerol71@gmail.com/)

Fixes: `8ecf3c1dab1c`
