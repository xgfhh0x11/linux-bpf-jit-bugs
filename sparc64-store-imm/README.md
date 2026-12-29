# sparc64: immediate of a 64-bit store not sign extended

`BPF_ST | BPF_MEM | BPF_DW` must store its immediate sign extended to 64 bits. The JIT zero extends it, so storing 0x80000001 leaves the high word 0 instead of 0xffffffff.

## Evidence

Opcode 7a: 90 mismatches before (`mm=0000005a`), none after, one boot each. The mismatches of opcode bf that remain in both logs are MOVSX, which this JIT does not implement; they are not part of this fix.

## Reproducer

The test programs are in [`../harness`](../harness).

## Status

Under review, not merged: [1/2](https://lore.kernel.org/bpf/20261229223656.1655556-1-utkuerol71@gmail.com/)

Fixes: `7a12b5031c6b`
