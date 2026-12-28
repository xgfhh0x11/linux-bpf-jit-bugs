# powerpc64 BPF JIT: shifts by register are not masked

## Summary
`arch/powerpc/net/bpf_jit_comp64.c` does not mask the shift count for
`BPF_ALU/ALU64 | LSH/RSH/ARSH | BPF_X`. RFC 9669 §4.1 requires the count to be
masked with `& 31` for 32-bit and `& 63` for 64-bit, which the interpreter does.
The ppc64 JIT emits the raw `slw/srw/sraw/sld/srd/srad`, and when the count
exceeds the operand width the result is flushed to 0 (sign-filled for the
arithmetic right shifts).

## Impact
Silent semantic divergence. Memory safety is not directly broken: the verifier
widens a register-shift result to its full range, so bounds checks still hold.
Program logic that depends on the shift result (hashing, bucket selection, size
computation) computes the wrong value.

## Reproducer
4 instructions: `r1 = 32; r7 = 1; w7 <<= w1; exit`
- interpreter / x86-64: 1
- ppc64 JIT: 0

The reproducer writes the result into a map value and reads it back (oracle):
`repro/ppc_bpf_shift.c`.

## Evidence
- `evidence/divergence_before_fix.log` — unpatched: JIT=0, INTERP=1
- `evidence/divergence_after_fix.log` — patched: JIT=1, INTERP=1
- `evidence/after_fix_3boots.log` — 3/3 boots, patched
- `evidence/x86_reference.log` — x86-64 reference, conforms

> Note: the `before` log was produced from the **same commit built `-dirty`**
> with the fix reverted in the working tree; its version string looks identical
> to `after`, the distinguishing marker is `#4 ...-dirty` (before) vs `#5` (after).

## Status
- ppc64: patch ready (`0001-*.patch`), checkpatch clean.
- ppc32 (`bpf_jit_comp32.c`): NOT VERIFIED — likely the same class of bug, not
  inspected; not included in this package.
- Not submitted upstream yet. Source of truth: this folder + SHA256SUMS.txt.

## Running
`VMLINUX=<path> ./run_qemu.sh` — change `VMLINUX` to compare a patched vs an
unpatched kernel.
