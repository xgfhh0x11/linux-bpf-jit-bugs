# powerpc64 BPF JIT: shifts by register are not masked

## Summary
`arch/powerpc/net/bpf_jit_comp64.c` does not mask the shift count for
`BPF_ALU/ALU64 | LSH/RSH/ARSH | BPF_X`. RFC 9669 §4.1 defines the count as
masked with `& 31` for ALU32 and `& 63` for ALU64; the interpreter implements
that, while the powerpc64 JIT emits raw `slw/srw/sraw/sld/srd/srad`. A count at
or beyond the operand width clears the result (or fills it with the sign for
`sraw/srad`).

## Impact
Silent semantic divergence. The verifier widens the result of a shift by
register to the full range, so memory safety is not broken directly and bounds
checks still hold. Logic that relies on the shift result (hashing, bucketing,
indexing, masking) computes the wrong value, and it is silent: the verifier
accepts the program either way.

Concretely, the reproducer reduces the value to 0 or 1 with `& 1`, multiplies
by 8 and writes into a map value. The interpreter and the x86-64 JIT write into
the second half (slot1); the powerpc64 JIT writes into the first half (slot0).
The program writes to the wrong target and nothing reports it.

## Reproducer
`repro/ppc_bpf_shift.c` loads a program through the kernel syscall, runs it
once with `jit=1` and once with `jit=0`, and prints both words of the map value.

18 instructions: `r1 = 32; r7 = 1; w7 <<= w1; r7 &= 1; r7 *= 8;
r6 = map_lookup(...); r6 += r7; *(u64 *)r6 = 0x41414141`

Expected on unpatched powerpc64: `after_jit1 slot0=1094795585 slot1=0`,
`after_jit0 slot0=57005 slot1=1094795585`. On x86-64 both are slot1.

`repro/ppc_shift_test.c` is an ISA-level micro-proof of the slw/srw count
behaviour.

## Evidence
- `evidence/wrong_slot_before_fix.log` — powerpc64, unpatched: jit1 -> slot0, jit0 -> slot1
- `evidence/wrong_slot_x86_reference.log` — x86-64: slot1 in both cases (conforming)
- `evidence/wrong_slot_after_fix.log` — powerpc64, patched: slot1, same as x86
- `evidence/divergence_before_fix.log` — smallest form, 4 instructions: JIT=0, INTERP=1
  (produced by reverting the patch in the working tree and building a `-dirty` kernel)
- `evidence/divergence_after_fix.log` — same program, patched: JIT=1, INTERP=1
- `evidence/divergence_before_fix_3boots.log` — 3/3 boots, unpatched: JIT=0, INTERP=1
  (same 4-instruction program; source is `repro/ppc_bpf_shift.c.orig` in commit `6738408`)
- `evidence/after_fix_3boots.log` — 3/3 boots, patched, clean
- `evidence/x86_reference.log` — x86-64 reference, conforming

## Status
- powerpc64: fix ready (`0001-*.patch`), checkpatch clean, `Signed-off-by` present.
- powerpc32 (`bpf_jit_comp32.c`): the ALU32 forms carry the same defect by
  inspection; the ALU64 forms look correct. **Not tested.** Needs a follow-up
  patch.
- Submitted upstream on 2026-12-28 as `[PATCH bpf]`, under review:
  https://lore.kernel.org/bpf/20261228182723.664809-1-utkuerol71@gmail.com/
- Archived on Zenodo (tag `v1`): https://doi.org/10.5281/zenodo.25726394

## Running
`VMLINUX=<path> ./run_qemu.sh` — point `VMLINUX` at a patched or unpatched kernel
to compare.

## References
- RFC 9669 §4.1 (shift semantics)
- `4d8c247f1a21` "bpf, s390: Mask the count of 32-bit shifts by register"
