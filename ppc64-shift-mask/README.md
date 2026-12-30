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

`repro/shift_matrix.c` (added after `v1`) runs LSH/RSH/ARSH by register, ALU32 and
ALU64, with 13 counts from 0 to 127 on two values, and compares the JIT, the
interpreter and a reference model of RFC 9669. It builds against the kernel's
nolibc, with `KSRC` a kernel tree after `make ARCH=powerpc headers`:

```
powerpc64le-linux-gnu-gcc -O2 -fno-stack-protector -static -nostdlib -nostdinc \
  -isystem $(powerpc64le-linux-gnu-gcc -print-file-name=include) \
  -I$KSRC/usr/include -include $KSRC/tools/include/nolibc/nolibc.h \
  repro/shift_matrix.c -o init
```

For powerpc32 add `-m32 -mbig-endian -mcpu=powerpc -mno-altivec -mno-vsx`. Run it
as `/init` of an initramfs.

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

`shift_matrix.c`, JIT results that differ from the interpreter (three boots each,
identical; the interpreter matched RFC 9669 in every case):

| Kernel | ALU32 | ALU64 | Logs |
|---|---|---|---|
| powerpc64, unpatched | 30/78 | 21/78 | `evidence/ppc64_matrix_before_boot*.log` |
| powerpc64, patched | 0/78 | 0/78 | `evidence/ppc64_matrix_after_boot*.log` |
| powerpc32, unpatched | 30/78 | 0/78 | `evidence/ppc32_before_boot*.log` |

powerpc64 ran on QEMU pseries/POWER9, powerpc32 on QEMU mac99/G4
(`pmac32_defconfig` plus BPF JIT, base `204d9a62039b`).

## History of the rule

This JIT was not wrong when it was written. Until 2021 a shift by a count at or
above the width was implementation-defined in BPF, and the JITs emitted the plain
machine instruction. The interpreter has masked the count since June 2021
(`28131e9d9333`), the kernel's ISA document has defined the mask since May 2023
(`8819495a754e`), and RFC 9669 has required it since October 2024. The JITs were
not changed at any of these steps. The s390 JIT was fixed in October 2026
(`4d8c247f1a21`); this patch does the same here. The `Fixes:` tag names the commit
that added the code, which was written before the rule.

## Status
- powerpc64: fix ready (`0001-*.patch`), checkpatch clean, `Signed-off-by` present.
- powerpc32 (`bpf_jit_comp32.c`): the ALU32 shift forms carry the same defect. Fix
  submitted on 2026-12-29, not merged:
  https://lore.kernel.org/bpf/20261228221547.711994-3-utkuerol71@gmail.com/
  The ALU64 forms are correct (0/78 under QEMU, see the table above).
- Submitted upstream on 2026-12-28 as `[PATCH bpf]`, not merged:
  https://lore.kernel.org/bpf/20261228182723.664809-1-utkuerol71@gmail.com/
- Archived on Zenodo (tag `v1`): https://doi.org/10.5281/zenodo.25726394

## Running
`VMLINUX=<path> ./run_qemu.sh` — point `VMLINUX` at a patched or unpatched kernel
to compare.

## References
- RFC 9669 §4.1 (shift semantics)
- `4d8c247f1a21` "bpf, s390: Mask the count of 32-bit shifts by register"
