# Linux BPF JIT miscompilations

19 fixes for cases where a Linux BPF JIT computes a different result than the
eBPF interpreter, on 32-bit and less common 64-bit architectures. This repository
collects the fixes, evidence and test programs, which are otherwise spread over
many mailing list threads. Two more BPF-related fixes that the same tests found,
but that are not JIT miscompilations --- a truncation in the kernel's MIPS
`atomic64_fetch_*()` and a network-namespace reference imbalance in an xfrm kfunc
--- are [listed separately](#other-bpf-fixes). The numbering below matches Table II
of the accompanying paper.

**All of them are posted; none is merged** (2026-12-30). The eBPF maintainers declined the series; the MIPS atomics fix was posted separately, to the linux-mips list.

| # | Arch | Bug | Fixes | Upstream |
|---|------|-----|-------|----------|
| 1 | powerpc64 | [shift by register: count not masked (32 and 64 bits)](ppc64-shift-mask/) | `156d0e290e96` | [PATCH bpf](https://lore.kernel.org/bpf/20261228182723.664809-1-utkuerol71@gmail.com/) |
| 2 | powerpc32 | [MOV merged into the next ALU instruction (also miscompiles classic BPF)](ppc32-mov-fold/) | `19daf0aef84f` | [v3 1/2](https://lore.kernel.org/bpf/20261229001500.742424-1-utkuerol71@gmail.com/) |
| 3 | powerpc32 | [32-bit shift by register: count not masked](ppc32-shift-mask/) | `51c66ad849a7` | [v3 2/2](https://lore.kernel.org/bpf/20261229001500.742424-1-utkuerol71@gmail.com/) |
| 4 | powerpc32 | [64-bit division and modulo by a constant: wrong shift and rounding](ppc32-divmod-const/) | `51c66ad849a7`, `8ecf3c1dab1c` | [1/3](https://lore.kernel.org/bpf/20261229224323.1656722-1-utkuerol71@gmail.com/) |
| 5 | powerpc32 | [64-bit right shift with dst == src](ppc32-shift64-same-reg/) | `51c66ad849a7` | [2/3](https://lore.kernel.org/bpf/20261229224323.1656722-1-utkuerol71@gmail.com/) |
| 6 | powerpc32 | [sign-extending load leaves a stale high word](ppc32-memsx/) | `8ecf3c1dab1c` | [3/3](https://lore.kernel.org/bpf/20261229224323.1656722-1-utkuerol71@gmail.com/) |
| 7 | arm32 | [shift by register: count not masked (32 and 64 bits)](arm32-shift-mask/) | `39c13c204bb1` | [v2](https://lore.kernel.org/bpf/20261229125922.860042-1-utkuerol71@gmail.com/) |
| 8 | arm32 | [tail call to an empty slot uses up the tail call limit](arm32-tailcall-count/) | `39c13c204bb1` | [PATCH bpf](https://lore.kernel.org/bpf/20261229223725.1655672-1-utkuerol71@gmail.com/) |
| 9 | riscv32 | [64-bit shift by register: count not masked, and overwritten when dst == src](riscv32-shift64/) | `5f316b65e99f` | [PATCH bpf (list search)](https://lore.kernel.org/bpf/?q=s%3Ariscv+s%3AMask+s%3Ashift+s%3AALU64) |
| 10 | riscv32 | [tail call to an empty slot uses up the tail call limit](riscv32-tailcall-count/) | `ebf7f6f0a6cd` | [v3](https://lore.kernel.org/bpf/20261229193303.1130041-1-utkuerol71@gmail.com/) |
| 11 | x86-32 | [64-bit shift by register: count not masked](x86-32-shift64/) | `03f5781be2c7` | [v3](https://lore.kernel.org/bpf/20261229174307.1031274-1-utkuerol71@gmail.com/) |
| 12 | x86-32 | [tail call to an empty slot uses up the tail call limit](x86-32-tailcall-count/) | `03f5781be2c7` | [PATCH bpf](https://lore.kernel.org/bpf/20261230000301.1772995-1-utkuerol71@gmail.com/) |
| 13 | mips32 | [tail call to an empty slot uses up the tail call limit](mips32-tailcall-count/) | `eb63cfcd2ee8` | [v2](https://lore.kernel.org/bpf/20261229194206.1132404-1-utkuerol71@gmail.com/) |
| 14 | mips32 | [64-bit shift with dst == src](mips32-shift64-same-reg/) | `eb63cfcd2ee8` | [1/2](https://lore.kernel.org/bpf/20261229223714.1655609-1-utkuerol71@gmail.com/) |
| 15 | mips64 | [failed tail calls (empty slot or bad index) use up the tail call limit](mips64-tailcall-count/) | `fbc802de6b10` | [PATCH bpf](https://lore.kernel.org/bpf/20261229193316.1130140-1-utkuerol71@gmail.com/) |
| 16 | mips64 | [tail call index compared as 64 bits](mips64-tailcall-index/) | `fbc802de6b10` | [2/2](https://lore.kernel.org/bpf/20261229223714.1655609-1-utkuerol71@gmail.com/) |
| 17 | sparc64 | [tail call to an empty slot uses up the tail call limit](sparc64-tailcall-count/) | `7a12b5031c6b` | [PATCH bpf](https://lore.kernel.org/bpf/20261229193418.1130257-1-utkuerol71@gmail.com/) |
| 18 | sparc64 | [tail call index compared as 64 bits](sparc64-tailcall-index/) | `7a12b5031c6b` | [2/2](https://lore.kernel.org/bpf/20261229223656.1655556-1-utkuerol71@gmail.com/) |
| 19 | sparc64 | [immediate of a 64-bit store not sign extended](sparc64-store-imm/) | `7a12b5031c6b` | [1/2](https://lore.kernel.org/bpf/20261229223656.1655556-1-utkuerol71@gmail.com/) |

The `Fixes` column is the commit that each patch blames, not a merge.

## Other BPF fixes

Two defects that the same interpreter-vs-JIT tests surfaced, neither of them a JIT
miscompilation (sections VII-D and VII-B of the paper):

| Area | Bug | Fixes | Upstream |
|------|-----|-------|----------|
| MIPS atomics | [`atomic64_fetch_*()` return only 32 bits (kernel-wide)](mips-atomic64-fetch/) | `a38ee6bb14a4` | [PATCH](https://lore.kernel.org/linux-mips/20261229224315.1656672-1-utkuerol71@gmail.com/) |
| xfrm kfunc | [network namespace reference imbalance in `bpf_xdp_get_xfrm_state()`](xfrm-kfunc-netns/) | `8f0ec8c68175` | [PATCH bpf](https://lore.kernel.org/bpf/20261229233225.1738174-1-utkuerol71@gmail.com/) |

The MIPS atomics bug is in shared code the interpreter calls; it gave wrong
Landlock domain IDs with clang. The xfrm imbalance was found by reading the source
and then reproduced on a KASAN kernel. See each directory for the evidence.

## Kinds of bugs

- **Shift count not masked.** RFC 9669 section 4.1 masks the count of a shift by
  register with 31 or 63. Several CPUs use more bits of the count, and the JITs
  emitted the plain instruction. These five JITs were written between 2016 and
  March 2021, when a larger count was still implementation-defined: the
  interpreter has masked it since June 2021 (`28131e9d9333`) and RFC 9669 has
  required it since October 2024. They do not conform to the RFC today, but they
  were not wrong when written. The other four kinds were wrong from the start.
- **Shift count overwritten.** On 32-bit CPUs a 64-bit shift takes several
  instructions. With dst == src, writing the low word first destroys the count.
- **Tail call limit.** A tail call that fails must not count towards the limit of
  33. The interpreter was changed in `3733f4be2870`; these JITs count too early.
- **Tail call index.** The index is a u32, but was compared as 64 bits.
- **Wrong extension, shift or rounding** of immediates, loads and divisions.

## Impact

Most of these give a silent wrong value or a missed tail call. Two are different:
with `ppc32-mov-fold` and `ppc32-divmod-const` a register can hold a value outside
of the range that the verifier tracks. For these two, the program that shows it is
held until the fix is merged.

`ppc32-mov-fold`, `ppc32-shift-mask` and `arm32-shift-mask` can also be reached
from classic BPF (`SO_ATTACH_FILTER`, seccomp) without privileges.

## Independent verification

[`technical-verification`](technical-verification/) has Python scripts that model
every defect except `ppc32-mov-fold` and show, with no kernel, where the pre-fix
behaviour differs from the eBPF reference semantics. Each compares the eBPF
reference semantics (what the interpreter computes) against the pre-fix and
post-fix JIT behaviour on the same input, and prints the witness; `run_all.py`
prints a table over all of them. These corroborate the runtime QEMU/KASAN
evidence --- for the tail-call and refcount defects the runtime evidence remains
authoritative.

## Machine-checked core

[`lean`](lean/) is the Lean 4 development behind Section V of the paper. Over
fixed-width `BitVec` it proves the masking identity and the fix's correctness
for LSH/RSH/ARSH at 32 and 64 bits, and the divergence of the unmasked lowerings
--- the A32 register shift, the Power `slw`/`srw`/`sld`, and the synthesised
64-bit shift of the 32-bit hosts (x86-32/riscv32, with the witness
`1 -> 0x100000000`). 21 theorems, no `axiom` and no `sorry`;
`lean BpfShift.lean` type-checks in under a second on the pinned v4.15.0
toolchain.

## Back ends with no finding

The same tests found nothing on m68k, riscv64 and s390x. The logs, and the two
emulator versions that were needed to tell an s390x guest crash under QEMU 6.2
from a JIT defect, are in [`no-finding`](no-finding/).

## Positive control

[`positive-control`](positive-control/) shows that the harness can fail on the
three back ends where it found nothing: each JIT was broken in two known ways
(on s390x by reverting two real fixes) and every mutant was caught.

## The in-tree tests on two affected back ends

[`in-tree-tests`](in-tree-tests/) has the kernel's own tests run on powerpc64
and mips64, where BPF CI does not run them. On powerpc64
`jit_insns/shift_counts` fails on the unpatched kernel (336 checks) and passes
with the fix. On mips64 `tailcalls/tailcall_3` and a `runtime/jit` case from
2018 fail on the unpatched kernel and pass with the two fixes. The powerpc64 run
also found one more defect, a sign-extending 32-bit load at an unaligned offset;
a fix is there and has not been sent upstream.

## History

[`history`](history/) measures the same pattern in the kernel's git history: of
333 fixes to the BPF JIT back ends, 51 belong to 19 chains in which the same
defect was fixed in more than one back end. Eleven chains took more than 30 days;
the longest, the 32-bit tail call index, took 3011 days. The script and the list
of chains are there.

## Layout

Each directory has a README, the patch as posted, `SHA256SUMS.txt` and, except for
`ppc32-mov-fold`, logs from before and after the fix. The `ppc32-shift-mask` logs
from before the fix are bundled with `ppc64-shift-mask` (the same v3 series);
those from after the fix are in its own directory. `ppc32-mov-fold`
has one paired log (JIT off, then on) from an unpatched KASAN kernel; the program
that triggers it is withheld until a fix is merged. Shared test programs are in [`harness`](harness/); a prototype in-tree-style
conformance test, runnable with host gcc, is in [`kselftest`](kselftest/); the
Lean 4 development is in [`lean`](lean/). All
results are from QEMU unless a README says otherwise. The name of the build machine
was replaced in the logs added on 2026-12-30 and later.

## Acknowledgment

An AI system (Claude, Anthropic) assisted with the code, the experiments and the
editing of the text in this repository. The author designed the study, verified
the results and is responsible for the content.

## Archive

Snapshots of this repository are archived on Zenodo. This DOI always leads to the
latest one: https://doi.org/10.5281/zenodo.25726393

The accompanying paper, "Fixed Once, Broken Elsewhere: A Conformance View of
Sibling Bugs in the Linux BPF JIT Compilers" (preprint), is a separate record:
https://doi.org/10.5281/zenodo.25816573

## License

SPDX-License-Identifier: GPL-2.0-only. The kernel sources under `*/` fixes and
the diffs retain the Linux kernel's license.
