# Linux BPF JIT miscompilations

Four cases where a Linux BPF JIT computes a different result than the eBPF
interpreter. Each was found by differential testing of the JIT against the
interpreter, confirmed under QEMU with before/after boots, and submitted
upstream. All four are public on the kernel mailing list; this repository
collects the reproducers, evidence and fixes in one place.

| # | Arch | Bug | Fixes | Upstream |
|---|------|-----|-------|----------|
| 1 | powerpc64 | shift-by-register count not masked (ALU32 & ALU64) | `156d0e290e96` | [PATCH bpf](https://lore.kernel.org/bpf/20261228182723.664809-1-utkuerol71@gmail.com/) |
| 2 | powerpc32 | MOV merged into the next ALU instruction (wrong value; also miscompiles cBPF) | `19daf0aef84f` | [v3 1/2](https://lore.kernel.org/bpf/20261229001500.742424-1-utkuerol71@gmail.com/) |
| 3 | powerpc32 | 32-bit shift-by-register count not masked | `51c66ad849a7` | [v3 2/2](https://lore.kernel.org/bpf/20261229001500.742424-1-utkuerol71@gmail.com/) |
| 4 | arm32 | shift-by-register count not masked (ALU32 & ALU64) | `39c13c204bb1` | [PATCH bpf](https://lore.kernel.org/bpf/20261229120758.854973-1-utkuerol71@gmail.com/) |

## Common root cause

RFC 9669 §4.1 defines a shift by register as `dst <<= (src & mask)`, with
`mask` 31 for 32-bit and 63 for 64-bit operations. The interpreter implements
that. Several target ISAs take the shift count from more bits than the operand
width (PowerPC word shifts use 6 bits, doubleword 7; ARM register shifts use
`Rs[7:0]`), so a count at or beyond the width clears the result or fills it with
the sign instead of wrapping. The JITs emitted the raw instruction without
masking.

The verifier widens the result of a shift by register to the full range, so the
JIT value stays inside the tracked range and bounds checks still hold: the
effect is a silent wrong value, not an out-of-bounds access. Bug #2 is
different — it can make a register hold a value the verifier does not track.

Bugs #2, #3 and #4 are reachable unprivileged: `bpf_convert_filter()` maps
classic BPF to the same patterns, and classic BPF (`SO_ATTACH_FILTER`, seccomp)
is not re-checked by the eBPF verifier.

## Status

Each patch is under review on the BPF list; none is merged yet. The `Fixes:`
column is the commit each patch blames, not a merge. Directories per bug hold
the reproducer, the fix as posted, and before/after evidence.

## Provenance

- Archived on Zenodo; the concept DOI resolves to the latest version:
  https://doi.org/10.5281/zenodo.25726393 (version 1, tag `v1`, archived only
  powerpc64 (#1); the current version adds the powerpc32 and arm32 bugs).
- Hashes for each directory are in its `SHA256SUMS.txt`.

## License

SPDX-License-Identifier: GPL-2.0-only. The kernel sources under `*/` fixes and
the diffs retain the Linux kernel's license.
