# arm32 BPF JIT: shift-by-register count not masked

## Summary
`arch/arm/net/bpf_jit_32.c` emits `ARM_LSL_R / ARM_LSR_R / ARM_MOV_SR(ASR)` for
`BPF_ALU/ALU64 | LSH/RSH/ARSH | BPF_X` without masking the count. ARM register
shifts take the count from `Rs[7:0]`, so a count of 32 (or 64 for the 64-bit
halves) shifts the value out, while the eBPF interpreter masks the count with 31
(ALU32) or 63 (ALU64) per RFC 9669 §4.1. The JIT result then differs from the
interpreter; `ARSH` leaks the sign bit.

## Unprivileged reach
Classic BPF reaches this: `bpf_convert_filter()` maps `lsh x` to the same
pattern, and classic BPF is not re-checked by the eBPF verifier. The
reproducer attaches the filter as uid 65534.

## Reproducers (freestanding ARM, no libc; built with clang-20 + lld)
- `repro/arm_cbpf_sock.c` — the changelog's socket filter (`ldi #1; ldx #32;
  lsh x; ret a`) via `SO_ATTACH_FILTER` on a `socketpair`, run with
  `bpf_jit_enable` 0 then 1. Interpreter accepts 1 byte, the unpatched JIT
  drops the packet (recv times out).
- `repro/arm_alu_batt2.c` — 1152 ALU32 programs, JIT vs interpreter in one boot.
- `repro/arm_shift64_batt.c` — 6075 programs with 64-bit shifts by register,
  covering register/stack operands, `dst==src`, and the high word.

Build, e.g.:
```
clang-20 --target=arm-linux-gnueabihf -march=armv7-a -mfloat-abi=soft \
  -ffreestanding -fno-builtin -nostdlib -static -fuse-ld=lld -O2 -e _start \
  -o init repro/arm_cbpf_sock.c
```
Put `init` (plus an empty `/proc`) in an initramfs and boot it:
```
qemu-system-arm -machine virt -cpu cortex-a15 -m 512 -nographic -no-reboot \
  -kernel <zImage> -initrd <initramfs.cpio.gz> \
  -append "console=ttyAMA0 panic=1 rdinit=/init"
```
Kernel: `multi_v7_defconfig` + `BPF_SYSCALL`/`BPF_JIT`, `BPF_JIT_ALWAYS_ON=n`,
base `204d9a62039b`, built with `LLVM=-20`.

## Evidence (three boots each, identical)
| Test | Unpatched | Patched |
|------|-----------|---------|
| cBPF socket filter | interp recv=1, JIT recv=-1/EAGAIN | both recv=1 |
| 1152 ALU32 programs | 31 differ | 0 |
| 6075 64-bit-shift programs | 954 differ | 0 |

`evidence/before.log`, `after.log` (ALU32); `shift64_before_summary.log`,
`shift64_after.log` (ALU64); `cbpf_before.log`, `cbpf_after.log`.

## Changes since v1 (v2)
- Drop the redundant `ARM_MOV_R` before `ARM_AND_I` in the three 64-bit
  helpers; `ARM_AND_I` takes a separate source register, so the move is not
  needed. Noted by the CI review.
- Correct the changelog: `emit_alu_r()`'s shift cases are reached only for
  32-bit shifts, so the reason to mask in the callers is that `emit_alu_r()`
  has no scratch register. Also note that the 64-bit helpers build the shift
  from two 32-bit shifts split at a count of 32, so the count must be masked
  with 63.
- Re-tested with the v2 code: the 64-bit battery (three boots) and the
  32-bit battery all report 0 mismatch
  (`evidence/shift64_after_v2.log`, `evidence/shift32_after_v2.log`).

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
Submitted upstream (v2), not merged:
https://lore.kernel.org/bpf/20261229125922.860042-1-utkuerol71@gmail.com/
