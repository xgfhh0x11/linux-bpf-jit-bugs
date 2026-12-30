# The in-tree tests, run on two affected back ends

The kernel has tests that ask three of the five rules in this repository
(`jit_insns/shift_counts`, `tailcalls/tailcall_3`, and the `runtime/jit` cases
of `verifier_runtime_jit`). They are part of `test_progs`, which BPF CI runs on
x86-64, arm64 and s390x. This directory has the result of running them on
powerpc64 and mips64, two of the eight affected back ends.

## Result on powerpc64

Kernel `204d9a62039b`, ppc64le, `CONFIG_BPF_JIT_ALWAYS_ON=y`, QEMU 6.2
(`-machine pseries -cpu POWER9`), three boots per kernel, same result each time.

| Kernel | `shift_counts` | `ldst_offsets` | `tailcall_3` | `verifier_runtime_jit` |
|---|---|---|---|---|
| unpatched | FAIL, 336 checks | FAIL, 378 checks | pass | pass |
| with the shift fix ([`ppc64-shift-mask`](../ppc64-shift-mask/)) | pass | FAIL, 378 checks | pass | pass |
| with the shift fix and the load fix | pass | pass | pass | pass |

So the in-tree test does catch the shift defect on this back end. It was not
run there.

Three arena subtests of `jit_insns` fail on all three kernels when the arena map
is created (`map 'arena': failed to create: -ENOMEM`), before any JIT-compiled
code runs. The cause was not found.

## Result on mips64

Kernel `204d9a62039b`, mips64el (Malta), `CONFIG_BPF_JIT_ALWAYS_ON=y`, QEMU 6.2
(`-M malta -cpu MIPS64R2-generic`), three boots per kernel, same result each
time.

| Kernel | `tailcall_3` | `runtime/jit: pass > 32bit index to tail_call` | `jit_insns/tail_call` |
|---|---|---|---|
| unpatched | FAIL, `actual 32 != expected 33` | FAIL, `Unexpected retval: 2 != 42` | does not load |
| with both fixes ([`mips64-tailcall-count`](../mips64-tailcall-count/), [`mips64-tailcall-index`](../mips64-tailcall-index/)) | pass | pass | does not load |

So two in-tree tests catch the two mips64 defects. The index test was added in
February 2018 (`16338a9b3ac3`); the present mips64 JIT was written in October
2021 (`fbc802de6b10`).

`jit_insns/tail_call`, the newer test for the same rule, cannot run here. Its
program reads the packet at an unaligned offset, and the verifier refuses that
on an architecture without efficient unaligned access
(`misaligned packet access off 2+0+0 size 8`). It fails on both kernels before
any tail call is made.

Other failures, the same on both kernels, that are not wrong results:
`jit_insns/sign_jumps` fails for the programs with a call between BPF functions
(`-524`; this JIT does not compile such calls and the kernel has no
interpreter), and the three arena subtests fail with `-EOPNOTSUPP` (no arena
support). `jit_insns/shift_counts` passes on both.

## A defect the powerpc64 run found

`jit_insns/ldst_offsets` fails on the unpatched kernel for a reason that is not
in the rest of this repository. A sign-extending 32-bit load
(`BPF_LDX | BPF_MEMSX | BPF_W`) at an offset that is not a multiple of 4 reads
from the offset rounded down. The JIT emits `lwa`, a DS-form instruction, and
`PPC_RAW_LWA()` masks the low two bits of the offset. The 64-bit load in the
same function already uses the indexed form for such offsets: it was fixed for
the same mistake in March 2019 (`86be36f6502c`). The code dates
from `717756c9c8dd` (May 2024).

`0001-powerpc64-bpf-Fix-sign-extending-32-bit-load-at-an-u.patch` is a fix. It
has not been sent upstream and there is no plan to send it. The harness in this repository did not find this
defect; the in-tree test did.

## Files

- `ppc64/logs/` -- console logs: `unpatched_boot_{1,2,3}.log`,
  `shift_fix_boot_{1,2,3}.log`, `shift_and_load_fix_boot_{1,2,3}.log`. Each ends with
  `T3-DONE`. Carriage returns were removed.
- `ppc64/build/init.c` -- the init of the initramfs; it runs the four
  `test_progs` commands and powers off.
- `ppc64/build/kernel.config` -- the kernel configuration: `ppc64le_defconfig`
  merged with the selftests `config`, `config.vm` and `config.ppc64el`, with
  KVM and `CONFIG_WERROR` disabled (a frame-size warning in KVM stops the build
  otherwise).
- `ppc64/build/gcc-wrapper.sh` -- the wrapper used as cross compiler, which adds
  the ppc64el libelf, zlib and zstd from Ubuntu 22.04 packages.

- `mips64/logs/` -- console logs: `unpatched_boot_{1,2,3}.log`,
  `both_fixes_boot_{1,2,3}.log`.
- `mips64/build/init.c`, `kernel.config`, `gcc-wrapper.sh` -- as above. The
  configuration is a Malta 64-bit little-endian one merged with the selftests
  `config` and `config.vm`, with BTF, kprobes, uprobes and BPF events enabled.
  The wrapper is clang 20 with a sysroot.
- `mips64/build/sysroot.sh` -- fetches the Debian 12 mips64el packages (glibc,
  libgcc, libelf, zlib, zstd) that make the sysroot.

## How it was built

`test_progs` was cross-built in the kernel tree with

    make -C tools/testing/selftests/bpf ARCH=powerpc \
        CROSS_COMPILE=<dir>/powerpc64le-linux-gnu- VMLINUX_BTF=<vmlinux> \
        SKIP_LLVM=1 SKIP_DOCS=1 SKIP_LIBBFD=1 SKIP_CRYPTO=1 PERMISSIVE=1 \
        CLANG_SYS_INCLUDES="-idirafter <clang include> -idirafter /usr/powerpc64le-linux-gnu/include" \
        -k test_progs

with clang 20. `PERMISSIVE=1` skips tests whose objects do not build here;
`bpf_testmod.ko` was not built, so tests that need it are skipped. The initramfs
holds `init`, `test_progs`, the `tailcall*.bpf.o` objects and the shared
libraries.

For mips64 the same command was used with `ARCH=mips`, the clang wrapper as
`CROSS_COMPILE`, and `CLANG_CROSS_FLAGS="--target=mips64el-linux-gnuabi64
--sysroot=<sysroot>"`.

## Limits

Two back ends, one emulator version. The other six affected back ends were not
run. The in-tree script supports powerpc64 only among the eight.
