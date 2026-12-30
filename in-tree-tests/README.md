# The in-tree tests, run on an affected back end

The kernel has tests that ask three of the five rules in this repository
(`jit_insns/shift_counts`, `tailcalls/tailcall_3`, and the `runtime/jit` cases
of `verifier_runtime_jit`). They are part of `test_progs`, which BPF CI runs on
x86-64, arm64 and s390x. This directory has the result of running them on
powerpc64, one of the eight affected back ends.

## Result

Kernel `204d9a62039b`, ppc64le, `CONFIG_BPF_JIT_ALWAYS_ON=y`, QEMU 6.2
(`-machine pseries -cpu POWER9`), three boots per kernel, same result each time.

| Kernel | `shift_counts` | `ldst_offsets` | `tailcall_3` | `verifier_runtime_jit` |
|---|---|---|---|---|
| unpatched | FAIL, 336 checks | FAIL, 378 checks | pass | pass |
| with the shift fix ([`ppc64-shift-mask`](../ppc64-shift-mask/)) | pass | FAIL, 378 checks | pass | pass |
| with the shift fix and the load fix (one boot) | pass | pass | pass | pass |

So the in-tree test does catch the shift defect on this back end. It was not
run there.

Three arena subtests of `jit_insns` fail to load on all three kernels
(`map 'arena': failed to create: -ENOMEM`). This was not investigated.

## A defect this run found

`jit_insns/ldst_offsets` fails on the unpatched kernel for a reason that is not
in the rest of this repository. A sign-extending 32-bit load
(`BPF_LDX | BPF_MEMSX | BPF_W`) at an offset that is not a multiple of 4 reads
from the offset rounded down. The JIT emits `lwa`, a DS-form instruction, and
`PPC_RAW_LWA()` masks the low two bits of the offset. The 64-bit load in the
same function already uses the indexed form for such offsets. The code dates
from `717756c9c8dd` (May 2024).

`0001-powerpc64-bpf-Fix-sign-extending-32-bit-load-at-an-u.patch` is a fix. It
has not been sent upstream. The harness in this repository did not find this
defect; the in-tree test did.

## Files

- `ppc64/logs/` -- console logs: `unpatched_boot_{1,2,3}.log`,
  `shift_fix_boot_{1,2,3}.log`, `shift_and_load_fix_boot_1.log`. Each ends with
  `T3-DONE`. Carriage returns were removed.
- `ppc64/build/init.c` -- the init of the initramfs; it runs the four
  `test_progs` commands and powers off.
- `ppc64/build/kernel.config` -- the kernel configuration: `ppc64le_defconfig`
  merged with the selftests `config`, `config.vm` and `config.ppc64el`, with
  KVM and `CONFIG_WERROR` disabled (a frame-size warning in KVM stops the build
  otherwise).
- `ppc64/build/gcc-wrapper.sh` -- the wrapper used as cross compiler, which adds
  the ppc64el libelf, zlib and zstd from Ubuntu 22.04 packages.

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

## Limits

One back end, one emulator version. The other seven affected back ends were not
run: the in-tree script does not support them.
