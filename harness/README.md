# Test programs

Freestanding programs that run as init in a small QEMU guest. They load each
BPF program twice, with `net.core.bpf_jit_enable` 0 and 1, and compare the
results. They need a kernel with `CONFIG_BPF_JIT=y` and without
`CONFIG_BPF_JIT_ALWAYS_ON`.

- `v4.c`: single instructions with many operand values. `PART` selects the set
  (logs named v0 to v4).
- `at.c`: atomics and tail calls.
- `fold.c`: a register move followed by a shift.
- `fuzz.c`: random programs, reduced in the guest when a result differs.
- `arch.h`: system call and byte order glue per architecture.
- `Makefile`: portable build. `make TARGET=ppc64le` builds `v4.c` for one
  target; `make local` builds for every target whose cross-gcc is installed and
  prints a matrix. Targets: i386, ppc32, ppc64, ppc64le, sparc64, arm32,
  riscv32/64, mips32/32el/64, s390x, m68k. The source is unmodified across
  targets; only `arch.h` is per-architecture. The result is a freestanding
  static ELF to run as init in a QEMU guest -- not on the host (it reboots at
  exit).
- `mk.sh`, `boot.sh`: the original machine-specific build/boot scripts, kept for
  reference; prefer the `Makefile`. `fold.c` and `fuzz.c` are not built by either.
