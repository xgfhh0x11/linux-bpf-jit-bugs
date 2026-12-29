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
- `mk.sh`, `boot.sh`: build and boot scripts. They contain paths of the machine
  they were written on, so adapt them before use. `fold.c` and `fuzz.c` are not
  built by `mk.sh`.
