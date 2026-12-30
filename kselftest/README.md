# A cross-architecture BPF JIT conformance test (prototype)

Small, self-contained TAP tests that encode the specification rules the JITs
have gotten wrong, so the rule -- not a one-architecture patch -- is what gets
checked. Together the three programs cover all five divergence families in the
taxonomy of the paper *Fixed Once, Broken Elsewhere* (12 cases).

The kernel already has a shared test of this kind: `jit_insns` in
`tools/testing/selftests/bpf/prog_tests/`. Since October 2026 it checks shift
counts at and above the width, and since November 2026 tail call indexes with the
upper 32 bits set. Two older tests of the same suite ask related questions: a
`runtime/jit` case has passed an index above 32 bits since February 2018, and
`tailcalls/tailcall_3` has made one tail call into an empty slot before counting
to 33 since February 2026. All of them are part of `test_progs`, which needs libbpf, BTF and a full
userspace, and BPF CI runs it on x86-64, arm64 and s390x only, so it does not run
on any of the eight back ends in this repository. These programs differ in two
ways: they need only a C compiler and the kernel UAPI headers, and they have one
case that no in-tree test has, a 64-bit shift with dst == src where the high word
is not zero, and a stricter form of one that exists: 33 tail calls into an empty
slot before a real one, where `tailcall_3` makes one. This is
"Lesson 5" of the paper: a shared test helps only where it is run.

They use raw `bpf()` syscalls (no libbpf) and build with host gcc and the
kernel UAPI headers:

    make && sudo make run

## What they check

- **`jit_conformance.c`** (families 1-2: shift counts) -- 32/64-bit register
  shifts with a count >= the width (the count must be masked, not clear the
  register), a 64-bit shift with dst == src (the count must survive the low-word
  write), and arithmetic vs logical right shift. Operands arrive at runtime in
  an XDP packet, so the verifier cannot fold the count to a constant. Each case
  is checked against an independently computed expected value and, on a kernel
  that allows it, between the interpreter and the JIT. Maps to Theorem 1 /
  Corollary 1 and to `lean/BpfShift.lean`.

- **`tailcall_conformance.c`** (families 3-4: tail calls) -- (1) a tail call
  into an *empty* slot must not spend the budget of 33: the test makes 33 such
  calls then one into a real target (retval 0x42; a JIT that charges them falls
  through to 0xdead). (2) the tail-call index is a u32: calling with an index
  whose upper 32 bits are set but whose low 32 bits are valid must still run the
  target (a JIT that compares the full 64-bit register refuses it).

- **`extend_conformance.c`** (family 5: extension, division, store) -- a
  sign-extended 32-bit load must fill the upper word; 64-bit division/modulo by
  a constant must round like the spec; the immediate of a 64-bit store must be
  sign-extended. Each puts the normally-invisible high word into the low 32 bits
  so the u32 retval can see it, and compares against the expected value.

## Modes

The shift test does a true interpreter-vs-JIT differential only on a kernel
built with `CONFIG_BPF_JIT_ALWAYS_ON=n` (so the JIT can be toggled through
`net.core.bpf_jit_enable`). Where the JIT cannot be disabled, it degrades to
checking the active JIT against the spec and says so. The full differential over
every back end runs under QEMU; see `../harness/` for the freestanding runner
that drove the original investigation.

## Relation to the kernel tree

The two cases above could be added to the in-tree tests. That was not proposed
upstream. To build these programs inside `tools/testing/selftests/bpf/` as they
are, copy the `.c` files there and add to that directory's Makefile:

    TEST_GEN_PROGS += jit_conformance tailcall_conformance extend_conformance

They need no bpf-object (`*.bpf.c`) build step, since the test programs are
emitted as raw instructions in C. They print TAP directly and do not use
`kselftest.h`.

## Status

Prototype accompanying the paper and the fixes in this repository. On a
conforming JIT every case passes; on an affected back end the matching case
reports `not ok`. Posted upstream fixes and evidence are in the sibling
directories.
