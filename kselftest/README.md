# A cross-architecture BPF JIT conformance test (prototype)

Small, self-contained TAP tests that encode the specification rules the JITs
have gotten wrong, so the rule -- not a one-architecture patch -- is what gets
checked. This is the concrete form of "Lesson 5" in the paper *Fixed Once,
Broken Elsewhere*: a shared, architecture-independent conformance test that any
back end, including ones not yet written, is checked against. Together the three
programs cover all five divergence families in the paper's taxonomy (12 cases).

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

## Dropping into the kernel tree

To run these inside `tools/testing/selftests/bpf/`, copy the `.c` files there
and add to that directory's Makefile:

    TEST_GEN_PROGS += jit_conformance tailcall_conformance extend_conformance

They need no bpf-object (`*.bpf.c`) build step, since the test programs are
emitted as raw instructions in C. The remaining polish is to register them under
the kselftest TAP harness (`kselftest.h`) instead of printing TAP directly.

## Status

Prototype accompanying the paper and the fixes in this repository. On a
conforming JIT every case passes; on an affected back end the matching case
reports `not ok`. Posted upstream fixes and evidence are in the sibling
directories.
