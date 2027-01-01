# Machine-checked core (Lean 4)

`BpfShift.lean` is the machine-checked core of the shift-count family, the
Theorem and Corollary of Section V of the accompanying paper. Over fixed-width
`BitVec` it proves:

- the masking identity `c & (w-1) = c mod w` for power-of-two `w`, hence the
  masked lowering equals the RFC 9669 section 4.1 reference for LSH/RSH/ARSH at
  both 32 and 64 bits (the fix is correct);
- the divergence of the unmasked lowerings: the A32 register shift (count mod
  256) and the Power `slw`/`srw`/`sld` (6- and 7-bit counts) clear the word at
  count 32/64 where the reference leaves it;
- the synthesised 64-bit shift of the 32-bit hosts: fed an unmasked count of 64
  it returns `lo(v) * 2^32` (x86-32, riscv32), diverging from the reference for
  every non-zero value, with the concrete witness `1 -> 0x100000000` that
  matches the x86-32 and riscv32 logs.

21 theorems, no `axiom` and no `sorry`; core `BitVec` only, no Mathlib. It
type-checks in under a second with the toolchain pinned in `lean-toolchain`:

```
elan default leanprover/lean4:v4.15.0   # first time only
lean BpfShift.lean                       # exits 0, prints nothing
```
