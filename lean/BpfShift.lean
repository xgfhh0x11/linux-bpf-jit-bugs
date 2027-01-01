/-
  BpfShift.lean  —  machine-checkable core of the shift-count lemma.

  Companion to "Fixed Once, Broken Elsewhere". This states, over fixed-width
  bit vectors, (1) the identity that makes masking equal to the spec's modulo,
  (2) the correctness of the masked lowering, and (3) a concrete divergence
  witness for an unmasked lowering whose count field is wider than log2 w.

  Machine-checked with Lean 4.15.0 (core BitVec only; no Mathlib). The masking
  identity uses the core lemma `Nat.and_pow_two_sub_one_eq_mod`; the divergence
  witness is closed by `decide`. Reproduce with:  lean BpfShift.lean
-/

namespace BpfShift

/-- eBPF reference left shift of a 32-bit value: the count is masked with 31
    (RFC 9669 section 4.1), i.e. taken modulo 32. -/
def specLsh32 (v : BitVec 32) (c : Nat) : BitVec 32 := v <<< (c % 32)

/-- A lowering that masks the count with 31 before the hardware shift. -/
def fixedLsh32 (v : BitVec 32) (c : Nat) : BitVec 32 := v <<< (c &&& 31)

/-- The masking identity for the power-of-two width 32: (c &&& 31) = c % 32. -/
theorem and31_eq_mod (c : Nat) : (c &&& 31) = c % 32 :=
  -- 31 = 2^5 - 1 and 32 = 2^5 hold definitionally.
  Nat.and_pow_two_sub_one_eq_mod c 5

/-- Correctness of the fix: the masked lowering equals the reference, for every
    value and every count (Corollary in the paper). -/
theorem fixed_eq_spec (v : BitVec 32) (c : Nat) : fixedLsh32 v c = specLsh32 v c := by
  unfold fixedLsh32 specLsh32
  rw [and31_eq_mod]

/-- An unmasked lowering whose count field is 8 bits wide (the A32 register
    shifter): the count is used modulo 256. -/
def a32Lsh32 (v : BitVec 32) (c : Nat) : BitVec 32 := v <<< (c % 256)

/-- A full-width left shift clears the word. Proved, not built into a definition. -/
theorem full_shift_zero (v : BitVec 32) : v <<< 32 = 0 := by
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]

/-- Divergence witness (Theorem in the paper): at count 32 and value 1 the
    unmasked A32 lowering returns 0 while the reference returns the value. -/
theorem a32_diverges_at_32 : a32Lsh32 1 32 ≠ specLsh32 1 32 := by decide

/-- The reference leaves the value unchanged at count 32 (32 mod 32 = 0). -/
theorem spec_id_at_32 (v : BitVec 32) : specLsh32 v 32 = v := by
  unfold specLsh32; simp

/-- The unmasked A32 lowering clears every value at count 32. -/
theorem a32_zero_at_32 (v : BitVec 32) : a32Lsh32 v 32 = 0 := full_shift_zero v

/-- Theorem 1 of the paper: for every nonzero value the unmasked lowering
    differs from the reference at count 32. -/
theorem a32_diverges (v : BitVec 32) (h : v ≠ 0) :
    a32Lsh32 v 32 ≠ specLsh32 v 32 := by
  rw [a32_zero_at_32, spec_id_at_32]
  exact fun e => h e.symm


/-! ## The other shifts and the 64-bit width

The same two facts carry the logical and arithmetic right shifts and the 64-bit
forms: masking equals the modulo, so each masked lowering equals the reference
for every value and every count. -/

/-- The masking identity for the width 64: (c &&& 63) = c % 64. -/
theorem and63_eq_mod (c : Nat) : (c &&& 63) = c % 64 :=
  Nat.and_pow_two_sub_one_eq_mod c 6

def specRsh32   (v : BitVec 32) (c : Nat) : BitVec 32 := v >>> (c % 32)
def fixedRsh32  (v : BitVec 32) (c : Nat) : BitVec 32 := v >>> (c &&& 31)
def specArsh32  (v : BitVec 32) (c : Nat) : BitVec 32 := v.sshiftRight (c % 32)
def fixedArsh32 (v : BitVec 32) (c : Nat) : BitVec 32 := v.sshiftRight (c &&& 31)

def specLsh64   (v : BitVec 64) (c : Nat) : BitVec 64 := v <<< (c % 64)
def fixedLsh64  (v : BitVec 64) (c : Nat) : BitVec 64 := v <<< (c &&& 63)
def specRsh64   (v : BitVec 64) (c : Nat) : BitVec 64 := v >>> (c % 64)
def fixedRsh64  (v : BitVec 64) (c : Nat) : BitVec 64 := v >>> (c &&& 63)
def specArsh64  (v : BitVec 64) (c : Nat) : BitVec 64 := v.sshiftRight (c % 64)
def fixedArsh64 (v : BitVec 64) (c : Nat) : BitVec 64 := v.sshiftRight (c &&& 63)

theorem fixedRsh32_eq_spec (v : BitVec 32) (c : Nat) : fixedRsh32 v c = specRsh32 v c := by
  unfold fixedRsh32 specRsh32; rw [and31_eq_mod]
theorem fixedArsh32_eq_spec (v : BitVec 32) (c : Nat) : fixedArsh32 v c = specArsh32 v c := by
  unfold fixedArsh32 specArsh32; rw [and31_eq_mod]
theorem fixedLsh64_eq_spec (v : BitVec 64) (c : Nat) : fixedLsh64 v c = specLsh64 v c := by
  unfold fixedLsh64 specLsh64; rw [and63_eq_mod]
theorem fixedRsh64_eq_spec (v : BitVec 64) (c : Nat) : fixedRsh64 v c = specRsh64 v c := by
  unfold fixedRsh64 specRsh64; rw [and63_eq_mod]
theorem fixedArsh64_eq_spec (v : BitVec 64) (c : Nat) : fixedArsh64 v c = specArsh64 v c := by
  unfold fixedArsh64 specArsh64; rw [and63_eq_mod]

/-! ## The six-bit count of Power and the seven-bit count of its 64-bit forms

slw and srw take six bits of the count, sld and srd seven. A count of exactly
the width therefore clears the register where the reference leaves it alone. -/

def ppcSlw32 (v : BitVec 32) (c : Nat) : BitVec 32 := v <<< (c % 64)
def ppcSrw32 (v : BitVec 32) (c : Nat) : BitVec 32 := v >>> (c % 64)
def ppcSld64 (v : BitVec 64) (c : Nat) : BitVec 64 := v <<< (c % 128)

/-- A full-width logical right shift clears the word. -/
theorem full_ushift_zero (v : BitVec 32) : v >>> 32 = 0 := by
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
  exact Nat.div_eq_of_lt v.isLt

/-- A full-width left shift clears a 64-bit word. -/
theorem full_shift_zero64 (v : BitVec 64) : v <<< 64 = 0 := by
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]

theorem ppcSlw32_diverges (v : BitVec 32) (h : v ≠ 0) :
    ppcSlw32 v 32 ≠ specLsh32 v 32 := by
  have hz : ppcSlw32 v 32 = 0 := full_shift_zero v
  rw [hz, spec_id_at_32]
  exact fun e => h e.symm

theorem ppcSrw32_diverges (v : BitVec 32) (h : v ≠ 0) :
    ppcSrw32 v 32 ≠ specRsh32 v 32 := by
  have hz : ppcSrw32 v 32 = 0 := full_ushift_zero v
  have hs : specRsh32 v 32 = v := by unfold specRsh32; simp
  rw [hz, hs]
  exact fun e => h e.symm

theorem ppcSld64_diverges (v : BitVec 64) (h : v ≠ 0) :
    ppcSld64 v 64 ≠ specLsh64 v 64 := by
  have hz : ppcSld64 v 64 = 0 := full_shift_zero64 v
  have hs : specLsh64 v 64 = v := by unfold specLsh64; simp
  rw [hz, hs]
  exact fun e => h e.symm


/-! ## The synthesised 64-bit shift on a 32-bit host

On a 32-bit back end a 64-bit shift is not one instruction but a sequence over
the two 32-bit halves, branching on whether the count is below 32. The x86-32 and
riscv32 JITs fed this sequence the raw low word of the count register, unmasked,
so a count of 64 takes the "32 or more" branch. The 32-bit shift instruction
there masks its own count to five bits, so the low word is shifted by
(64-32) mod 32 = 0 and lands unshifted in the high half: the result is
lo(v) * 2^32, not zero. We model this and prove it diverges from the reference
at count 64. -/

def synLsh64 (v : BitVec 64) (s : Nat) : BitVec 64 :=
  let lo : BitVec 32 := v.truncate 32
  let hi : BitVec 32 := (v >>> (32 : Nat)).truncate 32
  if s = 0 then v
  else if s < 32 then
    (((hi <<< s) ||| (lo >>> (32 - s))).setWidth 64 <<< (32 : Nat)) ||| (lo <<< s).setWidth 64
  else
    -- the 32-bit shift instruction masks its own count to five bits, so at a
    -- count of 64 the shift amount (64-32) is reduced to 0 and lo is unmoved
    ((lo <<< ((s - 32) &&& 31)).setWidth 64 <<< (32 : Nat))

/-- At count 64 the synthesised shift yields lo(v) in the high half, i.e.
    lo(v) * 2^32, not zero: the inner 32-bit shift masks (64-32) to 0. -/
theorem synLsh64_at_64 (v : BitVec 64) :
    synLsh64 v 64 = (v.truncate 32).setWidth 64 <<< (32 : Nat) := by
  simp only [synLsh64, show (64 = 0) = False by simp, show (64 < 32) = False by simp,
             if_false, show ((64:Nat) - 32) &&& 31 = 0 from by decide,
             BitVec.shiftLeft_zero]

/-- Concrete witness matching the x86-32 and riscv32 logs: LSH64 of 1 by 64
    gives 0x100000000 where the reference gives 1. -/
theorem synLsh64_one_at_64 : synLsh64 1 64 = 0x100000000#64 := by decide

/-- For every nonzero value the unmasked synthesis diverges from the reference
    at count 64: it returns lo(v) * 2^32, the reference returns v. -/
theorem synLsh64_diverges (v : BitVec 64) (hv : v ≠ 0) :
    synLsh64 v 64 ≠ specLsh64 v 64 := by
  have hs : specLsh64 v 64 = v := by unfold specLsh64; simp
  rw [synLsh64_at_64, hs]
  intro h
  apply hv
  have ht := congrArg BitVec.toNat h
  simp only [BitVec.toNat_shiftLeft, BitVec.toNat_setWidth, Nat.shiftLeft_eq] at ht
  have hb := v.isLt
  have hz : v.toNat = 0 := by omega
  exact BitVec.eq_of_toNat_eq (by simp [hz])

end BpfShift
