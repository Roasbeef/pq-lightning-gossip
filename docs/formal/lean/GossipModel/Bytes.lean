/-
Bytes and big-endian integers.

Every encoding in the model is a function to `List UInt8`. Lists, rather
than `ByteArray`, are used so that the proofs can work by induction and
`simp`. This file holds the big-endian encoding of fixed-width unsigned
integers, which BOLT 1's `u16`, `u32`, `u64`, BigSize and truncated
integers are all built from, and the lemmas that it round-trips.
-/

namespace Gossip

/-- A byte string. -/
abbrev Bytes := List UInt8

/-- A byte string of exactly `n` bytes, such as a key or a hash. -/
abbrev Vec (n : Nat) := { l : Bytes // l.length = n }

/-- The `k`-byte big-endian encoding of `n mod 256^k`. -/
def be : Nat → Nat → Bytes
  | 0, _ => []
  | k + 1, n => be k (n / 256) ++ [UInt8.ofNat (n % 256)]

/-- The number a big-endian byte string denotes. -/
def unbe (bs : Bytes) : Nat :=
  bs.foldl (fun acc b => acc * 256 + b.toNat) 0

/-- Splits off the first `k` bytes, or fails if there are fewer. -/
def take? (k : Nat) (bs : Bytes) : Option (Bytes × Bytes) :=
  if k ≤ bs.length then some (bs.take k, bs.drop k) else none

@[simp] theorem be_length (k n : Nat) : (be k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [be, ih]

theorem unbe_append_single (l : Bytes) (b : UInt8) :
    unbe (l ++ [b]) = unbe l * 256 + b.toNat := by
  simp [unbe, List.foldl_append]

@[simp] theorem unbe_nil : unbe [] = 0 := rfl

theorem unbe_be (k n : Nat) : unbe (be k n) = n % 256 ^ k := by
  induction k generalizing n with
  | zero => simp [be, unbe]; omega
  | succ k ih =>
    rw [be, unbe_append_single, ih, Nat.pow_succ', Nat.mod_mul]
    simp
    generalize n / 256 % 256 ^ k = x
    omega

/-- Induction from the right end of a list. -/
theorem revInd {P : Bytes → Prop} (nil : P [])
    (snoc : ∀ l b, P l → P (l ++ [b])) (l : Bytes) : P l := by
  rw [← List.reverse_reverse l]
  induction l.reverse with
  | nil => exact nil
  | cons b r ih => rw [List.reverse_cons]; exact snoc _ _ ih

theorem unbe_lt (bs : Bytes) : unbe bs < 256 ^ bs.length := by
  refine revInd (P := fun bs => unbe bs < 256 ^ bs.length) ?_ ?_ bs
  · simp
  · intro l b ih
    rw [unbe_append_single, List.length_append, List.length_singleton,
      Nat.pow_succ]
    have := b.toNat_lt
    generalize 256 ^ l.length = P at ih ⊢
    generalize unbe l = u at ih ⊢
    have h3 : (u + 1) * 256 ≤ P * 256 := Nat.mul_le_mul_right _ ih
    omega

theorem be_unbe (bs : Bytes) : be bs.length (unbe bs) = bs := by
  refine revInd (P := fun bs => be bs.length (unbe bs) = bs) ?_ ?_ bs
  · rfl
  · intro l b ih
    rw [unbe_append_single]
    simp only [List.length_append, List.length_singleton, be]
    have hb := b.toNat_lt
    have h1 : (unbe l * 256 + b.toNat) / 256 = unbe l := by omega
    have h2 : (unbe l * 256 + b.toNat) % 256 = b.toNat := by omega
    rw [h1, h2, ih]
    simp

theorem unbe_be_of_lt {k n : Nat} (h : n < 256 ^ k) : unbe (be k n) = n := by
  rw [unbe_be, Nat.mod_eq_of_lt h]

theorem take?_append {k : Nat} (a rest : Bytes) (h : a.length = k) :
    take? k (a ++ rest) = some (a, rest) := by
  subst h
  simp [take?]

theorem take?_some {k : Nat} {bs a rest : Bytes}
    (h : take? k bs = some (a, rest)) : a.length = k ∧ bs = a ++ rest := by
  unfold take? at h
  split at h
  · cases h
    refine ⟨?_, ?_⟩
    · simp; omega
    · simp
  · cases h

end Gossip
