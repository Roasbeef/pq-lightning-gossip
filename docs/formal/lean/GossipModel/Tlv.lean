import GossipModel.Bytes

/-
BigSize and TLV streams, as BOLT 1 defines them.

Every message of the draft spec is a pure TLV message: a 2-byte type and
a TLV stream. The identity record is a TLV stream too. This file defines
the encoding of a stream once, with the two properties every message
inherits from it: decoding an encoded stream gives the stream back, and a
byte string that decodes was produced by encoding what it decoded to. The
second is what makes the encoding canonical: a decoder that accepts a
string accepts only the one string a sender could have produced.
-/

namespace Gossip

/-- The largest value a BigSize holds is `2^64 - 1`. -/
def bigsizeBound : Nat := 2 ^ 64

/-- BOLT 1's BigSize: the minimal one of four encodings. -/
def bigsize (n : Nat) : Bytes :=
  if n < 0xfd then [UInt8.ofNat n]
  else if n < 0x10000 then 0xfd :: be 2 n
  else if n < 0x100000000 then 0xfe :: be 4 n
  else 0xff :: be 8 n

/-- The length of `bigsize n`. -/
def bigsizeLen (n : Nat) : Nat :=
  if n < 0xfd then 1
  else if n < 0x10000 then 3
  else if n < 0x100000000 then 5
  else 9

/-- Reads one BigSize. Fails on short input and on a non-minimal encoding,
as BOLT 1 requires. -/
def readBigSize : Bytes → Option (Nat × Bytes)
  | [] => none
  | b :: rest =>
    if b.toNat < 0xfd then some (b.toNat, rest)
    else if b = 0xfd then
      match take? 2 rest with
      | some (v, r) => if 0xfd ≤ unbe v then some (unbe v, r) else none
      | none => none
    else if b = 0xfe then
      match take? 4 rest with
      | some (v, r) => if 0x10000 ≤ unbe v then some (unbe v, r) else none
      | none => none
    else
      match take? 8 rest with
      | some (v, r) => if 0x100000000 ≤ unbe v then some (unbe v, r) else none
      | none => none

@[simp] theorem bigsize_length (n : Nat) : (bigsize n).length = bigsizeLen n := by
  unfold bigsize bigsizeLen
  split <;> (try split) <;> (try split) <;> simp

theorem bigsizeLen_pos (n : Nat) : 1 ≤ bigsizeLen n := by
  unfold bigsizeLen; split <;> (try split) <;> (try split) <;> omega

theorem readBigSize_bigsize (n : Nat) (rest : Bytes) (h : n < bigsizeBound) :
    readBigSize (bigsize n ++ rest) = some (n, rest) := by
  unfold bigsizeBound at h
  unfold bigsize
  by_cases h1 : n < 0xfd
  · have hm : n % 256 = n := Nat.mod_eq_of_lt (by omega)
    simp [h1, readBigSize, hm]
  by_cases h2 : n < 0x10000
  · simp only [h1, h2, ite_false, ite_true, List.cons_append]
    simp [readBigSize, take?_append _ _ (be_length 2 n),
      unbe_be_of_lt (k := 2) (n := n) (by simp; omega)]
    omega
  by_cases h3 : n < 0x100000000
  · simp only [h1, h2, h3, ite_false, ite_true, List.cons_append]
    simp [readBigSize, take?_append _ _ (be_length 4 n),
      unbe_be_of_lt (k := 4) (n := n) (by simp; omega)]
    omega
  · simp only [h1, h2, h3, ite_false, List.cons_append]
    simp [readBigSize, take?_append _ _ (be_length 8 n),
      unbe_be_of_lt (k := 8) (n := n) (by simp; omega)]
    omega

theorem readBigSize_some {bs rest : Bytes} {n : Nat}
    (h : readBigSize bs = some (n, rest)) :
    bs = bigsize n ++ rest ∧ n < bigsizeBound := by
  unfold bigsizeBound
  match bs with
  | [] => simp [readBigSize] at h
  | b :: tl =>
    simp only [readBigSize] at h
    have hb := b.toNat_lt
    by_cases h1 : b.toNat < 0xfd
    · simp only [h1, ite_true, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      refine ⟨?_, by omega⟩
      simp [bigsize, h1]
    simp only [h1, ite_false] at h
    by_cases h2 : b = 0xfd
    · subst h2
      simp only [ite_true] at h
      split at h
      · rename_i v r hv
        obtain ⟨hl, rfl⟩ := take?_some hv
        split at h
        · simp only [Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          have := unbe_lt v
          rw [hl] at this
          refine ⟨?_, by omega⟩
          have hne : ¬ unbe v < 0xfd := by omega
          have hlt : unbe v < 0x10000 := by simpa using this
          simp only [bigsize, hne, hlt, ite_false, ite_true, List.cons_append]
          rw [← hl, be_unbe]
        · cases h
      · cases h
    simp only [h2, ite_false] at h
    by_cases h3 : b = 0xfe
    · subst h3
      simp only [ite_true] at h
      split at h
      · rename_i v r hv
        obtain ⟨hl, rfl⟩ := take?_some hv
        split at h
        · simp only [Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          have := unbe_lt v
          rw [hl] at this
          refine ⟨?_, by omega⟩
          have hne : ¬ unbe v < 0xfd := by omega
          have hne2 : ¬ unbe v < 0x10000 := by omega
          have hlt : unbe v < 0x100000000 := by simpa using this
          simp only [bigsize, hne, hne2, hlt, ite_false, ite_true, List.cons_append]
          rw [← hl, be_unbe]
        · cases h
      · cases h
    simp only [h3, ite_false] at h
    have h4 : b = 0xff := by
      apply UInt8.toNat_inj.mp
      have : b.toNat ≠ 0xfd := fun e => h2 (UInt8.toNat_inj.mp (by simpa using e))
      have : b.toNat ≠ 0xfe := fun e => h3 (UInt8.toNat_inj.mp (by simpa using e))
      simp; omega
    subst h4
    split at h
    · rename_i v r hv
      obtain ⟨hl, rfl⟩ := take?_some hv
      split at h
      · simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        have := unbe_lt v
        rw [hl] at this
        refine ⟨?_, by simpa using this⟩
        have hne : ¬ unbe v < 0xfd := by omega
        have hne2 : ¬ unbe v < 0x10000 := by omega
        have hne3 : ¬ unbe v < 0x100000000 := by omega
        simp only [bigsize, hne, hne2, hne3, ite_false, List.cons_append]
        rw [← hl, be_unbe]
      · cases h
    · cases h

/-- One TLV record: a type and a value. -/
abbrev Rec := Nat × Bytes

/-- The encoding of one record: BigSize type, BigSize length, value. -/
def encRec (r : Rec) : Bytes := bigsize r.1 ++ bigsize r.2.length ++ r.2

/-- The length of a record whose value is `n` bytes, for type `t`. -/
def recLen (t n : Nat) : Nat := bigsizeLen t + bigsizeLen n + n

@[simp] theorem encRec_length (r : Rec) : (encRec r).length = recLen r.1 r.2.length := by
  simp [encRec, recLen]; omega

/-- Reads one record. Fails if the value is shorter than its length says. -/
def readRec (bs : Bytes) : Option (Rec × Bytes) :=
  match readBigSize bs with
  | none => none
  | some (t, r1) =>
    match readBigSize r1 with
    | none => none
    | some (l, r2) =>
      match take? l r2 with
      | none => none
      | some (v, r3) => some ((t, v), r3)

/-- A record list a stream may hold: types strictly ascending, and every
type and length small enough for a BigSize. -/
def WfRecs (rs : List Rec) : Prop :=
  rs.Pairwise (fun a b => a.1 < b.1) ∧
    ∀ r ∈ rs, r.1 < bigsizeBound ∧ r.2.length < bigsizeBound

/-- The encoding of a stream: its records, one after another. -/
def encStream (rs : List Rec) : Bytes := (rs.map encRec).flatten

/-- Reads records until the input is empty. The fuel is the input length,
which is enough since every record takes at least two bytes. -/
def readRecs : Nat → Bytes → Option (List Rec)
  | _, [] => some []
  | 0, _ :: _ => none
  | fuel + 1, b :: bs =>
    match readRec (b :: bs) with
    | none => none
    | some (r, rest) =>
      match readRecs fuel rest with
      | none => none
      | some rs => some (r :: rs)

/-- Decodes a TLV stream. Fails on a short record and on types that are
not strictly ascending, as BOLT 1 requires. -/
def decStream (bs : Bytes) : Option (List Rec) :=
  match readRecs bs.length bs with
  | none => none
  | some rs => if rs.Pairwise (fun a b => a.1 < b.1) then some rs else none

theorem readRec_encRec (r : Rec) (rest : Bytes)
    (h1 : r.1 < bigsizeBound) (h2 : r.2.length < bigsizeBound) :
    readRec (encRec r ++ rest) = some (r, rest) := by
  simp only [readRec, encRec, List.append_assoc]
  rw [readBigSize_bigsize _ _ h1]
  simp only
  rw [readBigSize_bigsize _ _ h2]
  simp only
  rw [take?_append _ _ rfl]

theorem readRec_some {bs rest : Bytes} {r : Rec}
    (h : readRec bs = some (r, rest)) :
    bs = encRec r ++ rest ∧ r.1 < bigsizeBound ∧ r.2.length < bigsizeBound := by
  unfold readRec at h
  split at h
  · cases h
  · rename_i t r1 h1
    split at h
    · cases h
    · rename_i l r2 h2
      split at h
      · cases h
      · rename_i v r3 h3
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨e1, b1⟩ := readBigSize_some h1
        obtain ⟨e2, b2⟩ := readBigSize_some h2
        obtain ⟨e3, e4⟩ := take?_some h3
        subst e1 e2 e4
        refine ⟨?_, b1, ?_⟩
        · simp [encRec, e3]
        · rw [e3]; exact b2

theorem encRec_length_pos (r : Rec) : 2 ≤ (encRec r).length := by
  simp [recLen]
  have := bigsizeLen_pos r.1
  have := bigsizeLen_pos r.2.length
  omega

theorem encStream_cons (r : Rec) (rs : List Rec) :
    encStream (r :: rs) = encRec r ++ encStream rs := by
  simp [encStream]

theorem encStream_length_ge (rs : List Rec) : rs.length ≤ (encStream rs).length := by
  induction rs with
  | nil => simp
  | cons r rs ih =>
    rw [encStream_cons, List.length_append, List.length_cons]
    have := encRec_length_pos r
    omega

theorem readRecs_encStream (rs : List Rec)
    (h : ∀ r ∈ rs, r.1 < bigsizeBound ∧ r.2.length < bigsizeBound) :
    ∀ fuel, rs.length ≤ fuel → readRecs fuel (encStream rs) = some rs := by
  induction rs with
  | nil => intro fuel _; cases fuel <;> rfl
  | cons r rs ih =>
    intro fuel hf
    obtain ⟨hr1, hr2⟩ := h r (by simp)
    have ih' := ih (fun x hx => h x (by simp [hx]))
    cases fuel with
    | zero => simp at hf
    | succ fuel =>
      rw [encStream_cons]
      have hpos := encRec_length_pos r
      obtain ⟨b, bs, hbs⟩ : ∃ b bs, encRec r ++ encStream rs = b :: bs := by
        cases hc : encRec r ++ encStream rs with
        | nil =>
          have := congrArg List.length hc
          simp only [List.length_append, List.length_nil] at this; omega
        | cons b bs => exact ⟨b, bs, rfl⟩
      rw [hbs]
      simp only [readRecs]
      rw [← hbs, readRec_encRec r _ hr1 hr2]
      simp only
      rw [ih' fuel (Nat.le_of_succ_le_succ hf)]

theorem readRecs_some :
    ∀ fuel (bs : Bytes) (rs : List Rec), readRecs fuel bs = some rs →
      bs = encStream rs ∧ ∀ r ∈ rs, r.1 < bigsizeBound ∧ r.2.length < bigsizeBound := by
  intro fuel
  induction fuel with
  | zero =>
    intro bs rs h
    cases bs with
    | nil => simp [readRecs] at h; subst h; simp [encStream]
    | cons _ _ => simp [readRecs] at h
  | succ fuel ih =>
    intro bs rs h
    cases bs with
    | nil => simp [readRecs] at h; subst h; simp [encStream]
    | cons b bs =>
      simp only [readRecs] at h
      split at h
      · cases h
      · rename_i r rest hr
        split at h
        · cases h
        · rename_i rs' hrs
          simp only [Option.some.injEq] at h
          subst h
          obtain ⟨e, b1, b2⟩ := readRec_some hr
          obtain ⟨e', hall⟩ := ih rest rs' hrs
          refine ⟨?_, ?_⟩
          · rw [encStream_cons, e, e']
          · intro x hx
            simp at hx
            rcases hx with rfl | hx
            · exact ⟨b1, b2⟩
            · exact hall x hx

/-- Decoding an encoded stream gives the stream back. -/
theorem decStream_encStream (rs : List Rec) (h : WfRecs rs) :
    decStream (encStream rs) = some rs := by
  unfold decStream
  rw [readRecs_encStream rs h.2 _ (encStream_length_ge rs)]
  simp [h.1]

/-- A byte string that decodes is the encoding of what it decodes to, and
what it decodes to is a well-formed record list. -/
theorem decStream_some {bs : Bytes} {rs : List Rec} (h : decStream bs = some rs) :
    bs = encStream rs ∧ WfRecs rs := by
  unfold decStream at h
  split at h
  · cases h
  · rename_i rs' hr
    split at h
    · rename_i hp
      simp only [Option.some.injEq] at h
      subst h
      obtain ⟨e, hall⟩ := readRecs_some _ _ _ hr
      exact ⟨e, hp, hall⟩
    · cases h

/-- The encoding of streams is injective on well-formed record lists. -/
theorem encStream_inj {a b : List Rec} (ha : WfRecs a) (hb : WfRecs b)
    (h : encStream a = encStream b) : a = b := by
  have h1 := decStream_encStream a ha
  rw [h, decStream_encStream b hb] at h1
  exact (Option.some.inj h1).symm

theorem encStream_length (rs : List Rec) :
    (encStream rs).length = (rs.map (fun r => recLen r.1 r.2.length)).sum := by
  induction rs with
  | nil => rfl
  | cons r rs ih => rw [encStream_cons, List.length_append, ih]; simp

end Gossip
