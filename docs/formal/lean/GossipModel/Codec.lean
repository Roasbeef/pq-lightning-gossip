import GossipModel.Tlv

/-
Codecs: an encoder paired with a decoder and the two laws that tie them.

A `Codec` encodes a value that fills a byte string exactly, such as a TLV
record's value. A `PCodec` encodes a value that is a prefix of a longer
string, such as one entry of a list, and its reader returns what is left.
Each carries two laws as fields, so a codec cannot be built without its
proofs:

* decoding an encoding gives the value back, which makes the encoder
  injective (`Codec.enc_inj`);
* a string that decodes is the encoding of its result, which makes the
  encoding canonical: the decoder accepts no second spelling of a value,
  no trailing bytes and no short input.

The message codecs are assembled from these, so every message inherits
both laws without a proof of its own at the byte level.
-/

namespace Gossip

/-- A codec for a value that fills its byte string exactly. -/
structure Codec (α : Type) where
  enc : α → Bytes
  dec : Bytes → Option α
  dec_enc : ∀ a, dec (enc a) = some a
  enc_dec : ∀ bs a, dec bs = some a → enc a = bs

/-- A codec for a value that is a prefix of its input. -/
structure PCodec (α : Type) where
  enc : α → Bytes
  read : Bytes → Option (α × Bytes)
  read_enc : ∀ a rest, read (enc a ++ rest) = some (a, rest)
  read_some : ∀ bs a rest, read bs = some (a, rest) → bs = enc a ++ rest

/-- The encoder of any codec is injective. -/
theorem Codec.enc_inj (c : Codec α) {a b : α} (h : c.enc a = c.enc b) : a = b := by
  have h1 := c.dec_enc a
  rw [h, c.dec_enc b] at h1
  exact (Option.some.inj h1).symm

/-! ## Prefix codecs -/

/-- Exactly `n` bytes. -/
def PCodec.fixed (n : Nat) : PCodec (Vec n) where
  enc v := v.val
  read bs := if h : n ≤ bs.length then
      some (⟨bs.take n, by simp; omega⟩, bs.drop n) else none
  read_enc a rest := by
    obtain ⟨v, hv⟩ := a
    subst hv
    simp
  read_some bs a rest h := by
    obtain ⟨v, hv⟩ := a
    split at h
    · simp only [Option.some.injEq, Prod.mk.injEq, Subtype.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      simp
    · cases h

/-- An unsigned integer of `w` bytes, as a number below `256^w`. -/
abbrev U (w : Nat) := { x : Nat // x < 256 ^ w }

/-- Changes the type of a prefix codec along a bijection. -/
def PCodec.iso (p : PCodec α) (f : α → β) (g : β → α)
    (gf : ∀ b, f (g b) = b) (fg : ∀ a, g (f a) = a) : PCodec β where
  enc b := p.enc (g b)
  read bs := match p.read bs with
    | some (a, r) => some (f a, r)
    | none => none
  read_enc b rest := by simp [p.read_enc, gf]
  read_some bs b rest h := by
    split at h
    · rename_i a r hr
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      rw [fg]; exact p.read_some _ _ _ hr
    · cases h

/-- BOLT 1's `u16`, `u32` and `u64`: `w` bytes, big-endian. -/
def PCodec.uint (w : Nat) : PCodec (U w) :=
  (PCodec.fixed w).iso
    (fun v => ⟨unbe v.val, by have := unbe_lt v.val; rw [v.property] at this; exact this⟩)
    (fun u => ⟨be w u.val, be_length w u.val⟩)
    (fun u => by apply Subtype.ext; simp [unbe_be_of_lt u.property])
    (fun v => by
      apply Subtype.ext
      obtain ⟨v, hv⟩ := v
      simp only
      subst hv
      exact be_unbe v)

/-- Two prefix codecs in sequence. -/
def PCodec.seq (p : PCodec α) (q : PCodec β) : PCodec (α × β) where
  enc x := p.enc x.1 ++ q.enc x.2
  read bs := match p.read bs with
    | none => none
    | some (a, r) => match q.read r with
      | none => none
      | some (b, r') => some ((a, b), r')
  read_enc x rest := by simp [List.append_assoc, p.read_enc, q.read_enc]
  read_some bs x rest h := by
    split at h
    · cases h
    · rename_i a r hr
      split at h
      · cases h
      · rename_i b r' hr'
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        rw [p.read_some _ _ _ hr, q.read_some _ _ _ hr', List.append_assoc]

/-- A byte string short enough for a `u16` length. -/
abbrev LBytes := { b : Bytes // b.length < 65536 }

/-- A `u16` length followed by that many bytes. -/
def PCodec.lbytes : PCodec LBytes where
  enc b := be 2 b.val.length ++ b.val
  read bs := match (PCodec.uint 2).read bs with
    | none => none
    | some (n, r) => if h : n.val ≤ r.length then
        some (⟨r.take n.val, by simp; have := n.property; simp at this; omega⟩, r.drop n.val)
      else none
  read_enc b rest := by
    obtain ⟨b, hb⟩ := b
    have := (PCodec.uint 2).read_enc ⟨b.length, by simpa using hb⟩ (b ++ rest)
    simp only [PCodec.uint, PCodec.iso, PCodec.fixed] at this ⊢
    simp only [List.append_assoc] at this ⊢
    rw [this]
    simp
  read_some bs b rest h := by
    obtain ⟨b, hb⟩ := b
    split at h
    · cases h
    · rename_i n r hr
      split at h
      · simp only [Option.some.injEq, Prod.mk.injEq, Subtype.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        rw [(PCodec.uint 2).read_some _ _ _ hr]
        simp only [PCodec.uint, PCodec.iso]
        have : (r.take n.val).length = n.val := by simp; omega
        show be 2 n.val ++ r = _
        rw [List.append_assoc, List.take_append_drop, this]
      · cases h

/-! ## Whole-value codecs -/

/-- Any byte string, as it is. -/
def Codec.raw : Codec Bytes where
  enc b := b
  dec b := some b
  dec_enc _ := rfl
  enc_dec _ _ h := by cases h; rfl

/-- A prefix codec used for a whole value: input left over is rejected. -/
def PCodec.whole (p : PCodec α) : Codec α where
  enc := p.enc
  dec bs := match p.read bs with
    | some (a, []) => some a
    | _ => none
  dec_enc a := by
    have := p.read_enc a []
    simp only [List.append_nil] at this
    simp [this]
  enc_dec bs a h := by
    split at h
    · rename_i a' hr
      cases h
      have := p.read_some _ _ _ hr
      simpa using this.symm
    · cases h

/-- A codec restricted to the values a Boolean check accepts. The decoder
rejects a string whose value fails the check. -/
def Codec.filter (c : Codec α) (ok : α → Bool) : Codec { a // ok a = true } where
  enc a := c.enc a.val
  dec bs := match c.dec bs with
    | none => none
    | some a => if h : ok a = true then some ⟨a, h⟩ else none
  dec_enc a := by obtain ⟨a, h⟩ := a; simp [c.dec_enc, h]
  enc_dec bs a h := by
    split at h
    · cases h
    · rename_i a' ha
      split at h
      · cases h; exact c.enc_dec _ _ ha
      · cases h

/-- Changes the type of a codec along a bijection. -/
def Codec.iso (c : Codec α) (f : α → β) (g : β → α)
    (gf : ∀ b, f (g b) = b) (fg : ∀ a, g (f a) = a) : Codec β where
  enc b := c.enc (g b)
  dec bs := (c.dec bs).map f
  dec_enc b := by simp [c.dec_enc, gf]
  enc_dec bs b h := by
    cases hc : c.dec bs with
    | none => simp [hc] at h
    | some a =>
      simp [hc] at h
      subst h
      rw [fg]; exact c.enc_dec _ _ hc

/-- Reads entries until the input is empty. The fuel is the input length,
which suffices because no entry encodes to the empty string. -/
def manyRead (p : PCodec α) : Nat → Bytes → Option (List α)
  | _, [] => some []
  | 0, _ :: _ => none
  | fuel + 1, b :: bs =>
    match p.read (b :: bs) with
    | none => none
    | some (a, rest) =>
      match manyRead p fuel rest with
      | none => none
      | some as => some (a :: as)

theorem manyRead_enc (p : PCodec α) (hne : ∀ a, 1 ≤ (p.enc a).length) :
    ∀ (as : List α) fuel, (as.map p.enc).flatten.length ≤ fuel →
      manyRead p fuel (as.map p.enc).flatten = some as := by
  intro as
  induction as with
  | nil => intro fuel _; cases fuel <;> rfl
  | cons a as ih =>
    intro fuel hf
    have h1 := hne a
    simp only [List.map_cons, List.flatten_cons, List.length_append] at hf ⊢
    cases fuel with
    | zero => omega
    | succ fuel =>
      obtain ⟨b, bs, hbs⟩ : ∃ b bs, p.enc a ++ (as.map p.enc).flatten = b :: bs := by
        cases hc : p.enc a ++ (as.map p.enc).flatten with
        | nil =>
          have := congrArg List.length hc
          simp only [List.length_append, List.length_nil] at this; omega
        | cons b bs => exact ⟨b, bs, rfl⟩
      rw [hbs]
      simp only [manyRead]
      rw [← hbs, p.read_enc]
      simp only
      rw [ih fuel (by omega)]

theorem manyRead_some (p : PCodec α) :
    ∀ fuel (bs : Bytes) (as : List α), manyRead p fuel bs = some as →
      bs = (as.map p.enc).flatten := by
  intro fuel
  induction fuel with
  | zero =>
    intro bs as h
    cases bs with
    | nil => simp [manyRead] at h; subst h; rfl
    | cons _ _ => simp [manyRead] at h
  | succ fuel ih =>
    intro bs as h
    cases bs with
    | nil => simp [manyRead] at h; subst h; rfl
    | cons b bs =>
      simp only [manyRead] at h
      split at h
      · cases h
      · rename_i a rest hr
        split at h
        · cases h
        · rename_i as' has
          simp only [Option.some.injEq] at h
          subst h
          rw [p.read_some _ _ _ hr, ih _ _ has]
          simp

/-- A list of entries filling a byte string, as BOLT 1's `...*type`. A
partial entry at the end is rejected. -/
def PCodec.many (p : PCodec α) (hne : ∀ a, 1 ≤ (p.enc a).length) : Codec (List α) where
  enc as := (as.map p.enc).flatten
  dec bs := manyRead p bs.length bs
  dec_enc as := manyRead_enc p hne as _ (Nat.le_refl _)
  enc_dec _ _ h := (manyRead_some p _ _ _ h).symm

/-- A one-byte tag followed by a value. The decoder rejects another tag. -/
def Codec.tagged (k : UInt8) (c : Codec α) : Codec α where
  enc a := k :: c.enc a
  dec
    | [] => none
    | k' :: rest => if k' = k then c.dec rest else none
  dec_enc a := by simp [c.dec_enc]
  enc_dec bs a h := by
    match bs with
    | [] => cases h
    | k' :: rest =>
      simp only at h
      split at h
      · rename_i hk; subst hk; rw [c.enc_dec _ _ h]
      · cases h

/-! ## Truncated integers -/

/-- Removes leading zero bytes. -/
def stripZeros : Bytes → Bytes := List.dropWhile (fun b => b == 0)

theorem unbe_cons_zero (l : Bytes) : unbe (0 :: l) = unbe l := by
  simp [unbe]

theorem unbe_stripZeros (l : Bytes) : unbe (stripZeros l) = unbe l := by
  induction l with
  | nil => rfl
  | cons b l ih =>
    simp only [stripZeros, List.dropWhile_cons]
    by_cases hb : b = 0
    · subst hb; simp only [beq_self_eq_true, ite_true]
      rw [unbe_cons_zero]; exact ih
    · simp [hb]

theorem be_zero (k : Nat) : be k 0 = List.replicate k 0 := by
  induction k with
  | zero => rfl
  | succ k ih => simp [be, ih, List.replicate_succ']

theorem be_pad (k m n : Nat) (h : n < 256 ^ m) :
    be (k + m) n = List.replicate k 0 ++ be m n := by
  induction m generalizing n with
  | zero =>
    simp at h; subst h
    simp [be, be_zero]
  | succ m ih =>
    rw [← Nat.add_assoc, be, be, ih (n / 256)]
    · simp
    · rw [Nat.pow_succ'] at h
      exact Nat.div_lt_of_lt_mul h

theorem stripZeros_replicate (k : Nat) (l : Bytes) (h : l.head? ≠ some 0) :
    stripZeros (List.replicate k 0 ++ l) = l := by
  induction k with
  | zero =>
    cases l with
    | nil => rfl
    | cons b l =>
      simp at h
      simp [stripZeros, h]
  | succ k ih =>
    simp only [List.replicate_succ, List.cons_append, stripZeros, List.dropWhile_cons,
      beq_self_eq_true, ite_true]
    exact ih

theorem stripZeros_head (l : Bytes) : (stripZeros l).head? ≠ some 0 := by
  induction l with
  | nil => simp [stripZeros]
  | cons b l ih =>
    simp only [stripZeros, List.dropWhile_cons]
    by_cases hb : b = 0
    · subst hb; simp only [beq_self_eq_true, ite_true]; exact ih
    · simp [hb]

theorem stripZeros_length (l : Bytes) : (stripZeros l).length ≤ l.length := by
  induction l with
  | nil => simp [stripZeros]
  | cons b l ih =>
    simp only [stripZeros, List.dropWhile_cons] at ih ⊢
    split
    · simp; omega
    · simp

/-- BOLT 1's `tu16`, `tu32` and `tu64` at width `w`: the big-endian value
with no leading zero byte, so zero is the empty string. The decoder
rejects a leading zero and an over-long string, as BOLT 1 requires of a
minimal encoding. -/
def Codec.tu (w : Nat) : Codec (U w) where
  enc u := stripZeros (be w u.val)
  dec bs := if h : bs.length ≤ w ∧ bs.head? ≠ some 0 then
      some ⟨unbe bs, by
        have := unbe_lt bs
        exact Nat.lt_of_lt_of_le this (Nat.pow_le_pow_right (by decide) h.1)⟩
    else none
  dec_enc u := by
    have h1 := stripZeros_length (be w u.val)
    rw [be_length] at h1
    simp only [h1, true_and, stripZeros_head, ne_eq, not_false_eq_true, dite_true]
    simp [unbe_stripZeros, unbe_be_of_lt u.property]
  enc_dec bs u h := by
    split at h
    · rename_i hc
      simp only [Option.some.injEq] at h
      subst h
      simp only
      have hl := hc.1
      have e : w = (w - bs.length) + bs.length := by omega
      rw [e, be_pad _ _ _ (unbe_lt bs), be_unbe, stripZeros_replicate _ _ hc.2]
    · cases h

/-- A prefix codec followed by a value that fills the rest. -/
def PCodec.andThen (p : PCodec α) (c : Codec β) : Codec (α × β) where
  enc x := p.enc x.1 ++ c.enc x.2
  dec bs := match p.read bs with
    | none => none
    | some (a, r) => (c.dec r).map (fun b => (a, b))
  dec_enc x := by simp [p.read_enc, c.dec_enc]
  enc_dec bs x h := by
    split at h
    · cases h
    · rename_i a r hr
      cases hc : c.dec r with
      | none => simp [hc] at h
      | some b =>
        simp [hc] at h
        subst h
        rw [p.read_some _ _ _ hr, c.enc_dec _ _ hc]

end Gossip
