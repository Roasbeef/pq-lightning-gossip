import GossipModel.Fields

/-
From typed fields to a TLV record list, and from a record list to bytes.

A message's fields sit at fixed, ascending TLV types. `put?` writes an
optional field as zero or one record; `field?` reads one back from the
head of a record list. Because the stream decoder has already checked
that types ascend, a record whose type is not in the message's schema is
never consumed, so the final check that nothing is left rejects it. This
is how the model rejects unknown types, a forbidden field such as
`merkle_root_hash`, and a duplicate.

`MsgCodec` bundles one message's record mapping with the four facts the
generic theorems need, and proves for every message at once that decoding
inverts encoding, that encoding is canonical and injective, and that the
decoder enforces BOLT 1's size limit.
-/

namespace Gossip

/-- Writes an optional field at type `t`. -/
def put? (t : Nat) (c : Codec α) : Option α → List Rec
  | none => []
  | some a => [(t, c.enc a)]

/-- Reads an optional field at type `t` from the head of a record list.
Fails if the record is there and its value does not decode. -/
def field? (t : Nat) (c : Codec α) : List Rec → Option (Option α × List Rec)
  | [] => some (none, [])
  | r :: rest =>
    if r.1 = t then (c.dec r.2).map (fun a => (some a, rest))
    else some (none, r :: rest)

theorem mem_put? {r : Rec} {t : Nat} {c : Codec α} {o : Option α} :
    r ∈ put? t c o ↔ ∃ a, o = some a ∧ r = (t, c.enc a) := by
  cases o <;> simp [put?]

@[simp] theorem map_fst_put? (t : Nat) (c : Codec α) (o : Option α) :
    (put? t c o).map Prod.fst = o.toList.map (fun _ => t) := by
  cases o <;> rfl

theorem field?_put (t : Nat) (c : Codec α) (o : Option α) (rest : List Rec)
    (h : (rest.map Prod.fst).all (fun x => decide (t < x)) = true) :
    field? t c (put? t c o ++ rest) = some (o, rest) := by
  cases o with
  | some a => simp [put?, field?, c.dec_enc]
  | none =>
    cases rest with
    | nil => rfl
    | cons r rest =>
      simp only [List.map_cons, List.all_cons, Bool.and_eq_true, decide_eq_true_eq] at h
      simp [put?, field?]
      omega

@[simp] theorem field?_put_nil (t : Nat) (c : Codec α) (o : Option α) :
    field? t c (put? t c o) = some (o, []) := by
  have := field?_put t c o [] (by simp)
  simpa using this

theorem field?_some {t : Nat} {c : Codec α} {rs rest : List Rec} {o : Option α}
    (h : field? t c rs = some (o, rest)) : rs = put? t c o ++ rest := by
  cases rs with
  | nil => simp [field?] at h; obtain ⟨rfl, rfl⟩ := h; rfl
  | cons r rs =>
    simp only [field?] at h
    split at h
    · rename_i ht
      cases hc : c.dec r.2 with
      | none => simp [hc] at h
      | some a =>
        simp [hc] at h
        obtain ⟨rfl, rfl⟩ := h
        have := c.enc_dec _ _ hc
        simp [put?, this]
        exact Prod.ext ht rfl
    · simp at h; obtain ⟨rfl, rfl⟩ := h; rfl

theorem put?_types (t : Nat) (c : Codec α) (o : Option α) :
    ((put? t c o).map Prod.fst).Sublist [t] := by
  cases o <;> simp [put?]

/-- The length of an optional field's record, zero when it is absent. -/
def optLen (t : Nat) (c : Codec α) : Option α → Nat
  | none => 0
  | some a => recLen t (c.enc a).length

@[simp] theorem put?_len (t : Nat) (c : Codec α) (o : Option α) :
    ((put? t c o).map (fun r => recLen r.1 r.2.length)).sum = optLen t c o := by
  cases o <;> simp [put?, optLen]

/-- BOLT 1's largest message, including the 2-byte type. -/
def maxMessage : Nat := 65535

/-- One message: its type, its mapping to records, and the facts about
that mapping which the generic theorems need. -/
structure MsgCodec (M : Type) where
  msgType : Nat
  msgType_lt : msgType < 65536
  types : List Nat
  types_sorted : types.Pairwise (· < ·)
  types_lt : ∀ t ∈ types, t < bigsizeBound
  toRecs : M → List Rec
  ofRecs : List Rec → Option M
  toRecs_types : ∀ m, ((toRecs m).map Prod.fst).Sublist types
  ofRecs_toRecs : ∀ m, ofRecs (toRecs m) = some m
  toRecs_ofRecs : ∀ rs m, ofRecs rs = some m → toRecs m = rs

namespace MsgCodec

variable {M : Type} (mc : MsgCodec M)

/-- The wire encoding: the 2-byte type, then the TLV stream. -/
def encode (m : M) : Bytes := be 2 mc.msgType ++ encStream (mc.toRecs m)

/-- The decoder. Fails on a message over BOLT 1's limit, on another type,
on a malformed stream and on records that do not fit the schema. -/
def decode (bs : Bytes) : Option M :=
  if bs.length ≤ maxMessage then
    match take? 2 bs with
    | none => none
    | some (ty, rest) =>
      if unbe ty = mc.msgType then
        match decStream rest with
        | none => none
        | some rs => mc.ofRecs rs
      else none
  else none

theorem val_le_encStream (rs : List Rec) (r : Rec) (h : r ∈ rs) :
    r.2.length ≤ (encStream rs).length := by
  induction rs with
  | nil => simp at h
  | cons x rs ih =>
    rw [encStream_cons, List.length_append]
    simp at h
    rcases h with rfl | h
    · simp [recLen]; omega
    · have := ih h; omega

theorem wf_toRecs (m : M) (h : (encStream (mc.toRecs m)).length < bigsizeBound) :
    WfRecs (mc.toRecs m) := by
  have hs := mc.toRecs_types m
  refine ⟨?_, ?_⟩
  · have := mc.types_sorted.sublist hs
    exact List.pairwise_map.mp this
  · intro r hr
    refine ⟨mc.types_lt _ (hs.subset (List.mem_map_of_mem hr)), ?_⟩
    have := val_le_encStream _ r hr
    omega

/-- Decoding the encoding of a message within BOLT 1's limit gives the
message back. -/
theorem decode_encode (m : M) (hlen : (mc.encode m).length ≤ maxMessage) :
    mc.decode (mc.encode m) = some m := by
  have hwf : WfRecs (mc.toRecs m) := by
    apply mc.wf_toRecs
    simp [encode, maxMessage] at hlen
    unfold bigsizeBound; omega
  unfold decode
  simp only [hlen, ↓reduceIte]
  unfold encode
  rw [take?_append _ _ (be_length 2 _)]
  have ht : unbe (be 2 mc.msgType) = mc.msgType :=
    unbe_be_of_lt (by have := mc.msgType_lt; simpa using this)
  simp [ht, decStream_encStream _ hwf, mc.ofRecs_toRecs]

/-- A string the decoder accepts is the encoding of what it decodes to.
So no message has a second encoding, and none decodes with bytes left
over or missing. -/
theorem decode_some {bs : Bytes} {m : M} (h : mc.decode bs = some m) :
    mc.encode m = bs ∧ bs.length ≤ maxMessage := by
  unfold decode at h
  split at h
  · rename_i hl
    split at h
    · cases h
    · rename_i ty rest ht
      split at h
      · rename_i hty
        split at h
        · cases h
        · rename_i rs hrs
          obtain ⟨hl2, rfl⟩ := take?_some ht
          refine ⟨?_, hl⟩
          unfold encode
          rw [mc.toRecs_ofRecs _ _ h, ← (decStream_some hrs).1, ← hty, ← hl2, be_unbe]
      · cases h
  · cases h

/-- Two messages within BOLT 1's limit with the same encoding are equal. -/
theorem encode_inj {a b : M} (ha : (mc.encode a).length ≤ maxMessage)
    (h : mc.encode a = mc.encode b) : a = b := by
  have h1 := mc.decode_encode a ha
  have hb : (mc.encode b).length ≤ maxMessage := h ▸ ha
  rw [h, mc.decode_encode b hb] at h1
  exact (Option.some.inj h1).symm

/-- The encoded length, as a sum over the message's records. -/
theorem encode_length (m : M) :
    (mc.encode m).length =
      2 + ((mc.toRecs m).map (fun r => recLen r.1 r.2.length)).sum := by
  simp [encode, encStream_length]

end MsgCodec

end Gossip
