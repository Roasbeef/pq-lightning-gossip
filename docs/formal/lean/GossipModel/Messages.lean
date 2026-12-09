import GossipModel.Schema

/-
The five messages of docs/spec/pq-gossip.md, each as a structure with its
mapping to TLV records and back, packaged as a `MsgCodec` so that the
generic theorems of `Schema.lean` apply to it.

Fields are PR 1371's, at the head the spec cites, with the spec's
changes. A field the spec or PR 1371 makes required is a plain field; an
optional one is an `Option`. Two rules of the spec are made structural so
that a decoded value cannot break them: `channel_update_2` carries exactly
one of `signature` and `batch_proof` (the `Auth` type), and
`channel_announcement_2` carries both SHRINCS funding signatures or
neither (an `Option` of a pair). A field with a default in PR 1371 is
kept as sent: an absent field and a field holding its default are
different values here, as they are different bytes on the wire.

The model rejects every TLV type outside a message's schema, odd ones
included. BOLT 1 lets a reader skip unknown odd types; this model covers
only messages made of the fields it knows. The identity record is the one
place where unknown odd types are kept, because the node id hashes them.
-/

namespace Gossip

theorem put?_sub (t : Nat) (o : Option α) :
    (o.toList.map (fun _ => t)).Sublist [t] := by
  cases o <;> simp

/-! ## `channel_update_batch` -/

/-- `channel_update_batch`, type 273 (a placeholder). -/
structure ChannelUpdateBatch where
  chainHash : Option (Vec 32)
  nodeId : Vec 32
  blockHeight : U 4
  updateRoot : Vec 32
  updateCount : U 2
  signature : SigField

namespace ChannelUpdateBatch

def toRecs (m : ChannelUpdateBatch) : List Rec :=
  put? 0 (fixed 32) m.chainHash ++ put? 2 (fixed 32) (some m.nodeId) ++
  put? 4 (uint 4) (some m.blockHeight) ++ put? 6 (fixed 32) (some m.updateRoot) ++
  put? 8 (uint 2) (some m.updateCount) ++ put? 240 sigField (some m.signature)

def ofRecs (rs : List Rec) : Option ChannelUpdateBatch := do
  let r0 ← field? 0 (fixed 32) rs
  let r1 ← field? 2 (fixed 32) r0.2
  let r2 ← field? 4 (uint 4) r1.2
  let r3 ← field? 6 (fixed 32) r2.2
  let r4 ← field? 8 (uint 2) r3.2
  let r5 ← field? 240 sigField r4.2
  if r5.2 = [] then
    match r1.1, r2.1, r3.1, r4.1, r5.1 with
    | some a, some b, some c, some d, some e => some ⟨r0.1, a, b, c, d, e⟩
    | _, _, _, _, _ => none
  else none

def codec : MsgCodec ChannelUpdateBatch where
  msgType := 273
  msgType_lt := by decide
  types := [0] ++ [2] ++ [4] ++ [6] ++ [8] ++ [240]
  types_sorted := by decide
  types_lt := by simp [bigsizeBound]
  toRecs := toRecs
  ofRecs := ofRecs
  toRecs_types m := by
    simp only [toRecs, List.map_append, map_fst_put?]
    repeat' apply List.Sublist.append
    all_goals exact put?_sub _ _
  ofRecs_toRecs m := by
    simp only [ofRecs, toRecs, List.append_assoc, Option.bind_eq_bind]
    repeat (rw [field?_put _ _ _ _ (by simp)]; simp only [Option.bind_some])
    rw [field?_put_nil]
    simp
  toRecs_ofRecs rs m h := by
    simp only [ofRecs, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨r0, h0, r1, h1, r2, h2, r3, h3, r4, h4, r5, h5, h⟩ := h
    split at h
    · rename_i hnil
      split at h
      · rename_i a b c d e ha hb hc hd he
        cases h
        rw [field?_some h0, field?_some h1, field?_some h2, field?_some h3,
          field?_some h4, field?_some h5, hnil, ha, hb, hc, hd, he]
        simp [toRecs, List.append_assoc]
      · cases h
    · cases h

end ChannelUpdateBatch

/-! ## `channel_update_2` -/

/-- How a `channel_update_2` is authenticated: its own signature at type
240, or a proof into a batch at type 242. Exactly one is present. -/
inductive Auth
  | sig (s : SigField)
  | batch (p : U 2 × List (Vec 32))

def Auth.sig? : Auth → Option SigField
  | .sig s => some s
  | .batch _ => none

def Auth.batch? : Auth → Option (U 2 × List (Vec 32))
  | .sig _ => none
  | .batch p => some p

/-- Reads back an `Auth`: exactly one of the two records. -/
def Auth.of : Option SigField → Option (U 2 × List (Vec 32)) → Option Auth
  | some s, none => some (.sig s)
  | none, some p => some (.batch p)
  | _, _ => none

theorem Auth.of_some {a : Option SigField} {b : Option (U 2 × List (Vec 32))} {x : Auth}
    (h : Auth.of a b = some x) : x.sig? = a ∧ x.batch? = b := by
  cases a <;> cases b <;> simp [Auth.of] at h <;> subst h <;> simp [Auth.sig?, Auth.batch?]

@[simp] theorem Auth.of_sig?_batch? (x : Auth) : Auth.of x.sig? x.batch? = some x := by
  cases x <;> rfl

/-- `channel_update_2`, type 271. -/
structure ChannelUpdate2 where
  chainHash : Option (Vec 32)
  scidDir : Vec 9
  blockHeight : U 4
  disableFlags : Option (Vec 1)
  cltvExpiryDelta : Option (U 2)
  htlcMinimumMsat : Option (U 8)
  htlcMaximumMsat : U 8
  feeBaseMsat : Option (U 4)
  feeProportionalMillionths : Option (U 4)
  inboundFeeBaseMsat : Option (U 4)
  inboundFeeProportionalMillionths : Option (U 4)
  auth : Auth

namespace ChannelUpdate2

def toRecs (m : ChannelUpdate2) : List Rec :=
  put? 0 (fixed 32) m.chainHash ++ put? 2 (fixed 9) (some m.scidDir) ++
  put? 4 (uint 4) (some m.blockHeight) ++ put? 6 (fixed 1) m.disableFlags ++
  put? 10 (uint 2) m.cltvExpiryDelta ++ put? 12 (Codec.tu 8) m.htlcMinimumMsat ++
  put? 14 (Codec.tu 8) (some m.htlcMaximumMsat) ++
  put? 16 (Codec.tu 4) m.feeBaseMsat ++ put? 18 (Codec.tu 4) m.feeProportionalMillionths ++
  put? 20 (Codec.tu 4) m.inboundFeeBaseMsat ++
  put? 22 (Codec.tu 4) m.inboundFeeProportionalMillionths ++
  put? 240 sigField m.auth.sig? ++ put? 242 batchProof m.auth.batch?

def ofRecs (rs : List Rec) : Option ChannelUpdate2 := do
  let r0 ← field? 0 (fixed 32) rs
  let r2 ← field? 2 (fixed 9) r0.2
  let r4 ← field? 4 (uint 4) r2.2
  let r6 ← field? 6 (fixed 1) r4.2
  let r10 ← field? 10 (uint 2) r6.2
  let r12 ← field? 12 (Codec.tu 8) r10.2
  let r14 ← field? 14 (Codec.tu 8) r12.2
  let r16 ← field? 16 (Codec.tu 4) r14.2
  let r18 ← field? 18 (Codec.tu 4) r16.2
  let r20 ← field? 20 (Codec.tu 4) r18.2
  let r22 ← field? 22 (Codec.tu 4) r20.2
  let r240 ← field? 240 sigField r22.2
  let r242 ← field? 242 batchProof r240.2
  if r242.2 = [] then
    match r2.1, r4.1, r14.1, Auth.of r240.1 r242.1 with
    | some a, some b, some c, some d =>
      some ⟨r0.1, a, b, r6.1, r10.1, r12.1, c, r16.1, r18.1, r20.1, r22.1, d⟩
    | _, _, _, _ => none
  else none

def codec : MsgCodec ChannelUpdate2 where
  msgType := 271
  msgType_lt := by decide
  types := [0] ++ [2] ++ [4] ++ [6] ++ [10] ++ [12] ++ [14] ++ [16] ++ [18] ++ [20] ++
    [22] ++ [240] ++ [242]
  types_sorted := by decide
  types_lt := by simp [bigsizeBound]
  toRecs := toRecs
  ofRecs := ofRecs
  toRecs_types m := by
    simp only [toRecs, List.map_append, map_fst_put?]
    repeat' apply List.Sublist.append
    all_goals exact put?_sub _ _
  ofRecs_toRecs m := by
    obtain ⟨_, _, _, _, _, _, _, _, _, _, _, auth⟩ := m
    cases auth <;>
    · simp only [ofRecs, toRecs, List.append_assoc, Auth.sig?, Auth.batch?,
        Option.bind_eq_bind]
      repeat (rw [field?_put _ _ _ _ (by simp)]; simp only [Option.bind_some])
      rw [field?_put_nil]
      simp [Auth.of]
  toRecs_ofRecs rs m h := by
    simp only [ofRecs, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨r0, h0, r2, h2, r4, h4, r6, h6, r10, h10, r12, h12, r14, h14, r16, h16,
      r18, h18, r20, h20, r22, h22, r240, h240, r242, h242, h⟩ := h
    split at h
    · rename_i hnil
      split at h
      · rename_i a b c d ha hb hc hd
        cases h
        obtain ⟨hs, hp⟩ := Auth.of_some hd
        rw [field?_some h0, field?_some h2, field?_some h4, field?_some h6, field?_some h10,
          field?_some h12, field?_some h14, field?_some h16, field?_some h18, field?_some h20,
          field?_some h22, field?_some h240, field?_some h242, hnil, ha, hb, hc]
        simp [toRecs, List.append_assoc, hs, hp]
      · cases h
    · cases h

end ChannelUpdate2

/-! ## `node_announcement_2` -/

/-- `node_announcement_2`, type 269. -/
structure NodeAnnouncement2 where
  features : Bytes
  color : Option (Vec 3)
  blockHeight : U 4
  alias : Option { b : Bytes // decide (b.length ≤ 32) = true }
  identity : IdentityRecord
  ipv4 : Option (List (Vec 6))
  kemKeys : { ks : List KemKey // kemOk ks = true }
  ipv6 : Option (List (Vec 18))
  torV3 : Option (List (Vec 37))
  dns : Option { hs : List DnsHost // dnsOk hs = true }
  signature : SigField

namespace NodeAnnouncement2

def toRecs (m : NodeAnnouncement2) : List Rec :=
  put? 0 Codec.raw (some m.features) ++ put? 1 (fixed 3) m.color ++
  put? 2 (uint 4) (some m.blockHeight) ++ put? 3 aliasCodec m.alias ++
  put? 4 identityRecord (some m.identity) ++ put? 5 (fixedList 6 (by decide)) m.ipv4 ++
  put? 6 kemKeysCodec (some m.kemKeys) ++ put? 7 (fixedList 18 (by decide)) m.ipv6 ++
  put? 9 (fixedList 37 (by decide)) m.torV3 ++ put? 11 dnsHosts m.dns ++
  put? 240 sigField (some m.signature)

def ofRecs (rs : List Rec) : Option NodeAnnouncement2 := do
  let r0 ← field? 0 Codec.raw rs
  let r1 ← field? 1 (fixed 3) r0.2
  let r2 ← field? 2 (uint 4) r1.2
  let r3 ← field? 3 aliasCodec r2.2
  let r4 ← field? 4 identityRecord r3.2
  let r5 ← field? 5 (fixedList 6 (by decide)) r4.2
  let r6 ← field? 6 kemKeysCodec r5.2
  let r7 ← field? 7 (fixedList 18 (by decide)) r6.2
  let r9 ← field? 9 (fixedList 37 (by decide)) r7.2
  let r11 ← field? 11 dnsHosts r9.2
  let r240 ← field? 240 sigField r11.2
  if r240.2 = [] then
    match r0.1, r2.1, r4.1, r6.1, r240.1 with
    | some a, some b, some c, some d, some e =>
      some ⟨a, r1.1, b, r3.1, c, r5.1, d, r7.1, r9.1, r11.1, e⟩
    | _, _, _, _, _ => none
  else none

def codec : MsgCodec NodeAnnouncement2 where
  msgType := 269
  msgType_lt := by decide
  types := [0] ++ [1] ++ [2] ++ [3] ++ [4] ++ [5] ++ [6] ++ [7] ++ [9] ++ [11] ++ [240]
  types_sorted := by decide
  types_lt := by simp [bigsizeBound]
  toRecs := toRecs
  ofRecs := ofRecs
  toRecs_types m := by
    simp only [toRecs, List.map_append, map_fst_put?]
    repeat' apply List.Sublist.append
    all_goals exact put?_sub _ _
  ofRecs_toRecs m := by
    simp only [ofRecs, toRecs, List.append_assoc, Option.bind_eq_bind]
    repeat (rw [field?_put _ _ _ _ (by simp)]; simp only [Option.bind_some])
    rw [field?_put_nil]
    simp
  toRecs_ofRecs rs m h := by
    simp only [ofRecs, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨r0, h0, r1, h1, r2, h2, r3, h3, r4, h4, r5, h5, r6, h6, r7, h7, r9, h9,
      r11, h11, r240, h240, h⟩ := h
    split at h
    · rename_i hnil
      split at h
      · rename_i a b c d e ha hb hc hd he
        cases h
        rw [field?_some h0, field?_some h1, field?_some h2, field?_some h3, field?_some h4,
          field?_some h5, field?_some h6, field?_some h7, field?_some h9, field?_some h11,
          field?_some h240, hnil, ha, hb, hc, hd, he]
        simp [toRecs, List.append_assoc]
      · cases h
    · cases h

end NodeAnnouncement2

/-! ## `announcement_signatures_2` -/

/-- `announcement_signatures_2`, type 260. -/
structure AnnouncementSignatures2 where
  channelId : Vec 32
  scid : Vec 8
  nodeSignature : SigField
  fundingTxid : Vec 32
  p521Funding : Option P521Contribution
  shrincsFunding : Option Bytes

namespace AnnouncementSignatures2

def toRecs (m : AnnouncementSignatures2) : List Rec :=
  put? 0 (fixed 32) (some m.channelId) ++ put? 2 (fixed 8) (some m.scid) ++
  put? 4 sigField (some m.nodeSignature) ++ put? 6 (fixed 32) (some m.fundingTxid) ++
  put? 8 p521Contribution m.p521Funding ++ put? 10 shrincsFundingCodec m.shrincsFunding

def ofRecs (rs : List Rec) : Option AnnouncementSignatures2 := do
  let r0 ← field? 0 (fixed 32) rs
  let r2 ← field? 2 (fixed 8) r0.2
  let r4 ← field? 4 sigField r2.2
  let r6 ← field? 6 (fixed 32) r4.2
  let r8 ← field? 8 p521Contribution r6.2
  let r10 ← field? 10 shrincsFundingCodec r8.2
  if r10.2 = [] then
    match r0.1, r2.1, r4.1, r6.1 with
    | some a, some b, some c, some d => some ⟨a, b, c, d, r8.1, r10.1⟩
    | _, _, _, _ => none
  else none

def codec : MsgCodec AnnouncementSignatures2 where
  msgType := 260
  msgType_lt := by decide
  types := [0] ++ [2] ++ [4] ++ [6] ++ [8] ++ [10]
  types_sorted := by decide
  types_lt := by simp [bigsizeBound]
  toRecs := toRecs
  ofRecs := ofRecs
  toRecs_types m := by
    simp only [toRecs, List.map_append, map_fst_put?]
    repeat' apply List.Sublist.append
    all_goals exact put?_sub _ _
  ofRecs_toRecs m := by
    simp only [ofRecs, toRecs, List.append_assoc, Option.bind_eq_bind]
    repeat (rw [field?_put _ _ _ _ (by simp)]; simp only [Option.bind_some])
    rw [field?_put_nil]
    simp
  toRecs_ofRecs rs m h := by
    simp only [ofRecs, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨r0, h0, r2, h2, r4, h4, r6, h6, r8, h8, r10, h10, h⟩ := h
    split at h
    · rename_i hnil
      split at h
      · rename_i a b c d ha hb hc hd
        cases h
        rw [field?_some h0, field?_some h2, field?_some h4, field?_some h6, field?_some h8,
          field?_some h10, hnil, ha, hb, hc, hd]
        simp [toRecs, List.append_assoc]
      · cases h
    · cases h

end AnnouncementSignatures2

/-! ## `channel_announcement_2` -/

/-- Reads back the SHRINCS funding pair: both records or neither. -/
def pairOf : Option Bytes → Option Bytes → Option (Option (Bytes × Bytes))
  | some a, some b => some (some (a, b))
  | none, none => some none
  | _, _ => none

theorem pairOf_some {a b : Option Bytes} {x : Option (Bytes × Bytes)}
    (h : pairOf a b = some x) : x.map Prod.fst = a ∧ x.map Prod.snd = b := by
  cases a <;> cases b <;> simp [pairOf] at h <;> subst h <;> simp

/-- `channel_announcement_2`, type 267. -/
structure ChannelAnnouncement2 where
  chainHash : Option (Vec 32)
  features : Option Bytes
  scid : Vec 8
  capacitySatoshis : U 8
  identity1 : IdentityRecord
  identity2 : IdentityRecord
  fundingKeys1 : Vec 67 × Vec 48
  fundingKeys2 : Vec 67 × Vec 48
  outpoint : Vec 32 × U 2
  nodeSignature1 : SigField
  nodeSignature2 : SigField
  p521Funding : Option FundingP521
  shrincsFunding : Option (Bytes × Bytes)

namespace ChannelAnnouncement2

def toRecs (m : ChannelAnnouncement2) : List Rec :=
  put? 0 (fixed 32) m.chainHash ++ put? 2 Codec.raw m.features ++
  put? 4 (fixed 8) (some m.scid) ++ put? 6 (Codec.tu 8) (some m.capacitySatoshis) ++
  put? 8 identityRecord (some m.identity1) ++ put? 10 identityRecord (some m.identity2) ++
  put? 12 fundingKeys (some m.fundingKeys1) ++ put? 14 fundingKeys (some m.fundingKeys2) ++
  put? 18 outpointCodec (some m.outpoint) ++
  put? 240 sigField (some m.nodeSignature1) ++ put? 242 sigField (some m.nodeSignature2) ++
  put? 244 fundingP521 m.p521Funding ++
  put? 246 shrincsFundingCodec (m.shrincsFunding.map Prod.fst) ++
  put? 248 shrincsFundingCodec (m.shrincsFunding.map Prod.snd)

def ofRecs (rs : List Rec) : Option ChannelAnnouncement2 := do
  let r0 ← field? 0 (fixed 32) rs
  let r2 ← field? 2 Codec.raw r0.2
  let r4 ← field? 4 (fixed 8) r2.2
  let r6 ← field? 6 (Codec.tu 8) r4.2
  let r8 ← field? 8 identityRecord r6.2
  let r10 ← field? 10 identityRecord r8.2
  let r12 ← field? 12 fundingKeys r10.2
  let r14 ← field? 14 fundingKeys r12.2
  let r18 ← field? 18 outpointCodec r14.2
  let r240 ← field? 240 sigField r18.2
  let r242 ← field? 242 sigField r240.2
  let r244 ← field? 244 fundingP521 r242.2
  let r246 ← field? 246 shrincsFundingCodec r244.2
  let r248 ← field? 248 shrincsFundingCodec r246.2
  if r248.2 = [] then
    match r4.1, r6.1, r8.1, r10.1, r12.1, r14.1, r18.1, r240.1, r242.1,
        pairOf r246.1 r248.1 with
    | some a, some b, some c, some d, some e, some f, some g, some i, some j, some k =>
      some ⟨r0.1, r2.1, a, b, c, d, e, f, g, i, j, r244.1, k⟩
    | _, _, _, _, _, _, _, _, _, _ => none
  else none

def codec : MsgCodec ChannelAnnouncement2 where
  msgType := 267
  msgType_lt := by decide
  types := [0] ++ [2] ++ [4] ++ [6] ++ [8] ++ [10] ++ [12] ++ [14] ++ [18] ++ [240] ++
    [242] ++ [244] ++ [246] ++ [248]
  types_sorted := by decide
  types_lt := by simp [bigsizeBound]
  toRecs := toRecs
  ofRecs := ofRecs
  toRecs_types m := by
    simp only [toRecs, List.map_append, map_fst_put?]
    repeat' apply List.Sublist.append
    all_goals exact put?_sub _ _
  ofRecs_toRecs m := by
    obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, sf⟩ := m
    cases sf <;>
    · simp only [ofRecs, toRecs, List.append_assoc, Option.map, Option.bind_eq_bind]
      repeat (rw [field?_put _ _ _ _ (by simp)]; simp only [Option.bind_some])
      rw [field?_put_nil]
      simp [pairOf]
  toRecs_ofRecs rs m h := by
    simp only [ofRecs, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨r0, h0, r2, h2, r4, h4, r6, h6, r8, h8, r10, h10, r12, h12, r14, h14,
      r18, h18, r240, h240, r242, h242, r244, h244, r246, h246, r248, h248, h⟩ := h
    split at h
    · rename_i hnil
      split at h
      · rename_i a b c d e f g i j k ha hb hc hd he hf hg hi hj hk
        cases h
        obtain ⟨hk1, hk2⟩ := pairOf_some hk
        rw [field?_some h0, field?_some h2, field?_some h4, field?_some h6, field?_some h8,
          field?_some h10, field?_some h12, field?_some h14, field?_some h18,
          field?_some h240, field?_some h242, field?_some h244, field?_some h246,
          field?_some h248, hnil, ha, hb, hc, hd, he, hf, hg, hi, hj]
        simp [toRecs, List.append_assoc, hk1, hk2]
      · cases h
    · cases h

end ChannelAnnouncement2

end Gossip
