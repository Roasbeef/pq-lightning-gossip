import GossipModel.Codec

/-
The field types of the draft spec and their codecs.

Each type here is one TLV value of docs/spec/pq-gossip.md or of PR 1371:
the signature field and its funding variants, the identity record, the
funding keys, the KEM key list, the address lists and the batch proof.
Where the spec states a check a receiver applies to the bytes of a field
(a length, an order, a bound), the decoder applies it, so the codec laws
cover it. Checks that need a hash, a curve or a suite table are not here;
the README lists them.
-/

namespace Gossip

/-! ## The signature field -/

/-- The 133-byte P-521 signature of assumption A5. -/
abbrev P521Sig := Vec 133

/-- The shortest stateful SHRINCS signature, `SHRINCS_SF_SIGNATURE_SIZE_MIN`. -/
def shrincsMin : Nat := 548

/-- A signature field: a scheme byte and the signature. The constructor
is the signature mode. A hybrid's SHRINCS half is at least `shrincsMin`
bytes, which is the one length the spec makes a receiver check. -/
inductive SigField
  | p521 (s : P521Sig)
  | shrincs (s : Bytes)
  | hybrid (p : P521Sig) (s : Bytes) (h : shrincsMin ≤ s.length)
  | unknown (k : UInt8) (hk : k ≠ 1 ∧ k ≠ 2 ∧ k ≠ 3) (s : Bytes)

/-- The encoding of a signature field. -/
def SigField.enc : SigField → Bytes
  | .p521 s => 1 :: s.val
  | .shrincs s => 2 :: s
  | .hybrid p s _ => 3 :: (p.val ++ s)
  | .unknown k _ s => k :: s

/-- Decodes a signature field. Scheme `0x01` must hold exactly 133 bytes
(a choice: the spec states the size but no receiver check), scheme `0x03`
at least 133 + 548 (stated), and scheme `0x02` any length (the spec states
no check). Any other scheme byte decodes, since the spec says to ignore
the message rather than treat the field as invalid. -/
def SigField.dec : Bytes → Option SigField
  | [] => none
  | k :: rest =>
    if k = 1 then
      if h : rest.length = 133 then some (.p521 ⟨rest, h⟩) else none
    else if k = 2 then some (.shrincs rest)
    else if k = 3 then
      if h : 133 + shrincsMin ≤ rest.length then
        some (.hybrid ⟨rest.take 133, by simp; unfold shrincsMin at h; omega⟩
          (rest.drop 133) (by simp; omega))
      else none
    else
      if hk : k ≠ 1 ∧ k ≠ 2 ∧ k ≠ 3 then some (.unknown k hk rest) else none

/-- The codec of the signature field. -/
def sigField : Codec SigField where
  enc := SigField.enc
  dec := SigField.dec
  dec_enc a := by
    cases a with
    | p521 s => obtain ⟨s, hs⟩ := s; simp [SigField.enc, SigField.dec, hs]
    | shrincs s => simp [SigField.enc, SigField.dec]
    | hybrid p s h =>
      obtain ⟨p, hp⟩ := p
      have : 133 + shrincsMin ≤ (p ++ s).length := by simp; omega
      simp [SigField.enc, SigField.dec, hp, h]
    | unknown k hk s =>
      simp [SigField.enc, SigField.dec, hk.1, hk.2.1, hk.2.2]
  enc_dec bs a h := by
    match bs with
    | [] => cases h
    | k :: rest =>
      simp only [SigField.dec] at h
      split at h
      · rename_i h1; subst h1
        split at h
        · cases h; rfl
        · cases h
      · split at h
        · rename_i h2; subst h2; cases h; rfl
        · split at h
          · rename_i h3; subst h3
            split at h
            · cases h; simp [SigField.enc]
            · cases h
          · split at h
            · cases h; rfl
            · cases h

/-- The bytes of the signature, without the scheme byte. -/
def SigField.sigLen : SigField → Nat
  | .p521 _ => 133
  | .shrincs s => s.length
  | .hybrid _ s _ => 133 + s.length
  | .unknown _ _ s => s.length

theorem sigField_length (a : SigField) : (sigField.enc a).length = 1 + a.sigLen := by
  cases a with
  | p521 s => simp [sigField, SigField.enc, SigField.sigLen, s.property]
  | shrincs s => simp [sigField, SigField.enc, SigField.sigLen]; omega
  | hybrid p s h => simp [sigField, SigField.enc, SigField.sigLen, p.property]; omega
  | unknown k hk s => simp [sigField, SigField.enc, SigField.sigLen]; omega

/-! ## Funding signatures -/

/-- `p521_funding_signature` of `channel_announcement_2`: one aggregate
signature or two separate ones, told apart by length. -/
inductive FundingP521
  | agg (s : P521Sig)
  | sep (s1 s2 : P521Sig)

/-- The codec of the value after the scheme byte. -/
def fundingP521Body : Codec FundingP521 where
  enc
    | .agg s => s.val
    | .sep s1 s2 => s1.val ++ s2.val
  dec bs :=
    if h : bs.length = 133 then some (.agg ⟨bs, h⟩)
    else if h2 : bs.length = 266 then
      some (.sep ⟨bs.take 133, by simp; omega⟩ ⟨bs.drop 133, by simp; omega⟩)
    else none
  dec_enc a := by
    cases a with
    | agg s => simp [s.property]
    | sep s1 s2 =>
      obtain ⟨a, ha⟩ := s1; obtain ⟨b, hb⟩ := s2
      simp [ha, hb]
  enc_dec bs a h := by
    split at h
    · cases h; rfl
    · split at h
      · cases h; simp
      · cases h

/-- `p521_funding_signature`: scheme `0x01` and the body. Another scheme
byte is rejected (a choice; the spec says the field has scheme `0x01`). -/
def fundingP521 : Codec FundingP521 := fundingP521Body.tagged 1

/-- `p521_funding_signature` of `announcement_signatures_2`: a 66-byte
MuSig2 partial signature (A6) or a 133-byte signature. -/
inductive P521Contribution
  | partialSig (s : Vec 66)
  | full (s : P521Sig)

def p521ContributionBody : Codec P521Contribution where
  enc
    | .partialSig s => s.val
    | .full s => s.val
  dec bs :=
    if h : bs.length = 66 then some (.partialSig ⟨bs, h⟩)
    else if h2 : bs.length = 133 then some (.full ⟨bs, h2⟩)
    else none
  dec_enc a := by
    cases a with
    | partialSig s => simp [s.property]
    | full s => simp [s.property]
  enc_dec bs a h := by
    split at h
    · cases h; rfl
    · split at h
      · cases h; rfl
      · cases h

/-- Scheme `0x01` and a partial or full P-521 signature. -/
def p521Contribution : Codec P521Contribution := p521ContributionBody.tagged 1

/-- A SHRINCS funding signature: scheme `0x02` and the signature. -/
def shrincsFundingCodec : Codec Bytes := Codec.raw.tagged 2

/-! ## Identity record -/

instance : DecidablePred WfRecs := fun rs => by unfold WfRecs; infer_instance

/-- The checks a reader applies to an identity record: a well-formed
stream, `p521_key` of 67 bytes at type 0, `shrincs_key` of 48 bytes at
type 2, and no other even type. Odd types are kept, since the node id is
computed over the record as received. Whether `p521_key` is a point on
P-521 is not checked here. -/
def idOk (rs : List Rec) : Bool :=
  decide (WfRecs rs) &&
  ((rs.lookup 0).map List.length == some 67) &&
  ((rs.lookup 2).map List.length == some 48) &&
  rs.all (fun r => r.1 == 0 || r.1 == 2 || r.1 % 2 == 1)

/-- An identity record, as the record list it was received as. -/
abbrev IdentityRecord := { rs : List Rec // idOk rs = true }

/-- The codec of the identity record. -/
def identityRecord : Codec IdentityRecord where
  enc r := encStream r.val
  dec bs := match decStream bs with
    | none => none
    | some rs => if h : idOk rs = true then some ⟨rs, h⟩ else none
  dec_enc r := by
    obtain ⟨rs, h⟩ := r
    have hw : WfRecs rs := by
      simp only [idOk, Bool.and_eq_true, decide_eq_true_eq] at h; exact h.1.1.1
    simp [decStream_encStream rs hw, h]
  enc_dec bs r h := by
    split at h
    · cases h
    · rename_i rs hrs
      split at h
      · cases h; exact (decStream_some hrs).1.symm
      · cases h

/-- The record a creator makes: the two keys and nothing else. -/
def IdentityRecord.ofKeys (p : Vec 67) (s : Vec 48) : IdentityRecord :=
  ⟨[(0, p.val), (2, s.val)], by
    obtain ⟨p, hp⟩ := p; obtain ⟨s, hs⟩ := s
    simp [idOk, WfRecs, List.lookup, hp, hs, bigsizeBound]⟩

/-! ## Fixed layouts -/

/-- A node's funding keys: a P-521 key and a SHRINCS key. -/
def fundingKeys : Codec (Vec 67 × Vec 48) :=
  ((PCodec.fixed 67).seq (PCodec.fixed 48)).whole

/-- An outpoint: a txid and a `u16` index. -/
def outpointCodec : Codec (Vec 32 × U 2) :=
  ((PCodec.fixed 32).seq (PCodec.uint 2)).whole

/-- A fixed number of bytes as a whole value. -/
def fixed (n : Nat) : Codec (Vec n) := (PCodec.fixed n).whole

/-- A big-endian integer of `w` bytes as a whole value. -/
def uint (w : Nat) : Codec (U w) := (PCodec.uint w).whole

/-! ## Lists -/

theorem fixed_enc_len (n : Nat) (hn : 1 ≤ n) (a : Vec n) :
    1 ≤ ((PCodec.fixed n).enc a).length := by
  simp [PCodec.fixed, a.property]; omega

/-- A list of fixed-size entries filling the value, such as addresses. -/
def fixedList (n : Nat) (hn : 1 ≤ n) : Codec (List (Vec n)) :=
  (PCodec.fixed n).many (fixed_enc_len n hn)

/-- One `kem_key` entry: suite, usage and public key. -/
abbrev KemKey := U 2 × U 1 × LBytes

def kemKeyP : PCodec KemKey :=
  (PCodec.uint 2).seq ((PCodec.uint 1).seq PCodec.lbytes)

theorem kemKeyP_len (a : KemKey) : 1 ≤ (kemKeyP.enc a).length := by
  simp [kemKeyP, PCodec.seq, PCodec.uint, PCodec.iso, PCodec.fixed, PCodec.lbytes]
  omega

/-- The receiver's checks on `kem_keys` that need no suite table: entries
in strictly ascending order of suite then usage, and no usage bit set in
two entries of one suite. -/
def kemOk (ks : List KemKey) : Bool :=
  decide (ks.Pairwise (fun a b =>
    (a.1.val < b.1.val ∨ (a.1.val = b.1.val ∧ a.2.1.val < b.2.1.val)) ∧
    (a.1.val = b.1.val → a.2.1.val &&& b.2.1.val = 0)))

/-- The codec of `kem_keys`. -/
def kemKeysCodec : Codec { ks : List KemKey // kemOk ks = true } :=
  (kemKeyP.many kemKeyP_len).filter kemOk

/-- One `dns_hostname` entry: a `u16`-length hostname and a port. -/
abbrev DnsHost := LBytes × U 2

def dnsHostP : PCodec DnsHost := PCodec.lbytes.seq (PCodec.uint 2)

theorem dnsHostP_len (a : DnsHost) : 1 ≤ (dnsHostP.enc a).length := by
  simp [dnsHostP, PCodec.seq, PCodec.uint, PCodec.iso, PCodec.fixed, PCodec.lbytes]
  omega

/-- PR 1371 bounds a hostname at 255 bytes. -/
def dnsOk (hs : List DnsHost) : Bool := hs.all (fun h => decide (h.1.val.length ≤ 255))

def dnsHosts : Codec { hs : List DnsHost // dnsOk hs = true } :=
  (dnsHostP.many dnsHostP_len).filter dnsOk

/-- PR 1371 bounds an alias at 32 bytes. -/
def aliasCodec : Codec { b : Bytes // decide (b.length ≤ 32) = true } :=
  Codec.raw.filter (fun b => decide (b.length ≤ 32))

/-- `batch_proof`: a `u16` leaf index and a path of 32-byte hashes. A path
whose length is not a multiple of 32 is rejected. Whether it has the
batch's depth is checked against the batch, not here. -/
def batchProof : Codec (U 2 × List (Vec 32)) :=
  (PCodec.uint 2).andThen (fixedList 32 (by decide))

end Gossip

namespace Gossip

/-! ## Lengths of the fixed fields -/

@[simp] theorem fixed_enc_length (n : Nat) (v : Vec n) : ((fixed n).enc v).length = n := by
  simp [fixed, PCodec.whole, PCodec.fixed, v.property]

@[simp] theorem uint_enc_length (w : Nat) (u : U w) : ((uint w).enc u).length = w := by
  simp [uint, PCodec.whole, PCodec.uint, PCodec.iso, PCodec.fixed]

@[simp] theorem fundingKeys_enc_length (k : Vec 67 × Vec 48) :
    (fundingKeys.enc k).length = 115 := by
  simp [fundingKeys, PCodec.whole, PCodec.seq, PCodec.fixed, k.1.property, k.2.property]

@[simp] theorem outpoint_enc_length (o : Vec 32 × U 2) : (outpointCodec.enc o).length = 34 := by
  simp [outpointCodec, PCodec.whole, PCodec.seq, PCodec.fixed, PCodec.uint, PCodec.iso,
    o.1.property]

@[simp] theorem sigField_enc_length (a : SigField) : (sigField.enc a).length = 1 + a.sigLen :=
  sigField_length a

theorem fundingP521_agg_length (s : P521Sig) : (fundingP521.enc (.agg s)).length = 134 := by
  simp [fundingP521, Codec.tagged, fundingP521Body, s.property]

theorem fundingP521_sep_length (s1 s2 : P521Sig) :
    (fundingP521.enc (.sep s1 s2)).length = 267 := by
  simp [fundingP521, Codec.tagged, fundingP521Body, s1.property, s2.property]

theorem p521Contribution_partial_length (s : Vec 66) :
    (p521Contribution.enc (.partialSig s)).length = 67 := by
  simp [p521Contribution, Codec.tagged, p521ContributionBody, s.property]

theorem p521Contribution_full_length (s : P521Sig) :
    (p521Contribution.enc (.full s)).length = 134 := by
  simp [p521Contribution, Codec.tagged, p521ContributionBody, s.property]

@[simp] theorem shrincsFunding_enc_length (s : Bytes) :
    (shrincsFundingCodec.enc s).length = 1 + s.length := by
  simp [shrincsFundingCodec, Codec.tagged, Codec.raw]; omega

/-- The identity record a creator makes is 119 bytes: two records of a
1-byte type, a 1-byte length and the key. -/
theorem identityRecord_ofKeys_length (p : Vec 67) (s : Vec 48) :
    (identityRecord.enc (IdentityRecord.ofKeys p s)).length = 119 := by
  simp [identityRecord, IdentityRecord.ofKeys, encStream_length, recLen, bigsizeLen,
    p.property, s.property]

end Gossip
