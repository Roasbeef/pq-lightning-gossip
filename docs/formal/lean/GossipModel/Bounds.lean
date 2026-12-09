import GossipModel.Theorems

/-
How much work a peer can make a verifier do with one message.

Bytes: the decoder accepts nothing over BOLT 1's 65,535 bytes
(`MsgCodec.decode_some`), and every signature digest is over the signed
range of one message, so no digest input exceeds that either.

Signature verifications: the functions below count the P-521 and SHRINCS
verifications the spec's verifier rules call for on one decoded message,
for three verifiers: phase one, phase two before the P-521 cutover, and
phase two after it. They are a transcription of "Phases and verifier
rules" and of "Who signs, in each phase", not of code. Where the rules
say to verify and then ignore (scheme `0x01` in phase two), the
verification is counted. A partial MuSig2 signature check is counted as
one P-521 verification. The theorems bound the counts over every message
the decoder can return.
-/

namespace Gossip

/-- The three verifiers of the spec. -/
inductive Verifier
  | one
  | twoBefore
  | twoAfter

/-- A count of P-521 and SHRINCS verifications. -/
structure Cost where
  p521 : Nat
  shrincs : Nat

instance : Add Cost := ⟨fun a b => ⟨a.p521 + b.p521, a.shrincs + b.shrincs⟩⟩

@[simp] theorem Cost.add_p521 (a b : Cost) : (a + b).p521 = a.p521 + b.p521 := rfl
@[simp] theorem Cost.add_shrincs (a b : Cost) : (a + b).shrincs = a.shrincs + b.shrincs := rfl

/-- One signature field made with a node's identity keys. Scheme `0x01`
is verified by every verifier (the rule says verify, then ignore if the
node is upgraded or the cutover has passed); a hybrid's SHRINCS half only
in phase two; bare SHRINCS only after the cutover; an unknown scheme not
at all. -/
def nodeSigCost : Verifier → SigField → Cost
  | _, .p521 _ => ⟨1, 0⟩
  | .one, .hybrid .. => ⟨1, 0⟩
  | _, .hybrid .. => ⟨1, 1⟩
  | .twoAfter, .shrincs _ => ⟨0, 1⟩
  | _, .shrincs _ => ⟨0, 0⟩
  | _, .unknown .. => ⟨0, 0⟩

/-- `p521_funding_signature`: checked until the cutover, ignored after. -/
def fundingP521Cost : Verifier → Option FundingP521 → Cost
  | .twoAfter, _ => ⟨0, 0⟩
  | _, none => ⟨0, 0⟩
  | _, some (.agg _) => ⟨1, 0⟩
  | _, some (.sep _ _) => ⟨2, 0⟩

/-- The two SHRINCS funding signatures: ignored in phase one. -/
def shrincsFundingCost : Verifier → Option (Bytes × Bytes) → Cost
  | .one, _ => ⟨0, 0⟩
  | _, none => ⟨0, 0⟩
  | _, some _ => ⟨0, 2⟩

def channelAnnouncementCost (v : Verifier) (m : ChannelAnnouncement2) : Cost :=
  nodeSigCost v m.nodeSignature1 + nodeSigCost v m.nodeSignature2 +
  fundingP521Cost v m.p521Funding + shrincsFundingCost v m.shrincsFunding

theorem channelAnnouncement_cost_one (m : ChannelAnnouncement2) :
    (channelAnnouncementCost .one m).p521 ≤ 4 ∧ (channelAnnouncementCost .one m).shrincs = 0 := by
  obtain ⟨_, _, _, _, _, _, _, _, _, s1, s2, p, sf⟩ := m
  cases s1 <;> cases s2 <;> (try cases p) <;> (try rename_i p; cases p) <;>
    simp [channelAnnouncementCost, nodeSigCost, fundingP521Cost, shrincsFundingCost]

theorem channelAnnouncement_cost_twoBefore (m : ChannelAnnouncement2) :
    (channelAnnouncementCost .twoBefore m).p521 ≤ 4 ∧
      (channelAnnouncementCost .twoBefore m).shrincs ≤ 4 := by
  obtain ⟨_, _, _, _, _, _, _, _, _, s1, s2, p, sf⟩ := m
  cases s1 <;> cases s2 <;> (try cases p) <;> (try rename_i p; cases p) <;> cases sf <;>
    simp [channelAnnouncementCost, nodeSigCost, fundingP521Cost, shrincsFundingCost]

theorem channelAnnouncement_cost_twoAfter (m : ChannelAnnouncement2) :
    (channelAnnouncementCost .twoAfter m).p521 ≤ 2 ∧
      (channelAnnouncementCost .twoAfter m).shrincs ≤ 4 := by
  obtain ⟨_, _, _, _, _, _, _, _, _, s1, s2, p, sf⟩ := m
  cases s1 <;> cases s2 <;> cases sf <;>
    simp [channelAnnouncementCost, nodeSigCost, fundingP521Cost, shrincsFundingCost]

/-- `announcement_signatures_2`: the node signature, the P-521 funding
contribution until the cutover, and the SHRINCS one in phase two. -/
def announcementSignaturesCost (v : Verifier) (m : AnnouncementSignatures2) : Cost :=
  nodeSigCost v m.nodeSignature +
  (match v, m.p521Funding with
    | .twoAfter, _ => ⟨0, 0⟩
    | _, none => ⟨0, 0⟩
    | _, some _ => ⟨1, 0⟩) +
  (match v, m.shrincsFunding with
    | .one, _ => ⟨0, 0⟩
    | _, none => ⟨0, 0⟩
    | _, some _ => ⟨0, 1⟩)

theorem announcementSignatures_cost (v : Verifier) (m : AnnouncementSignatures2) :
    (announcementSignaturesCost v m).p521 ≤ 2 ∧ (announcementSignaturesCost v m).shrincs ≤ 2 := by
  obtain ⟨_, _, s, _, p, sf⟩ := m
  cases v <;> cases s <;> cases p <;> cases sf <;>
    simp [announcementSignaturesCost, nodeSigCost]

/-- A message with one signature field: `channel_update_2` signed on its
own, `node_announcement_2`, `channel_update_batch`. A batched update
costs no signature verification, only hashing along its path. -/
theorem oneField_cost (v : Verifier) (s : SigField) :
    (nodeSigCost v s).p521 ≤ 1 ∧ (nodeSigCost v s).shrincs ≤ 1 := by
  cases v <;> cases s <;> simp [nodeSigCost]

end Gossip
