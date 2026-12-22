import GossipModel.Sizes
import GossipModel.Bounds

/-
Negative checks: byte strings the spec says a receiver rejects, each next
to the unmodified string, which decodes. The pair shows the check bites:
the only difference between the accepted and the rejected string is the
defect named in the comment. The theorems already imply most of these;
the checks run the decoder itself on concrete bytes.

Also here: the verification bounds of `Bounds.lean` are reached by
concrete messages, so they are not loose.
-/

namespace Gossip.Checks

open Sizes

/-- A message from its type and records, with no checks. -/
def frame (ty : Nat) (rs : List Rec) : Bytes := be 2 ty ++ encStream rs

/-- Replaces the value of the record of type `t`. -/
def setRec (t : Nat) (v : Bytes) (rs : List Rec) : List Rec :=
  rs.map (fun r => if r.1 = t then (t, v) else r)

/-- Inserts a record in type order. -/
def insRec (r : Rec) (rs : List Rec) : List Rec :=
  rs.filter (fun x => x.1 < r.1) ++ [r] ++ rs.filter (fun x => r.1 < x.1)

def okCA (rs : List Rec) : Bool := (ChannelAnnouncement2.codec.decode (frame 267 rs)).isSome
def okCU (rs : List Rec) : Bool := (ChannelUpdate2.codec.decode (frame 271 rs)).isSome
def okNA (rs : List Rec) : Bool := (NodeAnnouncement2.codec.decode (frame 269 rs)).isSome
def okAS (rs : List Rec) : Bool := (AnnouncementSignatures2.codec.decode (frame 260 rs)).isSome

/-- A hybrid stateful announcement, with funding signatures from the
announcement leaf. -/
def ca : List Rec :=
  ChannelAnnouncement2.toRecs (channelAnnouncement (sigOf .hsf) annLen)
def cu : List Rec := ChannelUpdate2.toRecs (channelUpdate (.sig (sigOf .p521)))
def na : List Rec := NodeAnnouncement2.toRecs (nodeAnnouncement (sigOf .p521) kemTwoMlkem)
def as2 : List Rec :=
  AnnouncementSignatures2.toRecs (announcementSignatures (sigOf .p521) annLen)

-- The unmodified messages decode.
#guard okCA ca && okCU cu && okNA na && okAS as2

-- Framing. A trailing byte, a missing byte, another message type.
#guard (ChannelUpdate2.codec.decode (frame 271 cu ++ [0])).isNone
#guard (ChannelUpdate2.codec.decode (frame 271 cu).dropLast).isNone
#guard (ChannelUpdate2.codec.decode (frame 269 cu)).isNone

-- Stream. A complete trailing record of an unknown odd type (the model
-- rejects it; BOLT 1 would skip it), two records swapped, a duplicate.
#guard !okCU (cu ++ [(1001, [])])
#guard !okCU (cu.reverse)
#guard !okCU (cu ++ cu.getLast?.toList)

-- BigSize must be minimal: a 9-byte length written as 0xfd 0x00 0x09.
#guard (ChannelUpdate2.codec.decode
    (be 2 271 ++ [2, 9] ++ zeros 9 ++ encStream (cu.drop 1))).isSome
#guard (ChannelUpdate2.codec.decode
    (be 2 271 ++ [2, 0xfd, 0, 9] ++ zeros 9 ++ encStream (cu.drop 1))).isNone

-- A truncated integer must be minimal: a leading zero byte is rejected.
#guard !okCU (setRec 14 (0 :: ((Codec.tu 8).enc ⟨9900000000, by decide⟩)) cu)
#guard !okCU (setRec 14 (zeros 9) cu)

-- `channel_update_2`: exactly one of `signature` and `batch_proof`.
#guard !okCU (insRec (242, be 2 0) cu)
#guard !okCU (cu.filter (fun r => r.1 != 240))
#guard okCU (insRec (242, be 2 0) (cu.filter (fun r => r.1 != 240)))
-- A batch path whose length is not a multiple of 32.
#guard !okCU (insRec (242, be 2 0 ++ zeros 31) (cu.filter (fun r => r.1 != 240)))

-- Signature field lengths. Scheme 0x01 holds exactly 133 bytes; a hybrid's
-- SHRINCS half is at least 548 bytes; scheme 0x02 has no length check; an
-- unknown scheme decodes, so that the receiver can ignore the message.
#guard !okCU (setRec 240 (1 :: zeros 132) cu)
#guard !okCU (setRec 240 (1 :: zeros 134) cu)
#guard !okCU (setRec 240 (3 :: zeros (133 + 547)) cu)
#guard okCU (setRec 240 (3 :: zeros (133 + 548)) cu)
#guard okCU (setRec 240 [2] cu)
#guard okCU (setRec 240 (7 :: zeros 5) cu)
#guard !okCU (setRec 240 [] cu)

-- `channel_announcement_2`. `merkle_root_hash` present; either SHRINCS
-- funding signature missing, or both; the removed `p521_funding_signature`
-- present; a SHRINCS funding signature under scheme 0x01 or 0x03; a funding
-- key of 47 or 49 bytes, or of the 115 bytes of the old P-521 and SHRINCS
-- pair; an ECC leaf hash of 31 or 33 bytes, of the 64 bytes of the old
-- path of two hashes, or missing; an aggregate key hash of 31 or 33 bytes,
-- of the 67 bytes of a P-521 key, or missing; the two hashes swapped.
#guard !okCA (insRec (16, zeros 32) ca)
#guard !okCA (ca.filter (fun r => r.1 != 248))
#guard !okCA (ca.filter (fun r => r.1 != 246))
#guard !okCA (ca.filter (fun r => r.1 != 246 && r.1 != 248))
#guard !okCA (insRec (244, 1 :: zeros 133) ca)
#guard !okCA (setRec 246 (1 :: zeros 564) ca)
#guard !okCA (setRec 248 (3 :: zeros 564) ca)
#guard okCA (setRec 246 (2 :: zeros 5777) ca)
#guard okCA (setRec 12 (zeros 48) ca)
#guard !okCA (setRec 12 (zeros 47) ca)
#guard !okCA (setRec 14 (zeros 49) ca)
#guard !okCA (setRec 12 (zeros 115) ca)
#guard okCA (setRec 20 (zeros 32) ca)
#guard !okCA (setRec 20 (zeros 31) ca)
#guard !okCA (setRec 20 (zeros 33) ca)
#guard !okCA (setRec 20 (zeros 64) ca)
#guard !okCA (ca.filter (fun r => r.1 != 20))
#guard okCA (setRec 22 (zeros 32) ca)
#guard !okCA (setRec 22 (zeros 31) ca)
#guard !okCA (setRec 22 (zeros 33) ca)
#guard !okCA (setRec 22 (zeros 67) ca)
#guard !okCA (ca.filter (fun r => r.1 != 22))
#guard okCA (ca.filter (fun r => r.1 < 20) ++ [(20, zeros 32), (22, zeros 32)] ++
  ca.filter (fun r => 22 < r.1))
#guard !okCA (ca.filter (fun r => r.1 < 20) ++ [(22, zeros 32), (20, zeros 32)] ++
  ca.filter (fun r => 22 < r.1))
#guard !okCA (ca.filter (fun r => r.1 != 6))

-- Identity record: `shrincs_key` missing, a short key, an unknown even
-- type; an unknown odd type is kept, and the record decodes to the bytes
-- it was received as.
def idRecs : List Rec := [(0, zeros 67), (2, zeros 48)]
#guard okCA (setRec 8 (encStream idRecs) ca)
#guard !okCA (setRec 8 (encStream [(0, zeros 67)]) ca)
#guard !okCA (setRec 8 (encStream [(0, zeros 67), (2, zeros 47)]) ca)
#guard !okCA (setRec 8 (encStream (idRecs ++ [(6, [])])) ca)
#guard okCA (setRec 8 (encStream [(0, zeros 67), (1, [9]), (2, zeros 48)]) ca)
#guard (identityRecord.dec (encStream [(0, zeros 67), (1, [9]), (2, zeros 48)])).map
    (fun r => r.val) = some [(0, zeros 67), (1, [9]), (2, zeros 48)]

-- `kem_keys`: entries out of order, or sharing a usage bit within a suite;
-- one entry that is both the onion and the transport key; a partial entry
-- at the end.
def kemBytes (ks : List KemKey) : Bytes := (ks.map kemKeyP.enc).flatten
#guard okNA (setRec 6 (kemBytes [kemEntry 1 1 1184, kemEntry 1 2 1184]) na)
#guard !okNA (setRec 6 (kemBytes [kemEntry 1 2 1184, kemEntry 1 1 1184]) na)
#guard !okNA (setRec 6 (kemBytes [kemEntry 1 1 1184, kemEntry 1 3 1184]) na)
#guard !okNA (setRec 6 (kemBytes [kemEntry 1 3 1184]) na)
#guard !okNA (setRec 6 (kemBytes [kemEntry 1 1 1184, kemEntry 2 3 1250]) na)
#guard okNA (setRec 6 (kemBytes [kemEntry 1 1 1184, kemEntry 2 2 1250]) na)
#guard !okNA (setRec 6 (kemBytes [kemEntry 1 1 1184] ++ [0, 2]) na)

-- `node_announcement_2`: an alias over 32 bytes; an IPv4 list that is not
-- a multiple of 6 bytes; `features` missing.
#guard okNA (setRec 3 (zeros 32) na)
#guard !okNA (setRec 3 (zeros 33) na)
#guard !okNA (setRec 5 (zeros 7) na)
#guard !okNA (na.filter (fun r => r.1 != 0))

-- `announcement_signatures_2`: the SHRINCS funding signature missing or
-- under scheme 0x01; the removed P-521 contribution present.
#guard !okAS (as2.filter (fun r => r.1 != 10))
#guard !okAS (setRec 10 (1 :: zeros 564) as2)
#guard !okAS (insRec (8, 1 :: zeros 133) as2)

-- BOLT 1's limit: a node announcement whose features make it longer than
-- 65,535 bytes has an encoding, and the decoder refuses it.
def bigNA : NodeAnnouncement2 :=
  { nodeAnnouncement (sigOf .p521) kemTwoMlkem with features := zeros 65000 }
#guard (NodeAnnouncement2.codec.encode bigNA).length > maxMessage
#guard (NodeAnnouncement2.codec.decode (NodeAnnouncement2.codec.encode bigNA)).isNone

-- The verification bounds are reached: two hybrid node signatures and the
-- two SHRINCS funding signatures, stateless.
def worst : ChannelAnnouncement2 := channelAnnouncement (sigOf .hsl) slLen
#guard (channelAnnouncementCost .one worst).p521 = 2
#guard (channelAnnouncementCost .one worst).shrincs = 2
#guard (channelAnnouncementCost .twoBefore worst).p521 = 2
#guard (channelAnnouncementCost .twoBefore worst).shrincs = 4
#guard (channelAnnouncementCost .twoAfter worst).p521 = 2
#guard (channelAnnouncementCost .twoAfter worst).shrincs = 4
def worstSigs : AnnouncementSignatures2 := announcementSignatures (sigOf .hsl) slLen
#guard (announcementSignaturesCost .twoBefore worstSigs).p521 = 1
#guard (announcementSignaturesCost .twoBefore worstSigs).shrincs = 2
#guard (ChannelAnnouncement2.codec.decode (ChannelAnnouncement2.codec.encode worst)).isSome

-- The same announcement with a chain hash: every signature at the largest
-- size the spec names (stateless SHRINCS), creator-made identity records
-- and no features. Features and odd identity-record types are unbounded,
-- so this is not a bound on what a peer can send; BOLT 1's limit is.
#guard len ChannelAnnouncement2.codec { worst with chainHash := some (vz 32) } = 23891

end Gossip.Checks
