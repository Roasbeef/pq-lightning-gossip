import GossipModel.Messages

/-
The headline theorems, stated per message.

For each of the five messages: decoding the encoding gives the message
back (for messages within BOLT 1's 65,535-byte limit); a byte string the
decoder accepts is the encoding of what it decodes to and is within the
limit, so there is exactly one encoding of each message and the decoder
accepts no trailing, missing or reordered bytes; encoding is injective;
and the encoded length is the stated function of the fields. The first
three are instances of the generic theorems in `Schema.lean`.

`recLen t n` is the length of a TLV record of type `t` holding `n` bytes:
`bigsizeLen t + bigsizeLen n + n`. `optLen` is that for an optional field,
and zero when it is absent.
-/

namespace Gossip

/-! ## `channel_announcement_2` -/

theorem channelAnnouncement2_roundtrip (m : ChannelAnnouncement2)
    (h : (ChannelAnnouncement2.codec.encode m).length ≤ maxMessage) :
    ChannelAnnouncement2.codec.decode (ChannelAnnouncement2.codec.encode m) = some m :=
  ChannelAnnouncement2.codec.decode_encode m h

theorem channelAnnouncement2_canonical {bs : Bytes} {m : ChannelAnnouncement2}
    (h : ChannelAnnouncement2.codec.decode bs = some m) :
    ChannelAnnouncement2.codec.encode m = bs ∧ bs.length ≤ maxMessage :=
  ChannelAnnouncement2.codec.decode_some h

theorem channelAnnouncement2_injective {a b : ChannelAnnouncement2}
    (ha : (ChannelAnnouncement2.codec.encode a).length ≤ maxMessage)
    (h : ChannelAnnouncement2.codec.encode a = ChannelAnnouncement2.codec.encode b) : a = b :=
  ChannelAnnouncement2.codec.encode_inj ha h

theorem channelAnnouncement2_length (m : ChannelAnnouncement2) :
    (ChannelAnnouncement2.codec.encode m).length =
      2 + optLen 0 (fixed 32) m.chainHash + optLen 2 Codec.raw m.features +
      recLen 4 8 + recLen 6 ((Codec.tu 8).enc m.capacitySatoshis).length +
      recLen 8 (identityRecord.enc m.identity1).length +
      recLen 10 (identityRecord.enc m.identity2).length +
      recLen 12 115 + recLen 14 115 + recLen 18 34 +
      recLen 240 (1 + m.nodeSignature1.sigLen) + recLen 242 (1 + m.nodeSignature2.sigLen) +
      optLen 244 fundingP521 m.p521Funding +
      optLen 246 shrincsFundingCodec (m.shrincsFunding.map Prod.fst) +
      optLen 248 shrincsFundingCodec (m.shrincsFunding.map Prod.snd) := by
  rw [MsgCodec.encode_length]
  simp only [ChannelAnnouncement2.codec, ChannelAnnouncement2.toRecs, List.map_append,
    List.sum_append, put?_len, optLen, fixed_enc_length, fundingKeys_enc_length,
    outpoint_enc_length, sigField_enc_length]
  omega

/-! ## `announcement_signatures_2` -/

theorem announcementSignatures2_roundtrip (m : AnnouncementSignatures2)
    (h : (AnnouncementSignatures2.codec.encode m).length ≤ maxMessage) :
    AnnouncementSignatures2.codec.decode (AnnouncementSignatures2.codec.encode m) = some m :=
  AnnouncementSignatures2.codec.decode_encode m h

theorem announcementSignatures2_canonical {bs : Bytes} {m : AnnouncementSignatures2}
    (h : AnnouncementSignatures2.codec.decode bs = some m) :
    AnnouncementSignatures2.codec.encode m = bs ∧ bs.length ≤ maxMessage :=
  AnnouncementSignatures2.codec.decode_some h

theorem announcementSignatures2_injective {a b : AnnouncementSignatures2}
    (ha : (AnnouncementSignatures2.codec.encode a).length ≤ maxMessage)
    (h : AnnouncementSignatures2.codec.encode a = AnnouncementSignatures2.codec.encode b) :
    a = b :=
  AnnouncementSignatures2.codec.encode_inj ha h

theorem announcementSignatures2_length (m : AnnouncementSignatures2) :
    (AnnouncementSignatures2.codec.encode m).length =
      2 + recLen 0 32 + recLen 2 8 + recLen 4 (1 + m.nodeSignature.sigLen) + recLen 6 32 +
      optLen 8 p521Contribution m.p521Funding +
      optLen 10 shrincsFundingCodec m.shrincsFunding := by
  rw [MsgCodec.encode_length]
  simp only [AnnouncementSignatures2.codec, AnnouncementSignatures2.toRecs, List.map_append,
    List.sum_append, put?_len, optLen, fixed_enc_length, sigField_enc_length]
  omega

/-! ## `channel_update_2` -/

theorem channelUpdate2_roundtrip (m : ChannelUpdate2)
    (h : (ChannelUpdate2.codec.encode m).length ≤ maxMessage) :
    ChannelUpdate2.codec.decode (ChannelUpdate2.codec.encode m) = some m :=
  ChannelUpdate2.codec.decode_encode m h

theorem channelUpdate2_canonical {bs : Bytes} {m : ChannelUpdate2}
    (h : ChannelUpdate2.codec.decode bs = some m) :
    ChannelUpdate2.codec.encode m = bs ∧ bs.length ≤ maxMessage :=
  ChannelUpdate2.codec.decode_some h

theorem channelUpdate2_injective {a b : ChannelUpdate2}
    (ha : (ChannelUpdate2.codec.encode a).length ≤ maxMessage)
    (h : ChannelUpdate2.codec.encode a = ChannelUpdate2.codec.encode b) : a = b :=
  ChannelUpdate2.codec.encode_inj ha h

theorem channelUpdate2_length (m : ChannelUpdate2) :
    (ChannelUpdate2.codec.encode m).length =
      2 + optLen 0 (fixed 32) m.chainHash + recLen 2 9 + recLen 4 4 +
      optLen 6 (fixed 1) m.disableFlags + optLen 10 (uint 2) m.cltvExpiryDelta +
      optLen 12 (Codec.tu 8) m.htlcMinimumMsat +
      recLen 14 ((Codec.tu 8).enc m.htlcMaximumMsat).length +
      optLen 16 (Codec.tu 4) m.feeBaseMsat + optLen 18 (Codec.tu 4) m.feeProportionalMillionths +
      optLen 20 (Codec.tu 4) m.inboundFeeBaseMsat +
      optLen 22 (Codec.tu 4) m.inboundFeeProportionalMillionths +
      optLen 240 sigField m.auth.sig? + optLen 242 batchProof m.auth.batch? := by
  rw [MsgCodec.encode_length]
  simp only [ChannelUpdate2.codec, ChannelUpdate2.toRecs, List.map_append,
    List.sum_append, put?_len, optLen, fixed_enc_length, uint_enc_length]
  omega

/-! ## `node_announcement_2` -/

theorem nodeAnnouncement2_roundtrip (m : NodeAnnouncement2)
    (h : (NodeAnnouncement2.codec.encode m).length ≤ maxMessage) :
    NodeAnnouncement2.codec.decode (NodeAnnouncement2.codec.encode m) = some m :=
  NodeAnnouncement2.codec.decode_encode m h

theorem nodeAnnouncement2_canonical {bs : Bytes} {m : NodeAnnouncement2}
    (h : NodeAnnouncement2.codec.decode bs = some m) :
    NodeAnnouncement2.codec.encode m = bs ∧ bs.length ≤ maxMessage :=
  NodeAnnouncement2.codec.decode_some h

theorem nodeAnnouncement2_injective {a b : NodeAnnouncement2}
    (ha : (NodeAnnouncement2.codec.encode a).length ≤ maxMessage)
    (h : NodeAnnouncement2.codec.encode a = NodeAnnouncement2.codec.encode b) : a = b :=
  NodeAnnouncement2.codec.encode_inj ha h

theorem nodeAnnouncement2_length (m : NodeAnnouncement2) :
    (NodeAnnouncement2.codec.encode m).length =
      2 + recLen 0 m.features.length + optLen 1 (fixed 3) m.color + recLen 2 4 +
      optLen 3 aliasCodec m.alias + recLen 4 (identityRecord.enc m.identity).length +
      optLen 5 (fixedList 6 (by decide)) m.ipv4 +
      recLen 6 (kemKeysCodec.enc m.kemKeys).length +
      optLen 7 (fixedList 18 (by decide)) m.ipv6 +
      optLen 9 (fixedList 37 (by decide)) m.torV3 + optLen 11 dnsHosts m.dns +
      recLen 240 (1 + m.signature.sigLen) := by
  rw [MsgCodec.encode_length]
  simp only [NodeAnnouncement2.codec, NodeAnnouncement2.toRecs, List.map_append,
    List.sum_append, put?_len, optLen, uint_enc_length, sigField_enc_length]
  simp [Codec.raw]
  omega

/-! ## `channel_update_batch` -/

theorem channelUpdateBatch_roundtrip (m : ChannelUpdateBatch)
    (h : (ChannelUpdateBatch.codec.encode m).length ≤ maxMessage) :
    ChannelUpdateBatch.codec.decode (ChannelUpdateBatch.codec.encode m) = some m :=
  ChannelUpdateBatch.codec.decode_encode m h

theorem channelUpdateBatch_canonical {bs : Bytes} {m : ChannelUpdateBatch}
    (h : ChannelUpdateBatch.codec.decode bs = some m) :
    ChannelUpdateBatch.codec.encode m = bs ∧ bs.length ≤ maxMessage :=
  ChannelUpdateBatch.codec.decode_some h

theorem channelUpdateBatch_injective {a b : ChannelUpdateBatch}
    (ha : (ChannelUpdateBatch.codec.encode a).length ≤ maxMessage)
    (h : ChannelUpdateBatch.codec.encode a = ChannelUpdateBatch.codec.encode b) : a = b :=
  ChannelUpdateBatch.codec.encode_inj ha h

theorem channelUpdateBatch_length (m : ChannelUpdateBatch) :
    (ChannelUpdateBatch.codec.encode m).length =
      2 + optLen 0 (fixed 32) m.chainHash + recLen 2 32 + recLen 4 4 + recLen 6 32 +
      recLen 8 2 + recLen 240 (1 + m.signature.sigLen) := by
  rw [MsgCodec.encode_length]
  simp only [ChannelUpdateBatch.codec, ChannelUpdateBatch.toRecs, List.map_append,
    List.sum_append, put?_len, optLen, fixed_enc_length, uint_enc_length,
    sigField_enc_length]
  omega

end Gossip
