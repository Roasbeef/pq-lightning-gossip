---
title: The wire encoding
type: implementation
updated: 2026-12-21
sources: [doc.go, records.go, messages.go, messages_test.go, go.mod, docs/spec/pq-gossip.md]
---

# The wire encoding

Package `pqgossip`, at the root of the module
`github.com/roasbeef/pq-lightning-gossip`, holds the wire encodings of the
records and messages the [spec](../../spec/pq-gossip.md) defines. It is an
encoding and nothing more: there is no signing, no verification and no
gossip logic, and it is not an implementation of the protocol. It exists so
that [the size tool](size-tool.md) measures serialized messages instead of
computing sizes by a formula. The type numbers, the `channel_update_batch`
message type and the scheme identifiers are the spec's placeholders.

## Dependencies

Each message is a pure TLV message in the sense of PR 1371, built from lnd's
`lnwire` and `tlv` packages: typed records (`tlv.RecordT` for compulsory
fields, `tlv.OptionalRecordT` for optional ones), and the interfaces
`lnwire.Message` and `lnwire.PureTLVMessage`. The same code encodes lnd's own
gossip v2 messages, which the size tool uses for the PR 1371 column. The lnd
version is pinned in `go.mod`, and the package reuses lnd's types where the
spec keeps a PR 1371 field (`lnwire.ShortChannelID`, `lnwire.RawFeatureVector`,
`lnwire.OutPoint` and others).

## Records

| Go type | Spec record |
|---|---|
| `SigField` | The signature field: a scheme byte (`SchemeP521`, `SchemeShrincs`, `SchemeHybrid`) and the signature bytes to the end of the record. |
| `IdentityRecord` | A node's identity as a TLV stream of its own: `P521Key` and `ShrincsKey`. `NodeID` is the tagged hash of the serialized stream; unknown records are kept and written back. |
| `ShrincsKey` | Also the value of `funding_key_1` and `funding_key_2` of `channel_announcement_2`: one node's SHRINCS funding key, exactly 48 bytes. The P-521 funding keys are not sent. |
| `ECCLeafHash` | The `ecc_leaf_hash` record of `channel_announcement_2`: the leaf hash of `funding_ecc`, exactly 32 bytes. |
| `AggKeyHash` | The `agg_key_hash` record of `channel_announcement_2`: `SHA256(P_agg)`, exactly 32 bytes. |
| `KemKeys` (a list of `KemKey`) | The `kem_keys` list: suite, usage bits (`KemUsageOnion`, `KemUsageTransport`), length and key. |
| `BatchProof` | The `batch_proof` record: a leaf index and the hashes on the path. |

## Messages

Read from `messages.go` and the `required` map in `messages_test.go`. The
compulsory types are those `Decode` insists on; the tests drop each record in
turn and check that decoding fails exactly for these. The message type is
`lnwire`'s constant for the four messages PR 1371 defines, and the package's
own placeholder, `MsgChannelUpdateBatch`, for the fifth.

| Message | Go type | Message type | Compulsory record types |
|---|---|---|---|
| `channel_announcement_2` | `ChannelAnnouncement2` | 267 | 4, 6, 8, 10, 12, 14, 18, 20, 22, 240, 242, 246, 248 |
| `announcement_signatures_2` | `AnnounceSignatures2` | 260 | 0, 2, 4, 6, 10 |
| `channel_update_2` | `ChannelUpdate2` | 271 | 2, 4 |
| `channel_update_batch` | `ChannelUpdateBatch` | 273 (placeholder) | 2, 4, 6, 8, 240 |
| `node_announcement_2` | `NodeAnnouncement2` | 269 | 0, 2, 4, 6, 240 |

## What Decode does and does not check

`Decode` parses the records it knows, fails with `ErrRecord` when a compulsory
record is missing or a record's value is malformed (for example an empty
signature field, or a SHRINCS funding signature whose scheme byte is not
`0x02`), and fails on an unknown even type, as BOLT 1 requires of a
reader. lnd's `tlv` package leaves that last check to its caller, so the
package makes it once, for every message and for the identity record. It keeps
the unknown odd records of the signed range, so that a decoded message encodes
to the same signed bytes it was read from. An unknown odd record outside the
signed range is dropped, since no signature covers it. Tests (run by
`make check`): a round trip of every message with generated contents (using
rapid), the missing-record test above, a test of each of the three cases for
unknown types, a check of the node id against the tagged hash written out by
hand, a check that each record refuses a malformed value, and a test of the
funding proof on whole messages: a funding key, ECC leaf hash or aggregate
key hash of the wrong length (including the old 115-byte record of both
funding keys and the old 64-byte path of two hashes), either hash missing,
the two hashes out of order, a missing SHRINCS funding signature or one under
a scheme byte other than `0x02`, and the removed P-521 funding signature
types (244 in the announcement, 8 in `announcement_signatures_2`), which are
now unknown even types, all fail to decode.

One consequence: a `channel_announcement_2` that carries PR 1371's
`merkle_root_hash` (type 16) fails to decode, because this design does not
define that type. The spec says a receiver ignores such a message.

It does not implement the reader rules that relate fields to one another,
such as the order of the two node ids, does not compute the funding root or
the hybrid leaf, does not check the order or usage bits of `kem_keys`, and
checks no signature. Those rules are in the spec
and, for the encodings, in the [Lean model](../../formal/lean/README.md),
which covers encodings only. Nothing here bears on the security of the
design.