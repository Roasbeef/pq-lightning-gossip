# A Lean model of the gossip message encodings

This directory is a Lean 4 project (toolchain `leanprover/lean4:v4.36.0`, no
Mathlib, no other dependency) that defines each message of the draft spec,
[docs/spec/pq-gossip.md](../../spec/pq-gossip.md), once, as a structure with
an encoder and a decoder over bytes. It proves that the two invert each
other, that the encoding is canonical and injective, and that the encoded
length is a stated function of the fields. It then recomputes the spec's
size tables by encoding concrete messages and checks them against the
numbers `cmd/gossipsize` (the size tool at the repository root) prints.

`make lean` from the repository root builds the project, which runs every
proof and every `#guard`, and then prints the axioms of the headline
theorems. `make check` does not run it. A clean build took about 15 seconds
on 2026-12-08.

The model covers encodings only. It has no SHA-256, no P-521 and no SHRINCS,
so it says nothing about signatures, node ids or the funding root, and
nothing in it bears on the security of the design.

## Files

| File | What it holds |
|---|---|
| `GossipModel/Bytes.lean` | Big-endian integers over `List UInt8`, and their round-trip lemmas. |
| `GossipModel/Tlv.lean` | BOLT 1 BigSize (minimal encodings only) and TLV streams (strictly ascending types), with the round trip and the canonical-decoding theorem for streams. |
| `GossipModel/Codec.lean` | `Codec` and `PCodec`: an encoder and decoder that carry their two laws as fields. Combinators for fixed bytes, `u16`/`u32`, truncated integers, sequences, `u16`-length-prefixed bytes, lists, tags and filters. |
| `GossipModel/Fields.lean` | The spec's field types: the signature field and its modes, the funding signatures, the identity record, funding keys, outpoint, `kem_keys`, addresses, the alias, the batch proof. |
| `GossipModel/Schema.lean` | The mapping from typed fields to a record list, and `MsgCodec`, which proves the round trip, canonical decoding, injectivity and the length sum for any message at once. |
| `GossipModel/Messages.lean` | `channel_announcement_2`, `announcement_signatures_2`, `channel_update_2`, `node_announcement_2` and `channel_update_batch`. |
| `GossipModel/Theorems.lean` | The headline theorems, stated per message. |
| `GossipModel/Sizes.lean` | The spec's size tables, computed from the encoders and checked with `#guard`. |
| `GossipModel/Bounds.lean` | Counts of the signature verifications the spec's verifier rules call for, and theorems bounding them. |
| `GossipModel/Checks.lean` | Byte strings the spec says a receiver rejects, each next to the unmodified string that decodes. |
| `Axioms.lean` | `#print axioms` for every headline theorem. |

## What is proven

For each of the five messages, `Theorems.lean` states four theorems, named
`<message>_roundtrip`, `_canonical`, `_injective` and `_length`.

**Round trip.** For every value `m` of the message's structure whose
encoding is at most 65,535 bytes, `decode (encode m) = some m`. The bound is
BOLT 1's message limit, and it is a hypothesis because the decoder enforces
it: `Checks.lean` builds a `node_announcement_2` whose features make it
longer, and its encoding does not decode.

**Canonical decoding.** If `decode bs = some m` then `encode m = bs` and `bs`
is at most 65,535 bytes. So every message has exactly one encoding the
decoder accepts, and the decoder accepts no trailing byte, no missing byte,
no reordered or duplicated record, no non-minimal BigSize and no truncated
integer with a leading zero. This holds for every field, including the
nested ones: the identity record, `kem_keys`, the address lists and the
batch proof.

**Injectivity.** Two messages within the limit with the same encoding are
equal. This follows from the round trip. Messages of different types never
share an encoding, since the 2-byte type differs (argued, not stated as a
theorem).

**Length.** The encoded length is 2 plus, for each field present,
`recLen t n = bigsizeLen t + bigsizeLen n + n` for its type `t` and value
length `n`. For instance a `channel_update_batch` is
`2 + optLen 0 (fixed 32) chainHash + recLen 2 32 + recLen 4 4 + recLen 6 32 +
recLen 8 2 + recLen 240 (1 + sigLen signature)`. The fixed parts are proved
lengths: funding keys 115 bytes, an outpoint 34, a creator-made identity
record 119, a signature field 1 plus its signature, `p521_funding_signature`
134 (aggregate) or 267 (separate).

All of these rest on the generic theorems `decStream_encStream`,
`decStream_some`, `MsgCodec.decode_encode` and `MsgCodec.decode_some`, and on
the two laws each codec carries. `make lean` printed, for every headline
theorem, only `propext`, `Classical.choice` and `Quot.sound`, the axioms of
Lean's core library. There is no `sorry`, no `admit` and no added axiom.

## Choices the model makes

Where the spec or PR 1371 left a decoding rule open, the model chose. Each
choice is a candidate correction to the spec; see the last section.

| Field | The spec says | The model does |
|---|---|---|
| Unknown TLV types | BOLT 1: skip odd, reject even. | Rejects every type outside the message's schema, odd ones included. This narrows the model, not the spec. The identity record is the exception: odd types are kept, since the node id hashes the record as received. |
| Scheme `0x01` length | 133 bytes (A5), with no receiver check for a node signature. | Rejects any other length. |
| Scheme `0x02` length | No receiver check. | Accepts any length, even zero, as the spec reads. |
| Scheme `0x03` length | At least 133 + 548 bytes. | The same, with no upper bound, as the spec reads. |
| Unknown scheme byte | Ignore the message. | Decodes to `unknown`, so the receiver can ignore it; the round trip still holds. |
| `p521_funding_signature` scheme | "A signature field with scheme `0x01`", no receiver rule for another byte. | Rejects another byte. The same for scheme `0x02` in the SHRINCS funding fields. |
| `p521_funding_signature` in `announcement_signatures_2` | 66 or 133 bytes, told apart by length. | Rejects other lengths. |
| `disable_flags` (PR 1371) | Data is one `byte`; the default is "empty". | Exactly one byte when present. |
| Fields with defaults (PR 1371) | SHOULD be omitted when the default is wanted. | An absent field and a field holding its default are different values and different bytes. |
| `short_channel_id` of `channel_update_2` | The `sciddir` form, direction 0 or 1. | Exactly 9 bytes; the direction byte's value is not checked. |
| `features` | `...*byte`, no bound. | No bound. |

Two rules are made structural, so that no decoded value can break them:
`channel_update_2` carries exactly one of `signature` and `batch_proof`, and
`channel_announcement_2` carries both SHRINCS funding signatures or neither.
`merkle_root_hash` is not in the announcement's schema, so its presence is
rejected.

Not modeled, because each needs a hash, a curve or a table the model does
not have: that `p521_key` is a point on P-521, the node id and the order
`node_id_1 < node_id_2`, `FundingRoot`, signatures, the batch root fold and
whether a path has the batch's depth, the suite lengths of `kem_keys` (no
suite is assigned), the sender rule that `kem_keys` has entries for both
usage bits, UTF-8 of the alias, and that a DNS hostname is ASCII (its
255-byte bound is checked).

## The size tables

`Sizes.lean` builds each message with the contents `cmd/gossipsize` uses
(a channel of 10,000,000 satoshis with no features, an update that sets
`cltv_expiry_delta` to 144, `htlc_maximum_msat` to 9,900,000,000 and
`fee_proportional_millionths` to 500, a node announcement with 6 bytes of
features, a color, a 16-byte alias, one IPv4 address and its KEM keys), with
zero bytes for keys and signatures, encodes it, and measures it. Every table
the spec quotes is recomputed this way: the signature field, the stateful
signature by depth, the message sizes, the largest message, the funding-proof
options, bytes per channel, batching, batch proof sizes and the stateful
budget. `#guard` compares each with numbers copied from the output of the earlier
Python script, `scripts/sizes.py`, run on 2026-12-08. `cmd/gossipsize`, which
replaced that script on 2026-12-09, printed byte-identical output to it on one
run, so the numbers are the ones the tool prints. Every measured message is
decoded again. The PR 1371 column has no message of this model behind it; it
is computed from PR 1371's value lengths with the same TLV encoder. The tool
measures that column from lnd's own `lnwire` types.

All of them agree: no number in the model differs from the earlier script's
output or from the copy in the spec. One cell needed care. The stateless hybrid at n = 10
in the batching table is exactly 765.5 bytes, and Python's
`round`, which the earlier script used, takes it to the even neighbour, 766. The model rounds a half to the
even neighbour too, and a `#guard` records that the half occurs.

The checks were shown to bite. Changing the stateless SHRINCS size from
5,777 to 5,776 bytes in `Sizes.lean` failed eight `#guard` lines there.
Changing an expected number by one (24,059 to 24,060 for the largest message,
and 8,465 to 8,466 in the message table) failed those two lines.

## Negative checks

`Checks.lean` runs the decoder on byte strings the spec says a receiver
rejects, each next to the unmodified string, which decodes: a trailing byte,
a missing byte, another message type, an unknown trailing record, swapped
and duplicated records, a non-minimal BigSize, a truncated integer with a
leading zero, both or neither of `signature` and `batch_proof`, a batch path
that is not a multiple of 32 bytes, wrong signature lengths under each
scheme, `merkle_root_hash`, one SHRINCS funding signature without the
other, wrong funding signature lengths and scheme bytes, short funding keys,
a missing `capacity_satoshis`, identity records with a key missing, short or
under an unknown even type, `kem_keys` out of order, sharing a usage bit or
ending in a partial entry, an alias of 33 bytes, an IPv4 list of 7 bytes, a
missing `features`, and a P-521 contribution of 100 bytes.

Four mutations of the decoder were each caught by a `#guard` in
`Checks.lean`: lowering the hybrid's SHRINCS minimum from 548 to 547 bytes,
raising the message limit from 65,535 to 70,000 bytes, raising the alias
bound from 32 to 33 bytes, and dropping the shared-usage-bit check from
`kem_keys`.

## Resource bound per announcement

These numbers come from the model's definitions; the verification counts
are a transcription of the spec's verifier rules into `Bounds.lean`, not of
any implementation.

**Bytes.** The decoder accepts no message over 65,535 bytes
(`_canonical`), and that is the only bound on what a peer can send in any
signature mode: `features`, the odd types of an identity record, the
signature under scheme `0x02` and the SHRINCS half of a hybrid have no upper
length in the spec. With the signature sizes the spec names at their
largest (stateless SHRINCS, 5,777 bytes), separate P-521 funding
signatures, a chain hash, creator-made identity records and no features, a
`channel_announcement_2` is 24,228 bytes (`#guard` in `Checks.lean`). Each
signature digest is over the signed range of one message, so its input is
under 65,535 bytes too, and a `channel_announcement_2` has at most five
signature fields, so at most five digests.

**Signature verifications.** For any `channel_announcement_2` the decoder
returns, the theorems in `Bounds.lean` give:

| Verifier | P-521 verifications | SHRINCS verifications |
|---|---:|---:|
| Phase one | at most 4 | 0 |
| Phase two, before the P-521 cutover | at most 4 | at most 4 |
| Phase two, after the P-521 cutover | at most 2 | at most 4 |

The bound is reached: two hybrid node signatures, two separate P-521
funding signatures and both SHRINCS funding signatures (a `#guard` checks
each row). An `announcement_signatures_2` costs at most 2 and 2, and a
message with one signature field (`channel_update_2` signed on its own,
`node_announcement_2`, `channel_update_batch`) at most 1 and 1. A batched
`channel_update_2` costs no signature verification. The count assumes that
scheme `0x01` is verified before the verifier decides to ignore it, as the
rule's order reads, and that a hybrid's P-521 half is still verified after
the cutover, which the spec does not address. The spec quotes up to 2,792
SHA-256 compressions for one stateless SHRINCS verification, so the phase
two worst case is four of those and four P-521 verifications per
announcement, plus the digests.

## Proposed corrections to the spec

None of these was found by a disagreement in numbers; each is a place where
the spec left a decoding rule open and the model had to choose.

1. State that a signature field under scheme `0x01` whose signature is not
   133 bytes is invalid, for node signatures as the announcement already
   does for `p521_funding_signature`.
2. Bound the signature under scheme `0x02`, and the SHRINCS half of `0x03`,
   from above: 548 to 4,619 bytes stateful or 5,777 stateless, as the
   signature-scheme table states. Today a SHRINCS field of any length,
   including zero, parses.
3. Say what a receiver does when `p521_funding_signature` carries a scheme
   byte other than `0x01`, or a SHRINCS funding field one other than `0x02`.
   The rule "a scheme it cannot verify: ignore" and the field definitions
   read differently.
4. Say that the P-521 contribution in `announcement_signatures_2` is
   invalid unless it is 66 or 133 bytes, and which of the two a channel
   expects.
5. Say whether a phase-two verifier after the cutover still verifies the
   P-521 half of a hybrid.
6. For scheme `0x01` in phase two, let the verifier apply the "ignore" rules
   before verifying, which saves a verification per ignored message.
7. Carried from PR 1371: `disable_flags` is a `byte` with the default
   "empty"; and fields with defaults are SHOULD-omit, so one update has two
   encodings. Neither is this spec's to fix, but a delta that wants one
   encoding per update could make omission a MUST.
