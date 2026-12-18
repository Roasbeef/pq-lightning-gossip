# ADR-003: No identity leaf; the funding keys prove control of the output

Date: 2026-12-07. Status: proposed, for the owner to rule on. Supersedes
[ADR-001](001-identity-leaf.md). Depends on the base-layer assumptions A1 to
A6 of the spec.

## Context

ADR-001 proposed a salted, unspendable identity leaf in every funding
output, so that a channel announcement could prove ownership of the output
with two node signatures and no funding-key signature. The owner ruled on
2026-12-07 that the leaf is not needed. The funding tree has exactly three
leaves: a P-521 leaf with MuSig2, a SHRINCS two-of-two, and a combined leaf
that needs both. The announcement reveals the leaves, a verifier recomputes
the root and compares it with the output on chain, and the funding keys sign
the announcement, as gossip does today and as
[BOLTs PR 1371](https://github.com/lightning/bolts/pull/1371) does with
`merkle_root_hash`.

The leaf saved two signatures per channel in phase two. It cost 32 bytes in
the witness of every spend through the PQC leaf, a salt, and a rule on every
funding output of the channel type, announced or not. That is a cost on
every channel to save bytes on the announced ones.

## Decision

`channel_announcement_2` carries both nodes' funding keys, a P-521 key and a
SHRINCS key each. A verifier computes the three leaves and the root from
them, with the channel type's own function (assumption A4), and compares the
root with the output. It then checks the funding signatures: in phase one a
P-521 signature, as one MuSig2 aggregate under the key of the ECC leaf or as
one signature per P-521 funding key; in phase two before the cutover those
and one SHRINCS signature per SHRINCS funding key; after the cutover the
SHRINCS signatures only. The two node signatures stay, so that an output
cannot be announced under node ids that did not agree.

No salt, no Merkle path and no change to the funding output are needed. The
spec's [funding-key proof](../spec/pq-gossip.md#the-funding-key-proof) is
the normative text.

## Consequences

A spend through the PQC leaf no longer carries the extra 32-byte hash that
the identity leaf cost, and the channel type needs no rule about the leaf.
An unannounced channel is the same on chain as an announced one and can be
announced later without a splice, since both peers already hold each other's
funding keys.

A phase-one announcement is 937 bytes with the aggregate and 1,072 with
separate signatures, against 667 under ADR-001 and 259 for PR 1371
(computed, `scripts/sizes.py`). A phase-two announcement is
larger too, since two more SHRINCS signatures return. The spec's size
tables have the figures for each phase.

The announcement now reveals all three leaves, so both P-521 funding keys
are public from the day of announcement, where a force close through the
ECC leaf would show only their aggregate. For an announced channel that
exposes the ECC leaf's key to a P-521 break from that day. This is argued,
not measured, and is listed as an open question.

Three points are left open and written into the spec's open questions
without a mechanism: MuSig2 on P-521 is not specified, so the announcement
may have to carry separate signatures; a stateful SHRINCS funding key that
signs the announcement spends a leaf that the channel design assigns to a
commitment number; and what the announcement reveals.

The requirement ADR-001 put on pq-lightning-channels, to carry an
`identity_salt` and the identity records in every funding output, is
withdrawn. The funding keys were already part of the channel.

## Considered and not done

**The identity leaf, ADR-001.** Superseded for the reasons above.

**PR 1371's 4-of-4 aggregate, with the node keys inside it.** One
signature, but the node ids are hashes of records, and SHRINCS has no
aggregation, so phase two would need separate signatures anyway. Keeping
the node signatures as signature fields makes one rule for every scheme.

**Funding signatures only, with no node signatures.** Anyone could build an
output with their own funding keys and announce it under two other nodes'
ids.

## Addendum, 2026-12-17

[ADR-004](004-pqc-leaf-proof.md), accepted on 2026-12-18, replaces this record's rule on
what the announcement reveals and which funding keys sign. Under it the
announcement carries the two SHRINCS funding keys and the hashes of the
other two leaves, never a P-521 funding key, and only the SHRINCS funding
keys sign. The ruling that there is no identity leaf, and that funding keys
prove control of the output, stands. The spec follows ADR-004. If the owner
rejects ADR-004, the spec returns to this record's rule.
