---
title: The funding-key proof
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-gossip.md, docs/adr/005-hybrid-leaf-proof.md, docs/adr/004-pqc-leaf-proof.md, docs/adr/003-no-identity-leaf.md, docs/adr/001-identity-leaf.md]
---

# The funding-key proof

A channel announcement must tie its two nodes to an unspent output. PR 1371
does it with one MuSig2 signature under the output key, which the new output
type does not have. The funding tree has two leaves
([A4](base-layer-assumptions.md)). `funding_ecc` needs a signature under
`P_agg`, the aggregate of the two P-521 funding keys. `funding_hybrid` needs
one under `P_agg` and one under each SHRINCS funding key, and its script
holds `P_agg` only as `SHA256(P_agg)`.

The spec follows [ADR-004](../../adr/004-pqc-leaf-proof.md) as amended by
[ADR-005](../../adr/005-hybrid-leaf-proof.md). The announcement reveals
`funding_hybrid`: each node's SHRINCS funding key (48 bytes) and a 32-byte
`agg_key_hash`, which is `SHA256(P_agg)`. It gives `funding_ecc` as a 32-byte
`ecc_leaf_hash`. A verifier rebuilds `funding_hybrid`, sorting the two
SHRINCS keys as byte strings because the announcement has them in node id
order, computes the root from the two leaf hashes, compares it with the
output's, and then checks one SHRINCS signature per funding key. There is no
P-521 funding signature and no MuSig2 session, in any phase. The two node
signatures stay, since without them anyone could announce an output under two
other nodes' ids. Verification does the cheap checks first: the output, the
node ids, the root, and only then signatures.

## What it shows

Both announcing SHRINCS keys must approve every spend through
`funding_hybrid`. That is all, and it is argued, not proven. The announcers
cannot spend with those keys alone, since `P_agg` must also sign, and a
verifier cannot check that they can sign for it. `funding_ecc` needs no SHRINCS key,
so until ECC leaves are disabled whoever can sign for `P_agg` can move the output
without them. Nor can a verifier check that `ecc_leaf_hash` hides
`<P_agg> OP_CHECKSIG`, or the same `P_agg`. Once ECC leaves are disabled,
every spend needs both announcing keys only if the hidden sibling is an
ECC-version leaf, which a verifier cannot see.

## Leaves and sizes

A stateful funding signature spends a leaf, and leaf n of the funding key
signs commitment number n. The spec requires a leaf the channel type reserves
for announcements, one per announcement of the key, and the stateless path
when none is left. pq-lightning-channels has not reserved any yet.

Sizes, from [the size tool](../implementation/size-tool.md) as quoted in
the spec: `channel_announcement_2` is 259 bytes in PR 1371 and 1,873
in phase one, with funding signatures from a leaf at depth 2 (an
illustrative choice), and 12,299 with stateless funding signatures.

## What it reveals

The announcement reveals the two SHRINCS funding keys, the two hashes and the
tie of the keys to two node ids. No P-521 funding key is published, so `P_agg` stays
hidden until a spend, as an unannounced channel's does. This is argued, not
proven, and rests on the preimage resistance of SHA-256 over a high-entropy
key. It is best effort: either channel peer knows `P_agg` and can publish it.
Any spend reveals `P_agg`: through `funding_ecc` in the script, through
`funding_hybrid` in the witness. A splice is always such a spend, so
every splice needs fresh P-521 funding keys, or the new output hides a key
that is already on chain. An unannounced channel
reveals nothing and can be announced later without a splice. The open points
are in [open questions](../open-questions.md) (Q8, Q10).
