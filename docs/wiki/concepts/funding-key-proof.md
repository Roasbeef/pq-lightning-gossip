---
title: The funding-key proof
type: concept
updated: 2026-12-07
sources: [docs/spec/pq-gossip.md, docs/adr/003-no-identity-leaf.md, docs/adr/001-identity-leaf.md]
---

# The funding-key proof

A channel announcement must show that its two nodes own an unspent output.
PR 1371 does it with one MuSig2 signature under the output key, which the new
output type does not have. The spec's answer (ADR-003, recording the owner's
ruling of 2026-12-07, which superseded ADR-001's identity leaf) is that the
funding tree has three leaves: an ECC leaf with the aggregate of the two P-521
funding keys, a PQC leaf with the two SHRINCS funding keys as a two-of-two,
and a leaf that needs both. The announcement carries each node's funding keys
(67 bytes of P-521 and 48 of SHRINCS), a verifier computes the root with the
channel type's `FundingRoot` and compares it with the output, and then the
funding keys sign.

The funding signatures depend on the phase. In phase one it is one 133-byte
MuSig2 aggregate if MuSig2 on P-521 exists, or one P-521 signature per
funding key if not. In phase two before the cutover the SHRINCS signatures
are added, one per SHRINCS funding key; after it they are the only ones. The
two node signatures stay, since without them anyone could announce an output
under two other nodes' ids. Verification does the cheap checks first: the
output, the node ids, the root, and only then signatures.

Sizes, from [the size script](../implementation/sizes-script.md) as quoted in
the spec: `channel_announcement_2` is 259 bytes in PR 1371, 937 with the
aggregate in phase one and 1,072 with separate signatures.

Costs and exposures the spec records. The announcement reveals both P-521
funding keys, so the ECC leaf's key is public from the day of announcement
(argued, not measured). The proof depends on assumptions
[A4 and A6](base-layer-assumptions.md). A stateful SHRINCS funding signature
spends a leaf the channel design assigns to a commitment number. These are in
[open questions](../open-questions.md). An unannounced channel reveals
nothing and can be announced later without a splice.
