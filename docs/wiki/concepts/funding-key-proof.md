---
title: The funding-key proof
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-gossip.md, docs/adr/004-pqc-leaf-proof.md, docs/adr/003-no-identity-leaf.md, docs/adr/001-identity-leaf.md]
---

# The funding-key proof

A channel announcement must show that its two nodes own an unspent output.
PR 1371 does it with one MuSig2 signature under the output key, which the new
output type does not have. The funding tree has three leaves: an ECC leaf
with the aggregate of the two P-521 funding keys, one level below the root;
and under the root's other child a PQC leaf with the two SHRINCS funding keys
as a two-of-two, and a leaf that needs both. Either the ECC leaf or the PQC
leaf can spend the whole output.

This tree is out of date: pq-lightning-channels replaced it with two leaves
on 2026-12-11, and the only PQC leaf now contains `P_agg`. The proof below
has to change; see [the handoff](../../next.md).

The spec follows [ADR-004](../../adr/004-pqc-leaf-proof.md). The
announcement reveals only the PQC leaf: each node's SHRINCS funding key (48
bytes) and a 64-byte `pqc_leaf_path` holding the hashes of the combined leaf
and the ECC leaf. A verifier rebuilds the PQC leaf, hashes up the path,
compares the result with the output's root, and then checks one SHRINCS
signature per funding key. There is no P-521 funding signature and no MuSig2
session, in any phase. The two node signatures stay, since without them
anyone could announce an output under two other nodes' ids. Verification
does the cheap checks first: the output, the node ids, the root, and only
then signatures.

A stateful funding signature spends a leaf, and leaf n of the funding key
signs commitment number n. The spec requires a leaf the channel type reserves
for announcements, one per announcement of the key, and the stateless path
when none is left. pq-lightning-channels has not reserved any yet.

Sizes, from [the size tool](../implementation/size-tool.md) as quoted in
the spec: `channel_announcement_2` is 259 bytes in PR 1371 and 1,871
in phase one, with funding signatures from a leaf at depth 2 (an
illustrative choice), and 12,297 with stateless funding signatures. 

What the announcement reveals: the two SHRINCS funding keys, the two leaf
hashes and the tie of the keys to two node ids, which is what a spend
through the PQC leaf would reveal. No P-521 key is published, so an
announced channel's ECC leaf stays behind a hash until it is spent, as an
unannounced channel's does. This is argued, not proven, and rests on the
preimage resistance of the leaf hashes ([A2](base-layer-assumptions.md)). A
verifier no longer learns that the output is the channel type, only that the
two SHRINCS keys can spend it. An unannounced channel reveals nothing and can
be announced later without a splice. The open points are in
[open questions](../open-questions.md) (Q9, Q10).
