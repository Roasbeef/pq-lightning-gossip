---
title: Gossip key delegation
type: concept
updated: 2026-12-17
sources: [docs/delegation.md, docs/adr/004-pqc-leaf-proof.md, docs/spec/pq-gossip.md]
---

# Gossip key delegation

An analysis, not a proposal: [docs/delegation.md](../../delegation.md). Today
the identity SHRINCS key would sign every gossip message after the cutover,
and its stateful counter must never roll back for the node's life (Q15), or
the node id is compromised with no rotation (Q14).

The analysis separates those. Once an epoch (2,016 blocks, illustrative) the
identity key signs a certificate naming a short-lived gossip key and the
node's KEM keys, and the gossip key signs the epoch's messages. Each level
takes its leaf from the message: the certificate's from the epoch number,
and a gossip message's from its block height, with one batch and one node
announcement allowed per block. A node still keeps a little state (its
creation epoch, a reissue count, a margin against reorganizations), and the
scheme is safe across a restore only if SHRINCS lets re-signing reproduce
the same bytes, which was not checked. Channel-announcement node signatures
and invoices still need the identity key. Signatures by depth are from the spec's
depth table: a depth-12 gossip key covers an epoch at 725 bytes a signature
against 789 for a depth-16 node key, and a depth-8 identity key signs a
certificate at 660 bytes.

What it would change: KEM keys rotate per epoch and are bound to the node id
by the certificate, which bounds what a leaked onion key exposes; an
unannounced node can send its certificate in the handshake (Q13); and the
phase moves from each message to the certificate, which can name a P-521
gossip key under a SHRINCS root in phase one. Open points: where the
certificate travels, how a verifier treats two messages from one leaf, and
whether SHRINCS allows a deterministic randomizer, which was not checked. The
same note records what a zero-knowledge proof of output ownership would add
and what vetting one would require. Tracked as Q21 in
[open questions](../open-questions.md). Related:
[SHRINCS state](shrincs-state.md), [batching](update-batching.md),
[KEM keys](kem-keys.md), [funding-key proof](funding-key-proof.md).
