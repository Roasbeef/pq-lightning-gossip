---
title: SHRINCS state and signing cost
type: concept
updated: 2026-12-21
sources: [docs/signatures.md, docs/spec/pq-gossip.md, docs/raw/2026-12-07-shrincs-spec.md]
---

# SHRINCS state and signing cost

A SHRINCS key commits to a stateful and a stateless component, and a verifier
accepts either, told apart by the signature's indicator byte (255 is
stateless, a smaller value is the height of the stateful leaf). The signer
picks per signature, so a protocol can require a SHRINCS signature and leave
the path to each node.

Figures copied from `docs/signatures.md`, which copies them from the
specification at the cited commit: public key 48 bytes; stateful signature 548
to 4,619 bytes, 789 at depth 16 and 854 at depth 20; stateless signature
5,777 bytes. Stateless signing averages 1,707,229 SHA-256 compressions.
Stateful signing in a balanced tree of depth 16 averages 34,209,599 without
caching, and is cheap only with the tree cached (about 2 MB at depth 16, by
arithmetic in the note). Signing times were not measured on hardware.

The state guide says a counter must not be kept only on a standard
filesystem or in an SQL database and asks for a rollback-resistant medium,
which most routing nodes lack. Hence two rules in the spec: a node that
doubts its counter signs statelessly, and a retransmitted
`announcement_signatures_2` resends the stored signature and does not sign
again, since a new stateful signature would spend a leaf. A reused counter
allows forgery under that key. A node can choose depth 0, a key that signs
only statelessly. The unsettled cases are where a routing node keeps a
counter and which leaves of a funding key are reserved for announcements:
see [open questions](../open-questions.md). Related:
[batching](update-batching.md), [the signature field](signature-field.md).