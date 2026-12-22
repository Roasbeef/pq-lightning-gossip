---
title: Security properties
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-gossip.md, docs/signatures.md, docs/adr/002-two-phase-signatures.md, docs/adr/003-no-identity-leaf.md, docs/adr/004-pqc-leaf-proof.md]
---

# Security properties

Nothing about the design's security is proven, and only the wire encodings
are implemented. The only machine-checked work is the Lean model of the
message encodings in [formal/lean](../../formal/lean/README.md), which
covers encodings and not signatures. The spec has had two internal reviews
(`docs/log.md`, 2026-12-07 and 2026-12-17) and no outside one. Everything
below is argued in prose in the cited documents.

| Property | Argument | Where |
|---|---|---|
| The node id binding to a SHRINCS key cannot be forged by breaking P-521 | It is a hash; changing it needs a second record with the same SHA-256 | [Node identity](node-identity.md) |
| A hybrid cannot be stripped to P-521 alone | The scheme byte is inside the signed digest | [Signature field](signature-field.md) |
| Phase-one gossip has no post-quantum authentication of nodes | Every node signature is P-521; only the funding signatures are SHRINCS | [Phases and cutover](phases-and-cutover.md) |
| A P-521 forger cannot spend funds through gossip | Gossip authorizes no transaction and identity keys are never funding keys | `docs/signatures.md` |
| An announcement publishes no P-521 funding key, so an announced channel's ECC leaf key stays behind a hash until a spend (ADR-004, accepted) | Only the PQC leaf is revealed; the ECC and combined leaves are given as hashes. Rests on the preimage resistance of the leaf hashes. Holds only under A4's three-leaf tree, which pq-lightning-channels has replaced | [Funding-key proof](funding-key-proof.md) |
| A stateful counter reuse allows forgery under that key | The SHRINCS rule | [SHRINCS state](shrincs-state.md) |
| Verification cost is a denial-of-service surface | Up to 2,792 compressions for a stateless check; receivers check cheap things first | spec, Security considerations |

What an attacker with a P-521 break can do in phase one, per
`docs/signatures.md`: forge `channel_update_2`, replace KEM keys in
`node_announcement_2`, and announce channels in a node's name using outputs
they fund. The funding output's ECC leaf is itself exposed to the same
attacker by the base layer's own trade. Exposures that rest on assumptions
(A5, A6) change with them: see [base-layer assumptions](base-layer-assumptions.md).
