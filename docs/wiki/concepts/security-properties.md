---
title: Security properties
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-gossip.md, docs/signatures.md, docs/adr/002-two-phase-signatures.md, docs/adr/003-no-identity-leaf.md, docs/adr/004-pqc-leaf-proof.md, docs/adr/005-hybrid-leaf-proof.md]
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
| An announcement publishes no P-521 funding key, so `P_agg` stays behind hashes until a spend (ADR-004, ADR-005) | The revealed hybrid leaf holds `SHA256(P_agg)`, and the ECC leaf is given as a hash. Rests on the preimage resistance of SHA-256 over a high-entropy key. Fails if an earlier spend, through either leaf, revealed the same `P_agg` | [Funding-key proof](funding-key-proof.md) |
| Both announcing SHRINCS keys must approve every spend through `funding_hybrid` | The root commits to a hybrid leaf under those keys, and both keys sign the announcement | [Funding-key proof](funding-key-proof.md) |
| A stateful counter reuse allows forgery under that key | The SHRINCS rule | [SHRINCS state](shrincs-state.md) |
| Verification cost is a denial-of-service surface | Up to 2,792 compressions for a stateless check; receivers check cheap things first | spec, Security considerations |

## What the funding proof does not show

The announcing SHRINCS keys cannot spend alone, since `P_agg` must also sign
in `funding_hybrid`, and a verifier cannot check that the announcers can sign for it.
`funding_ecc` needs no SHRINCS key, so until ECC leaves are disabled whoever
can sign for `P_agg` can move the output without the announcers. A verifier also
cannot check that the hidden `ecc_leaf_hash` is `<P_agg> OP_CHECKSIG` or uses
the same `P_agg`. Once ECC leaves are disabled, no spend is possible without
both announcing keys only if the hidden sibling is an ECC-version leaf. That
is not visible, so it stays a limit of the proof.

## What a P-521 break gives in phase one

What an attacker with a P-521 break can do in phase one, per
`docs/signatures.md`: forge `channel_update_2`, replace KEM keys in
`node_announcement_2`, and announce channels in a node's name using outputs
they fund. The funding output's ECC leaf is itself exposed to the same
attacker by the base layer's own trade. Exposures that rest on assumptions
(A5, A6) change with them: see [base-layer assumptions](base-layer-assumptions.md).
