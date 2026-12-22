---
title: "Source: owner direction"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-07-owner-direction.md, docs/spec/pq-gossip.md]
---

# Source: owner direction

The owner's instructions are known only as the documents restate them: two phases with P-521 first, the removal of the identity leaf, keys learned from gossip, a three-leaf funding tree with leaf n signing commitment number n, and placeholders until ruled otherwise. The [raw file](../../raw/2026-12-07-owner-direction.md) lists where each is written down and notes that the original wording is not kept. The three-leaf tree was replaced by the owner's ruling of 2026-12-11 in pq-lightning-channels, and on 2026-12-21 the owner ruled that its hybrid leaf holds `SHA256(P_agg)` ([ADR-005](../../adr/005-hybrid-leaf-proof.md)); the leaf rule is LF1 of its document 2. Later rulings are listed in the [handoff](../../next.md). See [phases](../concepts/phases-and-cutover.md) and [node identity](../concepts/node-identity.md).
