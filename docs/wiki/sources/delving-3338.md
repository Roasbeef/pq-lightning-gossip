---
title: "Source: Delving Bitcoin 3338"
type: source
updated: 2026-12-07
sources: [docs/raw/2026-12-07-delving-3338.md, docs/spec/pq-gossip.md]
---

# Source: Delving Bitcoin 3338

The thread proposes the base layer this repository targets: outputs that commit to the root of a tree of scripts, with P-521 and SHRINCS signatures and no secp256k1. It has no BIP text, which is why [the base-layer assumptions](../concepts/base-layer-assumptions.md) exist. It also states that every output of the new type needs a SHRINCS spending path, which the spec uses to argue that committing a SHRINCS key at node creation adds no new dependency, and it notes that a 521-bit group order makes MuSig2 nonce derivation awkward without giving an answer. Posts 1 to 12 were read; see the [raw pointer](../../raw/2026-12-07-delving-3338.md).
