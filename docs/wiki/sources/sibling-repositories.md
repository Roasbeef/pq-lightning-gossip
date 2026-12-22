---
title: "Source: pq-sphinx, pq-lightning-channels and pq-bolt-noise"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-07-sibling-repositories.md, docs/spec/pq-gossip.md]
---

# Source: pq-sphinx, pq-lightning-channels and pq-bolt-noise

Three sibling repositories feed this one. From pq-sphinx comes the ML-KEM-768 public key size in the size tool. From pq-lightning-channels come the funding output, the PQC leaf's script and the tree's shape, which the [funding-key proof](../concepts/funding-key-proof.md) needs, and the reserved announcement leaves it asks for; the design that was read predates that repository's rewrite, of which only the funding tree (document 3, section 3) was read, on 2026-12-18. From pq-bolt-noise come the ML-KEM-768+P521packed key size and the node identity and key discussion, whose requirement on this repository was withdrawn by an owner ruling. The suite identifiers that `kem_keys` uses must cover both siblings' suites and are not assigned. See the [raw pointer](../../raw/2026-12-07-sibling-repositories.md) and [KEM keys](../concepts/kem-keys.md).
