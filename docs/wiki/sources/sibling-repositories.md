---
title: "Source: pq-sphinx, pq-lightning-channels and pq-bolt-noise"
type: source
updated: 2026-12-07
sources: [docs/raw/2026-12-07-sibling-repositories.md, docs/spec/pq-gossip.md]
---

# Source: pq-sphinx, pq-lightning-channels and pq-bolt-noise

Three sibling repositories feed this one. From pq-sphinx come the KEM public key sizes in the size script and the suite identifiers that `kem_keys` uses, which are not yet assigned. From pq-lightning-channels come the funding output and the `FundingRoot` function, which the [funding-key proof](../concepts/funding-key-proof.md) needs; the text that was read predates that repository's rewrite, and the rewrite was not read. From pq-bolt-noise comes the node identity and key discussion, whose requirement on this repository was withdrawn by an owner ruling. See the [raw pointer](../../raw/2026-12-07-sibling-repositories.md) and [KEM keys](../concepts/kem-keys.md).
