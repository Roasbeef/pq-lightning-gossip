---
title: "Source: the SHRINCS specification and its state guide"
type: source
updated: 2026-12-07
sources: [docs/raw/2026-12-07-shrincs-spec.md, docs/spec/pq-gossip.md]
---

# Source: the SHRINCS specification and its state guide

SHRINCS is the hash-based scheme the base layer requires on every output, with a stateful and a stateless component under one 48-byte key. The gossip documents take its sizes, costs, context-string interface and state rules from it. The first note was written from a truncated read, and the full read changed seven statements, tabulated in the Corrections section of `docs/signatures.md`: the stateful size formula, how the two paths are told apart, the cost of uncached stateful signing, where a counter may live, the context interface, the depth-0 tree, and the identity leaf's cost.

Details are on [SHRINCS state](../concepts/shrincs-state.md) and [the signature field](../concepts/signature-field.md). The source is a draft, so scheme `0x02` is pinned to one commit; see the [raw pointer](../../raw/2026-12-07-shrincs-spec.md). Signing times were not measured.
