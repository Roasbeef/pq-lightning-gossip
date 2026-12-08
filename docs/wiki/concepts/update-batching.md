---
title: channel_update_2 batching
type: concept
updated: 2026-12-07
sources: [docs/spec/pq-gossip.md, docs/signatures.md]
---

# `channel_update_2` batching

An optional extension: a node signs all its current `channel_update_2`
messages with one signature over a Merkle root, in a `channel_update_batch`
(type 273, a placeholder), and each update carries a `batch_proof`, an index
and a path, in place of its own signature. Leaves are
`H_tag("lightning/update_leaf", m_i)`, parents `H_tag("lightning/update_branch",
left || right)`, children are not sorted because the index is part of the
proof, and unused positions hold 32 zero bytes. Only announced channels may be
included, since the count would reveal unannounced ones.

The reason is size and state. From the spec's tables, at 100 channels a
batched update costs 264 bytes under P-521 against 170 with its own signature,
and 321 under stateless SHRINCS against 5,816; under stateful SHRINCS it is 271
against 828 (computed). It also makes stateless signing affordable, which
matters because the [SHRINCS state guide](shrincs-state.md) rules out a
filesystem or SQL database alone as counter storage, and it turns a refresh of
every channel into one signature.

Recommendation in the spec: verifiers implement it from phase one, since it is
only hashing, and senders use it from phase two. Phase-one senders should not
batch. Whether it becomes mandatory for verifiers and how gossip queries name a
batch are open: see [open questions](../open-questions.md). Sizes come from
[the size script](../implementation/sizes-script.md).
