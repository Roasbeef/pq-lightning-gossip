---
title: "Source: BOLTs PR 1371, gossip version 2"
type: source
updated: 2026-12-07
sources: [docs/raw/2026-12-07-bolts-pr-1371.md, docs/spec/pq-gossip.md]
---

# Source: BOLTs PR 1371, gossip version 2

BOLTs PR 1371 defines gossip version 2: four `_2` messages that are pure TLV, signed with BIP 340 over a signed range, with block heights in place of timestamps, and a channel proof made of one MuSig2 signature under the aggregate of the two node keys and the taproot output key (3-of-3), or under the two node keys and two funding keys whose aggregate it checks against the output key (4-of-4), anchored to `merkle_root_hash`. The pointer in [the raw file](../../raw/2026-12-07-bolts-pr-1371.md) records the head that was read and that the whole diff was read.

The spec is a delta on this pull request: it keeps the messages, the field layout, the block-height rule and the signed range, and replaces the node id, the signature field and the proof. See [the funding-key proof](../concepts/funding-key-proof.md) for the proof and its comparison table, and [signature field](../concepts/signature-field.md). `AGENTS.md` requires the delta to be re-read when the pull request changes. The pull request was open when read, so its text may have moved; no document records that its discussion was read. The spec also still keeps PR 1371's message types, which is [an open question](../open-questions.md).
