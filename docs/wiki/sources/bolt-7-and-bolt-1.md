---
title: "Source: BOLT 7 and BOLT 1"
type: source
updated: 2026-12-07
sources: [docs/raw/2026-12-07-bolt-7-and-bolt-1.md, docs/spec/pq-gossip.md]
---

# Source: BOLT 7 and BOLT 1

BOLT 7 supplies today's gossip messages and the pruning rule; BOLT 1 supplies the 65,535-byte message limit that the size script checks against. The spec's largest message, a hybrid `channel_announcement_2` with stateless SHRINCS signatures, is 24,059 bytes by the spec's table, under that limit. The raw file records the master revision and that the extent of the read is unclear. See [the size script](../implementation/sizes-script.md).
