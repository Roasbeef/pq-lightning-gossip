---
title: KEM keys in gossip
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-gossip.md, docs/signatures.md, docs/next.md]
---

# KEM keys in gossip

`node_announcement_2` carries a `kem_keys` TLV: a list of entries, each a
`u16` suite, a usage byte and a public key of the suite's length. Usage bit
0 marks the node's onion key (pq-sphinx) and bit 1 its transport static key
(pq-bolt-noise). The two are separate key pairs (the owner's ruling of
2026-12-21, pq-bolt-noise ADR-004), so a node sends at least two entries and
a receiver rejects any entry that sets both bits; the Lean model's `kemOk`
checks this. Entries are in strictly ascending order of suite then usage, a
key pair is not reused across suites, and a receiver ignores entries for
suites it does not know. No suite identifier is assigned yet. The numbering
has to cover the transport's suites too, since its mandatory
`ML-KEM-768+P521packed` is in the Noise draft's format and is not a
pq-sphinx suite.

A node learns a peer's keys from gossip, in the P-521 phase as well, and
today's `node_announcement` can carry the keys in a TLV (the owner's ruling of
2026-12-07). A KEM key is not in the identity record, so it can be replaced by
a new `node_announcement_2`. Its authenticity is the announcement signature's.

The phase-one argument is that recorded traffic is safe, since breaking the
signature later does not help decrypt traffic sent to the real key. An
attacker who can forge P-521 at the time can publish their own key under a
node's id. The case with no answer is a node never announced and reached by
URI. See [open questions](../open-questions.md) and
[Security properties](security-properties.md). The ML-KEM-768 key
size in the size tool is copied from pq-sphinx's `make sizes`, and the
ML-KEM-768+P521packed one from pq-bolt-noise's suite table.
