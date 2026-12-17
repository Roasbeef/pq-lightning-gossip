---
title: Phases and the P-521 cutover
type: concept
updated: 2026-12-07
sources: [docs/spec/pq-gossip.md, docs/signatures.md, docs/adr/002-two-phase-signatures.md]
---

# Phases and the P-521 cutover

The owner's direction is that gossip signs with P-521 only at first and adds
SHRINCS later, for node signatures. A node in phase one implements the spec
with scheme `0x01` for node signatures, verifies the SHRINCS funding
signatures of channel announcements (scheme `0x02` in every phase, ADR-004),
and signals `option_gossip_pq` (feature bits 80 and 81, placeholders). A node in
phase two also signs and verifies node signatures with SHRINCS and signals `option_gossip_pq_sigs` (82 and
83, placeholders). The P-521 cutover is a later rule after which phase-two
verifiers stop accepting scheme `0x01` from anyone. Its timing is not decided.

The rules for verifiers, in short. A phase-one verifier checks `0x01` and the
P-521 half of `0x03`. A phase-two verifier checks `0x03` in full. Until the
cutover it ignores bare `0x02`, so a forger needs both halves of a hybrid.
Once it has fully verified a SHRINCS-bearing message from a node id, that
node id is upgraded for it, and it ignores that node's refreshable `0x01`
messages (`channel_update_2`, `node_announcement_2`, `channel_update_batch`).
Channel announcements are not refreshable: phase-one announcements stay valid
until the cutover so that channels survive the upgrade, and a node re-signs
them under `0x03` before then. Ignored messages draw no warning. A signer never
signs a refreshable message with `0x01` after publishing `0x02` or `0x03`.

What phase one keeps and gives up, from `docs/signatures.md`: confidentiality
is post-quantum from the start, since the onion and transport use KEMs whose
keys were genuine when traffic was sent, and the node id binds the SHRINCS key
from the first day. Gossip authentication is not post-quantum, so an attacker
who can forge P-521 can forge routing messages and replace KEM keys, but a
gossip message authorizes no transaction. See
[Security properties](security-properties.md).

The spec tabulates what a verifier can trust after a break of P-521, by
whether the node has signed with SHRINCS and whether the verifier has seen it.
All of this is argued, not proven.
