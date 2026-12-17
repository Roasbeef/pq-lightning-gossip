---
title: Node identity
type: concept
updated: 2026-12-09
sources: [docs/spec/pq-gossip.md, docs/adr/002-two-phase-signatures.md, docs/signatures.md]
---

# Node identity

A node id is a 32-byte hash of an identity record, not a public key. The
record is a TLV stream holding the node's P-521 key (type 0, 67 bytes) and
its SHRINCS key (type 2, 48 bytes), so it is 119 bytes (computed by
[the size tool](../implementation/size-tool.md)). The id is
`H_tag("lightning/node_id", identity_record)`. Node ids are ordered as 32-byte
strings. Odd record types are reserved for keys of later schemes, which a
reader that does not know them skips but still hashes.

Both keys are committed from the node's creation, in phase one as in phase
two. The reason, stated in the spec and in ADR-002, is that a node must be
able to move from P-521 signing to SHRINCS signing with the same identity and
no closed channel, and that an attacker who later breaks P-521 must not be
able to attach a SHRINCS key of their own to a node that already has one. The
simpler design, a P-521 node id that certifies a SHRINCS key later, fails the
second condition: after a break, a verifier that first hears of the node sees
two valid certificates and cannot choose, and block heights can be backdated.
This is argued in the spec, not proven.

The cost is that a verifier needs the record to check any signature, so it
travels in `channel_announcement_2`, `node_announcement_2` and invoices, and
phase one already needs SHRINCS key generation, and, since ADR-004, one
SHRINCS funding signature per announced channel, though not signing with the
node key. The
spec argues that is not a new dependency, since every output of the new type
needs a SHRINCS spending path. The record also cannot change: a different
record is a different node id, and the spec lists key rotation as an
[open question](../open-questions.md). SHRINCS is a draft, so a change to it
before it is final would force new node ids.

The identity keys are never funding keys or transaction keys. See
[Signature field](signature-field.md) for how they sign, and
[Phases and cutover](phases-and-cutover.md) for what a verifier trusts.
