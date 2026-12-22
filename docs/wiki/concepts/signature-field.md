---
title: The signature field
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-gossip.md, docs/adr/002-two-phase-signatures.md, docs/signatures.md]
---

# The signature field

Every signature in the spec is a scheme byte followed by the signature, filling
its TLV record. Three schemes exist.

| `scheme` | Name | `signature` | Phase |
|---|---|---|---|
| `0x01` | P-521 | 133 bytes (assumption A5) | One |
| `0x02` | SHRINCS | 548 to 4,619 bytes stateful, 5,777 stateless | Two for node keys, one for funding keys |
| `0x03` | P-521 then SHRINCS, both required | the two signatures in that order | One (P-521 half), two (both) |

The hybrid is a scheme of its own, so each message has one signature per
signer and a verifier's rule is a function of one byte. The P-521 half comes
first at a fixed length so that a phase-one verifier can find it.

The signed digest is `MsgHash(message_name, field_name, scheme || m)`, with
`m` the signed range as in PR 1371. SHRINCS signs it with the context
`"lightning" || message_name || field_name`. The spec argues three
properties, none proven: the tag names the message and field, so no signature
verifies elsewhere; the scheme byte is inside the digest, so the P-521 half of
a hybrid is not a scheme `0x01` signature; and the SHRINCS context is bound on
both of its paths, so a gossip signature is not a transaction signature. P-521
has no context parameter, so its separation rests on the tagged hash and on
distinct keys.

A SHRINCS signature says which path made it in its first byte, the
indicator. A signature field's size in each scheme, and the whole-message
sizes, are in the spec's Sizes section, computed by
[the size tool](../implementation/size-tool.md). Which scheme a verifier
accepts depends on its phase: see [Phases and cutover](phases-and-cutover.md).
Which state a stateful signature spends: see [SHRINCS state](shrincs-state.md).
