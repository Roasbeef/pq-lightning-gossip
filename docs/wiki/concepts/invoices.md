---
title: Invoices
type: concept
updated: 2026-12-07
sources: [docs/signatures.md, docs/spec/pq-gossip.md]
---

# Invoices

Invoices are not specified; the spec lists what they need. For BOLT 11,
public key recovery from the signature is gone under any hash-based scheme, so
the invoice must carry the 119-byte identity record. A P-521 signature or a
stateful SHRINCS one fits a QR code. A stateless SHRINCS signature does not:
5,777 bytes is 9,244 bech32 characters (arithmetic) against a largest QR code
of 4,296 alphanumeric characters, so BOLT 11 in phase two works only for nodes
that can keep state for invoice signatures, or while P-521 is accepted.

BOLT 12 is the better fit. An offer is not signed and names its issuer by the
32-byte node id. The invoice is fetched over onion messages, carries the
identity record, and is signed over its Merkle root with a SHRINCS context
starting with "lightning"; a stateless signature is acceptable there. Blinded
paths need KEM material per hop, which is the open item in pq-sphinx's handoff
and not a signature problem. The phase rules and the rule against going back
to P-521 apply as in gossip. See [node identity](node-identity.md) and
[the signature field](signature-field.md).
