# ADR-002: Agile signatures, P-521 first, and a node id that commits to both keys

Date: 2026-12-07. Status: proposed, for the owner to rule on.

## Context

The owner's direction is that gossip signs with P-521 only at first and
adds SHRINCS later, to give SHRINCS signing libraries and their state
handling time to mature. That puts three requirements on the first
version:

1. Phase one must not need anything that does not exist yet.
2. A node created in phase one must become a phase-two node with the same
   identity and without closing or splicing its channels.
3. An attacker who later breaks P-521 must not be able to attach a SHRINCS
   key of their own to a node that already has one, including in the eyes
   of a verifier that first hears of the node after the break.

The simplest design, a P-521 node id that certifies a SHRINCS key in
`node_announcement_2` once the node is ready, fails the third requirement.
After a break the attacker can certify a key of their own for any node id,
and a verifier that first hears of the node then sees two certificates
with valid P-521 signatures, each followed by valid SHRINCS signatures
under its own key, and cannot choose. Block heights can be backdated. Only
an anchor that predates the break would settle it.

Every node already generates SHRINCS keys in phase one, because the
base-layer proposal requires a SHRINCS spending path in every output of
the new type, and the channel's funding output has a PQC leaf with two
SHRINCS funding keys. What phase one would defer is SHRINCS signing and
its state, not SHRINCS key generation.

## Decision

**Node id.** A node id is `H_tag("lightning/node_id", identity_record)`,
where the identity record is a TLV stream holding the node's P-521 key and
its SHRINCS key. Both keys are required from the node's creation. Odd
record types are reserved for keys of later schemes. Phase two does not add
a key; it starts signing with one the id already commits to.

**Signature field.** Every signature is a scheme byte followed by the
signature: `0x01` P-521, `0x02` SHRINCS, `0x03` P-521 then SHRINCS, both
required. The signed digest is PR 1371's `MsgHash` over `scheme || m`, and
SHRINCS signs it with the context `"lightning" || message_name ||
field_name`.

**Phases.** Phase-one verifiers check `0x01`, and the P-521 half of `0x03`,
which they can find because its layout is fixed now. Phase-two verifiers
check `0x03` in full, and ignore bare `0x02` until the cutover, so that a
forger needs both halves while P-521 stands. Once they have verified a
SHRINCS-bearing message from a node, they ignore that node's `0x01` updates
and node announcements; its `0x01` channel announcements stay valid, so
that channels announced in phase one survive the upgrade, and the node
re-signs them under `0x03` before the cutover. A later P-521 cutover, not
yet scheduled, ends `0x01` for everyone and admits bare `0x02`. Senders use
`0x01` or `0x03` before the cutover, never `0x02`, and never return to
`0x01` after using `0x03`.

The spec's [node identity](../spec/pq-gossip.md#node-identity) and
[signature schemes](../spec/pq-gossip.md#signature-schemes) sections are the
normative text.

## Consequences

The binding from a node id to its SHRINCS key is a hash and cannot be
forged by breaking P-521, so requirement 3 holds for every verifier, late
or not. Requirement 2 holds because channels commit to the node id, which
does not change. Requirement 1 holds as long as SHRINCS key generation
counts as existing, which the funding output already assumes.

A verifier still trusts nothing from a node that signs only with P-521
once P-521 is broken, and a phase-two verifier that has not yet seen a
node's SHRINCS signature can be fed forged P-521 messages until it does.
Until the cutover, an attacker who can forge P-521 can also announce fake
channels for an upgraded node, at the cost of an output on chain for each.
The cutover is what closes those cases.

The node id is a hash, so verifiers need the identity record, 119 bytes
(computed), wherever they check a signature. It travels in
`channel_announcement_2`, `node_announcement_2` and invoices. Every place
that names a node by its 33-byte key today names it by its 32-byte id.

SHRINCS is a draft. If it changes before it is final, keys made under the
draft belong to an obsolete scheme, and nodes whose ids commit to one need
new ids. Scheme `0x02` is pinned to the cited commit for that reason.

A node chooses its SHRINCS key's stateful tree in phase one, because the
tree's root is part of the key. A node that does not intend to keep state
can choose depth 0.

## Considered and not done

**A P-521 node id that certifies a SHRINCS key later.** Fails requirement
3, as above.

**The same, anchored on chain.** Put a commitment to the SHRINCS key in
each channel's identity leaf, and let the earliest confirmed one win. It
works only for nodes with a channel confirmed before the break, and it
makes every verifier look up history that gossip prunes.

**SHRINCS signing from the first version.** Contradicts the owner's
direction, and would make every node depend from the first day on keeping
SHRINCS state on hardware the SHRINCS state guide considers unsuitable, or
on stateless signatures for every message.

**A separate signature TLV per scheme.** Lets a message carry any subset of
signatures, but then the verifier's rule depends on which subset is
present, and stripping a field is a downgrade that the signed digest has to
prevent by other means. One field with a scheme byte inside the digest is
simpler.

**Pre-rotation to a hash of a secret,** so that phase one needs no SHRINCS
key at all: the id commits to a hash of a secret revealed with the SHRINCS
key in phase two. Once revealed, the secret can be attached to any key by
whoever sees it first, so it needs a one-time signature to bind the key,
which is new cryptography.

**Hybrid required for every message after the cutover too.** Safer against
a SHRINCS state bug, but it keeps a P-521 implementation in every verifier
for good, and after the cutover P-521 is presumed broken. The spec requires
hybrid before the cutover, by ignoring bare `0x02`, and leaves it optional
after.

**Dropping a node's `0x01` channel announcements when it upgrades.** Would
remove every channel announced in phase one from the graph the moment its
owner moved to SHRINCS, which breaks requirement 2.

## Addendum, 2026-12-07: the identity leaf is gone

[ADR-003](003-no-identity-leaf.md) removes the identity leaf. One passage
above refers to it: the "same, anchored on chain" alternative under
"Considered and not done" would have put the SHRINCS key commitment in that
leaf, and has no leaf to go in now. Its reasons for rejection are
unchanged. The decision and requirement 2 do not depend on the leaf: a
phase-one channel stays valid in phase two because its announcement names
the nodes by identity record and the node signatures bind them.
