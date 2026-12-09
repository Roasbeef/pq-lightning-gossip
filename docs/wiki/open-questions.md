---
title: Open questions
type: questions
updated: 2026-12-09
sources: [docs/next.md, docs/spec/pq-gossip.md, docs/signatures.md, docs/adr/002-two-phase-signatures.md, docs/adr/003-no-identity-leaf.md, docs/formal/lean/README.md]
---

# Open questions

Every question the repository's documents leave open, with what it blocks and
where it is discussed. Each entry stands alone so it can be filed as an issue.
Entries Q1 and Q2 need an owner ruling; the rest are marked by who must
settle them. The wording of the spec's own table is in
[Open questions](../spec/pq-gossip.md#open-questions). Placeholders
(TLV types, message types, feature bits, scheme and suite identifiers) are
open by rule, until the owner says otherwise.

## Owner rulings

**Q1. Accept or reject ADR-002.** ADR-002 proposes that every signature carries
a scheme byte, that gossip signs with P-521 first and SHRINCS later through a
hybrid scheme `0x03`, and that a node id is a hash of an identity record
holding both keys. Status: proposed. Blocks: the whole of the spec's node
identity, signature and phase rules, and test vectors. Exit: the ADR says
accepted or rejected with a dated note. Discussed in
[ADR-002](../adr/002-two-phase-signatures.md), [handoff](../next.md), step 1.
Tracked in [#6](https://github.com/Roasbeef/pq-lightning-gossip/issues/6).

**Q2. Accept or reject ADR-003.** ADR-003 records the owner's ruling that the
funding tree has three leaves and no identity leaf, and proposes that the
announcement reveals the funding keys, a verifier recomputes the root, and the
funding keys and both nodes sign. Status: proposed. Blocks: the funding-key
proof and every `channel_announcement_2` size. Discussed in
[ADR-003](../adr/003-no-identity-leaf.md), [handoff](../next.md), step 1.

**Q3. When the P-521 cutover happens, and by what signal.** After the cutover
phase-two verifiers reject scheme `0x01` from everyone. Until then a verifier
that has not seen a node's SHRINCS signature can be fed forged P-521 messages
for it, and a node that never moves stays exposed. Blocks: the end state of
phase two and any statement that gossip is post-quantum authenticated.
Discussed in the spec's phase rules and [phases](concepts/phases-and-cutover.md).
Tracked in [#7](https://github.com/Roasbeef/pq-lightning-gossip/issues/7).

## Cryptography the spec assumes

**Q4. The P-521 signature algorithm and encoding.** Schnorr or ECDSA, a
132-byte or 133-byte signature, and a nonce derivation for a 521-bit group
order, which the Delving thread raises and does not answer. The spec assumes
133 bytes (A5). Blocks: phase-one test vectors, and every size by one byte per
P-521 signature. Discussed in the spec's assumptions and open questions.
Tracked in [#8](https://github.com/Roasbeef/pq-lightning-gossip/issues/8).

**Q5. MuSig2 on P-521 (A6).** `KeyAgg`, nonce derivation, and the sizes of
nonces and partial signatures. Without it the announcement carries one
P-521 signature per funding key: 271 bytes of funding proof instead of 136,
and a 1,072-byte `channel_announcement_2` against 937 (computed). The
separate path still needs `KeyAgg` to check that the two keys form the ECC
leaf's key. Blocks: the aggregate path and every size that assumes it.
Discussed in the spec, [funding-key proof](concepts/funding-key-proof.md).
Tracked in [#1](https://github.com/Roasbeef/pq-lightning-gossip/issues/1).

**Q6. How two peers agree on aggregate or separate funding signatures.** PR
1371 has no separate path, and the nonce TLVs apply only to the aggregate.
Blocks: negotiation between peers, and `announcement_signatures_2` behaviour.
Discussed in the spec's `announcement_signatures_2` section.
Tracked in [#1](https://github.com/Roasbeef/pq-lightning-gossip/issues/1).

**Q7. Whether SHRINCS changes before it is final.** The node id commits to a
SHRINCS key from phase one, so a change to the scheme would force new node ids
and a splice of every channel. Scheme `0x02` is pinned to commit `f6ec72b`.
Blocks: phase two and the identity record. Discussed in the spec and
[ADR-002](../adr/002-two-phase-signatures.md).
Tracked in [#9](https://github.com/Roasbeef/pq-lightning-gossip/issues/9).

## Base layer and the channel type

**Q8. The base layer's leaf and branch hashing, leaf versions and witness
version (A1 to A3), and the channel type's `FundingRoot` (A4).** No BIP text
exists, and BIP 340, 341 and 360 were recalled, not re-read. Blocks: the exact
bytes of the leaves, test vectors for the node id and the root computation, and
the verifier's root check. Owner of A4: pq-lightning-channels. Discussed in
[base-layer assumptions](concepts/base-layer-assumptions.md) and the handoff,
step 4.
Tracked in [#10](https://github.com/Roasbeef/pq-lightning-gossip/issues/10).

**Q9. Send pq-lightning-channels the `FundingRoot` requirement.** It must
define the three leaves, their scripts and the tree's shape, computable from
the two P-521 funding keys and the two SHRINCS funding keys. Its rewritten
design was not read; the three-leaf tree and the rule that leaf n of the
funding key signs commitment number n come from the owner's instruction. Blocks:
the root check. Discussed in the handoff, step 3.
Tracked in [#5](https://github.com/Roasbeef/pq-lightning-gossip/issues/5).

**Q10. How a stateful SHRINCS funding key signs an announcement.** The channel
design has leaf n sign commitment number n with no separate counter, so the
announcement has no commitment number to sign under. Two options are visible,
neither chosen: sign with the stateless path once, which with hybrid node
signatures makes `channel_announcement_2` 14,083 bytes against 4,107 with
stateful ones; or sign with P-521 funding signatures only (2,519 bytes), which
leaves no way to announce after the cutover. A third, reserving leaves for
non-commitment signatures, belongs to pq-lightning-channels. Blocks: SHRINCS
funding signatures in phase two, and announcements after the cutover. Discussed
in the spec, [SHRINCS state](concepts/shrincs-state.md).
Tracked in [#2](https://github.com/Roasbeef/pq-lightning-gossip/issues/2).

**Q11. Accepting exposure of the ECC leaf's key on announcement.** The
announcement reveals both P-521 funding keys, so an announced channel's ECC
leaf key is public from announcement where a force close would show only the
aggregate. The cost is argued, not measured. An unannounced channel reveals
nothing. Blocks: the decision whether announced channels accept exposure to a
P-521 break from that day. Discussed in the spec and
[security properties](concepts/security-properties.md).
Tracked in [#3](https://github.com/Roasbeef/pq-lightning-gossip/issues/3).

## Keys and identity

**Q12. One KEM key or two, and the suite identifiers.** The encoding carries
either; no suite identifier is assigned. pq-sphinx must assign them. Blocks: only
which `kem_keys` a node must send. Discussed in the spec and
[KEM keys](concepts/kem-keys.md).
Tracked in [#11](https://github.com/Roasbeef/pq-lightning-gossip/issues/11).

**Q13. Nodes never announced and reached by URI.** There is no announcement to
read the identity record and KEM keys from, and nothing binds a node id to a
transport static key. A legacy `node_announcement` carrying the keys in a TLV
is signed by the legacy node key, and how that signature ties to an identity
record's node id is not specified. Blocks: connecting by URI to unannounced
nodes, and the legacy bootstrap. Owned with pq-bolt-noise. Discussed in the
spec's open questions and the handoff.
Tracked in [#4](https://github.com/Roasbeef/pq-lightning-gossip/issues/4).

**Q14. Identity record rotation.** Whether the record should allow rotation,
for example by committing to the hash of a next record. Today a compromised
identity key means a new node id and a splice of every channel. Blocks:
recovery from a compromised node key. Discussed in the spec.
Tracked in [#12](https://github.com/Roasbeef/pq-lightning-gossip/issues/12).

## Signing and state

**Q15. Where a routing node keeps its SHRINCS counter.** The state guide says a
filesystem or SQL database alone is unsuitable and asks for a rollback-resistant
medium. Blocks: recommending stateful gossip signing at all. Discussed in the
spec and `docs/signatures.md`.
Tracked in [#13](https://github.com/Roasbeef/pq-lightning-gossip/issues/13).

**Q16. Stateless signing time on real hardware.** Not measured; the figure is
1,707,229 compressions on average, from the SHRINCS specification. Also open
is how long a node may stay stateless before rotating its key, which batching
may make "indefinitely". Blocks: a recommendation on signing cost. Discussed in
`docs/signatures.md`.
Tracked in [#14](https://github.com/Roasbeef/pq-lightning-gossip/issues/14).

## Message formats

**Q17. Batching in phase two.** Whether batching becomes mandatory for
phase-two verifiers, and how gossip queries name a batch. The current rule is
that verifiers implement it from phase one and senders use it from phase two.
Blocks: relying on batching to make stateless signing affordable, and the
batching section's "not specified" statements. Discussed in
[batching](concepts/update-batching.md), handoff step 5.
Tracked in [#15](https://github.com/Roasbeef/pq-lightning-gossip/issues/15).

**Q18. Message types or a feature bit.** Whether the messages keep PR 1371's
types behind a feature bit or take new ones. Blocks: interoperation with nodes
that run PR 1371. Discussed in the spec.
Tracked in [#16](https://github.com/Roasbeef/pq-lightning-gossip/issues/16).

**Q19. Seven decoding rules the spec leaves open.** Writing each message's
decoder in the [Lean model](../formal/lean/README.md) needed a rule in
seven places where the draft spec gives none, and the model chose the stricter
reading each time. None of the seven is decided here. They are: (1) whether a
signature field under scheme `0x01` whose signature is not 133 bytes is
invalid, as the announcement already says for `p521_funding_signature`; (2)
whether the signature under scheme `0x02`, and the SHRINCS half of `0x03`, has
an upper bound (the signature-scheme table gives 548 to 4,619 bytes stateful or
5,777 stateless, and today a field of any length, including zero, parses); (3)
what a receiver does when `p521_funding_signature` carries a scheme byte other
than `0x01`, or a SHRINCS funding field one other than `0x02`, since the rule
"a scheme it cannot verify: ignore" and the field definitions read
differently; (4) whether the P-521 contribution in `announcement_signatures_2`
is invalid unless it is 66 or 133 bytes, and which of the two a channel
expects; (5) whether a phase-two verifier after the cutover still verifies the
P-521 half of a hybrid; (6) whether, for scheme `0x01` in phase two, the
verifier applies the "ignore" rules before verifying, which would save a
verification per ignored message; (7) two points carried from PR 1371, that
`disable_flags` is a `byte` with the default "empty", and that fields with
defaults are SHOULD-omit so one update has two encodings, which this spec could
leave alone or tighten by making omission a MUST. Blocks: the spec stating one
decoding rule per case, and the model's matching choices, which are listed in
its README. Discussed in [handoff](../next.md), step 0.
Tracked in [#18](https://github.com/Roasbeef/pq-lightning-gossip/issues/18).

## Inconsistencies found and resolved

One was found while this page was written, on 2026-12-07, and fixed in the
spec the same day.

**Scheme `0x02` before the cutover, and the SHRINCS funding signatures.**
The verifier rules said that a signature field with scheme `0x02` before the
cutover makes a phase-two verifier ignore the message, while the funding-key
proof lets a sender include SHRINCS funding signatures, which carry `0x02`,
before the cutover. Read literally the first rule dropped every announcement
that carried them. The spec's "Phases and verifier rules" now says that
those rules are for signatures made with a node's identity keys, and that
funding signature fields are checked as the funding-key proof says.
