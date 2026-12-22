---
title: Open questions
type: questions
updated: 2026-12-18
sources: [docs/next.md, docs/spec/pq-gossip.md, docs/signatures.md, docs/delegation.md, docs/adr/002-two-phase-signatures.md, docs/adr/003-no-identity-leaf.md, docs/adr/004-pqc-leaf-proof.md, docs/formal/lean/README.md]
---

# Open questions

Every question the repository's documents leave open, with what it blocks and
where it is discussed. Each entry stands alone so it can be filed as an issue.
Entries Q1, Q2 and Q21 need an owner ruling; the rest are marked by who must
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
funding keys and both nodes sign. Status: proposed. ADR-004 (Q20, accepted) amends its
reveal rule; the ruling that there is no identity leaf is unaffected. Blocks:
the funding-key proof and every `channel_announcement_2` size. Discussed in
[ADR-003](../adr/003-no-identity-leaf.md), [handoff](../next.md), step 1.

**Q20. Accept or reject ADR-004. Settled: accepted on 2026-12-18.** ADR-004 has the announcement
reveals only the PQC leaf, as the two SHRINCS funding keys and the hashes of
the ECC and combined leaves, and that only the SHRINCS funding keys sign, in
every phase, so that no P-521 funding key is published. The spec, Go
encoding, Lean model and size tables follow it. Status: accepted. On
2026-12-18 it was found to assume the three-leaf tree that
pq-lightning-channels replaced with two leaves on 2026-12-11; the fix the
owner leans toward is pq-lightning-channels issue 83, and the handoff's
first step amends this record. Discussed
in [ADR-004](../adr/004-pqc-leaf-proof.md) and the
[funding-key proof](concepts/funding-key-proof.md).

**Q21. Whether gossip moves to epoch certificates.** The identity SHRINCS key
would sign, once an epoch, a certificate naming a short-lived gossip key and
the node's onion and transport KEM keys, with leaves chosen from the epoch
and the block height rather than a stored counter. SHRINCS's stateful
signing is deterministic, so re-signing the same message is safe, and with
stateless reissues and a wait for a new block after a restart a node keeps
no signing state on disk. It would reshape ADR-002's phases, rotate KEM
keys per epoch, and give an unannounced node a way to prove its keys (Q13).
Status: analysis, not proposed. Blocks: nothing yet; it would replace parts
of Q3, Q14, Q15 and Q17 if adopted. Discussed in
[docs/delegation.md](../delegation.md) and
[gossip key delegation](concepts/gossip-key-delegation.md).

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
nonces and partial signatures. Since ADR-004 no gossip message depends on it:
the announcement carries no P-521 funding signature. The channel's ECC leaf
still needs it, so it remains open for pq-lightning-channels. Blocks: nothing
in this repository while ADR-004 stands. Discussed in the spec's assumptions.
Tracked in [#1](https://github.com/Roasbeef/pq-lightning-gossip/issues/1).

**Q6. How two peers agree on aggregate or separate funding signatures.**
Settled by ADR-004 if it is accepted: there is no P-521 funding signature,
so nothing to agree on, and the nonce TLVs for the announcement are not sent.
Reopens if ADR-004 is rejected.
Tracked in [#1](https://github.com/Roasbeef/pq-lightning-gossip/issues/1).

**Q7. Whether SHRINCS changes before it is final.** The node id commits to a
SHRINCS key from phase one, so a change to the scheme would force new node ids
and a splice of every channel. Scheme `0x02` is pinned to commit `f6ec72b`.
Blocks: phase two and the identity record. Discussed in the spec and
[ADR-002](../adr/002-two-phase-signatures.md).
Tracked in [#9](https://github.com/Roasbeef/pq-lightning-gossip/issues/9).

## Base layer and the channel type

**Q8. The base layer's leaf and branch hashing, leaf versions and witness
version (A1 to A3), and the channel type's PQC script and tree shape (A4).** No BIP text
exists, and BIP 340, 341 and 360 were recalled, not re-read. Blocks: the exact
bytes of the leaves, test vectors for the node id and the root computation, and
the verifier's root check. Owner of A4: pq-lightning-channels. Discussed in
[base-layer assumptions](concepts/base-layer-assumptions.md) and the handoff,
step 4.
Tracked in [#10](https://github.com/Roasbeef/pq-lightning-gossip/issues/10).

**Q9. Send pq-lightning-channels the funding-tree requirement.** It must
define the PQC leaf's script and leaf version as a function of the two SHRINCS
funding keys, and the tree's shape (the ECC leaf one level below the root,
the PQC and combined leaves under the other child), reserve announcement
leaves in each SHRINCS funding key (Q10), and use fresh P-521 funding keys
for an output after a spend through the ECC leaf has published `P_agg`. Its rewritten
design was not read; the three-leaf tree and the rule that leaf n of the
funding key signs commitment number n come from the owner's instruction. Blocks:
the root check. Discussed in the handoff, step 3.
Tracked in [#5](https://github.com/Roasbeef/pq-lightning-gossip/issues/5).

**Q10. Which leaves of a SHRINCS funding key sign announcements.** The
channel design has leaf n sign commitment number n, so an announcement has no
commitment number to sign under. The spec (under ADR-004) requires leaves the
channel type reserves for announcements, one per announcement of the key, and
the stateless path when none is left. pq-lightning-channels owns the layout
and has reserved none; its closing-leaf layout, a proposal it has not
adopted, places a chain of leaves near the root that announcement leaves
could share. With funding signatures from a leaf at depth 2,
`channel_announcement_2` is 1,871 bytes with P-521 node signatures,
against 12,297 with stateless funding signatures (computed). Blocks:
stateful funding signatures, and so small announcements. Discussed in the
spec, [SHRINCS state](concepts/shrincs-state.md).
Tracked in [#2](https://github.com/Roasbeef/pq-lightning-gossip/issues/2).

**Q11. Accepting exposure of the ECC leaf's key on announcement.** Under
ADR-003 the announcement revealed both P-521 funding keys, so an announced
channel's ECC leaf key was public from announcement. ADR-004 removes the
exposure: the announcement reveals no P-521 key. Settled if ADR-004 (Q20) is
accepted; reopens if it is rejected. Discussed in the spec and
[security properties](concepts/security-properties.md).
Tracked in [#3](https://github.com/Roasbeef/pq-lightning-gossip/issues/3).

## Keys and identity

**Q12. The suite identifiers.** No suite identifier is assigned. They have
to name the transport's suites as well as pq-sphinx's, since the transport's
mandatory `ML-KEM-768+P521packed` is not a pq-sphinx suite. Settled on
2026-12-21: the onion key and the transport key are separate key pairs, and
a receiver rejects an entry that claims both uses. Blocks: only which
`kem_keys` a node must send. Discussed in the spec and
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

**Q19. Five decoding rules the spec leaves open.** Writing each message's
decoder in the [Lean model](../formal/lean/README.md) needed a rule in
seven places where the draft spec gave none, and the model chose the stricter
reading each time. Two are now settled by ADR-004's text: the spec says a
funding signature field under a scheme other than `0x02` is invalid, and
the P-521 contribution to `announcement_signatures_2` no longer exists. The
five left are: (1) whether a node signature under scheme `0x01` whose
signature is not 133 bytes is invalid; (2) whether the signature under
scheme `0x02`, and the SHRINCS half of `0x03`, has an upper bound (the
signature-scheme table gives 548 to 4,619 bytes stateful or 5,777 stateless,
and today a field of any length, including zero, parses); (3) whether a
phase-two verifier after the cutover still verifies the P-521 half of a
hybrid; (4) whether, for scheme `0x01` in phase two, the verifier applies the
"ignore" rules before verifying, which would save a verification per ignored
message; (5) two points carried from PR 1371, that `disable_flags` is a
`byte` with the default "empty", and that fields with defaults are
SHOULD-omit so one update has two encodings, which this spec could leave
alone or tighten by making omission a MUST. Blocks: the spec stating one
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
