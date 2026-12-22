---
title: Open questions
type: questions
updated: 2026-12-21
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

## Settled

Numbers are kept so that older references resolve.

- **Q5, Q6** (MuSig2 on P-521, and how peers agree on an aggregate): no
  gossip message uses a P-521 funding signature since ADR-004. The channel's
  ECC leaf still needs MuSig2, which is pq-lightning-channels' question.
- **Q11** (exposing the ECC leaf's key on announcement): ADR-004 decides
  against it, which takes effect once Q9 is done.
- **Q20** (accept ADR-004): accepted on 2026-12-18.

## Owner rulings

**Q1. Accept or reject ADR-002.** ADR-002 proposes that every signature carries
a scheme byte, that gossip signs with P-521 first and SHRINCS later through a
hybrid scheme `0x03`, and that a node id is a hash of an identity record
holding both keys. Status: proposed. Blocks: the whole of the spec's node
identity, signature and phase rules, and test vectors. Exit: the ADR says
accepted or rejected with a dated note. Discussed in
[ADR-002](../adr/002-two-phase-signatures.md) and the [handoff](../next.md).
Tracked in [#6](https://github.com/Roasbeef/pq-lightning-gossip/issues/6).

**Q2. Accept or reject ADR-003.** ADR-003 records the owner's ruling that the
funding tree has three leaves and no identity leaf, and proposes that the
announcement reveals the funding keys, a verifier recomputes the root, and the
funding keys and both nodes sign. Status: proposed. ADR-004
amends its reveal rule, and pq-lightning-channels has since moved to two
leaves; the ruling that there is no identity leaf is unaffected. Blocks:
nothing but its own status. Discussed in
[ADR-003](../adr/003-no-identity-leaf.md).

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
133 bytes (A5); pq-lightning-channels provisionally uses Schnorr with
66-byte keys and 132-byte signatures. Blocks: phase-one test vectors, and
every size by one byte per P-521 signature. Discussed in the spec's
assumptions and open questions. Tracked in
[#8](https://github.com/Roasbeef/pq-lightning-gossip/issues/8).

**Q7. Whether SHRINCS changes before it is final.** The node id commits to a
SHRINCS key from phase one, so a change to the scheme would force new node ids
and a splice of every channel. Scheme `0x02` is pinned to commit `f6ec72b`.
Blocks: phase two and the identity record. Discussed in the spec and
[ADR-002](../adr/002-two-phase-signatures.md).
Tracked in [#9](https://github.com/Roasbeef/pq-lightning-gossip/issues/9).

## Base layer and the channel type

**Q8. The base layer's leaf and branch hashing, leaf versions and witness
version (A1 to A3).** No BIP text
exists, and BIP 340, 341 and 360 were recalled, not re-read. Blocks: the exact
bytes of the leaves, test vectors for the node id and the root computation, and
the verifier's root check. Discussed in
[base-layer assumptions](concepts/base-layer-assumptions.md).
Tracked in [#10](https://github.com/Roasbeef/pq-lightning-gossip/issues/10).

**Q9. Amend the funding-key proof for the two-leaf tree.** ADR-004 assumes a
three-leaf funding tree. Since 2026-12-11 pq-lightning-channels has two
leaves, and the only PQC leaf contains `P_agg`, so the proof as written
would publish the key it means to hide. The fix the owner leans toward is to
hash `P_agg` in that leaf. The two SHRINCS signatures would then show that
both nodes must approve a spend through it, not that they can spend alone.
Blocks: the root check, and `channel_announcement_2`'s final format.
Discussed in the [handoff](../next.md). Tracked in [pq-lightning-channels
#83](https://github.com/Roasbeef/pq-lightning-channels/issues/83) and
[#5](https://github.com/Roasbeef/pq-lightning-gossip/issues/5).

**Q10. Which leaves of a SHRINCS funding key sign announcements.** The
channel design has leaf n sign commitment number n, so an announcement has
no commitment number to sign under. The spec (under ADR-004) requires leaves
the channel type reserves for announcements, one per announcement of the
key, and the stateless path when none is left. pq-lightning-channels owns
the layout. It reserves leaves for closing and broadcast signatures (its
document 2, LF3) but none for announcements. With funding signatures from a
leaf at depth 2, `channel_announcement_2` is 1,871 bytes with P-521 node
signatures, against 12,297 with stateless funding signatures (computed).
Blocks: stateful funding signatures, and so small announcements. Discussed
in the spec, [SHRINCS state](concepts/shrincs-state.md). Tracked in
pq-lightning-channels
[#1](https://github.com/Roasbeef/pq-lightning-channels/issues/1) and
[#83](https://github.com/Roasbeef/pq-lightning-channels/issues/83).

## Keys and identity

**Q12. The suite identifiers.** No suite identifier is assigned. They have
to name the transport's suites as well as pq-sphinx's, since the transport's
mandatory `ML-KEM-768+P521packed` is not a pq-sphinx suite. Settled on
2026-12-21: the onion key and the transport key are separate key pairs, and
a receiver rejects an entry that claims both uses. Blocks: only which
`kem_keys` a node must send. Discussed in the spec and
[KEM keys](concepts/kem-keys.md).
Tracked in [#11](https://github.com/Roasbeef/pq-lightning-gossip/issues/11).

**Q13. Nodes never announced and reached by URI.** Connecting is settled in
pq-bolt-noise (its ADR-005, 2026-12-21): a URI carries the node's
_transport id_, a 32-byte hash of its transport static key, not the node id,
and the handshake sends the key and checks it against that hash. What stays
open here is the other half: for a node with no announcement, nothing binds
its node id to that transport key, since the handshake carries no identity
record or signature. A node could send its record and a signature after the
handshake, once both sides are authenticated. A legacy `node_announcement`
carrying the keys in a TLV is signed by the legacy node key, and how that
signature ties to an identity record's node id is not specified either.
Blocks: learning the node id of an unannounced peer, and the legacy
bootstrap. Owned with pq-bolt-noise. Discussed in the spec's open questions
and the handoff.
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
[batching](concepts/update-batching.md).
Tracked in [#15](https://github.com/Roasbeef/pq-lightning-gossip/issues/15).

**Q18. Message types or a feature bit.** Whether the messages keep PR 1371's
types behind a feature bit or take new ones. Blocks: interoperation with nodes
that run PR 1371. Discussed in the spec.
Tracked in [#16](https://github.com/Roasbeef/pq-lightning-gossip/issues/16).

**Q19. Five decoding rules the spec leaves open.** The [Lean
README](../formal/lean/README.md#proposed-corrections-to-the-spec) lists
them, with the stricter reading the model chose for each. Blocks: the spec
stating one decoding rule per case, and the model's matching choices, which
are listed in its README. Tracked in
[#18](https://github.com/Roasbeef/pq-lightning-gossip/issues/18).