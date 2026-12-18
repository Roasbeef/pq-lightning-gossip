# Signatures for gossip and invoices: is SHRINCS enough?

Date: 2026-12-07, revised the same day after reading the rest of the
SHRINCS specification (see [Corrections](#corrections)). Status: analysis
for the owner. Nothing here is implemented. The draft spec that follows
from it is [spec/pq-gossip.md](spec/pq-gossip.md).

The question: once channels use
[SHRINCS](https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md)
on chain, do the gossip layer and invoices need a different signature
scheme, or can they use SHRINCS, and in particular its stateless
(SLH-DSA) component?

The short answer: gossip can use SHRINCS as it is, with no second scheme.
Invoices can too, with one exception: a BOLT 11 invoice signed on the
stateless path does not fit in a QR code.

All SHRINCS figures below are copied from the specification at the commit
linked above, which has now been read in full, including the signing and
verification algorithms, the section on managing state, and the separate
state management guide (`docs/state.md` at the same commit). Figures marked
"arithmetic" are computed here from the spec's figures and were not
produced by code. Figures marked "computed" come from
`cmd/gossipsize`.

## The facts that matter

| Item | Value |
|---|---:|
| Public key | 48 bytes |
| Stateful signature | 548 to 4,619 bytes |
| Stateless signature | 5,777 bytes |
| Stateless signature budget per key | 2^40 |
| Stateless signing, average | 1,707,229 SHA-256 compressions |
| Stateful signing, balanced depth 16, average, no caching | 34,209,599 compressions |
| Stateful signing, balanced depth 20, average, no caching | 547,356,475 compressions |
| Stateless verification, worst case | 2,792 compressions |
| Stateful verification, worst case | 509 compressions |
| BIP 340 verification, for scale | about 127 compressions |
| Context string | up to 255 bytes, bound on both paths |

A SHRINCS public key commits to both components. A verifier accepts a
signature from either, and tells them apart by the signature's first
byte, the indicator: 255 means stateless, and any smaller value is the
height of the stateful leaf that signed, which also fixes the length the
verifier accepts. The signer picks per signature. A signer that has lost
its state, or never kept any, signs statelessly and is still valid. This
is the property the rest of this note leans on: a protocol can require "a
SHRINCS signature" and leave the choice of path to each node.

A stateful signature's size depends on the tree the signer built at key
generation. From `shrincs_sign`, a signature from a leaf at depth d is the
indicator byte, a 16-byte randomizer, a leaf index of ceil(d/8) bytes, and
an FXMSS signature of 514 + 16d bytes: 531 + 16d + ceil(min(d, 64)/8) in all. In a
balanced tree every leaf is at the tree's depth, so the size is fixed: 789
bytes at depth 16, which allows 65,536 signatures, and 854 at depth 20,
which allows 1,048,576 (computed). Key generation costs 34,502,142
compressions at depth 16 and 547,649,022 at depth 20.

Stateful signing in a balanced tree is not cheap by default. The reference algorithm
recomputes the authentication path from the tree on every signature, so a
depth-16 signature averages 34,209,599 compressions, twenty times a
stateless one, and depth 20 averages 547,356,475. The specification says
that caching the tree's nodes cuts this by orders of magnitude; caching a
whole depth-16 tree is 2^17 nodes of 16 bytes, about 2 MB (arithmetic).
Any recommendation of stateful signing below assumes the signer caches.

## Gossip

Three messages are signed: `channel_announcement`, `channel_update` and
`node_announcement`.

**Nothing blocks SHRINCS.** A Lightning message can be 65,535 bytes. The
largest case is a `channel_announcement` with four stateless signatures
(two node keys, two funding keys, as in today's format): 23,108 bytes of
signatures (arithmetic). It fits. The 2^40 budget is far more than a node
key will ever sign in gossip.

**The cost is size.** The table compares signature bytes per channel,
counting one announcement and two updates. The last column scales that to
a graph of 50,000 channels, a round number chosen for illustration.

| Scheme | Per signature | Per channel | 50,000 channels |
|---|---:|---:|---:|
| Today (ECDSA) | 64 | 384 (6 sigs) | 19 MB |
| SHRINCS stateless, 4-sig announcement | 5,777 | 34,662 (6 sigs) | 1.7 GB |
| SHRINCS stateful, depth 20, 4-sig announcement | 854 | 5,124 (6 sigs) | 256 MB |

All rows count signature bytes only and are arithmetic. Whole-message
sizes, with keys, records and framing, are in the spec's
[Sizes](spec/pq-gossip.md#sizes) section, computed by `cmd/gossipsize`.

Two design choices are worth making on purpose.

*Four signatures per announcement, as today.* The two node keys and the two
funding keys sign the announcement. With a script tree as the funding
output, the announcement reveals the three leaves as the two nodes' funding
keys, a verifier recomputes the root and compares it with the output on
chain, and the funding keys sign, as BOLTs PR 1371 does with
`merkle_root_hash`. The node signatures stay, since without them anyone
could create an output that names somebody else's node. An earlier version
of this note and of the spec proposed an unspendable identity leaf that would
have replaced the two funding signatures; the owner ruled it out on
2026-12-07 ([ADR-003](adr/003-no-identity-leaf.md)). In the P-521 phase the
two funding signatures can be one MuSig2 aggregate, if MuSig2 on P-521 is
ever specified. This is specified in
[the spec](spec/pq-gossip.md#the-funding-key-proof).

Addendum, 2026-12-17: [ADR-004](adr/004-pqc-leaf-proof.md), accepted on 2026-12-18,
changes this. The announcement reveals only the PQC leaf, as the two SHRINCS
funding keys and the hashes of the other two leaves, and only the SHRINCS
funding keys sign, in every phase, from leaves reserved for announcements.
No P-521 funding key is published and no MuSig2 aggregate is used for
gossip. Still four signatures: two node signatures and two SHRINCS funding
signatures.

*Batched `channel_update` signing, and stateless signing for the node
key.* An earlier version of this note recommended stateful signing for the
node key, on the grounds that a routing node already keeps a database that
must not roll back. The SHRINCS state guide disagrees: it says state
counters must not be kept only on a standard filesystem or in an SQL
database, and asks for at least one rollback-resistant medium such as a
TPM or a secure element. Most routing nodes have neither. The spec
therefore offers a different route to small gossip: sign all of a node's
updates with one signature over a Merkle root, so that each update carries
a path instead of a signature. For a node with 100 channels, a batched
update under stateless SHRINCS is 321 bytes against 828 for an unbatched
update under stateful SHRINCS (computed). Stateful signing remains
available to nodes that can keep state properly, and the rule for those
that cannot is the SHRINCS rule: sign statelessly whenever the counter is
in doubt.

**Verification is not a concern.** A worst-case stateless verification is
about 22 BIP 340 verifications (2,792 against 127), and a stateful one is
about 4.

**Signing statelessly is slow enough to notice.** A stateless signature
averages 1.7 million compressions. A node with a thousand channels that
re-signs every `channel_update` does 1.7 billion. This was not timed here.
Batching reduces it to one signature per refresh.

## Would another scheme be better for gossip?

The candidates are the lattice signatures. ML-DSA-44 signatures are 2,420
bytes with 1,312-byte public keys, and Falcon-512 signatures average about
666 bytes with 897-byte public keys (both from the NIST standards and
submissions, recalled, not re-read for this note).

Against stateless SHRINCS, ML-DSA-44 is 2.4 times smaller per signature.
Against stateful SHRINCS it is about 3 times larger. Falcon-512 is
somewhat smaller than stateful SHRINCS and its public keys are 19 times
larger. Neither comparison is strong enough to justify what the second
scheme would bring: a lattice assumption in the authentication layer, which
the base-layer proposal declined, plus a second signature implementation
to audit, and in Falcon's case floating-point signing.

There is also a reason to want the same scheme at both layers. A node
that verifies SHRINCS for consensus already has the code, and a hardware
signer that supports SHRINCS for funds can hold the node key.

Conclusion: no second post-quantum scheme for gossip. P-521 is used
alongside SHRINCS, first alone and then in a hybrid, for the reasons in
[The two-phase plan](#the-two-phase-plan).

## Should it be SHRINCS, or bare SLH-DSA?

The stateless component is SLH-DSA with a non-standard parameter set, so
one could define gossip keys as that component alone: a 32-byte key and a
5,776-byte signature. This is not recommended. It gives up the stateful
path, which is where the roughly sevenfold size saving (5,777 against 789 or 854 bytes) comes from, in
exchange for 16 bytes of public key. A node that wants nothing to do with
state can generate a SHRINCS key with a stateful tree of depth 0, which the
specification defines as a key that signs only on the stateless path.

A standardized parameter set (SLH-DSA-SHA2-128s, 7,856 bytes) is not
recommended either. It is 36 percent larger than the SHRINCS stateless
signature, and it would be a second verifier.

## Invoices

**BOLT 11.** Two things break.

Public key recovery goes away. Today the payee's node key is recovered
from the signature, so most invoices do not carry it. No hash-based
signature allows that. The invoice has to carry what the verifier needs,
which under the spec's identity design is the node's 119-byte identity
record.

The stateless signature does not fit in a QR code. BOLT 11 is bech32, five
bits per character, so 5,777 bytes of signature is 9,244 characters
(arithmetic). The largest QR code holds 4,296 alphanumeric characters. A
stateful signature does fit: 548 bytes is 877 characters, and 854 bytes is
1,367. Added to a typical invoice that is a dense but scannable code.

So BOLT 11 with SHRINCS works only on the stateful path. That is a real
constraint, because invoice signing is where state is hardest to keep:
invoices are often created by replicated or stateless front ends that
share a node key. A node that cannot keep a counter for invoices cannot
issue a BOLT 11 invoice that fits in a QR code.

**BOLT 12.** This is the better fit. An offer is what goes in the QR
code, and an offer is not signed: it names the issuer, by a 32-byte node
id under the spec's design. The invoice is fetched over onion messages and
signed there, where nothing has to fit in a QR code and a 5,777-byte
stateless signature is acceptable. BOLT 12 signs a Merkle root of the TLV
fields with BIP 340; SHRINCS signs the same root instead. The open problem
for offers is not the signature but blinded paths, which need KEM material
per hop. That is item 5 of the pq-sphinx handoff.

Conclusion: no second scheme for invoices. BOLT 12 is the path that works
on either SHRINCS component. BOLT 11 works with stateful signing only, and
it is worth asking whether a post-quantum BOLT 11 should exist at all.

## The two-phase plan

The owner's direction is that gossip signs with P-521 only at first, and
adds SHRINCS later, to give the SHRINCS signing libraries time to mature.
The spec is built so that this needs no second redesign: every signature
carries a scheme identifier from the first version, the node id commits to
the SHRINCS key from the first version, and the announcement reveals the
SHRINCS funding keys from the first version. This section says what phase one
keeps and what it gives up.

**What phase one keeps.** Everything that protects confidentiality is
post-quantum from the start: the onion (pq-sphinx) and the transport
(pq-bolt-noise) use KEMs, and the KEM public keys are published in
`node_announcement_2`. An attacker who records traffic today and breaks
P-521 later learns nothing from it, because the KEM keys were genuine when
the traffic was sent. Breaking the signature afterwards does not help to
decrypt. Phase one also keeps the identity design: a node id is a hash of
both keys, so the binding from a node to its SHRINCS key exists from the
first day and cannot be forged by breaking P-521. And it keeps the
ownership proof's shape: under ADR-004 the SHRINCS funding keys sign the
announcement from phase one, so phase two changes only the node signatures.

**What phase one gives up.** Gossip in phase one has no post-quantum
authentication of nodes. Every node signature is a P-521 signature (the
funding signatures of an announcement are SHRINCS under ADR-004), so its
authenticity lasts exactly as long as P-521 does. An attacker who can
forge P-521 signatures, by a quantum computer or by classical cryptanalysis,
can, for every node that still signs with P-521 alone:

- forge `channel_update_2` messages for its channels: raise their fees,
  lower their limits, or mark them disabled, which takes the node out of
  routing;
- forge `node_announcement_2` messages: change its addresses, and replace
  its KEM keys with keys of the attacker's. Senders then encrypt the node's
  onion layer to the attacker, who learns that hop's payload and causes the
  payment to fail, and peers that connect to the node using the gossiped
  transport key connect to whoever holds the attacker's key, if the attacker
  can also intercept the connection;
- announce channels in the node's name, using outputs the attacker funds,
  whose funding keys the attacker holds. That needs the attacker's own
  capital on chain for each fake channel.

What the attacker cannot do through gossip is spend anyone's funds. A
gossip message does not authorize any transaction, and the identity keys
are never funding keys. The funds in a phase-one channel are exposed to the
same attacker by another route: the channel's ECC leaf is a P-521 MuSig2
key, so whoever can forge P-521 signatures can spend the funding output
through it until ECC leaves are disabled. That is the base layer's trade,
not gossip's, and it means phase-one gossip is not the weakest link for
funds. Under ADR-004 gossip does not publish that key: it stays behind a
hash until the output is spent, as for an unannounced channel.

**Why that may be acceptable for a time.** The forgeries above are attacks
on routing and on availability, not on balances. They need P-521 to be
broken at the time they are made, not later, so nothing published in phase
one can be forged retroactively in a way that matters once the network has
moved to phase two. Their effects are visible and reversible: a node that
sees forged updates for its own channels learns that P-521 is broken. The
cost of the alternative is to make every node depend, from the first day,
on a SHRINCS signing implementation and on keeping SHRINCS state correctly
on the machines that run Lightning nodes, which the SHRINCS state guide
says need hardware most routing nodes lack.

**How phase two begins without a flag day.** A phase-two node signs with
the hybrid scheme, P-521 followed by SHRINCS. A phase-one verifier checks
the P-521 half, which it can find because the hybrid's layout is fixed in
phase one; a phase-two verifier checks both. Once a phase-two verifier has
accepted a SHRINCS-bearing message from a node, it refuses that node's
P-521-only updates and node announcements, so an attacker cannot fall back
to P-521 for a node that has moved on. (Channel announcements signed in
phase one stay valid until the cutover, so that phase-one channels survive
the upgrade; forging one costs the attacker an output on chain.) A verifier that has not yet seen such a message from a
node remains exposed until it does, and a node that never moves remains
exposed for good. Closing both is the P-521 cutover, a later rule whose
timing is an open question. [ADR-002](adr/002-two-phase-signatures.md)
records the decision.

## Rules that follow

1. A Lightning signature is a signature field: a scheme byte and the
   signature. The schemes are P-521, SHRINCS under the node's 48-byte key,
   and a hybrid of both. Within SHRINCS either component is valid, and the
   signature's own indicator byte says which; no message says it.
2. Lightning signatures use a non-empty SHRINCS context string, different
   per message type and field, so that no gossip or invoice signature can be
   replayed as a transaction signature or as each other. The specification
   allows a context of up to 255 bytes and binds it on both paths: the
   stateless path prefixes `0x00 || len(ctx) || ctx` to the message, as
   SLH-DSA does, and the stateful path hashes `0x00 || len(ctx) || ctx ||
   sl_root || message`. The spec uses `"lightning" || message_name ||
   field_name` as the context.
3. The node key is not a funding key. Each has its own budget and its own
   state.
4. A node that is unsure of its stateful counter signs statelessly. This is
   the SHRINCS rule (an implementation without correct state must refuse
   the stateful path, from "On Managing State"), restated because
   Lightning's backup and restore flows make the situation common.
5. Hybrid signing (P-521 then SHRINCS, concatenated, both required) is its
   own scheme. It adds 133 bytes per signature under the assumed P-521
   encoding. It is how phase two starts. Until the P-521 cutover, verifiers do
   not accept SHRINCS alone, so a forger needs both halves: the hybrid
   hedges against a state-reuse bug or a break of SHRINCS while P-521
   stands, and the hedge ends at the cutover.

## Corrections

Reading the parts of the SHRINCS specification that the first version of
this note had not read changed the following.

| What the note said | What the specification says |
|---|---|
| A stateful signature is "about 533 + 16d bytes", about 790 at depth 16 and about 855 at depth 20. | Exactly 531 + 16d + ceil(min(d, 64)/8) for a leaf at depth d: 789 at depth 16 and 854 at depth 20. The old formula assumed a fixed index width and was one byte high at depth 20. |
| A verifier tells the two components apart by length. | By the indicator byte. The length is then checked against what the indicator implies. |
| Stateful signing is the cheap path and suits busy nodes. | Without caching, stateful signing in a balanced tree costs about as much as generating the tree: 34,209,599 compressions at depth 16, twenty times a stateless signature. It is cheap only with the tree cached. |
| A routing node's database is a suitable place for the node key's counter. | The state guide says a filesystem or SQL database alone is not, and asks for a rollback-resistant medium. |
| The context-string interface was unread, and the rule that Lightning uses a non-empty context was a guess. | The interface takes a context of up to 255 bytes and binds it on both paths, so the rule stands as written. |
| "The smallest allowed stateful tree" for a node that wants no state. | A tree of depth 0, which the specification defines as stateless only. |
| The identity leaf "costs nothing on chain". | It cost one 32-byte hash in a spend through the PQC leaf. Not a SHRINCS fact; found while specifying the leaf, which [ADR-003](adr/003-no-identity-leaf.md) has since removed. |

## Open questions

The ownership proof is specified in the spec as the SHRINCS funding keys'
signatures over the revealed PQC leaf (ADR-004), with one question left open
there: which leaves of a SHRINCS funding key are reserved for announcements.
[docs/delegation.md](delegation.md) explores delegating the node key's
signing to a short-lived gossip key. `channel_update` batching is specified as an optional
extension. The questions still open from this note:

- How long a node may stay on the stateless path before it should rotate
  its key, given the size cost to everyone who stores its gossip. With
  batching the cost is small enough that the answer may be "indefinitely".
- Where a routing node can keep a SHRINCS counter that meets the state
  guide's requirements, if anywhere.
- Stateless and cached stateful signing time on real hardware. Not
  measured.

The spec's own list is in [Open questions](spec/pq-gossip.md#open-questions).
