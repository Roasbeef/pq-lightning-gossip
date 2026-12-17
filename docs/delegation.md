# Delegated gossip keys: stateful signing without long-lived state

Date: 2026-12-17. Status: analysis for the owner, not a proposal the spec
has adopted. Nothing here is implemented, and nothing about its security is
proven. It follows [ADR-004](adr/004-pqc-leaf-proof.md), which moves the
funding proof to the SHRINCS funding keys, and asks the next question: can
the identity key's signing be made stateful and small, without the node
keeping a counter for its whole life?

SHRINCS figures are copied from [docs/signatures.md](signatures.md), which
copies them from the SHRINCS specification at the commit it cites.
Signature sizes by depth are from the depth table in the spec's
[Sizes](spec/pq-gossip.md#sizes), printed by `cmd/gossipsize`. Figures marked
"arithmetic" are computed here by hand from those. No message containing the
records proposed below has been built or measured, so no message size is
given for them.

## The problem with one long-lived stateful key

Today the identity record commits to one SHRINCS key, and every node
signature after the P-521 cutover is made with it: each `channel_update_2`,
each `node_announcement_2`, each node signature on a channel announcement.
A stateful signature is small, 789 bytes at depth 16 against 5,777
stateless, but it spends a leaf, and a leaf used twice for different
messages lets an attacker forge under the key. The counter that prevents
that must survive the node's whole life, through crashes, restores and
migrations. The SHRINCS state guide says a filesystem or SQL database alone
is not a suitable place for it, which is open question Q15. A reused leaf
compromises the identity itself, and there is no rotation (Q14), so the
damage is a new node id and a splice of every channel.

So the identity key holds the most value, signs the most often, and keeps
the most fragile state. The design below separates those.

## Two observations

**Gossip already carries a sequence number.** PR 1371 timestamps every
message with a block height, and a verifier keeps only the newest message
for each channel direction or node. With batching
([`channel_update_2` batching](spec/pq-gossip.md#channel_update_2-batching)),
a node signs all its updates with one signature per refresh. If a node
signs at most one batch per block, the leaf can be chosen from the block
height in the message rather than from a counter on disk:

    leaf = 2 * (block_height - epoch_start) + kind

where `kind` is 0 for a `channel_update_batch` and 1 for a
`node_announcement_2`. Two different messages from the same leaf would need
two different messages of the same kind at the same height, which a rule
can forbid and a verifier can detect. A restored node can read the chain
height and sign at the next block, with two hazards left. A node that signed
at height h, lost the signature, and wants to sign different content at h
must wait for h + 1. And a reorganization can bring the tip back below a
height the node already signed at, so a node must keep a margin of blocks
or remember the highest height it signed at, which is a small counter after
all. Both hazards disappear only if re-signing the same content reproduces
the same bytes, which needs a deterministic randomizer (below).

**The identity key need not sign gossip at all.** It can sign a short-lived
key that does, as a certificate. This is how the stateful hash-based schemes
standardized for long-lived use avoid one huge tree: HSS (RFC 8554) and
XMSS^MT stack trees, the upper signing the roots of the lower (recalled,
not re-read for this note). Here the upper tree is the identity key's, and
each lower tree lives for one epoch.

## The design: an epoch certificate

An epoch is a fixed number of blocks, for example 2,016. For epoch e, a node
publishes a certificate signed by its identity SHRINCS key:

    gossip_cert = epoch (u32) || reissue (u8) || gossip_key || kem_keys

and signs every gossip message of that epoch with `gossip_key`. A verifier
checks the certificate once per node per epoch, caches it, and then checks
each message under `gossip_key`.

**The identity key's leaf comes from the epoch.** The certificate for epoch
e and reissue j uses leaf `e * R + j` of the identity key, for a small fixed
R. Its index is in the signed content, so as with gossip messages the
counter is the chain: a restored node computes e from the height and uses
the next j, which it can know only if j is stored, or if re-signing an
identical certificate reproduces the same bytes; e itself counts from an
epoch of the node's own creation, kept with the seed. A depth-8 identity
tree has 256 leaves; with R = 1 and 2,016
blocks an epoch that is 516,096 blocks, about ten years at ten minutes a
block (arithmetic). Its signatures are 660 bytes each (depth table), made
once an epoch. A reissue, after a lost or leaked gossip key, uses the next
j; a node out of reissues for an epoch signs that certificate statelessly.

**The gossip key is a fresh SHRINCS key per epoch.** It can be derived from
the node's seed and e, so a restored node rebuilds the same key. At one
batch and one node announcement per block, an epoch of 2,016 blocks needs
4,032 leaves, which a depth-12 tree (4,096 leaves) holds, at 725 bytes a
signature against 789 for today's depth-16 node key (depth table). Key
generation at depth 12 is about a sixteenth of depth 16's 34,502,142
compressions, about 2.2 million, once per epoch, and caching the whole tree
for fast signing is 2^13 nodes of 16 bytes, 128 KiB (arithmetic).

**The leaf is mostly not stored.** Both levels take their leaf from content
the message already carries: the epoch for the certificate, the block height
for a gossip message. What a node still has to keep is small: the epoch of
its creation, the reissue count within an epoch, and a high-water height
against reorganizations. Signatures with no slot in this scheme, the node
signatures of `channel_announcement_2` (which outlive an epoch), an
unbatched `channel_update_2` for an unannounced channel, and invoice
signatures, still need the identity key, statefully with a counter or on the
stateless path.

### What the certificate gives beyond small signatures

| Property | One identity key (today) | Epoch certificate |
|---|---|---|
| Counter that must never roll back | The identity key's, for the node's life | For batches and node announcements, none beyond a reorg margin, given a deterministic randomizer; the reissue count, the creation epoch and the identity key's other signatures are not covered |
| What a reused leaf compromises | The node id, permanently | One epoch's gossip key, until a reissue or the next epoch |
| Node signature, stateful | 789 bytes, depth 16 | 725 bytes, depth 12, plus a 660-byte certificate signature once an epoch |
| KEM key rotation | By a new `node_announcement_2` | Per epoch, bound to the node id by the certificate |
| Leaf reuse detectable by a verifier | Only by comparing signatures | Two messages of one kind at one height under one gossip key |

**KEM keys belong in the certificate.** The transport and the onion use the
node's static KEM keys. A KEM onion key gives no forward secrecy: whoever
later holds its secret can decrypt every onion recorded for it. Rotating it
each epoch bounds what one leaked key exposes to one epoch's traffic, and
gives replay protection a natural reset, since a node can drop the replay
set of a retired key. Putting the keys in the identity record would make
each rotation a new node id. Putting them in the certificate binds them to
the node id through the identity key, rotates them with the epoch, and lets
a node keep the previous epoch's secret for a grace period while senders
move over. This is argued, not measured, and it changes an assumption of
pq-sphinx and pq-bolt-noise, which treat the KEM key as static for the
node's life.

**The certificate can travel without gossip.** A node reached by URI, which
was never announced (Q13), can send its identity record and current
certificate during the transport handshake. A peer that knows the node id
checks the record's hash and the certificate's signature, and learns a KEM
key bound to that id, with no announcement. How the handshake carries it is
for pq-bolt-noise.

### How the phases change

ADR-002's phases exist so that gossip can sign with P-521 while SHRINCS
signing matures, and they need a verifier to track which nodes have moved
to SHRINCS (the "upgraded" rules). A certificate moves the phase from every
message to the certificate:

- **Phase one with a SHRINCS root.** The identity SHRINCS key signs the
  certificate, and the certificate names a P-521 gossip key. Gossip
  messages carry 133-byte P-521 signatures. The node's state for SHRINCS is
  one signature an epoch at a leaf fixed by the epoch, which is the least
  demanding stateful use in this design. An attacker who can compute P-521
  discrete logarithms can forge one epoch of one node's gossip per key they
  break, not the node's identity, and the next certificate ends it. ADR-004
  already requires a phase-one verifier to verify SHRINCS for funding
  signatures, so this adds no primitive to the verifier.
- **The cutover is a certificate field.** After it, certificates must name a
  SHRINCS gossip key. A verifier checks the type of the gossip key in the
  current certificate instead of tracking upgraded node ids, and the
  replacement rules for `0x01` messages reduce to "a message must be signed
  by the gossip key of a valid certificate for its epoch".

This is a larger change to ADR-002 than to any message, and it is the main
thing for the owner to weigh.

### Costs and open points

- **Ordering.** A verifier must hold a node's certificate before it can
  check that node's updates. Today a `channel_update_2` is checked with the
  identity record from the `channel_announcement_2`. The certificate could
  ride in `node_announcement_2`, which then has to arrive first, or in each
  `channel_update_batch`. Not settled.
- **Equivocation.** Two different messages of one kind at one height under
  one gossip key are proof of a reused leaf. A verifier could drop the
  certificate and wait for a reissue. Whether to act on it, and whether to
  relay the evidence, is not settled.
- **Deterministic randomizer.** A node that re-signs the same message from
  the same leaf is safe only if the signature is identical. A SHRINCS
  signature carries a 16-byte randomizer; whether SHRINCS lets a signer
  derive it from the key and message, so that re-signing reproduces the
  same bytes, was not checked against its specification.
- **Batching becomes required** for stateful gossip signing under this
  design, since the leaf rule allows one batch per block. That settles part
  of Q17 in one direction.
- **The epoch length** trades certificate traffic against how long a leaked
  gossip key or KEM key lasts. 2,016 blocks is illustrative.

## The funding keys: delegation is not needed

The question that led to this note was whether the funding keys, too, need
a delegation scheme to avoid being exposed. After ADR-004 they do not. The P-521 funding
keys are never published by gossip. The SHRINCS funding keys are published,
which is argued, not proven, to be harmless for a hash-based key, and each
signs once per announcement from a leaf reserved for announcements, whose
index is the number of times that key has been announced. That number is
channel state the node already keeps, and like any stored state it can roll
back with a restore, which is why the spec has a node that cannot tell which
leaves are used sign statelessly. A delegation leaf in the funding tree (an
unspendable leaf committing to an announcement-only key) would separate the
announcement signer from the spending keys, but it is the identity leaf the
owner ruled out in ADR-003, and ADR-004 gets the same separation for the
P-521 keys without changing the tree.

## Pre-committing the epoch keys instead

A variant needs no certificate signature at all: the identity record commits
to the Merkle root of every future epoch's gossip key and KEM keys, derived
from the seed at node creation, and a certificate is a Merkle path instead
of a signature: for the 256 epochs of a depth-8 identity tree, eight hashes
(256 bytes) against a 660-byte signature (arithmetic). It
removes even the identity key's per-epoch signature, but fixes every epoch's
keys and parameters at creation, generates all epoch trees up front, and
cannot reissue a leaked key. The signed certificate keeps those options for
one more signature an epoch, which is why this note prefers it.

## Hiding which output is the channel: zero knowledge

ADR-004 hides the P-521 keys without any new cryptography. What it does not
hide is which output the channel is, and that is the only thing a
zero-knowledge proof would add here: a proof that the announcer controls
some unspent output of at least the claimed capacity, without saying which,
for example by proving membership in an accumulator of the UTXO set. A
design along those lines for today's Lightning was posted on Delving Bitcoin
using Utreexo and RISC Zero (recalled, not re-read; no source file in
`docs/raw/`).

No proof system can be called fully secure. What can be asked of one, and
checked:

| Requirement | Why | What it rules out or demands |
|---|---|---|
| Soundness against a quantum attacker | A forged proof announces capacity that does not exist | Rules out pairing and discrete-log systems (Groth16, PLONK with KZG, Bulletproofs). Leaves hash-based systems (FRI-based STARKs, Ligero, Brakedown, and the newer STIR and WHIR) and lattice-based ones, which are younger |
| Parameters from proven bounds | Many deployed hash-based systems set parameters from conjectured proximity-gap bounds | Larger proofs, with every security claim resting on a theorem rather than a conjecture |
| A proof of the non-interactive transform | The deployed proof is the interactive protocol made non-interactive with a hash | The BCS transform has a proof in the quantum random oracle model (Chiesa, Manohar and Spooner, 2019; recalled, not re-read) |
| Zero knowledge, actually provided | Several FRI stacks ship without masking, and their proofs leak the witness | Check the specific system and its configuration |
| No outer wrapper that is not post-quantum | Some systems shrink the final proof with a Groth16 wrapper | Use the unwrapped proof, at its full size |
| A formally checked circuit | Most failures in deployed systems have been circuits missing a constraint, not broken cryptography | Check the circuit's constraints against a reference statement, which the stack's Lean tooling could do |
| Measured size and proving time | Hash-based proofs for Merkle membership run to tens or hundreds of kilobytes | Not measured here |

That makes zero knowledge a research track of its own, not a step toward
the funding proof. It is noted so that the choice is recorded; nothing in
the spec depends on it.

## What to decide

1. Whether gossip moves to epoch certificates, which reshapes ADR-002's
   phases more than any message.
2. If so, where the certificate travels (`node_announcement_2`, each batch,
   or the handshake as well), and the epoch length.
3. Whether KEM keys rotate with the epoch, which needs agreement from
   pq-sphinx and pq-bolt-noise.
4. Whether SHRINCS permits a deterministic randomizer. This should be
   checked against its specification before any of the above is specified.
