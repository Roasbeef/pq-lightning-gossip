# Signatures for gossip and invoices: is SHRINCS enough?

Date: 2026-12-07. Status: analysis for the owner. Nothing here is
implemented.

The question: once channels use
[SHRINCS](https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md)
on chain, do the gossip layer and invoices need a different signature
scheme, or can they use SHRINCS, and in particular its stateless
(SLH-DSA) component?

The short answer: gossip can use SHRINCS as it is, with no second scheme.
Invoices can too, with one exception: a BOLT 11 invoice signed on the
stateless path does not fit in a QR code.

All SHRINCS figures below are copied from the specification at the commit
linked above. The first 120,000 characters of it were read, which covers
the overview, performance, rationale and parameters. The signing and
verification algorithms and the section on managing state were not read.
Figures marked "arithmetic" are computed here from the spec's figures and
were not produced by code.

## The facts that matter

| Item | Value |
|---|---:|
| Public key | 48 bytes |
| Stateful signature | 548 to 4,619 bytes |
| Stateless signature | 5,777 bytes |
| Stateless signature budget per key | 2^40 |
| Stateless signing, average | 1,707,229 SHA-256 compressions |
| Stateless verification, worst case | 2,792 compressions |
| Stateful verification, worst case | 509 compressions |
| BIP 340 verification, for scale | about 127 compressions |

A SHRINCS public key commits to both components. A verifier accepts a
signature from either, and tells them apart by length. The signer picks
per signature. A signer that has lost its state, or never kept any, signs
statelessly and is still valid. This is the property the rest of this note
leans on: a protocol can require "a SHRINCS signature" and leave the
choice of path to each node.

A stateful signature's size depends on the tree the signer built at key
generation. For a balanced tree of depth d it is about 533 + 16d bytes
(arithmetic from the spec's size formulas, assuming a leaf index of two or
three bytes): about 790 bytes at depth 16, which allows 65,536 signatures,
and about 855 at depth 20, which allows about a million. Key generation
costs 34,502,142 compressions at depth 16 and 547,649,022 at depth 20.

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
| SHRINCS stateless, 2-sig announcement | 5,777 | 23,108 (4 sigs) | 1.2 GB |
| SHRINCS stateful, depth 20, 2-sig | about 855 | about 3,420 | about 171 MB |

All rows are arithmetic.

Two design choices in that table are worth making on purpose.

*Two signatures per announcement, not four.* Today the two funding keys
sign the announcement to prove that the nodes control the funding output.
With a script tree as the funding output there is a cheaper way: put a
commitment to the two node identities in the tree itself, as an extra
unspendable leaf. The announcement then reveals the tree, the verifier
checks that its root matches the output on chain, and no funding-key
signature is needed. The two node signatures stay, since without them
anyone could create an output that names somebody else's node. This saves
two signatures per channel, and it costs nothing on chain, because the
leaf is never revealed in a spend. The channel design in pq-lightning-channels specifies
the leaf.

*Stateful signing for the node key.* A routing node already keeps a
database that must not roll back. Its node key can use a balanced tree and
sign gossip at about 855 bytes. If the node restores from a backup, or is
unsure of its counter for any reason, it switches to the stateless path
and stays there until it rotates the key. No protocol rule is needed for
this beyond "either path is valid".

**Verification is not a concern.** A worst-case stateless verification is
about 22 BIP 340 verifications (2,792 against 127), and a stateful one is
about 4.

**Signing statelessly is slow enough to notice.** A stateless signature
averages 1.7 million compressions. A node with a thousand channels that
re-signs every `channel_update` does 1.7 billion. This was not timed here.
It argues for the stateful path on busy nodes, and it is a reason to stop
refreshing updates more often than needed.

## Would another scheme be better for gossip?

The candidates are the lattice signatures. ML-DSA-44 signatures are 2,420
bytes with 1,312-byte public keys, and Falcon-512 signatures average about
666 bytes with 897-byte public keys (both from the NIST standards and
submissions, recalled, not re-read for this note).

Against stateless SHRINCS, ML-DSA-44 is 2.4 times smaller per signature.
Against stateful SHRINCS it is nearly 3 times larger. Falcon-512 is
somewhat smaller than stateful SHRINCS and its public keys are 19 times
larger. Neither comparison is strong enough to justify what the second
scheme would bring: a lattice assumption in the authentication layer, which
the base-layer proposal declined, plus a second signature implementation
to audit, and in Falcon's case floating-point signing.

There is also a reason to want the same scheme at both layers. A node
that verifies SHRINCS for consensus already has the code, and a hardware
signer that supports SHRINCS for funds can hold the node key.

Conclusion: no second scheme for gossip.

## Should it be SHRINCS, or bare SLH-DSA?

The stateless component is SLH-DSA with a non-standard parameter set, so
one could define gossip keys as that component alone: a 32-byte key and a
5,776-byte signature. This is not recommended. It gives up the stateful
path, which is where the fivefold to sevenfold size saving comes from, in
exchange for 16 bytes of public key. A node that wants nothing to do with
state can generate a SHRINCS key with the smallest allowed stateful tree
and never use it.

A standardized parameter set (SLH-DSA-SHA2-128s, 7,856 bytes) is not
recommended either. It is 36 percent larger than the SHRINCS stateless
signature, and it would be a second verifier.

## Invoices

**BOLT 11.** Two things break.

Public key recovery goes away. Today the payee's node key is recovered
from the signature, so most invoices do not carry it. No hash-based
signature allows that. The `n` field becomes mandatory, at 48 bytes.

The stateless signature does not fit in a QR code. BOLT 11 is bech32, five
bits per character, so 5,777 bytes of signature is 9,244 characters
(arithmetic). The largest QR code holds 4,296 alphanumeric characters. A
stateful signature does fit: 548 bytes is 877 characters, and about 855
bytes is 1,368. Added to a typical invoice that is a dense but scannable
code.

So BOLT 11 with SHRINCS works only on the stateful path. That is a real
constraint, because invoice signing is where state is hardest to keep:
invoices are often created by replicated or stateless front ends that
share a node key. A node that cannot keep a counter for invoices cannot
issue a BOLT 11 invoice that fits in a QR code.

**BOLT 12.** This is the better fit. An offer is what goes in the QR
code, and an offer is not signed: it names the issuer, by a 48-byte key
here. The invoice is fetched over onion messages and signed there, where
nothing has to fit in a QR code and a 5,777-byte stateless signature is
acceptable. BOLT 12 signs a Merkle root of the TLV fields with BIP 340;
SHRINCS signs the same root instead. The open problem for offers is not
the signature but blinded paths, which need KEM material per hop. That is
item 5 of the pq-sphinx handoff.

Conclusion: no second scheme for invoices. BOLT 12 is the path that works
on either SHRINCS component. BOLT 11 works with stateful signing only, and
it is worth asking whether a post-quantum BOLT 11 should exist at all.

## Rules that follow

1. A Lightning signature is "a SHRINCS signature under the node's 48-byte
   key". Either component is valid. No message says which.
2. Lightning signatures use a non-empty SHRINCS context string, different
   per message type, so that no gossip or invoice signature can be replayed
   as a transaction signature or as each other. The spec's signing
   interface takes a context (its performance tables assume an empty one);
   the exact interface is in the part of the spec that was not read.
3. The node key is not a funding key. Each has its own budget and its own
   state.
4. A node that is unsure of its stateful counter signs statelessly. This is
   the SHRINCS rule, restated because Lightning's backup and restore flows
   make the situation common.
5. Hybrid signing (SHRINCS plus P-521, concatenated) is optional and is a
   hedge against a state-reuse bug, not against a break of SHRINCS. It adds
   about 132 bytes per signature. Whether gossip should allow it is open.

## Open questions

- The exact encoding of the node-identity leaf in the funding tree, and
  whether unannounced channels include it.
- Whether `channel_update` should be signed at all in its current form, or
  batched: one signature over a Merkle root of all of a node's updates
  would cut signing to one operation per refresh and add a 16 to 32 byte
  path per update. This is the largest remaining saving and it needs no new
  cryptography.
- How long a node may stay on the stateless path before it should rotate
  its key, given the size cost to everyone who stores its gossip.
- Stateless signing time on real hardware. Not measured.
