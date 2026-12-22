# ADR-004: The funding proof reveals only the PQC leaf

Date: 2026-12-17. Status: accepted by the owner on 2026-12-18; the
funding tree it assumes has since been replaced (see the addendum). Amends
[ADR-003](003-no-identity-leaf.md): it keeps ADR-003's ruling that there is
no identity leaf and that the funding keys prove control of the output, and
replaces what the announcement reveals and which funding keys sign. Depends
on the base-layer assumptions A1 to A4 of the spec. It no longer depends on
A6.

## Context

Under ADR-003 a `channel_announcement_2` reveals all three leaves of the
funding output's tree by carrying both nodes' P-521 and SHRINCS funding keys,
and the P-521 funding keys sign. The ECC leaf holds `P_agg`, the MuSig2
aggregate of the two P-521 funding keys, and it alone can spend the whole
output. Until that leaf is spent, an unannounced channel's `P_agg` is hidden
behind a hash. An announced channel's is public from the day of
announcement, so an attacker who can compute a P-521 discrete logarithm can
forge the ECC leaf's signature and take the channel's funds without waiting
for a spend. That exposure lasts from the day such an attacker exists until
ECC leaves are disabled, and covers every announced channel at once. It is
argued from how the keys are revealed, not measured. It was open question
Q11.

The SHRINCS funding keys carry no such risk when published: SHRINCS is
hash-based, and its public key reveals nothing an attacker can use against
it (argued from the SHRINCS design, not proven here). The risk is confined
to the P-521 funding keys, and they need not be revealed at all. The PQC
leaf can spend the whole output on its own, so a proof that the two SHRINCS
funding keys signed, together with a proof that their leaf is in the
output's tree, already shows that the two signers control the output.

## Decision

`channel_announcement_2` carries each node's SHRINCS funding key (48 bytes)
and one 64-byte `pqc_leaf_path`: the hash of the combined leaf and the hash
of the ECC leaf, the two siblings on the path from the PQC leaf to the root.
It carries no P-521 funding key. A verifier builds the PQC leaf from the two
SHRINCS keys, as the channel type defines its script, hashes up the path with
the two given hashes, and compares the result with the output's root. The
two SHRINCS funding keys then sign, in every phase. There is no P-521
funding signature and no MuSig2 session for gossip. The two node signatures
stay as ADR-003 has them.

Each SHRINCS funding key signs from a leaf of its tree reserved for
announcements, so that the signature does not spend a leaf the channel
design assigns to a commitment number (Q10). This is a requirement on
pq-lightning-channels, which owns the key's layout. A key whose reserved
leaves are used up signs with SHRINCS's stateless path.

The spec's [funding-key proof](../spec/pq-gossip.md#the-funding-key-proof)
is the normative text.

## Consequences

The P-521 funding keys and `P_agg` are not published by gossip. Each stays
behind two hashes (the ECC leaf's and the combined leaf's) until a spend
reveals it, as for an unannounced channel. A quantum attacker gains nothing
from an announcement that it would not gain from the chain, beyond the two
SHRINCS funding keys and the tie of the channel to two node ids. This is
argued, not proven: it rests on the preimage resistance of the tagged hashes
of A2.

Gossip no longer depends on MuSig2 for P-521 (A6), so Q5 and Q6 stop
blocking it. Q5 still matters to the channel itself, whose ECC leaf uses
MuSig2. The announcement nonces that PR 1371 carries in `channel_ready`,
`splice_locked` and `channel_reestablish` are not used.

Phase one changes. A phase-one verifier must verify SHRINCS funding
signatures, where ADR-002's phase one verified P-521 only. The node
signatures keep ADR-002's phases. The cost is that a phase-one node needs a
SHRINCS verifier from the start. The channel already depends on SHRINCS, so
this adds no new primitive to the node, only to its gossip code.

The announcement grows. Two SHRINCS funding signatures replace one 133-byte
P-521 aggregate. Measured by `cmd/gossipsize`: in phase one,
`channel_announcement_2` is 1,871 bytes with funding signatures from a leaf
at depth 2, 2,321 from a leaf at depth 16, and 12,297 with stateless ones,
against 937 under ADR-003 with the aggregate. One channel announcement and
two updates come to 2,211 bytes in phase one against 1,277 before, 111 MB
for 50,000 channels against 64 MB. In the stateful and hybrid columns of
phase two the announcement shrinks (3,453 bytes hybrid stateful against
4,107), since the P-521 funding signature is gone and the funding
signatures come from a shorter leaf. The depth of 2 is an illustrative
choice that needs the reserved leaf.

A verifier no longer learns that the output is the channel type. It learns
that the two SHRINCS funding keys can spend it through a two-of-two leaf,
which is what the proof needs. The other leaves are hidden, as PR 1371's
`merkle_root_hash` hides a taproot output's script tree. Two colluding nodes
could announce an output that is not a channel; they already could.

The proof needs a reserved announcement leaf in each SHRINCS funding key.
Until pq-lightning-channels defines one, an announcement signs with the
stateless path, which the size tables price.

## Considered and not done

**ADR-003's full reveal.** It needs no reserved leaf and lets a phase-one
verifier check P-521 only, but it publishes `P_agg` for the channel's life.
Kept as the alternative if the owner rejects this record.

**A delegation leaf.** An unspendable leaf committing to an
announcement-only key, which signs the announcement. A broken announcement
key would forge gossip but could not move funds. It is close to ADR-001's
identity leaf, which the owner ruled out, and it costs a leaf on every
channel. This record gets the same separation without changing the funding
tree. [docs/delegation.md](../delegation.md) explores signing and delegation
more widely.

**A zero-knowledge proof of the tree.** A proof that the signers know a tree
with this root would hide the leaves, but this record already hides the
P-521 keys without one. Zero knowledge is worth its cost only for hiding
which output is the channel, which is a separate question
([docs/delegation.md](../delegation.md) says what vetting a proof system
would need).

## Addendum, 2026-12-18: the funding tree has two leaves

This record was written against the three-leaf tree of 2026-12-07. On
2026-12-11 pq-lightning-channels replaced it with two leaves, `funding_ecc`
(`P_agg OP_CHECKSIG`) and `funding_hybrid`, which holds `P_agg` and both
SHRINCS funding keys. There is no pure PQC leaf, so revealing the PQC leaf as
this record says would publish `P_agg`. The decision stands, that gossip
publishes no P-521 funding key and only SHRINCS funding keys sign, but its
mechanism needs `funding_hybrid` to commit to `SHA256(P_agg)` instead of
`P_agg`, which pq-lightning-channels issue 83 asks for. Under that tree the
SHRINCS keys are required for a post-quantum spend but no longer sufficient,
and a verifier cannot check that the announcers hold `P_agg`. The spec, code
and sizes in this repository still follow the three-leaf form until the
amendment in `docs/next.md` step 1 is made.

## Addendum, 2026-12-21: amended by ADR-005

[ADR-005](005-hybrid-leaf-proof.md) makes that amendment. The decision above
stands; what the announcement reveals, and what the proof shows, are now as
ADR-005 says.
