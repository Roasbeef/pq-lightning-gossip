# ADR-001: Prove ownership of the funding output with an identity leaf

Date: 2026-12-07. Status: superseded by [ADR-003](003-no-identity-leaf.md)
on 2026-12-07, before it was accepted. The text below is as proposed and is
kept as the record; the spec no longer contains the identity leaf. Depends on
the base-layer assumptions A1 to A7 of the spec as they were then.

## Context

A channel announcement has to show that the two nodes it names own an
unspent output. Gossip version 2 ([BOLTs PR 1371](https://github.com/lightning/bolts/pull/1371))
does this with one MuSig2 signature: either a 3-of-3 under the two node
keys and the taproot output key, or a 4-of-4 under the two node keys and
two funding keys whose aggregate it checks against the output key.

The output type proposed in
[Delving 3338](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)
has no key path and no secp256k1. Its output is the root of a tree of
scripts, so there is no output key to anchor PR 1371's proof to. The
nearest adaptation would reveal the ECC leaf and verify a 4-of-4 MuSig2
signature over P-521. MuSig2 is not specified for P-521, and the Delving
thread notes that the 521-bit group order makes nonce derivation awkward.
SHRINCS has no aggregation at all, so in phase two the same proof would
need four SHRINCS signatures, two of them from funding keys that already
spend their stateful budget on commitment updates.

The channel design in pq-lightning-channels (`docs/design.md`, "The
funding output") already reserves a third leaf for this purpose, next to
the PQC leaf, and leaves its encoding to this repository.

## Decision

Every funding output of the channel type carries one identity leaf, at the
PQC leaf version:

    id_commitment = H_tag("lightning/funding_identity",
                          node_id_1 || node_id_2 || identity_salt)
    identity_script = OP_RETURN <id_commitment>

`identity_salt` is 32 random bytes, fresh for every funding output. The
leaf is present from the channel type's first version, in every channel,
announced or not.

`channel_announcement_2` carries the two identity records, the salt and the
Merkle path from the leaf to the root, and no funding keys. A verifier
computes the node ids, the leaf and the root, compares the root with the
output on chain, and checks one signature from each node. Funding keys do
not sign gossip.

The spec's identity leaf section was the normative text, and has been
removed.

## Consequences

The proof needs no aggregation and no nonce exchange, so it works the same
way with P-521 in phase one and with SHRINCS in phase two. A phase-two
announcement carries two signatures, where any proof with funding-key
signatures carries four.

`announcement_signatures_2` becomes one message each way with one
signature. The MuSig2 nonce TLVs in `channel_ready`, `splice_locked` and
`channel_reestablish` are not needed.

A phase-one announcement is larger than PR 1371's: 667 bytes against 259
(computed, `scripts/sizes.py`), mostly the two identity records and the
second signature.

A spend through the PQC leaf carries one more 32-byte path hash, since the
PQC leaf sits one level deeper. A spend through the ECC leaf is unchanged.

Because the salt is published only in an announcement, an unannounced
channel's leaf cannot be linked to its owners, and announced and
unannounced channels look the same on chain. An unannounced channel can be
announced later without a splice.

The channel specification has to carry the salt and both identity records
when a funding output is built. That is a requirement on
pq-lightning-channels.

The leaf proves that the output's creator named the two nodes, not that the
nodes agreed, so the two node signatures stay. Neither this proof nor PR
1371's shows that the output is a working channel.

## Considered and not done

**PR 1371's 4-of-4 MuSig2, on P-521.** Smaller in phase one, but it needs a
MuSig2 for P-521 that does not exist, it signs with funding keys, it is
anchored to an ECC leaf that may be disabled, and it cannot carry over to
SHRINCS.

**Signatures from the two funding keys, as in BOLT 7.** Works with any
scheme, but costs two more signatures per announcement and spends the
funding keys' stateful budget on gossip.

**An unsalted commitment.** Lets anyone test pairs of public node ids
against a leaf hash revealed in a force close, which would expose the
owners of unannounced channels.

**The identity leaf in announced channels only.** Makes announced and
unannounced outputs differ in tree shape, visible whenever the PQC leaf is
spent, and turns a later announcement into a splice.

**A commitment outside the tree,** for example an `OP_RETURN` output in the
funding transaction. Costs block space in every funding transaction, is
visible on chain, and is lost when the channel is spliced in a transaction
that does not repeat it.

**The ECC leaf version for the identity leaf.** Its meaning may change when
ECC leaves are disabled. The PQC version is the one that will stay
defined.
