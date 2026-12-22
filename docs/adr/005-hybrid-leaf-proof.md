# ADR-005: The funding proof reveals the hybrid leaf, with `P_agg` hashed

Date: 2026-12-21. Status: accepted 2026-12-21 by the owner's ruling on part
1 of
[pq-lightning-channels issue 83](https://github.com/Roasbeef/pq-lightning-channels/issues/83).
Amends [ADR-004](004-pqc-leaf-proof.md): it keeps that record's decision,
that gossip publishes no P-521 funding key and only the SHRINCS funding keys
sign, and replaces its mechanism. Depends on assumptions A1 to A4 of the
spec, and on pq-lightning-channels making the change to its funding tree.

## Context

ADR-004 reveals a leaf that holds only the two SHRINCS funding keys. The
channel type has had no such leaf since 2026-12-11. Its funding tree has two
leaves, an ECC leaf and a hybrid leaf, and the hybrid leaf held `P_agg`, the
aggregate of the two P-521 funding keys. A verifier could not rebuild it
without being told the key that ADR-004 hides.

The owner has now ruled that the hybrid leaf commits to `SHA256(P_agg)`:

    funding_ecc:    <P_agg> OP_CHECKSIG
    funding_hybrid: OP_DUP OP_SHA256 <SHA256(P_agg)> OP_EQUALVERIFY OP_CHECKSIGVERIFY
                    <pq_funding_1> OP_CHECKSIGVERIFY
                    <pq_funding_2> OP_CHECKSIG
    funding_root  = branch(ecc(funding_ecc), pqc(funding_hybrid))

`P_agg` appears only in the witness of a spend.

## Decision

`channel_announcement_2` reveals `funding_hybrid`. Besides the two SHRINCS
funding keys, unchanged, it carries two 32-byte records in the signed range:

- `ecc_leaf_hash` (type 20), the leaf hash of `funding_ecc`, in place of the
  64-byte `pqc_leaf_path`;
- `agg_key_hash` (type 22, a placeholder), which is `SHA256(P_agg)`.

A verifier rebuilds `funding_hybrid`, hashes it with `ecc_leaf_hash`, and
compares the result with the output's root. The channel type orders the two
SHRINCS keys in the script as byte strings, lesser first, and the
announcement orders them by node id, so the verifier sorts them.

Who signs, the reserved announcement leaves and the stateless fallback stay
as ADR-004 has them. The spec's
[funding-key proof](../spec/pq-gossip.md#the-funding-key-proof) is the
normative text.

## Consequences

**The proof shows less than ADR-004 claimed.** ADR-004's leaf could spend the
output by itself, so two signatures showed that the announcers could move the
funds. `funding_hybrid` also needs a signature under `P_agg`. The proof now
shows that both announcing SHRINCS keys must approve every spend through
`funding_hybrid`. It does not show that:

- the announcers can spend the output. A verifier cannot check that they
  hold `P_agg`'s secret, or that `agg_key_hash` is the hash of a key at all;
- they must approve every spend. `funding_ecc` needs no SHRINCS key, so until
  ECC leaves are disabled whoever can sign for `P_agg` can move the output
  without them;
- the hidden sibling is `<P_agg> OP_CHECKSIG`, or uses the same `P_agg`. It
  could be another script, a leaf of the PQC version, or a branch over
  several leaves.

Once ECC leaves are disabled, no spend is possible without both announcing
keys only if the hidden sibling is an ECC-version leaf. A verifier cannot see
that, so it is a limit of the proof, and not one that disabling ECC leaves
removes.

**`P_agg` stays hidden until a spend.** It is behind `agg_key_hash` and
`ecc_leaf_hash`. This rests on the preimage resistance of SHA-256 over a
high-entropy key, and is argued, not proven. Any spend reveals `P_agg`:
through `funding_ecc` in the script, through `funding_hybrid` in the witness.

**The hiding is best effort.** Both channel peers know `P_agg`, and either can
publish it. The announcement keeps the key from an attacker who has only
gossip and the chain. Only disabling ECC leaves removes the risk of a known
`P_agg`.

**Every splice needs fresh P-521 funding keys.** ADR-004 asked for them after
a spend through the ECC leaf. A splice spends the old output through one leaf
or the other, and both reveal `P_agg`, so the requirement on
pq-lightning-channels covers every splice.

**Size.** Two 32-byte records take 2 bytes more than one 64-byte record.
Measured by `cmd/gossipsize`: `channel_announcement_2` in phase one is 1,873
bytes with funding signatures from a leaf at depth 2 and 12,299 with
stateless ones, against 1,871 and 12,297.
`announcement_signatures_2` does not change.

**On chain.** Hashing `P_agg` adds 36 bytes to each spend through
`funding_hybrid` (arithmetic in issue 83, not measured).

## Considered and not done

**Revealing `P_agg`.** A verifier could then check both leaves, and so the
whole tree. It publishes the key for the channel's life, which ADR-004
decided against.

**A leaf of the two SHRINCS keys alone.** It would restore ADR-004's
argument, but the owner removed it from the channel type on 2026-12-11.

**Giving both leaves only as leaf hashes.** The scripts would not have to
change, and `P_agg` would stay hidden. But a verifier would see two opaque
hashes and could not tell that the announcing SHRINCS keys are in the output.
Anyone could copy the hashes from an announcement and sign with keys of their
own. The sibling can be a bare leaf hash, and is; the leaf that holds the
SHRINCS keys has to be rebuilt.

**One 64-byte record for both hashes.** It saves 2 bytes, but joins two
unrelated values in one field.
