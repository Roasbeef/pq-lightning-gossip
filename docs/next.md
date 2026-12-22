# Current handoff

Rewritten 2026-12-18, when ADR-004 was accepted, and amended 2026-12-21, when
[ADR-005](adr/005-hybrid-leaf-proof.md) moved the funding proof to the
two-leaf funding tree. The baseline is `main` after that change merges. Check
it with `git log -1 main` and `git status`; do not assume. `make check` and
`make lean` exited 0 on 2026-12-21. The repository has no CI.

## Read first: the funding proof depends on a change in pq-lightning-channels

The owner ruled on 2026-12-21, on part 1 of pq-lightning-channels
[issue 83](https://github.com/Roasbeef/pq-lightning-channels/issues/83), that
the hybrid funding leaf commits to `SHA256(P_agg)`:

    funding_ecc:    <P_agg> OP_CHECKSIG
    funding_hybrid: OP_DUP OP_SHA256 <SHA256(P_agg)> OP_EQUALVERIFY OP_CHECKSIGVERIFY
                    <pq_funding_1> OP_CHECKSIGVERIFY
                    <pq_funding_2> OP_CHECKSIG
    funding_root  = branch(ecc(funding_ecc), pqc(funding_hybrid))

The spec, Go, Lean and size tables here follow that tree. pq-lightning-channels
at `5a93592` (its `main`, read 2026-12-21) does not yet: FO3 of its document 3
still has `P_agg` itself in `funding_hybrid`. Until its change lands, an
announcement as specified here does not match the channel type as specified
there. If the script lands in any other form, `HybridLeaf` in the
[spec](spec/pq-gossip.md#the-funding-key-proof) has to change with it.

The proof also shows less than ADR-004 said. Both announcing SHRINCS keys
must approve every spend through `funding_hybrid`, but they cannot spend
alone, and a verifier cannot check who holds `P_agg` or what `ecc_leaf_hash`
hides. The spec's section on
[what the proof shows](spec/pq-gossip.md#what-the-proof-shows-and-what-it-does-not)
has the limits. Do not describe the proof as showing that the announcers can
spend the output.

## Where it is

The repository holds an analysis, a draft spec, five decision records, a Go
package `pqgossip` with the wire encodings of the spec's messages, a size
tool `cmd/gossipsize`, and a Lean model of the encodings. The protocol is not
implemented: there is no signing, no verification and no gossip logic.
Nothing about the design's security is proven.

| Piece | Where | State |
|---|---|---|
| Signature analysis | [signatures.md](signatures.md) | SHRINCS, with P-521 first; two-phase plan. Addendum of 2026-12-17 for ADR-004. |
| Spec | [spec/pq-gossip.md](spec/pq-gossip.md) | Draft 0, a delta on BOLTs PR 1371. Funding-key proof revised for ADR-005. |
| Decision records | [adr/](adr/README.md) | 001 superseded; 002 and 003 proposed; 004 accepted 2026-12-18; 005, which amends it, accepted 2026-12-21. |
| Delegation analysis | [delegation.md](delegation.md) | Epoch certificates for the node key and the KEM keys. Analysis only, no ADR. |
| Wire encoding | `*.go`, [wire encoding](wiki/implementation/wire-encoding.md) | Every message encodes and decodes; scheme checks on funding signatures. |
| Size tool | `cmd/gossipsize`, [size tool](wiki/implementation/size-tool.md) | Prints every size table in the spec; `make check` compares them. |
| Lean model | [formal/lean/README.md](formal/lean/README.md) | Encodings only: round trip, canonical decoding, injectivity, length, size tables by `#guard`, verification counts. Run by `make lean`, not by `make check`. |
| Wiki | [index.md](index.md) | Concept, implementation and source pages; [open questions](wiki/open-questions.md) Q1 to Q22. |

## What ADR-004 and ADR-005 settled

The owner accepted [ADR-004](adr/004-pqc-leaf-proof.md) on 2026-12-18 and
[ADR-005](adr/005-hybrid-leaf-proof.md) on 2026-12-21. Do not reopen them
without a new ADR.

- The announcement reveals only the hybrid leaf, as `agg_key_hash` and the
  two SHRINCS funding keys, and gives the ECC leaf as `ecc_leaf_hash`. Only
  the SHRINCS funding keys sign it, in every phase
  ([the spec](spec/pq-gossip.md#the-funding-key-proof)).
- No P-521 funding key is published by gossip. The hiding rests on the
  preimage resistance of SHA-256 over a high-entropy key, and holds only if
  no earlier spend revealed the same `P_agg`. Any spend reveals it.
- Signer rules: sign from a leaf reserved for announcements, or statelessly;
  never two signatures from one leaf; record a leaf as used before releasing
  a signature; sign statelessly when unsure which leaves are used, as after
  a restore; a changed signed range is a new announcement.

The cost is size. From `cmd/gossipsize`:

| Measure | Before (ADR-003) | Now (ADR-005) |
|---|---:|---:|
| `channel_announcement_2`, phase one | 937 | 1,873 |
| `announcement_signatures_2`, phase one | n/a | 785 |
| Funding-proof bytes, leaf at depth 2 | 136 | 1,306 |
| Per channel, phase one (one announcement, two updates) | 1,277 | 2,213 |
| 50,000 channels, phase one | 64 MB | 111 MB |

The phase-one figures assume an announcement leaf at depth 2 in each
SHRINCS funding key, which is this repository's assumption, not a layout
anyone has fixed. At depth 16 the announcement is 2,323 bytes; with
stateless funding signatures it is 12,299. The largest message is 23,857
bytes (hybrid, stateless), against a limit of 65,535.

## Rulings in force

| Ruling | Date | Home |
|---|---|---|
| There is no identity leaf in the funding tree. | 2026-12-07 | ADR-003 |
| A node learns a peer's keys from gossip, in the P-521 phase too; the requirement on pq-bolt-noise is withdrawn. | 2026-12-07 | `docs/log.md`, the owner direction source page |
| Gossip publishes no P-521 funding key, and only the SHRINCS funding keys sign for the funding output. | 2026-12-18 | ADR-004 |
| The hybrid funding leaf commits to `SHA256(P_agg)`, and the announcement reveals that leaf. | 2026-12-21 | pq-lightning-channels issue 83, part 1; ADR-005 |
| The onion KEM key and the transport KEM key are separate key pairs. | 2026-12-21 | pq-bolt-noise ADR-004; the spec's KEM keys section |
| SHRINCS stateful signing is deterministic (`PRF_msg_sf` has no random input). A fact of the specification at the pinned commit, not a ruling; it need not be checked again. | 2026-12-17 | `docs/log.md`, the SHRINCS source page |

## The delegation analysis, where it stands

[delegation.md](delegation.md) is an analysis, not a proposal. Once an epoch
the identity SHRINCS key signs a certificate naming a short-lived gossip key
and the KEM keys, which removes most signing state. Its open points are in
its last section. Nothing depends on it, nor on its notes about hiding which
output is the channel with a zero-knowledge proof.

## Deliberately open

| Item | Blocks | Tracked |
|---|---|---|
| Whether to propose epoch certificates | ADR-002's phase rules, KEM rotation, Q13 | Q21 |
| ADR-002 (hashed node id, scheme byte, two phases) | Node identity, signature and phase rules, test vectors | Q1, issue 6 |
| ADR-003, as amended by ADR-004 and ADR-005 | Its status only; ADR-005 already governs the proof | Q2 |
| Five decoding rules the Lean model had to choose | The spec's verifier rules | Issue 18 |
| The P-521 signature algorithm and encoding | Every phase-one size (133 bytes assumed; pq-lightning-channels provisionally uses 132) | Issue 8 |
| The base layer's hashing, leaf versions and witness version (A1 to A3), and the PQC script and tree shape (A4) | Test vectors, the root computation | Issues 5 and 10 |
| Whether a splice through `funding_hybrid` needs fresh P-521 funding keys | Hiding `P_agg` for a spliced channel | Q22 |
| Which leaves of a SHRINCS funding key are reserved for announcements | Stateful funding signatures; until then, the stateless path | pq-lightning-channels issues 1 and 83 |
| Whether SHRINCS changes before it is final | Node ids commit to a SHRINCS key from phase one | Issue 9 |
| When and how the P-521 cutover happens | Phase two | Issue 7 |
| Batching in phase two, and how queries fetch a batch | Phase-two sizes | Issue 15 |
| Message types or a feature bit | Deployment | Issue 16 |
| Where a routing node keeps its SHRINCS counter | Stateful node signing; delegation would remove most of it | Issue 13 |
| Identity record rotation | Recovery from a leaked node key | Issue 12 |
| Suite identifiers for onion and transport suites (separate keys settled 2026-12-21) | `kem_keys` lengths | Issue 11 |
| Signing time on real hardware | Whether stateless signing is practical | Issue 14 |

Issues 1 (MuSig2 on P-521), 2 (no leaf for an announcement) and 3 (P-521
funding keys published for a channel's lifetime) are answered by ADR-004:
1 and 3 no longer apply to gossip, and 2 became the reserved-leaf
requirement below.

## Requirements on other repositories

pq-lightning-channels must:

- make `funding_hybrid` commit to `SHA256(P_agg)` instead of `P_agg` (ruled
  2026-12-21);
- reserve leaves in each SHRINCS funding key for announcements, apart from
  the commitment leaves, one per announcement of the key. Its merged
  closing-leaf layout (pull request 38, `Join(Balanced(d), Unbalanced(c-1))`
  in `pqsig/closing.go`, built on btcd's typed tree layouts) is the natural
  place: announcement leaves near the root, like closing leaves;
- use fresh P-521 funding keys for a new output after a spend through the
  ECC leaf. Whether a spend through `funding_hybrid` needs the same is Q22,
  and has not been asked for.

All three were filed on 2026-12-18 as pq-lightning-channels
[issue 83](https://github.com/Roasbeef/pq-lightning-channels/issues/83).
Issue 1 there tracks the announcement leaves.

Suite identifiers for `kem_keys` must cover pq-sphinx's and pq-bolt-noise's
suites; who assigns them is open (issue 11). If epoch certificates go ahead,
both must accept KEM keys that rotate per epoch.
pq-bolt-noise would carry a certificate in the handshake for an unannounced
node.

## What was not read or not settled

- BIP 340, 341 and 360 were recalled for A1 and A2, not re-read.
- The rewritten pq-lightning-channels design was not read in full. Sections
  2, 3 and 9 of its document 3 were read on 2026-12-21; "leaf n signs
  commitment n" is rule LF1 of its document 2.
- btcsuite/btcd PR 2707 was read for signing determinism, not run here.
- The Lean model has no SHA-256, P-521 or SHRINCS: it does not check
  signatures, node ids, their order, the root computation, the batch root
  fold, `kem_keys` suite lengths or UTF-8 of the alias.
- No test vectors exist; none can until the P-521 algorithm and the base
  layer's hashing are fixed.
- How a legacy `node_announcement`'s TLV is tied to an identity record's
  node id is not specified.
- Signing times were not measured.
- Neither the Go package nor the Lean model computes `HybridLeaf` or the
  funding root, so the sort of the two SHRINCS keys is stated in the spec and
  not tested.

## What to do next

1. **Follow the hashed `funding_hybrid` into pq-lightning-channels' spec**
   (issue 83, part 1). Exit: its document 3, FO3, has the script above, and
   the spec's A4 and reference 7 cite the commit; or `HybridLeaf` is changed
   to what landed.
2. Settle Q22 with pq-lightning-channels, and follow parts 2 and 3 of issue
   83: the reserved announcement leaves and the fresh-key rule. Exit: the
   spec cites its rules for both, and Q22 is settled.
3. Fix the announcement leaf depth once step 2 settles. Exit: the size
   tool's `announcementLeafDepth` matches that layout, the tables are
   regenerated, and `make check` and `make lean` exit 0.
4. Settle the five remaining decoding rules of issue 18 in the spec, then
   align the Lean model's choices. Exit: the spec states each rule, the
   table in `docs/formal/lean/README.md` agrees, and `make lean` exits 0.
5. Owner decision on epoch certificates (Q21). Exit: either a new ADR that
   reworks ADR-002's phases around certificates, with the spec, Go, Lean
   and sizes changed together, or a dated note in `docs/delegation.md` that
   it is not pursued.
6. Owner rulings on ADR-002 and ADR-003. Exit: each status says accepted or
   rejected, with a dated note.
7. When the base layer publishes BIP text, replace A1 to A6 with citations
   and write test vectors for the node id and the root computation. Exit: a
   vectors file and a check that recomputes it.
8. Decide batching for phase two and specify how queries fetch a batch.
   Exit: the batching section has no "not specified".

Gates: `make check` (format, vet, tests, link check, size tables) before
anything is called done, and `make lean` after any change to the model or to
a size.
