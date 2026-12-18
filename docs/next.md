# Current handoff

Rewritten 2026-12-18, when ADR-004 was accepted and pull request 21 merged.
The baseline is `main` after that merge. Check it with `git log -1 main` and
`git status`; do not assume. `make check` exited 0 on the branch before the
merge, and `make lean` exited 0 on 2026-12-17 after the last change to the
model. CI was not checked.

## Where it is

The repository holds an analysis, a draft spec, four decision records, a Go
package `pqgossip` with the wire encodings of the spec's messages, a size
tool `cmd/gossipsize`, and a Lean model of the encodings. The protocol is not
implemented: there is no signing, no verification and no gossip logic.
Nothing about the design's security is proven.

| Piece | Where | State |
|---|---|---|
| Signature analysis | [signatures.md](signatures.md) | SHRINCS, with P-521 first; two-phase plan. Addendum of 2026-12-17 for ADR-004. |
| Spec | [spec/pq-gossip.md](spec/pq-gossip.md) | Draft 0, a delta on BOLTs PR 1371. Funding-key proof revised for ADR-004. |
| Decision records | [adr/](adr/README.md) | 001 superseded; 002 and 003 proposed; 004 accepted 2026-12-18. |
| Delegation analysis | [delegation.md](delegation.md) | Epoch certificates for the node key and the KEM keys. Analysis only, no ADR. |
| Wire encoding | `*.go`, [wire encoding](wiki/implementation/wire-encoding.md) | Every message encodes and decodes; scheme checks on funding signatures. |
| Size tool | `cmd/gossipsize`, [size tool](wiki/implementation/size-tool.md) | Prints every size table in the spec; `make check` compares them. |
| Lean model | [formal/lean/README.md](formal/lean/README.md) | Encodings only: round trip, canonical decoding, injectivity, length, size tables by `#guard`, verification counts. Run by `make lean`, not by `make check`. |
| Wiki | [index.md](index.md) | Concept, scheme, implementation and source pages; [open questions](wiki/open-questions.md) Q1 to Q21. |

## What ADR-004 settled

The owner accepted [ADR-004](adr/004-pqc-leaf-proof.md) on 2026-12-18. Do
not reopen it without a new ADR.

- `channel_announcement_2` reveals only the PQC leaf: each node's 48-byte
  SHRINCS funding key (types 12 and 14) and `pqc_leaf_path` (type 20), the
  hashes of the combined leaf and the ECC leaf, 64 bytes. A verifier computes
  `root' = BranchHash(BranchHash(PqcLeaf(k1, k2), combined), ecc)` and
  compares it with the output's root.
- Only the SHRINCS funding keys sign the announcement (scheme `0x02`, types
  246 and 248, required), in every phase. There is no P-521 funding
  signature and no MuSig2 for gossip. The Go decoder rejects any other
  scheme in 246, 248 and in `announcement_signatures_2` type 10, and each
  check has a test that fails without it.
- No P-521 funding key is published by gossip. The hiding rests on the
  preimage resistance of the leaf hashes, and holds only if a new output
  after a spend through the ECC leaf uses fresh P-521 keys.
- Signer rules: sign from a leaf reserved for announcements, or statelessly;
  never two signatures from one leaf; record a leaf as used before releasing
  a signature; sign statelessly when unsure which leaves are used, as after
  a restore; a changed signed range is a new announcement.

The cost is size. From `cmd/gossipsize`:

| Measure | Before (ADR-003) | Now (ADR-004) |
|---|---:|---:|
| `channel_announcement_2`, phase one | 937 | 1,871 |
| `announcement_signatures_2`, phase one | n/a | 785 |
| Funding-proof bytes, leaf at depth 2 | 136 | 1,304 |
| Per channel, phase one (one announcement, two updates) | 1,277 | 2,211 |
| 50,000 channels, phase one | 64 MB | 111 MB |

The phase-one figures assume an announcement leaf at depth 2 in each
SHRINCS funding key, which is this repository's assumption, not a layout
anyone has fixed. At depth 16 the announcement is 2,321 bytes; with
stateless funding signatures it is 12,297. The largest message is 23,855
bytes (hybrid, stateless), against a limit of 65,535.

## Rulings in force

| Ruling | Date | Home |
|---|---|---|
| There is no identity leaf in the funding tree. | 2026-12-07 | ADR-003 |
| A node learns a peer's keys from gossip, in the P-521 phase too; the requirement on pq-bolt-noise is withdrawn. | 2026-12-07 | `docs/log.md`, the owner direction source page |
| The announcement reveals only the PQC leaf, and only the SHRINCS funding keys sign. | 2026-12-18 | ADR-004 |
| SHRINCS stateful signing is deterministic (`PRF_msg_sf` has no random input). A fact of the specification at the pinned commit, not a ruling; it need not be checked again. | 2026-12-17 | `docs/log.md`, the SHRINCS source page |

## The delegation analysis, where it stands

[delegation.md](delegation.md) is an analysis, not a proposal. Its design:
once an epoch (2,016 blocks, illustrative) the identity SHRINCS key signs a
certificate naming a short-lived SHRINCS gossip key and separate onion and
transport KEM keys, and the gossip key signs that epoch's messages.

- Leaves come from content, not a counter. The certificate's is `e - e_0`,
  with `e = floor(height / 2016)` and `e_0` one origin epoch for the
  protocol. A gossip message's is `2 * (height - epoch_start) + kind`, with
  one batch and one node announcement per block.
- No signing state on disk, under three rules that are argued and not
  tested: a protocol-wide origin epoch, reissues on the stateless path, and
  waiting for a new block after a restart, with the highest signed height
  kept in memory.
- Signatures: 725 bytes at depth 12 for the gossip key, against 789 for a
  depth-16 node key; the certificate 660 bytes at depth 8 (about ten years
  of epochs) or 693 at depth 10 (about 39 years, arithmetic).
- Not covered: the node signatures of `channel_announcement_2`, unbatched
  updates of unannounced channels, and invoices still need the identity key.
- Open in it: where the certificate travels (`node_announcement_2`, each
  batch, the handshake), how a verifier treats equivocation, the epoch
  length, and whether onion-key rotation breaks long-lived blinded paths,
  which depends on pq-sphinx's route blinding and was not checked.

It also records what a zero-knowledge proof of output ownership would add
(hiding which output is the channel) and the criteria for vetting one. That
is a separate research track; nothing depends on it.

## Deliberately open

| Item | Blocks | Tracked |
|---|---|---|
| Whether to propose epoch certificates | ADR-002's phase rules, KEM rotation, Q13 | Q21 |
| ADR-002 (hashed node id, scheme byte, two phases) | Node identity, signature and phase rules, test vectors | Q1, issue 6 |
| ADR-003, as amended by ADR-004 | Its status only; ADR-004 already governs the proof | Q2 |
| Five decoding rules the Lean model had to choose | The spec's verifier rules | Issue 18 |
| The P-521 signature algorithm and encoding | Every phase-one size (133 bytes assumed) | Issue 8 |
| The base layer's hashing, leaf versions and witness version (A1 to A3), and the PQC script and tree shape (A4) | Test vectors, the root computation | Issues 5 and 10 |
| Which leaves of a SHRINCS funding key are reserved for announcements | Stateful funding signatures; until then, the stateless path | Requirement on pq-lightning-channels |
| Whether SHRINCS changes before it is final | Node ids commit to a SHRINCS key from phase one | Issue 9 |
| When and how the P-521 cutover happens | Phase two | Issue 7 |
| Batching in phase two, and how queries fetch a batch | Phase-two sizes | Issue 15 |
| Message types or a feature bit | Deployment | Issue 16 |
| Where a routing node keeps its SHRINCS counter | Stateful node signing; delegation would remove most of it | Issue 13 |
| Identity record rotation | Recovery from a leaked node key | Issue 12 |
| One KEM key or two, and suite identifiers | `kem_keys` lengths | Issue 11 |
| Signing time on real hardware | Whether stateless signing is practical | Issue 14 |

Issues 1 (MuSig2 on P-521), 2 (no leaf for an announcement) and 3 (P-521
funding keys published for a channel's lifetime) are answered by ADR-004:
1 and 3 no longer apply to gossip, and 2 became the reserved-leaf
requirement below. They are still open on GitHub.

## Requirements on other repositories

pq-lightning-channels must:

- define the PQC leaf's script and leaf version as a function of the two
  SHRINCS funding keys, and the tree's shape (A4);
- reserve leaves in each SHRINCS funding key for announcements, apart from
  the commitment leaves, one per announcement of the key. Its merged
  closing-leaf layout (pull request 38, `Join(Balanced(d), Unbalanced(c-1))`
  in `pqsig/closing.go`, built on btcd's typed tree layouts) is the natural
  place: announcement leaves near the root, like closing leaves;
- use fresh P-521 funding keys for a new output after a spend through the
  ECC leaf.

None of these has been sent to that repository yet.

pq-sphinx must assign suite identifiers, which `kem_keys` uses, and, if
epoch certificates go ahead, accept KEM keys that rotate per epoch.
pq-bolt-noise would carry a certificate in the handshake for an unannounced
node.

## What was not read or not settled

- BIP 340, 341 and 360 were recalled for A1 and A2, not re-read.
- The rewritten pq-lightning-channels design was not read in full; the
  three-leaf tree and "leaf n signs commitment n" come from the owner.
- btcsuite/btcd PR 2707 was read for signing determinism, not run here.
- The Lean model has no SHA-256, P-521 or SHRINCS: it does not check
  signatures, node ids, their order, the root computation, the batch root
  fold, `kem_keys` suite lengths or UTF-8 of the alias.
- No test vectors exist; none can until the P-521 algorithm and the base
  layer's hashing are fixed.
- How a legacy `node_announcement`'s TLV is tied to an identity record's
  node id is not specified.
- Signing times were not measured.

## What to do next

1. Close issues 1, 2 and 3 with a pointer to ADR-004. Exit: each is closed
   with a comment naming what replaced it.
2. Send pq-lightning-channels the three requirements above, as an issue
   there. Exit: the issue exists; later, that repository's spec defines the
   PQC leaf, the reserved announcement leaves and the fresh-key rule, and
   A4 here cites it.
3. Fix the announcement leaf depth once step 2 settles. Exit: the size
   tool's `announcementLeafDepth` matches that layout, the tables are
   regenerated, and `make check` and `make lean` exit 0.
4. Settle the five remaining decoding rules of issue 18 in the spec, then
   align the Lean model's choices. Exit: the spec states each rule, the
   table in `docs/formal/lean/README.md` agrees, and `make lean` exits 0.
5. Owner decision on epoch certificates (Q21). Exit: either an ADR-005 that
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
