# Current handoff

Updated 2026-12-09 by a lint pass over every document, against `main` at
`1648b34` (the merge of the Lean model, pull request 17). The draft was first
written 2026-12-07; the two owner rulings of that day, the wiki layer, the
expanded README and the Lean model are all in `main`. `git status` and
`git log origin/main..main` are the check; do not assume.

## Where it is

The repository holds an analysis, a draft spec and three decision records
(ADR-001 is superseded), a Go package, `pqgossip`, with the wire encodings of
the spec's messages, a size tool, `cmd/gossipsize`, and a Lean model. There is
an encoding but no implementation of the protocol (no signing, no verification,
no gossip logic), and nothing about the design's security is proven. See
[the wire encoding](wiki/implementation/wire-encoding.md).

- [signatures.md](signatures.md): which signature scheme gossip and
  invoices should use (SHRINCS, with P-521 first), corrected after a full
  read of the SHRINCS specification, and the two-phase plan: what phase one
  keeps and gives up.
- [spec/pq-gossip.md](spec/pq-gossip.md): draft 0, a delta on BOLTs PR 1371
  covering node identity, the signature field and phase rules, KEM keys in
  `node_announcement_2`, the funding-key proof, the four messages, optional
  `channel_update_2` batching, sizes, invoices and open questions.
- [adr/](adr/README.md): ADR-001 (identity leaf, superseded by ADR-003),
  ADR-002 (two-phase signatures and the hashed node id) and ADR-003 (no
  identity leaf), all proposed or superseded.
- [formal/lean/README.md](formal/lean/README.md): a Lean 4 model (toolchain
  `leanprover/lean4:v4.36.0`, no Mathlib) of the five messages as encoders
  and decoders over bytes. Machine checked by `make lean`: for each message
  a round trip, canonical decoding, injectivity and an encoded-length
  formula, and the spec's size tables recomputed by encoding concrete
  messages and compared by `#guard` with the numbers `cmd/gossipsize` prints. It also bounds
  the signature verifications for one `channel_announcement_2` (P-521 at
  most 4, SHRINCS at most 4 in phase two). The headline theorems depend only
  on `propext`, `Classical.choice` and `Quot.sound`. It covers encodings
  only: no hash, no P-521, no SHRINCS, so nothing about signatures, node ids
  or `FundingRoot`, and nothing about the design's security. `make lean`
  took about 15 seconds on a clean build and is not part of `make check`.
- [`cmd/gossipsize`](wiki/implementation/size-tool.md): prints every size
  table in the spec, each size the length of a message that was built and
  serialized, and the PR 1371 column from lnd's own `lnwire` types. It replaced
  the Python script `scripts/sizes.py` on 2026-12-09; the output of the two was
  byte-identical on one run, so no number in the spec changed. `make check`
  runs the Go format, vet and test gates, the link check, and confirms the
  spec's tables are the tool's current output.

## Formal model, and what it found

`make lean` builds the model in `docs/formal/lean/` and prints the axioms of
the headline theorems. The model found no disagreement between the spec's
size tables and the numbers `cmd/gossipsize` prints (checked against the
earlier Python script when the model was written). It found places where the spec leaves a
decoding rule undecided, so the model had to choose. Seven corrections to
the spec follow from them and are tracked in
[issue 18](https://github.com/Roasbeef/pq-lightning-gossip/issues/18): the
length of a scheme `0x01` node signature, an upper bound on scheme `0x02`
and the SHRINCS half of `0x03`, the scheme byte of a funding signature field
that is not the expected one, the valid lengths of the P-521 contribution in
`announcement_signatures_2`, whether a phase-two verifier after the cutover
still verifies a hybrid's P-521 half, the order of the "ignore" rules and
verification for scheme `0x01`, and the two PR 1371 points (`disable_flags`
as one byte, and two encodings of one update when a default is written).
Each is open until the spec states the rule. The model's choices are listed
in the README's table.

## Proposed, for the owner to rule on

These are proposals, not rulings. Each has an ADR except the last.

- A node id is a 32-byte hash of an identity record holding the P-521 key
  and the SHRINCS key, both committed from the node's creation (ADR-002).
- Every signature is a scheme byte and a signature; `0x03` is a hybrid with
  the P-521 half first so that phase-one verifiers can check it (ADR-002).
- A phase-two verifier that has accepted a SHRINCS-bearing message from a
  node ignores that node's P-521-only messages (ADR-002).
- A channel announcement reveals the funding tree's three leaves as the two
  nodes' funding keys, a verifier recomputes the root, and the funding keys
  and the two nodes sign (ADR-003, recording the owner's ruling).
- Batching of `channel_update_2` is recommended for phase two, with
  verification specified from phase one.

## Rulings applied

Two owner rulings of 2026-12-07 are applied in the spec, the size script,
`signatures.md` and the ADRs.

- There is no identity leaf. ADR-001 is superseded by ADR-003, and the
  requirement it put on pq-lightning-channels is withdrawn.
- A node learns a peer's keys from gossip, in the P-521 phase as well, and
  today's `node_announcement` can carry the new keys in a TLV. The
  requirement on pq-bolt-noise is withdrawn. The one case left, a node that
  was never announced and is reached by URI, is an open question.

The identity record and the node id built from it were not affected by
either ruling.

## Deliberately open

The spec's [Open questions](spec/pq-gossip.md#open-questions) lists each
with what it blocks. The ones that block the most:

- The P-521 signature algorithm and encoding. Every phase-one size assumes
  133 bytes.
- MuSig2 on P-521. The proof's aggregate form, its sizes and the nonce
  messages assume it. Without it the announcement carries separate funding
  signatures, which the spec sizes.
- The state a stateful SHRINCS funding signature spends. The channel design
  has leaf n of the funding key sign commitment number n, so the
  announcement has no commitment number to sign under. The spec sizes the
  stateless path and a P-521-only funding proof and settles neither.
- What the announcement reveals: both P-521 funding keys, so the ECC leaf's
  key, are public from the day of announcement.
- The base layer's leaf and branch hashing, leaf versions and witness
  version (assumptions A1 to A3) and the channel type's `FundingRoot` (A4).
- Whether SHRINCS changes before it is final. The node id commits to a
  SHRINCS key from phase one, so a change would force new node ids.
- When the P-521 cutover happens.
- One KEM key or two. The encoding carries either.

## Requirements this puts on other repositories

pq-lightning-channels must define `FundingRoot`: the three leaves, their
scripts and the tree's shape, computable from the two P-521 funding keys and
the two SHRINCS funding keys (assumption A4). It must also say how a
stateful SHRINCS funding key signs an announcement, which is the open
question above. The requirement to carry an identity leaf, a salt and the
identity records is withdrawn. That repository was being rewritten when this
was written, and its new text was not read.

pq-sphinx must assign suite identifiers, which `kem_keys` uses.

## What was not read or not settled

- BIP 340, 341 and 360 were recalled for assumptions A1 and A2, not
  re-read.
- The rewritten pq-lightning-channels design. The three-leaf tree and the
  rule that leaf n signs commitment number n are taken from the owner's
  instruction.
- The Lean model has no SHA-256, P-521 or SHRINCS, and does not check
  signatures, node ids, the order of node ids, `FundingRoot`, the batch root
  fold, the suite lengths of `kem_keys` or UTF-8 of the alias. The
  verification counts are a transcription of the spec's verifier rules, not
  of an implementation.
- No test vectors exist, and none can until the P-521 algorithm and the
  base layer's hashing are fixed.
- How gossip queries name a `channel_update_batch` is not specified.
- Whether these messages keep PR 1371's message types behind a feature bit
  or take new ones is not decided.
- How two peers agree on the aggregate or the separate P-521 funding
  signatures, since PR 1371 has no separate path.
- How a legacy `node_announcement`'s TLV is tied to an identity record's
  node id.
- Signing times were not measured.

## What to do next

0. Settle the seven decoding rules of [issue 18](https://github.com/Roasbeef/pq-lightning-gossip/issues/18)
   in the spec, then change the model's matching choice and rerun
   `make lean`. Exit: the spec states each rule and the model's table in
   `docs/formal/lean/README.md` agrees with it.

1. Owner rulings on ADR-002 and ADR-003. Exit: each ADR's status says
   accepted or rejected, with a dated note.
2. Settle the three open points the removal of the leaf exposed: MuSig2 on
   P-521, the stateful funding signature, and the exposure of the ECC leaf's
   key. Exit: each has a ruling and the spec's open-question row is
   replaced by the rule.
3. Send pq-lightning-channels the `FundingRoot` requirement. Exit: its
   document defines the three leaves in a form the verifier can compute.
4. When the base layer publishes BIP text, replace assumptions A1 to A6
   with citations and write test vectors for the node id and the root
   computation. Exit: a vectors file and a check that recomputes it.
5. Decide on batching for phase two, and specify how queries fetch a
   batch. Exit: the batching section has no "not specified".
