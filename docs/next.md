# Current handoff

Revised 2026-12-17 for ADR-004 (the funding proof reveals only the PQC leaf)
and the delegation analysis, on branch `pq-funding-proof`. The sections
below that this changed are rewritten; the rest stands as written on
2026-12-09.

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
  or the root computation, and nothing about the design's security. `make lean`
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
the spec followed from them, tracked in
[issue 18](https://github.com/Roasbeef/pq-lightning-gossip/issues/18). ADR-004
settled two (the scheme byte of a funding signature field, which the spec
now fixes as `0x02`, and the P-521 contribution in
`announcement_signatures_2`, which no longer exists). Five remain: the
length of a scheme `0x01` node signature, an upper bound on scheme `0x02`
and the SHRINCS half of `0x03`, whether a phase-two verifier after the cutover
still verifies a hybrid's P-521 half, the order of the "ignore" rules and
verification for scheme `0x01`, and the two PR 1371 points (`disable_flags`
as one byte, and two encodings of one update when a default is written).
Each is open until the spec states the rule. The model's choices are listed
in the README's table.

## Proposed, for the owner to rule on

These are proposals, not rulings. Each has an ADR except the last.
[docs/delegation.md](delegation.md), an analysis of epoch certificates for
the node key and the KEM keys, is not proposed and has no ADR.

- A node id is a 32-byte hash of an identity record holding the P-521 key
  and the SHRINCS key, both committed from the node's creation (ADR-002).
- Every signature is a scheme byte and a signature; `0x03` is a hybrid with
  the P-521 half first so that phase-one verifiers can check it (ADR-002).
- A phase-two verifier that has accepted a SHRINCS-bearing message from a
  node ignores that node's P-521-only messages (ADR-002).
- There is no identity leaf, and funding keys prove control of the output
  (ADR-003, recording the owner's ruling).
- A channel announcement reveals only the PQC leaf, as the two SHRINCS
  funding keys and the hashes of the ECC and combined leaves; a verifier
  recomputes the root, and the two SHRINCS funding keys and the two nodes
  sign, in every phase. No P-521 funding key is published (ADR-004, which
  amends ADR-003's reveal rule; the spec follows it).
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
- Which leaves of a SHRINCS funding key sign announcements. The spec now
  requires leaves the channel type reserves for announcements, and the
  stateless path when none is left; pq-lightning-channels has reserved none.
- Whether ADR-004 is accepted. MuSig2 on P-521 and the exposure of the ECC
  leaf's key no longer block gossip under it, and both return if it is
  rejected.
- Whether gossip moves to epoch certificates ([docs/delegation.md](delegation.md)).
- The base layer's leaf and branch hashing, leaf versions and witness
  version (assumptions A1 to A3) and the channel type's PQC script and tree
  shape (A4).
- Whether SHRINCS changes before it is final. The node id commits to a
  SHRINCS key from phase one, so a change would force new node ids.
- When the P-521 cutover happens.
- One KEM key or two. The encoding carries either.

## Requirements this puts on other repositories

pq-lightning-channels must define the PQC leaf's script and leaf version as a
function of the two SHRINCS funding keys, and the tree's shape (assumption
A4), and reserve leaves in each SHRINCS funding key for announcements, one
per announcement of the key, apart from the commitment leaves. It must also
use fresh P-521 funding keys for a new output after a spend through the ECC
leaf has published `P_agg`, or ADR-004's hiding does not hold. Its
closing-leaf layout (a proposal there, issue 37) places a chain of leaves
near the root that announcement leaves could share. The requirement to carry an identity leaf, a salt and the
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
  signatures, node ids, the order of node ids, the funding root computation, the batch root
  fold, the suite lengths of `kem_keys` or UTF-8 of the alias. The
  verification counts are a transcription of the spec's verifier rules, not
  of an implementation.
- No test vectors exist, and none can until the P-521 algorithm and the
  base layer's hashing are fixed.
- How gossip queries name a `channel_update_batch` is not specified.
- Whether these messages keep PR 1371's message types behind a feature bit
  or take new ones is not decided.
- How a legacy `node_announcement`'s TLV is tied to an identity record's
  node id.
- Signing times were not measured.

## What to do next

0. Settle the five remaining decoding rules of [issue 18](https://github.com/Roasbeef/pq-lightning-gossip/issues/18)
   in the spec, then change the model's matching choice and rerun
   `make lean`. Exit: the spec states each rule and the model's table in
   `docs/formal/lean/README.md` agrees with it.

1. Owner rulings on ADR-002 and ADR-003 (ADR-003 as amended by ADR-004). Exit: each ADR's status says
   accepted or rejected, with a dated note.
2. Owner ruling on ADR-004. Exit: its status says accepted or rejected; if
   rejected, the spec, the Go encoding, the Lean model and the size tables
   return to ADR-003's proof together.
3. Send pq-lightning-channels the requirement: the PQC leaf in a form the
   verifier can compute, and reserved announcement leaves. Exit: its
   document defines both.
3a. Check whether SHRINCS lets a signer derive its randomizer from the key
   and message, which the delegation analysis depends on, then decide
   whether to propose epoch certificates. Exit: a source read and logged,
   and either an ADR or a dated note in `docs/delegation.md` that it is not
   pursued.
4. When the base layer publishes BIP text, replace assumptions A1 to A6
   with citations and write test vectors for the node id and the root
   computation. Exit: a vectors file and a check that recomputes it.
5. Decide on batching for phase two, and specify how queries fetch a
   batch. Exit: the batching section has no "not specified".
