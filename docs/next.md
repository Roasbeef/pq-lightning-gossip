# Current handoff

Written 2026-12-07 against `main` at `3052ce0`. Everything up to that
commit is committed. The two owner rulings of the same day are applied in
commits after it, which were not pushed when this was written. `git
status` and `git log origin/main..main` are the check; do not assume.

## Where it is

The repository holds an analysis, a draft spec and three decision records
(ADR-001 is superseded). There is no implementation and nothing about the
design's security is proven.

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
- `scripts/sizes.py`: computes every size table in the spec. `make check`
  runs the link check and confirms the spec's tables are its current
  output. It passed on 2026-12-07 after the rulings were applied.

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
