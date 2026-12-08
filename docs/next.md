# Current handoff

Written 2026-12-07 against `main` at `76cafdd`, with all of the work below
uncommitted in the working tree. `git status` is the check; do not assume.

## Where it is

The repository holds an analysis, a draft spec and two proposed decision
records. There is no implementation and nothing about the design's security
is proven.

- [signatures.md](signatures.md): which signature scheme gossip and
  invoices should use (SHRINCS, with P-521 first), corrected after a full
  read of the SHRINCS specification, and the two-phase plan: what phase one
  keeps and gives up.
- [spec/pq-gossip.md](spec/pq-gossip.md): draft 0, a delta on BOLTs PR 1371
  covering node identity, the signature field and phase rules, KEM keys in
  `node_announcement_2`, the identity leaf, the four messages, optional
  `channel_update_2` batching, sizes, invoices and open questions.
- [adr/](adr/README.md): ADR-001 (identity leaf) and ADR-002 (two-phase
  signatures and the hashed node id), both proposed.
- `scripts/sizes.py`: computes every size table in the spec. `make check`
  runs the link check and confirms the spec's tables are its current
  output. `make check` passed on 2026-12-07.

## Proposed, for the owner to rule on

These are proposals, not rulings. Each has an ADR.

- A node id is a 32-byte hash of an identity record holding the P-521 key
  and the SHRINCS key, both committed from the node's creation (ADR-002).
- Every signature is a scheme byte and a signature; `0x03` is a hybrid with
  the P-521 half first so that phase-one verifiers can check it (ADR-002).
- A phase-two verifier that has accepted a SHRINCS-bearing message from a
  node ignores that node's P-521-only messages (ADR-002).
- Ownership of the funding output is proven by a salted `OP_RETURN` leaf at
  the PQC leaf version, present in every channel, announced or not, and
  one signature per node (ADR-001).
- Batching of `channel_update_2` is recommended for phase two, with
  verification specified from phase one.

## Owner rulings not yet applied

Two rulings were made on 2026-12-07 after this draft was written. The
spec, ADR-001, `scripts/sizes.py` and `signatures.md` do not reflect them
yet, and applying them is the first step under "What to do next".

- There is no identity leaf. The funding tree commits to a P-521 leaf, a
  SHRINCS leaf and a combined leaf. The announcement reveals the leaves
  and the funding keys sign it, as BOLTs PR 1371 does with
  `merkle_root_hash`. ADR-001 is to be superseded by a new ADR that
  records the removal, and the requirement on pq-lightning-channels below
  is withdrawn.
- A node learns a peer's keys from gossip. The existing gossip network
  bootstraps the new one, in the P-521 phase as well, and today's
  `node_announcement` can carry the new keys in a TLV. The requirement on
  pq-bolt-noise below is withdrawn. The one case left is a node that was
  never announced and is reached by URI, which stays an open item.

The identity record and the node id built from it are not affected by
either ruling.

## Deliberately open

The spec's [Open questions](spec/pq-gossip.md#open-questions) lists each
with what it blocks. The ones that block the most:

- The P-521 signature algorithm and encoding. Every phase-one size assumes
  133 bytes.
- The base layer's leaf and branch hashing, leaf versions and witness
  version (assumptions A1 to A7). The identity leaf's bytes depend on them.
- Whether SHRINCS changes before it is final. The node id commits to a
  SHRINCS key from phase one, so a change would force new node ids.
- When the P-521 cutover happens.
- One KEM key or two. The encoding carries either.

## Requirements this puts on other repositories

pq-lightning-channels must include the identity leaf in every funding
output from the channel type's first version, carry a fresh
`identity_salt` and both peers' identity records when a funding output is
built or spliced, and never use an identity key as a funding key. The leaf costs one 32-byte
hash on a PQC-leaf spend, which docs/signatures.md had earlier said was
free. Nothing was written there; another agent
owns that repository.

pq-bolt-noise must say how a peer learns the other's identity record, and
how a node id is bound to a transport static KEM key, when there is no
gossip.

pq-sphinx must assign suite identifiers, which `kem_keys` uses.

## What was not read or not settled

- BIP 340, 341 and 360 were recalled for assumptions A1 and A2, not
  re-read.
- No test vectors exist, and none can until the P-521 algorithm and the
  base layer's hashing are fixed.
- How gossip queries name a `channel_update_batch` is not specified.
- Whether these messages keep PR 1371's message types behind a feature bit
  or take new ones is not decided.
- Signing times were not measured.

## What to do next

0. **Apply the owner rulings above.** Remove the identity leaf from the
   spec, the size script and `signatures.md`, and supersede ADR-001.
   Exit: `make check` exits 0 and
   `grep -ri "identity leaf\|identity_salt" docs/spec` finds nothing.

1. Owner rulings on ADR-001 and ADR-002. Exit: each ADR's status says
   accepted or rejected, with a dated note.
2. Send the requirements above to pq-lightning-channels and pq-bolt-noise.
   Exit: their documents cite the identity leaf and the identity record.
3. When the base layer publishes BIP text, replace assumptions A1 to A7
   with citations and write test vectors for the node id, the identity
   leaf and the root computation. Exit: a vectors file and a check that
   recomputes it.
4. Decide on batching for phase two, and specify how queries fetch a
   batch. Exit: the batching section has no "not specified".
