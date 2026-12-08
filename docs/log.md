# Log

Append-only. Newest entries at the bottom. Entry headings follow
`## [YYYY-MM-DD] kind | Title`, with kind one of `ingest`, `query`, `lint`
or `change`. `grep "^## \[" docs/log.md | tail -5` shows the last five.

## [2026-12-07] change | Signature analysis

`docs/signatures.md` written: SHRINCS is enough for gossip and invoices,
with the stateless path too large for a BOLT 11 QR code. Written from the
first 120,000 characters of the SHRINCS specification; the algorithms and
the state section were not read.

## [2026-12-07] ingest | SHRINCS specification in full, and its state guide

Read `SHRINCS.md` at `f6ec72b` in full (170,521 bytes; the earlier read was
a truncated copy) and `docs/state.md` at the same commit. Corrected
`docs/signatures.md`: the stateful size formula (now 531 + 16d +
ceil(d/8), 789 bytes at depth 16 and 854 at depth 20), that the indicator
byte and not the length tells the paths apart, that uncached stateful
signing costs about as much as key generation, that the state guide rules
out a filesystem or SQL database alone as counter storage, that the context
is up to 255 bytes and bound on both paths, and that a depth-0 tree is the
stateless-only key. A table of the corrections is in the note.

## [2026-12-07] ingest | BOLTs PR 1371, gossip version 2

Read `gh pr diff 1371 -R lightning/bolts` in full: the four `_2` messages,
the pure-TLV signed range, `MsgHash`, the 3-of-3 and 4-of-4 MuSig2 proofs,
the nonce TLVs in `channel_ready`, `splice_locked` and
`channel_reestablish`, block-height rate limiting, and the query changes to
BOLT 7. Read BOLT 7 and BOLT 1 at master `1914628` for the pruning rule and
the message size limit. Read Delving 3338 as raw text, posts 1 to 12.

## [2026-12-07] change | Draft spec, ADRs and repository plumbing

Wrote `docs/spec/pq-gossip.md`, draft 0: a node id that is a hash of an
identity record committing to a P-521 key and a SHRINCS key from the
start; a signature field with a scheme byte (P-521, SHRINCS, hybrid) and
the phase rules; the `kem_keys` TLV; the salted identity leaf and its
verification; the four messages as deltas on PR 1371; optional
`channel_update_2` batching; size tables from `scripts/sizes.py`; invoices;
open questions. Wrote ADR-001 (identity leaf) and ADR-002 (two-phase
signatures and the node id). Added a two-phase section to
`docs/signatures.md`. Added `AGENTS.md`, `LICENSE` (MIT, from pq-sphinx),
`Makefile` with `check` (link check and size-table check) and `sizes`, and
`docs/next.md`. Corrected the claim that the identity leaf costs nothing on
chain: it adds one 32-byte hash to a spend through the PQC leaf.

## [2026-12-07] lint | Independent review of the draft

One adversarial read of the spec, ADRs, analysis and size script. Fixed:
the rule that an upgraded node's P-521-only messages are ignored would have
dropped every channel announced in phase one, so it now covers only
refreshable messages (updates, node announcements, batches), and a phase-one
announcement can be replaced by one re-signed under the hybrid; phase-two
verifiers now ignore bare SHRINCS until the P-521 cutover, so the hybrid
hedges against a SHRINCS forgery as well as a P-521 one; a verified hybrid
replaces a held P-521-only message whatever its block height; ignored
messages under the phase rules draw no warning; receivers keep a batch
while an update refers to it; the stateful size formula caps the index
width at 64 bits; `kem_keys` is sized at its spec type. The review found
the numbers in prose consistent with the script and the SHRINCS source.

## [2026-12-07] change | Record two owner rulings as not yet applied

Added a section to `docs/next.md`: the identity leaf is dropped in favour
of funding-key signatures over the revealed leaves, and peers learn keys
from gossip, so the requirements this draft put on pq-lightning-channels
and pq-bolt-noise are withdrawn. Neither ruling is applied to the spec,
the ADRs or the size script yet.

## [2026-12-07] change | Apply the two owner rulings: no identity leaf, keys from gossip

Removed the identity leaf from the spec, `scripts/sizes.py`,
`docs/signatures.md` and the README. The spec has a new section, "The
funding-key proof": the announcement carries both nodes' funding keys, a
verifier recomputes the root of the three-leaf tree and compares it with the
output, and the funding keys sign (a P-521 aggregate or separate P-521
signatures, then SHRINCS signatures in phase two). `identity_salt`,
`identity_path` and the old assumptions A4, A5 and A7 are gone; new
assumptions A4 (`FundingRoot`) and A6 (MuSig2 on P-521) were added. ADR-001
is marked superseded and ADR-003 records the removal; ADR-002 has a dated
addendum. The spec says a node learns a peer's keys from gossip, and the
requirement on pq-bolt-noise is withdrawn. Three questions were written into
the open questions without a mechanism: MuSig2 on P-521, the state a
stateful SHRINCS funding signature spends, and what the announcement
reveals. Re-read BOLTs PR 1371 (head `9bb0cb5`) for its proofs and
`announcement_signatures_2`. `docs/next.md` was rewritten. The rewritten
pq-lightning-channels design was not read.
