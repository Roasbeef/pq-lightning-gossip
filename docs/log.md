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

## [2026-12-07] change | Add the wiki layer, the index and the raw pointers

Brought the documentation to the layout pq-sphinx uses. Added the wiki
schema to `AGENTS.md` (frontmatter, links, ingest, query, lint) and updated
its layout block. Added `docs/index.md`, eight pointer files in `docs/raw/`
(BOLTs PR 1371, BOLT 7 and BOLT 1, the SHRINCS specification, Delving 3338,
owner direction, the sibling repositories, sources recalled and not read, the
LLM wiki gist), and the wiki: an overview, `open-questions.md`, ten concept
pages, eight source pages and two implementation pages. `scripts/doc_check.sh`
now also fails on a wiki page without frontmatter, with an unknown type or a
missing source path, on a wiki or raw file missing from the index, and on a
wiki page with no inbound link. No spec, ADR, analysis or size changed.

## [2026-12-07] lint | First pass over the new wiki

Checked the new pages against the spec, the analysis, the ADRs and the
handoff; links, frontmatter, index coverage and inbound links by
`make check`, which passed with `make sizes` output unchanged. Two problems
in the existing documents, recorded in `docs/wiki/open-questions.md` and not
fixed: the spec's rule that a phase-two verifier ignores scheme `0x02` before
the cutover conflicts with the SHRINCS funding signature fields, which carry
scheme `0x02` and may be sent before it (Q19), and `docs/next.md` names a
commit older than the tree it describes (Q20). The comment in
`scripts/doc_check.sh` that said the repository has no wiki was updated. Where
the record of a read is unclear (BOLT 7 and BOLT 1, the sibling repositories),
the raw files say so.

## [2026-12-07] change | Scope the scheme rules to identity-key signatures

The lint pass found that the verifier rule on scheme `0x02` before the
cutover, read literally, dropped any `channel_announcement_2` carrying
SHRINCS funding signatures, which the funding-key proof allows. The spec's
"Phases and verifier rules" now says its rules are for signatures made with
a node's identity keys. The open-questions page records the fix.

## [2026-12-07] change | Expand the README

The README now has the problem, the two phases, the funding-key proof, the
sizes, what has and has not been checked, a guide to the documents, the
layout and how the repository fits its siblings. Every number is copied from
`make sizes` output or from the spec, and `make check` passed. No spec, ADR,
analysis or size changed.

## [2026-12-08] change | Lean model of the gossip message encodings

Added `docs/formal/lean/`, a Lean 4 project that defines `channel_announcement_2`,
`announcement_signatures_2`, `channel_update_2`, `node_announcement_2` and
`channel_update_batch` as structures with an encoder and a decoder, and proves
for each a round trip, canonical decoding, injectivity and an encoded-length
formula. Its size tables agree with `scripts/sizes.py`, a bound gives at most
4 P-521 and 4 SHRINCS verifications per `channel_announcement_2`, and
`make lean` builds it and prints the axioms. The model covers encodings only.
Seven decoding rules the spec leaves open are recorded in
`docs/next.md` and tracked in issue 18. Added the `make lean` target to the
layout and gate lists in `AGENTS.md` and `README.md`, and an entry in
`docs/index.md`. No spec, ADR or size changed.

## [2026-12-09] lint | Pass after the Lean model merged

Checked every document against the tree after pull request 17. `make check`
exited 0 before and after. Added Q19 to `docs/wiki/open-questions.md` for
issue 18, the seven decoding rules the spec leaves open, listing them without
deciding any; the page had no entry for it, and its count of 18 questions in
the README is now 19. The overview and `AGENTS.md` said the repository held
documents and one script, and the overview did not mention the Lean model; both
now do, and the overview states the model's scope as its README does. The
README's "no security proof or model of the design" is now "no formal model of
the design's security", since a model of the encodings exists. `docs/next.md`
named baseline `3052ce0`, which predates the wiki layer and the model; it now
names `1648b34` and dates the last `make check` run. The Lean README's
description of its own choices, bounds and the seven corrections matches issue
18 and the spec's tables. Left alone: the spec's own open-questions table has
no row for issue 18, and ADR-003's acceptance (Q2) has no tracker issue.

## [2026-12-09] change | Size tables come from Go, not a Python script

The size tables in the spec are now printed by `cmd/gossipsize`, which builds
and serializes each message with the new Go package `pqgossip` (wire
encodings of the spec's records and five messages, over lnd's `lnwire` and
`tlv` packages) and measures the PR 1371 column from lnd's own gossip v2
types. It replaces the Python script `scripts/sizes.py`; `make sizes` and
`make sizes-check` run the tool, and `make check` is now `fmt-check vet test
doc-check sizes-check`. Documents updated to match: `README.md`, `AGENTS.md`
(intro, layout, a Go code section, the rule on pasted sizes), `docs/index.md`,
`docs/next.md`, `docs/signatures.md`, the prose of the spec's Sizes section,
`docs/wiki/overview.md`, the Lean README and the comments of `Sizes.lean` and
`lakefile.toml`. `docs/wiki/implementation/sizes-script.md` was renamed to
`size-tool.md` and rewritten, every link to it was updated, and
`wire-encoding.md` was added for the package. No spec table, ADR or size
changed. Measured by the planner of this change before the Makefile was
switched: the Go tool's output was byte-identical to that of
`python3 scripts/sizes.py`, compared with `diff`, which includes the PR 1371
column. `make lean` was run after the comment edits to `Sizes.lean` and exited 0;
the model's definitions and theorems were not touched, only prose and
comments. Earlier log entries, the ADRs and `docs/raw/` still name
`scripts/sizes.py` as it was when they were written. The script itself is removed in
the same change. An independent review of the Go code before the commit found
no error in an encoding. It found that lnd's `tlv` stream does not refuse an
unknown even type, so the message decoders accepted one; `decodeRecords` now
refuses it for every message and for the identity record, and
`TestUnknownTypes` fails when that check is disabled (run once, by the planner).
It also found seven optional fields the round-trip test never set, which the
generators now draw.

## [2026-12-17] change | The funding proof reveals only the PQC leaf (ADR-004), and a delegation analysis

ADR-004, proposed, amends ADR-003's reveal rule. `channel_announcement_2`
now carries each node's SHRINCS funding key (type 12 and 14, 48 bytes each)
and a new `pqc_leaf_path` (type 20, 64 bytes: the hashes of the combined
leaf and the ECC leaf), and no P-521 funding key. The P-521 funding
signature (type 244, and type 8 of `announcement_signatures_2`) is removed,
and the SHRINCS funding signatures (246, 248, and type 10) are required in
every phase, so a phase-one verifier verifies SHRINCS for them. Gossip no
longer depends on MuSig2 for P-521 (A6), and an announced channel's ECC leaf
key is no longer published, which was Q11. The spec requires a leaf of each
SHRINCS funding key reserved for announcements, or the stateless path, a new
requirement on pq-lightning-channels (Q10). The spec fixes one decoding rule
from issue 18: a funding signature field with a scheme other than `0x02` is
invalid; the P-521 contribution's length (rule 4) is moot.

Changed together: the spec (overview, A3, A4, A6, the phase rules, the
funding-key proof, both announcement messages, the Sizes prose, security
considerations, open questions), the Go encoding and its tests (including a
test for each new length and scheme check, each run once with the check
disabled and seen to fail), `cmd/gossipsize`, the Lean model (fields,
messages, length theorems, `#guard` sizes, negative checks, verification
bounds), and the pasted size tables. Measured by `cmd/gossipsize` with
funding signatures from a leaf at depth 2, an illustrative choice: a
phase-one `channel_announcement_2` is 1,871 bytes, against 937 under ADR-003
with the P-521 aggregate, and 12,297 with stateless funding signatures; per
channel, 2,211 bytes in phase one against 1,277. Documents updated:
`README.md`, `docs/next.md`, `docs/signatures.md` (dated addendum and three
sentences), ADR-003 (dated addendum), the ADR index, `docs/index.md`, and
the wiki pages for the funding-key proof, security properties, base-layer
assumptions, open questions (Q5, Q6, Q8 to Q11 rewritten, Q20 and Q21
added), sibling repositories, BOLT 7 and BOLT 1, the wire encoding and the
size tool.

Added `docs/delegation.md`, an analysis, not a proposal: an identity SHRINCS
key that signs, once an epoch, a certificate naming a short-lived gossip key
and the KEM keys, with each leaf chosen from the epoch or the block height
rather than a stored counter, and what a zero-knowledge ownership proof
would need. HSS, XMSS^MT, the BCS transform's quantum random oracle proof,
ML-DSA and a Delving post on zero-knowledge announcements are recalled, not
re-read, and say so where used. Whether SHRINCS permits a deterministic
randomizer was not checked. A concept page, `gossip-key-delegation.md`,
summarizes it.

## [2026-12-17] lint | Review of the ADR-004 change

One independent review pass over the change above found no error in the
proof of ownership or in the agreement of spec, Go, Lean and size tables,
and found these, each checked against the text and fixed. The funding
signer rules allowed a second signature of the same announcement from one
leaf, which is safe only with a deterministic randomizer, not assumed: the
spec now forbids two signatures from one leaf, requires recording a leaf as
used before releasing a signature, and requires the stateless path when a
node cannot tell which leaves are used. A changed signed range (a
reorganization that changes `short_channel_id`, or a `0x03` re-sign) is now
a new announcement. The hiding claim now states that it needs fresh P-521
funding keys after a spend through the ECC leaf, a requirement added for
pq-lightning-channels, and the binding claim names the collision resistance
it rests on. `announcement_signatures_2` gained the receiver rule for a
missing or wrong-scheme funding signature that Go and Lean already enforce.
`docs/delegation.md` overstated "no counter": it now names the reissue
count, the creation epoch, a reorganization margin, the dependence on a
deterministic randomizer, and the signatures the epoch key cannot make, and
its pre-committed path is eight hashes for 256 epochs. Stale sentences that
said phase one does no SHRINCS signing or verification, or that every
phase-one signature is P-521, were corrected in the spec, `README.md`,
`docs/signatures.md`, and the node identity, phases, security and overview
pages; Q19 and the handoff now count five open decoding rules, not seven.

## [2026-12-17] query | Whether SHRINCS stateful signing is deterministic

The delegation analysis depended on whether re-signing the same message from
the same leaf reproduces the signature. The SHRINCS specification at the
pinned commit `f6ec72bc` was re-read for it: `PRF_msg_sf` has no random
input, and the FXMSS signer is described as deterministic. btcsuite/btcd PR
2707 was read at `b089adf4d` and agrees (`prfMsgSF`, and `wotsCGrind`
returning the smallest counter); it was not run. `docs/delegation.md` now
states the result and drops the stored state it had listed: the identity
key's leaf counts from one origin epoch for the whole protocol, reissues sign
statelessly, and a node waits for a new block after a restart and keeps its
highest signed height in memory, which is argued and not tested. It also
says the certificate should carry separate onion and transport KEM keys,
which the `kem_keys` usage bits already allow. The funding signer rule in the
spec keeps its ban on two signatures from one leaf, with the reason updated.
The SHRINCS source page, the delegation concept page, Q21 and the handoff
were updated to match.

## [2026-12-18] change | ADR-004 accepted, and the handoff rewritten

The owner accepted ADR-004. Its status, the ADR index, the spec's status
line and funding-proof section, `README.md`, `docs/signatures.md`, ADR-003's
addendum, `docs/index.md`, Q20 (now settled) and Q2, and the funding-key
proof and security pages say so. `docs/next.md` was rewritten as a full
handoff: what ADR-004 settled with its sizes, the rulings in force, where the
delegation analysis stands, every open item with its issue, the requirements
on pq-lightning-channels (none sent yet), and an ordered list of next steps
with exit checks. It notes that issues 1, 2 and 3 are answered by ADR-004 and
still open.

## [2026-12-18] lint | ADR-004 against the two-leaf funding tree

While drafting the requirements for pq-lightning-channels, its spec was read
(document 3, section 3): since the owner's ruling of 2026-12-11 the funding
tree has two leaves, `funding_ecc` and `funding_hybrid`, and the only PQC
leaf contains `P_agg`. ADR-004 and assumption A4 describe the earlier
three-leaf tree, so the merged proof would publish `P_agg` under the channel
type as specified. ADR-004 gained a dated addendum, and `docs/next.md` a
section on the mismatch and the fix the owner leans toward (`funding_hybrid`
committing to `SHA256(P_agg)`), filed as pq-lightning-channels issue 83
together with the reserved announcement leaves and the fresh-key rule.
Issues 1, 2 and 3 here were closed with a pointer to ADR-004. The spec, Go,
Lean and size tables are unchanged and still follow the three-leaf form.

## [2026-12-21] change | Separate onion and transport keys

The owner ruled that a node's onion key and transport key are separate key
pairs (pq-bolt-noise ADR-004), and that a receiver rejects a `kem_keys`
entry that sets both usage bits. The spec's KEM keys section, the Lean
model's `kemOk` (two new rejecting guards, which fail with the check
removed), the KEM keys and open questions pages and Q12 now say so. The size
tool drops the two one-key rows and adds a row with an ML-KEM-768 onion key
and an ML-KEM-768+P521packed transport key (1,250 bytes, from
pq-bolt-noise's suite table): 2,752 bytes in phase one. `make check` and
`make lean` pass. Suite identifiers stay open (#11).


## [2026-12-21] lint | Documentation review, and a shorter README

Every document outside `docs/raw/` was read against the code, the size tool
and pq-lightning-channels' current spec. The README is rewritten and
shorter. Every current-state page that described the three-leaf funding tree
now says that pq-lightning-channels replaced it and points to the handoff;
the design itself is unchanged and waits for the owner. Corrected: ADR-004
was still described as unaccepted in the spec's open questions, the handoff
said issues 1, 2 and 3 were open, and the KEM key sizes and suite identifiers
were attributed to pq-sphinx alone. A5 and Q4 record that
pq-lightning-channels provisionally uses 66-byte P-521 keys and 132-byte
signatures, where this repository assumes 67 and 133. In the open questions,
Q9 is now the two-leaf amendment, and Q5, Q6, Q11 and Q20 move to a short
settled list. No code, sizes or models change. `make check` passes;
`make lean` was not rerun.

## [2026-12-21] change | The funding proof reveals the hybrid leaf (ADR-005)

The owner ruled, on part 1 of pq-lightning-channels issue 83, that the hybrid
funding leaf commits to `SHA256(P_agg)`. ADR-005 records what follows here:
`channel_announcement_2` reveals `funding_hybrid`. Type 20 is now
`ecc_leaf_hash`, 32 bytes, in place of the 64-byte `pqc_leaf_path`, and the
new type 22, a placeholder, is `agg_key_hash`, 32 bytes. The verifier sorts
the two SHRINCS keys to rebuild the leaf. A4 now matches the channel type's
two leaves, and A3 states that a PQC leaf can check both kinds of signature,
which `funding_hybrid` needs. Spec, Go, Lean model and size tables changed
together: every `channel_announcement_2` is 2 bytes larger (1,873 in phase
one), and no other message changed.

The spec said that a verifier learns the two signers can spend the whole
output. That was false for the two-leaf tree and is removed. The spec,
ADR-005, the README and the funding-key proof and security pages now say what
the proof shows, that both announcing keys must approve every spend through
the hybrid leaf, and what it does not. The out-of-date warnings are gone. Q9
is settled. The requirement of fresh P-521 funding keys now covers every
splice, since a splice spends the old output through one leaf or the other and
both reveal `P_agg`; it named only the ECC leaf. The spec
and ADR-005 now say that the hiding is best effort, since either channel peer
can publish `P_agg`, and ADR-005 records why the hybrid leaf cannot be given
as a bare leaf hash. The spec's link definitions,
which had been run together on shared lines, are one per line again.

Read for this: pq-lightning-channels' document 3, sections 2, 3 and 9, at
`5a93592`, and issue 83. Its FO3 did not have the hash yet, so this depends
on that change landing. Removing the length check, or the requirement of
either new record, from the Go decoder fails a test (run by hand). `make
check` and `make lean` pass.
