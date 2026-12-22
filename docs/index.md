# Index

Every document in `docs/`, one line each, grouped by kind. Start with the
overview. The conventions for the wiki pages are in [AGENTS.md](../AGENTS.md),
and the history of changes is in [log.md](log.md).

## Start here

- [Overview](wiki/overview.md): what the repository is, how it fits the stack, and where to read next.
- [Open questions](wiki/open-questions.md): every undecided question, what it blocks, and where it is discussed.
- [Handoff](next.md): where the documents are, what is proposed, what is open, and what to do next.

## Specification and analysis

- [Draft spec](spec/pq-gossip.md): gossip with agile signatures for channels on a script-tree output, a delta on BOLTs PR 1371.
- [Signatures for gossip and invoices](signatures.md): the analysis of whether SHRINCS is enough, and the two-phase plan.
- [Delegated gossip keys](delegation.md): an analysis of epoch certificates for the node key and the KEM keys, with leaves chosen from the epoch and block height, and what a zero-knowledge ownership proof would need.

## Formal model

- [Lean model of the message encodings](formal/lean/README.md): the five messages as encoders and decoders with machine-checked round trip, canonical encoding, injectivity and length theorems, the size tables recomputed, and a bound on signature verifications. Encodings only, no security claim.

## Decision records

- [ADR index](adr/README.md): numbering rules and one line per record.
- [ADR-001](adr/001-identity-leaf.md): an identity leaf in the funding output. Superseded by ADR-003.
- [ADR-002](adr/002-two-phase-signatures.md): agile signatures, P-521 first, and a node id that commits to both keys. Proposed.
- [ADR-003](adr/003-no-identity-leaf.md): no identity leaf, and the funding keys prove control of the output. Proposed; its reveal rule amended by ADR-004.
- [ADR-004](adr/004-pqc-leaf-proof.md): the announcement reveals only the PQC leaf, and only the SHRINCS funding keys sign, so no P-521 funding key is published. Accepted 2026-12-18; what it reveals is amended by ADR-005.
- [ADR-005](adr/005-hybrid-leaf-proof.md): the announcement reveals the hybrid leaf, with `P_agg` hashed, and the hash of the ECC leaf; what the proof then shows. Accepted 2026-12-21.

## Concepts

- [Node identity](wiki/concepts/node-identity.md): the identity record, the hashed node id, and why both keys are committed from the start.
- [The signature field](wiki/concepts/signature-field.md): the scheme byte, the three schemes, and what is signed.
- [Phases and the P-521 cutover](wiki/concepts/phases-and-cutover.md): what phase one and phase two verifiers accept, and the cutover.
- [The funding-key proof](wiki/concepts/funding-key-proof.md): how an announcement ties two nodes to a script-tree output, and what that does not show.
- [KEM keys in gossip](wiki/concepts/kem-keys.md): the `kem_keys` TLV that publishes onion and transport keys.
- [`channel_update_2` batching](wiki/concepts/update-batching.md): one signature over a Merkle root of a node's updates.
- [SHRINCS state and signing cost](wiki/concepts/shrincs-state.md): the stateful and stateless paths, their sizes, and the state rules.
- [Gossip key delegation](wiki/concepts/gossip-key-delegation.md): epoch certificates for a short-lived gossip key and the KEM keys, from the delegation analysis.
- [Base-layer assumptions](wiki/concepts/base-layer-assumptions.md): A1 to A6, the facts the spec needs that no source states.
- [Invoices](wiki/concepts/invoices.md): what BOLT 11 and BOLT 12 invoices need from the spec.
- [Security properties](wiki/concepts/security-properties.md): what is argued and what an attacker with a P-521 break gains.

## Implementation

- [The size tool](wiki/implementation/size-tool.md): `cmd/gossipsize`, its inputs, and the check that keeps the spec's tables current.
- [The wire encoding](wiki/implementation/wire-encoding.md): package `pqgossip`, the records and messages it encodes, and what `Decode` checks.
- [The document check](wiki/implementation/doc-check.md): `scripts/doc_check.sh` and what `make check` enforces on the docs.

## Sources

- [BOLTs PR 1371](wiki/sources/bolts-pr-1371.md): the gossip version 2 pull request the spec is a delta on. (2026-12-07)
- [BOLT 7 and BOLT 1](wiki/sources/bolt-7-and-bolt-1.md): today's gossip messages and the message size limit. (2026-12-07)
- [The SHRINCS specification](wiki/sources/shrincs-spec.md): the signature scheme and its state guide. (2026-12-07)
- [Delving Bitcoin 3338](wiki/sources/delving-3338.md): the base-layer proposal. (2026-12-07)
- [Owner direction](wiki/sources/owner-direction.md): the instructions the documents restate. (2026-12-07)
- [Sibling repositories](wiki/sources/sibling-repositories.md): what is taken from pq-sphinx, pq-lightning-channels and pq-bolt-noise. (2026-12-07)
- [Sources recalled and not read](wiki/sources/recalled-not-read.md): the BIPs and NIST figures that were not re-read. (2026-12-07)
- [The LLM wiki gist](wiki/sources/llm-wiki-gist.md): the pattern this wiki follows. (2026-12-07)

## Raw sources

Files in `docs/raw/` are pointers, never edited once placed.

- [BOLTs PR 1371](raw/2026-12-07-bolts-pr-1371.md): the pull request, the head read, and what was read.
- [BOLT 7 and BOLT 1](raw/2026-12-07-bolt-7-and-bolt-1.md): the master revision and the unclear extent of the read.
- [The SHRINCS specification](raw/2026-12-07-shrincs-spec.md): the commit and the full read.
- [Delving Bitcoin 3338](raw/2026-12-07-delving-3338.md): the thread and the posts read.
- [Owner direction](raw/2026-12-07-owner-direction.md): where each instruction is written down.
- [Sibling repositories](raw/2026-12-07-sibling-repositories.md): what the gossip documents take from the other repositories.
- [Sources recalled and not read](raw/2026-12-07-recalled-not-read.md): the list of recalled sources.
- [The LLM wiki gist](raw/2026-12-07-llm-wiki-gist.md): the pattern's URL and revision.
