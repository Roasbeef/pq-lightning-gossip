# Owner direction

The repository holds no verbatim copy of the owner's messages. This file
records only where the direction is written down in the repository's own
documents, so that a reader can tell what was instruction and what was
derived.

- Gossip signs with P-521 only at first and adds SHRINCS later, to give
  SHRINCS signing libraries and their state handling time to mature
  (`docs/signatures.md`, "The two-phase plan"; spec Overview).
- Two rulings of 2026-12-07: there is no identity leaf, and a node learns a
  peer's keys from gossip, so the requirements on pq-lightning-channels and
  pq-bolt-noise are withdrawn (`docs/next.md`, `docs/adr/003-no-identity-leaf.md`).
- The funding tree has three leaves, and leaf n of the funding key signs
  commitment number n. The spec's References say these come from the
  owner's instruction of 2026-12-07, not from a document that was read.
- TLV types, message types, feature bits and identifiers are placeholders
  until the owner says otherwise (`AGENTS.md`).

The wording of the messages is not preserved, so the exact scope of each
ruling is unclear beyond what these documents state.
