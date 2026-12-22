# Architecture decision records

One file per decision whose consequences outlive the change that made it,
numbered in the order the decisions were taken. Numbers are append-only. An
ADR is amended by a dated addendum inside it, never by a silent edit and
never by renumbering.

Each record has four parts: the context that forced a choice, the decision,
what follows from it, and what was considered and not done.

## Index

- [001](001-identity-leaf.md): a channel announcement proves ownership of
  the funding output with a salted, unspendable identity leaf in the
  output's tree and one signature per node, not with funding-key
  signatures or MuSig2. Superseded by 003.
- [002](002-two-phase-signatures.md): every signature carries a scheme
  identifier, gossip signs with P-521 first and adds SHRINCS later, and a
  node id is a hash of a record that commits to both keys from the start.
  Proposed.
- [003](003-no-identity-leaf.md): the funding tree has three leaves and no
  identity leaf, the announcement reveals them as the funding keys, and the
  funding keys sign it, as BOLTs PR 1371 does with `merkle_root_hash`.
  Supersedes 001. Proposed. Its reveal rule is amended by 004.
- [004](004-pqc-leaf-proof.md): the announcement reveals only the PQC leaf:
  the two SHRINCS funding keys and the hashes of the other two leaves. Only
  the SHRINCS funding keys sign, from a leaf reserved for announcements, so
  no P-521 funding key is published. Amends 003. Accepted 2026-12-18; what
  it reveals is amended by 005.
- [005](005-hybrid-leaf-proof.md): the announcement reveals the hybrid leaf
  of the two-leaf funding tree: the two SHRINCS funding keys, `SHA256(P_agg)`
  and the hash of the ECC leaf. The announcing keys must approve a spend
  through that leaf but cannot spend alone. Amends 004. Accepted 2026-12-21.
