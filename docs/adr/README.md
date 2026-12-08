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
  signatures or MuSig2. Proposed.
- [002](002-two-phase-signatures.md): every signature carries a scheme
  identifier, gossip signs with P-521 first and adds SHRINCS later, and a
  node id is a hash of a record that commits to both keys from the start.
  Proposed.
