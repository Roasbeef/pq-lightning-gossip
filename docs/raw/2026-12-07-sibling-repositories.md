# Sibling repositories: pq-sphinx, pq-lightning-channels, pq-bolt-noise

This file is a pointer. It records what the gossip documents take from the
other repositories of the stack.

- pq-sphinx, https://github.com/Roasbeef/pq-sphinx. Public key sizes come
  from its `make sizes` (`cmd/onionsize`), run on 2026-12-07
  (`scripts/sizes.py`); the 67-byte P-521 key follows its ADR-007. The spec
  cites its onion routing draft,
  https://github.com/Roasbeef/pq-sphinx/blob/main/docs/spec/pq-onion-routing.md,
  for "Suites" and the rule against one key pair serving two suites. The
  documents do not record which revision of either was read.
- pq-lightning-channels, `docs/design.md`, the funding output and keys. Read
  before that repository's rewrite to three leaves. The rewritten text was
  not read (spec References item 7, `docs/next.md`).
- pq-bolt-noise, `docs/design.md`, "Node identity and keys" (spec References
  item 8). The documents do not say how much of it was read.
