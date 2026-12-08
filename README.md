# pq-lightning-gossip

Gossip and invoice authentication for Lightning on a base layer whose
outputs are script trees with P-521 and SHRINCS signatures: which scheme
signs `channel_announcement`, `channel_update`, `node_announcement` and
invoices, how a node's identity carries over from P-521 to SHRINCS, how a
channel announcement proves ownership of a script-tree funding output, and
what it costs.

This is a draft. There is no code, the spec is a delta on gossip version 2
(BOLTs PR 1371) with placeholder type numbers, and nothing about its
security is proven.

- [Signatures for gossip and invoices](docs/signatures.md): the analysis,
  and the plan to sign with P-521 first and add SHRINCS later.
- [Draft spec](docs/spec/pq-gossip.md): node identity, agile signatures,
  KEM keys, the funding-key proof, the messages, sizes.
- [Decision records](docs/adr/README.md).
- [Wiki overview](docs/wiki/overview.md), [open questions](docs/wiki/open-questions.md)
  and the [index](docs/index.md) of every document.
- [Handoff](docs/next.md): where the work is and what is open.

`make check` checks the links, the wiki pages and their index, and that the
spec's size tables are the output of `scripts/sizes.py`. `make sizes` prints them.

Related: [pq-sphinx](https://github.com/Roasbeef/pq-sphinx) for the onion,
pq-bolt-noise for the transport handshake, and pq-lightning-channels
for the channel type.
