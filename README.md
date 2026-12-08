# pq-lightning-gossip

Gossip and invoice authentication for Lightning on hash-based signatures:
which scheme signs `channel_announcement`, `channel_update`,
`node_announcement` and invoices, how a channel announcement proves
ownership of a script-tree funding output, and what it costs.

This is an analysis draft. There is no code and no spec yet, and nothing
about its security is proven.

- [Signatures for gossip and invoices](docs/signatures.md)

Related: [pq-sphinx](https://github.com/Roasbeef/pq-sphinx) for the onion,
pq-bolt-noise for the transport handshake, and pq-lightning-channels
for the channel type.
