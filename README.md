# pq-lightning-gossip

Post-quantum gossip and invoice authentication for Lightning, on a base layer
whose outputs are script trees with P-521 and
[SHRINCS](https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md)
signatures. The spec is a delta on gossip version 2
([BOLTs PR 1371](https://github.com/lightning/bolts/pull/1371)).

This is a draft. The Go package encodes and decodes the messages; there's no
signing, verification or gossip logic. TLV types, message types and feature
bits are placeholders, the base layer has no BIP text yet, and nothing about
the design's security is proven.

## Why

Gossip version 2 signs with BIP 340 and proves that two nodes own a taproot
output with one MuSig2 signature. Both fall to a quantum attacker, and
neither carries over to the
[proposed output type](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338):
it has no output key to anchor a proof to, and SHRINCS signatures don't
aggregate. BOLT 11 has a related problem, since the public key can no longer
be recovered from the signature.

The spec keeps PR 1371's messages, layout, block-height timestamps and
signed-range rule, and changes four things:

1. **Node ids.** A node id is the hash of an identity record that commits to
   both a P-521 and a SHRINCS key.
2. **Signature agility.** Every signature carries a scheme byte: P-521
   (`0x01`), SHRINCS (`0x02`) or both (`0x03`).
3. **Ownership proof.** An announcement reveals the funding tree's hybrid
   leaf, with the P-521 key in it hashed, and the SHRINCS funding keys sign.
4. **KEM keys.** `node_announcement_2` carries separate KEM keys for the
   onion ([pq-sphinx](https://github.com/Roasbeef/pq-sphinx)) and the
   transport ([pq-bolt-noise](https://github.com/Roasbeef/pq-bolt-noise)).

```text
node_id          = H_tag("lightning/node_id", identity_record)
identity_record  = p521_key (67) | shrincs_key (48)
signature_field  = scheme (1) | signature
funding_key_i    = shrincs_key (48)
agg_key_hash     = SHA256(P_agg) (32)
ecc_leaf_hash    = leaf hash of funding_ecc (32)
```

## Two phases, one set of messages

In phase one, nodes sign with P-521 only, which gives SHRINCS libraries and
their state handling time to mature. (Funding signatures are SHRINCS from
the start.) Phase two adds SHRINCS and the hybrid, with the P-521 signature
first so a phase-one verifier can still check it. The node id commits to both
keys from day one, so the move never changes an id
([ADR-002](docs/adr/002-two-phase-signatures.md), proposed).

The cost: until a verifier has seen a SHRINCS signature from a node, an
attacker who breaks P-521 can forge that node's messages. And if SHRINCS
changes before it's final, node ids change with it.

## The funding-key proof

The funding tree has two leaves. `funding_ecc` needs a signature under
`P_agg`, the aggregate P-521 key. `funding_hybrid` needs one under `P_agg`,
which it holds only as a hash, and one under each SHRINCS funding key.

An announcement carries each node's SHRINCS funding key, `SHA256(P_agg)` and
the hash of `funding_ecc`. A verifier rebuilds `funding_hybrid`, computes the
root, compares it with the output on chain, and checks one signature per
SHRINCS funding key. No P-521 funding key appears, so announcing a channel
doesn't give a quantum attacker a key to work on. The two nodes sign too, or
anyone could announce an output under someone else's node ids
([ADR-004](docs/adr/004-pqc-leaf-proof.md) and
[ADR-005](docs/adr/005-hybrid-leaf-proof.md), accepted).

What this shows is limited. The two announcing keys must approve every spend
through `funding_hybrid`, but can't spend alone, and a verifier can't check
who holds `P_agg`. Until ECC leaves are disabled, whoever holds `P_agg` can
move the output through `funding_ecc` without them. After that, the
announcing keys are needed for every spend only if the hidden leaf really is
an ECC leaf, which a verifier can't see. This is argued, not proven.

This depends on pq-lightning-channels hashing `P_agg` in `funding_hybrid`
([issue 83](https://github.com/Roasbeef/pq-lightning-channels/issues/83)).

## What it costs

Printed by `make sizes`, in bytes including the 2-byte type. A stateful
SHRINCS signature is 789 bytes at depth 16 and a stateless one 5,777; a P-521
signature is assumed to be 133. Funding signatures are assumed to come from a
leaf at depth 2.

| Message | PR 1371 | Phase one: P-521 | SHRINCS stateful | SHRINCS stateless | Hybrid, stateless |
|---|---:|---:|---:|---:|---:|
| `channel_announcement_2` | 259 | 1,873 | 3,189 | 23,591 | 23,857 |
| `announcement_signatures_2` | 146 | 785 | 1,443 | 11,644 | 11,777 |
| `channel_update_2` | 100 | 170 | 828 | 5,816 | 5,949 |
| `node_announcement_2` | 148 | 2,752 | 3,410 | 8,398 | 8,531 |
| One channel (announcement, two updates) | 459 | 2,213 | 4,845 | 35,223 | 35,755 |
| 50,000 channels | 23 MB | 111 MB | 242 MB | 1,761 MB | 1,788 MB |

The `node_announcement_2` row has an ML-KEM-768 onion key and an
ML-KEM-768+P521packed transport key.

Stateful signatures are small but need a counter that never rolls back, which
most nodes can't guarantee, so stateless is the safe default. Two things
soften that:

- **Batching** (specified). `channel_update_batch` signs all of a node's
  updates with one signature over a Merkle root. At 100 channels, a stateless
  update costs 321 bytes instead of 5,816.
- **Epoch keys** ([analysis only](docs/delegation.md)). The identity key signs
  a short-lived gossip key and the KEM keys once an epoch, and leaves are
  picked from the block height rather than a counter on disk.

## Formal Verification & Testing

`make check` round trips every message, checks that each decoder rejects
missing and malformed records, and confirms that the spec's size tables are
the tool's output. The PR 1371 column comes from lnd's own `lnwire` types. A
[Lean model](docs/formal/lean/README.md) proves that the encodings round trip
and are canonical and injective, and bounds the signature checks per
announcement.

Both cover encodings only: no hashes, no signatures, no node ids. There are
no test vectors, and signing time hasn't been measured. The spec's references
to BIPs 340, 341 and 360 are from memory.

## Open questions

- **Fresh P-521 keys.** A splice through either leaf reveals `P_agg`. Must
  the new output always use new P-521 funding keys?
- **Stateful signing.** Epoch certificates, a hardware counter, or stateless
  with batching?
- **Announcement leaves.** Which leaves of a SHRINCS funding key sign
  announcements? Without reserved ones, a phase-one announcement is 12,299
  bytes.
- **The cutover.** When do verifiers stop accepting P-521 alone, and on what
  signal?
- **P-521 signatures.** The algorithm and encoding aren't chosen.
- **Unannounced nodes.** What binds a node id to its KEM keys when there's no
  announcement?

The full list, with the issue that tracks each, is on the
[open questions page](docs/wiki/open-questions.md).

## Documents

- [Specification](docs/spec/pq-gossip.md): the draft messages and rules.
- [Signatures for gossip and invoices](docs/signatures.md): why SHRINCS, and
  the two phases.
- [Delegated gossip keys](docs/delegation.md): epoch certificates, and what
  a zero-knowledge ownership proof would need.
- [Decision records](docs/adr/README.md), the
  [wiki overview](docs/wiki/overview.md) and the [index](docs/index.md) of
  every document.
- [Handoff](docs/next.md): where things stand and what's next.

The funding output itself belongs to
[pq-lightning-channels](https://github.com/Roasbeef/pq-lightning-channels).

## Checks

```sh
make check   # gofmt, vet, tests, docs, and the spec's size tables
make sizes   # the size tables
make lean    # the Lean model (needs elan)
```

## License

MIT. See [LICENSE](LICENSE).
