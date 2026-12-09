# pq-lightning-gossip

Gossip and invoice authentication for Lightning on a base layer whose
outputs are script trees with P-521 and SHRINCS signatures: which scheme
signs `channel_announcement`, `channel_update`, `node_announcement` and
invoices, how a node's identity carries over from P-521 to SHRINCS, how a
channel announcement proves ownership of a script-tree funding output, and
what it costs.

This is a draft. There is no implementation of the protocol: no signing, no
verification and no gossip logic. The repository holds an analysis, a draft
spec written as a delta on gossip version 2 ([BOLTs PR
1371](https://github.com/lightning/bolts/pull/1371)), decision records, a
wiki, a Go package, `pqgossip`, with the wire encodings of the spec's records
and messages, a size tool, `cmd/gossipsize`, that prints every size the spec
quotes by serializing those messages, and a Lean model of the encodings. TLV types, message types, feature bits and scheme identifiers are
placeholders. The base layer has no BIP text yet, so what the spec needs from
it is listed as assumptions. Nothing about its security is proven, and the
decision records are proposed, not accepted.

## Why

Gossip version 2 signs its messages with BIP 340 and proves that two nodes
own a taproot funding output with one MuSig2 signature under the aggregate
of the two node keys and the two funding keys. Both halves fall to a
quantum attacker. They also do not carry over to the output type proposed in
[Design for a Bitcoin cryptography upgrade](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338):
there is no secp256k1, there is no output key for a proof to be anchored to,
MuSig2 has not been specified for P-521, and
[SHRINCS](https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md)
has no aggregation at all. BOLT 11 invoices have a related problem: the
public key can no longer be recovered from the signature, so the invoice
has to carry what the verifier needs.

The spec keeps PR 1371's messages, field layout, block-height timestamps and
signed-range rule, and changes four things: a node id becomes a hash of an
identity record that commits to both a P-521 and a SHRINCS key, every
signature carries a scheme byte, the ownership proof reveals the funding
tree's leaves instead of using an aggregate key, and `node_announcement_2`
carries KEM keys for the onion ([pq-sphinx](https://github.com/Roasbeef/pq-sphinx))
and the transport handshake. The analysis behind the choice of scheme is in
[docs/signatures.md](docs/signatures.md).

```text
node_id          = H_tag("lightning/node_id", identity_record)
identity_record  = p521_key (67) | shrincs_key (48)
signature_field  = scheme (1) | signature
funding_keys_i   = p521_key (67) | shrincs_key (48)
```

## Two phases, one set of messages

Phase one signs with P-521 only (scheme `0x01`, 133 byte signatures
assumed), so SHRINCS libraries and their state handling have time to mature.
Phase two adds SHRINCS (scheme `0x02`) and a hybrid (scheme `0x03`, the P-521
signature first so a phase-one verifier can still check it) without
changing any message. The node id commits to both keys from the day the node
is created, so the move to phase two never changes an id. The cost of that
choice is that a change to SHRINCS before it is final would force new node
ids ([ADR-002](docs/adr/002-two-phase-signatures.md)).

Phase one has a known weakness. Until a verifier has seen a
SHRINCS-bearing message from a node, an attacker who breaks P-521 can forge
that node's messages, and once a verifier has seen one it ignores that
node's P-521-only messages. When the P-521 cutover happens, after which
scheme `0x01` is rejected from everyone, is open.

## The funding-key proof

The funding output's tree has three leaves: an ECC leaf holding the
aggregate of the two P-521 funding keys, a PQC leaf holding the two SHRINCS
funding keys as a two-of-two, and a third leaf that needs both. The
announcement reveals all three by carrying each node's funding keys. A
verifier recomputes the root with the channel type's `FundingRoot` function
and compares it with the output on chain, and then the funding keys sign.
The two node signatures stay, since without them anyone could announce an
output built from keys they hold under two other nodes' ids. An earlier
design with an unspendable identity leaf was dropped
([ADR-003](docs/adr/003-no-identity-leaf.md)). The cost of the chosen design
is that the announcement makes the ECC leaf's key public from the day of
announcement.

## What it costs

Sizes are measured by `cmd/gossipsize` and printed by `make sizes`. They
assume a depth-16 stateful SHRINCS signature (789 bytes), a 5,777 byte
stateless one, and a 133 byte P-521 signature, which is itself an
assumption. Message sizes include the 2-byte type.

| Message | PR 1371 | Phase one: P-521 | SHRINCS stateful | SHRINCS stateless | Hybrid, stateless |
|---|---:|---:|---:|---:|---:|
| `channel_announcement_2` | 259 | 937 | 3,705 | 23,657 | 24,059 |
| `announcement_signatures_2` | 146 | 285 | 1,668 | 11,644 | 11,846 |
| `channel_update_2` | 100 | 170 | 828 | 5,816 | 5,949 |
| `node_announcement_2`, one ML-KEM-768 key | 148 | 1,497 | 2,155 | 7,143 | 7,276 |

The largest message in the tool's tables is 24,059 bytes against the
65,535 byte message limit, so nothing blocks SHRINCS on size. Per channel,
meaning one announcement and two updates, the totals are 459 bytes today,
1,277 bytes in phase one, 5,361 with stateful SHRINCS and 35,289 with
stateless SHRINCS. For 50,000 channels that is 23 MB, 64 MB, 268 MB and
1,764 MB.

Two mitigations are specified. Most nodes cannot meet the SHRINCS state
guide's rollback-resistance requirement, so stateless signing is the safe
default, and it is large. The optional `channel_update_batch` signs all of a
node's updates with one signature over a Merkle root: for a node with 100
channels a stateless update costs 321 bytes batched against 5,816
unbatched, and a depth-16 stateful node key refreshing every channel daily
lasts 65,536 days at 1,000 channels batched instead of 65. The tool also
prices the funding proof by option; with an aggregate P-521 proof and
stateless SHRINCS funding signatures, `channel_announcement_2` is 14,083
bytes.

## Use

The Go package `pqgossip` encodes and decodes the spec's messages. The
commands that exist:

```sh
make sizes   # print the size tables the spec quotes
make check   # Go format, vet and tests, the docs, and that the spec's tables match the tool
make lean    # build the Lean model of the message encodings (needs elan)
```

## Formal Verification & Testing

`make check` runs `gofmt`, `go vet` and `go test`, then checks that every
relative link resolves, that every wiki page has frontmatter, appears in the
index and has an inbound link, and that the tables between the `sizes:begin`
and `sizes:end` markers in the spec are exactly the output of
`cmd/gossipsize`. The Go tests round trip every message with generated
contents, check that each message refuses to decode without a compulsory
record, check the node id against a hash written out by hand, and check that
each record refuses a malformed value. Every message size is the length of a
message that was built and serialized, and the PR 1371 column is measured from
lnd's own `lnwire` types. The key and signature lengths that go into the
messages are the spec's assumptions and the figures cited from the SHRINCS
specification, so the sizes are measurements of an encoding of the spec, not
of a protocol implementation.

A Lean 4 model in [docs/formal/lean](docs/formal/lean/README.md), built by
`make lean` (not part of `make check`), machine checks that the five
messages' encodings round trip, are canonical and injective, and have the
stated lengths, and that its recomputed size tables agree with the numbers
`cmd/gossipsize` prints.
It also bounds the signature verifications for one `channel_announcement_2`.
It models encodings only, with no hash, P-521 or SHRINCS, so it proves
nothing about signatures, node ids or the security of the design. Seven
decoding rules the spec leaves open are tracked in
[issue 18](https://github.com/Roasbeef/pq-lightning-gossip/issues/18).

What that does not give you:

- No implementation of the protocol (the Go package is an encoding only), no
  test vectors, and no signing or verification time.
  The SHRINCS specification gives 1,707,229 SHA-256 compressions for an
  average stateless signature; it was not timed here.
- No security proof and no formal model of the design's security. The Lean model
  covers encodings only, and the security considerations in the spec are
  arguments in prose.
- The P-521 signature algorithm is not chosen, and MuSig2 on P-521 does not
  exist, so the 133 byte signature and the aggregate funding signature are
  assumptions.
- A stateful SHRINCS funding key has no defined way to sign an
  announcement, because the channel design spends leaf n on commitment
  number n.
- The spec's references to BIPs 340, 341 and 360 were written from memory
  and not checked against their text. The discussion on PR 1371 was not
  read, and the spec has not been checked against the current
  pq-lightning-channels design.
- A node that was never announced and is reached by URI has no
  announcement to learn KEM keys from.

[Open questions](docs/wiki/open-questions.md) lists all 19, each with what
it blocks. They are tracked as GitHub issues in this repository, linked
from that page.

## Documents

- [Handoff](docs/next.md): where things stand, what is proposed and what is
  next.
- [Signatures for gossip and invoices](docs/signatures.md): the analysis
  and the two-phase plan.
- [Draft spec](docs/spec/pq-gossip.md): node identity, agile signatures, KEM
  keys, the funding-key proof, the messages, batching, sizes and invoices.
- [Decision records](docs/adr/README.md): ADR-001 (superseded), ADR-002 and
  ADR-003.
- [Wiki overview](docs/wiki/overview.md) and the [index](docs/index.md) of
  every document.
- [Log](docs/log.md): the append-only record of changes and source reads.

## Layout

```text
README.md        This file.
AGENTS.md        The rules for the documents and the Go code.
Makefile         make check, make sizes, make lean.
*.go             Package pqgossip: the wire encodings of the messages.
cmd/gossipsize/  Prints the size tables the spec quotes.
scripts/         doc_check.sh.
docs/formal/lean The Lean model of the message encodings.
docs/            Spec, analysis, ADRs, handoff, log, raw pointers and the wiki.
```

## Related

[pq-sphinx](https://github.com/Roasbeef/pq-sphinx) is the onion, and its
suites decide the KEM keys `node_announcement_2` carries.
[pq-bolt-noise](https://github.com/Roasbeef/pq-bolt-noise) is the transport
handshake that uses the same keys.
[pq-lightning-channels](https://github.com/Roasbeef/pq-lightning-channels)
is the channel state machine and the funding output, and it must define
`FundingRoot`, the function the proof recomputes.

## Checks

```sh
make check   # Go format, vet and tests, doc links, wiki frontmatter and index, and the spec's size tables
make sizes   # the size tables
make lean    # the Lean model, separate from check
```

`check` and `sizes` need bash and Go; `lean` needs elan.

## License

MIT. See [LICENSE](LICENSE).
