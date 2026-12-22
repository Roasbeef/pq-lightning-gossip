---
title: The size tool
type: implementation
updated: 2026-12-17
sources: [cmd/gossipsize/main.go, cmd/gossipsize/sizes.go, Makefile, go.mod, docs/spec/pq-gossip.md]
---

# The size tool

`cmd/gossipsize` prints every size table the spec quotes, so that no size is
typed by hand. `make sizes` runs it and prints the tables as markdown.
`make check` runs `go run ./cmd/gossipsize -check docs/spec/pq-gossip.md` (the
`sizes-check` target), which fails when the text between the `sizes:begin`
and `sizes:end` markers in the spec differs from the tool's current output.
After a change to the tool or to a message's fields, run `make sizes` and
paste the output between the markers.

Every message size is the length of a message that was built and serialized.
The columns for this design are built from the types of package `pqgossip`,
described in [the wire encoding](wire-encoding.md). The PR 1371 column is
measured from lnd's own `lnwire` gossip v2 types (`lnwire.ChannelAnnouncement2`
and the others), which implement PR 1371's messages, and not from a formula.
The lnd version is the one in `go.mod`:
`v0.21.0-beta.rc2.0.20261125195613-f7e5f83a1f59`. The tool and the package are
in one Go module, so a change to a message's fields changes the sizes with no
second model to keep in step.

The tool replaced an earlier Python script, `scripts/sizes.py`, on 2026-12-09.
Before the Makefile was switched, the output of the two was compared with
`diff` on the same tree and was byte-identical, so no number in the spec
changed. That includes the PR 1371 column, which means the script's model of
PR 1371's messages agreed with lnd's implementation for the message contents
the tables use. The comparison was made once, by the planner of that change,
and `make check` does not repeat it.

Its inputs are of three kinds, and each constant in `cmd/gossipsize/sizes.go`
says which. Constants copied from sources: the SHRINCS sizes at commit
`f6ec72b`, the ML-KEM-768 public key size from pq-sphinx's `make sizes` run
on 2026-12-07, the ML-KEM-768+P521packed public key size (1,250 bytes) from
the suite table of pq-bolt-noise's spec, and BOLT 1's 65,535-byte message
limit. Assumptions no source fixes: the 67-byte P-521 key and the 133-byte
P-521 signature (A5, see
[base-layer assumptions](../concepts/base-layer-assumptions.md)). No MuSig2
size is used, since the funding proof has no P-521 signature. Illustrative
message contents: a mainnet channel of 10,000,000 satoshis, an update that
sets `cltv_expiry_delta`, `htlc_maximum_msat` and `fee_proportional_millionths`,
and a node announcement with 6 bytes of features, a color, a 16-byte alias
and one IPv4 address. In the stateful columns the funding signatures are
sized as stateful from a leaf at depth 2 (`announcementLeafDepth`), an
illustrative choice: a leaf near the root reserved for announcements, as in
the closing-leaf layout pq-lightning-channels proposes but has not adopted.
The stateless columns use stateless funding signatures. The funding-proof
table also compares a leaf at depth 16 (`fundingKeyDepth`) and stateless
funding signatures.

The output covers signature-field sizes, stateful signature size by depth,
message sizes per scheme, the funding-proof options, bytes per channel,
batching costs, batch proof sizes and the stateful budget of a depth-16 key.
Other pages that quote it: [funding-key proof](../concepts/funding-key-proof.md),
[batching](../concepts/update-batching.md),
[signature field](../concepts/signature-field.md).

The Lean model checks its own size tables against the numbers this tool
prints; see [the Lean model's README](../../formal/lean/README.md).
