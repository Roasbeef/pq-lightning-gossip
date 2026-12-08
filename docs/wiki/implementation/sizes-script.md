---
title: The size script
type: implementation
updated: 2026-12-07
sources: [scripts/sizes.py, Makefile, docs/spec/pq-gossip.md]
---

# The size script

`scripts/sizes.py` computes every size table the spec quotes, so that no size
is typed by hand. `make sizes` prints the tables as markdown. `make check`
runs `python3 scripts/sizes.py --check docs/spec/pq-gossip.md`, which fails
when the text between the `sizes:begin` and `sizes:end` markers in the spec
differs from the script's current output. After a change to the script or to
a message's fields, run `make sizes` and paste the output between the markers.

Its inputs are of three kinds, labelled in the script. Constants copied from
sources: the SHRINCS sizes at commit `f6ec72b`, the ML-KEM-768 and
DHKEM-P521+ML-KEM-768 public key sizes from pq-sphinx's `make sizes` run on
2026-12-07, BOLT 1's 65,535-byte message limit, and BIP 340 and secp256k1
sizes for the PR 1371 column. Assumptions no source fixes: the 67-byte P-521
key, the 133-byte P-521 signature and the MuSig2 sizes (A5 and A6, see
[base-layer assumptions](../concepts/base-layer-assumptions.md)). Illustrative
message contents: a mainnet channel of 10,000,000 satoshis, an update that
sets `cltv_expiry_delta`, `htlc_maximum_msat` and `fee_proportional_millionths`,
and a node announcement with 6 bytes of features, a color, a 16-byte alias
and one IPv4 address. The funding signatures are sized as stateful from a
tree of depth 16, an illustrative choice.

The output covers signature-field sizes, stateful signature size by depth,
message sizes per scheme, the funding-proof options, bytes per channel,
batching costs, batch proof sizes and the stateful budget of a depth-16 key.
Other pages that quote it: [funding-key proof](../concepts/funding-key-proof.md),
[batching](../concepts/update-batching.md),
[signature field](../concepts/signature-field.md).
The script was run as part of `make check` on 2026-12-07 and passed.
