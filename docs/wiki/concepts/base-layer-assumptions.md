---
title: Base-layer assumptions
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-gossip.md, docs/next.md]
---

# Base-layer assumptions

The base-layer proposal has no BIP text, so each fact the spec needs from it
is an assumption, marked where used. `AGENTS.md` forbids turning one into a
fact without a source. They are:

| Id | Assumption |
|---|---|
| A1 | The output is a witness program holding the 32-byte root of a Merkle tree of scripts, with no key path, `OP_v <root>`. |
| A2 | Leaf and branch hashing are as in BIP 341: tagged hashes, branch children in lexicographic order. The tags are unknown. |
| A3 | There are two leaf versions, ECC and PQC, whose values are not known. A script in a PQC leaf can check a P-521 signature and SHRINCS signatures separately. |
| A4 | The funding tree has exactly two leaves at depth 1: `funding_ecc`, holding `P_agg`, and `funding_hybrid`, holding `SHA256(P_agg)` and the two SHRINCS funding keys in byte order. `HybridLeaf` computes the second one's hash. Owned by pq-lightning-channels: its document 3, rules FO1 to FO6, with the hash of its [issue 83](https://github.com/Roasbeef/pq-lightning-channels/issues/83), ruled on 2026-12-21. |
| A5 | A P-521 key is a 67-byte compressed point and a signature is 133 bytes. ECDSA's `(r, s)` would be 132 bytes, changing each size by one byte per P-521 signature. pq-lightning-channels provisionally uses 66 and 132. |
| A6 | MuSig2 exists for P-521, with a 133-byte aggregate and a 66-byte partial signature. No source specifies it. Since ADR-004 no gossip message depends on it. |

A1 to A3 rest on BIP 341 and BIP 360 as recalled, not re-read (see
[sources recalled and not read](../sources/recalled-not-read.md)). The
assumptions bound the [funding-key proof](funding-key-proof.md) and every
size. When the base layer publishes BIP text, the handoff says to replace A1
to A6 with citations and write test vectors.
