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
| A3 | There are two leaf versions, whose values are not known. |
| A4 | The funding tree has exactly three leaves: the ECC leaf one level below the root, and the PQC and combined leaves under the other child. `PqcLeaf` computes the PQC leaf's hash from the two SHRINCS funding keys. Owned by pq-lightning-channels, whose tree has had two leaves since 2026-12-11, so this does not match it. |
| A5 | A P-521 key is a 67-byte compressed point and a signature is 133 bytes. ECDSA's `(r, s)` would be 132 bytes, changing each size by one byte per P-521 signature. pq-lightning-channels provisionally uses 66 and 132. |
| A6 | MuSig2 exists for P-521, with a 133-byte aggregate and a 66-byte partial signature. No source specifies it. Since ADR-004 no gossip message depends on it. |

A1 to A3 rest on BIP 341 and BIP 360 as recalled, not re-read (see
[sources recalled and not read](../sources/recalled-not-read.md)). The
assumptions bound the [funding-key proof](funding-key-proof.md) and every
size. When the base layer publishes BIP text, the handoff says to replace A1
to A6 with citations and write test vectors.
