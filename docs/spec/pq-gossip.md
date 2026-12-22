# Gossip with agile signatures, for channels on a script-tree output

Status: draft 0, 2026-12-07; funding-key proof revised 2026-12-17 under
ADR-004, accepted 2026-12-18. A delta on gossip version 2 (BOLTs PR 1371)
for channels whose funding output is a Merkle tree of scripts with P-521
and SHRINCS signatures. Nothing here is implemented or deployed, every TLV
type and feature bit is a placeholder, and nothing about its security is
proven. The base layer it builds on has no BIP text yet, so each fact this
document needs from it is listed as an assumption in
[Base-layer assumptions](#base-layer-assumptions).

## Overview

Gossip version 2 ([BOLTs PR 1371][pr1371]) replaces BOLT 7's messages with
pure TLV messages signed with BIP 340, and proves that two nodes own a
taproot funding output with one MuSig2 signature under the aggregate of
the two node keys and the two funding keys. On the output type proposed in
[Delving 3338][delving] none of that carries over as written: there is no
secp256k1, there is no output key for a proof to be anchored to, MuSig2 has
not been specified for P-521, and SHRINCS has no aggregation at all.

This document keeps PR 1371's messages, field layout, block-height
timestamps and signed-range rule, and changes four things.

1. **Node identity.** A node id is a 32-byte hash of an *identity record*
   that lists the node's P-521 key and its SHRINCS key. Both keys are
   committed when the node is created, even though phase one signs with
   P-521 only. See [Node identity](#node-identity).
2. **Signatures.** Every signature field carries a scheme identifier: P-521,
   SHRINCS, or a hybrid of the two that is a scheme of its own. Phase one
   requires P-521; phase two adds SHRINCS without changing any message. See
   [Signature schemes](#signature-schemes).
3. **Ownership proof.** The announcement reveals only the PQC leaf of the
   funding output's tree: the two nodes' SHRINCS funding keys, and the
   hashes of the other two leaves. A verifier recomputes the root and
   compares it with the output on chain, and the two SHRINCS funding keys
   sign the announcement, as PR 1371's proof does with the output key and
   `merkle_root_hash`. No P-521 funding key is published. The two nodes sign
   too, as today. See [The funding-key proof](#the-funding-key-proof).
4. **KEM keys.** `node_announcement_2` carries the node's static KEM
   public keys for the onion and the transport. See [KEM keys](#kem-keys).

It also specifies an optional extension that signs all of a node's
`channel_update_2` messages with one signature
([Batching](#channel_update_2-batching)), and computes every message size
with a script ([Sizes](#sizes)).

The two phases come from the owner's direction: gossip signs with P-521
only at first, so that SHRINCS signing libraries and their state handling
have time to mature, and adds SHRINCS later. [docs/signatures.md](../signatures.md)
says what phase one gives up. The phases apply to signatures made with a
node's identity keys. The funding signatures of a channel announcement are
SHRINCS from phase one, so that no P-521 funding key is published
([ADR-004](../adr/004-pqc-leaf-proof.md)).

## Table of contents

- [Conventions](#conventions)
- [Base-layer assumptions](#base-layer-assumptions)
- [Node identity](#node-identity)
- [Signature schemes](#signature-schemes)
- [KEM keys](#kem-keys)
- [The funding-key proof](#the-funding-key-proof)
- [Messages](#messages)
- [`channel_update_2` batching](#channel_update_2-batching)
- [Sizes](#sizes)
- [Invoices](#invoices)
- [Security considerations](#security-considerations)
- [Open questions](#open-questions)
- [References](#references)

## Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in
RFC 2119.

- `||` is concatenation of byte strings. Strings in double quotes are ASCII
  with no terminator.
- `H_tag(tag, x) = SHA256(SHA256(tag) || SHA256(tag) || x)`, the tagged hash
  of BIP 340, which BOLT 12 and PR 1371 also use.
- `MsgHash(message_name, field_name, x) = H_tag("lightning" || message_name
  || field_name, x)`. This is PR 1371's `MsgHash`, unchanged.
- The *signed range* of a message and the byte string `m` it yields are as
  in PR 1371: every TLV record whose type is in 0 to 239 or in 1000000000 to
  2999999999, in ascending type order, serialized as on the wire.
- BigSize, `tu32`, `tu64`, `u16`, `u32` and `sha256` are the types of BOLT 1.
- TLV types, message types, feature bits, scheme identifiers and suite
  identifiers in this document are placeholders. Where a message keeps a
  PR 1371 type number, the number is PR 1371's and is equally open.
- *Phase one* and *phase two* are defined in
  [Phases and verifier rules](#phases-and-verifier-rules).

## Base-layer assumptions

The base layer is described in [Delving 3338][delving] at the level of a
design, without BIP text. This document depends on the following, none of
which the proposal states in this form. Each is marked where it is used.

| Id | Assumption | Why it is assumed |
|---|---|---|
| A1 | The output is a witness program holding the 32-byte root of a Merkle tree of scripts, with no key path. Its script is `OP_v <root>` for a witness version `v` not yet assigned. | The proposal says the output "commits to the root of a Merkle tree of scripts (like P2MR)". BIP 360's P2MR is recalled as having this shape; it was not re-read for this document. |
| A2 | A leaf hash is `LeafHash(version, script)`, a tagged hash of the leaf version, the script's compact-size length and the script, and a branch hash is `BranchHash(a, b)`, a tagged hash of the two children in lexicographic order, both as in BIP 341. The tags are not known. | P2MR is described as taproot's tree without the key path. |
| A3 | There are two leaf versions, one of which the PQC leaf uses. | Stated in the proposal; the values are not. |
| A4 | The funding output's tree has exactly the three leaves of the channel type: an ECC leaf with the aggregate P-521 funding key, one level below the root, and under the root's other child a PQC leaf with the two SHRINCS funding keys as a two-of-two and a leaf that needs both. `PqcLeaf(shrincs_1, shrincs_2)` is the PQC leaf's hash, which a verifier can compute from the two keys; the order of the keys in the script is the channel type's. | The channel type fixes the scripts and the shape, and is owned by pq-lightning-channels. Its design document draws the ECC leaf one level above the other two; the script bytes and leaf version are not yet fixed there. |
| A5 | A P-521 public key is a 67-byte compressed SEC 1 point. A P-521 signature is 133 bytes: a 67-byte compressed nonce point and a 66-byte scalar. | The proposal fixes no encoding. ECDSA's `(r, s)` or an x-only nonce point would be 132 bytes, which changes each size in this document by one byte per P-521 signature. |
| A6 | MuSig2 exists for P-521, with `KeySort`, `KeyAgg`, a 133-byte aggregate signature and a 66-byte partial signature. | No source specifies it. The Delving thread raises the nonce derivation problem for a 521-bit group order and has no answer. Since ADR-004 no message here depends on it; the channel's ECC leaf still does. |

## Node identity

### The identity record and the node id

A node's identity is a fixed list of public keys, committed to by a hash.

1. `tlv_stream`: `identity_record`
2. types:
    1. type: 0 (`p521_key`)
    2. data:
        * [`67*byte`:`point`]
    1. type: 2 (`shrincs_key`)
    2. data:
        * [`48*byte`:`key`]

The node id is

    node_id = H_tag("lightning/node_id", identity_record)

where `identity_record` is the serialized TLV stream. A node id is 32 bytes.
Node ids are ordered as 32-byte strings, lexicographically.

`p521_key` is the key for scheme `0x01` and `shrincs_key` for scheme `0x02`
(see [Signature schemes](#signature-schemes)). Both are present from the
node's creation, in phase one as in phase two. Odd types are reserved for
keys of schemes defined later: they are hashed into the node id like any
other record, and a reader that does not know them skips them.

The creator of an identity record:

- MUST include `p521_key` and `shrincs_key`.
- MUST NOT include any other even type.
- MUST NOT use either key, or any key derived from the same secret, to sign
  anything other than the messages this document and its invoice
  counterparts define. In particular neither key is a funding key or any
  other key that signs transactions.
- SHOULD derive both secret keys from the node's seed under distinct labels,
  so that a node restored from its seed has the same id. (A restored node
  signs with SHRINCS on the stateless path only, as the SHRINCS
  specification requires when state is lost.)
- MUST NOT change the record. A different record is a different node id.

A reader of an identity record:

- MUST treat the record as invalid if `p521_key` or `shrincs_key` is
  missing, if either has the wrong length, if `p521_key` is not a valid
  compressed point on P-521, or if it contains an unknown even type.
- MUST otherwise compute the node id over the record exactly as received,
  including any odd types it does not understand.

### Why a hash of both keys, committed from the start

The requirement is that a node created in phase one becomes a phase-two
node with the same identity, with no channel closed, and that an attacker
who later breaks P-521 cannot attach a SHRINCS key of their own to a node
that already has one. The second part is what rules out the simpler
design.

The simpler design keeps a P-521 key as the node id and has
`node_announcement_2` certify a SHRINCS key with a P-521 signature once the
node is ready. After a break of P-521, the attacker can produce such a
certificate for any node id, binding a SHRINCS key whose secret they hold.
A verifier that already holds the genuine certificate can refuse the new
one. A verifier that first hears of the node after the break sees two
certificates, each with a valid P-521 signature and each followed by
valid SHRINCS signatures under its own key, and has nothing to choose
between them. Ordering by block height does not help, since the attacker
can backdate. Only an anchor that predates the break would, such as a
commitment on chain, and every channel would have to carry it.

A node id that is a hash of both keys has no binding step to forge. The
SHRINCS key is fixed by the id, and an attacker who breaks P-521 learns
nothing that lets them change it. Phase two does not add a key; it starts
using one the id already commits to. Channels announced in phase one name
their nodes by identity record, so they stay valid in phase two without a
splice.

The cost is that phase one needs SHRINCS key generation, and, since ADR-004,
one SHRINCS funding signature per announced channel, though not SHRINCS
signing for the node key. That is not a new dependency. The base-layer proposal requires
every output of the new type to have a SHRINCS spending path, so a node
cannot open a channel without generating SHRINCS keys for its funding
outputs. What phase one defers is the part that is hard to get right:
signing with the node key, often, and the state a stateful signature needs. (Argued; the base-layer
requirement is stated in [Delving 3338][delving].)

The node must choose its SHRINCS key's stateful tree when it generates the
key, since the tree's root is part of the public key. A balanced tree of
depth 16 allows 65,536 stateful signatures and costs 34,502,142 SHA-256
compressions to generate (the SHRINCS specification's key-generation
table). With batching (see [Batching](#channel_update_2-batching)) that
budget lasts a long time; without it, a busy node uses it up. A node that
does not intend to keep state can use depth 0, which the SHRINCS
specification defines as a key with no stateful signatures.

The other cost is that the id is a hash, not a key. A verifier needs the
record to check a signature, so the record travels in
`channel_announcement_2`, `node_announcement_2` and invoices, at 119 bytes
(computed, [Sizes](#sizes)). Every place a protocol names a node by its
33-byte key today names it by its 32-byte id instead.

The main risk of this design is that SHRINCS is a draft. If its parameters
change before it is final, the keys generated under the draft become keys
of an obsolete scheme, and a node whose id commits to one has to take a new
id to use the final scheme. Scheme `0x02` is therefore defined as SHRINCS
at the commit cited in [References](#references), and a final version
would be a new scheme with its own record type.

### What a verifier can trust after a break of P-521

Suppose an attacker can forge P-521 signatures from some moment on, and a
verifier first hears of node N after that moment.

| Node N | Verifier | What the verifier can trust |
|---|---|---|
| Has only ever signed with P-521 | Any | Nothing that N signed. Every message attributed to N may be forged. |
| Has published messages under scheme `0x02` or `0x03` | Phase one | Nothing that N signed. A phase-one verifier checks only the P-521 half of a hybrid, which the attacker can forge. |
| Same | Phase two, and it has received at least one of N's SHRINCS-bearing messages | Every update and node announcement it accepts from N. It rejects N's P-521-only updates and node announcements (see [Phases and verifier rules](#phases-and-verifier-rules)), and the SHRINCS key is fixed by N's id. Channel announcements signed with P-521 stay accepted until the cutover, so the attacker can still announce fake channels for N, at the cost of an output on chain for each. |
| Same | Phase two, before it has received any of N's SHRINCS-bearing messages | Nothing yet. It may accept forged P-521-only messages until a genuine message from N reaches it, after which it discards them. Gossip flooding makes that wait short unless the verifier is eclipsed. |
| Any | Phase two, after the P-521 cutover | Every message it accepts. P-521-only messages are rejected from every node, so a node that never moved to SHRINCS disappears from its graph. |

In every row, the binding from a node id to its SHRINCS key holds, because
it is a hash. What fails is the use of P-521 signatures for nodes, or by
verifiers, that have not moved on. The cutover is an open question; see
[Open questions](#open-questions).

## Signature schemes

### The signature field

Every signature in this document is a *signature field*:

1. subtype: `signature_field`
2. data:
    * [`byte`:`scheme`]
    * [`...*byte`:`signature`]

The field fills its TLV record, so the signature's length is the record's
length minus one.

| `scheme` | Name | Key | `signature` | Defined in |
|---|---|---|---|---|
| `0x01` | P-521 | `p521_key` of the identity record | 133 bytes (A5) | Phase one |
| `0x02` | SHRINCS | `shrincs_key` of the identity record, or a SHRINCS funding key | 548 to 4,619 bytes stateful, 5,777 stateless | Phase two for the identity key; phase one for funding keys |
| `0x03` | P-521 and SHRINCS | both keys of the identity record | the P-521 signature, then the SHRINCS signature | Phase one (P-521 half), phase two (both halves) |

The SHRINCS sizes are the specification's `SHRINCS_SF_SIGNATURE_SIZE_MIN`,
`SHRINCS_SF_SIGNATURE_SIZE_MAX` and `SHRINCS_SL_SIGNATURE_SIZE`. A SHRINCS
signature says which path made it in its first byte, the indicator, so no
field here repeats that.

Scheme `0x01` is the P-521 signature algorithm the base layer defines for
ECC leaves. That algorithm is not yet specified; see
[Open questions](#open-questions). Scheme `0x02` is `shrincs_sign` and
`shrincs_verify` from the SHRINCS specification at the cited commit.

Scheme `0x03` is a hybrid in the sense the SHRINCS specification describes
for hedging: both signatures are present, and a phase-two verifier accepts
only if both verify. The P-521 half comes first and has a fixed length, so
that a phase-one verifier, which does not verify SHRINCS node signatures,
can find and check it.

### What is signed

For a signature field named `field_name` in a message named `message_name`,
with signed-range bytes `m` and scheme byte `scheme`:

    sighash = MsgHash(message_name, field_name, scheme || m)

This is PR 1371's digest with the scheme byte placed in front of `m`.

- Under `0x01`, the P-521 algorithm signs `sighash` with `p521_key`.
- Under `0x02`, `shrincs_sign` signs `sighash` with `shrincs_key` and the
  context `ctx = "lightning" || message_name || field_name`.
- Under `0x03`, both of the above, each over the same `sighash`, which was
  computed with `scheme = 0x03`.

Three properties follow; each is argued, not proven.

**Domain separation by message and field.** The tag of `MsgHash` names the
message and the field, as in PR 1371, so no signature verifies as a
signature on another message or in another field.

**No stripping.** The scheme byte is inside `sighash`, so the P-521 half of
a hybrid does not verify as a scheme `0x01` signature. Removing the SHRINCS
half of a hybrid does not produce a P-521-only message that verifies.

**No replay against transactions.** SHRINCS takes a context of up to 255
bytes and binds it on both of its paths: the stateless path prefixes
`0x00 || len(ctx) || ctx` to the message, as SLH-DSA does, and the stateful
path builds `0x00 || len(ctx) || ctx || sl_root || message` before hashing
(from `shrincs_sign` and `slh_dsa_sign`). A Lightning signature uses a
non-empty context that starts with "lightning". Whatever context the base
layer uses for transactions (not yet specified), a gossip signature is not
a transaction signature unless the two contexts are equal. The identity
keys are also never transaction keys, by the rule in
[Node identity](#node-identity). P-521 has no context parameter; for it the
separation rests on the tagged hash and on the keys being distinct.

The longest context in this document is "lightning" with
`channel_announcement_2` and `node_signature_1`, 47 bytes.

### Phases and verifier rules

A node is in *phase one* if it implements this document with scheme
`0x01` for node signatures. It also verifies SHRINCS funding signatures,
which are scheme `0x02` in every phase
([The funding-key proof](#the-funding-key-proof)). It signals `option_gossip_pq` (feature bits 80/81, placeholders),
and sends and relays the messages of this document only to peers that
signal it, as PR 1371 does for its own messages.

A node is in *phase two* if it also signs and verifies node signatures with
SHRINCS. It signals
`option_gossip_pq_sigs` (82/83, placeholders), which depends on
`option_gossip_pq`.

The *P-521 cutover* is a later rule, after which phase-two verifiers stop
accepting scheme `0x01` from anyone. When it takes effect is not decided.

A node id is *upgraded*, for a verifier in phase two, if the verifier
holds a message from that node id carrying a scheme `0x02` or `0x03`
signature that it has verified in full. Whether the message was newer than
what the verifier already held does not matter; the verification is what
counts. A verifier MUST keep this fact across restarts, for example by
keeping the message.

The *refreshable* messages are `channel_update_2`, `node_announcement_2`
and `channel_update_batch`: the ones a node signs alone and can sign again
at any block. `channel_announcement_2` is not refreshable, since it needs
both peers and is tied to one output.

The rules below are for signature fields made with a node's identity
keys: the node signatures of `channel_announcement_2` and the signatures of
the refreshable messages. The funding signature fields of
`channel_announcement_2` are checked as
[The funding-key proof](#the-funding-key-proof) says, and the rules on
scheme `0x01` and `0x02` here do not apply to them. In particular a SHRINCS
funding signature under `0x02` is verified in every phase, before the
cutover as well, and does not make a verifier ignore the announcement.

A verifier, for each such signature field it checks:

- MUST look up the signer's identity record: from the message itself for
  `channel_announcement_2` and `node_announcement_2`, and from the
  channel's `channel_announcement_2` for `channel_update_2`.
- if `scheme` is `0x01`:
    - MUST verify the P-521 signature over `sighash` with `p521_key`.
    - if it is in phase two, the message is refreshable, and the node id is
      upgraded, MUST ignore the message.
    - if it is in phase two and the P-521 cutover has taken effect, MUST
      ignore the message.
    - in either case SHOULD NOT send a `warning` or close the connection,
      since an honest peer may relay such a message before it has seen the
      node's upgrade.
- if `scheme` is `0x02`:
    - if it is in phase one, or the P-521 cutover has not taken effect,
      MUST ignore the message, and SHOULD NOT send a `warning` or close the
      connection. Until the cutover a node's SHRINCS signatures count only
      inside a hybrid, so that a SHRINCS forgery alone, from a reused state
      counter or a break of SHRINCS, is not enough.
    - otherwise MUST accept only if `shrincs_verify(sighash, signature, ctx,
      shrincs_key)` returns true.
- if `scheme` is `0x03`:
    - MUST treat the field as invalid if `signature` is shorter than 133 +
      548 bytes.
    - MUST verify the first 133 bytes as a P-521 signature over `sighash`.
    - if it is in phase two, MUST also verify the rest as a SHRINCS
      signature over `sighash`, with `ctx` as above, and accept only if
      both verify.
    - if it is in phase one, accepts on the P-521 half alone.
- if `scheme` is any other value, MUST ignore the message, and SHOULD NOT
  send a `warning` or close the connection.
- if it is in phase two and a node id becomes upgraded:
    - SHOULD discard the refreshable scheme `0x01` messages from that node
      id that it holds, and MAY query its peers for that node's current
      messages.
    - MUST let a refreshable message from that node id with a verified
      `0x02` or `0x03` signature replace a held `0x01` message for the same
      channel and direction, or the same node, whatever their
      `block_height`. Otherwise an attacker who forges a `0x01` message at
      every new block would keep the genuine one out.
- MUST let a `channel_announcement_2` for an outpoint it already holds
  replace the held one if the outpoint, both node ids, both funding keys and
  `pqc_leaf_path` are the same, each node signature is under `0x03` where
  the held one was under `0x01`, and both SHRINCS funding signatures are
  valid. This is the one exception to PR 1371's rule of one announcement per
  output.

A signer:

- in phase one, MUST sign with scheme `0x01`, or MAY sign with `0x03` once
  it can sign with SHRINCS.
- MUST NOT sign with `0x02` before the P-521 cutover, since verifiers
  ignore it until then. It SHOULD use `0x03` in phase two.
- once it can sign with SHRINCS, SHOULD always use `0x03` (or `0x02` after
  the cutover). A node restored from its seed cannot know whether it has
  published a hybrid before, so this is how it keeps the next rule.
- MUST NOT sign a refreshable message with `0x01` once it has published a
  message signed with `0x02` or `0x03`. Phase-two verifiers would ignore
  it, and the network's views of the node would diverge.
- in phase two, SHOULD re-sign the announcements of its channels that were
  signed with `0x01`, with its peer, under `0x03`, before the P-521
  cutover. After the cutover an announcement signed with `0x01` is
  ignored, and the channel drops out of the graph.
- MUST follow the SHRINCS specification's rules for state: a stateful
  signature only from a counter that is durably advanced before the
  signature is released, and the stateless path whenever the counter is in
  doubt.

#### Rationale

The rule that a verified SHRINCS-bearing message disables P-521-only
messages from the same node needs no new field. The message is its own
evidence: only the holder of the SHRINCS key behind the node id can
produce it. A node never needs to go back to P-521 only, because the
SHRINCS stateless path is always available to it.

The rule applies to refreshable messages only. A channel announced in phase
one carries `0x01` signatures, and dropping it when its owner upgrades
would contradict the promise that phase-one channels stay valid. Forging a
channel announcement also costs the attacker an output on chain, so
leaving announcements under `0x01` until the cutover is a smaller exposure
than leaving updates.

Bare SHRINCS is not accepted before the cutover so that the hybrid is a
hedge in both directions while P-521 stands: a forger needs both halves.

Hybrid is a scheme of its own, rather than two optional signature fields,
so that each message has exactly one signature per signer and the rule a
verifier applies is a function of one byte.

## KEM keys

A node advertises the static KEM public keys that other nodes use to reach
it: one for the onion ([pq-sphinx][pq-sphinx]) and one for the transport
handshake (pq-bolt-noise). These are always two separate key pairs (the
owner's ruling of 2026-12-21, pq-bolt-noise ADR-004), so a node announces at
least two keys.

A node learns a peer's keys from gossip. The existing gossip network
bootstraps the new one, in the P-521 phase as well, and today's
`node_announcement` can carry the new keys in a TLV (the owner's ruling of
2026-12-07). The case that is left is a node that was never announced and
is reached by URI, which has no announcement to read; see
[Open questions](#open-questions).

1. subtype: `kem_key`
2. data:
    * [`u16`:`suite`]
    * [`byte`:`usage`]
    * [`u16`:`len`]
    * [`len*byte`:`public_key`]

| `usage` bit | Meaning |
|---|---|
| 0 | The key is the node's onion key for `suite`. |
| 1 | The key is the node's transport static key for `suite`. |

A node sets bit 0 on one entry and bit 1 on another; no entry sets both,
since the onion key and the transport key are separate key pairs. A node
that supports several suites lists entries for each. `suite` names a KEM
suite, which fixes the public key's length. Suite identifiers have to cover
the transport's suites as well as pq-sphinx's: the transport's mandatory
`ML-KEM-768+P521packed` is not a pq-sphinx suite. No suite identifier is
assigned yet ([pq-onion-routing.md][pq-sphinx-spec], "Suites").

The `kem_keys` TLV of `node_announcement_2` (see
[`node_announcement_2`](#node_announcement_2)) carries `[...*kem_key:keys]`.

The sender:

- MUST include an entry with bit 0 set and an entry with bit 1 set.
- MUST NOT set both bit 0 and bit 1 on one entry.
- MUST list entries in strictly ascending order of `suite`, then `usage`.
- MUST NOT set the same usage bit in two entries of the same suite.
- MUST NOT set bits other than 0 and 1.
- MUST NOT use one key pair for two suites, as the pq-sphinx specification
  requires.

The receiver:

- MUST ignore the message if `kem_keys` cannot be parsed, if entries are
  not in strictly ascending order, if two entries of one suite share a
  usage bit, or if one entry sets both bit 0 and bit 1.
- MUST ignore an entry whose `suite` it does not know, and MUST ignore
  usage bits it does not know.
- for a known suite, MUST ignore the message if `len` is not that suite's
  public key length.

A KEM key is not part of the identity record, so a node can replace it by
publishing a new `node_announcement_2`. Its authenticity is the signature's:
P-521 in phase one, SHRINCS in phase two. A key published in phase one is
safe against an attacker who records traffic now and breaks P-521 later,
since breaking the signature afterwards does not help decrypt traffic sent
to the real key. It is not safe against an attacker who can forge P-521
signatures at the time: they can publish their own key under the node's
id. [docs/signatures.md](../signatures.md) discusses what that allows.

## The funding-key proof

This section follows [ADR-004](../adr/004-pqc-leaf-proof.md), accepted,
which amends ADR-003. It replaces ADR-003's proof, which revealed all three
leaves and had the P-521 funding keys sign.

### What the announcement reveals, and the root check

The funding output's tree has three leaves, as the channel type of
pq-lightning-channels defines them (A4): an ECC leaf holding `P_agg`, the
aggregate of the two P-521 funding keys, one level below the root; and,
under the root's other child, a PQC leaf holding the two SHRINCS funding keys
as a two-of-two and a combined leaf that needs both. The ECC leaf can spend
the whole output on its own, and so can the PQC leaf.

The announcement reveals the PQC leaf and nothing more. It carries each
node's SHRINCS funding key and one path:

    funding_key_i = shrincs_key (48 bytes)
    pqc_leaf_path = combined_leaf_hash (32 bytes) || ecc_leaf_hash (32 bytes)

`combined_leaf_hash` and `ecc_leaf_hash` are the leaf hashes (A2) of the
combined leaf and the ECC leaf: the two siblings on the path from the PQC
leaf to the root, nearest first. A verifier computes

    pqc_leaf = PqcLeaf(funding_key_1, funding_key_2)
    root'    = BranchHash(BranchHash(pqc_leaf, combined_leaf_hash), ecc_leaf_hash)

where `PqcLeaf` is the channel type's leaf hash of its PQC script for the two
keys (A4), and compares `root'` with the output's root. Since `BranchHash`
orders its children (A2), the path needs no direction bits. A match shows,
given that the hashes of A2 are collision resistant and are the ones
consensus uses, that the output's tree has a two-of-two leaf under exactly
these two SHRINCS keys, spendable with this path. It does not show that anyone holds their secrets, so the funding keys
then sign.

No P-521 funding key is carried. `P_agg` and the two keys it aggregates stay
behind `ecc_leaf_hash` and `combined_leaf_hash`, as they do for an
unannounced channel, until a spend reveals them.

### Who signs

The announcement carries two kinds of signature. The two node signatures
(`node_signature_1` and `node_signature_2`) are signature fields under the
identity records, unchanged from [Signature schemes](#signature-schemes),
and follow the phases. The two funding signatures,
`shrincs_funding_signature_1` and `_2`, are signature fields with scheme
`0x02`, one under each `funding_key`, and are the same in every phase: a
phase-one verifier checks them too. There is no P-521 funding signature and
no MuSig2 session, so this proof does not depend on A6.

The digest is the one of [What is signed](#what-is-signed), with
`message_name` `channel_announcement_2`, the field name of the field being
signed, scheme byte `0x02`, and `m` the signed range of the announcement.
The funding keys and `pqc_leaf_path` are in the signed range, so every
signature covers both funding keys, the path, both identity records and the
outpoint. The SHRINCS context is `"lightning" || message_name ||
field_name`, so a funding signature on gossip is not a signature on a
transaction.

A stateful funding signature spends a leaf of the funding key's tree, and
the channel design assigns leaf n of the funding key to commitment number n.
A node:

- MUST NOT sign an announcement from a leaf that the channel type assigns to
  a commitment number, or to any other use.
- MUST sign from a leaf that the channel type reserves for announcements,
  if the key has one left, and otherwise with SHRINCS's stateless path.
- MUST NOT make two signatures from the same leaf, even of the same
  announcement. SHRINCS's stateful path is deterministic, so a second
  signature of the same signed range would repeat the first byte for byte,
  but a node can resend the stored signature instead, and the rule spares it
  from comparing signed ranges.
- MUST record durably that a leaf is used before it releases a signature
  from it.
- if it cannot tell which of its announcement leaves are used, as after a
  restore, MUST use the stateless path.

Reserving announcement leaves is a requirement on pq-lightning-channels,
which owns the key's layout. A key needs one per announcement: one when the
channel is first announced, and one more for each splice that keeps the
SHRINCS funding key but moves the output, and for each change to the signed
range, such as a reorganization that changes `short_channel_id`. Leaves near the root make the signature short. That
repository's closing-leaf layout, a proposal it has not adopted, already
places a chain of leaves near the root of the funding key; announcement
leaves could share it. The size tables take a leaf at depth 2 as an
illustrative choice and also price depth 16 and the stateless path.

### Verification

Given a `channel_announcement_2`, a verifier:

1. Finds the output named by `short_channel_id` and `outpoint` and checks
   it as PR 1371 does: unspent, the same output under both names, and an
   amount of at least `capacity_satoshis`.
2. Checks that the output's script is `OP_v <32 bytes>` for the new output
   type (A1), and takes `root` to be the 32 bytes.
3. Computes `node_id_1` and `node_id_2` from the two identity records and
   checks that `node_id_1` is less than `node_id_2`.
4. Computes `root'` from `funding_key_1`, `funding_key_2` and
   `pqc_leaf_path`, and checks that it equals `root`.
5. Verifies `shrincs_funding_signature_1` under `funding_key_1` and
   `shrincs_funding_signature_2` under `funding_key_2`.
6. Verifies both node signatures under
   [Phases and verifier rules](#phases-and-verifier-rules).

Steps 1 to 4 are cheap and come before any signature, since a stateless
SHRINCS verification costs up to 2,792 SHA-256 compressions (SHRINCS
specification, verification table).

### Why the node signatures stay

PR 1371 puts the node keys inside its aggregate, so one signature shows
both that the funding keys signed and that the nodes did. Here the node ids
are hashes, SHRINCS has no aggregation, and the two node signatures are
signature fields as everywhere else, so the nodes sign separately.
Without them, anyone could build an output with funding keys they hold and
announce it under two other nodes' ids, to attract payments that then fail
or to make a node look larger than it is. The node signatures also bind the
fields that are not on chain: `short_channel_id`, `capacity_satoshis`,
`features` and the chain.

Neither this proof nor PR 1371's shows that the output is a working
channel. Two colluding nodes can announce an output that only one of them
controls, by choosing the funding keys. That is unchanged, as is PR 1371's
rule against two announcements for one output with different node ids.
Because the other two leaves are hidden, a verifier also does not learn
that the output is the channel type: an output with any two sibling hashes
beside a SHRINCS two-of-two in the right place passes. It does learn that the two
signers can spend the whole output, which is what the proof is for. PR
1371's `merkle_root_hash` hides a taproot output's script tree in the same
way.

### What the announcement reveals about the channel

A force close reveals one leaf. A spend through the ECC leaf reveals `P_agg`
and the hash of the branch that holds the other two leaves; a spend through
the PQC leaf reveals the two SHRINCS funding keys, `combined_leaf_hash` and
`ecc_leaf_hash` (argued from the tree shape, under A4).

The announcement reveals exactly what a spend through the PQC leaf would,
to everyone, from the day it is sent: the two SHRINCS funding keys and the
two hashes. It also ties the funding keys to two node ids, which a spend
does not. It reveals no P-521 key. An attacker who can compute a P-521
discrete logarithm learns nothing from it about `P_agg`, which stays behind
two tagged hashes, so an announced channel's ECC leaf is exposed only when a
spend reveals `P_agg`, as for an unannounced channel. This rests on the
preimage resistance of the hashes of A2 and is argued, not proven. It also
holds only if no earlier spend has revealed `P_agg`: a splice that spends
the old output through the ECC leaf and keeps the same P-521 funding keys in
the new output publishes `P_agg` on chain. Fresh P-521 funding keys for each
output after such a spend are a requirement on pq-lightning-channels. The
SHRINCS keys are hash-based, and publishing them is not argued to weaken
them.

Under ADR-003 the announcement revealed both P-521 funding keys, and with
them `P_agg`, for the channel's life. That exposure is what ADR-004 removes.

An unannounced channel reveals nothing: its tree has the same three leaves
and the same shape as an announced one, and nothing is published until the
peers announce. It can be announced later, under PR 1371's
`option_gossip_announce_private`, without a splice, because both peers
already hold each other's SHRINCS funding keys and the leaf hashes, and
nothing in the output has to change. A channel whose funding keys are
replaced by a splice has to be announced again, as under PR 1371.

### Compared with PR 1371's proof

| | PR 1371 | This document |
|---|---|---|
| Proof anchored to | The taproot output key and `merkle_root_hash` | The PQC leaf and a two-hash path, recomputed to the output's root |
| Signatures in the announcement | One, under the aggregate of the node keys and funding keys | Two node signatures and two SHRINCS funding signatures |
| Cryptography it needs | MuSig2 on secp256k1 | SHRINCS, in every phase; no MuSig2 |
| Funding keys sign gossip | Yes | The SHRINCS funding keys only |
| Keys that can spend the output, revealed | The output key | Only the SHRINCS funding keys; no ECC key |
| Cost on chain | None | None |
| Phase one size | 259 bytes | 1,871 bytes, funding signatures from a leaf at depth 2; 12,297 with stateless ones ([Sizes](#sizes)) |

## Messages

Each message is a delta on PR 1371's message of the same name. Requirements
that this document does not mention are PR 1371's, unchanged. The TLV
types are placeholders. A message whose funding output is P2WSH or P2TR
stays under PR 1371; this document covers only outputs of the new type.

### `announcement_signatures_2`

Type 260, as in PR 1371.

| Type | PR 1371 | This document |
|---|---|---|
| 0 | `channel_id` | Unchanged |
| 2 | `short_channel_id` | Unchanged |
| 4 | `partial_signatures`, two 32-byte MuSig2 partial signatures | `node_signature`: a signature field |
| 6 | `funding_txid` | Unchanged |
| 10 | | `shrincs_funding_signature`: a signature field with scheme `0x02`, under this node's SHRINCS funding key |

Type 10 exists because the funding signatures of
[The funding-key proof](#the-funding-key-proof) are made by the two nodes
separately, and each node sends its own. Type 8 is not used. There is no
MuSig2 session for the announcement, so the nonce TLVs that PR 1371 adds to
`channel_ready`, `splice_locked` and `channel_reestablish` for it are not
sent.

The sender:

- MUST send `announcement_signatures_2` under PR 1371's conditions.
- MUST build the `channel_announcement_2` for the funding output named by
  `funding_txid` as in
  [`channel_announcement_2`](#channel_announcement_2), and set
  `node_signature` to its signature field over it: field name
  `node_signature_1` if its node id is `node_id_1`, otherwise
  `node_signature_2`.
- MUST set `shrincs_funding_signature` to its signature with its SHRINCS
  funding key, with field name `shrincs_funding_signature_1` or `_2` as its
  funding key comes first or second, signed from a leaf as
  [Who signs](#who-signs) requires.
- when asked to retransmit, MUST send the same `node_signature` and
  `shrincs_funding_signature` bytes it sent before for that `funding_txid`,
  and MUST NOT sign again, as long as the announcement's signed range is
  unchanged. A changed signed range is a new announcement, and its funding
  signature comes from a new reserved leaf or the stateless path. A new stateful signature would spend a leaf of its
  tree for nothing. Re-signing a phase-one announcement under `0x03` (see
  [Phases and verifier rules](#phases-and-verifier-rules)) is a new node
  signature, not a retransmission, and is sent once; the funding signature
  is resent as it was, so the re-signed announcement MUST have a signed
  range identical to the first.

The receiver:

- MUST check `funding_txid` and `short_channel_id` as PR 1371 does.
- MUST build the same `channel_announcement_2` and verify `node_signature`
  with the sender's identity record, under
  [Phases and verifier rules](#phases-and-verifier-rules).
- if `shrincs_funding_signature` is missing, or its scheme is not `0x02`:
    - SHOULD send a `warning`, MAY close the connection, and MUST ignore
      the message.
- MUST verify `shrincs_funding_signature` under the sender's SHRINCS funding
  key.
- if a signature is invalid, MAY send a `warning` and close the
  connection, or send an `error` and fail the channel.
- if the sender's scheme is one it cannot verify, SHOULD send a `warning`
  and MUST NOT announce the channel. A peer that sends what its channel
  partner cannot check has broken the negotiation, not the channel.
- once it has sent and received valid signatures for the same
  `funding_txid`, SHOULD queue the `channel_announcement_2`.

### `channel_announcement_2`

Type 267, as in PR 1371.

| Type | PR 1371 | This document |
|---|---|---|
| 0 | `chain_hash` | Unchanged |
| 2 | `features` | Unchanged |
| 4 | `short_channel_id` | Unchanged |
| 6 | `capacity_satoshis` | Unchanged |
| 8 | `node_id_1`, a point | `identity_record_1`: the identity record of `node_id_1` |
| 10 | `node_id_2`, a point | `identity_record_2`: the identity record of `node_id_2` |
| 12 | `bitcoin_key_1` | `funding_key_1`: [`48*byte`:`shrincs_key`], the SHRINCS funding key of `node_id_1` |
| 14 | `bitcoin_key_2` | `funding_key_2`: the same for `node_id_2` |
| 16 | `merkle_root_hash` | Not used |
| 18 | `outpoint` | Unchanged |
| 20 | | `pqc_leaf_path`: [`32*byte`:`combined_leaf_hash`][`32*byte`:`ecc_leaf_hash`] |
| 240 | `signature`, one BIP 340 signature | `node_signature_1`: a signature field |
| 242 | | `node_signature_2`: a signature field |
| 246 | | `shrincs_funding_signature_1`: a signature field with scheme `0x02`, under `funding_key_1` |
| 248 | | `shrincs_funding_signature_2`: the same under `funding_key_2` |

`node_id_1` and `node_id_2` are not sent; they are computed from the
records. Types 8 to 20 are in the signed range, so every signature covers
both identity records, both funding keys and the path. Types 240 and above
are not. Types 12 and 14 keep PR 1371's numbers with a different content,
and types 20, 246 and 248 are new: the funding keys and the path are needed
to rebuild the root, and the funding signatures are the proof. Type 244 is
not used.

The sender:

- MUST set `short_channel_id`, `outpoint` and `capacity_satoshis` as PR
  1371 does.
- MUST set `identity_record_1` and `identity_record_2` to the two nodes'
  records, such that `node_id_1` is less than `node_id_2`, and
  `funding_key_1` and `funding_key_2` to the SHRINCS funding keys of the
  same two nodes in the same order.
- MUST set `pqc_leaf_path` to the leaf hashes of the funding output's
  combined leaf and ECC leaf, in that order.
- MUST NOT set `merkle_root_hash`.
- MUST set `node_signature_1` and `node_signature_2` to the two nodes'
  signature fields from `announcement_signatures_2`.
- MUST set `shrincs_funding_signature_1` and `_2` from the two nodes'
  `announcement_signatures_2`.

The receiver:

- if `short_channel_id`, `outpoint`, `capacity_satoshis`, either identity
  record, either funding key, `pqc_leaf_path`, either node signature or
  either funding signature is missing:
    - SHOULD send a `warning`, MAY close the connection, and MUST ignore
      the message.
- if `merkle_root_hash` is present, or either identity record is invalid,
  or either funding key is not 48 bytes, or `pqc_leaf_path` is not 64 bytes,
  or `node_id_1` is not less than `node_id_2`, or a funding signature field
  has a scheme other than `0x02`:
    - SHOULD send a `warning`, MAY close the connection, and MUST ignore
      the message.
- MUST perform the steps of [Verification](#verification), handling a
  missing or spent output and a short amount as PR 1371 does.
- if the computed root does not match the output:
    - SHOULD send a `warning`, MAY close the connection, and MUST ignore
      the message.
- if a node signature uses a scheme it cannot verify:
    - MUST ignore the message and SHOULD NOT send a `warning`.
- if any signature it checks is invalid:
    - SHOULD send a `warning`, MAY close the connection, and MUST ignore
      the message.
- otherwise MUST proceed as PR 1371 does, including its rule for two valid
  announcements of the same transaction with different node ids.

### `channel_update_2`

Type 271, as in PR 1371. The fields are unchanged except:

| Type | PR 1371 | This document |
|---|---|---|
| 240 | `signature`, BIP 340 | `signature`: a signature field |
| 242 | | `batch_proof`, see [Batching](#channel_update_2-batching) |

The signer is the node named by the direction byte of `short_channel_id`,
and its key comes from the identity record in the channel's
`channel_announcement_2`.

The origin node:

- MUST set exactly one of `signature` and `batch_proof`.
- if it sets `signature`, MUST sign under
  [Phases and verifier rules](#phases-and-verifier-rules), with message
  name `channel_update_2` and field name `signature`.
- for an unannounced channel, MUST sign with `signature` and not with a
  batch, and MUST NOT forward the update, as PR 1371 requires.

The receiving node:

- if both or neither of `signature` and `batch_proof` are present, SHOULD
  send a `warning`, MAY close the connection, and MUST ignore the message.
- MUST verify `signature` under
  [Phases and verifier rules](#phases-and-verifier-rules), or
  `batch_proof` as in [Batching](#channel_update_2-batching).
- if the scheme is one it cannot verify, MUST ignore the message and
  SHOULD NOT send a `warning`.

### `node_announcement_2`

Type 269, as in PR 1371.

| Type | PR 1371 | This document |
|---|---|---|
| 4 | `node_id`, a point | `identity_record` |
| 6 | | `kem_keys`: [`...*kem_key`:`keys`], see [KEM keys](#kem-keys) |
| 240 | `signature`, BIP 340 | `signature`: a signature field |

The node id is computed from `identity_record`. Both `identity_record` and
`kem_keys` are in the signed range.

The sender:

- MUST set `identity_record` to its record, and `kem_keys` as in
  [KEM keys](#kem-keys).
- MUST sign under [Phases and verifier rules](#phases-and-verifier-rules),
  with message name `node_announcement_2` and field name `signature`.

The receiver:

- if `identity_record`, `kem_keys` or `signature` is missing, or the record
  is invalid, SHOULD send a `warning`, MAY close the connection, and MUST
  ignore the message.
- MUST treat the node as known only if its computed node id appears in a
  `channel_announcement_2` it holds, as PR 1371 requires of `node_id`.
- MUST check `kem_keys` as in [KEM keys](#kem-keys).
- MUST verify `signature` under
  [Phases and verifier rules](#phases-and-verifier-rules). If the scheme is
  one it cannot verify, MUST ignore the message and SHOULD NOT send a
  `warning`.

## `channel_update_2` batching

This extension lets a node sign all of its current `channel_update_2`
messages with one signature, over a Merkle root of their contents, and
send each update with its path instead of its own signature. It needs no
new cryptography. It is specified here far enough to cost it.

### The batch

1. type: 273 (`channel_update_batch`), a placeholder
2. data:
    * [`channel_update_batch_tlvs`:`tlvs`]

1. `tlv_stream`: `channel_update_batch_tlvs`
2. types:
    1. type: 0 (`chain_hash`)
    2. data:
        * [`chain_hash`:`chain_hash`]
    1. type: 2 (`node_id`)
    2. data:
        * [`32*byte`:`node_id`]
    1. type: 4 (`block_height`)
    2. data:
        * [`u32`:`block_height`]
    1. type: 6 (`update_root`)
    2. data:
        * [`sha256`:`root`]
    1. type: 8 (`update_count`)
    2. data:
        * [`u16`:`count`]
    1. type: 240 (`signature`)
    2. data:
        * [`signature_field`:`sig`]

`chain_hash` defaults to mainnet's, as in PR 1371. The signature is made
under [Phases and verifier rules](#phases-and-verifier-rules) with message
name `channel_update_batch` and field name `signature`.

For `count` updates with signed-range bytes `m_0` to `m_(count-1)`, the
leaves are `H_tag("lightning/update_leaf", m_i)`. The tree has depth
`D = ceil(log2(count))`, or 0 when `count` is 1; positions from `count` to
`2^D - 1` hold 32 zero bytes, and a parent is
`H_tag("lightning/update_branch", left || right)`. The root is
`update_root`. Unlike the funding tree, children are not sorted, because
the leaf index is part of the proof.

The `batch_proof` TLV of `channel_update_2` is

    [u16:index][D*sha256:path]

and a verifier folds the leaf up the path, taking bit `k` of `index` to mean
that the node at level `k` is a right child, and looks up the result among
the batches it has accepted from the signer. The root is not sent with
each update, since the fold produces it.

The origin node:

- MUST include only updates of announced channels, since the count would
  reveal unannounced ones.
- MUST NOT include two updates for the same channel and direction.
- MUST send the batch to a peer before any update that refers to it.
- MUST set `block_height` under PR 1371's rate-limiting rules, applied to
  batches as to `node_announcement_2`, and at least as high as every
  update's `block_height`.

The receiver:

- MUST verify the batch signature with the record of `node_id`, under
  [Phases and verifier rules](#phases-and-verifier-rules), and MUST NOT
  accept a batch from a node it does not know from a
  `channel_announcement_2`.
- MUST accept a batched update only if the folded root equals the
  `update_root` of an accepted batch from the update's signer, `index` is
  less than its `count`, and the path has that batch's `D` hashes.
- MAY hold an update whose batch it has not received for a short time, and
  MAY query for the batch. How queries name a batch is not specified.
- MUST keep each batch for as long as it holds an update that refers to
  it, so that it can relay the update with a proof that resolves.
- MUST otherwise apply PR 1371's rules to the update, including that its
  `block_height` is newer than the last one it accepted for that channel
  and direction.

### Cost and recommendation

From [Sizes](#sizes): at 100 channels a node's batched update costs 264
bytes under P-521 against 170 with its own signature, and 321 under
stateless SHRINCS against 5,816. Under stateful SHRINCS it is 271 against
828. In signing, a refresh of every channel is one signature instead of one
per channel, and a stateful key of depth 16 lasts 65,536 refreshes rather
than 655 days at one update per channel per day for 100 channels
(computed; the rate is illustrative).

Recommendation: **phase two, with verification specified from phase one.**
In phase one batching costs bytes and P-521 signing is cheap, so senders
gain nothing; senders SHOULD NOT batch. In phase two it is the largest
saving available. It brings a busy node's update under stateless SHRINCS
below the size of an update under stateful SHRINCS without batching, which
means a node can sign gossip with no state at all. That matters because
the SHRINCS state guide says a filesystem or an SQL database alone is not
suitable storage for a state counter. Verifiers SHOULD implement batch
verification in phase one, since it is only hashing, so that phase-two
senders can rely on it.

## Sizes

All sizes are measured by `cmd/gossipsize` (`make sizes`) from messages that
were built and serialized, and `make check` fails if the tables below are not
its current output. The inputs it copies from sources, the assumptions it
makes (A5 above) and the illustrative message contents are constants in
`cmd/gossipsize/sizes.go`, each labelled with which kind it is.
The message contents are: a mainnet channel of 10,000,000 satoshis with no
`features`; an update that sets `cltv_expiry_delta`, `htlc_maximum_msat`
and `fee_proportional_millionths`; and a node announcement with 6 bytes of
features, a color, a 16-byte alias and one IPv4 address.

<!-- sizes:begin -->
Inputs: P-521 key 67 bytes, P-521 signature 133 bytes (assumed). SHRINCS key 48 bytes, stateless signature 5,777 bytes, stateful signature 789 bytes (balanced tree of depth 16). Identity record 119 bytes. Funding key record 48 bytes, the SHRINCS funding key alone. PQC leaf path record 64 bytes. Stateful funding signatures are 564 bytes, from a leaf at depth 2, an illustrative choice. Every signature field adds a 1-byte scheme identifier.

Signature field, the value of one signature TLV, in bytes.

| Scheme | Bytes |
|---|---:|
| Phase one: P-521 | 134 |
| Phase two: SHRINCS stateful | 790 |
| Phase two: SHRINCS stateless | 5,778 |
| Hybrid, stateful | 923 |
| Hybrid, stateless | 5,911 |

Stateful SHRINCS signature by depth of a balanced tree.

| Depth | Signatures | Bytes |
|---|---:|---:|
| 8 | 256 | 660 |
| 12 | 4,096 | 725 |
| 16 | 65,536 | 789 |
| 20 | 1,048,576 | 854 |

Message sizes in bytes, including the 2-byte type. The PR 1371 column is the same message today, with BIP 340 signatures, secp256k1 keys and no KEM keys.

| Message | PR 1371 | Phase one: P-521 | Phase two: SHRINCS stateful | Phase two: SHRINCS stateless | Hybrid, stateful | Hybrid, stateless |
|---|---:|---:|---:|---:|---:|---:|
| `channel_announcement_2` | 259 | 1,871 | 3,187 | 23,589 | 3,453 | 23,855 |
| `announcement_signatures_2` | 146 | 785 | 1,443 | 11,644 | 1,576 | 11,777 |
| `channel_update_2` | 100 | 170 | 828 | 5,816 | 961 | 5,949 |
| `node_announcement_2`, two ML-KEM-768 keys | 148 | 2,686 | 3,344 | 8,332 | 3,477 | 8,465 |
| `node_announcement_2`, ML-KEM-768 onion key, ML-KEM-768+P521packed transport key | 148 | 2,752 | 3,410 | 8,398 | 3,543 | 8,531 |

The largest message above is 23,855 bytes, against a limit of 65,535.

Funding-proof options. Every option carries the two SHRINCS funding keys, the PQC leaf path and one SHRINCS funding signature per node; they differ in where the funding signatures come from and, in parentheses, in the scheme of the node signatures. "Proof" is the bytes of the funding-proof records in `channel_announcement_2`: the two funding keys, the path and the two funding signatures. "Per node" is the `announcement_signatures_2` each node sends.

| Funding proof | Proof | `channel_announcement_2` | Per node |
|---|---:|---:|---:|
| SHRINCS stateful, announcement leaf at depth 2 (node signatures 0x01) | 1,304 | 1,871 | 785 |
| SHRINCS stateful, leaf at depth 16 (0x01) | 1,754 | 2,321 | 1,010 |
| SHRINCS stateless (0x01) | 11,730 | 12,297 | 5,998 |
| SHRINCS stateful, announcement leaf at depth 2 (hybrid stateful node signatures) | 1,304 | 3,453 | 1,576 |
| SHRINCS stateful, announcement leaf at depth 2 (SHRINCS stateful node signatures) | 1,304 | 3,187 | 1,443 |

Per channel: one `channel_announcement_2` and two `channel_update_2`, without batching. The last column scales to 50,000 channels.

| Scheme | Bytes per channel | 50,000 channels |
|---|---:|---:|
| PR 1371 | 459 | 23 MB |
| Phase one: P-521 | 2,211 | 111 MB |
| Phase two: SHRINCS stateful | 4,843 | 242 MB |
| Phase two: SHRINCS stateless | 35,221 | 1,761 MB |
| Hybrid, stateful | 5,375 | 269 MB |
| Hybrid, stateless | 35,753 | 1,788 MB |

`channel_update_2` batching: bytes per update for a node with n channels, counting the update and its share of one `channel_update_batch`. "Own" is the unbatched update.

| Scheme | Own | n = 1 | n = 10 | n = 100 | n = 1,000 |
|---|---:|---:|---:|---:|---:|
| Phase one: P-521 | 170 | 254 | 188 | 264 | 360 |
| Phase two: SHRINCS stateful | 828 | 912 | 253 | 271 | 361 |
| Phase two: SHRINCS stateless | 5,816 | 5,900 | 752 | 321 | 366 |
| Hybrid, stateful | 961 | 1,045 | 267 | 272 | 361 |
| Hybrid, stateless | 5,949 | 6,033 | 766 | 322 | 366 |

Batch proof size by n: a 2-byte index and ceil(log2 n) path hashes.

| n | Path hashes | Proof bytes |
|---|---:|---:|
| 1 | 0 | 2 |
| 10 | 4 | 130 |
| 100 | 7 | 226 |
| 1,000 | 10 | 322 |

Stateful budget of a depth-16 node key (65,536 signatures) if each channel's update is refreshed once a day (an illustrative rate), in days.

| Channels | Unbatched | Batched |
|---|---:|---:|
| 10 | 6,553 | 65,536 |
| 100 | 655 | 65,536 |
| 1,000 | 65 | 65,536 |
<!-- sizes:end -->

A `node_announcement_2` grows over PR 1371 mostly by its two KEM keys,
2,434 bytes for an ML-KEM-768 onion key and an ML-KEM-768+P521packed
transport key. A `channel_announcement_2` grows by the two identity
records, the two SHRINCS funding keys and the path, and by its signatures:
two node signatures, and two SHRINCS funding signatures in every phase. The
funding signatures are most of the phase-one growth: 1,304 bytes of funding
proof against 136 for ADR-003's P-521 aggregate, which made the phase-one
announcement 937 bytes where it is now 1,871 (the first is from the table
this section printed before ADR-004). That is the price of publishing no
P-521 funding key.

The stateful columns use depth 16 for node signatures, and a leaf at depth 2
for funding signatures, which assumes a leaf reserved for announcements near
the root of the funding key. That depth is an illustrative choice; the
options table shows a leaf at depth 16 and the stateless path, which is the
fallback while no leaf is reserved ([Open questions](#open-questions)). At
depth 20 each stateful node signature is 854 bytes against 789 (the depth
table).

## Invoices

Invoices are not specified here. What they need from this document,
following [docs/signatures.md](../signatures.md):

**BOLT 11.** Public key recovery is gone, under both P-521 as assumed here
and SHRINCS, so an invoice must carry what the verifier needs: the identity
record, 119 bytes, from which the payee's node id is computed. The
signature becomes a signature field with the same schemes, signed with
message name and field name of the invoice's choosing. A scheme `0x01`
signature fits a QR code easily, and so does a stateful SHRINCS one. A
stateless one does not, as docs/signatures.md computes, so a BOLT 11
invoice in phase two works only for nodes that can keep state for their
invoice signatures, or only while P-521 is accepted.

**BOLT 12.** An offer names its issuer by node id, now 32 bytes, which is
shorter than either key. The invoice, fetched over onion messages, carries
the identity record and a signature field over its Merkle root, with a
SHRINCS context that starts with "lightning". A stateless signature is
acceptable there, since nothing has to fit in a QR code. Blinded paths
need KEM keys per hop, which is the open item in pq-sphinx's handoff, not a
signature problem.

In both, the phase rules and the rule against going back to P-521 apply as
they do to gossip, with the same identity record.

## Security considerations

Nothing in this document is proven. The properties below are argued.

**Phase one authenticates with P-521 only.** An attacker who can forge
P-521 signatures can forge every message of a node that has not moved to
SHRINCS: announce fake channels for it, change its fees and disable its
channels, and replace its KEM keys. They cannot spend a channel's funds
through gossip, though the channel's ECC leaf is itself only as strong as
P-521. [docs/signatures.md](../signatures.md) has the full list and why
the owner may accept it for a time.

**The node id binding rests on SHA-256.** Changing the SHRINCS key behind a
node id means finding a second record with the same hash.

**Downgrade.** The scheme byte is signed, so a hybrid cannot be stripped to
P-521 alone. A verifier that has seen a node's SHRINCS signature refuses its
P-521-only messages. The remaining window is a verifier that has not yet
seen one, which the cutover closes.

**State reuse.** A stateful SHRINCS signature from a reused counter allows
forgery under that key. Retransmitted signatures are stored and resent,
never remade. Batching reduces a node's signing to one signature per
refresh, which makes the stateless path affordable.

**Verification cost as a denial of service.** A stateless SHRINCS
signature costs up to 2,792 compressions to verify and a hybrid adds a
P-521 verification. Receivers check records, outputs and Merkle paths
first, and rate-limit as PR 1371 does.

**Exposure of funding keys.** An announcement publishes the two SHRINCS
funding keys and the hashes of the ECC and combined leaves, and no P-521
key. The ECC leaf's key stays behind a hash until a spend, as for an
unannounced channel. See
[What the announcement reveals about the channel](#what-the-announcement-reveals-about-the-channel).

**Gossip signatures by funding keys.** A SHRINCS funding key now signs a
gossip digest. The SHRINCS context starts with "lightning", so the signature
is not a transaction signature. The signature spends a leaf reserved for
announcements, never a commitment leaf, so it cannot be one of the
commitment signatures the channel relies on, nor reuse that leaf's state.
No P-521 funding key signs gossip.

## Open questions

| Question | What it blocks |
|---|---|
| The P-521 signature algorithm (Schnorr or ECDSA), its encoding (132 or 133 bytes), and its nonce derivation for a 521-bit order. The Delving thread raises the nonce question and has no answer. | Test vectors for phase one, and every size by one byte per P-521 signature. |
| The base layer's leaf and branch hashing, leaf version values and witness version (A1 to A3), and the channel type's PQC script and tree shape, `PqcLeaf` (A4). | The leaves' exact bytes, test vectors, and the verifier's root check. |
| Whether SHRINCS changes before it is final. | Phase two, and, because the key is committed from phase one, the identity record itself. |
| The suite identifiers, for the onion's and the transport's suites. | Which `kem_keys` a node must send. |
| When, and by what signal, the P-521 cutover happens. | The end state of phase two: until it happens, a verifier that has not yet seen a node's SHRINCS signature can be fed forged P-521 messages for it. |
| Which leaves of a SHRINCS funding key sign announcements. [Who signs](#who-signs) requires leaves the channel type reserves for announcements, apart from the commitment leaves, and the stateless path when they are used up. pq-lightning-channels owns the key's layout and has not reserved any; its closing-leaf layout, which it has not adopted, puts a chain of leaves near the root that announcement leaves could share. Until then an announcement signs with the stateless path (sizes in the options table of [Sizes](#sizes)). | Stateful funding signatures, and so small announcements. |
| Whether ADR-004 is accepted. If it is rejected the spec returns to ADR-003's proof, which publishes both P-521 funding keys, and so the ECC leaf's key, from the day of announcement. | Everything in [The funding-key proof](#the-funding-key-proof). |
| A node that was never announced and is reached by URI has no `node_announcement` to read its keys from. How such a peer's identity record and KEM keys are learned, and how a node id is bound to a transport static key then. A legacy `node_announcement` carrying the keys in a TLV is signed by the legacy node key; how that signature is tied to an identity record's node id is not specified here. | Connecting to unannounced nodes by URI, and using legacy announcements as the bootstrap. Owned with pq-bolt-noise. |
| Where a routing node keeps the state counter of its node key. The SHRINCS state guide says a filesystem or an SQL database alone is not suitable. | Recommending stateful gossip signing at all. With batching, stateless signing may be the better default. |
| Whether batching becomes mandatory for phase-two verifiers, and how gossip queries ask for a batch. | Relying on batching to make stateless signing affordable. |
| Whether `channel_announcement_2` and the other messages keep PR 1371's message types behind a feature bit or take new ones. | Interoperation with nodes that run PR 1371. |
| Whether an identity record should allow key rotation, for example by committing to the hash of a next record. Today a compromised identity key means a new node id and a splice of every channel. | Recovery from a compromised node key. |

## References

1. [PR 1371][pr1371]: "extension-bolt: taproot gossip (features
   70/71/72/73/74/75) - Version 2", lightning/bolts, open, read from the
   diff on 2026-12-07 and re-read for the funding-key proof the same day, at
   head `9bb0cb5033b719f2b690dab8aa3e6a43ef5760f2`.
2. BOLT 7, "P2P Node and Channel Discovery", lightning/bolts master at
   `191462825ae341f0a27098765c075f01ca9bc6c2`.
3. BOLT 1, "Base Protocol", same commit: the 65,535-byte message limit.
4. [SHRINCS specification][shrincs] at commit
   `f6ec72bce4835a4b881a759c464c34c1aeb6d7a8`, read in full, and its
   [state management guide][shrincs-state], `docs/state.md` at the same
   commit.
5. [Delving 3338][delving], "Design for a Bitcoin cryptography upgrade",
   read as raw text, posts 1 to 12, on 2026-12-07.
6. [pq-sphinx][pq-sphinx] and its draft
   [onion routing specification][pq-sphinx-spec]; public key sizes from its
   `make sizes`.
7. pq-lightning-channels, `docs/design.md`, the funding output and keys, as
   read before its rewrite to three leaves. The three-leaf tree and the rule
   that leaf n of the funding key signs commitment number n are the owner's
   instruction of 2026-12-07; the rewritten text was not read.
8. pq-bolt-noise, `docs/design.md`, "Node identity and keys".
9. BIP 340, BIP 341, BIP 360, recalled for A1 and A2, not re-read.

[pr1371]: https://github.com/lightning/bolts/pull/1371
[delving]: https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338
[shrincs]: https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/SHRINCS.md
[shrincs-state]: https://github.com/SHRINCS/shrincs-bip/blob/f6ec72bce4835a4b881a759c464c34c1aeb6d7a8/docs/state.md
[pq-sphinx]: https://github.com/Roasbeef/pq-sphinx
[pq-sphinx-spec]: https://github.com/Roasbeef/pq-sphinx/blob/main/docs/spec/pq-onion-routing.md
