---
title: Overview
type: overview
updated: 2026-12-09
sources: [README.md, doc.go, cmd/gossipsize/main.go, docs/next.md, docs/formal/lean/README.md, docs/signatures.md, docs/spec/pq-gossip.md, docs/adr/README.md]
---

# Overview

This repository specifies Lightning gossip, and what invoices need from it,
for channels whose funding output is a tree of scripts with P-521 and SHRINCS
signatures. It holds documents, a Go package with the wire encodings of the
spec's messages ([the wire encoding](implementation/wire-encoding.md)), a size
tool, and a Lean model of the message encodings. There is an encoding but no
implementation of the protocol (no signing, no verification, no gossip logic),
the spec is draft 0, and nothing about its security is proven.

Gossip version 2 ([BOLTs PR 1371](sources/bolts-pr-1371.md)) assumes
secp256k1, a taproot output key and MuSig2, and none of the three exists on
the base layer proposed in [Delving 3338](sources/delving-3338.md). The spec
keeps PR 1371's messages and changes four things: a
[node id that is a hash](concepts/node-identity.md) of both of a node's keys,
a [scheme byte on every signature](concepts/signature-field.md), a
[funding-key proof](concepts/funding-key-proof.md) of ownership of the
output, and [KEM keys](concepts/kem-keys.md) in `node_announcement_2`. It
also specifies an optional [batching](concepts/update-batching.md) of
`channel_update_2` signatures.

## How it fits the stack

The stack replaces each layer of Lightning that Shor's algorithm breaks. The
onion is [pq-sphinx](https://github.com/Roasbeef/pq-sphinx), the transport
handshake is pq-bolt-noise, the channel type and its funding output are
pq-lightning-channels, and this repository is gossip and invoice
authentication. The onion and the transport use KEMs, and gossip publishes
their static public keys, so gossip is how a sender finds the key to
encapsulate to. The channel type defines the three-leaf funding tree whose
root a channel announcement must reproduce, which is a requirement this
repository puts on pq-lightning-channels (see [open questions](open-questions.md)).

## Where it stands

The work is in two [phases](concepts/phases-and-cutover.md). Phase one signs
node signatures with P-521 only; an announcement's funding signatures are
SHRINCS from the start (ADR-004). Phase two adds SHRINCS, through a hybrid scheme, without
changing any message. The analysis in `docs/signatures.md` concludes that
SHRINCS is enough for gossip and invoices with no second post-quantum scheme,
and says what phase one gives up. Three
[decision records](../adr/README.md) exist: ADR-001 is superseded, and
ADR-002 and ADR-003 are proposed and wait for the owner's ruling. The
handoff, [docs/next.md](../next.md), lists what to do next.

A [Lean 4 model](../formal/lean/README.md), built by `make lean`, machine
checks that each message's encoding round trips, is canonical and injective,
and has the stated length, and that its recomputed size tables agree with the
numbers `cmd/gossipsize` prints. It covers encodings only, with no hash, P-521 or SHRINCS, and it found
seven decoding rules the spec left open, five of them still open after
ADR-004, listed in
[open questions](open-questions.md).

Sizes are measured from serialized messages by [cmd/gossipsize](implementation/size-tool.md), and
`make check` fails if the tables in the spec are stale. The facts the spec
needs from the base layer are listed as [assumptions](concepts/base-layer-assumptions.md).

## Where to read next

| To learn | Read |
|---|---|
| What is undecided, with what each question blocks | [Open questions](open-questions.md) |
| What an attacker gains in phase one | [Security properties](concepts/security-properties.md) |
| Why SHRINCS state matters for gossip | [SHRINCS state](concepts/shrincs-state.md) |
| What invoices need | [Invoices](concepts/invoices.md) |
| The normative text | [docs/spec/pq-gossip.md](../spec/pq-gossip.md) |
| Every page and document | [Index](../index.md) |

## Sources and tools

The spec rests on [BOLT 7 and BOLT 1](sources/bolt-7-and-bolt-1.md), the
[SHRINCS specification](sources/shrincs-spec.md), and the owner's
instructions, recorded in [owner direction](sources/owner-direction.md). It
also takes sizes and a requirement from the
[sibling repositories](sources/sibling-repositories.md). Several statements
rest on sources that were [recalled, not read](sources/recalled-not-read.md).
This wiki follows [the LLM wiki gist](sources/llm-wiki-gist.md). `make check`
runs [the document check](implementation/doc-check.md).
