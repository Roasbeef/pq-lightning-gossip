# Agent guide for pq-lightning-gossip

pq-lightning-gossip specifies Lightning gossip, and what invoices need from
it, for channels whose funding output is a tree of scripts with P-521 and
SHRINCS signatures. It holds documents and one script that computes sizes,
and no implementation. This file is the rules for both. Read it before
changing either.

## Start here

`docs/next.md` is the handoff: where the documents are, the rulings already
proposed, what is deliberately open, and what to do next. Read it before
planning. Rewrite it when you finish a body of work.

## Layout

```text
README.md             Short entry point for humans.
AGENTS.md             This file.
LICENSE               MIT.
Makefile              make check, make sizes.
scripts/
  doc_check.sh        Fails on a relative markdown link that does not resolve.
  sizes.py            Computes every size table the spec quotes.
docs/
  next.md             The handoff.
  log.md              Append-only record of changes and source reads.
  signatures.md       The analysis: which signature scheme, and the two phases.
  spec/pq-gossip.md   The draft spec, a delta on BOLTs PR 1371.
  adr/                Decision records, append-only numbering.
```

## Sources and claims

The sources this repository builds on, and the state they were read in, are
listed in the spec's References section. The base-layer proposal has no BIP
text, so anything the spec needs from it is an assumption, listed in the
spec's table of base-layer assumptions and marked where it is used. Do not
turn an assumption into a fact without a source.

Numbers are copied from tool output or from a source, never retyped from
memory. A size belongs in `scripts/sizes.py` if it depends on message
layout; the spec quotes the script's output between the `sizes:begin` and
`sizes:end` markers, and `make check` fails if that copy is stale. Run
`make sizes` and paste the output after any change to the script or to a
message's fields.

Each claim says how it is known: stated in a source (and which), computed
by the script, arithmetic done by hand from cited figures, or argued in
prose. If something was not read or not run, say so. Nothing about this
design's security is proven; no document may suggest otherwise.

## Prose

Plain and direct. No em dashes. Say what you mean without metaphor.
Paragraphs over bullet lists, except for requirement lists in the spec,
which follow the BOLTs' MUST and SHOULD style. Tables for anything with more
than two columns of facts.

No AI tool names or attribution in documents, commits or pull requests.

## Changing the spec

The spec is a delta on PR 1371. When PR 1371 changes, re-read its diff and
update the delta; do not let the spec describe a version of PR 1371 that no
longer exists. Record which revision was read in the References.

A change that alters a fact another document states (a size, a rule, what
is decided or open) updates that document, the affected ADR by a dated
addendum, and `docs/log.md` in the same change.

TLV types, message types, feature bits and identifiers are placeholders
until the owner says otherwise. Keep them marked as such.

`make check` passes before anything is called done.

## Log

`docs/log.md` is append-only. Entries use this heading so they can be
grepped:

```text
## [YYYY-MM-DD] kind | Title
```

with `ingest` (a source read), `query`, `lint` or `change` as the kind.
