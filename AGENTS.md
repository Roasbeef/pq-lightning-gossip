# Agent guide for pq-lightning-gossip

pq-lightning-gossip specifies Lightning gossip, and what invoices need from
it, for channels whose funding output is a tree of scripts with P-521 and
SHRINCS signatures. It holds documents, a Go package with the wire encodings
of the spec's messages, a size tool and a Lean model of the message encodings.
It has an encoding but no implementation of the protocol: no signing, no
verification and no gossip logic. This file is the rules for all of them. Read
it before changing any.

## Start here

`docs/next.md` is the handoff: where the documents are, the rulings already
proposed, what is deliberately open, and what to do next. Read it before
planning. Rewrite it when you finish a body of work. `docs/index.md` is the
catalog of every document, and `docs/wiki/open-questions.md` is every open
question in one place.

## Layout

```text
README.md             Short entry point for humans.
AGENTS.md             This file.
LICENSE               MIT.
Makefile              make check, make sizes, make lean.
go.mod                Module github.com/roasbeef/pq-lightning-gossip.
*.go                  Package pqgossip: the wire encodings of the spec's
                      records and messages, and their tests.
cmd/gossipsize/       Prints every size table the spec quotes.
scripts/
  doc_check.sh        Fails on a broken relative link, a wiki page missing
                      frontmatter, or a wiki or raw file missing from the index.
docs/
  formal/lean/        A Lean 4 model of the message encodings. make lean.
  next.md             The handoff.
  log.md              Append-only record of changes and source reads.
  index.md            Catalog of every document in docs/. Read this first.
  signatures.md       The analysis: which signature scheme, and the two phases.
  spec/pq-gossip.md   The draft spec, a delta on BOLTs PR 1371.
  adr/                Decision records, append-only numbering.
  raw/                Pointers to sources. Read them, never edit them.
  wiki/               Pages maintained by the agent.
    overview.md
    open-questions.md
    concepts/         One page per idea or mechanism.
    sources/          One summary page per file in docs/raw/.
    implementation/   One page per piece of code: the size tool and the
                      wire encoding.
```

## The wiki

The docs follow the "LLM wiki" pattern: raw sources that never change, a
wiki of pages the agent maintains, and this schema. The spec, the analysis
and the decision records are the primary documents; the wiki distills them
and does not replace them.

Every wiki page starts with YAML frontmatter:

```yaml
---
title: Short title
type: overview | concept | implementation | source | questions
updated: YYYY-MM-DD
sources: [paths relative to the repo root]
---
```

Pages link to each other with relative markdown links, so they render on
GitHub and in Obsidian alike. Every page has at least one inbound link, and
`docs/index.md` lists all of them and every file in `docs/raw/`. Keep a page
to one subject. A wiki page that summarizes the spec or the code must not
add a claim they do not make.

Each claim says how it is known: stated in a source, measured by
`cmd/gossipsize`, tested, or argued in prose. If something was not read or not run, say so.
Nothing about this design's security is proven; no page may suggest
otherwise.

**Ingest.** A new source lands in `docs/raw/` under a dated name, as a
pointer: the URL or citation, the revision or date read, and what was read and
what was not. Do not copy copyrighted text. Read it, write a summary page in
`docs/wiki/sources/`, update every concept page it touches, flag any claim it
contradicts, update `docs/index.md`, and append to `docs/log.md`.

**Query.** Read `docs/index.md`, then the pages it points to, then the spec,
the raw sources and the code where a page is not enough. If the answer is
something a future reader would want, file it as a page or a section and log
it.

**Lint.** Check for contradictions between pages and documents, claims the
spec or code has made stale, pages with no inbound link, concepts mentioned
without a page, and broken links. Run `make check` and `make sizes`, since
pages quote their output. Record any contradiction in
`docs/wiki/open-questions.md`; do not pick a winner silently. Log the pass.

## Sources and claims

The sources this repository builds on, and the state they were read in, are
listed in the spec's References section. The base-layer proposal has no BIP
text, so anything the spec needs from it is an assumption, listed in the
spec's table of base-layer assumptions and marked where it is used. Do not
turn an assumption into a fact without a source.

Numbers are copied from tool output or from a source, never retyped from
memory. A size that depends on message layout is measured by
`cmd/gossipsize` from a message that was built and serialized, never typed.
The spec quotes the tool's output between the `sizes:begin` and `sizes:end`
markers, and `make check` fails if that copy is stale. Run `make sizes` and
paste the output between the markers after any change to the tool or to a
message's fields; do not type into the region.

Each claim says how it is known: stated in a source (and which), computed
by `cmd/gossipsize`, arithmetic done by hand from cited figures, or argued in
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

## The Go code

Package `pqgossip` is at the root of the module and `cmd/gossipsize` is the
size tool; `doc.go` says what the package does and does not implement. It is
an encoding, not an implementation of the protocol: it has no signing,
verification or gossip logic, and no document may describe it as one. A change to the bytes of a record or message changes the Go encoding, the
spec, the Lean model and the pasted size tables together. Comments are
complete sentences ending with a period, and every exported identifier has a
doc comment. `make check` runs `gofmt`, `go vet`, `go test`, the document
check and the size check, and passes before anything is called done. The
module depends on lnd's `lnwire` and `tlv` packages; the version is in
`go.mod`.

## The Lean model

`docs/formal/lean/` is a Lean 4 model of the message encodings, built by
`make lean`, which is not part of `make check` and needs elan. A change to a
message's fields, a size or a decoding rule in the spec changes the model and
its `#guard` size checks, which are numbers `cmd/gossipsize` prints, in the
same change. The model covers encodings only
and proves nothing about the security of the design; no page may say more.

## Log

`docs/log.md` is append-only. Entries use this heading so they can be
grepped:

```text
## [YYYY-MM-DD] kind | Title
```

with `ingest` (a source read), `query`, `lint` or `change` as the kind.
