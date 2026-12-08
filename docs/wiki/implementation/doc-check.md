---
title: The document check
type: implementation
updated: 2026-12-07
sources: [scripts/doc_check.sh, Makefile, AGENTS.md]
---

# The document check

`scripts/doc_check.sh`, run by `make doc-check` and so by `make check`, makes
three kinds of check, all over the markdown files of the repository.

Every relative markdown link must resolve to a file. Anchors are dropped, and
URLs and `mailto:` targets are skipped; anchors themselves are not checked.

Every file under `docs/wiki/` must start with YAML frontmatter holding
`title`, `type`, `updated` and `sources`, with `type` one of the values in
`AGENTS.md`, and every path in `sources` must exist.

Every file under `docs/wiki/` and `docs/raw/` must be linked from
`docs/index.md`, and every wiki page must also be linked from some other
page, so that no page is an orphan.

The check does not read prose, so it cannot find a stale claim or a
contradiction between pages. That is the lint operation in `AGENTS.md`, done by
the agent that maintains the wiki. The size tables have their own check, in
[the size script](sizes-script.md).
