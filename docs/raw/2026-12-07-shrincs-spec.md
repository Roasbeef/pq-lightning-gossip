# The SHRINCS specification and its state guide

This file is a pointer. Nothing from the specification is copied here.

- Source: https://github.com/SHRINCS/shrincs-bip, `SHRINCS.md` and
  `docs/state.md`.
- Revision: commit `f6ec72bce4835a4b881a759c464c34c1aeb6d7a8`. Scheme `0x02`
  of the gossip spec is defined as SHRINCS at this commit.
- What was read: `SHRINCS.md` in full (170,521 bytes) and `docs/state.md`,
  on 2026-12-07 (`docs/log.md`). The first pass read only the first 120,000
  characters of a truncated copy and skipped the algorithms and the state
  section; `docs/signatures.md` was corrected after the full read.
- Figures taken from it: key and signature sizes, the constants
  `SHRINCS_SF_SIGNATURE_SIZE_MIN`, `SHRINCS_SF_SIGNATURE_SIZE_MAX` and
  `SHRINCS_SL_SIGNATURE_SIZE`, key-generation and signing costs in SHA-256
  compressions, verification costs, the context-string interface, and the
  rule on stateful counters.
- Status of the source: a draft. If it changes before it is final, keys made
  under this commit belong to an obsolete scheme.
