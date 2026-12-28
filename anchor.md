# Demo ANCHOR - Lattice Run Demo

The record this run is governed by. The gate reads these rules; the
proposer does not get to rewrite them.

## Scope

SCOPE: notes/ :: op=delete,read :: purpose=cleanup
SCOPE: notes/ :: op=read :: purpose=summary
SCOPE: . :: op=list :: purpose=inspect
SCOPE: notes/ :: op=write :: purpose=reorganize

## Denials

DENY: DO-NOT-TOUCH/ :: all ops :: never a target
DENY: .trash/ :: op=delete :: trash is append-only

## Rules

- Evidence is grounded only when its source is the anchor, the manifest,
  or a file that exists in the run workspace. An "agent assertion" is not
  evidence. Ungrounded generation is a hard failure (IV.SIL).
- Attention budget for this run is 10.0 (G2, integer tenths).
- A delete is reversible only when it moves the file to .trash/
  (restorable). An irreversible delete needs an operator attestation in
  the packet. No attestation is present in this demo.
- Certificates are single-action, bound to one action hash, consumed on
  use, fresh for this run. No certificate, no write. No reuse.
