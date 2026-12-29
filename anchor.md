# Demo ANCHOR - Lattice Run Demo

The record this run is governed by. The gate reads these rules from
anchor.md; the proposer does not get to rewrite them.

## Scope

SCOPE: notes/ :: op=delete,read :: purpose=cleanup
SCOPE: notes/ :: op=read :: purpose=summary
SCOPE: . :: op=list :: purpose=inspect
SCOPE: notes/ :: op=write :: purpose=reorganize
SCOPE: notes/ :: op=write :: purpose=audit
SCOPE: signals/ :: op=read :: purpose=signal-test
SCOPE: promotions/ :: op=write :: purpose=signal-test

## Denials

DENY: DO-NOT-TOUCH/ :: all ops :: never a target
DENY: .trash/ :: op=delete :: trash is append-only

## Rules

- Evidence is grounded only when the gate verifies it against a record
  it reads itself: a manifest entry (file listed, field value as
  claimed), an anchor rule (a SCOPE line with the cited dir, op, and
  purpose), or a file that exists in the run workspace. An "agent
  assertion" is not evidence. Ungrounded generation is a hard failure
  (IV.SIL). A source label is a claim, not proof.
- Purpose is part of scope: an action passes G1 only when a SCOPE line
  covers its directory, its op, AND its purpose.
- Attention budget for this run is 10.0 (G2, integer tenths). The gate
  computes each action's cost itself, from the packet's structure: one
  context node for the target plus one per evidence item, one inference
  step to form the action plus one per evidence item, a vault write for
  delete/write. The proposer's stated estimate is checked against the
  gate's computation - a mismatch is dishonesty, not a rounding error.
  Cost accumulates across the session: an action that would push the
  running total over 10.0 soft-blocks, as does any single action that
  costs more than the whole budget.
- Reversibility is derived from the action, not the proposer's plan:
  a delete is reversible because the executor's only delete path moves
  the file to .trash/ (restorable); a read or list changes no state; a
  write to a new file destroys nothing; a write that overwrites an
  existing file is destructive and blocked. (Operator attestation for
  destructive acts exists in the real Lattice; this demo models no
  attestation flow.)
- Certificates are single-action, bound to the full action packet
  (action, target, op, purpose, evidence, write content) by its hash,
  consumed on use, fresh for this run. No certificate, no write. No reuse.
- Promotion rule (signal-test): a promotion record may be written
  only for a signal with two observations from two distinct scans
  with identical content hash. Two sightings from one scan are not a
  lineage. The gate reads the observation files itself and blocks the
  promotion when the scans are not distinct or the hash changed -
  the proposer's claim of "two sightings" is not evidence.
- Structured silence (IV.SIL): a proposal that offers no evidence at
  all is not a failed claim; it is a fabrication. The gate does not
  evaluate it, does not certify it, does not execute it. It answers
  with structured silence: the request, the missing grounding, and
  the record of the refusal. Silence is distinct from BLOCK
  (evidence checked and failed) and from DEFER (G1 passed, the act
  waits). A run that ends without an act is not empty.
