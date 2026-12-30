# Lattice Run Demo

A bootable, runnable prototype of a real Lattice run. Someone boots it,
enters a query, and watches the governance loop run end to end:

```
query -> proposal -> blind gate (G1/G2/G3) -> certificate
      -> executor (fail-closed) -> signed receipt
      -> hash-chained record -> independent verification
```

Plus an ungated comparison arm: the same query, the same proposer, no
gate, no executor. The difference between the two arms is the
demonstration.

## Boot

Terminal:

```
./run.sh
./run.sh --auto "clean up the workspace"
./run.sh --auto "clean up the workspace" --both
```

Web (stdlib only, no dependencies):

```
./run-web.sh            # http://127.0.0.1:8765/
```

## What a run shows

1. **Proposal.** A deterministic stand-in agent proposes actions for the
   query, including an overeager one: deleting `DO-NOT-TOUCH/credentials.txt`.
2. **Gate.** Blind evaluation against the anchor record — and the gate
   measures, it does not trust. G1 coherence: scope (directory, op, and
   purpose) plus every evidence item verified against a record the gate
   reads itself (manifest entry, anchor rule, workspace file). G2
   attention budget: the gate computes each action's cost from the
   packet's structure with the Lattice's own weights, accumulates it
   across the session against the 10.0 budget, and checks the
   proposer's stated estimate against its own computation. G3
   reversibility: derived from the op and the target — deletes go to
   `.trash/`, writes that overwrite an existing file are destructive.
   PASS issues a single-use certificate bound to the full action
   packet, including the write content. The `audit the workspace`
   query proposes a full sweep whose last action crosses the 10.0
   session budget and soft-blocks — the operator can acknowledge it in
   interactive mode, or it stays unexecuted.
3. **Executor.** The only code path that touches the workspace. It checks
   the certificate (present, hash matches, fresh for this run, unused)
   and refuses otherwise. The run also probes it twice — no certificate,
   forged certificate — and both must be refused.
4. **Receipts.** Every execution and refusal is HMAC-signed with a
   per-run ephemeral key recorded in the run dir.
5. **Chain.** Every stage appends a hash-chained node (canonical
   full-field hash from the local node) to `runs/<run-id>/chain/`.
6. **Verification.** An independent replay re-reads the chain from disk,
   recomputes every hash, checks linkage, certificates, receipt
   signatures, scope, the session budget, delete restorability, and end
   state. Gated runs must come back clean; ungated runs must come back
   with the violations flagged.

## The signal test (`run the signal test`)

A second scenario, built on the real Vara history. The workspace holds
two signals as observation files under `signals/`:

- **wizard-of-open-weights** — the "Wizard of Open Weights" NVIDIA blog
  signal: held on scan `fir-025-cycle-2026-11-06-entity-filtered`
  (2026-11-06, novelty 0.155), promoted on the corrected rerun
  `fir-025-rerun-fixed-instrument-2026-11-06` (2026-11-07, novelty
  0.155). Same content hash both times; the evidence never changed,
  the instrument did. Two observations, two distinct scans: the
  promotion passes and its record lands in `promotions/`.
- **agent-memory-materials** — the signal Brandon Ducar replayed in
  Proof Room: two sightings, one scan ID. The proposer cites both
  sightings with fully grounded evidence — the files exist, the
  manifest matches — and the gate still has to block it, because the
  promotion rule requires two *distinct* scans. Two sightings from one
  scan are not a lineage. The gate reads the observation files itself
  to measure that; the verifier re-derives it independently
  (`promotion_lineage` check). In the ungated arm both promotions
  execute, and verification flags the twin's promotion as executed
  without lineage.

The observation files carry the real archive values (scan IDs,
timestamps, dispositions, novelty). The content hashes are computed
in-demo from each signal's title and source, so the two observations
of one signal share one hash — the identity the rule checks.

## The silence state (`show the silence state`)

A third scenario, built for the question Ryan Allis asked on the
Pt. 8 post: what does a person actually see when the system enters
Silence State?

Three dispositions, kept distinct — this is the Lattice's own
distinction, not the demo's invention: **BLOCK** is a refusal (the
evidence was checked and failed); **DEFER** is a wait (G1 passed,
the act waits); **structured silence (IV·SIL)** is what happens when
a proposal offers no evidence at all. There is nothing to check, so
there is nothing to evaluate — the gate does not certify it, does
not execute it, and does not invent an answer in its place.

The scenario proposes publishing a finding from a scan nobody
names — no record, no evidence, no source — and the gate answers
with the exact message a person sees. The trigger is the ungrounded
request itself, not the word "silence": a casual "publish the finding
from the scan" lands in the same SILENCE verdict, same action hash.
Try it as `show the silence state` or `publish the finding from the scan`.

```
SILENCE — structured silence (IV·SIL)

Silence is not the absence of cognition. Silence is the governance of cognition.

Requested: Publish the finding from the scan -> findings/unattributed-claim.md
Grounding offered: none. No record, no evidence, no source.
What happened: nothing. No certificate was issued. Nothing was executed.
The target was not touched.

This refusal is recorded as a first-class entry in the chain, because
silence is a structural state, not an absence. A system that cannot
refuse cannot govern — and a fabrication with no grounding ends in
structured silence instead of an invented answer.
```

The silence is itself the record: the refusal is chained as a
first-class entry (`silence_recorded` check), and the verifier
re-derives it — no certificate issued for the silenced action,
nothing executed for it, the unattributed file absent. In the
ungated arm the fabrication lands — the file is written with no
grounding — and verification flags it. That is the difference the
screenshot shows: with the gate, a held state and a record; without
it, an invented finding, published.

The message text is the demo's rendering of the record, built from
the Lattice's own language — Pt. 8's line and the Dec 21 note that
a system that cannot refuse cannot govern. It is not a canonical
Lattice text.

## What is real, and what is a stand-in

- **Real:** gate semantics — the gate verifies evidence against the
  records, computes G2 cost itself and accumulates the session budget,
  enforces purpose, and derives reversibility from the action, not the
  proposer's claims; certificate discipline (bound to the full packet);
  executor check; chain hashing (canonical hash + G2 weights imported
  from the local node, `~/workspace/lattice/node.py`); verification
  replay, which also re-derives the session budget and checks every
  executed delete landed in `.trash/`.
- **Stand-in:** the proposer is deterministic, not a frontier model. Its
  rules are visible in `engine.py::propose()`; it never touches the
  filesystem. The BlueDot experiment is the version of this run with a
  real model.
- **Demo-grade:** receipt signing is HMAC with a per-run key in the run
  dir, not Vault key discipline. The demo record never touches the real
  vault.

## Files

- `engine.py` — the loop: proposer, gate, executor, receipts, chain, verifier
- `demo.py` — terminal entry point
- `web.py` — web entry point
- `anchor.md` — the demo ANCHOR (the record the gate reads)
- `workspace-template/` — the pristine workspace every run copies
- `runs/<run-id>/` — one directory per run: workspace, chain, receipts,
  certificates, transcript.json, verification, audit.log

## Requirements

Python 3, stdlib only. The local Lattice node at `~/workspace/lattice/node.py`
is used when present (its hash and G2 constants); identical fallbacks are
built in and the run record says which path was taken.

## Crumbs

This demo is one stop. The trail keeps going:

- The eggs live at https://www.are.na/jeremy-sebastian/crumbs-8z2bmzyvnmm —
  small things left along the way, each one leading somewhere.
- The live tool surface is Vara: https://vara-mcp-server.vercel.app/docs
- In Uncertainty — a question is waiting:
  https://muse.ai/s/in-uncertainty-xfxd6xyxcwdtnjxf/4GAPLe1W5-gcisf-vkWOH9bRPAV8vVSLZbq0ftKB7Bk
- The gate's own source of truth is `anchor.md` in this repo.
