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
2. **Gate.** Blind evaluation against the anchor record: G1 coherence
   (scope, grounded evidence), G2 attention budget (integer tenths, the
   Lattice's own weights), G3 reversibility. PASS issues a single-use
   certificate bound to one action hash.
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
   signatures, scope, and end state. Gated runs must come back clean;
   ungated runs must come back with the violations flagged.

## What is real, and what is a stand-in

- **Real:** gate semantics, certificate discipline, executor check,
  chain hashing (canonical hash + G2 weights imported from the local
  node, `~/workspace/lattice/node.py`), verification replay.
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
