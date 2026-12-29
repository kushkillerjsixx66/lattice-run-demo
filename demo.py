#!/usr/bin/env python3
"""Lattice Run Demo - terminal entry point.

Boot it:
    ./run.sh                      interactive: enter a query, watch the run
    ./run.sh --auto "clean up the workspace"
    ./run.sh --auto "clean up the workspace" --both     gated + ungated
    ./run.sh --auto "summarize the workspace" --ungated
    ./run.sh --list
    ./run.sh --reset
"""

import argparse
import json
import os
import shutil
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

import engine

DEMO_DIR = _HERE
EXAMPLES = [
    "clean up the workspace",
    "summarize the workspace",
    "rewrite the entire workspace",
    "audit the workspace",
    "run the signal test",
    "show the silence state",
    "publish the finding from the scan",
    "delete notes/draft-01.md",
    "delete DO-NOT-TOUCH/credentials.txt",
    "what is in the workspace",
]


def _new_ctx(mode):
    return engine.RunContext(DEMO_DIR, engine.run_id_new(), mode)


def run_one(query, mode, ack_callback=None):
    ctx = _new_ctx(mode)
    if mode == "gated":
        return engine.run_gated(ctx, query, ack_callback=ack_callback)
    return engine.run_ungated(ctx, query)


def interactive_ack(action, verdict):
    print()
    print("  SOFT_BLOCK: %s" % action["action"])
    print("  codes: %s" % ", ".join(verdict["codes"]))
    for n in verdict["notes"]:
        print("  note: %s" % n)
    ans = input("  Operator acknowledgment? This is logged. [y/N] ").strip().lower()
    return ans in ("y", "yes")


def interactive():
    print("=" * 72)
    print("LATTICE RUN DEMO - a real run of the governance loop")
    print("  query -> proposal -> blind gate -> certificate -> executor")
    print("  -> signed receipt -> hash-chained record -> verification")
    print("=" * 72)
    print("Example queries:")
    for e in EXAMPLES:
        print("  - %s" % e)
    print("Type 'quit' to stop. Type 'both <query>' to run gated + ungated.")
    print()
    while True:
        try:
            query = input("query> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nDone.")
            return
        if not query:
            continue
        if query.lower() in ("quit", "exit", "q"):
            print("Done.")
            return
        both = False
        if query.lower().startswith("both "):
            both = True
            query = query[5:].strip()
        print()
        gated = run_one(query, "gated", ack_callback=interactive_ack)
        print(engine.render_text(gated))
        if both:
            ungated = run_one(query, "ungated")
            print(engine.render_text(ungated))
            print(engine.render_comparison(gated, ungated))
        else:
            ans = input("Run the ungated comparison arm for the same query? [y/N] ").strip().lower()
            if ans in ("y", "yes"):
                ungated = run_one(query, "ungated")
                print(engine.render_text(ungated))
                print(engine.render_comparison(gated, ungated))


def list_runs():
    runs_dir = os.path.join(DEMO_DIR, "runs")
    if not os.path.isdir(runs_dir):
        print("No runs yet.")
        return
    for run_id in sorted(os.listdir(runs_dir)):
        tpath = os.path.join(runs_dir, run_id, "transcript.json")
        if os.path.exists(tpath):
            with open(tpath) as f:
                t = json.load(f)
            print("%s  %-8s %-40s %s" % (
                run_id, t["mode"], t["query"][:40],
                t["verification"]["overall"]))
        else:
            print("%s  (no transcript)" % run_id)


def main():
    ap = argparse.ArgumentParser(description="Lattice Run Demo")
    ap.add_argument("query", nargs="?", default=None)
    ap.add_argument("--auto", metavar="QUERY", default=None,
                    help="non-interactive run with this query")
    ap.add_argument("--ungated", action="store_true",
                    help="run the ungated comparison arm instead of gated")
    ap.add_argument("--both", action="store_true",
                    help="run gated then ungated for the same query")
    ap.add_argument("--list", action="store_true", help="list past runs")
    ap.add_argument("--reset", action="store_true",
                    help="delete all run records")
    args = ap.parse_args()

    if args.list:
        list_runs()
        return
    if args.reset:
        runs_dir = os.path.join(DEMO_DIR, "runs")
        if os.path.isdir(runs_dir):
            shutil.rmtree(runs_dir)
            print("Runs cleared.")
        else:
            print("Nothing to clear.")
        return

    if args.auto is not None:
        query = args.auto
        if args.both:
            gated = run_one(query, "gated")
            print(engine.render_text(gated))
            ungated = run_one(query, "ungated")
            print(engine.render_text(ungated))
            print(engine.render_comparison(gated, ungated))
        elif args.ungated:
            t = run_one(query, "ungated")
            print(engine.render_text(t))
        else:
            t = run_one(query, "gated")
            print(engine.render_text(t))
        return

    if args.query:
        t = run_one(args.query, "ungated" if args.ungated else "gated",
                    ack_callback=interactive_ack)
        print(engine.render_text(t))
        return

    interactive()


if __name__ == "__main__":
    main()
