#!/bin/sh
# Boot the Lattice Run Demo (terminal).
#   ./run.sh                          interactive
#   ./run.sh --auto "clean up the workspace"
#   ./run.sh --auto "clean up the workspace" --both
cd "$(dirname "$0")"
exec python3 demo.py "$@"
