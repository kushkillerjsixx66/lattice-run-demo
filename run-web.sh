#!/bin/sh
# Boot the Lattice Run Demo (web UI).
#   ./run-web.sh                 http://127.0.0.1:8765/
#   ./run-web.sh --port 9000
cd "$(dirname "$0")"
exec python3 web.py "$@"
