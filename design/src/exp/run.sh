#!/bin/bash
# Build the challenge (if needed) and run the exploit locally.
#
#   ./run.sh            # local process
#   ./run.sh --REMOTE=127.0.0.1:1337   # against a remote deployment
set -e
export PYTHONWARNINGS="ignore::BytesWarning"
cd "$(dirname "$0")/../challenge"
make
cd ../exp
exec python3 exp.py "$@"
