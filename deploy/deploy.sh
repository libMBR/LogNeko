#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")/.."
PYTHONPATH="$PWD/src" exec python3 -BP -m deploy.deploy "$@"
