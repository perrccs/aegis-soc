#!/bin/bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$PROJECT_DIR"
config=configs/alya.json
if [[ -f configs/alya.local.json ]]; then
    config=configs/alya.local.json
elif compgen -G 'configs/*.local.json' >/dev/null && [[ ${1:-} != --config && ${1:-} != --config=* ]]; then
    echo "Unrecognized local config. Rename it to configs/alya.local.json or pass --config explicitly." >&2
    exit 1
fi
exec ./alya --config "$config" "$@"
