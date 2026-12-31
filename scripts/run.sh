#!/bin/bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$PROJECT_DIR"
config=configs/alya.json
if [[ -f configs/alya.local.json ]]; then
    config=configs/alya.local.json
elif [[ -f configs/aegis.local.json ]]; then
    config=configs/aegis.local.json
fi
exec ./alya --config "$config" "$@"
