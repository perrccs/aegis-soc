#!/bin/bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$PROJECT_DIR"
config=configs/aegis.json
if [[ -f configs/aegis.local.json ]]; then
    config=configs/aegis.local.json
fi
exec ./aegis-soc --config "$config" "$@"
