#!/bin/bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$PROJECT_DIR"

echo "Building aegis-soc integration engine..."
go build -o aegis-soc ./cmd/integration/


echo "Build complete. Run with: ./aegis-soc"
