#!/bin/bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

echo "Installing Go dependencies..."
cd "$PROJECT_DIR"
go mod tidy

echo "Building aegis-soc integration engine..."
go build -o aegis-soc ./cmd/integration/

echo "Creating data directory..."
mkdir -p /var/lib/aegis-soc

echo "Build complete. Run with: ./aegis-soc"
