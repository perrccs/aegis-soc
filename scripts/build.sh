#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
go build -trimpath -o alya ./cmd/integration
./alya --version
