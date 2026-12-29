#!/bin/bash
set -euo pipefail

PROJECT_DIR="/home/dylan/projects/aegis-soc"

cd "$PROJECT_DIR"
./aegis-soc --config configs/aegis.yaml
