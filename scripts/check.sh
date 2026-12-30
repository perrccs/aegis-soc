#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
unset AEGIS_PROVIDER_DIR
unset NIM_API_KEY NIM_API_KEY_FILE NIM_BASE_URL NIM_MODEL
unset AEGIS_VIGIL_URL AEGIS_VIGIL_TOKEN_FILE AEGIS_VIGIL_READER

unformatted=$(gofmt -l cmd internal pkg)
if [[ -n "$unformatted" ]]; then
    printf 'Run gofmt on the following files\n%s\n' "$unformatted" >&2
    exit 1
fi
go vet ./...
go test -race -count=1 ./...
./scripts/build.sh
