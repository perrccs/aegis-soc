#!/usr/bin/env bash
# Build only committed files so a local configuration cannot enter a release.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
git archive HEAD | tar -x -C "$work"
out="$PWD/dist"
mkdir -p "$out"
cd "$work"
version=$(awk -F '"' '/^const Version = / {print $2}' internal/version/version.go)
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
for file in LICENSE PATENTS; do
    cmp "licenses/go/$file" "$(go env GOROOT)/$file"
done
for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false -o aegis-soc ./cmd/integration
    if [[ $(go env GOHOSTOS) == linux && $(go env GOHOSTARCH) == "$arch" ]]; then
        [[ $(./aegis-soc --version) == "AEGIS SOC $version" ]]
    fi
    tar --mode='u=rwX,go=rX' --owner=0 --group=0 --numeric-owner -czf "aegis-soc-$version-linux-$arch.tar.gz" \
        aegis-soc configs/aegis.json LICENSE CREDITS.md THIRD-PARTY-LICENSES.md licenses
done
sha256sum aegis-soc-*.tar.gz >SHA256SUMS
mv ./*.tar.gz SHA256SUMS "$out/"
