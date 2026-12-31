#!/usr/bin/env bash
# Build only committed files so a local configuration cannot enter a release.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
zipper="$PWD/scripts/zip-archive.py"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
ref=${1:-HEAD}
git merge-base --is-ancestor "$ref" HEAD
git archive "$ref" | tar -x -C "$work"
# Older tags predate the distribution notices. Package the reviewed copies.
git archive HEAD LICENSE licenses CREDITS.md THIRD-PARTY-LICENSES.md | tar -x -C "$work"
out="$PWD/dist"
mkdir -p "$out"
cd "$work"
version=$(awk -F '"' '/^const Version = / {print $2}' internal/version/version.go)
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
for file in LICENSE PATENTS; do
    cmp "licenses/go/$file" "$(go env GOROOT)/$file"
done
binary=alya
config=configs/alya.json
unit=deploy/alya-soc.service
brand=ALYA
# Historical revisions ship their original filenames and version banner.
if [[ ! -f $config ]]; then
    binary=aegis-soc
    config=configs/aegis.json
    unit=deploy/aegis-soc.service
    brand="AEGIS SOC"
fi
extras=()
if [[ -f scripts/install ]]; then
    extras=(scripts/install scripts/sensors scripts/offline-kit "$unit" deploy/sensors docs/sensors.md)
fi
files=()
for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false -o "$binary" ./cmd/integration
    if [[ $(go env GOHOSTOS) == linux && $(go env GOHOSTARCH) == "$arch" ]]; then
        [[ $("./$binary" --version) == "$brand $version" ]]
    fi
    base="alya-soc-$version-linux-$arch"
    tar --mode='u=rwX,go=rX' --owner=0 --group=0 --numeric-owner -czf "$base.tar.gz" \
        "$binary" "$config" LICENSE CREDITS.md THIRD-PARTY-LICENSES.md licenses "${extras[@]}"
    python3 "$zipper" "$base"
    files+=("$base.tar.gz" "$base.zip")
done
sha256sum "${files[@]}" >SHA256SUMS
mv "${files[@]}" SHA256SUMS "$out/"
