#!/usr/bin/env bash
# Package only the binary and redistribution documents. Never archive the checkout.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

goroot=$(go env GOROOT)
for file in LICENSE PATENTS; do
    cmp "licenses/go/$file" "$goroot/$file" || {
        echo "Review the Go $file before packaging this toolchain." >&2
        exit 1
    }
done

./scripts/build.sh
mkdir -p dist
archive="dist/aegis-soc-$(go env GOOS)-$(go env GOARCH).tar.gz"
tmp=$(mktemp dist/package.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
tar --mode="u=rwX,go=rX" --owner=0 --group=0 --numeric-owner -czf "$tmp" \
    scripts/install scripts/sensors scripts/offline-kit configs/aegis.json deploy/aegis-soc.service \
    deploy/sensors/{alerts.yaml,images.json,journal-access.conf} docs/sensors.md \
    aegis-soc LICENSE CREDITS.md THIRD-PARTY-LICENSES.md \
    licenses/go/LICENSE licenses/go/PATENTS licenses/crowdsec/LICENSE \
    licenses/vigil/LICENSE licenses/vigil/data-NOTICE
mv -f -- "$tmp" "$archive"
echo "$archive"
