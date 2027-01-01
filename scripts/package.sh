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
base="alya-soc-$(go env GOOS)-$(go env GOARCH)"
tmp=$(mktemp -d dist/package.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
tar --mode="u=rwX,go=rX" --owner=0 --group=0 --numeric-owner -czf "$tmp/$base.tar.gz" \
    scripts/install scripts/sensors scripts/offline-kit configs/alya.json deploy/alya-soc.service \
    deploy/sensors/{alerts.yaml,images.json,journal-access.conf,watchdog.py,watchdog.conf,alya-watchdog.service,alya-watchdog.timer} docs/sensors.md \
    alya LICENSE CREDITS.md THIRD-PARTY-LICENSES.md \
    licenses/go/LICENSE licenses/go/PATENTS licenses/crowdsec/LICENSE \
    licenses/vigil/LICENSE licenses/vigil/data-NOTICE
python3 scripts/zip-archive.py "$tmp/$base"
mv -f -- "$tmp/$base".{tar.gz,zip} dist/
printf '%s\n' "dist/$base".{tar.gz,zip}
