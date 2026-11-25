#!/bin/bash
# fetch_juiceshop.sh -- fetch the pinned target app (OWASP Juice Shop v20.2.0) next to this
# script and apply the harness's one source patch (self-hosted VT323 font, so the built app
# never needs fonts.googleapis.com). Juice Shop is third-party (MIT, (c) Bjoern Kimminich et
# al.) and is fetched rather than vendored into this repository. Idempotent.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JUICE="$HERE/juice-shop"
TAG="v20.2.0"
if [ -d "$JUICE/.git" ] || [ -f "$JUICE/package.json" ]; then
  echo "-- juice-shop/ already present, skipping fetch --"
  exit 0
fi
echo "-- cloning OWASP Juice Shop $TAG --"
git clone --quiet --depth 1 --branch "$TAG" https://github.com/juice-shop/juice-shop.git "$JUICE"
echo "-- applying patches/juiceshop-selfhost-font.patch --"
git -C "$JUICE" apply --binary "$HERE/patches/juiceshop-selfhost-font.patch"
echo "-- juice-shop/ ready ($TAG + harness patch) --"
