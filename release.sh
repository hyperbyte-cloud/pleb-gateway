#!/bin/sh
# Packs a release: release.sh X86_64-PROGRAM AARCH64-PROGRAM. Leaves the archives and their checksums in dist.
set -eu
x86_64="$(realpath "$1")"
aarch64="$(realpath "$2")"
cd "$(dirname "$0")"
rm -rf dist
mkdir -p dist/pleb-gateway
cp LICENSE THIRD_PARTY.txt README.md example.toml dist/pleb-gateway/
for arch in x86_64 aarch64; do
    [ $arch = x86_64 ] && cp "$x86_64" dist/pleb-gateway/pleb-gateway || cp "$aarch64" dist/pleb-gateway/pleb-gateway
    chmod 755 dist/pleb-gateway/pleb-gateway
    tar -C dist --owner=0 --group=0 --numeric-owner --sort=name -czf dist/pleb-gateway-linux-$arch.tar.gz pleb-gateway
done
rm -r dist/pleb-gateway
cd dist && sha256sum ./*.tar.gz | sed 's#\./##' > SHA256SUMS && cat SHA256SUMS
