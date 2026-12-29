#!/bin/sh
# Runs tests: test.sh for all, test.sh x_test.pleb ... for some unit tests.
#
# The build cache of Pleb v1.0.0-rc.1 can break a good program, so every run starts with an empty one.
set -eu
cd "$(dirname "$0")"
pleb="${PLEB:-$HOME/.local/bin/pleb}"
PLEB_CACHE_DIR="$(mktemp -d)"
export PLEB_CACHE_DIR
trap 'rm -rf "$PLEB_CACHE_DIR"' EXIT
[ -d testdata ] || python3 testdata.py
unit() {
    for t in "$@"; do
        rm -rf "${PLEB_CACHE_DIR:?}"/*
        "$pleb" test "$t"
    done
}
if [ $# -gt 0 ]; then
    unit "$@"
    exit
fi
"$pleb" check ./*.pleb
unit ./*_test.pleb
python3 e2e.py
