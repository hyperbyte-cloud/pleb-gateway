#!/bin/sh
# Runs tests: test.sh for all, test.sh units for the unit tests, test.sh src/rules/route_test.pleb ... for some of them.
#
# The build cache of Pleb v1.0.0-rc.1 can break a good program, so every run starts with an empty one.
set -eu
cd "$(dirname "$0")"
pleb="${PLEB:-$HOME/.local/bin/pleb}"
PLEB_CACHE_DIR="$(mktemp -d)"
export PLEB_CACHE_DIR
trap 'rm -rf "$PLEB_CACHE_DIR"' EXIT
[ -d testdata ] || python3 tests/testdata.py
unit() {
    for t in "$@"; do
        rm -rf "${PLEB_CACHE_DIR:?}"/*
        "$pleb" test "$t"
    done
}
units=$(find src -name "*_test.pleb" | sort)
if [ "${1:-}" = units ]; then
    unit $units
    exit
fi
if [ $# -gt 0 ]; then
    unit "$@"
    exit
fi
# None of the names has a space in it.
"$pleb" check $(find src -name "*.pleb")
unit $units
python3 tests/e2e.py
