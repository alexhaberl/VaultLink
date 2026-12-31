#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Start with a fresh database and keep crates.io yanked-version checks online.
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for lock in cargo-*.lock; do
    test -s "$lock"
    echo "Auditing $lock"
    cargo audit --deny warnings --db "$work/advisory-db" --file "$lock"
done
