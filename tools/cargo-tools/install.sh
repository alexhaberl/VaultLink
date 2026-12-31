#!/bin/sh
# Keep the published CLI source and its reviewed dependency graph independent.
set -eu
base=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tool=${1:?expected tool name}
version=${2:?expected pinned version}
case "$tool-$version" in
    cargo-audit-0.22.2) sha=700c2b240f7fd330c24b675fe429f73a5b676531fcc6300400b2b67f155ba12a ;;
    cargo-cyclonedx-0.5.10) sha=705522d9b1837be5dfdd3829791140a85cbba18f64b9af577c932bbbe5dbdba7 ;;
    cargo-fuzz-0.13.2) sha=5acfd01930e49823e58c30dd8012d3338a620377d7c7d4cc140ca4b2169400e2 ;;
    cargo-llvm-cov-0.9.1) sha=5e00647cc92940c4dd82249c480fe08fd3809767e89f056bcec46d8a7962ea5b ;;
    *) echo "Unsupported Cargo tool pin" >&2; exit 64 ;;
esac
lock="$base/$tool-$version.lock"
test -s "$lock"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM

extract_crate() {
    archive="$1-$2.crate"
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 5 -fsSL \
        "https://static.crates.io/crates/$1/$archive" -o "$work/$archive"
    printf '%s  %s\n' "$3" "$work/$archive" | sha256sum --check -
    tar -xzf "$work/$archive" -C "$work" --no-same-owner
}

extract_crate "$tool" "$version" "$sha"
source_dir="$work/$tool-$version"
if [ "$tool" = cargo-audit ]; then
    # faster-hex 0.10.1 still resolves heapless 0.8. Drop this manifest-only
    # patch once the upstream dependency accepts the fixed 0.9.4+ series.
    extract_crate faster-hex 0.10.1 04839bdf9d8c10f66806fad16b852fc72aab80873aebc3cb69d85b4fa41543ed
    sed -i '/dependencies.heapless\]/,+1 s/version = "0.8"/version = "0.9.4"/' \
        "$work/faster-hex-0.10.1/Cargo.toml"
    printf '\n[patch.crates-io]\nfaster-hex = { path = "../faster-hex-0.10.1" }\n' \
        >> "$source_dir/Cargo.toml"
fi
cp "$lock" "$source_dir/Cargo.lock"
cargo install --locked --force --path "$source_dir"
cmp "$lock" "$source_dir/Cargo.lock"
