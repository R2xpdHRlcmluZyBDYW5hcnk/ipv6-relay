#!/bin/sh
# Use the same x86-64 Linux verifier and solver locally and in GitHub Actions.
set -eu
cd "$(dirname "$0")/.."

if [ -z "${VERUS:-}" ]; then
    version=0.2026.12.13.c2ee748
    sha256=89abcab3d7c28414c3f6b8a438e67a5d1f45d4432e67a6f565130be60d76e865
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    curl -fsSL --retry 3 -o "$tmp/verus.zip" \
        "https://github.com/verus-lang/verus/releases/download/release/$version/verus-$version-x86-linux.zip"
    echo "$sha256  $tmp/verus.zip" | sha256sum -c -
    unzip -q "$tmp/verus.zip" -d "$tmp"
    rustup toolchain install 1.100.1 --profile minimal --no-self-update
    VERUS="$tmp/verus-x86-linux/verus"
fi

"$VERUS" --version
"$VERUS" --edition=2024 --crate-type=lib --no-cheating --no-external-by-default src/policy.rs
