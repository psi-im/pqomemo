#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
ref=$1
[[ $ref =~ ^v0\.[0-9]+\.[0-9]+$ ]]
version=${ref#v}
out=$(realpath -m "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out" "$work/pqomemo-$version"
epoch=$(git show -s --format=%ct "$ref")
git archive "$ref" | tar -xC "$work/pqomemo-$version"
cd "$work/pqomemo-$version"
grep -Fx "version = \"$version\"" Cargo.toml
rm -rf debian
rm rust-toolchain
mkdir -p .cargo
cargo vendor --locked --versioned-dirs vendor > .cargo/config.toml
export LC_ALL=C
find vendor -type f \( -iname 'license*' -o -iname 'notice*' -o -iname 'copying*' \) -print0 |
    sort -z | xargs -0 -n1 sh -c 'printf "\n%s\n" "$0"; cat "$0"' > vendor-licenses
archive="pqomemo_${version}.orig.tar.gz"
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -C .. -cf - "pqomemo-$version" | gzip -n > "../$archive"
mv "../$archive" "$out/"
