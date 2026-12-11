#!/usr/bin/env bash
# Install a cargo tool from a pinned crates.io release, checking the .crate
# file's SHA-256 against the value given here, not only against the registry's
# own index (which is what `cargo install NAME --locked` trusts).
#
#   contrib/ci/install-crate.sh cargo-ndk 4.1.2 <sha256>
#
# Find the checksum of a new version with
#   curl -s https://crates.io/api/v1/crates/NAME/VERSION | jq -r .version.checksum
set -euo pipefail
name=${1:?crate name} version=${2:?version} sha256=${3:?sha256 of the .crate file}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/$name.crate" "https://static.crates.io/crates/$name/$name-$version.crate"
echo "$sha256  $work/$name.crate" | sha256sum -c -
tar -xzf "$work/$name.crate" -C "$work"
cargo install --locked --path "$work/$name-$version"
