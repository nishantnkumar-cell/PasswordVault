#!/bin/sh
# Builds the secure send page's WebAssembly and embeds the page assets into
# server/sync/src/index.js (docs/design/secure-send.md 4.3). Use --check to fail
# when the committed Worker differs from a fresh build (CI).
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
export RUSTFLAGS="--remap-path-prefix=$root=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
cargo build --locked --profile release-wasm --target wasm32-unknown-unknown -p vault-send-wasm
wasm="${CARGO_TARGET_DIR:-$root/target}/wasm32-unknown-unknown/release-wasm/vault_send_wasm.wasm"
exec node server/sync/build/send-assets.mjs "$wasm" "$@"
