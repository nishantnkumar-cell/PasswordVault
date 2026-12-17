#!/usr/bin/env bash
# The reproducible Linux release build (docs/design/reproducible-builds.md).
# CI's two builds and contrib/release/verify-reproducible.sh all run this one
# script, so they build the same way:
#
#   contrib/release/build-linux.sh VERSION
#
# builds the programs, packages them (contrib/linux/package.sh) and writes
# target/packages/BUILDINFO.txt: what someone needs to build the same bytes.
# SOURCE_DATE_EPOCH defaults to the commit's time; set it when building from a
# `git archive` tree with no .git.
set -euo pipefail
cd "$(dirname "$0")/../.."

ver=${1:?usage: build-linux.sh VERSION}
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
fi
commit=${VAULT_COMMIT_SHA:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}
export SOURCE_DATE_EPOCH TZ=UTC LC_ALL=C.UTF-8 VAULT_VERSION=$ver
umask 022

# Nothing about where the build ran may reach the programs: the checkout,
# cargo's crate sources and the toolchain are mapped to fixed names, and the
# linker's build id is a hash of the contents.
src=$(pwd -P)
mkdir -p "${CARGO_HOME:-$HOME/.cargo}"
cargo_home=$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)
case $cargo_home/ in "$src"/*)
    echo "build-linux.sh: CARGO_HOME must not be inside the checkout" >&2
    exit 1
    ;;
esac
# The caller's own build settings would change the bytes, or put the output
# somewhere the packaging below does not look.
unset CARGO_ENCODED_RUSTFLAGS CFLAGS_x86_64_unknown_linux_gnu CXXFLAGS_x86_64_unknown_linux_gnu \
    CARGO_BUILD_TARGET CARGO_BUILD_TARGET_DIR RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER \
    CARGO_BUILD_RUSTC_WRAPPER CC CXX LD LDFLAGS
for v in "${!CARGO_PROFILE_@}"; do unset "$v"; done
export CARGO_TARGET_DIR="$src/target"
rustup_home=$(cd "${RUSTUP_HOME:-$HOME/.rustup}" 2>/dev/null && pwd -P || echo /nonexistent-rustup)
export RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup --remap-path-prefix=$src=/build -C link-arg=-Wl,--build-id=sha1"
export CFLAGS="-ffile-prefix-map=$src=/build -ffile-prefix-map=$cargo_home=/cargo"
export CXXFLAGS=$CFLAGS
export CARGO_INCREMENTAL=0

cargo build --release --locked
rm -rf target/packages
contrib/linux/package.sh "$ver"

out=target/packages
# The secure send page and WebAssembly, as the sync server at this source
# serves them, after checking the source still builds them.
contrib/send/build-wasm.sh --check
node server/sync/build/send-release.mjs "$out" "$ver"

# The pinned container, when built in it (build-in-container.sh).
dockerfile=contrib/release/Dockerfile.release
{
    echo "version: $ver"
    echo "commit: $commit"
    echo "SOURCE_DATE_EPOCH: $SOURCE_DATE_EPOCH"
    echo "rustc: $(rustc -V)"
    echo "cargo: $(cargo -V)"
    echo "host: $(rustc -vV | sed -n 's/^host: //p')"
    # The C compiler, linker, packer and libraries also decide the bytes.
    echo "gcc: $(gcc --version 2>/dev/null | head -n1)"
    echo "ld: $(ld --version 2>/dev/null | head -n1)"
    echo "dpkg-deb: $(dpkg-deb --version 2>/dev/null | head -n1)"
    echo "libraries: $(dpkg-query -W -f '${Package}=${Version} ' libtss2-dev libudev-dev libhidapi-dev libdbus-1-dev 2>/dev/null || echo unknown)"
    echo "os: $( (. /etc/os-release && echo "$PRETTY_NAME") 2>/dev/null || uname -s)${ImageVersion:+ (runner image $ImageVersion)}"
    echo "Cargo.lock sha256: $(sha256sum Cargo.lock | cut -d' ' -f1)"
    echo "build script sha256: $(sha256sum contrib/release/build-linux.sh | cut -d' ' -f1)"
    echo "base image: $(sed -n 's/^FROM //p' $dockerfile)"
    echo "Dockerfile.release sha256: $(sha256sum $dockerfile | cut -d' ' -f1)"
    echo "files:"
    (cd "$out" && sha256sum -- *.deb *.tar.gz *.html *.wasm | sed 's/^/  /')
} >"$out/BUILDINFO.txt"
cat "$out/BUILDINFO.txt"
