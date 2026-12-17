#!/usr/bin/env bash
# Build the reproducible Linux downloads in their pinned container
# (docs/design/reproducible-builds.md), with Docker or Podman:
#
#   contrib/release/build-in-container.sh deb|arch VERSION OUT
#
# `deb` writes the .deb, .tar.gz, secure send page and WebAssembly, LGPL
# sources and BUILDINFO.txt to OUT (and the built `vault` to OUT/verify/);
# `arch` writes the Arch package. The source is this checkout's HEAD, as
# `git archive` gives it, or a tree with no .git as it is (then set
# SOURCE_DATE_EPOCH and VAULT_COMMIT_SHA). Crates are downloaded first and
# checked against Cargo.lock; the build itself has no network.
#
# CONTAINER_ENGINE=docker|podman picks the engine. BUILD_DIR and BUILD_UID
# (deb only) move the build to another folder and user, for CI's second build.
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd -P)

usage="usage: build-in-container.sh deb|arch VERSION OUT"
kind=${1:?$usage}
ver=${2:?$usage}
out=${3:?$usage}
case $kind in
    deb) dockerfile=Dockerfile.release dir=${BUILD_DIR:-/build} uid=${BUILD_UID:-1000} ;;
    # The package records its build folder, so that one stays.
    arch) dockerfile=Dockerfile.arch dir=/build uid=1000 ;;
    *) echo "$usage" >&2; exit 2 ;;
esac
engine=${CONTAINER_ENGINE:-$(command -v docker >/dev/null && echo docker || echo podman)}
command -v "$engine" >/dev/null || { echo "Docker or Podman is needed" >&2; exit 1; }

work=$(mktemp -d)
image=
volumes=()
cleanup() {
    rm -rf "$work"
    [ ${#volumes[@]} -eq 0 ] || "$engine" volume rm -f "${volumes[@]}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir "$work/src" "$work/context"
if git -C "$here" rev-parse --git-dir >/dev/null 2>&1; then
    export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$here" log -1 --format=%ct)}
    export VAULT_COMMIT_SHA=${VAULT_COMMIT_SHA:-$(git -C "$here" rev-parse HEAD)}
    git -C "$here" archive HEAD | tar -x -C "$work/src"
else
    : "${SOURCE_DATE_EPOCH:?set it when building from a tree with no .git}"
    cp -a "$here/." "$work/src/"
fi
mkdir -p "$out"
out=$(cd "$out" && pwd -P)

# An empty context: the image takes nothing from the source.
"$engine" build -f "$work/src/contrib/release/$dockerfile" -t "secret-vault-build-$kind" "$work/context" >&2
image=secret-vault-build-$kind

# Who the outputs belong to afterwards. Rootless Podman's root is already you.
owner=$(id -u):$(id -g)
if [ "$engine" = podman ] && [ "$(id -u)" != 0 ]; then
    owner=0:0
fi

# Disk-backed build folder and crate cache, shared by the two steps below.
for v in build cargo; do
    volumes+=("$("$engine" volume create)")
done

run() {
    "$engine" run --rm --read-only --tmpfs /tmp:exec,mode=1777 \
        -v "$work/src:/src:ro" -v "${volumes[0]}:$dir" -v "${volumes[1]}:/cargo" -v "$out:/out" \
        -w "$dir" -e KIND="$kind" -e VER="$ver" -e BUILD_UID="$uid" -e OWNER="$owner" \
        -e SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" -e VAULT_COMMIT_SHA="${VAULT_COMMIT_SHA:-unknown}" \
        -e CARGO_HOME=/cargo -e HOME=/tmp -e TZ=UTC -e LC_ALL=C.UTF-8 "$@"
}
as_user='umask 022; exec setpriv --reuid="$BUILD_UID" --regid="$BUILD_UID" --clear-groups bash -euo pipefail -c "$1"'

# 1. Copy the source in and fetch the crates (the only step with a network).
run "$image" bash -euc "cp -r /src/. . && chmod -R u+rwX,go=rX . && chown -R \"\$BUILD_UID:\$BUILD_UID\" . /cargo; $as_user" \
    _ 'cargo fetch --locked'

# 2. Build, with no network.
if [ "$kind" = deb ]; then
    build='contrib/release/build-linux.sh "$VER"'
    keep='cp target/packages/* /out/ && mkdir -p /out/verify && cp target/release/vault /out/verify/'
else
    build='PACKAGER="Secret Vault release build" contrib/arch/build.sh "$VER"'
    keep='cp target/packages/*.pkg.tar.zst /out/'
fi
run --network=none -e CARGO_NET_OFFLINE=true "$image" bash -euc \
    "($as_user); $keep && chown -R \"\$OWNER\" /out" _ "$build"

# The image the build ran in, for the record.
echo "built in $("$engine" image inspect --format '{{.Id}}' "$image") from $dockerfile" >&2
ls -l "$out" >&2
