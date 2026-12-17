#!/usr/bin/env bash
# Check that a release's Linux downloads are built from its source
# (docs/design/reproducible-builds.md):
#
#   contrib/release/verify-reproducible.sh TAG [--keep]
#
# Downloads the release's SHA256SUMS.txt, its signature, BUILDINFO.txt and the
# Linux files (.deb, .tar.gz, Arch package, secure send page and WebAssembly);
# builds TAG's source (`git archive`, so nothing outside the tag is used) in
# the tag's pinned containers (build-in-container.sh, the script the release
# was built with); checks the signature with the `vault` it just built, never a
# downloaded program; and prints REPRODUCED or DIFFERENT for each file. Exits
# non-zero on any difference or a bad signature.
#
# Needs: a clone of the repository with the tag, gh (signed in or not), Docker
# or Podman (CONTAINER_ENGINE picks one) and several GB of disk. Set VAULT to
# an already verified `vault` to check the signature with that one instead.
# Set TMPDIR if /tmp is held in memory.
set -euo pipefail
cd "$(dirname "$0")/../.."

tag=${1:?usage: verify-reproducible.sh TAG [--keep]}
keep=${2:-}
repo=nishantnkumar-cell/PasswordVault
case $tag in v[0-9]*) ;; *) echo "TAG looks like v0.2.0" >&2; exit 2 ;; esac
git rev-parse -q --verify "refs/tags/$tag^{commit}" >/dev/null || {
    echo "no tag $tag here; run: git fetch --tags" >&2
    exit 2
}
engine=${CONTAINER_ENGINE:-$(command -v docker >/dev/null && echo docker || echo podman)}
command -v "$engine" >/dev/null || { echo "Docker or Podman is needed" >&2; exit 2; }
export CONTAINER_ENGINE=$engine
work=$(mktemp -d)
if [ "$keep" = --keep ]; then
    echo "keeping $work"
else
    trap 'rm -rf "$work"' EXIT
fi
mkdir "$work/dl" "$work/src" "$work/out"

commit=$(git rev-parse "refs/tags/$tag^{commit}")
git archive "$commit" | tar -x -C "$work/src"
if [ ! -x "$work/src/contrib/release/build-in-container.sh" ]; then
    echo "$tag was not built in a pinned container; use that tag's own verify script" >&2
    exit 2
fi

ver=${tag#v}
files=(
    "secret-vault_${ver}_amd64.deb"
    "secret-vault-$ver-linux-x86_64.tar.gz"
    "secret-vault-$ver-x86_64.pkg.tar.zst"
    "secret-vault-send-$ver.html"
    "secret-vault-send-$ver.wasm"
)
patterns=(-p SHA256SUMS.txt -p SHA256SUMS.txt.sig -p BUILDINFO.txt)
for f in "${files[@]}"; do patterns+=(-p "$f"); done
gh release download "$tag" --repo "$repo" --dir "$work/dl" "${patterns[@]}"

info() { sed -n "s/^$1: //p" "$work/dl/BUILDINFO.txt"; }
if [ "$(info commit)" != "$commit" ]; then
    echo "BUILDINFO.txt names commit $(info commit), but $tag is $commit" >&2
    exit 1
fi
# BUILDINFO.txt is checked against the signed sums below; until then its
# values are only compared, or used once they look like what they should be.
epoch=$(info SOURCE_DATE_EPOCH)
[[ $epoch =~ ^[0-9]+$ ]] || { echo "BUILDINFO.txt: odd SOURCE_DATE_EPOCH" >&2; exit 1; }
if [ "$(info 'base image')" != "$(sed -n 's/^FROM //p' "$work/src/contrib/release/Dockerfile.release")" ]; then
    echo "BUILDINFO.txt names another container image than $tag's Dockerfile.release" >&2
    exit 1
fi

for kind in deb arch; do
    SOURCE_DATE_EPOCH=$epoch VAULT_COMMIT_SHA=$commit \
        "$work/src/contrib/release/build-in-container.sh" "$kind" "$ver" "$work/out" >/dev/null
done

# The release key: the one this checkout of the script holds, which the tag
# must agree with.
key=contrib/release/release-signing.pub
if ! cmp -s "$key" "$work/src/$key"; then
    echo "$tag holds another release signing key than this checkout; see the release notes" >&2
    exit 1
fi
echo "release key SHA-256: $(grep -v '^#' "$key" | base64 -d | sha256sum | cut -d' ' -f1)"

# The signature, checked by the vault program built from the tag's source.
signed=(BUILDINFO.txt "${files[@]}")
if [ -n "${VAULT:-}" ]; then
    (cd "$work/dl" && "$VAULT" verify-release SHA256SUMS.txt SHA256SUMS.txt.sig "${signed[@]}")
else
    "$engine" run --rm --network=none -v "$work/dl:/dl:ro" -v "$work/out/verify:/verify:ro" -w /dl \
        secret-vault-build-deb /verify/vault verify-release SHA256SUMS.txt SHA256SUMS.txt.sig "${signed[@]}"
fi

status=0
for f in "${files[@]}"; do
    want=$(awk -v f="$f" '$2 == f {print $1}' "$work/dl/SHA256SUMS.txt")
    got=$(sha256sum "$work/out/$f" | cut -d' ' -f1)
    if [ -n "$want" ] && [ "$want" = "$got" ]; then
        echo "REPRODUCED $f"
    else
        echo "DIFFERENT $f (release ${want:-not listed}, this build $got)"
        status=1
        if command -v diffoscope >/dev/null; then
            diffoscope --max-report-size 200000 "$work/dl/$f" "$work/out/$f" || true
        fi
    fi
done
exit $status
