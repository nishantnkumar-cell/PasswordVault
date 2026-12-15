#!/usr/bin/env bash
# Check that a release's Linux downloads are built from its source
# (docs/design/reproducible-builds.md):
#
#   contrib/release/verify-reproducible.sh TAG [--keep]
#
# Downloads the release's SHA256SUMS.txt, its signature, BUILDINFO.txt and the
# Linux .deb and .tar.gz; builds TAG's source (`git archive`, so nothing
# outside the tag is used) with contrib/release/build-linux.sh; checks the
# signature with the `vault` it just built, never a downloaded program; and
# prints REPRODUCED or DIFFERENT for each file. Exits non-zero on any
# difference or a bad signature.
#
# Needs: a clone of the repository with the tag, gh (signed in or not), the
# Rust version named in BUILDINFO.txt (rustup installs it when present), and
# the same Ubuntu release as BUILDINFO.txt names, with the build packages of
# the linux-packages CI job. Another distribution's compiler, linker or
# libraries give different bytes, which says nothing about the release.
# The build needs several GB; set TMPDIR if /tmp is held in memory.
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
work=$(mktemp -d)
if [ "$keep" = --keep ]; then
    echo "keeping $work"
else
    trap 'rm -rf "$work"' EXIT
fi
mkdir "$work/dl" "$work/src"

ver=${tag#v}
deb=secret-vault_${ver}_amd64.deb
tgz=secret-vault-$ver-linux-x86_64.tar.gz
gh release download "$tag" --repo "$repo" --dir "$work/dl" \
    -p SHA256SUMS.txt -p SHA256SUMS.txt.sig -p BUILDINFO.txt -p "$deb" -p "$tgz"

info() { sed -n "s/^$1: //p" "$work/dl/BUILDINFO.txt"; }
commit=$(git rev-parse "refs/tags/$tag^{commit}")
if [ "$(info commit)" != "$commit" ]; then
    echo "BUILDINFO.txt names commit $(info commit), but $tag is $commit" >&2
    exit 1
fi
want_rustc=$(info rustc | awk '{print $2}')
epoch=$(info SOURCE_DATE_EPOCH)
# BUILDINFO.txt is checked against the signed sums below; until then its
# values are only used once they look like what they should be.
[[ $want_rustc =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "BUILDINFO.txt: odd rustc version" >&2; exit 1; }
[[ $epoch =~ ^[0-9]+$ ]] || { echo "BUILDINFO.txt: odd SOURCE_DATE_EPOCH" >&2; exit 1; }
if [ -e "${CARGO_HOME:-$HOME/.cargo}/config.toml" ] || [ -e "${CARGO_HOME:-$HOME/.cargo}/config" ]; then
    echo "warning: your cargo config can change the bytes (linker, flags); move it aside if this reports DIFFERENT" >&2
fi
if command -v rustup >/dev/null; then
    rustup toolchain install --profile minimal "$want_rustc" >/dev/null
    export RUSTUP_TOOLCHAIN=$want_rustc
fi
if [ "$(rustc -V | awk '{print $2}')" != "$want_rustc" ]; then
    echo "warning: the release was built with rustc $want_rustc, this is $(rustc -V)" >&2
fi

git archive "$commit" | tar -x -C "$work/src"
(
    cd "$work/src"
    SOURCE_DATE_EPOCH=$epoch VAULT_COMMIT_SHA=$commit \
        contrib/release/build-linux.sh "$ver" >/dev/null
)
built=$work/src/target/packages

# The signature, checked by the vault program built from the tag's source.
(cd "$work/dl" && "$work/src/target/release/vault" verify-release SHA256SUMS.txt SHA256SUMS.txt.sig BUILDINFO.txt "$deb" "$tgz")

status=0
for f in "$deb" "$tgz"; do
    want=$(awk -v f="$f" '$2 == f {print $1}' "$work/dl/SHA256SUMS.txt")
    got=$(sha256sum "$built/$f" | cut -d' ' -f1)
    if [ -n "$want" ] && [ "$want" = "$got" ]; then
        echo "REPRODUCED $f"
    else
        echo "DIFFERENT $f (release ${want:-not listed}, this build $got)"
        status=1
    fi
done
exit $status
