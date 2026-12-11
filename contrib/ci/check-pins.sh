#!/usr/bin/env bash
# Fails when a CI pin has drifted:
#  - a workflow installs a Rust version other than rust-toolchain.toml's
#    (the nightly used for fuzzing is the one exception: it is a dated nightly);
#  - a Docker base image in a Dockerfile or workflow is not pinned by digest;
#  - cargo-ndk is installed at different versions in different workflows.
set -euo pipefail
cd "$(dirname "$0")/../.."
bad=0
fail() { echo "pin check: $*" >&2; bad=1; }

want=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
[ -n "$want" ] || fail "rust-toolchain.toml has no channel"
while IFS=: read -r file line text; do
    got=$(echo "$text" | sed 's/.*toolchain: *//; s/ *#.*//')
    case "$got" in
        "$want" | nightly-20*) ;;
        *) fail "$file:$line installs Rust '$got', not $want" ;;
    esac
done < <(grep -n "toolchain:" .github/workflows/*.yml | grep -v "^\s*#")

mapfile -t dockerfiles < <(git ls-files '*Dockerfile*')
for f in "${dockerfiles[@]}"; do
    # Images pulled by FROM (not an earlier stage of the same file).
    while read -r line image; do
        case "$image" in
            *@sha256:*) ;;
            *) fail "$f:$line base image '$image' has no @sha256 digest" ;;
        esac
    done < <(awk 'tolower($1) == "from" { img = $2; if (img !~ /^\$/ && img != "scratch" && !(img in stage)) print NR, img; if (tolower($3) == "as") stage[$4] = 1 }
        /^ARG [A-Z_]*IMAGE=/ { sub(/^ARG [A-Z_]*IMAGE=/, ""); print NR, $0 }' "$f")
done

while IFS=: read -r file line text; do
    case "$text" in *@sha256:*) ;; *) fail "$file:$line container image has no @sha256 digest" ;; esac
done < <(grep -n "^ *container:" .github/workflows/*.yml || true)

versions=$(grep -h "install-crate.sh cargo-ndk" .github/workflows/*.yml | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /install-crate.sh/) print $(i+2) }' | sort -u | wc -l)
[ "$versions" -le 1 ] || fail "cargo-ndk is installed at $versions different versions"

exit $bad
