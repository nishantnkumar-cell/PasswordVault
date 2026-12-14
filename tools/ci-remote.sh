#!/usr/bin/env bash
# Run the build and tests for the current branch on another machine you can
# SSH into: your MacBook, or a Windows virtual machine with OpenSSH and Git.
#
#   tools/ci-remote.sh HOST [REMOTE_DIR]
#
# HOST is an ssh name (for example one set up in ~/.ssh/config over Tailscale).
# REMOTE_DIR is a clone of this repository on that machine (default:
# ~/devops/PasswordVault). The script pushes nothing to GitHub: it sends the
# current commit over ssh as a git bundle, checks it out detached on the other
# machine, then runs clippy and the tests there. Work that is not committed is
# not sent.
#
# This stands in for the macOS and Windows CI jobs only for the Rust crates.
# Signing, installers, iOS and Android builds still need CI or the Mac itself
# (see docs/macos-signing.md and docs/windows.md).
set -euo pipefail
[ $# -ge 1 ] || { echo "usage: $0 HOST [REMOTE_DIR]" >&2; exit 2; }
host=$1
dir=${2:-'~/devops/PasswordVault'}
cd "$(git rev-parse --show-toplevel)"

head=$(git rev-parse HEAD)
bundle=$(mktemp)
trap 'rm -f "$bundle"' EXIT
git bundle create "$bundle" HEAD >/dev/null 2>&1
scp -q "$bundle" "$host:ci-remote.bundle"

# The remote shell may be zsh (macOS) or Git Bash (Windows); keep this POSIX.
ssh "$host" "set -e
cd $dir
git fetch -q ~/ci-remote.bundle HEAD
git checkout -q --detach FETCH_HEAD
test \"\$(git rev-parse HEAD)\" = $head
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
rm -f ~/ci-remote.bundle
echo remote checks passed on \$(uname -s)"
