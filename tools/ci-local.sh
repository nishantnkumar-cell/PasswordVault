#!/usr/bin/env bash
# Run the same checks as the Linux CI jobs on this machine, before you push.
#
#   tools/ci-local.sh                  fast: fmt, versions, clippy, tests
#   tools/ci-local.sh --full           also: cargo deny, cargo audit, extension and sync-server tests
#   tools/ci-local.sh --install-hook   run the fast checks automatically before every `git push`
#
# It cannot replace CI: Windows, macOS, iOS, Android and the container jobs
# still run only on GitHub. It catches what fails most often (formatting,
# clippy, tests, advisories) in minutes instead of waiting for a runner.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

mode=fast
case "${1:-}" in
  --full) mode=full ;;
  --install-hook)
    hook="$(git rev-parse --git-path hooks/pre-push)"
    printf '#!/bin/sh\nexec "$(git rev-parse --show-toplevel)/tools/ci-local.sh"\n' > "$hook"
    chmod +x "$hook"
    echo "installed $hook (skip once with: git push --no-verify)"
    exit 0 ;;
  "") ;;
  *) echo "usage: $0 [--full|--install-hook]" >&2; exit 2 ;;
esac

# Arch's system AWS-LC clashes with OpenSSL's libcrypto when tss-esapi links;
# CI builds AWS-LC from source, so do the same here.
export AWS_LC_SYS_USE_SYSTEM="${AWS_LC_SYS_USE_SYSTEM:-0}"

failed=()
run() {
  local name=$1; shift
  printf '\n== %s\n' "$name"
  if ! "$@"; then failed+=("$name"); fi
}

run "fmt"      cargo fmt --all --check
run "versions" contrib/release/version.sh
run "clippy"   cargo clippy --workspace --all-targets --locked -- -D warnings
if command -v cargo-nextest >/dev/null; then
  run "tests"  cargo nextest run --workspace --locked
else
  run "tests"  cargo test --workspace --locked
fi

if [ "$mode" = full ]; then
  if command -v cargo-deny >/dev/null; then
    run "deny" cargo deny check licenses bans sources
  else
    echo "skipping deny: cargo install cargo-deny"
  fi
  if command -v cargo-audit >/dev/null; then
    run "audit" cargo audit
  else
    echo "skipping audit: cargo install cargo-audit"
  fi
  if node --version >/dev/null 2>&1; then
    [ -d extension ] && run "extension tests" bash -c 'cd extension && npm test'
    [ -d server/sync ] && run "sync-server tests" bash -c 'cd server/sync && npm ci --silent && npm run check && npm test'
  else
    echo "skipping JS tests: node does not run on this machine"
  fi
fi

echo
if [ ${#failed[@]} -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
echo "all local checks passed"
