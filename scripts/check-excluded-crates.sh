#!/usr/bin/env bash
# Run fmt, clippy or tests in every crate excluded from the workspace (each
# has its own Cargo.lock; see [workspace.exclude] in Cargo.toml). The
# workspace commands never reach them. --locked fails a lockfile that has
# drifted from its manifest.
#
# Usage: scripts/check-excluded-crates.sh fmt|clippy|test

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
CRATES=(
    contracts/inbox
    contracts/inbox-v2
    contracts/web-container
    delegates/mail-delegate
    modules/antiflood-tokens/interfaces
    modules/antiflood-tokens/contracts/token-allocation-record
    modules/antiflood-tokens/delegates/token-generator
    modules/identity-management
    modules/mail-local-state
    wire-v1/capture
)

# Crates with a non-default feature whose code paths must also be checked:
# the mail delegate's v1-transition (V1AftParams, cfg! branches) and the inbox
# v2 test seam.
extra_features() {
    case "$1" in
        delegates/mail-delegate) echo v1-transition ;;
        # tests/plausible_mutants.rs is built only with it (src/mutant.rs).
        contracts/inbox-v2) echo plausible-mutants ;;
    esac
}

case "${1:-}" in
    fmt) mode=fmt; cmd=(cargo fmt -- --check) ;;
    clippy) mode=clippy; cmd=(cargo clippy --locked --all-targets) ;;
    test) mode=test; cmd=(cargo test --locked) ;;
    *) echo "usage: $0 fmt|clippy|test" >&2; exit 2 ;;
esac
tail=()
[ "$mode" = clippy ] && tail=(-- -D warnings)

# A crate that is also a cdylib is built under a file name without a hash, so
# crates with different dependency graphs overwrite each other's copy of it in
# one target directory ("multiple different versions of crate"). When the
# caller sets a directory, each crate gets its own below it.
TARGET_BASE="${CARGO_TARGET_DIR:-}"

for crate in "${CRATES[@]}"; do
    [ -z "$TARGET_BASE" ] || export CARGO_TARGET_DIR="$TARGET_BASE/$crate"
    echo "== $crate: ${cmd[*]} ${tail[*]:-}"
    # ${a[@]+...}: an empty array under set -u fails on bash 3.2 (macOS).
    (cd "$ROOT/$crate" && "${cmd[@]}" ${tail[@]+"${tail[@]}"})
    features="$(extra_features "$crate")"
    if [ -n "$features" ] && [ "$mode" != fmt ]; then
        echo "== $crate: ${cmd[*]} --features $features ${tail[*]:-}"
        (cd "$ROOT/$crate" && "${cmd[@]}" --features "$features" ${tail[@]+"${tail[@]}"})
    fi
done
