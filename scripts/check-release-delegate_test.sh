#!/usr/bin/env bash
# Tests for scripts/check-release-delegate.sh, on real builds: a build of
# this source without v1-transition passes, and so do the frozen files; a build
# with it is refused; each other refusal is shown happening.
#
# Usage: scripts/check-release-delegate_test.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
CHECK="$ROOT/scripts/check-release-delegate.sh"
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/release-delegate-test.XXXXXX")"
trap 'rm -r -- "$TMP"' EXIT

# A real release-shaped build: this source, without v1-transition.
"$ROOT/scripts/build-wasm.sh" delegates/mail-delegate delegate freenet-main-delegate \
    "$TMP/release.wasm" > "$TMP/build.log" 2>&1 || { cat "$TMP/build.log"; exit 1; }

# A development build, which hands out the signing seed.
"$ROOT/scripts/build-wasm.sh" delegates/mail-delegate delegate freenet-main-delegate,v1-transition \
    "$TMP/transition.wasm" > "$TMP/build.log" 2>&1 || { cat "$TMP/build.log"; exit 1; }

mkdir -p "$TMP/ui-clean/src" "$TMP/ui-candidate/src"
echo 'const W: &[u8] = include_bytes!("../../published-contract/wasm/v2/mail_delegate");' \
    > "$TMP/ui-clean/src/lib.rs"
echo 'const W: &[u8] = include_bytes!("../../published-contract/candidate/mail_delegate");' \
    > "$TMP/ui-candidate/src/lib.rs"

failures=0
expect() {
    local want="$1" what="$2"
    shift 2
    if "$CHECK" "$@" > "$TMP/out" 2>&1; then got=pass; else got=fail; fi
    if [ "$got" = "$want" ]; then
        echo "ok - $what"
    else
        echo "not ok - $what (expected $want, got $got)"
        cat "$TMP/out"
        failures=$((failures + 1))
    fi
}

expect pass "the frozen files and the UI in the tree pass" 0.3.0
expect pass "this source built without v1-transition passes" 0.3.0 --wasm "$TMP/release.wasm" --ui-dir "$TMP/ui-clean"
expect fail "a build with v1-transition is refused" \
    0.3.0 --wasm "$TMP/transition.wasm" --ui-dir "$TMP/ui-clean"
# Each feature check alone. That build against a reference built WITH the
# feature matches byte for byte, so only the marker check can refuse it...
expect fail "the marker check alone refuses a v1-transition build" \
    0.3.0 --wasm "$TMP/transition.wasm" --ui-dir "$TMP/ui-clean" \
    --reference-features freenet-main-delegate,v1-transition
# ...and a marker-free WASM that is not this source's build can only be
# refused by the byte comparison.
cp "$TMP/release.wasm" "$TMP/other.wasm"
printf '\0' >> "$TMP/other.wasm"
expect fail "the byte check alone refuses a marker-free build that is not the source's" \
    0.3.0 --wasm "$TMP/other.wasm" --ui-dir "$TMP/ui-clean"
cp "$ROOT/published-contract/wasm/v2/inbox_v2" "$TMP/other-inbox"
printf '\0' >> "$TMP/other-inbox"
expect fail "an inbox v2 contract that is not the source's build is refused" \
    0.3.0 --wasm "$TMP/release.wasm" --inbox-wasm "$TMP/other-inbox" --ui-dir "$TMP/ui-clean"
expect fail "a missing frozen inbox v2 contract is refused" \
    0.3.0 --wasm "$TMP/release.wasm" --inbox-wasm "$TMP/missing" --ui-dir "$TMP/ui-clean"
expect fail "a UI referencing a candidate is refused" 0.3.0 --wasm "$TMP/release.wasm" --ui-dir "$TMP/ui-candidate"
expect fail "a missing frozen delegate is refused" 0.3.1 --wasm "$TMP/missing" --ui-dir "$TMP/ui-clean"
expect fail "a pre-release of 0.3.0 is checked too" 0.3.0-rc.1 --wasm "$TMP/missing" --ui-dir "$TMP/ui-clean"
expect pass "a release before 0.3.0 is not checked" 0.2.8 --wasm "$TMP/missing" --ui-dir "$TMP/ui-candidate"
# Versions compare numerically, not as text (no sort -V: macOS lacks it).
expect fail "0.10.0 is after 0.3.0" 0.10.0 --wasm "$TMP/missing" --ui-dir "$TMP/ui-clean"
expect fail "1.0.0 is after 0.3.0" 1.0.0 --wasm "$TMP/missing" --ui-dir "$TMP/ui-clean"
expect pass "0.2.99 is before 0.3.0" 0.2.99 --wasm "$TMP/missing" --ui-dir "$TMP/ui-candidate"
expect fail "a malformed version is refused" 0.3 --wasm "$TMP/release.wasm" --ui-dir "$TMP/ui-clean"
# The marker is what the feature compiles in, so check both builds for it.
if grep -a -q -F "freenet-mail-delegate:v1-transition-enabled" "$TMP/transition.wasm" \
    && ! grep -a -q -F "freenet-mail-delegate:v1-transition-enabled" "$TMP/release.wasm"; then
    echo "ok - the marker is in the feature build and absent without it"
else
    echo "not ok - the marker does not tell the two builds apart"
    failures=$((failures + 1))
fi

[ "$failures" -eq 0 ] || { echo "$failures failure(s)"; exit 1; }
echo "all check-release-delegate tests pass"
