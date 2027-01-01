#!/usr/bin/env bash
# Tests that a release cannot ship with scrub off: check-release-scrub.sh
# refuses a build without the marker, and the production publish path, and the
# legacy real-node task, set the flag for their whole flow.
#
# It never runs a release. It runs apart from scripts/release.sh on purpose:
# while `.release-freeze` exists, release.sh stops before it reaches any of
# this, so only this test shows the check works before the freeze lifts.
#
# Usage: scripts/check-release-scrub_test.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
CHECK="$ROOT/scripts/check-release-scrub.sh"
MAKEFILE="$ROOT/Makefile.toml"
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/release-scrub-test.XXXXXX")"
trap 'rm -r -- "$TMP"' EXIT

failures=0
pass() { echo "ok - $1"; }
fail() { echo "not ok - $1"; failures=$((failures + 1)); }
check() { # <description> <expected exit> args...
    local what="$1" want="$2" code=0
    shift 2
    "$CHECK" "$@" > "$TMP/out" 2>&1 || code=$?
    if [ "$code" -eq "$want" ]; then pass "$what"; else
        fail "$what"
        sed 's/^/    /' "$TMP/out"
    fi
}
task() { # <name>: the task's lines
    awk -v t="[tasks.$1]" '
        $0 == t { inside = 1; next }
        inside && /^\[tasks\./ { exit }
        inside { print }
    ' "$MAKEFILE"
}

MARKER=$(sed -n 's/^MARKER="\(.*\)"$/\1/p' "$CHECK")
# The text must be written once, in the branch the flag selects: a second copy
# (a log line of its own) would put it into a build with scrub off.
if [ "$(grep -r -F -c -- "\"$MARKER\"" "$ROOT/ui/src" | awk -F: '{ n += $2 } END { print n }')" -eq 1 ] \
    && grep -q -F -B1 -A2 "if BUILT_IN {" "$ROOT/ui/src/migration/scrub.rs" \
    && grep -A1 -F "if BUILT_IN {" "$ROOT/ui/src/migration/scrub.rs" | grep -q -F "\"$MARKER\""; then
    pass "the marker is written once, in the branch the flag selects"
else
    fail "the marker is not written once in the branch the flag selects"
fi

PROBE=$(sed -n 's/^PROBE_MARKER="\(.*\)"$/\1/p' "$CHECK")
# Written once, in the branch the feature selects, and logged where the loop
# starts under the same feature.
if [ -n "$PROBE" ] \
    && [ "$(grep -r -F -c -- "\"$PROBE\"" "$ROOT/ui/src" | awk -F: '{ n += $2 } END { print n }')" -eq 2 ] \
    && grep -A1 -F 'if cfg!(feature = "e2e-probe") {' "$ROOT/ui/src/jobs.rs" | grep -q -F "\"$PROBE\"" \
    && grep -B1 -F 'crate::log::info(PROBE_MARKER);' "$ROOT/ui/src/jobs.rs" | grep -q -F '#[cfg(feature = "e2e-probe")]'; then
    pass "the probe marker is chosen by the feature and logged under it"
else
    fail "the probe marker is not chosen by the feature and logged under it"
fi

GHOST=$(sed -n 's/^GHOST_MARKER="\(.*\)"$/\1/p' "$CHECK")
# Written once, in the branch the feature selects, and logged at start under
# the same feature.
if [ -n "$GHOST" ] \
    && [ "$(grep -r -F -c -- "\"$GHOST\"" "$ROOT/ui/src" | awk -F: '{ n += $2 } END { print n }')" -eq 1 ] \
    && grep -A1 -F 'if cfg!(feature = "test-ghost-master") {' "$ROOT/ui/src/ghostkeys.rs" | grep -q -F "\"$GHOST\"" \
    && grep -B1 -F 'log::info(ghostkeys::mock::MARKER);' "$ROOT/ui/src/lib.rs" | grep -q -F '#[cfg(feature = "test-ghost-master")]'; then
    pass "the test-master marker is chosen by the feature and logged under it"
else
    fail "the test-master marker is not chosen by the feature and logged under it"
fi

V1_SEND=$(sed -n 's/^V1_SEND_MARKER="\(.*\)"$/\1/p' "$CHECK")
# The same for the build that sends the v0.2.x way.
if [ -n "$V1_SEND" ] \
    && [ "$(grep -r -F -c -- "\"$V1_SEND\"" "$ROOT/ui/src" | awk -F: '{ n += $2 } END { print n }')" -eq 1 ] \
    && grep -A1 -F 'if cfg!(feature = "v1-transition") {' "$ROOT/ui/src/v2/mod.rs" | grep -q -F "\"$V1_SEND\"" \
    && grep -q -F 'pub(crate) const V1_SEND: bool = cfg!(all(feature = "v1-transition", feature = "use-node"));' "$ROOT/ui/src/v2/mod.rs" \
    && grep -B1 -F 'log::info(v2::V1_SEND_MARKER);' "$ROOT/ui/src/lib.rs" | grep -q -F '#[cfg(feature = "v1-transition")]'; then
    pass "the v0.2.x send marker is chosen by the feature and logged under it"
else
    fail "the v0.2.x send marker is not chosen by the feature and logged under it"
fi

DELEGATE=$(sed -n 's/^DELEGATE_MARKER="\(.*\)"$/\1/p' "$CHECK")
if [ -n "$DELEGATE" ] \
    && grep -q -F "pub const V1_TRANSITION_MARKER: &str = \"$DELEGATE\";" "$ROOT/delegates/mail-delegate/src/handlers.rs"; then
    pass "the delegate marker is the one its v1-transition build carries"
else
    fail "the delegate marker is not the one its v1-transition build carries"
fi

mkdir -p "$TMP/with/wasm" "$TMP/without/wasm" "$TMP/none"
printf 'bytes %s bytes' "$MARKER" > "$TMP/with/wasm/app_bg.wasm"
printf 'bytes only' > "$TMP/without/wasm/app_bg.wasm"
check "a build with the marker passes" 0 --dir "$TMP/with"
check "a build without the marker is refused" 1 --dir "$TMP/without"
check "a directory with no WASM is refused" 1 --dir "$TMP/none"
mkdir -p "$TMP/two"
cp "$TMP/with/wasm/app_bg.wasm" "$TMP/two/new.wasm"
cp "$TMP/without/wasm/app_bg.wasm" "$TMP/two/old.wasm"
check "two builds side by side are refused" 1 --dir "$TMP/two"
check "two builds side by side are refused for a test publish" 1 --absent --dir "$TMP/two"
mkdir -p "$TMP/probe/wasm" "$TMP/probe-scrub/wasm"
printf 'bytes %s bytes' "$PROBE" > "$TMP/probe/wasm/app_bg.wasm"
printf 'bytes %s %s bytes' "$MARKER" "$PROBE" > "$TMP/probe-scrub/wasm/app_bg.wasm"
check "a production build with the probe is refused" 1 --dir "$TMP/probe-scrub"
check "a production build with the probe and no scrub is refused" 1 --dir "$TMP/probe"
check "a test publish refuses a build with the probe" 1 --absent --dir "$TMP/probe"
check "a test publish refuses a build with scrub and the probe" 1 --absent --dir "$TMP/probe-scrub"
FREENET_E2E_PROBE_ISO=1 check "the background proof's test publish takes the probe" 0 --absent --dir "$TMP/probe"
FREENET_E2E_PROBE_ISO=1 check "a production build refuses the probe whatever the variable says" 1 --dir "$TMP/probe-scrub"
mkdir -p "$TMP/ghost/wasm" "$TMP/ghost-scrub/wasm"
printf 'bytes %s bytes' "$GHOST" > "$TMP/ghost/wasm/app_bg.wasm"
printf 'bytes %s %s bytes' "$MARKER" "$GHOST" > "$TMP/ghost-scrub/wasm/app_bg.wasm"
check "a production build with the test Ghost Key master is refused" 1 --dir "$TMP/ghost-scrub"
check "a test publish refuses a build with the test Ghost Key master" 1 --absent --dir "$TMP/ghost"
FREENET_TEST_GHOST_ISO=1 check "the inbox v2 proof's test publish takes the test Ghost Key master" 0 --absent --dir "$TMP/ghost"
FREENET_TEST_GHOST_ISO=1 check "a production build refuses the test Ghost Key master whatever the variable says" 1 --dir "$TMP/ghost-scrub"
FREENET_TEST_GHOST_ISO=1 check "the test-master variable does not let the probe through" 1 --absent --dir "$TMP/probe"
mkdir -p "$TMP/v1-send/wasm" "$TMP/v1-send-scrub/wasm"
printf 'bytes %s bytes' "$V1_SEND" > "$TMP/v1-send/wasm/app_bg.wasm"
printf 'bytes %s %s bytes' "$MARKER" "$V1_SEND" > "$TMP/v1-send-scrub/wasm/app_bg.wasm"
check "a production build that sends the v0.2.x way is refused" 1 --dir "$TMP/v1-send-scrub"
check "a test publish takes a build that sends the v0.2.x way" 0 --absent --dir "$TMP/v1-send"
mkdir -p "$TMP/delegate/wasm" "$TMP/delegate-scrub/wasm"
printf 'bytes %s bytes' "$DELEGATE" > "$TMP/delegate/wasm/app_bg.wasm"
printf 'bytes %s %s bytes' "$MARKER" "$DELEGATE" > "$TMP/delegate-scrub/wasm/app_bg.wasm"
check "a production build whose delegate has v1-transition is refused" 1 --dir "$TMP/delegate-scrub"
check "a test publish takes a build whose delegate has v1-transition" 0 --absent --dir "$TMP/delegate"
check "a test publish refuses a build with the marker" 1 --absent --dir "$TMP/with"
check "a test publish takes a build without it" 0 --absent --dir "$TMP/without"
check "a test publish refuses a directory with no WASM" 1 --absent --dir "$TMP/none"

deps=$(task publish-email | tr -d '\n ' | sed -n 's/.*dependencies=\[\([^]]*\)\].*/\1/p')
case "$deps" in
    *'"sign-webapp","check-webapp-scrub"'*) pass "publish-email checks the build after building it" ;;
    *) fail "publish-email does not check the build after building it" ;;
esac
if task check-webapp-scrub | grep -q 'scripts/check-release-scrub.sh'; then
    pass "that task runs the check"
else
    fail "that task does not run the check"
fi
if task publish-production | grep -q '^FREENET_MAIL_SCRUB=1 cargo make publish-production-flow$'; then
    pass "publish-production sets the flag for the whole flow"
else
    fail "publish-production does not set the flag"
fi
if grep -q '^cargo make publish-production$' "$ROOT/scripts/release.sh"; then
    pass "release.sh publishes through publish-production"
else
    fail "release.sh does not publish through publish-production"
fi
if grep -q '^    cargo make test-e2e-legacy-migration$' "$ROOT/scripts/release.sh"; then
    pass "release.sh tests the move from v0.2.x before it publishes"
else
    fail "release.sh does not test the move from v0.2.x before it publishes"
fi
# A release embeds a delegate that refuses the v0.2.x way of sending.
if grep -q '^    cargo make test-e2e-inbox-v2$' "$ROOT/scripts/release.sh" \
    && ! grep -q '^ *cargo make test-e2e-real-node' "$ROOT/scripts/release.sh"; then
    pass "release.sh tests sending the way a release sends"
else
    fail "release.sh does not test sending the way a release sends"
fi
if task test-e2e-legacy-migration | grep -q 'FREENET_MAIL_SCRUB=1 FREENET_MAIL_SCRUB_ISO=1 .*cargo make publish-email-iso'; then
    pass "test-e2e-legacy-migration builds with the flag, for the harness's nodes"
else
    fail "test-e2e-legacy-migration does not build with the flag, for the harness's nodes"
fi
if task test-e2e-legacy-migration | grep -q '^bash "$ROOT/scripts/check-release-scrub.sh"$'; then
    pass "test-e2e-legacy-migration checks the build it published has the marker"
else
    fail "test-e2e-legacy-migration does not check the build it published"
fi
if task test-e2e-background-run | grep -q '^ *\*"e2e-probe test instrumentation"\*) ;;$'; then
    pass "test-e2e-background checks that its probe build is recognised"
else
    fail "test-e2e-background does not check that its probe build is recognised"
fi
if [ "$(grep -r -l 'FREENET_E2E_PROBE_ISO=1' "$ROOT/Makefile.toml" "$ROOT/.github" "$ROOT/scripts/release.sh" 2>/dev/null | wc -l)" -eq 1 ] \
    && task test-e2e-background | grep -q '^FREENET_E2E_PROBE_ISO=1 FREENET_UI_FEATURES=e2e-probe,v1-transition,built-delegate exec cargo make test-e2e-background-run$'; then
    pass "only the background proof's build allows the probe"
else
    fail "something besides the background proof's build allows the probe"
fi
# A build with a delegate of its own must be refused like the probe's, so its
# feature brings the probe and the probe's marker.
if grep -q '^built-delegate = \["e2e-probe"\]$' "$ROOT/ui/Cargo.toml"; then
    pass "a build with its own delegate is refused as a probe build"
else
    fail "a build with its own delegate is not refused as a probe build"
fi
if task test-e2e-background-run | grep -q '^if ! grep .* -- "$built_hash" '; then
    pass "test-e2e-background checks that the page embeds the delegate it built"
else
    fail "test-e2e-background does not check that the page embeds the delegate it built"
fi
# Real nodes, in the build that sends as a release does: the only place these
# run once a release's delegate is embedded.
if task test-e2e-inbox-v2-run | grep -q 'npx playwright test inbox-v2-live.spec.ts live-state.spec.ts ' \
    && grep -q '^        run: cargo make test-e2e-inbox-v2$' "$ROOT/.github/workflows/e2e-real-node.yml"; then
    pass "the real-node tests that need no v0.2.x sending run with a release's delegate too"
else
    fail "the real-node tests that need no v0.2.x sending do not run with a release's delegate"
fi
if task test-e2e-inbox-v2-run | grep -q '^ *\*"test Ghost Key master"\*) ;;$'; then
    pass "test-e2e-inbox-v2 checks that its test-master build is recognised"
else
    fail "test-e2e-inbox-v2 does not check that its test-master build is recognised"
fi
if [ "$(grep -r -l 'FREENET_TEST_GHOST_ISO=1' "$ROOT/Makefile.toml" "$ROOT/.github" "$ROOT/scripts/release.sh" 2>/dev/null | wc -l)" -eq 1 ] \
    && [ "$(grep -c 'FREENET_TEST_GHOST_ISO=1' "$MAKEFILE")" -eq 1 ] \
    && task test-e2e-inbox-v2 | grep -q '^FREENET_TEST_GHOST_ISO=1 FREENET_UI_FEATURES=test-ghost-master exec cargo make test-e2e-inbox-v2-run$'; then
    pass "only the inbox v2 proof's build allows the test Ghost Key master"
else
    fail "something besides the inbox v2 proof's build allows the test Ghost Key master"
fi
if task publish-email-test | grep -q -- '-u FREENET_TEST_GHOST_ISO '; then
    pass "publish-email-test ignores the test-master opt-in"
else
    fail "publish-email-test honours the test-master opt-in, which is for the harness's nodes"
fi
real_node="$(task test-e2e-real-node-run)"
if printf '%s\n' "$real_node" | grep -q 'check-release-scrub.sh' \
    && printf '%s\n' "$real_node" | grep -q '^ *\*"has scrub off"\*) ;;$'; then
    pass "test-e2e-real-node checks that the default build is refused"
else
    fail "test-e2e-real-node does not check that the default build is refused"
fi
if printf '%s\n' "$real_node" | grep -q '^ *\*"the v0.2.x way"\*) ;;$' \
    && task test-e2e-real-node | grep -q '^FREENET_UI_FEATURES=v1-transition exec cargo make test-e2e-real-node-run$'; then
    pass "test-e2e-real-node checks that a build that sends the v0.2.x way is recognised"
else
    fail "test-e2e-real-node does not check that a build that sends the v0.2.x way is recognised"
fi
if task sign-webapp-test | grep -q 'check-release-scrub.sh" --absent' \
    && task publish-email-test | grep -q 'check-release-scrub.sh" --absent'; then
    pass "a test publish refuses a build with scrub in it"
else
    fail "a test publish does not refuse a build with scrub in it"
fi
if task publish-email-test | grep -q 'env -u FREENET_E2E_PROBE_ISO '; then
    pass "publish-email-test ignores the probe opt-in"
else
    fail "publish-email-test honours the probe opt-in, which is for the harness's nodes"
fi
# Only the legacy real-node task may bring the flag to the test build, and the
# variable that allows it must not be set anywhere else, in any syntax.
if [ "$(grep -r -l 'FREENET_MAIL_SCRUB_ISO' "$ROOT/Makefile.toml" "$ROOT/.cargo" "$ROOT/ui/.cargo" "$ROOT/.github" 2>/dev/null | wc -l)" -eq 1 ] \
    && ! grep -q -E '^\s*FREENET_MAIL_SCRUB(_ISO)?\s*=\s*"' "$ROOT/Makefile.toml"; then
    pass "the flag is set nowhere else in the Makefile or the cargo config"
else
    fail "the flag is set elsewhere in the Makefile or the cargo config"
fi
if [ "$(grep -c 'FREENET_MAIL_SCRUB=1 ' "$MAKEFILE")" -eq 2 ]; then
    pass "nothing else in the Makefile sets the flag"
else
    fail "something else in the Makefile sets the flag"
fi

[ "$failures" -eq 0 ]
