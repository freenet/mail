#!/usr/bin/env bash
# Check that the frozen mail delegate is exactly what the source builds, and
# that its committed code hash is that build's hash.
#
# A delegate's key is derived from its WASM, so the frozen bytes ARE the key
# users' data lives under. While this passes, the source in the tree is the
# source of the delegate users run. A change that makes it fail is a new
# generation, which needs a migration: see "Adding a generation" in
# published-contract/README.md.
#
# Usage: scripts/check-delegate-frozen.sh
# Exit status: 0 = matches, 1 = it does not.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"
WASM=published-contract/wasm/v2/mail_delegate
HASH_FILE=published-contract/wasm/v2/mail_delegate_code_hash
mkdir -p target
OUT="$(mktemp -d "$ROOT/target/delegate-frozen.XXXXXX")"
trap 'rm -r -- "$OUT"' EXIT

scripts/build-wasm.sh delegates/mail-delegate delegate freenet-main-delegate \
    "$OUT/mail_delegate" > "$OUT/build.log"
built_hash="$(sed -n 's/^code hash: *//p' "$OUT/build.log" | tr -d '[:space:]')"

failed=0
if ! cmp -s "$OUT/mail_delegate" "$WASM"; then
    # Keep the rebuild: CI uploads it, to compare or to commit as a new
    # generation from a machine whose build differs.
    mkdir -p target/delegate-rebuilt
    cp "$OUT/mail_delegate" target/delegate-rebuilt/mail_delegate
    echo "$built_hash" > target/delegate-rebuilt/mail_delegate_code_hash
    echo "FAIL: $WASM is not what delegates/mail-delegate builds." >&2
    echo "      rebuilt sha256: $(sha256sum "$OUT/mail_delegate" | cut -d' ' -f1)" >&2
    echo "      Do not rebuild the frozen file. Undo the source change, or make a" >&2
    echo "      new generation (see published-contract/README.md)." >&2
    failed=1
fi
if [ "$(tr -d '[:space:]' < "$HASH_FILE")" != "$built_hash" ]; then
    echo "FAIL: $HASH_FILE does not hold the built code hash ($built_hash)." >&2
    failed=1
fi
[ "$failed" -eq 0 ] || exit 1
echo "ok: the frozen mail delegate is the source's build (code hash $built_hash)"
