#!/usr/bin/env bash
# Show that the mail delegate's guards fail when what they guard is broken.
#
# A check only ever watched passing is not known to work. This first runs
# every guard on an unmodified staged copy of the checkout and requires it
# to PASS. Then, for each guard, it applies the regression the guard exists
# to catch to the staged copy (never to the checkout itself) and requires
# the guard's own failure: the NAMED test(s) failing (`test ...<name> ...
# FAILED`; other tests failing alongside does not count), or the guard
# script's FAIL message. A build or toolchain error is not that failure,
# and neither is a mutation whose target text is not found.
#
# Usage: scripts/check-guards-fail.sh            (all guards)
#        scripts/check-guards-fail.sh --no-wasm  (skip the WASM rebuilds)
#        scripts/check-guards-fail.sh --shard I/N  (guards whose index mod N is I)
#        scripts/check-guards-fail.sh --list     (print the guard names, run none)
#        scripts/check-guards-fail.sh --list-files  (name, TAB, the file its mutation edits)
#        scripts/check-guards-fail.sh --list-cmds   (the command each guard runs)
#        scripts/check-guards-fail.sh --only FILE   (only the guards named in FILE, one per
#                                                    line; --shard then splits that selection,
#                                                    and a baseline no selected guard runs is skipped)
#        scripts/check-guards-fail.sh --anchors  (check every mutation applies exactly
#                                                 once; build and run nothing)
# Every shard runs the baselines. A shard with no guard fails.
# Exit status: 0 = every guard failed as it should, 1 = one did not.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
WASM=1
SHARD_I="" SHARD_N="" LIST=0 LISTWHAT=names ANCHORS=0 ONLY=""
declare -A SELECTED
while [ $# -gt 0 ]; do
    case "$1" in
        --no-wasm) WASM=0 ;;
        --list) LIST=1 ;;
        --list-files) LIST=1 LISTWHAT=files ;;
        --list-cmds) LIST=1 LISTWHAT=cmds ;;
        --only)
            shift
            ONLY="${1:?usage: --only FILE}"
            [ -f "$ONLY" ] || { echo "no such selection file: $ONLY" >&2; exit 2; }
            while IFS= read -r line; do [ -n "$line" ] && SELECTED["$line"]=1; done < "$ONLY"
            ;;
        --anchors) ANCHORS=1 ;;
        --shard)
            shift
            [[ "${1:-}" =~ ^([0-9]+)/([0-9]+)$ ]] || { echo "usage: --shard I/N" >&2; exit 2; }
            SHARD_I="${BASH_REMATCH[1]}" SHARD_N="${BASH_REMATCH[2]}"
            if [ "$SHARD_N" -lt 1 ] || [ "$SHARD_I" -ge "$SHARD_N" ]; then
                echo "--shard I/N needs 0 <= I < N" >&2; exit 2
            fi
            ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
GUARD_INDEX=0 GUARDS_RUN=0
# True when the guard named $1 is not this run's: not selected by --only, or
# in another shard. Advances the index, so it is called exactly once per
# guard, before any other filter. Under --only the index counts the selected
# guards alone, so a selection spreads over the shards evenly.
other_shard() {
    [ -z "$ONLY" ] || [ -n "${SELECTED[$1]:-}" ] || return 0
    local i=$GUARD_INDEX
    GUARD_INDEX=$((GUARD_INDEX + 1))
    [ -n "$SHARD_N" ] && [ $((i % SHARD_N)) -ne "$SHARD_I" ]
}
mkdir -p "$ROOT/target"
STAGE="$(mktemp -d "$ROOT/target/guards.XXXXXX")"
trap 'rm -r -- "$STAGE"' EXIT
# Shared across mutations so dependencies compile once.
export CARGO_TARGET_DIR="$ROOT/target/guards-cargo"

if [ "$LIST" -eq 0 ]; then
(cd "$ROOT" && git ls-files -z --cached --others --exclude-standard \
    | tar --null --ignore-failed-read -T - -cf -) | tar -xf - -C "$STAGE"
# The copy keeps the checkout's mtimes, which can be older than artifacts in
# the shared target dir built from a MUTATED copy by an earlier run; cargo
# would then think those fresh. Make every staged file newer.
find "$STAGE" -type f -exec touch {} +
fi
D="$STAGE/delegates/mail-delegate/src"

# The seeded fault-injection run is slow, so the per-guard delegate runs skip
# it and the guards it backs run it alone.
FAULT_RUN=invariants_hold_over_a_host_that_misses_reads_and_refuses_writes
BLIND_RUN=invariants_hold_while_a_key_stays_unreadable
# The inbox v2 sweep that moves time (clock, renewals, a bump) takes about 40 s
# in a debug build, so it too runs alone, for the guards it backs.
TIME_RUN=the_clock_renewals_and_a_bump_over_a_faulty_host_lose_and_double_nothing
# The delegate's tests link the inbox v2 contract as a dev-dependency, over the
# delegate's lockfile. Built in the target dir the contract's own runs use, the
# two builds of the contract crate collide and the tests stop compiling, so the
# delegate gets a target dir of its own.
DELEGATE_TARGET="$ROOT/target/guards-cargo-delegate"
# Runs the tests in NAMED, which `guard` sets to the ones that must fail, or
# all of them when it is empty, as in the baseline. The full suite takes far
# longer than the rebuild, and a guard looks at no result but the named ones.
NAMED=()
delegate_tests() {
    CARGO_TARGET_DIR="$DELEGATE_TARGET" \
    cargo test --manifest-path "$STAGE/delegates/mail-delegate/Cargo.toml" --features v1-transition \
        -- --skip "$FAULT_RUN" --skip "$BLIND_RUN" --skip "$TIME_RUN" "${NAMED[@]}"
}
fault_tests() {
    CARGO_TARGET_DIR="$DELEGATE_TARGET" \
    cargo test --manifest-path "$STAGE/delegates/mail-delegate/Cargo.toml" --features v1-transition \
        -- --exact "tests::faults::$FAULT_RUN"
}
# A sweep that asks for unreadable keys fails if none was ever read as missing.
# Run with a blind rate, a few seeds, as the long sweeps are.
blind_assert_tests() {
    DRAIN_SEEDS=30 DRAIN_RATE=60 DRAIN_BLIND=200 \
    CARGO_TARGET_DIR="$DELEGATE_TARGET" \
    cargo test --manifest-path "$STAGE/delegates/mail-delegate/Cargo.toml" --features v1-transition \
        -- --exact tests::inbox_v2::a_drain_over_a_faulty_host_never_tombstones_what_it_did_not_store
}
blind_tests() {
    CARGO_TARGET_DIR="$DELEGATE_TARGET" \
    cargo test --manifest-path "$STAGE/delegates/mail-delegate/Cargo.toml" --features v1-transition \
        -- --exact "tests::faults::$BLIND_RUN"
}
time_tests() {
    CARGO_TARGET_DIR="$DELEGATE_TARGET" \
    cargo test --manifest-path "$STAGE/delegates/mail-delegate/Cargo.toml" --features v1-transition \
        -- --exact "tests::inbox_jobs::$TIME_RUN"
}
protocol_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-mail-protocol
}
ui_migration_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib migration
}
ui_notfound_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib notfound_routing
}
ui_initial_state_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib \
        --no-default-features --features example-data,no-sync a_new_inbox_state
}
ui_net_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib v2::net
}
ui_v2_flow_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib \
        --no-default-features --features example-data,no-sync v2::flows
}
ui_v2_sender_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib v2_sender_tests
}
ui_ghostkeys_node_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib ghostkeys::node
}
ui_v2_unit_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib \
        --no-default-features --features example-data,no-sync v2::
}
ui_local_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib \
        --no-default-features --features example-data,no-sync identity_store
}
ui_jobs_tests() {
    cargo test --manifest-path "$STAGE/Cargo.toml" -p freenet-email-ui --lib \
        --no-default-features --features example-data,no-sync \
        -- kept_import_is_unread unread_flags_mark an_import_between the_loop_starts the_probe_marker
}
frozen_delegate_check() { "$STAGE/scripts/check-delegate-frozen.sh"; }
frozen_inbox_check() { "$STAGE/scripts/check-inbox-frozen.sh"; }
inbox_rule_tests() {
    cargo test --manifest-path "$STAGE/contracts/inbox-v2/Cargo.toml" --test canonical --test rules
}
inbox_tamper_tests() {
    cargo test --manifest-path "$STAGE/contracts/inbox-v2/Cargo.toml" --test tamper
}
inbox_plausible_tests() {
    cargo test --manifest-path "$STAGE/contracts/inbox-v2/Cargo.toml" \
        --features plausible-mutants --test plausible_mutants
}
inbox_vectors_check() { "$STAGE/scripts/check-inbox-vectors.sh"; }
inbox_disclosure_tests() {
    cargo test --manifest-path "$STAGE/contracts/inbox-v2/Cargo.toml" --test metadata_disclosure
}
coverage_check_tests() { "$STAGE/scripts/check-branch-coverage_test.sh"; }
triage_check_tests() { "$STAGE/scripts/check-mutants-triage_test.sh"; }
verify_merge_check_tests() { "$STAGE/scripts/check-fdev-verify-merge_test.sh"; }
freeze_tests() { "$STAGE/scripts/release-freeze_test.sh"; }
scrub_release_tests() { "$STAGE/scripts/check-release-scrub_test.sh"; }

failures=0

# ── Baseline: every guard passes on the unmodified copy ─────────────────────
baseline() { # name command...
    local name="$1"
    shift
    if [ -n "$ONLY" ] && [[ "$NEED" != *" $1 "* ]]; then
        echo "skip - baseline: $name (no selected guard in this run uses it)"
        return
    fi
    if "$@" > "$STAGE/out" 2>&1; then
        echo "ok - baseline: $name passes"
    else
        echo "not ok - baseline: $name fails before any mutation"
        tail -30 "$STAGE/out"
        failures=$((failures + 1))
    fi
}
# Under --only, the commands this run's guards use: a baseline for any other
# command shows nothing about them, and costs a full test run.
NEED=""
if [ -n "$ONLY" ] && [ "$LIST" -eq 0 ]; then
    NEED=" $("$0" --list-cmds --only "$ONLY" ${SHARD_N:+--shard "$SHARD_I/$SHARD_N"} $([ "$WASM" -eq 0 ] && echo --no-wasm) | sort -u | tr '\n' ' ') "
fi
if [ "$LIST" -eq 0 ] && [ "$ANCHORS" -eq 0 ]; then
baseline "delegate tests" delegate_tests
baseline "delegate fault-injection runs" fault_tests
baseline "delegate unreadable-key runs" blind_tests
baseline "delegate time-driven fault run" time_tests
baseline "protocol tests" protocol_tests
baseline "migration tests" ui_migration_tests
baseline "local-delegate identity tests" ui_local_tests
baseline "inbox v2 UI network tests" ui_net_tests
baseline "inbox v2 UI flows" ui_v2_flow_tests
baseline "inbox v2 UI tests" ui_v2_unit_tests
baseline "Ghost Key vault requests" ui_ghostkeys_node_tests
baseline "v2 senders in the list" ui_v2_sender_tests
baseline "UI background jobs tests" ui_jobs_tests
baseline "release freeze tests" freeze_tests
baseline "release scrub tests" scrub_release_tests
baseline "inbox v2 rule tests" inbox_rule_tests
baseline "inbox v2 plausible mutants" inbox_plausible_tests
baseline "inbox v2 disclosure gate" inbox_disclosure_tests
baseline "inbox v2 byte vectors" inbox_vectors_check
baseline "branch coverage check" coverage_check_tests
baseline "mutants triage check" triage_check_tests
baseline "verify-merge check" verify_merge_check_tests
[ "$WASM" -eq 1 ] && baseline "frozen delegate check" frozen_delegate_check
[ "$WASM" -eq 1 ] && baseline "frozen inbox check" frozen_inbox_check
if [ "$failures" -ne 0 ]; then
    echo "the guards fail without any regression applied; nothing below would mean anything"
    exit 1
fi
fi

replace() { # file old new: exact, single occurrence
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1:]
s = open(path).read()
if s.count(old) != 1:
    sys.exit(f"MUTATION NOT APPLIED: {old!r} found {s.count(old)} times in {path}")
open(path, "w").write(s.replace(old, new))
PY
}

# Whether the output shows the expected failure. `expected` is either
# `tests:<name>[,<name>...]` (each named test must be reported FAILED) or a
# fixed string the guard prints.
shows() {
    local expected="$1" out="$2" name
    case "$expected" in
        tests:*)
            local IFS=,
            for name in ${expected#tests:}; do
                grep -q -E "^test ([a-z0-9_]+::)*${name} \.\.\. FAILED$" "$out" || return 1
            done
            ;;
        *) grep -q -F -- "$expected" "$out" ;;
    esac
}

list_item() { # name file command
    case "$LISTWHAT" in
        names) echo "$1" ;;
        files) printf '%s\t%s\n' "$1" "${2#"$STAGE"/}" ;;
        cmds) echo "$3" ;;
    esac
}

guard() { # name file old new expected command...
    local name="$1" file="$2" old="$3" new="$4" expected="$5"
    shift 5
    if [ "$LIST" -eq 1 ]; then
        other_shard "$name" || list_item "$name" "$file" "$1"
        return
    fi
    if other_shard "$name"; then
        return
    fi
    if [ -n "${GUARD_ONLY:-}" ] && ! [[ "$name" =~ $GUARD_ONLY ]]; then
        return
    fi
    GUARDS_RUN=$((GUARDS_RUN + 1))
    if [ "$ANCHORS" -eq 1 ]; then
        # A mutation that no longer applies is a guard that silently stopped
        # guarding: find them all here, without building anything.
        if python3 -c 'import sys; s = open(sys.argv[1]).read(); sys.exit(0 if s.count(sys.argv[2]) == 1 else 1)' "$file" "$old"; then
            echo "ok - $name: anchor applies once"
        else
            echo "not ok - $name: mutation not applied"
            failures=$((failures + 1))
        fi
        return
    fi
    cp "$file" "$file.orig"
    if ! replace "$file" "$old" "$new"; then
        echo "not ok - $name: mutation not applied"
        failures=$((failures + 1))
        mv "$file.orig" "$file"
        return
    fi
    # A name that matches no test runs nothing and passes, which is reported
    # as the guard passing: a renamed test cannot go unnoticed.
    NAMED=()
    case "$expected" in tests:*) IFS=, read -r -a NAMED <<< "${expected#tests:}" ;; esac
    if "$@" > "$STAGE/out" 2>&1; then
        echo "not ok - $name: the guard PASSED with the regression applied"
        failures=$((failures + 1))
    elif shows "$expected" "$STAGE/out"; then
        echo "ok - $name"
    else
        echo "not ok - $name: failed, but not as $expected (build error or another test?)"
        grep -E "FAILED|^error" "$STAGE/out" | head -10
        failures=$((failures + 1))
    fi
    mv "$file.orig" "$file"
    # cp gave the copy an mtime older than the mutated build; make the restored
    # file newer, or cargo would keep using the mutated build.
    touch "$file"
}

dt() { guard "$1" "$2" "$3" "$4" "tests:$5" delegate_tests; }
tt() { guard "$1" "$2" "$3" "$4" "tests:$TIME_RUN" time_tests; }

dt "origin gate refuses delegate callers" "$D/handlers.rs" \
    'Some(MessageOrigin::Delegate(_)) => Err(DelegateError::Other(' \
    'Some(MessageOrigin::Delegate(_)) => Ok(Origin([1; 32])), Some(MessageOrigin::Delegate(_)) => Err(DelegateError::Other(' \
    origin_gate_truth_table,delegate_and_unattested_callers_change_nothing
dt "creation returns the new identity's own recovery key" "$D/handlers.rs" \
    'let recovery_key = recovery_key::encode(&dsa, &kem);' \
    'let recovery_key = recovery_key::encode(&dsa, &KemSeed([0; 64]));' \
    the_recovery_key_comes_back_on_creation_only
dt "compare-and-swap refuses a stale writer" "$D/handlers.rs" \
    'Some(g) => g == current_gen,' 'Some(_) => true,' cas_refuses_a_stale_writer_and_accepts_the_current_one
dt "inbox v2: a message is tombstoned only once stored" "$D/inbox_v2.rs" \
    '                    out.unstored.insert(*id);
                    continue;
                }
            }' '                    out.unstored.insert(*id);
                }
            }' \
    a_refused_store_tombstones_nothing,a_drain_over_a_faulty_host_never_tombstones_what_it_did_not_store,a_job_drain_over_a_faulty_host_never_tombstones_what_it_did_not_store
dt "inbox v2: an owner version is recorded before it leaves" "$D/inbox_v2.rs" \
    'save(s, item(ItemKind::InboxV2, addr, &[]), &rec, rec_gen)?;' \
    'let _ = (&rec, rec_gen);' \
    a_lost_update_never_reuses_a_version
dt "inbox v2: another node's higher owner version is noted" "$D/inbox_v2.rs" \
    'owner.version > rec.max_version
        ||' 'false
        ||' \
    a_higher_owner_version_from_another_node_is_kept_through_a_background_drain
dt "inbox v2: another node's record at this node's version is noted" "$D/inbox_v2.rs" \
    '.is_some_and(|mine| mine != owner_digest(owner)))' '.is_some_and(|_| false))' \
    the_same_owner_version_with_other_bytes_is_another_nodes,a_takeover_sees_the_same_version_signed_by_the_first_node
dt "inbox v2: each signed owner record is remembered" "$D/inbox_v2.rs" \
    '        rec.signed_owner = Some(owner_digest(o));' '' \
    a_higher_owner_version_from_another_node_is_kept_through_a_background_drain
dt "inbox v2: a takeover remembers the record it signed" "$D/inbox_v2.rs" \
    '    rec.signed_owner = Some(owner_digest(&owner));' '' \
    a_takeover_sees_the_same_version_signed_by_the_first_node
dt "inbox v2: a republished owner version is recorded before it leaves" "$D/inbox_v2.rs" \
    '    save(s, rec_item, &rec, rec_gen)?;' '    let _ = (&rec_item, &rec, rec_gen);' \
    an_inbox_whose_first_state_was_lost_is_signed_again_from_the_record
dt "inbox v2: a republished owner record is remembered" "$D/inbox_v2.rs" \
    '    rec.signed_owner = Some(owner_digest(&signed));' '' \
    an_inbox_whose_first_state_was_lost_is_signed_again_from_the_record
dt "inbox v2: republishing signs a new version" "$D/inbox_v2.rs" \
    'let version = next_version(rec.max_version)?;
    let owner_time' 'let version = rec.max_version;
    let owner_time' \
    an_inbox_whose_first_state_was_lost_is_signed_again_from_the_record
dt "inbox v2: republishing keeps the tombstones" "$D/inbox_v2.rs" \
    '.retain(|_, t| t.saturating_add(w::WINDOW_BACK) >= owner_time);' '.retain(|_, _| false);' \
    an_inbox_signed_again_keeps_its_tombstones
dt "inbox v2: republishing keeps the revocations" "$D/inbox_v2.rs" \
    'if e.revoked && revocation_live(' 'if false && revocation_live(' \
    an_inbox_signed_again_keeps_its_revocations
dt "inbox v2: republishing fails on an unreadable ledger entry" "$D/inbox_v2.rs" \
    'if crate::handlers::listed_but_unreadable(s, &at)? {' 'if false {' \
    a_republish_over_an_unreadable_revoked_ledger_entry_fails_closed
dt "inbox v2: a takeover leaves the time where it was" "$D/inbox_v2.rs" \
    'rec.max_owner_time = state.time.owner_time;' \
    'rec.max_owner_time = guarded_time(state.time.owner_time, now);' \
    a_takeover_keeps_what_waited_longer_than_the_window
dt "inbox v2: a takeover records the tombstones it took over" "$D/inbox_v2.rs" \
    '            rec.tombstones = state.owner.tombstones.clone();' '' \
    a_takeover_signed_again_keeps_the_tombstones_it_took_over
dt "inbox v2: a takeover records the revocations it took over" "$D/inbox_v2.rs" \
    '                .values()
                .map(|r| InheritedRevoked {' '                .values()
                .filter(|_| false)
                .map(|r| InheritedRevoked {' \
    a_takeover_signed_again_keeps_the_revocations_it_took_over
dt "inbox v2: a takeover's live revocations bump on republish" "$D/inbox_v2.rs" \
    '    if inherited_live {' '    if false && inherited_live {' \
    a_takeover_signed_again_keeps_the_revocations_it_took_over
dt "inbox v2: the note keeps the highest version seen" "$D/inbox_v2.rs" \
    'let version = rec.foreign_seen.map_or(0, |f| f.version).max(owner.version);' \
    'let version = owner.version;' \
    a_note_of_another_node_keeps_its_first_sighting_and_highest_version
dt "inbox v2: the note keeps when it was first seen" "$D/inbox_v2.rs" \
    'let at = rec.foreign_seen.map_or(now, |f| f.at);' 'let at = now;' \
    a_note_of_another_node_keeps_its_first_sighting_and_highest_version
dt "inbox v2: a record with no digest is not flagged at its own version" "$D/inbox_v2.rs" \
    '.is_some_and(|mine| mine != owner_digest(owner)))' '.is_none_or(|mine| mine != owner_digest(owner)))' \
    a_record_with_no_digest_is_not_flagged_at_its_own_version
dt "inbox v2: another node's record stays noted" "$D/inbox_v2.rs" \
    '    if !signed_elsewhere(rec, owner) {
        return;' '    if !signed_elsewhere(rec, owner) {
        rec.foreign_seen = None;
        return;' \
    a_higher_owner_version_from_another_node_is_kept_through_a_background_drain
dt "inbox v2: owner_time moves under the guard" "$D/inbox_v2.rs" \
    '.saturating_add(TIME_STEP_MAX)' '.saturating_add(TIME_STEP_MAX * 100)' \
    owner_time_moves_under_the_guard
dt "inbox v2: pass expiries are whole days" "$D/inbox_v2.rs" \
    'e.expiry = ceil_day(now + lifetime);' 'e.expiry = now + lifetime;' \
    pass_timing_is_coarse_and_spread,a_full_round_runs_through_the_contract
dt "inbox v2: the sender's binding names the message" "$D/sealing.rs" \
    '    if !crypto::verify_v2(' '    if false && !crypto::verify_v2(' \
    a_restamped_copy_does_not_open
dt "a failed retry of a create keeps the earlier entry" "$D/handlers.rs" \
    'if listed_before {' 'if false && listed_before {' \
    a_failed_retry_of_a_create_keeps_the_earlier_entry
dt "inbox v2: a pass that cannot be kept does not hold mail back" "$D/inbox_v2.rs" \
    'Err(f) if f.code == FailureCode::BadInput => {}' 'Err(f) if false => drop(f),' \
    a_bad_reply_pass_does_not_hold_mail_in_the_inbox
dt "inbox v2: the sender's binding is signed under its context" "$D/sealing.rs" \
    '        w::SEALED_SIG_CONTEXT,
        &binding,' '        &[],
        &binding,' a_v1_signature_over_an_inner_binding_does_not_open
dt "inbox v2: an owner record is read under its context" "$D/inbox_v2.rs" \
    '            w::OWNER_SIG_CONTEXT,
            &w::owner_bytes(&to.0, o),' '            &[],
            &w::owner_bytes(&to.0, o),' an_owner_record_without_the_v2_context_is_refused
dt "inbox v2: the v1 removal signer refuses v2 layouts" "$D/handlers.rs" \
    'if payload.starts_with(V2_DOMAIN) {' 'if false {' the_v1_removal_signer_refuses_v2_layouts
dt "inbox v2: a Ghost Key is kept only with a checked proof" "$D/inbox_v2.rs" \
    'let ghost_vk = body.ghost_vk.filter(|_| ghost_proven);' 'let ghost_vk = body.ghost_vk;' \
    an_unproven_ghost_key_is_not_kept
dt "inbox v2: a page's Ghost Key proof counts only as the node holds it" "$D/inbox_v2.rs" \
    'owner_update(s, &me, &state, change, now, &mut rng, DRAIN_BATCH, false)' \
    'owner_update(s, &me, &state, change, now, &mut rng, DRAIN_BATCH, true)' \
    a_page_state_admission_is_checked_before_it_counts
dt "inbox v2: a page's invite use is checked before it counts" "$D/inbox_v2.rs" \
    '            && issued_here(me, id, m, cert, msg_sig)
        {
            let (n, _)' '        {
            let _ = msg_sig;
            let (n, _)' \
    a_page_state_admission_is_checked_before_it_counts
dt "inbox v2: an invite's use is published without a tombstone" "$D/inbox_v2.rs" \
    'let needs_owner = !used.is_empty()
        || tombstones != o.tombstones' 'let needs_owner = tombstones != o.tombstones' \
    an_invites_use_is_published_when_the_time_passes_its_message
dt "inbox v2: an invite's use counts only what left the inbox" "$D/inbox_v2.rs" \
    'let goes = tombstones.contains_key(id) || !in_window(m, time);' 'let goes = true || time == 0 || tombstones.is_empty();' \
    an_invites_use_with_the_tombstones_full_counts_what_left
dt "inbox v2: a message at the edge of the window is not counted as gone" "$D/inbox_v2.rs" \
    'm.sent_time.saturating_add(w::WINDOW_BACK) >= t;' 'm.sent_time.saturating_add(w::WINDOW_BACK) > t;' \
    an_invites_use_with_the_tombstones_full_counts_what_left
dt "inbox v2: a message a page's copy has a tombstone for is not counted again" "$D/inbox_v2.rs" \
    '!state.owner.tombstones.contains_key(id) && in_window(' 'in_window(' \
    a_page_cannot_count_one_message_as_many_uses
dt "inbox v2: a message past the time of a page's copy is not counted again" "$D/inbox_v2.rs" \
    'contains_key(id) && in_window(m, state.time.owner_time)' 'contains_key(id)' \
    a_page_cannot_count_one_message_as_many_uses
dt "inbox v2: a count goes on from what the inbox shows" "$D/inbox_v2.rs" \
    '(id, shown.saturating_add(n), expiry)' '(id, shown.max(n), expiry)' \
    an_invites_use_is_counted_for_mail_that_does_not_open
dt "inbox v2: a page cannot make up a count" "$D/inbox_v2.rs" \
    '.filter(|u| genuine_usage(me, &id, u, state.owner.version))' '' \
    a_page_cannot_make_up_a_count
dt "inbox v2: a tombstone is kept until the network has the time past it" "$D/inbox_v2.rs" \
    '    let owner = version.map(|v| sign_owner(me, &rec, v, tombstones));' '    rec.tombstones = tombstones.clone();
    let owner = version.map(|v| sign_owner(me, &rec, v, tombstones));' \
    a_tombstone_is_kept_until_the_network_has_the_time_past_it
dt "inbox v2: a page's copy never makes the record forget a tombstone" "$D/inbox_v2.rs" \
    'rec.tombstones.extend(newest.map(|(t, id)| (id, t)));' 'let _ = newest;' \
    a_pages_copy_never_makes_the_record_forget_a_tombstone
dt "inbox v2: a use signed after the state's owner record is not counted from" "$D/inbox_v2.rs" \
    '&& u.owner_version <= owner_version' '&& (u.owner_version <= owner_version || true)' \
    a_page_cannot_make_up_a_count
dt "inbox v2: a record with every list full still saves" "$D/store.rs" \
    'ItemKind::InboxV2 => MAX_RESPONSE_BYTES - RESPONSE_HEADROOM,' 'ItemKind::InboxV2 => MAX_ITEM_BYTES,' \
    a_record_with_every_list_full_still_saves
dt "inbox v2: a full list is pruned by the inbox's time, not the clock" "$D/inbox_v2.rs" \
    'let gone = prune_ledger(s, me, rec, owner_time, None, full)?;' \
    'let gone = prune_ledger(s, me, rec, owner_time.max(clock(s)?), None, full)?;' \
    a_full_invite_list_keeps_what_the_inbox_still_needs,a_full_ledger_makes_room_from_lapsed_passes
dt "inbox v2: a full list's names go before their entries" "$D/inbox_v2.rs" \
    'save(s, item(ItemKind::InboxV2, &me.addr, &[]), rec, *rec_gen)?;' \
    'delete_pruned(s, me, gone.clone()); save(s, item(ItemKind::InboxV2, &me.addr, &[]), rec, *rec_gen)?;' \
    a_prune_that_was_cut_off_holds_no_place_under_the_caps
dt "inbox v2: a prune that makes no room is still recorded" "$D/inbox_v2.rs" \
    'save(s, item(ItemKind::InboxV2, &me.addr, &[]), rec, *rec_gen)?;' 'let _ = &rec;' \
    a_full_ledger_makes_room_from_lapsed_passes
dt "inbox v2: a look at the whole ledger adds nothing to the record" "$D/inbox_v2.rs" \
    'if limit.is_some() {' 'if true {' \
    a_full_ledger_makes_room_from_lapsed_passes
dt "inbox v2: a prune finishes a delete that left its place in the index" "$D/inbox_v2.rs" \
    'gone.push((*pass_id, 0));' '' \
    a_full_ledger_finishes_the_deletes_a_prune_could_not
dt "inbox v2: a time is recorded before the entries it gives up go" "$D/inbox_v2.rs" \
    'save(s, item(ItemKind::InboxV2, addr, &[]), &rec, rec_gen)?;' \
    'delete_pruned(s, me, gone.clone()); save(s, item(ItemKind::InboxV2, addr, &[]), &rec, rec_gen)?;' \
    a_time_that_is_not_saved_prunes_nothing
dt "inbox v2: a stranger's tombstone that gave way leaves the record" "$D/inbox_v2.rs" \
    '.filter(|(id, t)| !in_window(t) && !dropped.contains(id))' '.filter(|(_, t)| !in_window(t))' \
    a_strangers_tombstone_that_gave_way_leaves_the_record
dt "inbox v2: contact passes stop at their cap" "$D/inbox_v2.rs" \
    'if !rec.issued.contains_key(&contact) && rec.issued.len() >= MAX_CONTACT_PASSES {' 'if false {' \
    contact_passes_stop_at_their_cap_until_a_dead_one_gives_way
dt "inbox v2: a republish keeps the tombstones its time makes needless" "$D/inbox_v2.rs" \
    'sign_owner(&me, &rec, version, tombstones);' '{
        rec.tombstones = tombstones.clone();
        sign_owner(&me, &rec, version, tombstones)
    };' \
    a_tombstone_is_kept_until_the_network_has_the_time_past_it
dt "inbox v2: an update from a page carries what its copy shows" "$D/inbox_v2.rs" \
    'if !from_node && delta != InboxDelta::default() {' 'if false {' \
    an_update_from_a_page_carries_what_its_copy_shows
dt "inbox v2: an update carries no more uses than the contract takes" "$D/inbox_v2.rs" \
    'while delta.usage.len() > w::MAX_USAGE {' 'while false {' \
    an_update_carries_no_more_uses_than_the_contract_takes
dt "inbox v2: the record keeps an invite's count" "$D/inbox_v2.rs" \
    '*kept = (*kept).max(*n);' 'let _ = (kept, n);' \
    an_inbox_signed_again_keeps_its_invites_uses
dt "inbox v2: republishing keeps the invites' uses" "$D/inbox_v2.rs" \
    '            if count > 0 {' '            if false && count > 0 {' \
    an_inbox_signed_again_keeps_its_invites_uses
dt "inbox v2: republishing counts no dead invite" "$D/inbox_v2.rs" \
    '} else if !e.revoked && revocation_live(' '} else if !e.revoked || revocation_live(' \
    an_inbox_signed_again_carries_only_live_uses
dt "inbox v2: a page cannot count one message as many uses" "$D/inbox_v2.rs" \
    '    if own_id != **id {' '    if false && own_id != **id {' \
    a_page_cannot_count_one_message_as_many_uses
dt "inbox v2: an unreadable ledger entry never holds the time back" "$D/inbox_v2.rs" \
    '            _ => continue,' '            Ok(None) => continue, Err(e) => return Err(e),' \
    an_unreadable_ledger_entry_holds_up_neither_uses_nor_the_time
dt "inbox v2: another pass id is held beside the first" "$D/inbox_v2.rs" \
    '            held.push(pass.clone());' '            held = vec![pass.clone()];' \
    a_reissued_pass_is_used_after_a_revoke_in_either_order
dt "inbox v2: strangers' passes share the stranger budget" "$D/inbox_v2.rs" \
    'rec.stranger_held.insert(recipient, rec.stranger_seq);' 'let _ = recipient;' \
    strangers_never_crowd_out_a_new_correspondents_pass
dt "inbox v2: held passes full is reported" "$D/inbox_v2.rs" \
    '                    return Ok(false);' '                    return Ok(true);' \
    a_full_set_of_held_passes_is_reported
dt "inbox v2: a held certificate is checked" "$D/inbox_v2.rs" \
    '.and_then(|m| held_issuer(s, m, &pass.cert.recipient))' '.and_then(|_| None::<VerifyingKey>)' \
    held_certificates_are_checked_and_never_shadow_a_genuine_pass
dt "inbox v2: a page's state must verify" "$D/inbox_v2.rs" \
    '    let state = their_state(&me.addr, bytes)?;' \
    '    let state: InboxState = w::decode(bytes).map_err(|e| fail(FailureCode::BadInput, e))?;' \
    a_page_state_must_verify_and_versions_never_wrap
dt "inbox v2: an owner version never wraps" "$D/inbox_v2.rs" \
    '    v.checked_add(1).ok_or_else(|| {' '    Some(v.wrapping_add(1)).ok_or_else(|| {' \
    a_page_state_must_verify_and_versions_never_wrap
dt "inbox v2 jobs: a pass never seen delivered is never pushed" "$D/inbox_jobs.rs" \
    'if !e.reached_contact() {' 'if false {' a_sealed_message_never_sent_sends_nothing
dt "inbox v2: a reissue that expires earlier is still new" "$D/inbox_v2.rs" \
    '(self.delivered_epoch, self.delivered) >= (self.epoch, self.expiry)' \
    'self.delivered >= self.expiry' a_lost_reissue_that_expires_earlier_is_sent_again
dt "inbox v2: an expired pass's replacement is sent until it lands" "$D/inbox_v2.rs" \
    'established = e.reached_contact();' 'established = false;' \
    a_lost_replacement_of_an_expired_pass_is_sent_until_it_lands
dt "inbox v2: a replacement that lapsed unseen is replaced and sent" "$D/inbox_v2.rs" \
    'established = e.reached_contact();' 'established = e.delivered != 0;' \
    a_replacement_that_lapsed_unseen_is_replaced_and_sent
dt "inbox v2: a replaced pass nobody got is never pushed" "$D/inbox_v2.rs" \
    'established = e.reached_contact();' 'established = true;' \
    a_replaced_pass_nobody_was_seen_to_get_sends_nothing
dt "inbox v2: a full ledger gives up lapsed passes" "$D/inbox_v2.rs" \
    'make_room(s, me, rec, rec_gen, true)?;' 'make_room(s, me, rec, rec_gen, false)?;' \
    a_full_ledger_makes_room_from_lapsed_passes
dt "inbox v2: a lapsed pass stays until it is replaced" "$D/inbox_v2.rs" \
    'dead && full' 'dead || full' \
    an_expired_pass_is_replaced_once_there_is_a_way_to_send_it,a_lapsed_pass_its_contact_had_goes_only_from_a_full_ledger
dt "inbox v2: zero page entropy is refused" "$D/inbox_v2.rs" \
    'if entropy.0 == [0; 32] {' 'if false {' v2_operations_refuse_zero_entropy
dt "inbox v2: the page cannot write the delegate's records" "$D/store.rs" \
    'ItemKind::InboxV2 | ItemKind::PassLedger => (true, false, false),' \
    'ItemKind::InboxV2 | ItemKind::PassLedger => (true, true, true),' \
    the_page_cannot_rewrite_inbox_records_or_read_held_passes
dt "inbox v2 jobs: a renewal reaches a contact never written to" "$D/inbox_jobs.rs" \
    'self.done.out.push(update(id, w::encode(&delta)));' 'let _ = (id, &delta);' \
    a_renewal_reaches_a_contact_who_is_never_written_to
dt "inbox v2 jobs: a renewal never goes through quarantine" "$D/inbox_v2.rs" \
    'if pass_only && admission != SendAdmission::Pass {' 'if false {' \
    a_renewal_never_goes_through_quarantine,an_expired_pass_is_replaced_once_there_is_a_way_to_send_it
dt "inbox v2 jobs: a renewal not seen to land is sent again" "$D/inbox_jobs.rs" \
    '&& now < p.at + v2::RESEND_AFTER' '&& true' \
    a_renewal_that_does_not_land_is_sent_again
dt "inbox v2 jobs: mail carrying a renewal is read back" "$D/inbox_v2.rs" \
    'note_sent(s, &me, &reply_pass, &sealed.id.0, now, false)?;' 'let _ = &reply_pass;' \
    a_renewal_never_goes_through_quarantine
dt "inbox v2 jobs: the clock drains first" "$D/inbox_jobs.rs" \
    'let limit = left.saturating_sub(OWNER_SLOTS).min(v2::DRAIN_BATCH);' 'let limit = 0;' \
    the_clock_advances_owner_time_after_draining
dt "inbox v2 jobs: a bump reissues at points of the grace" "$D/inbox_v2.rs" \
    '*due = (*due).min(at);' 'let _ = at;' \
    a_bump_reissues_each_pass_at_its_own_point_of_the_grace
dt "inbox v2: strangers keep only the newest" "$D/inbox_v2.rs" \
    'while rec.strangers.len() > STRANGERS_KEPT {' 'while rec.strangers.len() > STRANGERS_KEPT * 100 {' \
    strangers_give_way_earliest_first_and_never_a_contact
dt "inbox v2: a stranger given way leaves the tombstones" "$D/inbox_v2.rs" \
    '        tombstones.remove(id);' '        let _ = id;' \
    strangers_give_way_earliest_first_and_never_a_contact
dt "inbox v2: a sealed message says when to seal again" "$D/inbox_v2.rs" \
    '.saturating_sub(TIME_LEAD_MAX + skew + RESEAL_MARGIN)' '.saturating_sub(0)' \
    a_send_queued_past_two_days_is_sealed_again
dt "inbox v2: a reseal keeps a margin for a stale clock" "$D/inbox_v2.rs" \
    '.max(now + RESEAL_MARGIN);' '.max(now);' reseal_has_a_margin_and_a_limit
dt "inbox v2: a message is resealed a bounded number of times" "$D/inbox_v2.rs" \
    'if reseals > freenet_mail_protocol::MAX_RESEALS {' 'if false {' \
    reseal_has_a_margin_and_a_limit
dt "inbox v2: a Ghost Key claim waits for the node's copy" "$D/inbox_v2.rs" \
    'if claimed && !proven.contains(id) {' 'if false {' \
    a_message_stored_by_a_lost_drain_is_drained_again,a_page_state_admission_is_checked_before_it_counts
dt "inbox v2: only a copy that decodes as this message counts as stored" "$D/inbox_v2.rs" \
    '    (copy.id == *id).then_some((generation, copy))' '    Some((generation, copy))' \
    only_a_copy_that_reads_back_as_this_message_counts_as_stored
dt "inbox v2: a stored copy lacking a proven Ghost Key is upgraded" "$D/inbox_v2.rs" \
    '                if copy.ghost_vk.is_none() && msg.ghost_vk.is_some() {' \
    '                if false {' \
    a_drain_that_proves_the_ghost_key_upgrades_the_copy_and_tombstones
dt "inbox v2: mail is a contact's by its sender" "$D/inbox_v2.rs" \
    'let contact = is_contact(s, me, rec, &from)?;' 'let contact = false;' \
    contact_mail_is_never_in_the_stranger_budget,a_contacts_quarantine_mail_is_never_evicted_as_a_strangers
dt "inbox v2: a stranger written to leaves the stranger budget" "$D/inbox_v2.rs" \
    'rec.strangers.retain(|_, (_, from)| *from != Some(*sender));' 'let _ = sender;' \
    contact_mail_is_never_in_the_stranger_budget
dt "inbox v2: invites have their own cap" "$D/inbox_v2.rs" \
    '            if rec.invites.len() >= MAX_INVITES {
                return Err(' '            if false {
                return Err(' invites_never_fill_the_pass_ledger
dt "inbox v2: the ledger is pruned as time moves" "$D/inbox_v2.rs" \
    'gone = prune_ledger(s, me, &mut rec, t, Some(PRUNE_PER_CALL), false)?;' \
    'gone.clear(); let _ = PRUNE_PER_CALL;' \
    the_ledger_is_pruned_as_time_moves
dt "inbox v2: dead held passes give way at the cap" "$D/inbox_v2.rs" \
    '} else if pruned || prune_held(s, &me.addr)? == 0 {' '} else if true {' \
    dead_held_passes_give_way_at_the_cap
dt "inbox v2: owner changes keep a job's tombstones" "$D/inbox_v2.rs" \
    'std::mem::replace(&mut rec.tombstones, tombstones.clone());' 'rec.tombstones.clone();' \
    a_stale_page_state_keeps_what_a_job_tombstoned
dt "inbox v2: full storage blocks only the changes that drop unstored mail" "$D/inbox_v2.rs" \
    'if hit.iter().any(|id| drained.unstored.contains(*id)) {' 'if !drained.unstored.is_empty() {' \
    full_storage_blocks_only_the_changes_that_drop_unstored_mail
dt "inbox v2: the clock moves as far as keeps undrained mail" "$D/inbox_v2.rs" \
    'let t = want.min(time_bound.max(held_time));' \
    'let t = if time_bound < want { held_time } else { want };' \
    the_clock_advances_owner_time_after_draining
dt "inbox v2 jobs: the clock and renewals ride on the rescan" "$D/jobs.rs" \
    'Trigger::Tick(Tick::Rescan) => &[Job::V1Scan, Job::DrainOwn, Job::AdvanceClock, Job::Renew],' \
    'Trigger::Tick(Tick::Rescan) => &[Job::V1Scan, Job::DrainOwn],' \
    the_clock_runs_on_rescan_whatever_the_slice,renewals_after_a_bump_keep_pace_with_the_budget
dt "inbox v2 jobs: one contact's failed renewal never stops the others" "$D/inbox_jobs.rs" \
    '                Err(_) => {
                    self.failed += 1;' '                Err(f) if f.code != FailureCode::Refused => return Err(f),
                Err(_) => {
                    self.failed += 1;' \
    a_contact_whose_renewal_errors_never_stops_the_others
dt "inbox v2 jobs: a vanished contact backs off" "$D/inbox_jobs.rs" \
    '.saturating_mul(1 << misses.saturating_sub(1).min(16))' '.saturating_mul(1)' \
    a_vanished_contact_backs_off
dt "inbox v2 jobs: the rotation moves only past a served inbox" "$D/inbox_jobs.rs" \
    'return !(drain && pending) && serve(s, budget);' 'return serve(s, budget);' \
    an_inbox_the_slice_did_not_reach_comes_first_next_run
dt "inbox v2: the Ghost Key payload is what the contract checks" "$D/inbox_v2.rs" \
    'ghost_payload = Some(ByteBuf::from(w::ghost_admit_bytes(' 'ghost_payload = Some(ByteBuf::from(w::owner_msg_bytes(' \
    a_ghost_key_proof_from_the_fixtures_passes_the_contract
dt "inbox v2 jobs: updates stop at the per-minute limit" "$D/jobs.rs" \
    '.is_none_or(|(_, n)| *n < MAX_WRITES_PER_MINUTE)' '.is_none_or(|_| true)' \
    updates_to_one_contract_stop_at_the_minute_limit
BUMPS=the_2048th_live_revocation_bumps_the_epoch_and_the_2047th_does_not
FULL_SET=a_full_revoked_set_bumps_the_epoch_with_no_grace
dt "inbox v2: the 2048th revocation bumps (not the 2049th)" "$D/inbox_v2.rs" \
    '!state.revoked.contains_key(&key) && this_epoch + 1 >= BUMP_AT_REVOCATIONS' \
    '!state.revoked.contains_key(&key) && this_epoch >= BUMP_AT_REVOCATIONS' "$BUMPS"
dt "inbox v2: the 2047th revocation does not bump" "$D/inbox_v2.rs" \
    '!state.revoked.contains_key(&key) && this_epoch + 1 >= BUMP_AT_REVOCATIONS' \
    '!state.revoked.contains_key(&key) && this_epoch + 2 >= BUMP_AT_REVOCATIONS' "$BUMPS"
dt "inbox v2: the routine bump at the revocation count exists" "$D/inbox_v2.rs" \
    '!state.revoked.contains_key(&key) && this_epoch + 1 >= BUMP_AT_REVOCATIONS' \
    'false && this_epoch + 1 >= BUMP_AT_REVOCATIONS' "$BUMPS"
dt "inbox v2: a full revoked set bumps" "$D/inbox_v2.rs" \
    '    if state.revoked.len() >= w::MAX_REVOKED {
        bump(rec' \
    '    if false {
        bump(rec' "$FULL_SET"
dt "inbox v2: a full set is full at exactly its size" "$D/inbox_v2.rs" \
    '    if state.revoked.len() >= w::MAX_REVOKED {
        bump(rec' \
    '    if state.revoked.len() > w::MAX_REVOKED {
        bump(rec' "$FULL_SET"
dt "inbox v2: an emergency bump opens no grace" "$D/inbox_v2.rs" \
    'rec.reissue_grace = if emergency { 0 } else { EPOCH_GRACE };' \
    'rec.reissue_grace = EPOCH_GRACE;' "$FULL_SET"
dt "inbox v2: an emergency bump keeps no previous epoch" "$D/inbox_v2.rs" \
    '    rec.prev_epoch_until = if emergency {
        0' \
    '    rec.prev_epoch_until = if emergency {
        owner_time.max(now) + EPOCH_GRACE' "$FULL_SET"
tt "inbox v2 jobs: a created record is never written over" "$D/handlers.rs" \
    '        None => current.is_none(),
        Some(g) => g == current_gen,' \
    '        None => true,
        Some(g) => g == current_gen,'
tt "inbox v2 jobs: a bump's reissues are scheduled" "$D/inbox_v2.rs" \
    '            let due = rec.due.entry(contact).or_insert(at);
            *due = (*due).min(at);' \
    '            let _ = (contact, at);'
tt "inbox v2 jobs: a reissue moves the pass to the new epoch" "$D/inbox_v2.rs" \
    '    e.epoch = rec.pass_epoch;
    start_term(e, now, rng);' \
    '    start_term(e, now, rng);'
tt "inbox v2 jobs: the clock runs on the rescan" "$D/inbox_jobs.rs" \
    'if clock && now >= state.time.owner_time.saturating_add(v2::CLOCK_LAG) {' \
    'if clock && false {'
tt "inbox v2 jobs: a drained message is tombstoned only once stored" "$D/inbox_v2.rs" \
    '                    out.unstored.insert(*id);
                    continue;
                }
            }' '                    out.unstored.insert(*id);
                }
            }'
dt "inbox v2 jobs: the owner update takes a slot of the run's slice" "$D/inbox_jobs.rs" \
    'pub const OWNER_SLOTS: usize = 1;' 'pub const OWNER_SLOTS: usize = 0;' \
    a_run_drains_exactly_its_slice_less_the_owner_updates_share
dt "inbox v2 jobs: a drain stops at the run's slice" "$D/inbox_jobs.rs" \
    'let limit = left.saturating_sub(OWNER_SLOTS).min(v2::DRAIN_BATCH);' \
    'let limit = v2::DRAIN_BATCH;' \
    a_run_drains_exactly_its_slice_less_the_owner_updates_share
dt "inbox v2 jobs: a drain waits when the contract's minute is spent" "$D/inbox_jobs.rs" \
    '    if !budget.may_write(&own.id) {
        return false;
    }' '' the_jobs_stop_updating_a_contract_at_the_minute_limit
dt "inbox v2 jobs: a renewal waits when the contact's minute is spent" "$D/inbox_jobs.rs" \
    '        if !self.budget.may_write(&id) {
            return Ok(Some(now + 60));
        }' '' the_jobs_stop_updating_a_contract_at_the_minute_limit
dt "inbox v2 jobs: a run sends four renewals" "$D/inbox_jobs.rs" \
    'pub const RENEW_PER_RUN: usize = 4;' 'pub const RENEW_PER_RUN: usize = 5;' \
    a_run_sends_at_most_its_renewals_and_the_next_run_the_next
dt "inbox v2 jobs: a run sends no fewer than four renewals" "$D/inbox_jobs.rs" \
    'pub const RENEW_PER_RUN: usize = 4;' 'pub const RENEW_PER_RUN: usize = 3;' \
    a_run_sends_at_most_its_renewals_and_the_next_run_the_next
dt "inbox v2 jobs: a run looks at sixteen contacts" "$D/inbox_jobs.rs" \
    'pub const RENEW_LOOKS_PER_RUN: usize = 16;' 'pub const RENEW_LOOKS_PER_RUN: usize = 17;' \
    a_run_looks_at_no_more_contacts_than_its_looks
dt "inbox v2 jobs: due contacts are served oldest first" "$D/inbox_jobs.rs" \
    '        due.sort_unstable();
' '' due_contacts_are_served_oldest_first
dt "inbox v2 jobs: finding a contact's inbox starts its backoff over" "$D/inbox_jobs.rs" \
    '            e.misses = 0;
            changed = true;' '            changed = true;' \
    a_contact_that_comes_back_starts_the_backoff_over
dt "inbox v2 jobs: a contact that admits no pass of ours is asked again in a day" "$D/inbox_v2.rs" \
    'pub const NO_PASS_RETRY: u64 = DAY;' 'pub const NO_PASS_RETRY: u64 = DAY + 3600;' \
    a_contact_whose_renewal_fails_never_stops_the_others
dt "inbox v2 jobs: a refused renewal is a wait, not a failure" "$D/inbox_jobs.rs" \
    'Err(f) if f.code == FailureCode::Refused => return Ok(Some(now + v2::NO_PASS_RETRY)),' \
    'Err(f) if false => return Ok(Some(now + v2::NO_PASS_RETRY)),' \
    a_contact_whose_renewal_fails_never_stops_the_others
dt "inbox v2: what a drain of a page's own state returns is accepted by the contract" "$D/inbox_v2.rs" \
    '            .sign_v2(w::OWNER_SIG_CONTEXT, &w::owner_bytes(&me.addr.0, &owner)),' \
    '            .sign_v2(&[], &w::owner_bytes(&me.addr.0, &owner)),' \
    strangers_never_crowd_out_a_new_correspondents_pass,a_page_state_admission_is_checked_before_it_counts
dt "inbox v2: a RequireGhost inbox refuses a message with no proof" \
    "$STAGE/contracts/inbox-v2/src/merge.rs" \
    '        let proof = proof?;
        if proof.cert.len()' \
    '        let Some(proof) = proof else {
            return Some(Slot::Quarantine { ghost: None });
        };
        if proof.cert.len()' \
    a_ghost_key_proof_from_the_fixtures_passes_the_contract
dt "inbox v2 jobs: a drained message writes no more than an import" "$D/inbox_v2.rs" \
    'store_inbound(s, me, rec, id, &inbound, out)?;' \
    'for i in 0..40 { let _ = s.put(&format!("zz/{i}"), &[0]); }
        store_inbound(s, me, rec, id, &inbound, out)?;' \
    a_drained_message_costs_about_what_an_import_does
dt "inbox v2 jobs: a renewal writes no more than an import" "$D/inbox_jobs.rs" \
    'v2::note_sent(s, me, &pass_id, &sealed.id.0, now, true)?;' \
    'for i in 0..40 { let _ = s.put(&format!("zz/{i}"), &[0]); }
        v2::note_sent(s, me, &pass_id, &sealed.id.0, now, true)?;' \
    a_drained_message_costs_about_what_an_import_does
dt "inbox v2: the address is the vector's" "$STAGE/protocol/src/address.rs" \
    'pub const ADDRESS_CONTEXT: &str = "freenet-mail address v1";' \
    'pub const ADDRESS_CONTEXT: &str = "freenet-mail address v2";' \
    the_vector_key_has_the_vectors_address_and_check
dt "inbox v2: the address check is the vector's" \
    "$STAGE/contracts/inbox-v2/src/signed.rs" \
    'const ADDRESS_CHECK_CONTEXT: &str = "freenet-mail address check v1";' \
    'const ADDRESS_CHECK_CONTEXT: &str = "freenet-mail address check v2";' \
    the_vector_key_has_the_vectors_address_and_check
dt "inbox v2: the state the delegate encodes is the vector's" \
    "$STAGE/protocol/src/inbox_v2.rs" \
    '    pub time: TimeAttestation,
    pub revoked: BTreeMap<B16, Revocation>,
    pub usage: BTreeMap<B16, PassUsage>,' \
    '    pub time: TimeAttestation,
    pub usage: BTreeMap<B16, PassUsage>,
    pub revoked: BTreeMap<B16, Revocation>,' \
    a_state_the_delegate_encodes_has_the_vectors_summary
dt "inbox v2: a proof's tag comes from the key the sender bound" "$D/sealing.rs" \
    'Admission::Quarantine { ghost: Some(_) } => (KIND_QUARANTINE, ghost_vk?.to_vec()),' \
    'Admission::Quarantine { ghost: Some(_) } => (KIND_QUARANTINE, vec![0x33; 32]),' \
    a_quarantine_message_with_an_undecodable_proof_has_the_vectors_id
dt "inbox v2: a Conflict stores nothing until the copy reads back" "$D/inbox_v2.rs" \
    '                let Some((generation, copy)) = stored_copy(s, &me.addr, id) else {
                    return Err(f);' \
    '                let Some((generation, copy)) = stored_copy(s, &me.addr, id) else {
                    return Ok(());' \
    a_copy_under_the_id_with_other_content_is_not_taken_for_the_message,a_drain_over_an_unreadable_index_never_tombstones_what_it_did_not_store,a_job_drain_over_an_unreadable_index_never_tombstones_what_it_did_not_store
dt "inbox v2 jobs: an unreadable ledger entry keeps the contact's schedule" "$D/inbox_jobs.rs" \
    '            return Ok(Some(now + backoff(looks)));' \
    '            return Ok(None);' \
    an_unreadable_ledger_entry_never_costs_a_contact_its_renewals
dt "inbox v2 jobs: a missing ledger entry backs off across runs" "$D/inbox_jobs.rs" \
    '            return Ok(Some(now + backoff(looks)));' \
    '            return Ok(Some(now + backoff(1 + 0 * looks)));' \
    a_missing_ledger_entry_backs_off_across_runs
guard "inbox v2: a sweep whose unreadable keys never fire fails" "$D/env.rs" \
    'self.blinded.borrow().is_none() && self.roll(self.blind_rate)' \
    'self.blinded.borrow().is_none() && self.roll(self.blind_rate) && false' \
    "tests:a_drain_over_a_faulty_host_never_tombstones_what_it_did_not_store" blind_assert_tests
dt "origins get separate namespaces" "$D/store.rs" \
    'format!("o/{}/", hex(&origin.0))' '{ let _ = origin; "o/shared/".to_string() }' \
    origins_and_kinds_never_share_a_key,a_foreign_origin_can_neither_read_nor_change_another_namespace
dt "index records enforce per-kind caps" "$D/store.rs" \
    'if ids.len() >= cap {' 'if ids.len() >= cap + 1_000_000 {' per_kind_caps_are_enforced_from_the_index
dt "an interrupted deletion is listed for finishing" "$D/handlers.rs" \
    '            && r.deleting
        {
            out.push(info(addr, g, &r));' \
    '            && !r.deleting
        {
            out.push(info(addr, g, &r));' \
    an_interrupted_deletion_is_listed_and_finishes_without_asking
dt "the export grant is the only way to skip the prompt" "$D/consent.rs" \
    'if kind == Kind::Export && s.get(EXPORT_GRANT).is_some() {' 'if kind == Kind::Export {' \
    an_export_asks_and_only_an_allow_releases_the_key
dt "an export session must match its cursor" "$D/consent.rs" \
    '&& after == Some(session.cursor.as_slice())' '' \
    an_approved_export_continues_under_its_session_and_nothing_else
dt "an export session has a page limit" "$D/consent.rs" \
    '&& session.pages_left > 0;' ';' a_session_serves_no_more_pages_than_it_has_left
dt "revoking ends the export session" "$D/handlers.rs" \
    '.and_then(|()| s.del(store::EXPORT_SESSION))' '' revoking_the_grant_ends_the_export_session
dt "prompts expire" "$D/consent.rs" \
    'n.saturating_sub(c) > PROMPT_TTL_SECS ||' 'n.saturating_sub(c) > PROMPT_TTL_SECS * 1000 ||' \
    prompts_expire_and_an_expired_answer_is_refused
dt "a stash dated in the future is expired" "$D/consent.rs" \
    ' || c > n + MAX_CLOCK_SKEW_SECS,' ',' a_stash_dated_in_the_future_is_treated_as_expired
dt "the successor export holds no bookkeeping" "$D/handlers.rs" \
    'rels.sort();' 'rels.push("mt/gen".to_string()); rels.sort();' \
    the_successor_export_asks_and_holds_exactly_the_data
dt "the successor export leaves out deleting identities" "$D/handlers.rs" \
    'if load_identity(s, &addr)?.is_some_and(|(_, r)| r.deleting) {' 'if false {' \
    the_successor_export_leaves_out_an_identity_being_deleted
dt "the exported identity index omits deleting identities" "$D/handlers.rs" \
    'is_some_and(|(_, r)| !r.deleting)' 'is_some()' \
    the_successor_export_leaves_out_an_identity_being_deleted
dt "deletion removes the identity's items" "$D/handlers.rs" \
    'for id in &batch {' 'for id in batch.iter().take(0) {' \
    deleting_an_identity_asks_every_time_and_removes_everything_it_owns
dt "deletion is bounded per step" "$D/handlers.rs" \
    'let batch: Vec<Vec<u8>> = ids.iter().take(budget).cloned().collect();' \
    'let batch: Vec<Vec<u8>> = ids.iter().cloned().collect();' \
    a_large_identity_is_deleted_in_bounded_steps_and_is_unusable_meanwhile
dt "removals need the message in the inbox" "$D/handlers.rs" \
    'if hashes.iter().any(|h| !present.contains(&h.0)) {' 'if hashes.is_empty() && !present.is_empty() {' \
    a_removal_is_signed_for_real_messages_in_ascending_order_only
dt "removal hashes must ascend" "$D/handlers.rs" \
    'if hashes.windows(2).any(|w| w[0].0 >= w[1].0) {' 'if hashes.is_empty() && hashes.len() > 1 {' \
    a_removal_is_signed_for_real_messages_in_ascending_order_only
# The three prompt orderings, each put back the way it used to be.
dt "a prompt's index slot is claimed before its stash" "$D/consent.rs" \
    's.index_add(PROMPT_INDEX, &prompt_id.to_be_bytes(), MAX_PENDING_PROMPTS)?;
    if let Err(f) = s.put(&prompt_rel(prompt_id), &stash) {
        let _ = s.index_remove(PROMPT_INDEX, &prompt_id.to_be_bytes());
        return Err(f);
    }' \
    's.put(&prompt_rel(prompt_id), &stash)?;
    s.index_add(PROMPT_INDEX, &prompt_id.to_be_bytes(), MAX_PENDING_PROMPTS)?;' \
    a_prompt_whose_index_slot_cannot_be_claimed_leaves_no_stash
dt "pruning keeps refusals it already built" "$D/consent.rs" \
    '        if s.del(&rel).is_err() {
            return;
        }' \
    '        if s.del(&rel).is_err() {
            out.clear();
            return;
        }' a_failed_cleanup_of_one_expired_prompt_does_not_drop_anothers_refusal
dt "an answer is given only once its stash is cleared" "$D/consent.rs" \
    '    if s.del(&rel).is_err() {
        return Err(DelegateError::Other(' \
    '    if s.del(&rel).is_err() && false {
        return Err(DelegateError::Other(' \
    an_answer_whose_stash_cannot_be_cleared_is_answered_once_later
dt "an answer survives a failed index cleanup" "$D/consent.rs" \
    'let _ = s.index_remove(PROMPT_INDEX, &answer.request_id.to_be_bytes());' \
    's.index_remove(PROMPT_INDEX, &answer.request_id.to_be_bytes()).map_err(|_| DelegateError::Other("x".into()))?;' \
    an_answer_whose_index_cleanup_fails_still_gets_its_response
dt "an interrupted delete is finished by its retry" "$D/handlers.rs" \
    '        s.index_remove(&ix, &item.id).map_err(partial)?;
        let _ = s.del(&marker);
        return Ok(Reply::Deleted);' '        let _ = s.del(&marker);
        return Ok(Reply::Deleted);' \
    an_item_delete_interrupted_before_the_index_update_is_finished_by_its_retry
dt "a request for an unknown operation gets a typed answer" "$D/handlers.rs" \
    'FailureCode::UnknownOperation,' 'FailureCode::BadInput,' \
    a_request_from_a_newer_ui_gets_a_typed_answer_with_its_id
dt "a recordless identity index entry is pruned" "$D/handlers.rs" \
    '    let _ = prune_recordless_identities(s);' '    let _ = s;' \
    a_recordless_identity_index_entry_is_pruned_when_deletions_are_listed
dt "a record that fails to read is never pruned" "$D/handlers.rs" \
    '        let Some(kind) = s.get(&marker) else {
            continue;
        };' '        let kind = s.get(&marker).unwrap_or_else(|| store::MARKER_DELETING.to_vec());' \
    a_record_that_fails_to_read_is_never_pruned_from_the_index
dt "an import re-indexes a present, unindexed identity" "$D/handlers.rs" \
    '        // Present but unindexed (an index write that failed): list it again.
        if !s.index(IDENTITY_INDEX)?.1.contains(&addr.0[..]) {' \
    '        // Present but unindexed (an index write that failed): list it again.
        if false {' \
    importing_a_present_but_unindexed_identity_indexes_it_again
dt "re-creating an identity clears its deletion marker" "$D/handlers.rs" \
    '            if s.del(&marker).is_err() && s.put(&marker, store::MARKER_SPENT).is_err() {' \
    '            if false {' \
    a_reimported_identity_clears_its_old_deletion_marker
dt "one corrupt identity record does not fail every listing" "$D/handlers.rs" \
    '    freenet_mail_protocol::from_cbor(body).ok()' \
    '    Some(freenet_mail_protocol::from_cbor(body).expect("an identity record decodes"))' \
    a_corrupt_identity_record_is_left_out_and_counted_as_unreadable
dt "importing keys writes over a corrupt identity record" "$D/handlers.rs" \
    '|b| decodes_identity(b).is_some()' \
    '|_| true' \
    importing_keys_restores_an_identity_whose_record_is_corrupt
dt "removing an unreadable key counts one key fewer" "$D/store.rs" \
    '                // It was there, unreadable: one key fewer.
                self.forget_unsized_key();' \
    '                // It was there, unreadable: one key fewer.' \
    removing_an_unreadable_key_counts_one_key_fewer
dt "a refused write over an unreadable value keeps it" "$D/store.rs" \
    '            None => 0,
        };
        let generation = self.next_generation(floor)?;' \
    '            None => {
                if self.env.remove(&key) || self.env.remove(&key) {
                    self.forget_unsized_key();
                }
                0
            }
        };
        let generation = self.next_generation(floor)?;' \
    a_refused_write_over_an_unreadable_value_keeps_it,a_restore_refused_its_generation_keeps_the_unreadable_record
dt "a delete removes a key that reads as absent" "$D/store.rs" \
    '            if self.env.remove(&key) || self.env.remove(&key) || self.env.remove(&key) {' \
    '            if false {' \
    a_delete_removes_a_key_whose_reads_fail
dt "an unreadable index is not taken for empty" "$D/store.rs" \
    'if self.get(&index_marker_rel(rel)).as_deref() == Some(MARKER_LIVE) {' 'if false {' \
    an_unreadable_index_is_not_rebuilt_from_nothing
dt "an emptied index is written empty, not removed" "$D/store.rs" \
    '        if generation == 0 && ids.is_empty() {
            return Ok(());
        }' \
    '        if ids.is_empty() {
            if generation == 0 {
                return Ok(());
            }
            self.put_for_delete(&marker, MARKER_PENDING)?;
            if let Err(e) = self.del(rel) {
                let _ = self.put_for_delete(&marker, MARKER_LIVE);
                return Err(e);
            }
            let _ = self.del(&marker);
            return Ok(());
        }' \
    an_emptied_index_reads_the_same_whether_its_record_reads_or_not
dt "a new index lists nothing until it is live" "$D/store.rs" \
    '            let created = self.create_index(rel, &marker)?;' \
    '            self.put(&marker, MARKER_PENDING)?;
            let created = self.write_if(rel, 0, &body)?;
            self.put_for_delete(&marker, MARKER_LIVE)?;' \
    a_record_under_a_pending_marker_never_lists_an_entry
dt "a lost usage record is recounted, not taken as zero" "$D/store.rs" \
    '            None => self.recount()?,' '            None => Usage::default(),' \
    a_lost_usage_record_is_recounted_not_taken_as_zero
dt "a drifted usage record is recounted before refusing" "$D/store.rs" \
    '            if self.recount_state() != Some((RECOUNT_DONE, before)) {' '            if false {' \
    a_drifted_usage_record_is_recounted_before_refusing
dt "a recount continues where the last call stopped" "$D/store.rs" \
    '            Some((visited, u)) if visited != RECOUNT_DONE && visited as usize <= keys.len() => {' \
    '            Some((visited, u)) if false && visited <= keys.len() as u64 => {' \
    a_large_store_is_recounted_in_pages_and_recounts_agree
dt "the counter is read from both copies" "$D/store.rs" \
    '        [GENERATION, GENERATION_COPY]
            .iter()' '        [GENERATION]
            .iter()' \
    an_unreadable_counter_copy_does_not_restart_generations
dt "a spent create marker licenses no prune" "$D/handlers.rs" \
    '        if kind == store::MARKER_SPENT {' \
    '        if kind == store::MARKER_SPENT && load_identity(s, &addr)?.is_none() {
            gone.push(id);
            markers.push(marker);
            continue;
        }
        if kind == store::MARKER_SPENT {' \
    a_create_marker_beside_an_unreadable_record_never_skips_the_prompt_and_stays_restorable
dt "only a deletion's marker skips the prompt" "$D/handlers.rs" \
    's.get(&store::deleted_rel(addr)).as_deref() == Some(store::MARKER_DELETING)' \
    's.get(&store::deleted_rel(addr)).is_some()' \
    a_create_marker_beside_an_unreadable_record_never_skips_the_prompt_and_stays_restorable
dft() { guard "$1" "$2" "$3" "$4" "tests:$FAULT_RUN" fault_tests; }
dft "absence is believed only when a re-read agrees" "$D/store.rs" \
    'self.env.get(key).or_else(|| self.env.get(key))' 'self.env.get(key)'
dt "listing frees index entries whose item is gone" "$D/handlers.rs" \
    '        if s.index_remove_many(&ix, &ids).is_ok() {' '        if false && s.index_remove_many(&ix, &ids).is_ok() {' \
    listing_frees_an_index_entry_whose_item_is_gone
dbt() { guard "$1" "$2" "$3" "$4" "tests:$BLIND_RUN" blind_tests; }
dt "a deletion answers Deleted only once its marker is confirmed removed" "$D/handlers.rs" \
    '    s.del_written(&marker)?;' '    s.del(&marker)?;' \
    a_deletion_is_not_reported_done_while_its_marker_may_remain
# Retired: "an index that cannot be read may hold a failed create's entry".
# Its mutation (put_item dropping a failed create's marker when the index
# cannot be read) can no longer fail any test: write_index adds an entry
# only once the index is live (`l`), in one write that lands or changes
# nothing, so a failed index_add never leaves its entry. That guarantee is
# guarded by "a new index lists nothing until it is live" above;
# a_failed_add_to_an_unreadable_index_never_leaks_its_slot still runs.
# Recovery from a key that stays unreadable.
dt "importing keys restores an identity whose record cannot be read" "$D/handlers.rs" \
    '        return restore_unreadable_identity(s, addr, dsa, kem, alias, description, confirmed).map(' \
    '        return Err(fail(FailureCode::Busy, "unreadable")).map(' \
    importing_keys_restores_a_listed_identity_whose_record_cannot_be_read
dt "an identity whose record cannot be read can be deleted" "$D/handlers.rs" \
    '            s.put_for_delete(&marker, store::MARKER_DELETING)?;' \
    '            return Err(fail(FailureCode::Busy, "unreadable"));' \
    an_identity_whose_record_cannot_be_read_can_be_deleted_after_asking
dt "an approved deletion is recorded before the record is touched" "$D/handlers.rs" \
    "        // \`deleting: false\`, undoing a deletion the user approved.
        s.put_for_delete(&marker, store::MARKER_DELETING)?;" \
    "        // \`deleting: false\`, undoing a deletion the user approved." \
    a_restore_cannot_undo_an_approved_deletion_whose_record_went_unreadable
dt "a create's marker does not stop deleting an unreadable identity" "$D/consent.rs" \
    '                && s.get(&crate::store::deleted_rel(addr)).as_deref()
                    != Some(crate::store::MARKER_DELETING)' \
    '                && s.get(&crate::store::deleted_rel(addr)).is_none()' \
    a_spent_create_marker_does_not_stop_deleting_an_unreadable_identity
dt "a failed create marks its slot free to reclaim" "$D/handlers.rs" \
    '        if kind != store::MARKER_FAILED && kind != store::MARKER_DELETING {' \
    '        if kind != store::MARKER_DELETING {' \
    a_failed_create_marks_its_slot_free_to_reclaim
dt "an unreadable list does not block deleting its identity" "$D/handlers.rs" \
    '            Err(_) if s.index_unreadable(&ix) => {' \
    '            Err(_) if false => {' \
    an_unreadable_item_index_does_not_block_deleting_the_identity
dt "an unreadable item is reported and a create replaces it" "$D/handlers.rs" \
    "fn listed_but_unreadable(s: &Space<'_>, item: &ItemRef) -> Result<bool, Failure> {" \
    "fn listed_but_unreadable(s: &Space<'_>, item: &ItemRef) -> Result<bool, Failure> {
    if true {
        return Ok(false);
    }" \
    an_unreadable_item_is_reported_and_a_create_replaces_it
dt "a readable index is never reset" "$D/consent.rs" \
    '            if s.index_unreadable(&rel) {' '            if true {' \
    a_readable_index_is_never_reset
dt "an unreadable index can be reset" "$D/handlers.rs" \
    '    s.reset_index(&rel)?;' '    let _ = &rel;' \
    an_unreadable_identity_index_can_be_reset_and_identities_restored,an_unreadable_item_index_can_be_reset
dt "deleting works when the budget is full" "$D/store.rs" \
    '        self.put_within(rel, value, RESERVED_KEYS, RESERVED_BYTES)' \
    '        self.put_within(rel, value, 0, 0)' \
    deleting_works_when_the_budget_is_full
dt "a create that never finished frees its slot" "$D/handlers.rs" \
    '        if kind == store::MARKER_CREATING && load_identity(s, &addr)?.is_none() {' \
    '        if false {' \
    a_create_that_never_finished_frees_its_slot_on_the_next_listing
dt "a failure after a write is reported as partial" "$D/handlers.rs" \
    '    s.index_remove(&ix, &item.id).map_err(partial)?;
    // A `d` marker left behind' '    s.index_remove(&ix, &item.id)?;
    // A `d` marker left behind' \
    a_delete_whose_index_update_fails_after_the_record_went_is_partial
dt "a failed prune does not fail the deletion listing" "$D/handlers.rs" \
    '    let _ = prune_recordless_identities(s);' '    prune_recordless_identities(s)?;' \
    a_failed_prune_does_not_fail_the_deletion_listing
dt "writing over an unreadable value never counts low (keys)" "$D/store.rs" \
    '        let generation = self.next_generation(floor)?;
        self.put(rel, &encode_versioned(generation, body))?;' \
    '        let generation = self.next_generation(floor)?;
        self.put(rel, &encode_versioned(generation, body))?;
        self.adjust_usage(|u| Usage {
            keys: u.keys.saturating_sub(2),
            bytes: u.bytes,
        });' \
    replacing_an_unreadable_value_never_counts_low
dt "writing over an unreadable value never counts low (bytes)" "$D/store.rs" \
    '        let generation = self.next_generation(floor)?;
        self.put(rel, &encode_versioned(generation, body))?;' \
    '        let generation = self.next_generation(floor)?;
        self.put(rel, &encode_versioned(generation, body))?;
        self.adjust_usage(|u| Usage {
            keys: u.keys,
            bytes: u.bytes.saturating_sub(4096),
        });' \
    replacing_an_unreadable_value_never_counts_low
dt "migration records never reach a successor" "$D/store.rs" \
    '    !matches!(kind, ItemKind::MigrationJournal | ItemKind::MigrationMarker)' \
    '    let _ = kind;
    true' \
    migration_records_are_not_exported
dt "legacy imports take generations from the counter" "$D/store.rs" \
    '        let generation = self.next_generation(current)?;
        self.put(rel, &encode_versioned(generation, body))?;' \
    '        let generation = current + 1;
        self.put(rel, &encode_versioned(generation, body))?;' \
    imported_items_take_their_generation_from_the_counter

# The legacy walk.
M="$STAGE/ui/src/migration"
ut() { # name file old new test...
    guard "$1" "$2" "$3" "$4" "tests:$5" ui_migration_tests
}
ut "silence never reads as absence" "$M/legacy_delegates.rs" \
    '            LegacyReply::NoAnswer(_) => ProbeVerdict::NoReply,
        })
    }

    async fn fetch_secrets(
        &mut self,
        predecessor: &DelegateKey,
    ) -> Result<Vec<SecretPair>, String> {
        let entry = self
            .entry(predecessor)
            .ok_or("a predecessor outside the lineage")?;
        let read = self.read_row(&entry, predecessor).await;' \
    '            LegacyReply::NoAnswer(_) => ProbeVerdict::Executable,
        })
    }

    async fn fetch_secrets(
        &mut self,
        predecessor: &DelegateKey,
    ) -> Result<Vec<SecretPair>, String> {
        let entry = self
            .entry(predecessor)
            .ok_or("a predecessor outside the lineage")?;
        if matches!(
            self.reply(predecessor).await?,
            LegacyReply::NoAnswer(_)
        ) {
            return Ok(Vec::new());
        }
        let read = self.read_row(&entry, predecessor).await;' \
    a_silent_get_is_unresponsive_never_absent_never_sealed
ut "no reply in time is never an absence" "$M/node.rs" \
    '        .unwrap_or_else(|| LegacyReply::NoAnswer("no reply in time".to_string()))' \
    '        .unwrap_or(LegacyReply::NotInstalled)' \
    no_reply_in_time_is_a_silence_never_an_absence
ut "an empty answer is never sealed" "$M/legacy_delegates.rs" \
    '    if manager.is_empty() {
        return Err("answered with nothing, which does not prove it holds nothing".into());
    }' \
    '    if manager.is_empty() {
        return Ok((Vec::new(), HashMap::new()));
    }' \
    scenario_an_answered_empty_store_is_never_sealed
ut "an import never overwrites" "$M/successor.rs" \
    '        let conflict = match self.put(item.clone(), body, None).await {' \
    '        let conflict = match self.merged_put(item.clone(), |_| Some(body.clone())).await {' \
    scenario_an_import_never_overwrites_what_the_new_delegate_holds
ut "a conflict does not prove an item is stored" "$M/successor.rs" \
    '            Ok(None) => ItemWrite::retryable(format!("not stored after {conflict}")),' \
    '            Ok(None) => ItemWrite::already_authoritative(),' \
    scenario_a_false_conflict_does_not_pass_for_a_stored_item
ut "a migrated identity starts unconfirmed" "$M/successor.rs" \
    '                kind: ImportKind::Migration,' \
    '                kind: ImportKind::UserRestore,' \
    scenario_a_populated_node_carries_everything_over
ut "the archive is carried" "$M/legacy_delegates.rs" \
    '    for (id, archived) in &state.archived {' \
    '    for (id, archived) in state.archived.iter().take(0) {' \
    scenario_a_populated_node_carries_everything_over
ut "identities are walked first" "$M/mod.rs" \
    '        generation: e.generation + IDENTITY_GENERATION_OFFSET,' \
    '        generation: e.generation + IDENTITY_GENERATION_OFFSET - 2_000_000,' \
    scenario_identities_are_walked_before_any_local_state
ut "a silent identity generation holds back its aliases" "$M/legacy_delegates.rs" \
    '        if self.incomplete {
            return AliasOwner::Unresolved;
        }' \
    '' \
    a_silent_identity_generation_makes_an_unknown_alias_an_error
ut "only a generation's own identities can orphan its aliases" "$M/legacy_delegates.rs" \
    '        let Some((_, own)) = self.tables.iter().find(|(g, _)| *g == generation) else {
            return AliasOwner::Unresolved;
        };' \
    '        let Some((_, own)) = self.tables.iter().find(|(g, _)| *g == generation) else {
            return AliasOwner::NoIdentity;
        };' \
    scenario_local_state_waits_for_the_identities_of_its_generation
ut "a newer row holds older ones back" "$M/legacy_delegates.rs" \
    '                        .is_some_and(|row| row.attempts < HOLD_BACK_LOADS)' \
    '                        .is_some_and(|_| false)' \
    scenario_a_newer_row_that_answers_late_still_wins
ut "the hold on older rows ends" "$M/legacy_delegates.rs" \
    '                        .is_some_and(|row| row.attempts < HOLD_BACK_LOADS)' \
    '                        .is_some_and(|_| true)' \
    scenario_a_newer_row_that_stays_empty_holds_older_rows_only_for_a_while
ut "only the newest row sets an identity's markers" "$M/successor.rs" \
    '    if imported.is_some_and(|from| from >= generation) {' \
    '    if false {' \
    scenario_only_the_newest_row_holding_an_identity_sets_its_markers
ut "read marks come from the newest row holding the alias" "$M/legacy_delegates.rs" \
    '                let held = newer.aliases.contains(alias);' \
    '                let held = false;' \
    scenario_read_marks_come_from_the_newest_row_holding_the_alias
ut "a cap ends the walk" "$M/successor.rs" \
    '                self.counts.at_cap += 1;
                ItemWrite::permanent(text)' \
    '                self.counts.at_cap += 1;
                ItemWrite::retryable(text)' \
    scenario_a_cap_is_a_counted_rejection_and_the_walk_ends
ut "an identity on its way is not a deleted one" "$M/successor.rs" \
    '        let Some(owner) = owner.filter(|o| self.arrived.holds(o)) else {' \
    '        let Some(owner) = owner else {' \
    scenario_items_wait_for_an_identity_that_has_not_arrived
ut "an unreadable journal is rebuilt" "$M/successor.rs" \
    '            Err(e) if is_unreadable(&e) => {
                self.journal_generation = None;' \
    '            Err(e) if false && is_unreadable(&e) => {
                self.journal_generation = None;' \
    scenario_an_unreadable_journal_and_marker_are_rebuilt
ut "one walk at a time" "$M/mod.rs" \
    '    let _this_walk = one_walk.lock().await;' \
    '    let _ = &one_walk;' \
    scenario_walks_in_one_tab_run_one_at_a_time
ut "a marker never lowers its data flag" "$M/successor.rs" \
    '                started: Some(saw_data || self.started == Some(true)),' \
    '                started: Some(saw_data),' \
    a_marker_follows_the_crates_contract
ut "the wildcard status retries" "$M/mod.rs" \
    '        _ => Settled::Retry,' \
    '        _ => Settled::Complete,' \
    the_wildcard_status_arm_retries
ut "the settings merge keeps what is stored" "$M/successor.rs" \
    '        (present, _) => present.clone(),' \
    '        (_, other) => other.clone(),' \
    the_settings_merge_commutes_over_disjoint_fields

ut "a typed not-installed never raises the Restore alarm" "$M/legacy_delegates.rs" \
    '                LegacyReply::NotInstalled => false,' \
    '                LegacyReply::NotInstalled => true,' \
    only_a_silent_or_undecodable_row_counts_as_silent
ut "an orphan move never overwrites an item" "$M/orphans.rs" \
    '        Some(_) => Err("that identity already holds a different item with this id".to_string()),' \
    '        Some(_) => Ok(()),' \
    moving_an_orphan_never_overwrites_an_item_already_there
ut "a silent identity row never orphans its aliases" "$M/legacy_delegates.rs" \
    'AliasOwner::Unresolved if self.own_row_absent(generation) => Some(None),' \
    'AliasOwner::Unresolved if true => Some(None),' \
    scenario_a_silent_identity_row_never_orphans_its_aliases
ut "one absent answer does not stand" "$M/legacy_delegates.rs" \
    '.is_some_and(|answers| *answers >= HOLD_BACK_LOADS)' \
    '.is_none_or(|answers| *answers < u32::MAX)' \
    scenario_one_empty_answer_after_a_silence_orphans_nothing
ut "a resolved identity row never stands as absent" "$M/legacy_delegates.rs" \
    '        self.pending_walks
            .get(entry.delegate_key.as_slice())
            .is_some_and(|row| !row.started)
            && self' \
    '        true
            && self' \
    scenario_a_resolved_identity_row_never_stands_as_absent
ut "one typed not-installed does not release a held marker" "$M/legacy_delegates.rs" \
    '.is_some_and(|reply| row_holds_nothing(reply) && self.absence_stands(e))' \
    '.is_some_and(|reply| row_holds_nothing(reply))' \
    scenario_silence_past_the_hold_starts_no_contract_migration
ut "a row whose import began never stands as absent" "$M/legacy_delegates.rs" \
    '            .is_some_and(|row| !row.started)' \
    '            .is_some_and(|_| true)' \
    scenario_a_started_row_never_stands_as_absent
ut "absent answers count only in a row" "$M/mod.rs" \
    '                    l.absent_answers.remove(generation);' \
    '' \
    scenario_absent_answers_count_only_in_a_row
ut "another generation's transient empty does not orphan" "$M/legacy_delegates.rs" \
    '            } else if matches!(reply, Ok(r) if row_holds_nothing(&r)) && self.absence_stands(&entry)
            {
                tables.mark_absent(release);
            } else {
                tables.incomplete = true;
            }' \
    '            } else if matches!(&reply, Ok(r) if row_holds_nothing(r)) {
                if self.absence_stands(&entry) {
                    tables.mark_absent(release);
                }
            } else {
                tables.incomplete = true;
            }' \
    scenario_a_transient_empty_in_another_generation_orphans_nothing
ut "silence past the hold starts no contract migration" "$M/successor.rs" \
    '                adopted.pending_held = hold && adopted.has_pending();' \
    '                adopted.pending_held = false;' \
    scenario_silence_past_the_hold_starts_no_contract_migration
guard "held markers are not acted on" "$STAGE/ui/src/app/identity_store.rs" \
    '    let Some(mut markers) = read.filter(|m| !m.pending_held) else {' \
    '    let Some(mut markers) = read else {' \
    "tests:scenario_silence_past_the_hold_starts_no_contract_migration" ui_migration_tests
ut "held markers are released when the newer row settles" "$M/mod.rs" \
    '    let released_markers = release_held_markers(successor.store(), newest_unsettled).await;' \
    '    let released_markers = false && newest_unsettled.is_none();' \
    scenario_silence_past_the_hold_starts_no_contract_migration
ut "a held-back row counts nothing" "$M/legacy_delegates.rs" \
    '        let pairs = map_local_state(&bytes, entry.generation, &tables, &newer, &mut mapped);' \
    '        let pairs = map_local_state(&bytes, entry.generation, &tables, &newer, &mut self.counts);' \
    scenario_a_row_held_back_counts_nothing
guard "the gate asks an unconfirmed identity" "$STAGE/ui/src/app/migration_view.rs" \
    '    if confirmed == Some(false) {' \
    '    if confirmed == Some(true) {' \
    "tests:an_unconfirmed_identity_is_asked_and_the_rest_go" ui_migration_tests
guard "share asks the gate" "$STAGE/ui/src/app/settings.rs" \
    'match super::migration_view::gate(user.read().logged_id().map(|i| i.confirmed)) {' \
    'match (|_: Option<bool>| super::migration_view::Gate::Go)(user.read().logged_id().map(|i| i.confirmed)) {' \
    "tests:share_and_send_go_through_the_gate" ui_migration_tests
guard "an unconfirmed identity publishes nothing" "$STAGE/ui/src/api.rs" \
    '        (_, Some(false), _) | (_, None, Some(false)) => NotFoundRoute::OwnUnconfirmed,
        (_, Some(true), _) => NotFoundRoute::OwnInbox,
        (_, None, Some(true)) if v1_send => NotFoundRoute::OwnAftRecord,' \
    '        (_, Some(_), _) => NotFoundRoute::OwnInbox,
        (_, None, Some(_)) if v1_send => NotFoundRoute::OwnAftRecord,' \
    "tests:an_unconfirmed_identity_never_self_heals" ui_notfound_tests
guard "only the v0.2.x way of sending publishes an empty token record" "$STAGE/ui/src/api.rs" \
    '        (_, None, Some(true)) if v1_send => NotFoundRoute::OwnAftRecord,' \
    '        (_, None, Some(true)) => NotFoundRoute::OwnAftRecord,' \
    "tests:own_aft_when_only_aft" ui_notfound_tests
guard "a new identity needs token parameters only for the v0.2.x way of sending" "$STAGE/ui/src/app/identity_store.rs" \
    '    if v1_send {
        let aft_params' \
    '    if true {
        let aft_params' \
    "tests:publishing_an_identity_asks_for_token_parameters_only_to_send_the_v0_2_way" ui_local_tests
ut "NotFound is confirmed before an identity counts as gone" "$M/successor.rs" \
    '            Ok(Reply::Status(status)) if status.unreadable_identities == 0' \
    '            Ok(Reply::Status(_))' \
    scenario_items_of_an_unreadable_identity_wait_for_it
ut "a retry reads before it writes" "$M/successor.rs" \
    '                Ok(Some(_)) => return ItemWrite::already_authoritative(),
                Err(e) if !is_unreadable(&e)' \
    '                Err(e) if !is_unreadable(&e)' \
    scenario_a_retry_does_not_count_what_already_arrived
# Copies v0.2.x saved, joined with their messages.
ut "copies: only an item the walk filed is one" "$M/copies.rs" \
    '    if item.item.id != id16(&[&item.body]) {' '    if false {' \
    a_join_cut_off_anywhere_is_finished_by_the_next
ut "copies: the text is compared" "$M/copies.rs" \
    '    if (from, title, content) != (&m.from, &m.title, &m.content) {' \
    '    if false && (from, title, content) != (&m.from, &m.title, &m.content) {' \
    another_message_is_not_taken_for_the_copied_one
ut "copies: the sender's key is compared" "$M/copies.rs" \
    '&& k.sender_vk != m.sender_vk => None' '&& false => None' \
    another_message_is_not_taken_for_the_copied_one
ut "copies: the send time is compared" "$M/copies.rs" \
    '(at == sent).then_some' '(at == sent || true).then_some' \
    another_message_is_not_taken_for_the_copied_one,a_read_copy_marks_only_its_own_twin
ut "copies: a message sent after it was read" "$M/copies.rs" \
    '(sent <= k.kept_at).then_some' '(sent <= k.kept_at || true).then_some' \
    another_message_is_not_taken_for_the_copied_one
ut "copies: a message sent after the archiving" "$M/copies.rs" \
    'if sent > a.archived_at => None' 'if false => None' \
    another_message_is_not_taken_for_the_copied_one
ut "copies: the thread is compared" "$M/copies.rs" \
    '(copied == *thread).then_some' '(copied == *thread || true).then_some' \
    another_message_is_not_taken_for_the_copied_one
ut "copies: the surest match goes first" "$M/copies.rs" \
    'for wanted in [Likeness::Likely, Likeness::Possible] {' \
    'for wanted in [Likeness::Possible, Likeness::Likely] {' \
    a_message_takes_the_copy_that_fits_best
ut "copies: an archived copy leaves a read twin alone" "$M/copies.rs" \
    'free.min_by_key(|h| read_for_certain[*h])' 'free.min_by_key(|_| false)' \
    a_read_and_an_archived_twin_each_get_their_own_copy
ut "copies: a cut-off archive is finished on the same message" "$M/copies.rs" \
    'h.archived.as_deref() == Some(copy.item.body.as_slice());' \
    'h.archived.as_deref() == Some(copy.item.body.as_slice()) && false;' \
    a_copy_that_comes_back_joins_the_same_message,a_join_cut_off_anywhere_is_finished_by_the_next
ut "copies: a message deleted meanwhile stays deleted" "$M/copies.rs" \
    '    if flags.is_some_and(|f| f.deleted) {' '    if false && flags.is_some() {' \
    a_message_deleted_while_its_copy_moves_stays_deleted
ut "copies: archiving removes the import" "$M/copies.rs" \
    '                delete(store, &kept).await?;' '                let _ = kept;' \
    an_archived_message_does_not_return_to_the_inbox
ut "copies: a joined message is marked read" "$M/copies.rs" \
    '            read: true,' '            read: false,' \
    a_read_message_appears_once_under_its_own_id
ut "copies: a joined copy goes" "$M/copies.rs" \
    '    delete(store, &copy.item).await?;' '' \
    a_read_message_appears_once_under_its_own_id,an_archived_message_does_not_return_to_the_inbox
ut "copies: they wait for the snapshot" "$M/scrub.rs" \
    '!built_in || ledger.snapshot_rows.contains_key(&e.generation)' \
    '!built_in || !ledger.snapshot_rows.contains_key(&e.generation) || true' \
    copies_wait_for_the_snapshot_of_every_row
ut "copies: a refused copy does not hold up the rest" "$M/copies.rs" \
    'if matches!(e, CallError::Unknown(_)) {' 'if true {' \
    a_refused_copy_does_not_hold_up_the_rest
# End of the copies.
guard "send asks the gate" "$STAGE/ui/src/app.rs" \
    '            migration_view::gate(user.read().logged_id().map(|i| i.confirmed))' \
    '            (|_: Option<bool>| migration_view::Gate::Go)(user.read().logged_id().map(|i| i.confirmed))' \
    "tests:share_and_send_go_through_the_gate" ui_migration_tests
guard "the list's word on confirmation wins" "$STAGE/ui/src/api.rs" \
    '    listed.unwrap_or(held)' \
    '    held' \
    "tests:the_flag_routes_a_not_found_from_unconfirmed_to_publishing" ui_notfound_tests
guard "an unconfirmed identity's arm publishes nothing" "$STAGE/ui/src/api.rs" \
    '                            "contract of an unconfirmed identity not found (key={key}): not published"
                        ));' \
    '                            "contract of an unconfirmed identity not found (key={key}): not published"
                        ));
                        crate::app::identity_store::spawn_detached(async {});' \
    "tests:the_unconfirmed_arm_has_no_publish_in_it" ui_notfound_tests
guard "an initial inbox state never overrides the owner's settings" "$STAGE/ui/src/app/identity_store.rs" \
    '    let at = crate::inbox::initial_state_time(chrono::Utc::now());' \
    '    let at = chrono::Utc::now();' \
    "tests:a_new_inbox_state_carries_the_owner_ek_and_verifies_256" ui_initial_state_tests
guard "inbox v2 UI: an inbox is known only once the node took its GET" "$STAGE/ui/src/v2/net.rs" \
    '        if let Err(e) = client.send(request.into()).await {' \
    '        KNOWN.with(|k| k.borrow_mut().insert(turn.key.0));
        if let Err(e) = client.send(request.into()).await {' \
    "tests:a_get_that_was_never_sent_leaves_the_code_to_fetch" ui_net_tests
guard "inbox v2 UI: a start publishes an inbox the network lacks" "$STAGE/ui/src/v2/owner.rs" \
    '    if on_network {
        return Ok(());
    }' '    if on_network || true {
        return Ok(());
    }' \
    "tests:an_inbox_whose_create_reply_never_reached_a_page_is_published_later" ui_v2_flow_tests
guard "inbox v2 UI: the page warns from the delegate's note of another node" "$STAGE/ui/src/v2/owner.rs" \
    '            if foreign(state.owner.version, rec) {' \
    '            if state.owner.version > rec.max_version {' \
    "tests:another_nodes_record_is_still_warned_about_after_this_node_signs_past_it" ui_v2_flow_tests
guard "inbox v2 UI: an archive that kept the drained copy says so" "$STAGE/ui/src/v2/owner.rs" \
    'remove_stored(r).await.map_err(|e| (true, e))' 'remove_stored(r).await.map_err(|e| (false, e))' \
    "tests:an_archive_that_could_not_remove_the_drained_copy_says_so" ui_v2_flow_tests
guard "inbox v2 UI: deleting a v2 message removes its kept and archived copies" "$STAGE/ui/src/v2/owner.rs" \
    '    let r = row(id).ok_or("this message is not loaded")?;
    crate::local_state::delete_message_after_copies(' \
    '    let r = row(id).ok_or("this message is not loaded")?;
    if true {
        return remove_stored(r).await;
    }
    crate::local_state::delete_message_after_copies(' \
    "tests:a_deleted_v2_message_that_was_read_stays_gone_after_a_reload" ui_v2_flow_tests
guard "inbox v2 UI: a v2 delete marks the message deleted only after its drained copy went" "$STAGE/ui/src/v2/owner.rs" \
    '    crate::local_state::delete_message_after_copies(alias, id, async || {
        remove_stored(r).await.map_err(Into::into)
    })
    .await
    .map_err(|e| e.to_string())' \
    '    crate::local_state::delete_message(alias, id)
        .await
        .map_err(|e| e.to_string())?;
    remove_stored(r).await' \
    "tests:a_v2_delete_that_could_not_remove_the_drained_copy_can_be_retried" ui_v2_flow_tests
guard "inbox v2 UI: a request with no answer keeps its turn for its late answer" "$STAGE/ui/src/v2/net.rs" \
    '                    if self.owed {' '                    if self.owed && false {' \
    "tests:a_late_answer_is_the_timed_out_requests_and_the_next_waits_for_it" ui_net_tests
guard "ghost keys: a vault request with no answer keeps the turn for its late answer" "$STAGE/ui/src/ghostkeys.rs" \
    '                    *l.borrow_mut() = Some(Owed {
                        rx: Some(rx),
                        until,
                    })' \
    '                    let _ = (l, rx, until);' \
    "tests:a_late_vault_answer_is_never_the_next_requests" ui_ghostkeys_node_tests
guard "inbox v2 UI: an archived v2 message keeps its sender's address" "$STAGE/ui/src/app.rs" \
    '    crate::address::full_address(label.as_deref(), &from.0)' \
    '    let _ = (label, from);
    msg.from.to_string()' \
    "tests:an_archived_v2_senders_address_resolves_for_a_reply" ui_v2_sender_tests
guard "inbox v2 UI: a deleted identity's start loop stops" "$STAGE/ui/src/v2/owner.rs" \
    'Some(g) if STARTED.with(' 'Some(g) if false && STARTED.with(' \
    "tests:deleting_an_identity_during_startup_stops_its_loop" ui_v2_unit_tests
guard "inbox v2 UI: a ledger entry that does not decode fails the read" "$STAGE/ui/src/v2/contacts.rs" \
    '            Ok((PassId(id), entry))
        })
        .collect()' \
    '            Ok((PassId(id), entry))
        })
        .filter(Result::is_ok)
        .collect()' \
    "tests:an_undecodable_ledger_entry_fails_the_read" ui_v2_unit_tests
guard "inbox v2 UI: settings that do not decode are not an empty accepted list" "$STAGE/ui/src/v2/queue.rs" \
    'serde_json::from_slice(body).map_err(|_| unreadable())?;' \
    'serde_json::from_slice(body).unwrap_or_else(|_| serde_json::json!({}));' \
    "tests:accepting_over_unreadable_settings_changes_nothing" ui_v2_unit_tests
guard "inbox v2 UI: a drained message that does not decode is counted" "$STAGE/ui/src/v2/owner.rs" \
    'let unreadable = items.len() - mail.len();' 'let unreadable = 0;' \
    "tests:an_undecodable_drained_message_is_counted" ui_v2_unit_tests

ut "a silent predecessor does not delay the list" "$STAGE/ui/src/app/identity_store.rs" \
    '    listing.await;
    walk.await;' \
    '    walk.await;
    listing.await;' \
    a_silent_predecessor_does_not_delay_the_list
ut "the hold-back is three loads" "$M/legacy_delegates.rs" \
    'pub(crate) const HOLD_BACK_LOADS: u32 = 3;' \
    'pub(crate) const HOLD_BACK_LOADS: u32 = 1;' \
    the_limits_are_the_documented_numbers,scenario_three_empty_loads_hold_back_and_the_fourth_releases
ut "the back-off is one load in ten" "$M/mod.rs" \
    'const BACKED_OFF_ONE_LOAD_IN: u8 = 10;' \
    'const BACKED_OFF_ONE_LOAD_IN: u8 = 2;' \
    the_back_off_runs_one_load_in_ten

# Scrub. Each check, removed, fails a test where it alone was holding.
S="$M/scrub.rs"
ut "scrub reaches a user whose journal never completes" "$S" \
    '    if targets.is_empty() {' \
    '    if targets.is_empty() || !status.is_complete() {' \
    scenario_the_usual_user_is_scrubbed
ut "scrub never takes a started row as clear" "$M/legacy_delegates.rs" \
    '.is_some_and(|row| !row.started)' \
    '.is_some()' \
    a_started_row_is_never_clear
ut "scrub wants the whole count of absent answers" "$M/legacy_delegates.rs" \
    '.is_some_and(|answers| *answers >= HOLD_BACK_LOADS)' \
    '.is_some_and(|answers| *answers >= 1)' \
    an_absence_short_of_the_count_is_not_clear
ut "a standing row must answer the same way at scrub time" "$S" \
    '&& !(adapter.absence_stands(entry) && adapter.holds_nothing(entry).await)' \
    '&& !adapter.absence_stands(entry)' \
    a_standing_row_must_answer_the_same_way_now
ut "a silent local-state row counts no absent answer" "$M/legacy_delegates.rs" \
    '        }
        LegacyReply::NoAnswer(_) => false,
    }
}

pub(crate) fn lineage_key' \
    '        }
        LegacyReply::NoAnswer(_) => true,
    }
}

pub(crate) fn lineage_key' \
    a_silent_row_is_not_clear
ut "an empty local-state row can stand as absent" "$M/legacy_delegates.rs" \
    'LocalState::try_from(bytes.as_slice()).is_ok_and(|mut state| {' \
    'LocalState::try_from(bytes.as_slice()).is_ok_and(|mut state| false && {' \
    a_row_that_answers_empty_stands_as_absent
ut "an identity row waits for its local-state row" "$S" \
    '    if !not_clear.is_empty() {' \
    '    if false && !not_clear.is_empty() {' \
    an_identity_row_waits_for_its_local_state_row
ut "a rejected item blocks scrub" "$S" \
    '    if rejected > 0 {' \
    '    if rejected > u32::MAX - 1 {' \
    a_rejected_item_blocks
ut "an orphan blocks scrub" "$S" \
    '    if !orphans.is_empty() {' \
    '    if orphans.len() == usize::MAX {' \
    an_orphan_blocks
ut "an unmappable entry blocks scrub" "$S" \
    '    if refused > 0 {' \
    '    if refused == usize::MAX {' \
    an_undecodable_identity_blocks
ut "an id that never landed blocks scrub" "$S" \
    'if !imported && !moved && !snapshot.contains(&snapshot_entry(key, &id16(&[value]))) {' \
    'if !imported && !moved && !snapshot.contains(&snapshot_entry(key, &id16(&[value]))) && ids == u32::MAX {' \
    an_item_that_never_arrived_blocks
ut "a user deletion passes by the snapshot" "$S" \
    'if !imported && !moved && !snapshot.contains(&snapshot_entry(key, &id16(&[value]))) {' \
    'if !imported && !moved {' \
    a_user_deletion_after_import_does_not_block
ut "an unreadable item is not a deletion" "$S" \
    'let imported = is_import_of(store, key, value, identities).await?;' \
    'let imported = snapshot.contains(&snapshot_entry(key, &id16(&[value]))) || is_import_of(store, key, value, identities).await?;' \
    an_unreadable_record_is_not_a_deletion
ut "a default build has scrub off" "$S" \
    '    None => false,
};' \
    '    None => true,
};' \
    a_default_build_cannot_reach_a_delete
ut "a build without the flag stops before anything" "$S" \
    '    if !BUILT_IN {' \
    '    if false {' \
    a_default_build_cannot_reach_a_delete
ut "the snapshot holds the value as well as the id" "$S" \
    '    entry[ID_BYTES..].copy_from_slice(value_hash);' \
    '    let _ = value_hash;' \
    an_item_changed_since_the_import_blocks,a_contact_changed_since_the_import_blocks,a_deleted_item_whose_row_then_changed_blocks
ut "an id alone is not the current import" "$S" \
    'return Ok(stored.body.as_slice() == value);' \
    'return Ok(true);' \
    an_item_changed_since_the_import_blocks,a_contact_changed_since_the_import_blocks
ut "the snapshot takes what the walk read" "$S" \
    'if let Some(read) = outcome.read_rows.get(&generation) {' \
    'if let Some(read) = outcome.read_rows.get(&u32::MAX) {' \
    an_older_copy_of_a_newer_item_does_not_block
ut "a late snapshot takes only what still equals the import" "$S" \
    'if is_import_of(store, &key, value, identities).await? {' \
    'if present(store, &key, identities).await? {' \
    a_late_snapshot_does_not_take_a_changed_setting
ut "the snapshot records only a value the delegate holds" "$S" \
    '                    || holds_now(store, &decoded, hash, settings.as_deref(), identities).await?' \
    '                    || present(store, &decoded, identities).await?' \
    a_silent_newer_row_answering_late_with_newer_text_blocks,a_resumed_row_that_an_old_tab_edited_blocks
ut "what the walk wrote is recorded as landed" "$S" \
    '                    || landed
' \
    '' \
    an_item_the_page_changed_after_the_walk_wrote_it_does_not_block
ut "landed means this value, not this key" "$S" \
    'let landed = outcome.landed.contains(&(generation, key.clone(), *hash));' \
    'let landed = outcome.landed.iter().any(|(g, k, _)| *g == generation && k == key);' \
    a_second_value_of_one_key_did_not_land
ut "an older copy of a newer item is recorded" "$S" \
    '                if newer
' \
    '                if false
' \
    an_older_copy_of_a_newer_item_does_not_block
ut "a differing KEM key blocks" "$S" \
    '    if mismatched > 0 {' \
    '    if false {' \
    a_row_whose_kem_seed_differs_from_the_delegates_blocks
ut "a message names the identity it belongs to" "$S" \
    '        PairKey::Message { owner, .. } => Some(*owner),' \
    '        PairKey::Message { .. } => None,' \
    a_message_or_settings_pair_alone_names_the_owner
ut "identity settings name the identity they belong to" "$S" \
    'PairKey::Identity(addr) | PairKey::Flags(addr) | PairKey::IdentitySettings(addr) => {' \
    'PairKey::Identity(addr) | PairKey::Flags(addr) => {' \
    a_message_or_settings_pair_alone_names_the_owner
ut "the build marker is chosen by the flag" "$S" \
    'const BUILD_MARKER: &str = if BUILT_IN {' \
    'const BUILD_MARKER: &str = if true {' \
    the_build_marker_is_there_only_with_scrub
ut "the snapshot is written as a row resolves" "$S" \
    '    write_snapshots(store, &mut adapter, &unrecorded, outcome, &identities).await?;' \
    '    if pending.is_empty() {
        write_snapshots(store, &mut adapter, &unrecorded, outcome, &identities).await?;
    }' \
    a_deletion_on_the_second_load_does_not_block
ut "a cleared identity row keeps its alias table" "$S" \
    '                keep_alias_table(store, adapter, entry).await?;' \
    '                let _ = keep_alias_table::<S, T>;' \
    a_row_that_returns_after_its_identity_row_went_is_filed
ut "the walk uses a kept alias table" "$M/legacy_delegates.rs" \
    'let table = self.kept_tables.get(&entry.generation).cloned().or(table);' \
    'let table = table.or(None);' \
    a_row_that_returns_after_its_identity_row_went_is_filed
ut "one empty load does not finish a row" "$S" \
    '            if answers >= EMPTY_LOADS {' \
    '            if answers >= 1 {' \
    a_row_needs_two_loads_of_empty_answers
ut "a row with something in it starts the count again" "$S" \
    'let answers = if deleted { 1 } else { before + 1 };' \
    'let answers = before + 1;' \
    a_resumed_row_is_finished_only_by_two_empty_loads_in_a_row
ut "identity rows wait for local state to be finished" "$S" \
    '            if mail_left {' \
    '            if mail_left && false {' \
    a_row_needs_two_loads_of_empty_answers
ut "a row is read again before its first delete" "$S" \
    'if adapter.reread(entry).await != Some(passed.as_slice()) {' \
    'if adapter.reread(entry).await.is_none() {' \
    a_row_changed_just_before_its_first_delete_is_left
ut "not being listed is not a deletion" "$S" \
    '            ledger.deleted_identities.contains(&addr)' \
    '            true' \
    an_identity_that_is_only_unlisted_blocks
ut "a deletion on record needs no backup" "$S" \
    '            ledger.deleted_identities.contains(&addr)' \
    '            false' \
    an_identity_the_user_deleted_does_not_block
ut "read marks with no identity hold nothing" "$M/legacy_delegates.rs" \
    '(alias.read.is_empty() || ownerless)' \
    'alias.read.is_empty()' \
    read_marks_with_no_identity_hold_nothing
ut "a discard takes only what was shown" "$M/orphans.rs" \
    'if group.items.iter().any(|(id, _)| *id == orphan.item.id) {' \
    'if !group.items.is_empty() {' \
    a_discard_takes_only_what_was_shown
ut "a discard is recorded" "$M/orphans.rs" \
    '            l.moved.push(id.clone());' \
    '            let _ = &l.moved;' \
    discarded_orphans_do_not_block
ut "a journal that failed to store blocks scrub" "$S" \
    '.is_some_and(|r| r.journal_error.is_some());' \
    '.is_some_and(|_| false);' \
    a_journal_that_was_not_stored_blocks
ut "a kept key that is no position stops the row" "$S" \
    'positions.map(|k| k.parse()).collect();' \
    'positions.filter_map(|k| k.parse().ok()).map(Ok).collect();' \
    a_kept_key_that_is_not_a_position_stops_the_row
guard "a finished deletion is recorded" "$STAGE/ui/src/app/identity_store.rs" \
    '        record_deletion(&mut crate::migration::PageStore, addr).await;' \
    '        let _ = record_deletion::<crate::migration::PageStore>;' \
    "tests:a_finished_deletion_is_recorded" ui_local_tests
ut "an unreadable identity is not a deletion" "$S" \
    'Reply::Status(status) if status.unreadable_identities == 0 => {}' \
    'Reply::Status(status) if status.unreadable_identities < u32::MAX => {}' \
    an_unreadable_record_is_not_a_deletion
ut "a moved orphan is recorded" "$M/orphans.rs" \
    '            l.moved.push(id.clone());' \
    '            let _ = &l.moved;' \
    an_orphan_moved_before_the_snapshot_does_not_block
ut "an imported backup time is not a backup" "$S" \
    'Ok(at.zip(since).is_some_and(|(at, since)| at > since))' \
    'Ok(at.zip(since).is_some())' \
    an_imported_backup_time_does_not_count
ut "every identity being scrubbed is backed up" "$S" \
    'let count = unprotected(store, scrubbed.collect(), ledger, identities).await?;' \
    'let count = unprotected(store, scrubbed.take(0).collect(), ledger, identities).await?;' \
    an_identity_the_ledger_does_not_list_needs_a_backup_too
ut "local state is cleared before identities" "$S" \
    '    local.into_iter().chain(identities).collect()' \
    '    identities.into_iter().chain(local).collect()' \
    scenario_local_state_is_cleared_before_identities
ut "a failed row forgets the empty loads it had counted" "$S" \
    '        let Some(deleted) = clear_row(adapter, entry).await else {
            update_ledger(store, |l| {
                l.scrub_empty.remove(&generation);
            })
            .await?;' \
    '        let Some(deleted) = clear_row(adapter, entry).await else {' \
    a_failed_row_starts_its_empty_loads_again
ut "a backup at the migration start is not after it" "$S" \
    'is_some_and(|(at, since)| at > since)' \
    'is_some_and(|(at, since)| at >= since)' \
    a_backup_stamped_at_the_migration_start_does_not_count
ut "a missing snapshot chunk blocks" "$S" \
    '            let chunk = chunk.ok_or(Blocker::NoSnapshot)?;' \
    '            let Some(chunk) = chunk else { continue };' \
    a_missing_snapshot_chunk_blocks
ut "a backup made before a late snapshot does not block" "$S" \
    '            fields.remove("last_backup_at");' \
    '            let _ = fields;' \
    a_snapshot_written_late_takes_what_still_equals_the_import
ut "only last_backup_at is left out of a settings comparison" "$S" \
    '            fields.remove("last_backup_at");' \
    '            fields.clear();' \
    a_late_snapshot_does_not_take_a_changed_setting
ut "a cleared row is not cleared again" "$S" \
    '.filter(|e| ledger.scrubbed.get(&e.generation) != Some(&true))' \
    '.filter(|e| ledger.scrubbed.get(&e.generation) != Some(&false) || true)' \
    a_row_needs_two_loads_of_empty_answers
ut "a row counts as cleared only once a re-read shows it" "$S" \
    'matches!(left, Some(Ok(requests)) if requests.is_empty())' \
    'matches!(left, Some(Ok(_)))' \
    a_delete_that_did_not_take_leaves_the_row_unfinished
ut "only a row whose clearing began may read empty" "$S" \
    'if ledger.scrubbed.contains_key(&generation)' \
    'if generation != u32::MAX' \
    a_row_that_imported_and_reads_empty_blocks
ut "the slowdown is one load in four" "$M/mod.rs" \
    'const SLOWED_ONE_LOAD_IN: u8 = 4;' \
    'const SLOWED_ONE_LOAD_IN: u8 = 10;' \
    the_slowdown_runs_one_load_in_four
ut "one young row keeps the walk going" "$M/mod.rs" \
    '    let slowed = pending.iter().all(|p| {' \
    '    let slowed = pending.iter().any(|p| {' \
    one_young_row_keeps_the_walk_going_and_either_cause_slows_it
ut "either cause slows the walk" "$M/mod.rs" \
    '            && (p.absent_streak >= ABSENT_WALKS_BEFORE_BACKING_OFF
                || p.attempts >= SILENT_WALKS_BEFORE_SLOWING)' \
    '            && (p.absent_streak >= ABSENT_WALKS_BEFORE_BACKING_OFF
                && p.attempts >= SILENT_WALKS_BEFORE_SLOWING)' \
    one_young_row_keeps_the_walk_going_and_either_cause_slows_it
ut "a lost swap is retried" "$M/successor.rs" \
    'is_conflict(&e) && attempt + 1 < CAS_ATTEMPTS => attempt += 1,' \
    'is_conflict(&e) && false => attempt += 1,' \
    a_merged_write_retries_a_lost_swap_three_times
ut "a conflict on a create is not a stored item" "$M/successor.rs" \
    '            Ok(None) => ItemWrite::retryable(format!("not stored after {conflict}")),' \
    '            Ok(None) => ItemWrite::written(),' \
    scenario_a_false_conflict_is_not_a_stored_item_for_any_kind
ut "NotFound asks the identity list" "$M/successor.rs" \
    '                Ok(Reply::Identities(list)) if list.iter().all(|i| i.addr != owner)' \
    '                Ok(Reply::Identities(_))' \
    scenario_not_found_for_a_listed_identity_is_retried

ut "a keyless error goes to nobody when two requests wait" "$M/node.rs" \
    '        _ => None,
    }
}

/// Offer a node delegate error' \
    '        _ => waiting.first().cloned(),
    }
}

/// Offer a node delegate error' \
    an_error_is_attributed_to_one_waiter_or_to_none

# A rename that still compiles: only the pinned bytes can catch it. (A new
# variant is caught earlier, by the wildcard-free match in golden.rs, at
# compile time.)
# A regression that takes a second edit: `also file old new guard ...`.
also() {
    local file="$1" old="$2" new="$3" keep
    shift 3
    if [ "$LIST" -eq 1 ]; then
        "$@"
        return
    fi
    keep="$(mktemp "$STAGE/also.XXXXXX")"
    cp "$file" "$keep"
    if ! replace "$file" "$old" "$new"; then
        # The second edit did not apply, so the guard below would test half a
        # regression: count it as a failure instead of running it.
        echo "not ok - $*: its second edit did not apply"
        failures=$((failures + 1))
        mv "$keep" "$file"
        return
    fi
    "$@"
    mv "$keep" "$file"
}
source "$ROOT/scripts/check-guards-fail-jobs.sh"
source "$ROOT/scripts/check-guards-fail-inbox.sh"

guard "protocol encoding is pinned" "$STAGE/protocol/src/lib.rs" \
    'pub enum FailureCode {
    NotFound,' 'pub enum FailureCode {
    #[serde(rename = "Missing")]
    NotFound,' "tests:golden_every_variant_encodes_to_its_pinned_bytes" protocol_tests
guard "release.sh runs the freeze gate" "$STAGE/scripts/release.sh" \
    '"$REPO_ROOT/scripts/check-release-freeze.sh"
' 'true
' "not ok - release.sh runs the gate" freeze_tests
guard "the production publish task runs the freeze gate" "$STAGE/Makefile.toml" \
    'dependencies = ["check-release-freeze", "sign-webapp", "check-webapp-scrub", "verify-published-contract"]' \
    'dependencies = ["sign-webapp", "check-webapp-scrub", "verify-published-contract"]' \
    "not ok - publish-email does not run check-release-freeze first" freeze_tests
guard "the release check reads the build" "$STAGE/scripts/check-release-scrub.sh" \
    'if ! grep -a -q -F -- "$MARKER" "$file"; then' 'if false; then' \
    "not ok - a build without the marker is refused" scrub_release_tests
guard "a production publish checks the build for scrub" "$STAGE/Makefile.toml" \
    '"sign-webapp", "check-webapp-scrub", "verify-published-contract"' \
    '"sign-webapp", "verify-published-contract"' \
    "not ok - publish-email does not check the build after building it" scrub_release_tests
guard "the production publish sets the flag" "$STAGE/Makefile.toml" \
    'FREENET_MAIL_SCRUB=1 cargo make publish-production-flow' \
    'cargo make publish-production-flow' \
    "not ok - publish-production does not set the flag" scrub_release_tests
guard "release.sh tests a build that sends as a release does" "$STAGE/scripts/release.sh" \
    '    cargo make test-e2e-inbox-v2' '    cargo make test-e2e-real-node' \
    "not ok - release.sh does not test sending the way a release sends" scrub_release_tests
guard "release.sh goes through that publish" "$STAGE/scripts/release.sh" \
    'cargo make publish-production
PUBLISHED=1' \
    'cargo make publish-production-flow
PUBLISHED=1' \
    "not ok - release.sh does not publish through publish-production" scrub_release_tests
guard "the legacy real-node task builds with scrub" "$STAGE/Makefile.toml" \
    'FREENET_MAIL_SCRUB=1 FREENET_MAIL_SCRUB_ISO=1 FREENET_ISO_GW_PORT="$GW_PORT" cargo make publish-email-iso' \
    'FREENET_ISO_GW_PORT="$GW_PORT" cargo make publish-email-iso' \
    "not ok - test-e2e-legacy-migration does not build with the flag, for the harness's nodes" scrub_release_tests
guard "the legacy real-node task checks its build" "$STAGE/Makefile.toml" \
    '# The build that was published has scrub: the marker survived dx and wasm-opt.
bash "$ROOT/scripts/check-release-scrub.sh"' \
    '' \
    "not ok - test-e2e-legacy-migration does not check the build it published" scrub_release_tests
guard "the default real-node task checks its build is refused" "$STAGE/Makefile.toml" \
    '    *"has scrub off"*) ;;' \
    '    *) ;;' \
    "not ok - test-e2e-real-node does not check that the default build is refused" scrub_release_tests
guard "a test signing refuses a build with scrub" "$STAGE/Makefile.toml" \
    'if [ "${FREENET_MAIL_SCRUB_ISO:-}" != "1" ]; then
    "$ROOT/scripts/check-release-scrub.sh" --absent
fi' \
    '' \
    "not ok - a test publish does not refuse a build with scrub in it" scrub_release_tests
guard "a test publish refuses a build with scrub" "$STAGE/Makefile.toml" \
    '# Whatever the environment says, a build with scrub never goes here.
# The probe and test-master opt-ins are for the harness'"'"'s own nodes, and this
# publish is not one.
env -u FREENET_E2E_PROBE_ISO -u FREENET_TEST_GHOST_ISO "$ROOT/scripts/check-release-scrub.sh" --absent' \
    '' \
    "not ok - a test publish does not refuse a build with scrub in it" scrub_release_tests
guard "the absent check reads the build" "$STAGE/scripts/check-release-scrub.sh" \
    '        if grep -a -q -F -- "$MARKER" "$file"; then' \
    '        if false; then' \
    "not ok - a test publish refuses a build with the marker" scrub_release_tests
guard "the marker is written once" "$STAGE/ui/src/migration/scrub.rs" \
    '    crate::log::info(BUILD_MARKER);' \
    '    crate::log::info("freenet-mail:scrub-built-in");' \
    "not ok - the marker is not written once in the branch the flag selects" scrub_release_tests
guard "the probe marker is written once" "$STAGE/ui/src/jobs.rs" \
    '    crate::log::info(PROBE_MARKER);' \
    '    crate::log::info("freenet-mail:e2e-probe-built-in");' \
    "not ok - the probe marker is not chosen by the feature and logged under it" scrub_release_tests
guard "the probe marker is logged only under the feature" "$STAGE/ui/src/jobs.rs" \
    '    #[cfg(feature = "e2e-probe")]
    crate::log::info(PROBE_MARKER);' \
    '    crate::log::info(PROBE_MARKER);' \
    "not ok - the probe marker is not chosen by the feature and logged under it" scrub_release_tests
guard "the probe marker is chosen by the feature" "$STAGE/ui/src/jobs.rs" \
    'pub(crate) const PROBE_MARKER: &str = if cfg!(feature = "e2e-probe") {' \
    'pub(crate) const PROBE_MARKER: &str = if true {' \
    "tests:the_probe_marker_is_there_only_with_the_feature" ui_jobs_tests
guard "a publish refuses the probe" "$STAGE/scripts/check-release-scrub.sh" \
    '    if grep -a -q -F -- "$PROBE_MARKER" "$file" \' '    if false \' \
    "not ok - a production build with the probe is refused" scrub_release_tests
guard "the probe is allowed only where the background proof says so" "$STAGE/scripts/check-release-scrub.sh" \
    '[ "$ABSENT" -eq 1 ] && [ "${FREENET_E2E_PROBE_ISO:-}" = "1" ]' '[ "$ABSENT" -eq 1 ]' \
    "not ok - a test publish refuses a build with the probe" scrub_release_tests
guard "a build with its own delegate counts as a probe build" "$STAGE/ui/Cargo.toml" \
    'built-delegate = ["e2e-probe"]' 'built-delegate = []' \
    "not ok - a build with its own delegate is not refused as a probe build" scrub_release_tests
guard "the kept real-node tests run with a release's delegate" "$STAGE/Makefile.toml" \
    'npx playwright test inbox-v2-live.spec.ts live-state.spec.ts ' 'npx playwright test inbox-v2-live.spec.ts ' \
    "not ok - the real-node tests that need no v0.2.x sending do not run with a release's delegate" scrub_release_tests
guard "a release refuses a build that sends the v0.2.x way" "$STAGE/scripts/check-release-scrub.sh" \
    'if [ "$v1_send" -eq 1 ]; then exit 1; fi' '' \
    "not ok - a production build that sends the v0.2.x way is refused" scrub_release_tests
guard "a release refuses a delegate that hands out a signing seed" "$STAGE/scripts/check-release-scrub.sh" \
    '[ "$ABSENT" -eq 0 ] && grep -a -q -F -- "$DELEGATE_MARKER" "$file"' 'false' \
    "not ok - a production build whose delegate has v1-transition is refused" scrub_release_tests
guard "only the feature sends the v0.2.x way" "$STAGE/ui/src/v2/mod.rs" \
    'pub(crate) const V1_SEND: bool = cfg!(all(feature = "v1-transition", feature = "use-node"));' \
    'pub(crate) const V1_SEND: bool = cfg!(feature = "use-node");' \
    "not ok - the v0.2.x send marker is not chosen by the feature and logged under it" scrub_release_tests
guard "the freeze override needs the test flag" "$STAGE/scripts/check-release-freeze.sh" \
    'if [ "${RELEASE_FREEZE_TEST:-}" = "1" ]; then' 'if true; then' \
    "not ok - RELEASE_FREEZE_FILE without the test flag does not lift the freeze" freeze_tests
if [ "$WASM" -eq 1 ]; then
    guard "the frozen delegate is the source's build" "$D/store.rs" \
        'pub const MAX_PENDING_PROMPTS: usize = 4;' 'pub const MAX_PENDING_PROMPTS: usize = 5;' \
        'FAIL: published-contract/wasm/v2/mail_delegate is not what' frozen_delegate_check
    guard "the frozen inbox is the source's build" "$STAGE/contracts/inbox-v2/src/merge.rs" \
        'per_pass: 8,' 'per_pass: 9,' \
        'FAIL: published-contract/wasm/v2/inbox_v2 is not what' frozen_inbox_check
    guard "inbox v2: a contract build with the test seam does not compile" "$STAGE/contracts/inbox-v2/Cargo.toml" \
        'default = ["freenet-main-contract"]' 'default = ["freenet-main-contract", "plausible-mutants"]' \
        'the plausible-mutants test seam is not part of the contract' frozen_inbox_check
    # The release guard's own tests build real WASM and show each refusal,
    # including each of its two feature checks alone.
    if [ "$LIST" -eq 1 ]; then
        # Its tests build the delegate for real, so it is the delegate's guard.
        other_shard "release guard: refusals shown on real builds" \
            || list_item "release guard: refusals shown on real builds" \
                "$STAGE/delegates/mail-delegate/Cargo.toml" release_guard
    elif ! other_shard "release guard: refusals shown on real builds"; then
        if [ "$ANCHORS" -eq 1 ]; then
            # It runs a command (real WASM builds) and edits nothing, so it
            # has no mutation anchor to check; anchors mode builds nothing,
            # and the count of guards checked leaves it out.
            echo "skip - release guard: refusals shown on real builds (runs builds; no anchor)"
        else
            GUARDS_RUN=$((GUARDS_RUN + 1))
            if "$ROOT/scripts/check-release-delegate_test.sh" > "$STAGE/out" 2>&1; then
                echo "ok - release guard: refusals shown on real builds"
            else
                echo "not ok - release guard tests"
                cat "$STAGE/out"
                failures=$((failures + 1))
            fi
        fi
    fi
fi

[ "$LIST" -eq 1 ] && exit 0
if [ -n "$SHARD_N" ] && [ -z "${GUARD_ONLY:-}" ] && [ "$GUARDS_RUN" -eq 0 ]; then
    echo "shard $SHARD_I/$SHARD_N ran no guard: a shard that checks nothing must not pass"
    exit 1
fi

if [ "$ANCHORS" -eq 1 ]; then
    # Anchors mode built and ran nothing: it shows only that every mutation
    # still applies, not that any guard fails.
    [ "$failures" -eq 0 ] || { echo "$failures guard(s) have a mutation that no longer applies"; exit 1; }
    [ "$GUARDS_RUN" -gt 0 ] || { echo "no guard was checked"; exit 1; }
    echo "every mutation applies exactly once ($GUARDS_RUN checked; no guard was run)"
    exit 0
fi
[ "$failures" -eq 0 ] || { echo "$failures guard(s) did not fail as they should"; exit 1; }
echo "every guard fails when what it guards is broken"
