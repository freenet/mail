# Freenet Email — QA inventory

Single source of truth for what's tested and how. The `freenet-mail-qa`
skill (`.claude/skills/freenet-mail-qa/SKILL.md`) instructs agents to
read and update this file.

## Conventions

Status column:

- **auto** — covered by an automated test (offline Playwright, iso-harness
  Playwright, or Rust unit). Cell links to the spec and test title.
- **manual** — covered only by manual exercise. Recipe is in the
  "Manual recipe" column.
- **automatable** — manual today, but no infra blocker. Add to backlog.
- **blocked** — needs infra/feature work to automate (cite issue).

When you add or remove a test, update the matching row. When you fix a
manual gap by adding a test, flip status to `auto` and link the test.

## Suites

- **offline** — `ui/tests/email-app.spec.ts` + `ui/tests/threads.spec.ts`
  (#270). `--features example-data,no-sync`. No Freenet node. Run via
  `cargo make test-ui-playwright`.
- **iso** — `ui/tests/live-node.spec.ts`. Real `use-node` build against
  isolated 2-node net (`scripts/run-isolated-nodes.sh`). Run via `cargo
  make test-e2e-real-node`, which builds the UI with `v1-transition`: its
  sends go the v0.2.x way. Cross-node send tests gated on
  `FREENET_LIVE_E2E_SEND=1`. It cannot run while the UI embeds a
  frozen delegate, as it does since v0.3.0: until its tests move to the suites
  below, treat a row marked `auto` that cites only `iso:` as manual.
- **iso state**: `ui/tests/live-state.spec.ts`, real-node tests that need no
  v0.2.x sending: creating an identity and its backup, a node holding its own
  inbox, drafts, settings and a rename across reloads and tabs, an identity
  left at the recovery-key step, the identities page staying still while
  it loads, sent, read, archived and deleted mail across a reload, and an
  identity made under a deleted one's name. Run by
  `cargo make test-e2e-inbox-v2`.
- **inbox v2, offline** — `ui/tests/inbox-v2.spec.ts`: address and label
  parsing and warnings, the Ghost Key badge and its tier coming and going
  with the recipient's policy and the pass held, writing by name (an own
  identity, and a contact from v0.2.x who has no new inbox yet), first
  contact through the
  new-contacts queue and the reply by pass, an invite, the "active on
  another node" warning (`?v2-foreign-fixture`), archiving and deleting a
  drained message, a clean console. Runs with the offline suite. Both
  identities there are your own, so contact rows and revocation are covered
  by `ui/src/v2/flows.rs` (rust, real delegate) and the iso run below. The
  offline build keeps nothing across a reload, so that every copy of a
  deleted or archived message is gone after one is shown by
  `ui/src/v2/flows.rs`, which reloads the local state from the delegate.
- **inbox v2, iso** — `ui/tests/inbox-v2-live.spec.ts`, run by `cargo make
  test-e2e-inbox-v2` (two nodes, free ports, a build with the test Ghost
  Key master; a few minutes, up to about 25 when the drain waits for the
  rescan wake-up): the queue and accepting from it, passes both ways, an
  invite, revocation, RequireGhost refusing a sender with no proof and
  admitting one with a test-master proof, and a drain with every tab of the
  recipient closed.
- **inbox v2 Ghost Key and queue, offline**:
  `ui/tests/inbox-v2-ghost.spec.ts`: "Use Ghost Key" (consent once per
  key, the proof admitted by the offline inbox's checks), the picker and a
  key below the tier, a declined prompt and no key at send, "Get a Ghost
  Key" (`return_to`, `return_path`, the draft saved first and opened again
  by the route), and the new-contacts queue (full-queue tip, drop, accept;
  `?v2-queue-fixture`). The vault is the page's test vault
  (`test-ghost-master`), set through localStorage `fmail-ghostkeys-mock`.
  Not covered anywhere: a renewal reaching a contact (pass expiries are
  day-aligned, decision 17, so a test cannot shorten one; it travels as
  pass mail does), the real ghostkeys delegate on a node (its signatures
  name the production webapp, which a test publish is not, and the iso
  nodes have no vault), the vault's return link through the gateway's
  frame (the route is proven by setting the hash in the page), and the
  count of strangers' messages let go past 1024 (shown from the
  delegate's record, untested in the UI).
- **liveness** — `ui/tests/production-liveness.spec.ts`. Smoke against
  deployed gateway. Run via `scripts/smoke-test-production.sh`.
- **rust** — `cargo test -p freenet-email-ui` (and per-crate).

## Persistence is iso-only — offline cannot test reload round-trips

The **offline** suite (`example-data,no-sync`) has **no persistence
layer**. Messages live in an in-memory `inbox.messages` borrow
(`ui/src/app.rs`); on `page.reload()` the WASM app restarts, memory
wipes, and `load_example_messages` reseeds from scratch. Logout even
explicitly `.clear()`s the cache to force a reseed. So every offline
`page.reload()` test can only assert **identity-list** survival (#36) —
a sent/deleted/draft *message* cannot be re-asserted after reload
offline, because nothing persists it either way.

Consequence: **any "survives reload / across session" property is a
contract-state round-trip and is testable ONLY in the iso suite.** Do
NOT add an offline "persists after reload" test — it would be a
false-green (it passes on reseed, not on real persistence). The
sent→Drafts and deleted-returns bugs (#286) live exactly in this blind
spot.

Rule: a folder-mutating behavior (send / delete / archive / draft) may
be marked `auto` for its **across-reload** property only if a real
`test("…")` in `live-node.spec.ts` or `live-state.spec.ts` reloads and
re-asserts the folder state. In-session offline coverage is a separate, weaker row.

## Coverage matrix

### Identity & login

| Behavior | Status | Test / recipe |
|---|---|---|
| Create identity (alias input + reveal stage + confirm) | auto | offline: `renders with mock identities and create link`; iso state: `create identity → reload persists → backup leaves the sandbox`; also `legacy-migration.spec.ts` (last step) and `inbox-v2-live.spec.ts` |
| Identity surfaces without manual reload (#76) | auto | iso state: `create identity → reload persists → backup leaves the sandbox` |
| Recovery-key codec: format pinned, whitespace/CRLF and a capitalised prefix tolerated, over-length input rejected before decoding, truncation / substitution / wrong prefix / River token / v1 and v3+ JSON rejected with distinct errors, v2 JSON fixture and the old exporter's exact output still restore | auto | Rust unit: `app::backup_token::tests::*` (`fixed_test_vector`, `committed_v2_json_fixture_still_restores`, `backup_from_the_old_exporter_shape_parses`, `prefix_is_case_insensitive_but_payload_is_not`, `over_length_input_is_rejected_before_decoding`, …) |
| Restore form: paste + upload (.json,.txt), Restore disabled until input parses; paste box has autocomplete/autocorrect/spellcheck/autocapitalize off | auto | offline: `offers paste + upload, with Restore disabled until input parses` |
| Restore form: bad paste shows inline error; capitalised, wrapped paste enables Restore | auto | offline: `pasting a recovery key enables Restore; a bad paste shows an error` |
| Restore form: typing by hand isn't flagged until the key could be complete (shown on blur); impossible characters flagged at once; select-all + paste counts as a paste (inputType) | auto | offline: `typing a key by hand doesn't flag it as wrong before it could be complete`, `select-all + paste of a same-length bad key is checked at once, not treated as typing`; unit: `may_be_incomplete_only_for_inputs_typing_could_finish`, `typed_edit_classification` |
| Restore from uploaded v2 JSON file: same fingerprint as the recovery key, picker cleared, switching to a pasted key drops the file's alias but keeps a description the user edited (provenance per field), restored row appears with that fingerprint | auto | offline: `restores from an uploaded v2 JSON file, matching the recovery key` |
| Settings → Account → Restore opens the restore form over an open inbox; cancelling or restoring returns to that inbox | auto | offline: `Restore in Settings opens the form, and closing it returns to the inbox` |
| v1 JSON backup rejected with a visible error | auto | offline: `an old v1 JSON backup is rejected with a visible error` |
| Restoring keys already on this device is refused with the existing alias named | auto | offline: `restoring a key that is already on this device says so instead of duplicating it` |
| Backup panel (identity row): masked by default (payload absent from text and accessibility tree until Show key, and again after hiding), fixed-label toggle with aria-pressed, Copy reports truthfully and the clipboard holds the key, "I've saved it" stamps Last backup | auto | offline: `identity row: masked key, copy, reveal, confirm, and the stamp lands` (reads the clipboard back in Chromium) |
| Backup modal: a drag that ends on the backdrop doesn't close it; a backdrop click does | auto | offline: `a press inside the dialog that ends on the backdrop doesn't close it` |
| Discard while a copy is still in flight (slow Clipboard API) still shows the "key already left the browser" warning | auto | offline: `Discard while a copy is still in flight warns as if it had landed` |
| Copies that settle after the discard dialog unmounted the panel: a failed one leaves no stale warning; a later failed copy can't clear an earlier one still in flight, and a late success still counts | auto | offline: `a copy that fails after the discard dialog unmounted the panel doesn't leave a stale warning`, `a later failed copy can't clear the warning for an earlier copy still in flight`; unit: `copy_tracker_*` |
| Download gap is app-wide: a second identity's download within 2s is refused with a "wait a moment" notice (not silently dropped by the gateway, not reported as a failure), then succeeds | auto | offline: `the download gap is app-wide: a second key within 2s is refused, not silently lost`; unit: `download_gap_applies_since_the_last_download` |
| Copy failure (execCommand false + Clipboard API rejected): "Couldn't copy", button not "Copied", not counted as exported | auto | offline: `when copying fails, the panel says so and doesn't count it as exported` |
| Create flow: confirm then create → no backup banner; copy without confirming → banner; copy arms the discard warning | auto | offline: `create flow: confirming the backup before creating clears the Settings banner`, `create flow: copying without confirming leaves the identity not backed up`; unit: `backup_stamp_after_create_only_when_backed_up` |
| Create flow: a create that fails on the node is not stamped as backed up | manual (iso) | The stamp is recorded only after `create_alias_api_call` succeeds (`api.rs`). To exercise: stop the node after Generate, confirm "I've saved it", click Continue, see the "Couldn't save identity" toast; restart and create again under the same alias without confirming; Settings must show "not backed up". |
| Settings backup: panel scrolls into view (and back on a second click); downloaded .txt holds exactly the key; download alone doesn't clear "not backed up"; confirm does | auto | offline: `settings: Back up now opens the panel; download alone isn't a backup; confirming is` |
| Settings: switching identity closes the panel and can't mark the other identity backed up | auto (desktop) | offline: `settings: switching identity closes the panel and can't mark the other identity` (skipped on mobile: switcher is desktop-only) |
| Settings after an identity switch shows and edits the NEW identity's settings (backup state, signature; an edit doesn't copy the old identity's record) | auto (desktop) | offline: `settings: after switching identity, the screen shows and edits the NEW identity's settings` |
| Clipboard/download relays reach a same-origin shell and nothing reaches a shell on another origin; a relayed download says "asked Freenet to save", not "Downloading" | auto | offline: `a same-origin shell receives the clipboard and download relays`, `a shell on another origin receives nothing` (stand-in shell page) |
| Backup panel inside the real sandboxed gateway iframe: copy outcome + .txt download via shell proxy | auto (iso) | iso state: `create identity → reload persists → backup leaves the sandbox` (step 5) |
| Copy into a real password manager (1Password / Bitwarden / KeePassXC / browser), then paste back into Restore | manual | On a published build, open an identity's ↓ panel, Copy, paste into a new password-manager entry named with the suggested title, then Restore → paste from the manager. Fingerprint must match. Repeat in Firefox and Safari: the copy path differs per browser (execCommand vs shell proxy), and only Chromium runs in CI. |
| Backup → restore round-trip (export, wipe, import, identity present) | manual | Copy the recovery key, log out / wipe node data, restore by pasting it, confirm alias + sent + drafts present |
| Rename identity in place | auto | offline: `renames an id-row in place and surfaces the new alias` |
| Refuses duplicate alias on rename | auto | offline: `refuses to rename to an alias that already exists` |
| Delete identity (confirm-modal + row removed) | auto + manual | iso state: `an identity made again under a deleted one's name shows none of its mail (#5)` covers the modal and the row. By hand: open IdentifiersList, click 🗑 on an id-row, type alias verbatim, click Delete identity, confirm row disappears and `Identity::get_alias()` no longer returns it. Inbox + AFT contracts remain on-chain (no on-chain delete primitive). |
| Delete identity refuses without exact alias match | manual | Open delete modal, type wrong alias, expect inline error "Type the alias exactly as shown to confirm." and no row removal. |
| Delete identity while logged in clears active id | manual | Open inbox, navigate back to IdentifiersList, delete the currently-active identity, confirm app falls back to the identifiers list and active selection is cleared. |
| Delete + regen identity (same alias) shows no old messages (#5) | auto | iso state: `an identity made again under a deleted one's name shows none of its mail (#5)` (a new address; one inbox row and nothing in Sent, at once and after a reload) |
| 3+ identities switch + sidebar fingerprint flips | auto (2 ids) / manual (3+) | offline: `fingerprint changes when switching identities` covers 2; 3+ via `cargo make dev-example` + create another + cycle |
| Switcher in Settings (popover open/close + active row) | manual | Open Settings, click ident switcher button, click a non-active row, verify identity context flipped |

### Contacts / address book

| Behavior | Status | Test / recipe |
|---|---|---|
| Share modal contains six-word fingerprint + `name@address` | auto | offline: `opens with six-word fingerprint, address, and copy button` |
| What Share gives works in "Add a contact" and "Import contact"; a v0.2.x address still imports; imported contacts survive a reload | auto | offline (`inbox-v2.spec.ts`): `what Share gives works in both contact forms`; iso: `inbox-v2-live.spec.ts`, `inbox v2 between two nodes` |
| Import contact: alias → resolves in compose | auto | offline: `import contact card → appears in contacts section → compose accepts alias` |
| Verify checkbox tick → badge flips to verified | auto | offline: `ticking the verify card flips the contact's badge to verified` |
| Verify button promotes unverified contact in place (#87) | auto | offline: `Verify button promotes an unverified contact in place` |
| `verify_on_send` blocks unverified-contact send (toast) | manual | Enable "Require known key to send" (off by default), import a contact without ticking verify, Send → expect "Recipient is not verified" toast, no Sent row |
| Rename contact: on the identities page and in Settings, Contacts; the new name finds the contact in compose and the old one does not; a taken name is refused; Reply and Resend on sent mail still go to the same person | auto | offline: `renames a contact in both contact lists`, and the last steps of `what Share gives works in both contact forms` (`inbox-v2.spec.ts`) for Resend; unit: the rename tests in `app::address_book` and `app::contact_store` (name clashes, refusals, and the name after a reload) |
| Delete contact | auto | offline: `import contact card → appears in contacts section → compose accepts alias` (its last step) |
| A stored contact that carries the key of your own identity is listed with only a Remove button | auto | offline (`inbox-v2.spec.ts`): `a contact that turns out to be your own identity can be removed` |
| Self-card in Contacts (own identity) | manual | Confirm own identity surfaces in Contacts with "you" indicator (or absent — verify intended behavior) |
| Contact import + reload + UpdateNotification stays sane (#198/#204) | auto | iso state: `sent mail stays in Sent, not Drafts, across a reload (#286, #204)` (imports, reloads, then sends; no panic and no unplaced update, but it does not show that a notification came); v0.2.x way, iso: `contact import + reload + UpdateNotification stays sane (#204)` |

### Inbox / message read flow

| Behavior | Status | Test / recipe |
|---|---|---|
| Inbox row click opens detail | auto | offline: `opens an email and shows content` |
| Click row stays as read (#106) | auto | iso state: `read, archived and deleted mail stays so across a reload, and Reply finds a renamed sender (#113, #286, #289)`; v0.2.x way, iso: `multi-round + read + archive across nodes` |
| Cards show timestamps + newest-first sort (#49) | auto | offline: `inbox cards show timestamps and sort newest-first` |
| Detail header full timestamp | auto | offline: `detail header shows full timestamp` |
| Detail verified badge (verif-known / verif-unknown / unverified) | auto | offline: `detail header shows verified badge for incoming message` |
| Search filter | manual | Send 3 messages with distinct subjects, type substring in sidebar Search, only matching rows visible |
| Quarantine unknown sender | manual | Toggle in Settings → Inbox, send from unknown sender, confirm a Quarantine folder appears with a count badge and the row lands there (not Inbox); verified senders stay in Inbox |
| Hide unsigned (privacy pref) | manual | Toggle, deliver pre-#51 message, confirm hidden |

### Threading (#270)

Offline coverage lives in `ui/tests/threads.spec.ts`, driven by the
seeded conversation in `ui/src/app.rs::load_example_messages` (thread
"example-thread-0001", subject "Lunch tomorrow?", 3 messages + 2
standalone). All rows below are `auto`.

| Behavior | Status | Test / recipe |
|---|---|---|
| Inbox list collapses a back-and-forth into one row with a count badge; standalone rows stay separate | auto | offline (`threads.spec.ts`): `collapses a back-and-forth into one row with a count badge, standalone rows stay separate` |
| Global threading on/off toggle (Settings → Appearance → Conversations, `FM_THREADING_ENABLED_TOGGLE`). On (default): inbox groups threads. Off: flat one-row-per-message list (no `+N` sender suffix, no count badge); thread-view picker becomes inert. Persists across sessions via `GlobalSettings.inbox.threading_enabled` (`#[serde(default = "default_true")]`). | manual | offline (`cargo make dev-example`): open address1 inbox → "Re: Lunch tomorrow?" shows "Mary +1" + badge "3". Settings → Appearance → toggle "Group messages into threads" off → back to mailbox → expect 5 flat rows, no badge. Gated in `app.rs` via `threads::group_flat` vs `group_into_threads`. |
| Clicking a thread group opens the threaded detail container | auto | offline (`threads.spec.ts`): `clicking the thread group opens the threaded detail container` |
| Nested view default-expands the last (leaf) message; collapsed nodes expand on click | auto | offline (`threads.spec.ts`): `default-expands the last message of the branch; collapsed nodes expand on click` |
| Nested view "in reply to" quote chip toggles the quoted excerpt | auto | offline (`threads.spec.ts`): `the 'in reply to' quote chip toggles` |
| Compact view default-expands only the newest message; clicking a row toggles it | auto | offline (`threads.spec.ts`): `default-expands only the newest message; clicking a row toggles it` |
| Reply within a thread stays in the same thread (no new top-level row); compose has no legacy "> " quote hack | auto | offline (`threads.spec.ts`): `reply keeps the conversation in the same thread (no new top-level row); compose body has no '> ' quote hack` |
| Thread grouping by thread_id / legacy subject+participant heuristic; depth capped at 4 | auto (rust) | `cargo test -p freenet-email-ui` — `app::thread_grouping_tests::*` (groups_by_thread_id, groups_legacy_by_heuristic_subject_and_participant, depth_computed_from_chain_and_capped, …) |
| **#287 (FIXED):** legacy two-party thread (no shared `thread_id`) shows BOTH sides, not one group per sender | auto | offline (`threads.spec.ts`): `a no-thread_id back-and-forth folds into ONE group carrying both senders`. Seeds a legacy "Picnic this weekend?" exchange onto address2. `group_into_threads` keys legacy mail by normalized-subject alone (was `subject\|SENDER`), so both sides merge. |
| **#310 (FIXED):** the user's own Sent reply folds back into the inbox thread as an `is-me` row (after a refresh the threaded view showed only the received side) | auto | offline (`threads.spec.ts`): `the user's own Sent reply folds into the inbox thread as an is-me row`. address2's Picnic reply is seeded into the Sent folder (NOT the inbox vec) so it can only appear via `folded_sent_rows` (subject-match path). Rust: `cargo test -p freenet-email-ui` — `app::sent_fold_tests::*` (is-me + read + threading carry-through; synthetic id offset above `SENT_FOLD_ID_BASE`; id stable per UUID). |
| Thread-component storybook: renders real `ThreadDetail`/`ThreadNested`/`ThreadCompact` from hand-built `ThreadGroup` props (not mailbox seeds); `.is-me` accent on own messages, depth-4 cap, Nested-vs-Compact per `?view=`; screenshots each story | auto | offline (`threads-storybook.spec.ts`): `sender-sent interleaved thread shows .is-me accents`, `deep-nest clamps at MAX_THREAD_DEPTH (depth-4)`, `Nested view rails + quote chips`, `Compact view one row per message`. Host is `example-data`-only + gated on `?story=` (`ui/src/app.rs::storybook`); zero surface in `use-node`. Open in-app via `cargo make dev-example` + `/?story=sender-sent-in-thread\|deep-nest\|nested-vs-compact[&view=compact]`. |

### Compose / send

| Behavior | Status | Test / recipe |
|---|---|---|
| Compose sheet renders + dismiss on Send | auto | offline: `compose sheet renders and log out returns to identity list`, `clicking Send dismisses the compose sheet` |
| Success toast after a send auto-dismisses after its TTL (#290) | auto | offline (`email-app.spec.ts`): `the success toast disappears on its own after its TTL` |
| Sending-as fingerprint label | auto | offline: `compose sheet shows 'Sending as: <fingerprint>' label` |
| Recipient fingerprint badge resolves | auto | offline: `import contact card → appears in contacts section → compose accepts alias` (badge asserted); iso: `composeAndSend` helper waits on `compose-recipient-fingerprint` every send |
| Cross-node send delivers | auto | iso: `alice → bob across nodes: send + receive end-to-end (#81)` |
| Multi-recipient (To: alice, bob, charlie) | manual | Compose, type comma-separated aliases, confirm 3 fingerprint badges, send, confirm 3 inboxes receive |
| Auto-sign appends signature once (idempotent on resend) | manual | Settings → Auto-sign on, set signature, send, inspect Sent body for sig; Resend, confirm not duplicated |
| Forward prefills blank recipient + Fwd: subject + quoted body | auto | offline: `Forward prefills blank recipient + Fwd: subject + quoted body` |
| Reply prefills recipient + Re: subject + quoted body (#274B) | auto | offline: `Reply prefills recipient + Re: subject` (asserts quoted body since #274B). |
| **#289 (FIXED):** reply resolves recipient when the sender was imported under a different local nickname | auto (rust) + auto (iso e2e) | `cargo test -p freenet-email-ui _289` — `reply_prefill_resolves_to_local_label_by_vk_289` (reply To resolves to the recipient's LOCAL label via the sender's verified VK), `reply_prefill_falls_back_to_display_name_without_vk_289` / `reply_prefill_falls_back_when_vk_not_a_contact_289` (fallback to display name with no/unknown VK), and `reply_prefill_ignores_unverified_sender_vk_289` (security: a forged `sender_vk` on an unsigned message is NOT trusted for addressing). Cross-node round trip: `live-state.spec.ts` → `read, archived and deleted mail stays so across a reload, and Reply finds a renamed sender (#113, #286, #289)` (the name is given when accepting the sender) and, the v0.2.x way, `live-node.spec.ts` → `reply resolves after add-from-message under a different nickname (#289)`. The `lookup` half is pinned by `address_book.rs::lookup_misses_when_contact_imported_under_different_nickname_289`. |
| Resend prefills identical recipient/subject/body | auto | offline: `Resend prefills identical recipient/subject/body` |
| Reply from Archive folder | manual | Archive a message, open it from Archive, click Reply, confirm prefill |
| Empty body / no recipient → submit blocked or warns | manual | Compose, leave fields blank, click Send, observe behavior |

### Drafts

| Behavior | Status | Test / recipe |
|---|---|---|
| Typing populates Drafts; reopen restores fields | auto | offline: `typing in compose populates Drafts; reopening restores fields` |
| Discard removes the draft | auto | offline: `Discard removes the draft` |
| Send removes the draft | auto | offline: `Send removes the draft` |
| Sent doesn't leak into Drafts, in-session (#107) | auto | offline: `Send removes the draft` (in-session only — does NOT reload). `repro-106-107.spec.ts` asserts the *draft persists*, not sent-vs-draft routing, and contains no reload. |
| Sent stays in Sent / out of Drafts **across reload** | auto | iso state: `sent mail stays in Sent, not Drafts, across a reload (#286, #204)`; v0.2.x way, iso: `sent message stays in Sent (not Drafts) across reload (#286)` — sends, reloads, asserts Sent row survives + Drafts count empty. Fixed by `spawn_forever` on the SaveSent delegate write (#286). |
| Draft folder count badge | auto | offline: `draft folder count badge reflects pending drafts` |
| Long typing burst → debounced delegate save | manual | Type 200+ chars rapidly, wait 1s, reload, confirm draft state |

### Sent / delivery

| Behavior | Status | Test / recipe |
|---|---|---|
| Send populates Sent; click renders detail panel | auto | offline: `Send populates Sent; click renders detail panel` |
| Sent count badge | auto | offline: `Sent count badge reflects sent messages` |
| **#310:** Sent message can be deleted from its detail toolbar (Delete button next to Reply/Forward/Resend; wired to `local_delete_sent` + `DeleteSent` delegate) | auto | offline (`threads.spec.ts`): `a Sent message can be deleted from its detail toolbar` (`FM_SENT_DELETE`). |
| Offline Delivered state | auto | offline: `offline send marks the Sent row Delivered` |
| Sent row Pending → Delivered on UpdateResponse (cross-node) | auto | iso: `alice → bob` (transitively — Sent row visible after send) |
| Sent row Pending → Failed on send error | manual | Stop peer node post-send-click, observe Sent row flip to Failed |
| Read-receipt (#69) | blocked | Issue #69 — feature not implemented |

### Archive / delete

| Behavior | Status | Test / recipe |
|---|---|---|
| Archive moves Inbox row to Archive folder | auto | offline: `Archive moves message from Inbox to Archive folder` |
| Delete from Inbox does NOT create Archive entry (in-session) | auto | offline: `Delete from Inbox does not produce an Archive entry` (in-session only — no reload) |
| Deleted message stays deleted **across reload** | auto | iso state: `read, archived and deleted mail stays so across a reload, and Reply finds a renamed sender (#113, #286, #289)` (also: "Deleted" shows only once the node has it); v0.2.x way, iso: `deleted message stays deleted across reload (#286)` — bob receives, deletes, reloads, asserts still gone (no resurrection from contract re-fetch). Carries the same-host core-relay quarantine. Fixed by `spawn_forever` on the DeleteMessage delegate write (#286). |
| Archive count badge | auto | offline: `Archive count badge reflects archived rows` |
| Delete on archived row removes from Archive | auto | offline: `Delete on archived row removes it from Archive too` |
| True unarchive (move back to Inbox) | blocked | Issue #60 — contract OwnerInsert not yet wired; UI button hidden |

### Settings

WIP controls (AFT screen, read_receipts, pad_length, display_name) are
gated behind the `wip-settings` cargo feature and hidden in default
builds. Build with `--features wip-settings` to surface them. See the
"WIP settings gating" section in the `freenet-mail-qa` skill for the
add/remove protocol.

| Behavior | Status | Test / recipe |
|---|---|---|
| Identity privacy: verify_on_send toggle | manual | Settings → Privacy, toggle, send to unverified contact, confirm send proceeds vs blocks |
| Identity privacy: hide_unsigned toggle | manual | Toggle, observe Inbox |
| Inbox: drafts_in_inbox toggle | manual | Settings → Inbox, toggle, observe Drafts surface in Inbox folder |
| Inbox: quarantine_unknown toggle | manual | Settings → Inbox, toggle on → Quarantine folder + badge appear in sidebar, unknown-sender rows move there; toggle off → folder disappears, rows return to Inbox |
| Auto-sign + signature persists | manual | Set, send, reload, send again, confirm sig still appended |
| Appearance: theme switch (data-theme attr) | manual | Settings → Appearance, change theme, confirm `.fm-app[data-theme]` reflects |
| Appearance: density (data-density attr) | manual | Change density, confirm `.fm-app[data-density]` reflects + row heights change |
| Appearance: serif_subjects toggle | manual | Toggle, confirm subjects flip font |
| Appearance: font-size scaling (#275) | manual | Settings → Appearance, change Font size (small / default / large / larger). Confirm `.fm-app[data-font-size]` attr matches; entire UI scales uniformly via CSS `zoom`. Reload → choice persists. |
| Advanced: custom relay URL takes effect on reload | manual | Set custom_relay + URL, reload, WS connects to that URL |
| Settings round-trip across reload | manual | Set value, reload, value persists |
| AFT tier picker dispatches ModifySettings (#85) | auto | iso: `recipient tier change before first send; sender mints at new tier (#221, #180 AFT_CAP_RAISED row)` (re-enabled in #223). |
| AFT "Your tokens" usage panel (#271) | manual | Needs a build with `FREENET_UI_FEATURES=v1-transition`: only the v0.2.x way of sending uses tokens. Settings → Anti-Flood (AFT). With no AFT activity expect "No AFT activity yet for this identity." After a successful send, reopen Settings → expect Total > 0 + per-tier slot-in-use cards. Expand "How AFT rationing works" disclosure → expect three-paragraph explainer. Read from `RECORDS` thread-local at render time; refreshes on next Settings open. |
| Sender resolves recipient tier from live `InboxSettings` (#221) | auto (unit + iso) | `ui/src/contact_tier_cache.rs` record/lookup/overwrite + iso cross-peer round-trip. |
| Inbox contract merge propagates settings; tier-policy uses `>=` (#223) | auto (host) | `contracts/inbox/tests/integration.rs` — 5 new tests covering merge LWW, stronger-tier acceptance, ModifySettings advances last_update, pre-existing higher-tier messages survive tier downgrade. |
| Inbox signature binds settings + last_update (#253) | auto (host) | `contracts/inbox/tests/integration.rs` — `update_state_arm_rejects_tampered_settings_in_state`, `update_state_arm_rejects_bumped_last_update_in_state` (the spam-gate-bypass attack: peer rebroadcasts legit ek+sig with attacker settings/bumped LWW → must reject), `modify_settings_pins_last_update_and_restate_verifies` (owner-signed delta pins last_update, result re-verifies), `modify_settings_rejects_forged_signature` / `_rejects_ek_mismatch`, plus flipped `validate_rejects_tampered_last_update`. Signed payload widened to `STATE_UPDATE \|\| owner_ek_bytes \|\| serde_json(settings) \|\| last_update_micros_be`; rotates inbox wasm hash → #213 migration (prior hash appended to `LEGACY_INBOX_CODE_HASHES`). |
| Per-identity inbox migration on contract id rotation (#213) | manual | Bump `contracts/inbox/Cargo.toml` patch / change inbox code; rebuild; reload UI; expect `inbox migration: detected drift … (#213)` log + toast "Inbox … migrated …" + the identity's migration markers in the mail delegate (`IdentitySettings` item, `"migration"` field) record `inbox_wasm_hash` = new hash. Markers that cannot be read are never treated as absent (`identity_store::plan_load`). |
| Per-identity AFT-record migration on contract id rotation (#251 improvement 3) | manual | Bump `modules/antiflood-tokens/contracts/token-allocation-record/Cargo.toml` patch / change AFT code; rebuild; reload UI; expect `AFT migration: detected drift … (#251)` log + toast "AFT token ledger … migrated …" + the identity's migration markers in the mail delegate record `aft_record_wasm_hash` = new hash. Migrated `TokenAllocationRecord` revalidates under new contract id because `TokenDelegateParameters.generator_public_key` (= identity's ML-DSA VK) is unchanged. Append a prior `TOKEN_RECORD_CODE_HASH` to `LEGACY_TOKEN_RECORD_CODE_HASHES` (in `ui/src/aft.rs`) as part of the bump so users skipping releases still recover. |
| Legacy delegate migration: a v0.2.7 identity and archive arrive in the current UI | auto (rust) + auto (iso) | `cargo test -p freenet-email-ui --lib migration` drives the real walk against the real delegate handlers (every outcome). Path on a real node: `cargo make test-e2e-legacy-migration` → `legacy-migration.spec.ts`, seeded by `tools/v1-node-seed` through the frozen delegates. |
| Legacy delegate migration: contacts that moved are listed without a page reload | auto | offline: `a contact that moved is listed without reloading the page`; unit: `app::contact_store::tests::*` (name clashes, contacts edited or removed during a load, two loads at once) |
| Legacy delegate scrub: after a backup the v0.2.x delegates are cleared and the mail delegate still holds the data | auto (rust) + auto (iso) | `cargo test -p freenet-email-ui --lib migration::tests::scrub` (one test per check, resume and order). Real node: the same `cargo make test-e2e-legacy-migration`, whose last step is `v1-node-seed --expect-cleared`. |
| AFT verified-sender bypass toggle dispatches ModifySettings (#157) | auto | iso state: `verified-skip toggle dispatches ModifySettings + flips state (#157)` |
| AFT settings copy distinguishes sender vs recipient scope (#266) | manual | Open Settings → Anti-Flood (AFT). Verify lede paragraph mentions sender-vs-recipient split. "Your inbox policy: let verified senders skip tokens" Card states recipient-side scope. (There is no client-side auto-confirm of the node's permission prompt: the node asks the user.) |
| AFT bypass not-applied diagnostic surfaces gate reason (#266) | manual | Needs a build with `FREENET_UI_FEATURES=v1-transition`: only the v0.2.x way of sending uses tokens. With recipient-side `allow_verified_skip_token` OFF (or sender VK not in `verified_senders`, or cache miss), send a message and grep node/UI logs for `send.start_sending: AFT bypass NOT applied … (#266)` line. Expect one of three reason strings matching the failing gate (cache miss / flag off / VK not in set). |
| WIP: read receipts toggle (gated) | blocked | Issue #69 — feature not implemented |
| WIP: pad_length toggle (gated) | blocked | No implementation; gated until designed |
| WIP: display_name field (gated) | blocked | No consumer of the field; gated until wired into Sent/Inbox surfaces |

### Layout / chrome

| Behavior | Status | Test / recipe |
|---|---|---|
| App renders in sandboxed iframe | auto | offline: `app renders inside a sandboxed iframe` |
| No overflow at 1280px | auto | offline: `no overflow at 1280px` |
| Mobile viewport (Pixel 5 project) | auto (offline) / manual (iso) | offline runs Pixel 5 project; iso harness chromium-only |
| Accessible names on all icon-only, close, and toggle buttons (#388) | auto | Rust static audit: `a11y_audit::every_ui_button_has_an_accessible_name_388`; offline Playwright: `ui/tests/button-accessibility.spec.ts` |
| Document lang, keyboard verification checkboxes, form labels, state/combobox ARIA, and focus-visible rings (#390) | auto | offline Playwright: `ui/tests/form-and-keyboard-accessibility.spec.ts` |
| Modal dialog ARIA/focus-trap/Escape/focus-restore, keyboard message rows, nested thread expanders, mobile drawer Tab exclusion, landmarks, headings, and live-region toasts (#391) | auto | Rust unit tests: `modal_a11y::tests::*`; offline Playwright: `ui/tests/dialogs-rows-and-landmarks-accessibility.spec.ts` |

### Network / failure modes

| Behavior | Status | Test / recipe |
|---|---|---|
| Peer down mid-send | manual | iso harness up, kill peer, alice sends, expect graceful failure (toast / Sent Failed) |
| WebSocket reconnect | manual | Drop ws (devtools or kill node), reconnect, confirm UI recovers |
| Own inbox durably held + fetchable cross-node (#288) | auto (iso) | `live-state.spec.ts` → `node holds its own inbox — no subscribe-before-get reject (#288)` (node-local: no NotFound for own inbox) + `inbox-v2-live.spec.ts` → `inbox v2 between two nodes` (Bob imports Fay by her v0.2.x address) and `live-node.spec.ts` → `alice → bob across nodes: send + receive end-to-end (#81)` / `reply resolves after add-from-message under a different nickname (#289)` (cross-node import resolves `fm-verify-check` ⇒ recipient inbox fetchable from the other node). |
| Restore on a new node: the mail waiting in the old inbox arrives, also when its owner had lowered the tier; a restored identity without an inbox gets one; a new identity there still publishes its inbox | auto (iso) | `live-node.spec.ts` → `an identity restored on a new node gets the mail in its old inbox, also with a lowered tier` (replaces the peer with an empty node: `run-isolated-nodes.sh wipe-peer`; needs the v0.2.x way of sending) + `live-state.spec.ts` → `a restored identity that has no inbox anywhere gets one`. A slow first answer is covered by the `api::restored_inbox` unit test. |
| The node never answers the PUT of a new identity: it is sent again, then a toast says so; also when its v2 inbox is not set up after three minutes | auto | Rust unit tests: `api::identity_management::created_tests` and `v2::owner::tests::the_user_is_told_when_a_new_identitys_inbox_is_not_set_up`. The toast on a real page is not covered. |
| Own inbox **self-heal re-PUT** after it fell off the network (NotFound → reconstruct + PUT-with-subscribe) | blocked (iso) | The re-PUT arm (`ui/src/api.rs` `ContractResponse::NotFound`) only fires when an own inbox key GETs NotFound (or an own AFT key, in a build with `v1-transition`). The iso 2-node net has **no churn**, so a freshly-PUT inbox never falls off — the NotFound branch cannot be naturally triggered. Reproducing needs a churn/expiry hook or a debug "drop my inbox from the network" affordance. Routing logic covered by the `notfound_routing` host unit tests in `ui/src/api.rs`. Manual recipe: identity created on an old build (pre-`subscribe:true`) → upgrade → open inbox → telemetry shows a fresh `put_request` for the inbox key + recipients can import. |
| AFT slot exhaustion (day-1 cap, #85) | blocked | Issue #85 — needs tier configurability |
| Concurrent same-alias sends from 2 devices | manual | Restore backup on second browser, both compose-and-send simultaneously, observe Sent rows |

## Auto coverage gaps to convert

`automatable` rows from the matrix above. Triage:

1. Multi-recipient send → low effort, big surface
2. `verify_on_send` toast on unverified contact → already wired toast, easy
3. Search filter → covered by sidebar testid, easy
4. Auto-sign idempotent on Resend → easy
5. Settings round-trip across reload → moderate (involves localStorage / delegate)
6. Backup → restore round-trip → moderate (paste a recovery key; file upload still supported)
7. Multiple identities (3+) → easy in offline mode
8. Reply from Archive folder → easy
9. Sent Pending → Failed on send error → needs failure-injection harness

## When to use this matrix

- **Before merging a feature PR**: scan the matrix; if the feature touches a
  `manual` or `automatable` row, do the manual recipe before marking the
  PR done.
- **After fixing a bug**: pick or add a row, ensure it's `auto` or write
  the recipe that catches it.
- **Before a release**: walk the `manual` rows for the touched areas.
