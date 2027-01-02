# Freenet Email – Agent Guide

## Overview

Decentralized email application built on Freenet. Uses Dioxus for the web UI,
WASM contracts for inbox storage, and passes with a new-contacts queue to limit
unwanted mail (v0.2.x used Anti-Flood Tokens, AFT).

## One-time setup

```bash
git config core.hooksPath .githooks   # Enable repo-local git hooks
```

The pre-commit hook blocks stray `.wasm` commits outside
`published-contract/`, refuses any change to a frozen artifact under
`published-contract/wasm/`, and requires each committed contract WASM to be
staged with its id file.

## Frozen artifacts (read before touching contract or delegate code)

A contract's id is `hash(wasm, parameters)` and a delegate's key is
`blake3(blake3(wasm) ‖ params)`. Every user's inbox, token record, identity
and local state lives under one of those keys, so the shipped WASM bytes are
the keys. They are committed under `published-contract/` and never rebuilt:
a rebuild embeds the build machine's absolute paths and gives different
bytes on every machine (#348). `published-contract/README.md` lists the
files and the procedure for adding a generation.

- The UI embeds `published-contract/wasm/v2/*` (the mail delegate and inbox v2)
  and `wasm/v1/*` (the v0.2.x contracts and delegates it migrates from);
  `cargo make build` builds only the UI.
- The webapp contract (`web_container_contract.wasm`, id
  `GeQLXXR8sfGe31BNRJoVxkvGUTnBkufJ4gTaoX5NWnU5`) and the container contract
  (`container.wasm`, id `122f6AR7PyF8d8mhczuNQM4xrLtBf5t8g2iB7PEVT7KC`) are
  published from the committed WASM. A release changes only the webapp's
  signed state.
- `scripts/check-frozen-artifacts.sh` (CI `check-drift`) pins every byte,
  checks each WASM's code hash, and re-derives both contract ids.
- A change that must alter a contract or delegate WASM is a new
  generation: record the outgoing one in the registry
  (`legacy_inbox.toml`, `legacy_identity_delegate.toml`,
  `legacy_local_state_delegate.toml`), build with `scripts/build-wasm.sh`
  (path-remapped, reproducible), commit it as `published-contract/wasm/v<N>/`,
  and ship the data migration with it.
- Changing anything under `contracts/`, `modules/` or `common/` does not
  change what ships until the UI's includes point at a new generation.
  Clippy and tests still cover that source.
- The v2 files must also stay exactly what the source builds: CI fails on a
  change to `delegates/mail-delegate`, `contracts/inbox-v2`, `protocol/` or
  `wire-v1/` that alters their bytes. Such a change needs a new generation and
  a migration, so make it only for a reason worth one.

### The mail delegate

`delegates/mail-delegate` holds every identity's private keys, the contacts
and the local mail state (drafts, sent, kept, archived, flags, settings). It
signs and decrypts on the UI's behalf. Keys leave it only through an export
the user approves, with one exception: `CreateIdentity` returns the new
identity's recovery key once, in its reply, so it can be backed up as it is
made (the page asked for that identity, so no stored key is exposed). If
that reply is lost, the UI finds the identity and asks for the key through
the consented export. The UI and the delegate speak the CBOR protocol in
`protocol/` (`freenet-mail-protocol`), which also holds the `fmail-key-1:`
recovery-key codec. Its encoding is pinned per variant in
`protocol/src/golden_v1.txt` (append-only).

- **Origin gate:** only an attested web-app origin is served, and it names
  the namespace (`o/<origin hex>/`) every key lives in.
- **No host listing:** the host caps key enumeration at 4096 for the whole
  delegate, does not page, and returns an empty list on error. The delegate
  never lists: every set of items has an index record it maintains itself,
  and listing, caps and exports read those.
- **Budgets:** every key an origin writes goes through `store::Space`, which
  enforces a per-origin key and byte budget, so one app cannot exhaust
  storage for another. The usage record is not exact (it runs high when a
  counted write is refused, and can be lost), so a write that finds it
  unknown, or that it would refuse, first recounts what is stored, in pages
  of `RECOUNT_STEP` keys: a drifted record never blocks an origin for good.
- **Compare-and-swap:** every record, index records included, carries a
  generation that is checked on write. Generations come from a per-origin
  counter and are never reused.
- **Responses:** every request gets exactly one response, including a typed
  one for a protocol version or operation this build does not know.
- **Consent:** exports (recovery key, profile, successor export) prompt
  unless the user chose "Always allow for this app"; deleting an identity
  prompts every time and removes everything it owns.
- **Randomness and time:** never add `getrandom` or `rand`. Randomness is the
  host's `rand_bytes` mixed with entropy the UI sends; prompt expiry uses
  the host clock.
- **Background jobs:** the manifest in `src/lib.rs` asks for `NodeStarted`, the
  Background capability and four wake-ups, which the node honours only with
  the user's grant. Those runs have no origin and answer nobody: the requests
  gate is unchanged, and `ix/bg/origins` in the delegate's own namespace (the
  all-zero origin, which the gate refuses) lists whom they work for.
  `jobs.rs` is the planner, pure functions only; `watch.rs` does the plan, and
  every trigger, a page's `RunJobs` included, goes through `watch::run`, so
  there is no second path to keep in step. Budgets (`jobs::Budget`) mirror
  core's for runs the node starts, and a run takes a bounded slice and resumes:
  at most `MAX_MESSAGES_PER_RUN` (12) imports, about a third of core's 5 s limit
  at the measured 120 ms each, with the budget and the rotation saved before any
  import so a run core stops resumes with the next inbox. Only runs the node
  starts move the rotation and ask the network for an inbox this node does not
  hold, and each such inbox backs off (one hour, doubling to a day, cleared when
  a scan finds it). A page's `RunJobs` asks the network for nothing and
  subscribes only inboxes it finds held: the page's own read of its inbox goes
  to the network, and a delegate waiting on one holds every page call behind it.
  Nothing a client can send writes job state beyond the duty a run spends: the
  host messages (notification, GET answer, subscription answer) are all
  unauthenticated, so a subscription answer is ignored and every refresh asks
  for every subscription again.
  Updates a run sends to one contract stop at 60 a minute
  (`Budget::may_write`).
- **v1 watch:** reads the inbox from the node's store, never from the message
  that prompted the look. A notification or GET answer is only a reason to
  look, so duplicates and reordering change nothing, and a dropped one is
  covered by the next wake-up. No state is Unknown, never empty: core answers a
  refused GET exactly like a missing contract. Arrivals are stored by
  `put_item` as create-only kept copies. A deleted message stays gone: a kept
  or archived copy, a deleted flag or a tombstone stops the import, and
  deleting a kept copy, an archive or a flags item leaves a tombstone first
  (`ix/sn/<addr>/<nibble>`, exported with the data). A list or flag that cannot
  be read stops the import. An import also writes the message's flags as
  unread, first and create-only, because the page shows a kept copy as read
  unless its flags say otherwise (`local_state::is_unread_import`); a migrated
  copy has no such flags and stays read.
  Documented limits: a deleted identity's subscription stays until core has an
  unsubscribe. A tombstone shard that stays unreadable stops that identity's
  watch (counted in `JobsRun.unknown`), and `RepairIndex` cannot name a shard
  (its `kind` is an item kind), so only deleting the identity clears it. A node
  run that waits on the network for a missing inbox holds the delegate for up to
  90 s while page calls queue behind it (8 at most) and time out at 30 s; the
  backoff makes this rare, and a timed out call says the node is busy. Restoring a deleted identity can bring back a message deleted
  earlier, because its tombstones leave with the identity. Forged notifications
  can spend the duty budget but carry no data, since the inbox is read from the
  node's store.
- **Page fallback:** `ui/src/jobs.rs` sends `RunJobs` on load and every ten
  minutes while a page is open, in a detached task beside the migration walk,
  so a node without the Background grant (or too old for it) gets the same
  planner. The page cannot tell whether the node granted Background, so it
  asks every time, and the loop starts once per page however often the
  identities reload. Each run the node starts (not a page's `RunJobs`) logs
  one line through the host logger, which core writes at info:
  `mail delegate run: woken_by=<notification|get-answer|node-started|rescan|
  v1watch|renew|clock> scanned= imported= unknown= remaining=` (`imported`
  counts v2 messages drained too). Nothing depends on it; the inbox v2 e2e
  and the background proof read it. Built with the `e2e-probe` feature (only `cargo make
  test-e2e-background` does) it publishes its last run as `data-jobs-run`,
  including how long a call sent while the run was out waited (`probe_ms`) and
  the titles of the kept copies, and it skips the run a page asks for after it
  publishes a v2 inbox (`owner::publish`), so that no notification imports what
  a page's run or `rescan` should. `cargo make test-e2e-background` proves the
  node-side paths on real nodes (wake-up, notification, cost); CI workflow
  `e2e-background.yml` runs it on a PR that touches the delegate, the protocol
  or the jobs code, and nightly. It is not a required check.
- **Inbox v2** (`src/inbox_v2.rs`, `src/sealing.rs`; wire types and signed
  layouts in `protocol/src/inbox_v2.rs`, checked against the contract's byte
  vectors). The issuer key is derived from the identity's seed, never stored.
  The delegate keeps per identity an inbox record (highest owner version and
  `owner_time` it signed, epoch, filters, contact to pass id), a ledger entry
  per issued pass, the passes it holds and the drained mail; the page may read
  the first two, may delete drained mail, and may never read a held pass. Each
  version and time is recorded before the update carrying it is returned.
  Decision 25: the record keeps the digest of the owner record it last signed,
  and every owner update notes (`foreign_seen`) an owner record in the inbox it
  did not sign, a higher version or its own version with other bytes, before
  signing anything; nothing clears the note, so the page's "active on another
  node" warning survives a reload and a background drain that signs first.
  `RepublishInboxV2` signs the inbox again from the record (the next owner
  version over its tombstones and filters, a guarded time, both recorded
  first) for an identity whose record exists while the network has no inbox:
  the first PUT, or the `CreateInboxV2` reply carrying the first state, was
  lost, or the tab closed before it was sent.
  `UpdateInboxV2` drains the state it is given before signing any change, and a
  message is tombstoned only in an update returned after it was stored. An
  invite's count is what that state shows plus the invite's messages in it that
  the update removes, by tombstone or by time (`uses`), so a message frees its
  place only together with its count and no count passes what left the inbox. A
  later count could push out mail that came in between. The admission decides
  what is a use, so a message that does not open is one too, and neither the
  ledger nor the record is asked. An update of a page's copy carries that
  copy's owner record, time and counts along, since the network may have lost
  the update that made them. `InboxRecord.invites` keeps the highest count
  signed, for `RepublishInboxV2`. The record keeps a tombstone until the node's
  own copy has the time past it; a page's copy never makes it forget one that
  there is room for. Every list in the record has a cap (contact passes:
  `MAX_CONTACT_PASSES`), and the record with all of them full must stay under
  `store::max_bytes`: a record that does not save stops the drain. Everyone
  written to takes a contact pass, so at that cap a send to anyone new fails
  with `CapReached` until a pass is revoked or dies.
  `SealV2` picks the admission (held pass, owner, quarantine), clamps
  `sent_time` into the recipient's window, and reports a lapsed pass or a full
  queue; the caller reads the inbox back, since a filtered update is not an
  error. `src/tests/inbox_v2.rs` runs everything it builds through the
  contract crate's `apply` and `is_valid` (a dev-dependency only), and
  `src/tests/inbox_jobs.rs` does the same for the jobs. Two job sweeps run over a
  faulty host: the drain (`JOB_DRAIN_SEEDS`, `JOB_DRAIN_RATE`, `JOB_DRAIN_BLIND`)
  and one that moves time, so the clock, every renewal and a bump with its
  reissues run under faults (`JOB_TIME_SEEDS`, `JOB_TIME_RATE`, `JOB_TIME_BLIND`;
  about 0.6 s a seed in a release build). `check-guards-fail.sh` runs the time
  sweep alone, for the guards it backs.
- **Inbox v2 jobs** (`src/inbox_jobs.rs`, called from `watch::run`, so every
  trigger takes one path). The drain reads the identity's own inbox from the
  node's store and goes through the same owner update as `UpdateInboxV2`. The
  clock is that drain with `AdvanceTime`, once `owner_time` trails the node's
  clock by 12 hours, a week at most per step (the guard). The renew job sends
  each contact pass's renewed or reissued certificate at its drawn point as a
  silent system message through the pass the contact gave us, never through
  quarantine, whether or not the user writes to that contact; it reads back
  (the message held or tombstoned in the contact's inbox) and seals it again
  every 6 hours until it lands. Mail to the contact carries the same
  certificate and is read back the same way. Which certificate is newer goes by
  epoch, then expiry (lifetimes are drawn, so a reissue may expire before the
  one it replaces). A pass that expired after its contact had it stays in the
  ledger until it is replaced (a full ledger gives up all of these), and its
  replacement is sent like a renewal; a first pass is never sent unprompted.
  While no pass of the contact's admits the update, the job leaves the pass as
  it is and tries again every `NO_PASS_RETRY`, with no end. A contact's inbox
  is found under our own Ghost Key master. An owner update takes `OWNER_SLOTS`
  (one message's worth) of the run's message slice, so the per-run drain limit
  holds whatever the mix. Renewals have their own allowance and do not use the
  slice: at most `RENEW_PER_RUN` sent and `RENEW_LOOKS_PER_RUN` contacts looked
  at in a run,
  each send charged to the duty budget at `RENEW_COST_MS` (one v1 import's
  worth; the measurement is in the comment on that constant). There is no
  `RENEW_SLOTS`. A run that no page started has no page entropy: it
  mixes the host's randomness with a value derived from the identity's seed,
  the time and the message's purpose.
- **Strangers (decision 21):** an inbox keeps the newest 1024 drained
  quarantine messages, stored copies and tombstones both; past that the
  earliest drained give way (`InboxV2Update.strangers_dropped`, and the running
  total in the inbox record for the quarantine view to say how many). Contact
  mail is never removed for it. A message storage refuses stays in the inbox
  and the drain goes on (`full`), but no change is signed while one is there;
  past the 4096 tombstones (only contacts can get there) a stored message stays
  in the inbox until older tombstones expire. A stranger message whose
  tombstone was given way can come back if a peer still holds it inside the
  window, and is then drained again as new.
- **Queued sends (decision 9):** `SealedV2.reseal_at` is when a send still
  queued must be sealed again from a fresh GET: two days after the earlier of
  its `sent_time` and the sealing time, when the recipient's window may have
  moved past it. The contract drops a message outside the window without an
  error.
- **Key-only restore:** an identity restored from its recovery key takes its
  inbox over (`CreateInboxV2` with `existing`) and drains and sends as before,
  since every key derives from the seed. The takeover leaves `owner_time` where
  it was: moving it before a drain would drop the mail that waited, and the node
  refuses a PUT that holds anything its time no longer admits. The pass ledger
  is gone, so passes issued before the restore cannot be renewed: they lapse at
  expiry, the contact falls back to quarantine (told plainly) and gets a new
  pass with the next mail. No epoch bump is forced.
- **Imports:** a node refuses to instantiate a module that imports a function
  it does not provide. `scripts/check-delegate-imports.sh` (a step of CI
  `check-drift`, so it blocks) compares the frozen delegate's imports to
  `scripts/delegate-imports-allowlist.txt`, which a delegate test pins to the
  stdlib's host set.

Its WASM is frozen at `published-contract/wasm/v2/mail_delegate`, built without
the `v1-transition` feature. `scripts/check-delegate-frozen.sh` (CI
`check-drift`) fails unless those bytes are exactly what the source builds.
Test-only edits in its source files, and the versions of `protocol/` and
`wire-v1/`, have been seen to change the bytes, which is why those two crates do
not take the workspace version. `scripts/check-release-delegate.sh`, run by
`release.sh`, refuses a release whose UI embeds an unfrozen build, whose delegate
was built with `v1-transition`, or whose delegate or inbox v2 is not the
source's build.
`scripts/check-guards-fail.sh` shows each of these guards failing when what
it guards is broken. CI runs it as the `guard-shards` matrix (`--shard I/N`);
`check-drift`, the required check, passes only if `drift-checks` and every
shard succeeded, and `scripts/check-guard-shards.sh` proves the shards cover
every guard once. `--list` prints the guards. A local run with no argument
runs them all. On a pull request `scripts/select-guards.sh` picks the guards
the change can reach (a guard's area is the file its mutation edits, plus that
crate's path-dependency closure); a change to the scripts, workflows, root
manifests, cargo config or `published-contract/` runs every guard, as do pushes
to main and a manual dispatch. The nightly run does too, unless this workflow
already succeeded on the same commit: then each shard skips its guards (the run page
summary says so) and `drift-checks` still runs. A failed nightly run opens an
issue titled "Nightly check-contract-wasm run failed" (or comments on the open one) through
the `report-nightly-failure` job; close it when fixed. `scripts/select-guards_test.sh` pins the choice, and a change
that touched guarded code but selected no guard fails `check-drift`. A new
guard on a file under a new directory needs an `area_of` entry.

### Inbox v2

`contracts/inbox-v2` is the inbox since v0.3.0. The UI uses it
(`ui/src/v2/`, below) alongside v1, and the v1 source stays at
`contracts/inbox` so the frozen generation stays readable.
`merge::merge` is the one set of rules: `update_state` calls it, and
`validate_state` asks whether a state is a fixed point of it. Its numbers are
in `merge::Rules`, passed as an argument so tests can run the same code with
small caps. Change any rule knowing it cannot be patched after publish.

- **The law:** core's `associativity_heals`, in `tests/merge_laws.rs`. Bounded
  retention and owner-driven removals cannot be strictly associative, so two
  groupings that differ must heal. `FORK_SEEDS=n` sets the seeds; CI workflow
  `inbox-v2-laws.yml` runs 1000 nightly.
- **Nothing live is lost:** the laws compare merges with merges, so a rule that
  drops a live item the same way every time passes them. Every merge the fuzzer
  makes is also held to `tests/oracle/`, a model of which items are live and
  which the caps keep, written from the owner's decisions without the merge's
  code. A rule change that the model disagrees with is a contract decision:
  change the model only with the decision that changes the rule.
- **Byte layouts:** `tests/fixtures/vectors.txt` comes from a second
  implementation in `vectors.py`. Never regenerate it to make a test pass.
  `scripts/check-inbox-vectors.sh` (CI `check-drift`) reruns the script and
  fails on any difference; it needs cbor2 and b3sum (`VECTORS_PYTHON` names an
  interpreter with cbor2).
- **What is an error:** a part that cannot be decoded canonically, or that names
  an owner record that fails, is refused. So is a part over what a valid state
  can hold (88 messages, 4096 revocations, 1024 usage entries, 4096 tombstones,
  4 MiB plus a 256 KiB margin), as it is decoded and before anything in it is
  verified, and a call whose parts hold more than those counts between them
  (`types::MAX_*`, `types::CallCounts`, `tests/bounds.rs`). A message, revocation or usage entry
  that fails is dropped without one, so a sender reads back after an update.
- **Gates on the rules.** `tests/plausible_mutants.rs` runs 18 wrong-but-plausible
  rules through `src/mutant.rs`, a seam compiled only with the
  `plausible-mutants` feature, which `src/lib.rs` refuses to compile for
  `wasm32`, so no build of the contract can carry it. It requires each scenario to find no broken
  law on the real rules and exactly the listed laws under its mutant. The mutated
  logic lives in `src/mutant.rs`; the rules hold one-line calls. A new rule that can go
  wrong in a plausible way gets a mutant and a scenario. `docs/metadata-fields.toml`
  lists every plaintext field and map key of a populated state and `tests/metadata_disclosure.rs`
  fails unless the list is exact. The README's "What others can see" is written by
  hand from that toml and nothing checks it, so update both. Both tests run in
  `check-drift`. The slow ones run in `.github/workflows/inbox-v2-gates.yml` on a
  PR that touches the contract, and nightly, and are not required checks: branch
  coverage (`scripts/check-branch-coverage.sh`, an arm never visited fails unless
  `coverage-allowlist.toml` gives a reason, and a stale entry fails too),
  cargo-mutants over the rules (`scripts/check-mutants-triage.sh`: a survivor
  needs a line in `mutants-triage.md`, a stale line fails, and so does a run
  that tested fewer than 10 mutants or caught none), core's
  `fdev verify-merge` on the frozen contract over generated states
  (`scripts/check-fdev-verify-merge.sh`; inconclusive is not a pass), and the
  cost of the worst calls (`scripts/check-inbox-cost.sh`: wasmtime fuel under a
  budget calibrated to decision 8's 2.5 s, with the calibration in the
  script; re-measure it when a change moves the mix of work). The
  `check-guards-fail.sh` guards named `inbox v2: ...` show each gate failing.
- **Frozen WASM:** `published-contract/wasm/v2/inbox_v2`, built only by
  `scripts/build-wasm.sh`; `scripts/check-inbox-frozen.sh` (CI `check-drift`)
  fails unless the committed bytes are what the source builds. Unlike the mail
  delegate, it needs no fault sweeps: a contract has no storage of its own.

### Inbox v2 in the UI

`ui/src/v2/` drives inbox v2 from the page: `owner.rs` makes the identity's
inbox (`CreateInboxV2`, then a PUT; a start that finds the record but no inbox
on the network publishes `RepublishInboxV2`'s state), drains it and shows the
drained mail; `contacts.rs`, `queue.rs` and `send.rs` hold contacts and passes,
the new-contacts queue and sending (read back after every send, sealed again
only at `reseal_at`); `net.rs` is the GET, PUT and UPDATE of v2 inboxes;
`app/v2_view.rs` renders them; `address.rs` and `ghostkeys.rs` are the
addresses and labels and the Ghost Key requests. Every signature and seal is
the delegate's.

Compose sends to the v2 inbox at the address the recipient's key gives
(`contacts::route`), a contact carried over from v0.2.x included. `V2Notes`
holds labels and invites only and never decides how to reach anyone, except in
a build with `v1-transition`.

- **The UI's `v1-transition`:** Compose sends the v0.2.x way to anyone not added
  by a new address (`v2::V1_SEND`). Only `cargo make test-e2e-real-node` and
  `test-e2e-background` build with it, for v0.2.x mail on their nodes. It needs a
  delegate built with the delegate's own `v1-transition`. The background proof
  builds one from this source and embeds it (the `built-delegate` feature, which
  brings `e2e-probe`, so no publish takes the build). `test-e2e-real-node`
  embeds the committed delegate, so it refuses to run while that is a frozen
  one, and its workflow skips it. It is for a candidate of a next generation. A
  real-node test that needs no v0.2.x sending therefore belongs in
  `ui/tests/live-state.spec.ts`, not in `live-node.spec.ts`.
  `release.sh` runs `test-e2e-inbox-v2`
  and `test-e2e-legacy-migration`.
  Only this build publishes a token record and token-generator delegate for an
  identity, and only in it does "Share address" give the v0.2.x address: every
  other build shares `name@address` (`address_book::share_text`), which "Add a
  contact" and "Import contact" both take. Every build publishes a new
  identity's v0.2.x inbox; importing a contact by a v0.2.x address, which v0.2.x
  users still have, reads their keys from it. The build carries the
  marker `freenet-mail:v1-send-built-in`, which `scripts/check-release-scrub.sh`
  refuses in a production publish.

- **`test-ghost-master`:** inbox parameters name the test Ghost Key master of
  `contracts/inbox-v2/tests/fixtures/ghost-keys.txt`, and the page answers its
  own Ghost Key requests with that fixture's keys. `example-data` turns it on,
  so every offline build has it. A build with it carries the marker
  `freenet-mail:test-ghost-master-built-in`, and `scripts/check-release-scrub.sh`
  refuses to publish such a build to production. Never publish an
  `example-data` build, or one built with `FREENET_UI_FEATURES=test-ghost-master`.
- **The offline model** (`net.rs`, `offline`): the offline build's inboxes live
  in the page and merge by a model that checks only what the UI's outcomes need
  (newest owner version, unions, tombstones, revocation by pass id, the Ghost Key
  proof, the 16 quarantine slots). It does not check pass signatures,
  certificate expiry, epochs, the send window or the caps. Those are proven by
  the contract's own suite and by the delegate's interop tests, which run
  everything the delegate builds through the contract's `apply` and `is_valid`;
  an offline UI test never stands as proof of them.
- **`cargo make test-e2e-inbox-v2`:** two real nodes, the build with
  `test-ghost-master`: delivery by pass, by invite and through the queue, Open
  and RequireGhost, revocation, what "Share address" gives imported on the other node
  and kept across a reload, and a drain with every tab of the recipient
  closed. That drain must come from the inbox's notification within 120 s (read
  from the peer's log line above). When it does not, the run waits up to 18.3 more minutes for the `rescan`
  wake-up, so it shows whether that fallback works, and then fails. The same
  run then does `live-state.spec.ts`: creating an identity and its backup, what a
  node keeps across reloads and tabs (drafts, settings, a rename, an identity
  left at the recovery-key step; sent, read, archived and deleted mail), that an
  identity made under a deleted one's name shows none of its mail, and a restored
  identity that has no inbox.

The `legacy_*.toml` registries are validated by `ui/build.rs`
(`freenet-migrate-build`; an empty registry fails the build) and pinned by
`ui/src/legacy_registry.rs`. The delegate rows feed the walk below. The inbox
and AFT migrations still walk the in-source `LEGACY_*_CODE_HASHES` slices
described further on.

### Migrating from the v0.2.x delegates

`ui/src/migration/` moves a v0.2.x user's data into the mail delegate, with the
`freenet-migrate` walk and journal. The walk runs after the page's first
identity listing, so it delays nothing, and only on loads where the journal is
not complete, at a slower cadence once rows have answered "not installed" or
stayed silent (`walk_this_load`). `legacy_delegates.rs` reads each predecessor and maps its reply to
items by content; `successor.rs` imports them through the mail delegate's
normal operations, which never overwrite; `node.rs` is the real transport.

- **No answer is not "nothing":** silence, an empty answer and a typed "not
  installed" all leave a predecessor pending, so the journal is normally
  never `Complete` and that is expected. `settled` is the only place that
  decides the migration is finished. Do not seal anything as empty.
- **Newest first is held, not assumed:** the first copy of a shared key to
  land stands, so a newer row that gives nothing usable holds the older rows
  of its family back for at most `HOLD_BACK_LOADS` loads. The limit matters: a
  row can stay empty for good while the data sits in an older one. A typed "not
  installed" never holds back.
- **An alias is orphaned only on its own generation's word:** local state waits
  until the identity row of the same generation has answered with something.
- **A refusal retrying cannot change ends the walk:** a cap, or an identity
  being deleted, is a counted permanent rejection and the item stays in the
  predecessor. `NotFound` is one only for an identity known to have arrived
  (`ArrivedIdentities`), because the delegate answers the same for one that is
  still on its way. A user's deletion can still return on a transient retry.
- **A saved copy is joined with its message (`copies.rs`):** v0.2.x leaves a read
  message in its inbox and saves a copy too, and an archived one can come back
  from another node. The walk files copies under a hash of the copy, so once the
  inbox is decrypted the page marks the message read, or archives it, under its
  own id and then deletes the copy. It does so only when every row that imported
  has its scrub snapshot: earlier, a copy that is gone reads as one that never
  arrived, and scrub never runs. An archived copy has no send time or sender
  key, so it is matched by name, title, text, thread and "not sent after the
  archiving", and takes one message at most. Documented limits: a message, read
  or not, that agrees with an archived copy in all of these is taken for it (a
  copy archived from a saved copy has no thread and agrees with any); a sender's
  clock that ran ahead can make an archived message read as sent afterwards, so
  it is not matched; and a message deleted in v0.2.x can return as unread,
  because v0.2.x records only its position in the list.
- **The journal and markers are delegate items** (`ItemKind::MigrationJournal`,
  `MigrationMarker`), per origin and never exported.
- **Scrub (`scrub.rs`) clears the old copy, after a backup:** it is compiled in
  only with `FREENET_MAIL_SCRUB=1`, because the walk's records are per origin and
  the v0.2.x delegates are not: a test build on a node with real data must not
  clear what production has yet to read. `publish-production` and
  `test-e2e-legacy-migration` set it for their whole flow, since
  `compress-webapp` rebuilds the UI, and `scripts/check-release-scrub.sh` refuses
  to publish a production build without it. Scrub runs after the walk on each
  load and deletes only from rows that imported. The journal is normally never
  `Complete`, so a row is clear if it is resolved, or pending with no import
  begun, absent past the count (`Ledger::absent_answers`) and answering the same
  way now. Every id and value a fresh read maps to must be the current import, or
  in the row's snapshot, or an orphan the user moved or discarded; counts are not
  evidence. Each row's snapshot is written once, when the row first resolves, from
  what the walk read before importing. An identity the rows name must have a
  backup, or a ledger record that the user deleted it: not being listed is not
  that record. `last_backup_at` is imported, so it is compared with
  `migration_started_ms`. Local state goes before identities, a row is journaled
  in the ledger and read again just before its first delete, and a row is
  finished only after showing nothing left to delete on two loads, which the
  identity rows wait for. Settings and most read marks stay: wire-v1 has no delete
  for them. A cleared identity row keeps its alias table, so a local-state row
  that returns later still files correctly. A blocker that never clears means
  scrub never runs, and the status report says why. Token-generator delegates are
  left alone.
- **Tests** drive the crate's real walk against the real delegate's handlers,
  with old-format inputs taken only from `wire-v1/src/golden_v1.txt`. Add a
  golden sample through `wire-v1/capture` rather than building an old reply
  with today's types. `cargo make test-e2e-legacy-migration` proves the path on
  a real node: `tools/v1-node-seed` fills the frozen delegates, and
  `ui/tests/legacy-migration.spec.ts` checks the data arrives. It wipes its
  nodes because a load that finds those delegates missing counts towards the
  walk's back-off.

## Quick Reference

### Commands

```bash
cargo make build                 # Release build of the UI (contract WASM is frozen)
cargo make dev                   # Local Dioxus dev server
cargo make dev-example           # Offline dev server (mock data, no node)
cargo make test                  # Run all tests
cargo make test-inbox            # Run the inbox contract's unit and integration tests
cargo make clippy                # Lint
cargo make run-node              # Start local Freenet node

# Publishing pipeline (see "Publishing" section below)
cargo make publish-email-test    # Sandbox publish with committed test key
cargo make publish-email         # Production publish with uncommitted key
cargo make derive-test-contract-id    # Test id → target/webapp/contract-id.txt
cargo make verify-published-contract  # Prod key + committed snapshot agree
cargo make publish-all           # End-to-end test publish (build → sign → publish)
cargo make publish-production    # End-to-end production publish
cargo make publish               # Alias for publish-email-test

# Frozen artifacts
scripts/check-frozen-artifacts.sh        # Byte pins, code hashes, derived ids
scripts/build-wasm.sh <crate> <kind> <features> <out>  # Reproducible WASM for a new generation

# Release automation (see RELEASING.md)
scripts/generate-production-key.sh       # One-time: generate prod ed25519 key
scripts/release.sh <version>             # Release: build → sign → publish → container pointer flip
scripts/release-tag.sh <version>         # Tag the release commit, push tag
scripts/smoke-test-production.sh <url>   # Playwright suite against deployed webapp
```

`update-published-contract` and `update-published-contract-prod` are
aliases of `derive-test-contract-id` and `verify-published-contract`. Nothing
in the build or release flow writes to `published-contract/`.

`example-data` (or `no-sync`) together with `use-node` does not compile:
both turn on `local-delegate`, the in-page mail delegate that answers its
own prompts, which must never be linked into a node build. For offline dev
builds use
`cargo make dev-example` (`--no-default-features --features
example-data,no-sync`); see `ui/Cargo.toml` for the full feature list.

### Toolchains

The repo root pins the latest stable rustc in `rust-toolchain.toml`. The
container contract keeps its own pin in `contracts/facade/rust-toolchain.toml`
(rustc 1.95.0), because its bytes are its stable URL and they depend on the
compiler; rustup applies it to every cargo command run in that directory.
Bump the root pin and the `dtolnay/rust-toolchain@` refs in
`.github/workflows/` together. If a bump makes the frozen v2 checks in
`check-drift` fail, keep the old compiler for `delegates/mail-delegate` and
`contracts/inbox-v2` with a pin of their own; never regenerate the frozen
files. Bump the container pin only to deliberately
re-key the container contract.

### Running a Freenet node

Two node modes: `freenet local` / `cargo make run-node` (local sandbox, no
peers; used by `publish-email-test`/`publish-all`/tests) vs. `freenet network`
(joins the real network; used by `publish-email`/`publish-production`/
`scripts/release.sh`; first publish takes ~30s to propagate).

> **⚠️ Port collision — never test-publish onto a running `freenet network` node.**
> `freenet local`/`fdev` both default to **port 7509**. If a long-running
> `freenet network` node already owns 7509 (some dev machines run one under
> launchd), then `cargo make publish-email-test` / `publish-all` will publish
> the **test-key contract onto the real network** and drive your manual QA
> against the wrong node. Before any test publish:
> 1. `ps aux | grep "[f]reenet network"` — if one is up, 7509 is the real net.
> 2. Start a dedicated sandbox on a free port and target it, e.g.
>    `freenet local --ws-api-port 7600`, then publish/QA against 7600
>    (`FREENET_LOCAL_PORT=7600 cargo make publish-email-test`).
>
> (`WEB_CONTAINER_CONTRACT_ID` is embedded from `contract-id.txt` at build
> time but is **diagnostic-only** — logged in `ui/src/lib.rs`, never used for a
> contract op — so a test build logging the production id is expected.)

### Testing

```bash
cargo make test                     # All tests: the workspace, then every out-of-workspace crate
cargo make clippy                   # Clippy on the same set
cargo make test-inbox               # Inbox contract unit and integration tests, with --features contract
cargo make check-golden-capture     # Re-capture wire-v1's fixtures through the frozen crates
cargo make test-ui-playwright       # Playwright E2E tests (build + serve + test)
cargo make test-ui-playwright-setup # One-time: install Playwright browsers
```

## Publishing

Every release publishes the same webapp contract (frozen WASM + the
production verifying key as parameters) with a new state: the UI archive and
its ed25519-signed metadata. The contract id never changes.

### Sandbox publish (test)

1. Start a local Freenet node in another shell:
   ```bash
   cargo make run-node
   ```
2. From a fresh checkout, run the end-to-end flow:
   ```bash
   cargo make publish-all
   ```
   This chains `build` → `sign-webapp-test` → `derive-test-contract-id` →
   `publish-email-test`. The committed test key at
   `test-contract/web-container-keys.toml` signs the webapp, and the test
   contract id (the frozen WASM with the test key's parameters) is written to
   `target/webapp/contract-id.txt`. Nothing under `published-contract/`
   changes.

### Production publish

Production uses an **uncommitted** ed25519 keypair at
`~/.config/freenet-email/web-container-keys.toml` (override with
`WEB_CONTAINER_KEY_FILE=/path/to/keys.toml`).

**One-time setup** — generate the key via the release script:

```bash
scripts/generate-production-key.sh
```

This writes the keypair with `chmod 600` and prints a reminder to back
it up offline. **Never commit this file.** Losing it means no further
release can be signed for the production contract id, and every user would
have to move to a new URL.

**End-to-end release** — use the release driver:

```bash
scripts/release.sh 0.3.0
```

See `RELEASING.md` for the full runbook, preconditions, and recovery
procedures. Under the hood this runs `cargo make publish-production`,
which chains `build` → `sign-webapp` → `verify-published-contract` →
`publish-email`. The verify step refuses to publish unless the signing key's
parameters equal `published-contract/webapp.parameters` and the committed
WASM and parameters still derive `published-contract/contract-id.txt`.

The production key and the test key give **different** contract ids,
because the id is `hash(wasm, parameters)` and the 32-byte parameters are
the verifying key itself. Only the production id is committed.

### Container contract — the stable entry point (issue #200)

The container contract is a small contract whose state points at the current
webapp. Its id, `published-contract/container-id.txt`
(`122f6AR7PyF8d8mhczuNQM4xrLtBf5t8g2iB7PEVT7KC`), is the bookmarkable URL.
Its source is `contracts/facade/` (the crate keeps its original name) and the
static HTML+JS loader it serves is `contracts/facade-loader/`. The committed
snapshot is `published-contract/container{.wasm,.parameters,-id.txt}`; CI
enforces byte-equality on the wasm, and `container.parameters` is the same
production ed25519 key the webapp contract uses (the "publisher identity").

The webapp contract's WASM is frozen too, so the webapp id is fixed and
the pointer names the same app id release after release. The container contract stays the documented entry
point: it is what lets the app move to a new webapp contract, should one ever
be needed, without breaking a bookmark.

Per release the container WASM is unchanged. Only the container contract's
state changes — its `current_app_id` pointer is re-signed and pushed via
`fdev execute update`, with the same production key. The loader HTML is
rendered with the app id baked in by `scripts/build-loader.sh` and embedded
in the new state. `prev_app_ids` keeps a small ring of previous pointers for
client-side rollback.

State framing matches the webapp contract's `[meta_len][meta][web_len][web]`,
but `meta` carries `FacadePointer { version, current_app_id, prev_app_ids }`
instead of just a webapp signature. Signature payload is canonicalized
hand-rolled bytes (see `freenet_email_core::facade::signed_payload`) to
sidestep CBOR map-ordering concerns.

`scripts/release.sh` renders, signs and UPDATEs the container pointer on
every release (#200); the UI's `lib.rs` logs both `WEB_CONTAINER_CONTRACT_ID`
and `FACADE_CONTRACT_ID` on startup.

#### Pointer lifecycle — how the container contract serves a release

1. `cargo make build` builds the UI. The webapp contract id stays
   `published-contract/contract-id.txt`.
2. `scripts/build-loader.sh <app_id>` substitutes the app id into
   `contracts/facade-loader/src/index.html.tmpl` → writes
   `contracts/facade-loader/dist/index.html`. This loader is the file
   the container contract serves; it's a static HTML+JS page that
   redirects the browser to the webapp url.
3. `cargo make pack-container-loader` tars + xzs the loader into
   `target/container/loader.tar.xz`. The gateway's `WebApp::try_from`
   pipeline (XzDecoder → tar.unpack) requires this exact framing.
4. `cargo make sign-container-state` signs a fresh `FacadePointer { version=now, current_app_id=<app>, prev_app_ids=[...] }`
   with the production key from `~/.config/freenet-email/web-container-keys.toml`.
   Output: `target/container/container.state` (signed `[meta_len][meta][web_len][web]`).
5. `fdev execute update --as-state <container_id> target/container/container.state`
   pushes the new state to the network. **`--as-state` is required** —
   default is `UpdateData::Delta`, which the container contract rejects
   silently as `InvalidUpdate`.
6. `scripts/release.sh` tags the commit it built from
   (`scripts/release-tag.sh --sha`). It refuses to continue if anything
   under `published-contract/` changed during the release.

The container contract id never changes across any of this. Users
bookmark `/v1/contract/web/<container_id>/` once and that URL keeps
working release after release.

#### Loader must postMessage, not location.replace (v0.1.8)

The gateway wraps every contract URL response in a shell page with a
sandboxed iframe and `X-Frame-Options: DENY` on the shell. Inside the
sandbox, the loader cannot `window.location.replace(<new_app_url>)` —
the new app's gateway response would have to render inside our iframe,
and XFO DENY blocks that (Firefox: "Firefox Can't Open This Page").

The fix: the loader posts `{__freenet_shell__: true, type: 'navigate', href: <new_app_url>}`
to `window.parent`. The freenet-core shell already implements
cross-contract navigation for that message — it does a top-level
`window.location.assign` outside our iframe, which loads a fresh
shell for the new contract id. See `path_handlers.rs:836` in
freenet-core for the handler.

Fallback path: if the loader is opened standalone (e.g. `?__sandbox=1`
or a dev fetch with no parent frame), it uses `window.location.replace`
so the dev UX still works.

#### Manual pointer flip / recovery

If `scripts/release.sh` aborts after publish-webapp (e.g. fdev's
300s timeout — see freenet-core#4102 — fires even though the publish
landed), resume the pointer flip manually:

```bash
# 1. Confirm the new webapp actually published.
curl -sI "http://127.0.0.1:7509/v1/contract/web/$(cat published-contract/contract-id.txt)/" \
  | head -1   # expect HTTP/1.1 200

# 2. Rebuild loader + repack + re-sign state with the production key.
cargo make sign-container-state
# (chains build-container-loader → pack-container-loader → sign)

# 3. Push the pointer update.
fdev execute update --as-state \
  "$(cat published-contract/container-id.txt)" \
  target/container/container.state
# expect "Contract updated successfully" + StateSummary

# 4. Verify the container contract now serves the new loader.
curl -s "http://127.0.0.1:7509/v1/contract/web/$(cat published-contract/container-id.txt)/?__sandbox=1" \
  | grep CURRENT_APP_ID
# expect the new app id baked in

# 5. Open the container URL in a browser. The loader should postMessage
# the shell and the shell should navigate to the webapp url.
```

If step 4 returns the old app id, the gateway likely served a stale
extracted webapp from its on-disk cache. The gateway extracts the
webapp tar.xz on GetResponse and writes the extracted files to its
webapp_cache directory; UPDATEs that change the `web` slot don't
invalidate that cache until the next contract get. Bust the cache by
hand:

```bash
# macOS:
CACHE_DIR="$HOME/Library/Caches/The-Freenet-Project-Inc.freenet/webapp_cache"
# Linux:
# CACHE_DIR="$HOME/.cache/freenet/webapp_cache"
FACADE_ID=$(cat published-contract/container-id.txt)
rm -rf "${CACHE_DIR}/${FACADE_ID}" "${CACHE_DIR}/${FACADE_ID}.hash"

# Trigger a GetResponse by hitting the MAIN URL (not ?__sandbox=1).
# The sandbox endpoint short-circuits on cache miss with a 500.
curl -s -o /dev/null "http://127.0.0.1:7509/v1/contract/web/${FACADE_ID}/"
```

This is a freenet-core gateway issue. The pointer is correct on-chain
(verified by `fdev execute get`); the staleness is local to the
gateway's extracted-webapp cache. Track downstream as a freenet-core
issue when you next encounter it.

#### What NOT to commit per release

- `target/container/container.state` is signed with the production key and
  carries a per-build timestamp version. **Do not commit it** — every
  release re-signs. Only the WASM/parameters/id snapshot
  `published-contract/container{.wasm,.parameters,-id.txt}` is checked into
  git, and it stays byte-stable across releases by design.
- `contracts/facade-loader/dist/index.html` is regenerated from
  `src/index.html.tmpl` at every release. Don't hand-edit dist; edit
  the tmpl and let `build-loader.sh` re-render.

**Inbox + AFT lockfile isolation (issue #199 Phase A)**: same pattern
extended to every other on-chain contract:

- `contracts/inbox/` — the inbox contract.
- `modules/antiflood-tokens/contracts/token-allocation-record/` — the
  AFT token-allocation-record contract.
- `modules/antiflood-tokens/delegates/token-generator/` — the AFT
  token-generator delegate.
- `modules/antiflood-tokens/interfaces/` — shared aft-interface types
  crate (analog of facade-types). Path-dep'd by all three contracts.
- `modules/identity-management/` and `modules/mail-local-state/` — the
  v0.2.x identity and local-state delegates. The UI no longer runs them
  (the mail delegate replaced both); their frozen WASM and parameters stay
  under `published-contract/wasm/v1/` because migrating their users' data
  reads them.
- `contracts/web-container/` — the webapp contract. It path-deps
  `common/`, so its lockfile follows `common/`'s versions; CI's
  `--locked` flags it when a root bump leaves it stale.

All of these are listed in `[workspace.exclude]`. Each has its own
`Cargo.lock` and =x.y.z pins on every dep that influences wasm output
(chrono, ml-dsa, freenet-stdlib, etc.). Each also has a one-line
`[workspace]` stanza so `fdev`'s `get_workspace_target_dir()` walk
doesn't panic.

Net effect: bumping a workspace dep (dioxus, ml-kem) cannot reach the
inbox, AFT or delegate build graphs. The webapp contract is the exception:
its `common/` path-dep follows root workspace bumps, so its lockfile can
need refreshing (`--locked` in `scripts/check-excluded-crates.sh` flags
that). What protects every deployed contract, that one included, is that
the shipped bytes are frozen. Lockfile isolation does not make a rebuild reproducible
(embedded build paths, #348), which is why the shipped bytes are frozen
under `published-contract/wasm/` and the UI embeds those, never a fresh
build. A deliberate rotation (e.g. a contract bugfix that needs a data
migration) is a new generation: see "Frozen artifacts" above and
`published-contract/README.md`.

**Client wire types (`wire-v1/`)**: the excluded crates pin
freenet-stdlib 0.3.5, so the UI does not link them. `wire-v1/` holds
copies of their message, state and parameter types on the workspace
stdlib, minus the contract and delegate implementations. Never change a
serialized shape there: `golden_v1.txt` holds bytes captured through the
frozen crates, and `ui/src/frozen_keys_v1.txt` holds the delegate and
contract keys the v0.2.x client derived, and tests fail if either drifts.
The committed `identity-manager-params` and `mail-local-state-params`
bytes are kept as-is (the v0.2.x delegate keys hash them). The
`getrandom_backend="custom"` cfg lives in `contracts/.cargo/` and
`modules/.cargo/` (where those crates build), not at the root, because
the UI's getrandom 0.4 needs its browser backend.

**Inbox migration (#213/#223, shipped; #251 hardening)**: each
identity's migration markers (`identity_store::MigrationMarkers`) are
stored in the mail delegate, in the identity's `IdentitySettings` item
under `"migration"`. On UI startup `identity_store::prepare` reads them
and `plan_load` compares the embedded `INBOX_CODE_HASH` against the
recorded `inbox_wasm_hash`. On drift the node loop dispatches GETs for
the old inbox keys (chained over every plausible historical hash — see
below), and the GetResponse arm decodes the old state, re-signs it, and
PUTs it under the current inbox key. Toast surfaces the migration to
the user. On first observation (`inbox_wasm_hash = None`) the UI stamps
the current hash as a baseline so the next bump is detectable. Markers
that could not be read are unknown, never absent: nothing is planned
and nothing is written back (writing defaults would wipe a pending
marker).

While a migration is under way the current key is not found, and the #288
self-heal PUTs an empty inbox there. `identity_store::placeholder_inbox_state`
dates it at the epoch, so its settings lose to the migrated ones in whichever
order the two arrive, and also to those of a new identity's inbox, which
`initial_inbox_state` dates just after the epoch (`inbox::initial_state_time`).
Never sign either with the current time. The date does not help the messages:
the contract checks incoming messages against the settings it already holds, so
an empty inbox stored first can make it refuse the whole older one. The
self-heal therefore publishes the lowest tier (`inbox::PLACEHOLDER_TIER`), which
refuses no tier. A message from a verified sender without a token is still
refused, and a migration's marker then stays set.

**Restoring an identity** (`identity_store::restore`) publishes no inbox: it
looks for the old one, which may hold mail, and only a NotFound leads to an
empty one, through the same self-heal. No answer is never "none": the GET is
repeated (`api::restored_inbox`), then the user is told to reload. NotFound does
not prove "none" either (the node also sends it when its search timed out),
which is why the self-heal's inbox must give way to an old one.

**Publishing a new identity** (`identity_store::publish_or_recover`): the page
lists it before the node has answered anything, and a node can drop a request
without a word, so a missing answer to a PUT is followed up. The v0.2.x inbox (and
the token record, with `v1-transition`) is PUT again by
`api::identity_management::follow_up`, then the user is told. The v2 inbox has its
own start loop, which never gives up; `v2::owner::start_new` tells the user when
that inbox is still not there after three minutes. Deleting the identity ends both.
Not followed up: the token generator's registration (`v1-transition` only).

**AFT contract migration (#251 improvement 3)**: same shape applied
to the AFT token-allocation-record contract. `MigrationMarkers` carries
`aft_record_wasm_hash` + `pending_aft_migration_from`;
`LEGACY_TOKEN_RECORD_CODE_HASHES` in `ui/src/aft.rs` is the
append-only oldest→newest list (parallel to
`LEGACY_INBOX_CODE_HASHES`). On startup, after the inbox loop, the
UI runs the same drift / chained-migration / persistent-retry loop
against `TOKEN_RECORD_CODE_HASH`, dispatching GETs for each prior
AFT-record key and re-PUTing the decoded `TokenAllocationRecord`
under the current key. Re-validation works because the contract's
`TokenDelegateParameters.generator_public_key` is the identity's
ML-DSA verifying key, which is unchanged across an AFT contract
bump. The token-generator delegate is not migrated (its key derives
from the identity's ML-DSA seed, not from the WASM, so it rotates
only when the seed changes — i.e. never under a deliberate
contract bump). The `current_aft_hash_not_in_legacy` test
enforces the same append-only invariant as the inbox slice.
`token_delegate_parameters_are_deterministic_per_vk` pins the
load-bearing claim that `TokenDelegateParameters::new(&vk)` encodes
byte-identically across calls.

Deliberate AFT-record rotation recipe: change the contract source (or
a `=x.y.z` pin in its `Cargo.toml`), build the new generation with
`scripts/build-wasm.sh` into `published-contract/wasm/v<N>/`, append the
prior `TOKEN_RECORD_CODE_HASH` to `LEGACY_TOKEN_RECORD_CODE_HASHES` in
`ui/src/aft.rs`, point the UI's includes at the new generation, ship. Schema
of `TokenAllocationRecord` itself must stay compatible — appending
to the legacy slice migrates state byte-for-byte; a JSON-schema
change in the same release would silently fail `validate_state`
per user and needs a dedicated re-shape pass in
`put_migrated_aft_record`.

**Chained migration (#251 improvement 2)**: `LEGACY_INBOX_CODE_HASHES`
in `ui/src/inbox.rs` is an append-only oldest→newest list of every
prior `INBOX_CODE_HASH`. `build_migration_candidates` walks from the
recorded hash forward and `migrate_inbox` dispatches a GET per
candidate; the first GetResponse to resolve wins, suppressed by
`MIGRATED_IDENTITIES` (keyed by ML-DSA verifying-key bytes, not the
mutable alias). Append the previous hash to the slice (and to
`legacy_inbox.toml`) as part of any deliberate inbox-contract bump so users
skipping releases still recover. The current `INBOX_CODE_HASH` must never appear in the slice
— enforced by the `current_hash_not_in_legacy` test.

**Sender-side recipient hash (#251 improvement 4)**: the inbox WASM
hash a recipient was running at import time is captured on the
contact (`StoredContactKeys.inbox_wasm_hash`,
`Contact.inbox_wasm_hash`) from the import-fetch `GetResponse`'s
`key.code_hash()`. The send path
(`inbox.rs::start_sending`, `aft.rs::assign_token`,
`inbox.rs::inbox_key_for_with_hash`) addresses the recipient's
inbox under THAT hash, falling back to the sender's embedded
`INBOX_CODE_HASH` when the field is absent (own-identity sends,
contacts imported before this shipped). This decouples sender and
recipient upgrade schedules — an upgraded sender can still deliver
to a non-upgraded recipient. Stored as a bs58 string (encoded via
plain `bs58::encode`, NOT `CodeHash::encode` whose `to_lowercase`
breaks the roundtrip with `ContractKey::from_params`). Migration
to a fresher hash on the recipient's side is out of scope — the
hash sticks until the user re-imports the contact card; the
in-protocol upgrade pointer (#251 improvement 1) is the longer-
term fix for that.

Every helper that derives a contact's on-chain inbox key from its
ML-DSA VK MUST go through `inbox_key_for_with_hash` with the
contact's `inbox_wasm_hash` (fallback to `INBOX_CODE_HASH`) — using
`inbox_key_for` (sender's hash) silently breaks contact recognition
for cross-version contacts. Currently:
`ui/src/app/address_book.rs::is_contact_inbox_key`,
`::lookup_by_bs58`, and the prime GETs in `ui/src/api.rs`
(`prime_contact_inbox` and the `NodeAction::CreateContact` handler). `inbox_key_for` is still correct
for OWN-identity derivations (own inbox is at the sender's embedded
hash by construction).

**Persistent migration retry (#251 improvement 5)**:
`MigrationMarkers.pending_migration_from: Option<String>` is written to
the mail delegate (`identity_store::prepare`) BEFORE the node loop
dispatches the migration GETs, and cleared (set to `None`)
only when the PUT under the current inbox key succeeds. On startup
`select_migrate_from` (in `ui/src/inbox.rs`) prefers a non-None
pending marker over the recorded hash, so a session whose GET never
resolved (node offline, contract expired) re-attempts on the next
session, including when the recorded hash already equals the current
one (planning a migration stamps it). A marker naming the current hash
has nothing to retry and is cleared.

**Container contract lockfile isolation (issue #198)**: the container
contract and its shared types crate live OUTSIDE the freenet-email workspace:

- `contracts/facade-types/` — tiny crate with `FacadePointer`,
  `FacadeMetadata`, `signed_payload()`, `FACADE_MAX_PREV_APP_IDS`. Its
  only deps are `ed25519-dalek` and `serde`.
- `contracts/facade/` — the on-chain contract crate. Path-deps on
  `freenet-email-facade-types`. Has its own `Cargo.lock` with `=x.y.z`
  pins on `byteorder`, `ciborium`, `ed25519-dalek`, `freenet-stdlib`.

Both are listed in `[workspace.exclude]` of the root `Cargo.toml`. The
freenet-email workspace re-exports the same types via
`freenet-email-core::facade::*` (path-dep on `freenet-email-facade-types`)
so signer + UI keep their existing imports unchanged.

Net effect: bumping `dioxus`, `chrono`, `ml-dsa`, or any other
workspace dep cannot rotate `container.wasm`, because cargo resolves the
container build against `contracts/facade/Cargo.lock` — not the workspace
lockfile — with the rustc pinned in `contracts/facade/rust-toolchain.toml`.
A deliberate bump of either re-keys the container contract, i.e. changes
the bookmarkable URL.

**Build hygiene**: `scripts/check-container-byte-equal.sh` rebuilds the
container contract (from `contracts/facade/`, with its own manifest and
toolchain) and
`cmp`s against `published-contract/container.wasm`. CI runs this step in
`check-contract-wasm.yml`. The main `build.yml` workflow also runs
`cargo fmt`, `cargo clippy`, `cargo test`, and a wasm32 release build
inside `contracts/facade/` so PRs that touch it are still gated.

**Status (#206 closed)**: the committed snapshot at
`published-contract/container{.wasm,.parameters,-id.txt}` is the canonical
artifact. It was produced by CI under linux/amd64 with the rustc version
pinned in `contracts/facade/rust-toolchain.toml` (1.95.0). Container builds
embed the build path, so only a build in CI's checkout path reproduces the
committed bytes; a local build elsewhere differs. The CI byte-equality
step in `check-contract-wasm.yml` is now a **release blocker**: any
rebuild that doesn't match the committed bytes fails the PR.
`check-drift` is required and runs on every PR except docs-only ones
(#339).

To regenerate the snapshot deliberately (e.g. after bumping the rustc
pin in `contracts/facade/rust-toolchain.toml` or a `=x.y.z` dep pin in
`contracts/facade/Cargo.toml`), knowing it moves the stable URL:

**On native linux/amd64**:

```bash
scripts/build-container-snapshot-linux.sh
git add published-contract/container{.wasm,.parameters,-id.txt}
git commit -m "chore(container): regenerate snapshot — <reason>"
```

**On macOS / arm64 / anything else**: qemu emulation produces wasm
bytes that drift from CI's native amd64 build (verified empirically),
so local rebuilds can't match the gate. Use the CI-bootstrap path:

1. Push the change with whatever container.wasm bytes are on disk (any
   non-empty file works — gate WILL fail).
2. The `check-contract-wasm.yml` job rebuilds and uploads the
   canonical wasm as workflow artifact `facade-wasm-rebuilt-<sha>`.
3. Download via
   `gh run download <run-id> -n facade-wasm-rebuilt-<sha>`.
4. Replace `published-contract/container.wasm`, recompute the id with
   `fdev get-contract-id --code … --parameters …`, write to
   `published-contract/container-id.txt`, commit, push.
5. CI passes.

The local `check-container-byte-equal.sh` skips with a warning on
non-canonical hosts so dev rebuilds aren't blocked.

### Reproducibility caveats

The webapp contract id is `hash(frozen wasm, production verifying key)`,
so it is fixed: `published-contract/contract-id.txt` never changes. What
differs per release is the contract's state, whose signed metadata carries
a version: the **unix timestamp at signing time** (see `sign-webapp` /
`sign-webapp-test` in `Makefile.toml`).

Why timestamp instead of a deterministic-from-source value: the
on-chain webapp contract update check requires strictly monotonic
versions. The previous scheme (commit-hash hex truncated to u32) was
not monotonic — newer commits could hash lower than the deployed
state — and broke the v0.1.1 publish. Commit count
(`git rev-list --count HEAD`) is monotonic per branch but starts at
~22, far below the version (~1.6e9) the chain already accepted under
the broken scheme. Timestamp is the simplest source that's always
above the deployed value, and a re-run after a failed publish always
signs a newer version than any attempt before it.

GNU tar is still required by `compress-webapp` for the
`--sort=name --mtime=… --owner=0 --group=0` flags; the resulting
archive is reproducible given the same UI build, but the per-build
timestamp injected at signing time means the final signed bytes differ.
Install GNU tar:

```bash
brew install gnu-tar   # provides `gtar`
```

The `cargo make compress-webapp` target detects `gtar` / GNU `tar`
automatically and emits a loud warning when falling back to BSD tar.
`scripts/release.sh` errors out at preflight if GNU tar is missing.

### Security — committed test key

The ed25519 keypair at `test-contract/web-container-keys.toml` is
**committed on purpose** so the test contract ID is reproducible
across clones. Anyone with read access to this repository can sign
webapps under the test contract ID, but the key grants no access to
any user data and must never be reused for production. See
`test-contract/README.md` for the full threat model.

### Regenerating test keys

Two committed test keys live under `test-contract/`:

1. **Web container signer** (`test-contract/web-container-keys.toml`) —
   ed25519, used to sign test webapps. Gives the test contract id, which
   `derive-test-contract-id` writes to `target/webapp/contract-id.txt`.
2. **Identity delegate** (`test-contract/identity/identity-manager-key.*.pem`) —
   P-384, used by the v0.2.x `identity-management` delegate. The shipped delegate
   parameters derived from it are frozen as
   `published-contract/wasm/v1/identity-manager-params`.

**To rotate the web-container test key:**

```bash
rm test-contract/web-container-keys.toml
cargo make generate-web-container-keys
cargo make derive-test-contract-id   # the new test id, under target/
git add test-contract/web-container-keys.toml
git commit -m "chore: rotate committed web-container test key"
```

The test contract id changes; the production snapshot in
`published-contract/` does not.

**Do not rotate the identity delegate key.** The delegate's key is
`blake3(code_hash ‖ params)`, so new parameters mean a new delegate key, and
every identity stored under the shipped one would need a migration. The UI
embeds the frozen parameters, so regenerating them under
`modules/identity-management/build/` (`cargo make generate-identity-params`)
changes nothing that ships until a new generation adopts them.

## End-to-end testing

### QA inventory

`docs/qa/manual-test-inventory.md` is the source of truth for what's
covered automatically vs what needs manual exercise. Consult it before
merging non-trivial UI/contract changes and update it when a test is
added or removed. The `freenet-mail-qa` skill at
`.claude/skills/freenet-mail-qa/SKILL.md` instructs agents on when and
how to use the matrix.

### Automated (Playwright)

The Playwright suite at `ui/tests/` tests the UI in offline mode
(`--features example-data,no-sync`) across two
Chromium profiles: Desktop Chrome and Pixel 5.

One-time setup:

```bash
cargo make test-ui-playwright-setup
```

Run the full suite (builds UI, starts dev server, runs tests, tears down):

```bash
cargo make test-ui-playwright
```

Or manually:

```bash
# Terminal 1: start the dev server
cd ui && dx serve --port 8082 --features example-data,no-sync --no-default-features

# Terminal 2: run tests
cd ui/tests && npx playwright test
```

The `example-data` feature seeds two identities (`address1`,
`address2`) with seeded mail, and delivers between them through the page's
model of the v2 inboxes — no Freenet node required. A first message waits in
the recipient's new-contacts queue until it is accepted. The Playwright tests
exercise multi-turn cross-inbox messaging (compose → send → switch
identity → verify delivery → reply).

There's also `ui/tests/production-liveness.spec.ts`, a minimal
browser-loads-and-mounts check used by
`scripts/smoke-test-production.sh` against a deployed `use-node`
webapp. It deliberately doesn't exercise identity creation or
messaging — see `RELEASING.md` §"Post-release smoke test" for the
scope and the rationale.

### Automated real-node harness

`ui/tests/live-node.spec.ts` drives the real `use-node` build through
the AFT permission flow against the isolated 2-node network from
`scripts/run-isolated-nodes.sh`. The build has the UI's `v1-transition`
feature, since that flow is the v0.2.x way of sending, so it cannot run while the
UI embeds a frozen delegate, as it does now. `cargo make test-e2e-inbox-v2` sends as v0.3.0
does and also runs `ui/tests/live-state.spec.ts`, for whatever does not depend on
the way of sending. One command runs the full pipeline:

```bash
cargo make test-e2e-inbox-v2     # while a frozen delegate is embedded, as now
cargo make test-e2e-real-node    # only with an unfrozen v1-transition delegate
```

Each wipes any prior iso-node state, brings up gw + peer on free ports
under `target/iso` (`FREENET_E2E_ROOT` and `FREENET_ISO_*` override them;
CI uses `~/freenet-mail-iso`), publishes the webapp to the gw, then runs
Playwright with
`FREENET_EMAIL_BASE_URL` pointing at the published contract URL.
The harness only writes to a node it started: `run-isolated-nodes.sh`
refuses any listener its pidfile does not name, and `publish-email-iso`
runs its `check-ours` first. nova runs a production gateway on the old
default ports, 7510 and 31338.
`live-node.spec.ts` covers the send-via-address-book → AFT permission → inbox UPDATE
round trip, replies, and sent and deleted mail across a reload.

To leave the iso nodes up for inspection after the run:

```bash
FREENET_E2E_KEEP=1 cargo make test-e2e-inbox-v2
cargo make iso-nodes-status
cargo make iso-nodes-down   # when done
```

The host's permission overlay is driven by polling
`/permission/pending` on the gateway and POSTing
`{"index": 0}` to `/permission/{nonce}/respond` — see the
`startPermissionPump` helper in the spec. This avoids coupling
to the gateway shell page's overlay HTML.

Log assertions tail `<iso root>/gw/logs/freenet.*.log`
(override via `FREENET_ISO_GW_LOG_DIR`) and grep for
`UPDATE_PROPAGATION` and `allocate_token`; `live-state.spec.ts` looks for the
node compiling the mail delegate's code hash (proof that the delegate the page
embeds ran on the node). Day-1 AFT cap is dodged by wiping node data per run, so
single-identity self-send works for the first send of the run.

CI scope: `e2e-real-node.yml` runs both suites on every PR, on tags and
nightly, and this one only while the UI embeds an unfrozen delegate.

### Manual E2E checklist (against a local node)

This checklist validates the pieces that unit tests and Playwright
can't cover: real WebSocket framing and a real sealed round trip through
the v2 inbox contract state. (The v0.2.x way of sending, AFT tokens
included, is only in `cargo make test-e2e-real-node` and
`test-e2e-background`.)

1. `cargo make run-node` in one terminal
2. `cargo make publish-email-test` in another
3. Open the published webapp URL in the browser
4. Create identity A and identity B
5. As B, click "Share address" and copy the share text: `name@address` (36
   characters after the `@`), then a `verify: <six words>` fingerprint line for
   out-of-band verification
6. As A, click "+ Import contact", paste B's share text, set a local label, click
   Import (Settings, Address & new contacts, Add a contact takes the same text)
7. A sends a message to B by typing the imported alias into the To field
   (the compose form should show a fingerprint badge once the alias resolves);
   the outcome names B's new-contacts queue
8. B opens Settings, Address & new contacts, accepts A, and reads the message
   in the inbox
9. A sends B another message: it goes straight to B's inbox

Notes:
- Single-user identity creation only validates the inbox/AFT/encryption
  pipeline. Cross-identity messaging requires the address-book share/import
  flow because contact pubkeys are not auto-discovered yet (see issue #42).
- For two browsers / two nodes, use the iso-nodes harness from #41 and run
  steps 5–6 on each side.
