# `published-contract/`

The exact bytes freenet-email ships on Freenet, committed and frozen.

A Freenet contract's id is `hash(wasm, parameters)` and a delegate's key is
`blake3(blake3(wasm) ‖ params)`. Users' inboxes, token records, identities
and local state live under those keys, and their bookmarks point at the
contract ids. So these files are not build outputs to refresh: they are the
keys themselves. Builds never regenerate them, and nothing in the release
flow writes to this directory.

Rebuilding the `wasm/v1/` files from source does not reproduce them. Each build embeds the
absolute paths of the machine that ran it (panic locations name source files
under `$CARGO_HOME` and the checkout), so the same commit built in two places
gives two different keys (#348). The `wasm/v2/` files were built by
`scripts/build-wasm.sh`, which removes those paths, so the source does reproduce
them, and CI checks that it still does.

## Contents

| File | What it is |
| ---- | ---------- |
| `web_container_contract.wasm` | The webapp contract: serves the signed UI archive |
| `webapp.parameters` | 32 bytes: the production ed25519 verifying key that signs each release |
| `contract-id.txt` | The webapp contract id, `GeQLXXR8sfGe31BNRJoVxkvGUTnBkufJ4gTaoX5NWnU5` |
| `container.wasm` | The container contract: the stable entry point that points at the current webapp |
| `container.parameters` | The same production verifying key |
| `container-id.txt` | The container contract id, `122f6AR7PyF8d8mhczuNQM4xrLtBf5t8g2iB7PEVT7KC` |
| `wasm/v1/` | The v0.2.x contract and delegate WASM, which the UI still embeds to migrate from, with code hashes and delegate parameters |
| `wasm/v2/` | The mail delegate and inbox v2 contract that v0.3.0 ships, with code hashes |
| `frozen.sha256` | A sha256 pin for every file above |

`wasm/v1/` holds:

| WASM | Kind | Code hash file | Parameters |
| ---- | ---- | -------------- | ---------- |
| `freenet_email_inbox` | contract | `inbox_code_hash` | per user |
| `freenet_token_allocation_record` | contract | `token_allocation_record_code_hash` | per user |
| `freenet_token_generator` | delegate | `token_generator_code_hash` | per user |
| `identity_management` | delegate | `identity_management_code_hash` | `identity-manager-params` |
| `mail_local_state` | delegate | `mail_local_state_code_hash` | `mail-local-state-params` |

`wasm/v2/` holds:

| WASM | Kind | Code hash file | Source and features | Parameters |
| ---- | ---- | -------------- | ------------------- | ---------- |
| `mail_delegate` | delegate | `mail_delegate_code_hash` | `delegates/mail-delegate`, `freenet-main-delegate` | none, so its key is `blake3(code hash)` |
| `inbox_v2` | contract | `inbox_v2_code_hash` | `contracts/inbox-v2`, `contract` | the inbox's address and the Ghost Key master |

The mail delegate's `v1-transition` feature hands an identity's signing seed to
the page. It is for tests only: `scripts/check-release-delegate.sh` and
`scripts/check-release-scrub.sh` refuse a release that has it.

The UI pulls these in with `include_bytes!` / `include_str!`
(`ui/src/api.rs`, `inbox.rs`, `aft.rs`, `local_state.rs`, `mail_delegate/node.rs`,
`v2/mod.rs`), `ui/build.rs`
refuses to build if one is missing, and a test per artifact checks the
embedded WASM against its embedded code hash.

`identity-manager-params` and `mail-local-state-params` were derived from
the committed test keys under `test-contract/`. That material is not
secret: it is already embedded in the published webapp, which every user
downloads.

## What changes per release

Only the webapp contract's **state**: the UI archive and its signed
metadata, whose version is the signing timestamp. The webapp contract id
stays `GeQLXXR8…` because neither its WASM nor its parameters change, and the
container contract keeps pointing at it.

`cargo make publish-production` checks that the signing key matches
`webapp.parameters` and that the committed files still derive
`contract-id.txt` (`verify-published-contract`), then publishes under that
id. The test flow (`publish-email-test`, `publish-all`) derives its own id
from the frozen WASM and the committed test key's parameters into
`target/webapp/contract-id.txt`; it never touches this directory.

## Checks

```bash
scripts/check-frozen-artifacts.sh        # byte pins, code hashes, derived ids
scripts/check-frozen-immutable.sh <base> # nothing frozen changed since <base>
scripts/check-container-byte-equal.sh    # container rebuild == container.wasm (linux/amd64)
scripts/check-wasm-builds.sh             # v1 sources still build reproducibly
scripts/check-delegate-frozen.sh         # mail_delegate == its source's build
scripts/check-inbox-frozen.sh            # inbox_v2 == its source's build
```

CI runs them all (`check-contract-wasm.yml`). The pre-commit hook
(`.githooks/pre-commit`) also refuses a commit that modifies, deletes,
renames or retypes a pinned file or a file under `wasm/`, or changes an
existing pin row.

## Adding a generation

A contract or delegate fix that must change its WASM moves its users' data
to a new key, so it ships as a new generation beside the old one, never in
place of it:

1. Record the outgoing generation in the matching registry at the repo
   root: `legacy_inbox.toml`, `legacy_identity_delegate.toml` or
   `legacy_local_state_delegate.toml`. `ui/build.rs` validates every row and
   refuses an empty registry; `ui/src/legacy_registry.rs` pins the rows. The
   mail delegate and inbox v2 have had one generation and so have no registry
   yet: the first change to either adds one.
2. Build the new WASM reproducibly:
   ```bash
   scripts/build-wasm.sh <crate-dir> <contract|delegate> <features> \
       published-contract/wasm/v3/<name>
   ```
   It remaps build-machine paths to fixed prefixes and refuses an artifact
   that still contains one (`scripts/check-wasm-paths.sh`), so any machine
   reproduces the bytes.
   Build on linux/amd64 with the toolchain `rust-toolchain.toml` selects, as
   CI does. If CI's build of the mail delegate or inbox v2 still differs from
   yours, commit CI's: the failed `check-drift` run uploads it as
   `mail-delegate-rebuilt-<sha>` or `inbox-v2-rebuilt-<sha>`.
3. Commit the new `wasm/v3/` files with their code hashes, add their rows to
   `frozen.sha256` and `scripts/check-frozen-artifacts.sh`, and point at `v3`
   the UI's includes, the delegate's (`inbox_jobs.rs`) and the scripts that
   name the `v2` file.
   Files here can never change once merged. While the source is still changing,
   keep the build in `published-contract/candidate/` instead, which
   `scripts/check-release-delegate.sh` refuses to release, and move it when the
   release is ready. `scripts/check-delegate-frozen.sh` and
   `check-inbox-frozen.sh` compare the source with `v2`, so point the one you
   are changing at that build in the same commit.
4. Ship the migration that moves users' data from the old key to the new one
   in the same release.

The webapp and container contracts are never re-keyed: a new id is a new URL.
