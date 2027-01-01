# Freenet Mail

A decentralized email client that runs on [Freenet](https://freenet.org):
no servers, no accounts, and end-to-end encrypted. Mail from people you
have not accepted waits in a queue of its own, outside your inbox.

Messages live in per-user inbox contracts on the Freenet network,
encrypted with post-quantum ML-KEM-768 (NIST FIPS 203) and signed by
their sender with ML-DSA-65 (NIST FIPS 204). The UI is a Dioxus
web app served from a signed web-container contract, fronted by a
stable **container contract** so the bookmarkable URL never changes
between releases.

> **Status**: pre-alpha. The protocol may still change. Don't store
> anything you'd mind losing.

## Try it

1. **Install Freenet.** Follow the
   [Freenet quickstart](https://freenet.org/quickstart/) to get a
   network-connected node running on `127.0.0.1:7509`.

2. **Open the app at its stable URL:**

   ```
   http://127.0.0.1:7509/v1/contract/web/122f6AR7PyF8d8mhczuNQM4xrLtBf5t8g2iB7PEVT7KC/
   ```

   New releases arrive at the same address, so you can bookmark it.
   (The id is also in
   [`published-contract/container-id.txt`](published-contract/container-id.txt).)

3. **Create an identity, and save its recovery key** in a password
   manager. Your private keys are kept by your Freenet node, not in
   browser storage, so you need the recovery key to restore the identity
   if you lose that node. Anyone who has the key can use your identity.

4. **Exchange addresses.** The ↗ button next to your identity shows your
   address, `name@address`, and a `verify:` line of six words. Press Copy
   and send both.
   "Import contact" takes theirs: compare the six words with them some
   other way, such as by phone.

5. **Send a message.** Your first message to someone waits until they
   accept you, under Settings, "Address & new contacts". After that, your
   mail goes straight to their inbox.

**Coming from v0.2?** Mail moves your identities, contacts and mail over
the first time you open it. Then save the recovery key of every identity
again, even if you saved one in v0.2, and press "I've saved it". Mail clears
the old copy on your node only after that, over the next few times you open
it. "Migration status" on the first screen says if something is holding it up.
You cannot write to someone who has not opened v0.3.0 yet.

## How it works

Three on-chain contracts and one delegate make up the system:

- **Container contract** ([`contracts/facade/`](contracts/facade/)) —
  stable bookmarkable entry point. Its state is a signed
  `FacadePointer { current_app_id, prev_app_ids }`; the served
  payload is a static HTML+JS shell that `postMessage`s the gateway
  shell to navigate to the webapp. Per release its wasm is unchanged —
  only the pointer state is updated, via `fdev execute update --as-state`
  signed with the production key.
- **Webapp contract** ([`contracts/web-container/`](contracts/web-container/)) —
  hosts the compiled Dioxus UI. Its contract id is
  `hash(wasm, ed25519_pubkey)`; the wasm is frozen, so the id stays
  `GeQLXXR8sfGe31BNRJoVxkvGUTnBkufJ4gTaoX5NWnU5` and each release only
  publishes a newly signed UI as its state. This is an internal id that
  the container contract forwards to: to open or link the app, use the
  URL under [Try it](#try-it).
- **Inbox contract** ([`contracts/inbox-v2/`](contracts/inbox-v2/)):
  one per identity. It holds encrypted messages until their owner collects
  them, and decides what may be added. A contact writes with a pass that
  the owner gave them and can revoke, and an invite admits a few messages.
  Everyone else shares a new-contacts queue of 16 places, which the owner
  can limit to senders who prove a
  [Ghost Key](https://freenet.org/ghostkey/).
- **Mail delegate** ([`delegates/mail-delegate/`](delegates/mail-delegate/)):
  runs inside the user's own Freenet node. It holds their private keys,
  contacts and saved mail, and signs and decrypts for the UI. If the node
  allows it to run in the background, it also collects mail while no Mail
  tab is open.

The wasm of all four is frozen in
[`published-contract/`](published-contract/README.md), because their ids,
and so the place where a user's data lives, depend on its exact bytes.
[`contracts/inbox/`](contracts/inbox/) and [`modules/`](modules/) hold the
v0.2 contracts and delegates. Mail reads them to move a v0.2 user's data
over, and still publishes a v0.2 inbox for each new identity, so that
importing a contact by a v0.2 address works.

### What others can see

Inbox contracts are public: anyone on the network can read one and watch it
change. In a v0.3.0 inbox, message text, titles and sender names are
encrypted. These things are not:

- **About you:** your public keys, whether you take mail from anyone or only
  from Ghost Key holders (and of which tier), how often you change these
  settings, when all your passes were last reset, and roughly when your node last
  updated the inbox.
- **About each message:** when it arrived and when you collected it, the hour
  it was sent, and which of three sizes it is (8, 16 or 32 KiB).
- **About your contacts:** each one writes under a random number that stays
  the same. An observer can count these numbers, see how often each one
  writes, and see which one you cut off when you revoke a pass, but the
  number does not say who it is. Someone who watches two inboxes may link
  them by timing.
- **About invites:** how many messages an invite allows and how many have
  been used.
- **About Ghost Key senders:** if you limit new contacts to Ghost Key
  holders, each waiting message shows the sender's Ghost Key, its tier and
  its month.

[`docs/metadata-fields.toml`](docs/metadata-fields.toml) lists every public
field of a v0.3.0 inbox and why it is public.

**The v0.2 inbox shows more.** Mail still in one shows each sender's public
key, which identifies them, and moving to v0.3.0 does not remove it. The
setting "Accept verified senders without tokens" publishes the public keys of
the contacts you have verified. It is off by default and affects only mail
sent from v0.2, so leave it off. If you turned it on, turning it off takes the
list out of your inbox.

### Why two contracts in front of the UI?

A Freenet contract id is `hash(wasm, parameters)`. The webapp contract's
wasm is frozen, so its id is fixed; the container contract is a stable
entry point that can follow the app if it ever has to move. It is a tiny wasm contract that's deliberately
frozen — its lockfile is isolated from the workspace, its rustc version is
pinned in `contracts/facade/rust-toolchain.toml`, and CI byte-checks every
PR against the committed `published-contract/container.wasm`. Releases
update the pointer state inside it rather than re-deploying it.

## Contributing

See [`AGENTS.md`](AGENTS.md) for the developer guide: build setup,
feature-flag matrix, publishing pipeline, Playwright tests, and the
manual E2E checklist.

See [`RELEASING.md`](RELEASING.md) for the production release
runbook, including container pointer flips and recovery.

## License

Licensed under the GNU Lesser General Public License v3.0 or later
(LGPL-3.0-or-later). See [`COPYING.LESSER`](COPYING.LESSER) and
[`COPYING`](COPYING) for the full license text.
