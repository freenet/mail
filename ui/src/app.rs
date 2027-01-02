#[cfg(feature = "example-data")]
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::atomic::AtomicUsize;
use std::{borrow::Cow, cell::RefCell, rc::Rc};

use chrono::Utc;
use dioxus::prelude::*;
use freenet_stdlib::prelude::ContractKey;
use futures::FutureExt;
use futures::future::LocalBoxFuture;
use ml_dsa::MlDsa65;
use ml_kem::{EncapsulationKey, MlKem768};
use wasm_bindgen::JsValue;

pub(crate) use login::{Identity, LoginController};

use crate::api::{TryNodeAction, node_response_error_handling};
use crate::testid;
use crate::{
    DynError,
    api::WebApiRequestClient,
    inbox::{DecryptedMessage, InboxModel, MessageModel},
};

pub(crate) mod address_book;
pub(crate) mod backup_panel;
pub(crate) mod backup_token;
pub(crate) mod contact_rename;
// Offline builds keep contacts in memory only; they still compile this so
// its tests run against the in-page delegate.
#[cfg_attr(not(feature = "use-node"), allow(dead_code))]
pub(crate) mod contact_store;
pub(crate) mod identity_store;
pub(crate) mod login;
#[cfg(all(feature = "example-data", target_family = "wasm"))]
mod migration_fixture;
pub(crate) mod migration_view;
pub(crate) mod settings;
pub(crate) mod v2_view;

thread_local! {
    /// The branch `app()` rendered last, so a change can be logged.
    static LAST_BODY: std::cell::Cell<&'static str> = const { std::cell::Cell::new("none") };
}

#[derive(Clone, Debug)]
pub(crate) enum NodeAction {
    LoadMessages(Box<Identity>),
    /// The identities the mail delegate holds, read at startup in a task
    /// (`identity_store::load_and_report`): restore their inboxes, AFT
    /// records and token-generator delegates, and run the contract
    /// migrations.
    IdentitiesLoaded {
        identities: Vec<identity_store::LoadedIdentity>,
    },
    /// An identity just restored on this node: list it and look for its inbox
    /// on the network. Nothing is published unless the node answers that there
    /// is none (`identity_store::restore`).
    IdentityRestored {
        loaded: Box<identity_store::LoadedIdentity>,
    },
    /// Surface an identity the mail delegate just created (offline, also a
    /// restored one). Its keys are already in the delegate; the contracts are
    /// published by the `CreateContract` / `CreateDelegate` actions sent with
    /// it (`identity_store::publish`).
    CreateIdentity {
        identity: Box<Identity>,
        /// Whether a backup of this identity's keys is known to exist (the
        /// user confirmed "I've saved it" while creating, or restored from a
        /// recovery key / backup file); see
        /// `login::record_backup_after_create`.
        backed_up: bool,
    },
    CreateContract {
        alias: Rc<str>,
        contract_type: ContractType,
        identity: Box<Identity>,
        /// The signed initial inbox state (the delegate signs it). Empty for
        /// `ContractType::AFTContract`, whose record starts empty.
        inbox_state: Vec<u8>,
    },
    /// Push a signed `ModifySettings` delta updating the recipient
    /// anti-flood policy on the inbox contract owned by `identity`
    /// (#85). Owner-only; the contract verifies the signature against
    /// `params.pub_key` before accepting.
    UpdateInboxPolicy {
        identity: Box<Identity>,
        required_tier: freenet_mail_wire_v1::aft::Tier,
        max_age_secs: u64,
    },
    /// Push a signed `ModifySettings` delta updating the verified-sender
    /// bypass setting and the `verified_senders` allow-list on the inbox
    /// contract owned by `identity` (#150). Owner-only — same gate as
    /// `UpdateInboxPolicy`. The full current `verified_senders` set is
    /// sent; the contract replaces its stored set atomically.
    UpdateVerifiedBypass {
        identity: Box<Identity>,
        allow_verified_skip_token: bool,
        verified_senders: std::collections::BTreeSet<Vec<u8>>,
    },
    CreateDelegate {
        alias: Rc<str>,
        identity: Box<Identity>,
        /// The v1 token-generator delegate's parameters, from the mail
        /// delegate (`V1AftParams`). They carry the signing seed.
        aft_params: crate::mail_delegate::ops::SecretBytes,
    },
    /// Store a new contact in the identity-management delegate.
    CreateContact {
        contact: address_book::Contact,
    },
    /// Fetch the inbox state for `inbox_address` (bs58 ContractInstanceId)
    /// so the ImportContact modal can populate the contact's pubkeys +
    /// fingerprint preview. On `GetResponse`, the api.rs handler routes
    /// the parsed state back into `IMPORT_FETCH_RESULT` for the modal to
    /// observe. See the import flow in `ui/src/app/login.rs`
    /// (`ImportContactForm`).
    FetchContactKeys {
        inbox_address: String,
        /// True for the one automatic retry of a timed-out fetch (#397).
        retry: bool,
    },
    /// Remove a contact from the identity-management delegate.
    DeleteContact {
        alias: String,
    },
    /// Rename an own identity. The keypair is preserved — this is a
    /// purely local relabel. Implemented as DeleteIdentity{old} +
    /// CreateIdentity{new, same key, same extra} to avoid a delegate
    /// version bump (see issue #32). Identity is moved through the
    /// action so the keypair travels with it without re-reading
    /// ALIASES on the consumer side.
    RenameIdentity {
        old: Rc<str>,
        new: Rc<str>,
        identity: Box<Identity>,
    },
    /// Delete an own identity from this device. Removes the entry from the
    /// identity-management delegate and from local in-memory stores
    /// (ALIASES, User.identities). The inbox + AFT contracts themselves
    /// remain on-chain but become unreachable from this device: there is
    /// no on-chain "delete contract" primitive, and without the keypair
    /// nobody can sign deltas against them anyway. Irreversible without
    /// the backup file.
    DeleteIdentity {
        identity: Box<Identity>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ContractType {
    InboxContract,
    AFTContract,
}

impl Display for ContractType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContractType::InboxContract => write!(f, "InboxContract"),
            ContractType::AFTContract => write!(f, "AFTContract"),
        }
    }
}

pub(crate) fn app() -> Element {
    use_context_provider(|| Signal::new(login::LoginController::new()));
    let login_controller = use_context::<Signal<login::LoginController>>();
    // Initialize and fetch shared state for User and InboxView.
    use_context_provider(|| Signal::new(User::new()));
    let user = use_context::<Signal<User>>();
    use_context_provider(|| Signal::new(InboxView::new()));
    let inbox = use_context::<Signal<InboxView>>();
    use_context_provider(InboxesData::new);
    let inbox_data = use_context::<InboxesData>();
    // Address-book generation counter (#134). Bumped on every
    // CreateContact / DeleteContact so inbox components subscribed via
    // `.read()` re-render and pick up the updated verification state.
    use_context_provider(|| AddressBookGen(Signal::new(0u32)));
    let ab_gen = use_context::<AddressBookGen>();
    // Toast queue is provided at the root so both the node-comms coroutine
    // (which surfaces async AFT failures) and all UI components can push/read
    // toasts without an extra Signal thread-local.
    use_context_provider(|| crate::toast::ToastQueue::new(Vec::new()));
    let toast = use_context::<crate::toast::ToastQueue>();
    crate::toast::set_root_queue(toast);
    contact_store::set_view(login_controller, ab_gen);
    // Modal signals lifted to the root so that both the login pane
    // (IdentifiersList) and the inbox (UserInbox → Settings → Contacts)
    // can open these modals. Fixes #158.
    //
    // The actual modal *components* are rendered inside their respective
    // CSS-scope roots (div.fm-pre in IdentifiersList, div.fm-app in
    // UserInbox) so that the `.veil`/`.modal` CSS rules apply correctly.
    // These context providers are still here so both subtrees share the
    // same signal instances.
    use_context_provider(|| Signal::new(login::ImportBackup(false)));
    // The restore form lives in the identities pane, with its styles and
    // contexts, so asking for it from the inbox (Settings, Restore) shows that
    // pane until the form closes.
    let restoring = use_context::<Signal<login::ImportBackup>>().read().0;
    use_context_provider(|| Signal::new(login::ImportContact::default()));
    use_context_provider(|| Signal::new(login::ShareContact(false)));
    use_context_provider(|| Signal::new(login::SharePending::default()));

    #[cfg(all(feature = "use-node", not(feature = "no-sync")))]
    {
        let _ = toast;
        let sync: Coroutine<NodeAction> = use_coroutine(move |rx| {
            let login_controller = login_controller;
            let user = user;
            let fut = crate::api::node_comms(rx, login_controller, user, inbox_data, ab_gen)
                .map(|_| Ok(JsValue::NULL));
            let _ = wasm_bindgen_futures::future_to_promise(fut);
            async {}.boxed_local()
        });
        identity_store::set_action_sender(sync);
    }
    #[cfg(any(not(feature = "use-node"), feature = "no-sync"))]
    {
        let _ = inbox_data;
        let _ = toast;
        let mut login_ctl = login_controller;
        let mut ab_gen = ab_gen;
        let mut user_sig = user;
        let sync: Coroutine<NodeAction> =
            use_coroutine(move |mut rx: UnboundedReceiver<NodeAction>| async move {
                use futures::StreamExt;
                while let Some(action) = rx.next().await {
                    // Branches don't compose into a let-chain because
                    // CreateContact moves `contact` and the match would
                    // bind it inside a guard.
                    #[allow(clippy::collapsible_match)]
                    match action {
                        NodeAction::CreateContact { contact } => {
                            if let Err(e) = address_book::insert_contact(contact) {
                                crate::toast::push_toast_detached(
                                    format!("The contact wasn't saved: {e}."),
                                    crate::toast::ToastLevel::Error,
                                );
                            } else {
                                login_ctl.write().updated = true;
                                // Bump generation so MessageList / OpenMessage
                                // re-render and reflect the new contact (#134).
                                let prev = *ab_gen.0.read();
                                ab_gen.0.set(prev.wrapping_add(1));
                            }
                        }
                        NodeAction::DeleteContact { alias } => {
                            address_book::remove_contact(&alias);
                            login_ctl.write().updated = true;
                            // Bump generation so inbox rows that showed the
                            // removed contact as "verified" revert to
                            // "unknown sender" (#134).
                            let prev = *ab_gen.0.read();
                            ab_gen.0.set(prev.wrapping_add(1));
                        }
                        // Offline mode: register the identity in memory the
                        // way the example-data seeding does, so the create
                        // and restore flows end in a usable identity (and
                        // are testable in Playwright) without a node.
                        // The in-page delegate already holds the identity.
                        #[cfg(feature = "example-data")]
                        NodeAction::CreateIdentity {
                            identity,
                            backed_up,
                        } => {
                            if Identity::get_alias(&identity.alias).is_none() {
                                let mut identity = *identity;
                                identity.id = UserId::new();
                                let alias = identity.alias.clone();
                                Identity::register_example(identity.clone());
                                user_sig.write().identities.push(identity);
                                login::record_backup_after_create(&alias, backed_up);
                                login_ctl.write().updated = true;
                            }
                        }
                        // The offline fixtures' migrated identities.
                        #[cfg(feature = "example-data")]
                        NodeAction::IdentitiesLoaded { identities } => {
                            for loaded in identities {
                                let identity = Identity::from_info(&loaded.info, UserId::new());
                                let identity = Identity::upsert(identity, user_sig);
                                address_book::register_identity(&identity);
                            }
                            login_ctl.write().updated = true;
                        }
                        NodeAction::RenameIdentity { old, new, identity } => {
                            // The in-page delegate holds the identity, as a
                            // node's would: rename it there, then relabel.
                            let outcome =
                                identity_store::rename_identity(&identity, &old, &new, user_sig)
                                    .await;
                            match identity_store::rename_failure_text(&old, &outcome) {
                                None => login_ctl.write().updated = true,
                                Some(text) => {
                                    crate::toast::push_toast_detached(
                                        text,
                                        crate::toast::ToastLevel::Error,
                                    );
                                }
                            }
                        }
                        NodeAction::DeleteIdentity { identity } => {
                            // The in-page delegate holds the identity, as a
                            // node's would: delete it there first, through
                            // the same paged deletion the node build uses.
                            if let Err(e) = identity_store::delete_with_progress(
                                identity.addr,
                                identity.generation,
                                &identity.alias,
                            )
                            .await
                            {
                                crate::toast::push_toast_detached(
                                    e,
                                    crate::toast::ToastLevel::Error,
                                );
                                let unfinished =
                                    identity_store::refresh_unfinished_deletions().await;
                                if identity_store::settle_after_failed_deletion(
                                    &identity,
                                    unfinished.as_deref(),
                                    &mut user_sig.write(),
                                ) {
                                    login_ctl.write().updated = true;
                                    let prev = *ab_gen.0.read();
                                    ab_gen.0.set(prev.wrapping_add(1));
                                }
                                continue;
                            }
                            identity_store::drop_from_page(&identity, &mut user_sig.write());
                            login_ctl.write().updated = true;
                            let prev = *ab_gen.0.read();
                            ab_gen.0.set(prev.wrapping_add(1));
                        }
                        _ => {}
                    }
                }
            });
        identity_store::set_action_sender(sync);
    }
    #[allow(unused_variables)]
    let actions = use_coroutine_handle::<NodeAction>();
    #[cfg(all(feature = "example-data", target_family = "wasm"))]
    use_hook(migration_fixture::start);

    // Storybook short-circuit (#270): when the URL carries `?story=<name>`
    // AND this is an `example-data` build, render the isolated thread-component
    // host instead of the normal app. Fully cfg-gated so `use-node` builds
    // never compile it and the production path is untouched when no `?story=`
    // is present.
    #[cfg(feature = "example-data")]
    if let Some(story) = storybook::story_param() {
        let app_name = crate::app_name();
        return rsx! {
            document::Title { "{app_name}" }
            storybook::Storybook { story }
        };
    }

    {
        let u = user.read();
        let branch = if !u.identified {
            "login"
        } else if restoring {
            "restore"
        } else if u.logged_id().is_some() {
            "inbox"
        } else {
            "identities"
        };
        LAST_BODY.with(|last| {
            if last.get() != branch {
                crate::log::info(format!(
                    "app body: {} -> {branch} (active_id={:?}, identities={})",
                    last.get(),
                    u.active_id.map(|id| id.0),
                    u.identities.len()
                ));
                last.set(branch);
            }
        });
    }
    // Render login page if user not identified, otherwise render the inbox or identifiers list based on user's logged in state
    let body = if !user.read().identified {
        rsx! {
            login::GetOrCreateIdentity {}
        }
    } else if let Some(id) = user.read().logged_id().filter(|_| !restoring) {
        #[cfg(all(feature = "use-node", not(feature = "no-sync")))]
        {
            inbox
                .read()
                .load_messages(id, &actions)
                .expect("load messages");
        }
        #[cfg(feature = "example-data")]
        {
            inbox
                .read()
                .load_example_messages(id)
                .expect("load mock messages");
        }
        rsx! {
           UserInbox {}
        }
    } else {
        rsx! {
           login::IdentifiersList {}
        }
    };
    let app_name = crate::app_name();
    rsx! {
        document::Title { "{app_name}" }
        {body}
    }
}

/// Reactive store of loaded inbox models. Mirror of freenet-river's
/// `ROOMS` Signal pattern (issue #101). Wrapping a `Signal` rather than
/// an `ArcSwap` means component reads (`inboxes.read()`) auto-subscribe
/// for re-render on writes — no separate bump-signal needed.
#[derive(Clone, Copy)]
pub(crate) struct InboxesData(pub(crate) Signal<Vec<Rc<RefCell<InboxModel>>>>);

/// Generation counter for address-book mutations (issue #134).
///
/// Provided as Dioxus context in `app()` and bumped on every
/// `CreateContact` / `DeleteContact` action so that inbox components
/// that call `verification_state()` (which reads the address book
/// directly) are subscribed to changes. Any component that calls
/// `.read()` on this value is re-rendered the next time the counter
/// increments.
#[derive(Clone, Copy)]
pub(crate) struct AddressBookGen(pub(crate) Signal<u32>);

impl InboxesData {
    pub fn new() -> Self {
        Self(Signal::new(vec![]))
    }

    pub fn snapshot(&self) -> Vec<Rc<RefCell<InboxModel>>> {
        self.0.read().clone()
    }
}

#[derive(Debug, Clone)]
pub struct InboxView {
    active_id: Rc<RefCell<UserId>>,
    /// loaded messages for the currently selected `active_id`
    messages: Rc<RefCell<Vec<Message>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct UserId(usize);

impl UserId {
    /// A page-unique id. It is an identity's handle, never its position in
    /// `User::identities` (identities are removed from the middle). Starts
    /// above the fixed ids the example data seeds (0 and 1).
    pub fn new() -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(16);
        Self(NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
    }
}

impl std::ops::Deref for UserId {
    type Target = usize;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl InboxView {
    fn new() -> Self {
        Self {
            messages: Rc::new(RefCell::new(vec![])),
            active_id: Rc::new(RefCell::new(UserId(0))),
        }
    }

    pub(crate) fn set_active_id(&mut self, user: UserId) {
        let mut id = self.active_id.borrow_mut();
        *id = user;
    }

    #[allow(clippy::too_many_arguments)]
    fn send_message(
        &mut self,
        client: WebApiRequestClient,
        from: &str,
        from_addr: freenet_mail_protocol::Addr,
        recipient_ek: EncapsulationKey<MlKem768>,
        recipient_ml_dsa_vk: ml_dsa::VerifyingKey<MlDsa65>,
        recipient_required_tier: freenet_mail_wire_v1::aft::Tier,
        recipient_max_age_secs: u64,
        recipient_inbox_wasm_hash: Option<String>,
        title: &str,
        content: &str,
        // #270 threading linkage carried through to the wire `DecryptedMessage`.
        // `thread_id` is the (possibly freshly-minted) conversation id;
        // `in_reply_to` / `quoted_excerpt` link a reply to its parent. All
        // `None` for a brand-new standalone compose.
        thread_id: Option<String>,
        in_reply_to: Option<String>,
        quoted_excerpt: Option<String>,
        // Optional `(sender_alias, sent_id, inbox_key)` so the future can
        // flip the local Sent row to `Failed` if `start_sending` errors
        // out (AFT denied, encryption, etc.). None during legacy paths.
        ack_meta: Option<(String, String, ContractKey)>,
    ) -> Result<Vec<LocalBoxFuture<'static, ()>>, DynError> {
        use crate::inbox::MlKemEncapsKey;
        tracing::debug!("sending message from {from}");
        let content = DecryptedMessage {
            title: title.to_owned(),
            content: content.to_owned(),
            from: from.to_owned(),
            to: vec![MlKemEncapsKey::from_key(&recipient_ek)],
            cc: vec![],
            time: Utc::now(),
            thread_id,
            in_reply_to,
            quoted_excerpt,
        };
        let mut futs = Vec::with_capacity(content.to.len());
        #[cfg(feature = "use-node")]
        {
            crate::log::debug!("sending message from {from}");
            let content_clone = content.clone();
            let mut client = client.clone();
            let id = crate::inbox::InboxModel::sender_identity(&from_addr, from)?;
            let ack_meta_async = ack_meta.clone();
            let recipient_hash_async = recipient_inbox_wasm_hash.clone();
            let f = async move {
                let res = content_clone
                    .start_sending(
                        &mut client,
                        recipient_ek,
                        recipient_ml_dsa_vk,
                        recipient_required_tier,
                        recipient_max_age_secs,
                        recipient_hash_async.as_deref(),
                        &id,
                    )
                    .await;
                let is_err = res.is_err();
                node_response_error_handling(
                    client.clone().into(),
                    res,
                    TryNodeAction::SendMessage,
                )
                .await;
                if is_err && let Some((sender_alias, sent_id, inbox_key)) = ack_meta_async {
                    // `start_sending` failed before the inbox UPDATE was
                    // queued, so the pending entry we enqueued
                    // synchronously will never get acked. Drop just our
                    // entry from the queue (concurrent sends to the same
                    // recipient should be unaffected) and flip the row
                    // to Failed so the user sees the truth.
                    crate::inbox::remove_pending_sent_ack(&inbox_key, &sender_alias, &sent_id);
                    if crate::local_state::local_set_sent_delivery_state(
                        &sender_alias,
                        &sent_id,
                        freenet_mail_wire_v1::local_state::DeliveryState::Failed,
                    ) && let Err(e) = crate::local_state::set_sent_delivery_state(
                        sender_alias,
                        sent_id,
                        freenet_mail_wire_v1::local_state::DeliveryState::Failed,
                    )
                    .await
                    {
                        crate::log::local_state_failure("update delivery state", e);
                    }
                }
            };
            futs.push(f.boxed_local());
        }
        // ack_meta is unused on the offline path; explicitly ignored.
        #[cfg(not(feature = "use-node"))]
        let _ = ack_meta;
        #[cfg(not(feature = "use-node"))]
        let _ = recipient_inbox_wasm_hash;
        let _ = client;
        Ok(futs)
    }

    /// The identity whose inbox this view shows now.
    fn active_user(&self) -> UserId {
        *self.active_id.borrow()
    }

    /// A removal of `ids` from the inbox shown NOW, to run later. The inbox
    /// is resolved and bound here, by the identity that owns it (the way
    /// `MessageList` finds the inbox it shows): an archive waits for its
    /// write to be acknowledged before removing, and the user may switch
    /// identity meanwhile. Inboxes are kept in the order their state
    /// arrived, so a position in that list says nothing about whose inbox
    /// it is.
    fn defer_removal(&self, ids: &[u64], inbox_data: InboxesData) -> DeferredRemoval {
        self.defer_removal_in(ids, &inbox_data.snapshot(), inbox_owner)
    }

    /// [`Self::defer_removal`] over any list of inboxes and owner lookup.
    fn defer_removal_in<T: Clone>(
        &self,
        ids: &[u64],
        inboxes: &[T],
        owner: impl Fn(&T) -> Option<UserId>,
    ) -> DeferredRemoval<T> {
        let target = self.active_user();
        DeferredRemoval {
            target,
            inbox: pick_inbox(inboxes, target, owner),
            ids: ids.to_vec(),
        }
    }

    fn remove_messages(
        &mut self,
        client: WebApiRequestClient,
        ids: &[u64],
        inbox_data: InboxesData,
    ) -> Result<LocalBoxFuture<'static, ()>, DynError> {
        self.defer_removal(ids, inbox_data).run(client)
    }
}

/// The identity that owns `inbox`, as the inbox routing records it.
fn inbox_owner(inbox: &Rc<RefCell<InboxModel>>) -> Option<UserId> {
    crate::inbox::InboxModel::contract_identity(&inbox.borrow().key).map(|id| id.id)
}

/// The inbox in `inboxes` that `target` owns, found by owner, never by
/// position. `None` if that identity's inbox is not loaded.
fn pick_inbox<T: Clone>(
    inboxes: &[T],
    target: UserId,
    owner: impl Fn(&T) -> Option<UserId>,
) -> Option<T> {
    inboxes.iter().find(|ib| owner(ib) == Some(target)).cloned()
}

/// See [`InboxView::defer_removal`].
struct DeferredRemoval<T = Rc<RefCell<InboxModel>>> {
    target: UserId,
    /// The inbox bound when the removal was deferred.
    inbox: Option<T>,
    ids: Vec<u64>,
}

impl DeferredRemoval {
    fn run(self, client: WebApiRequestClient) -> Result<LocalBoxFuture<'static, ()>, DynError> {
        let ids = &self.ids[..];
        tracing::debug!("removing messages: {ids:?}");
        // In offline mode the real `InboxesData` store is never populated,
        // so skip the contract-state mutation and just return a no-op.
        #[cfg(all(feature = "example-data", not(feature = "use-node")))]
        {
            let _ = client;
            let _ = ids;
            Ok(async {}.boxed_local())
        }
        #[cfg(not(all(feature = "example-data", not(feature = "use-node"))))]
        {
            // Not every identity's inbox may be loaded yet; that is an
            // error to report, not a panic.
            let inbox = self
                .inbox
                .ok_or_else(|| format!("the inbox for identity {} is not loaded", *self.target))?;
            let mut inbox = inbox.borrow_mut();
            inbox.remove_messages(client, ids)
        }
    }
}

impl InboxView {
    /// Mark messages as read in the in-memory view. Read-state persistence
    /// to the mail-local-state delegate is the caller's responsibility (see
    /// `OpenMessage`). Crucially this does NOT evict the message from the
    /// inbox contract — read mail stays in the inbox just like every other
    /// mail client. Pre-fix this called `remove_messages`, which triggered
    /// a `GetResponse → from_state` renumber on the next refresh; the kept
    /// snapshot's id then collided with a different surviving message and
    /// the merge in `MessageList` silently dropped the row.
    #[allow(clippy::unnecessary_wraps)]
    fn mark_as_read(
        &mut self,
        _client: WebApiRequestClient,
        ids: &[u64],
        _inbox_data: InboxesData,
    ) -> Result<LocalBoxFuture<'static, ()>, DynError> {
        let messages = &mut *self.messages.borrow_mut();
        for e in messages {
            if ids.contains(&e.id) {
                e.read = true;
            }
        }
        Ok(async {}.boxed_local())
    }

    #[cfg(feature = "example-data")]
    fn load_example_messages(&self, id: &Identity) -> Result<(), DynError> {
        // Idempotent: only reload the seed mocks when the active identity
        // changes. `app()` re-renders many times per session (toast set,
        // signal writes, etc.), and each re-render calls this.
        {
            let active = self.active_id.borrow();
            if *active == id.id && !self.messages.borrow().is_empty() {
                return Ok(());
            }
        }
        *self.active_id.borrow_mut() = id.id;

        let body: Cow<'static, str> = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. \
             Sed do eiusmod tempor incidunt ut labore et dolore magna aliqua."
            .into();
        let now = chrono::Utc::now();
        let t = |minutes_ago: i64| now - chrono::Duration::minutes(minutes_ago);
        // #270: a stable conversation id shared by the seeded multi-message
        // thread so the Nested / Compact views are exercisable offline (and
        // by the Playwright suite) without a node.
        const EXAMPLE_THREAD_ID: &str = "example-thread-0001";
        let mut emails = if id.id == UserId(0) {
            vec![
                // ── #270 seeded thread (3 messages, root + 2 replies) ──────
                Message {
                    id: 0,
                    from: "Mary".into(),
                    title: "Lunch tomorrow?".into(),
                    content: "Are you free for lunch tomorrow around noon?".into(),
                    read: true,
                    time: t(60 * 28),
                    sender_vk: Vec::new(),
                    signature_valid: false,
                    assignment_hash: [0u8; 32],
                    thread_id: Some(EXAMPLE_THREAD_ID.to_string()),
                    in_reply_to: None,
                    quoted_excerpt: None,
                },
                Message {
                    id: 1,
                    from: "address1".into(),
                    title: "Re: Lunch tomorrow?".into(),
                    content: "Noon works for me — the usual place?".into(),
                    read: true,
                    time: t(60 * 27),
                    sender_vk: Vec::new(),
                    signature_valid: false,
                    assignment_hash: [0u8; 32],
                    thread_id: Some(EXAMPLE_THREAD_ID.to_string()),
                    in_reply_to: Some("0".into()),
                    quoted_excerpt: Some("Are you free for lunch tomorrow around noon?".into()),
                },
                Message {
                    id: 2,
                    from: "Mary".into(),
                    title: "Re: Lunch tomorrow?".into(),
                    content: "Perfect, see you there!".into(),
                    read: false,
                    time: t(60 * 26),
                    sender_vk: Vec::new(),
                    signature_valid: false,
                    assignment_hash: [0u8; 32],
                    thread_id: Some(EXAMPLE_THREAD_ID.to_string()),
                    in_reply_to: Some("1".into()),
                    quoted_excerpt: Some("Noon works for me — the usual place?".into()),
                },
                // ── standalone messages (no thread_id) so list grouping is
                //    visibly mixed ───────────────────────────────────────────
                Message {
                    id: 3,
                    from: "Ian's Other Account".into(),
                    title: "Welcome to the offline preview".into(),
                    content: body.clone(),
                    read: false,
                    time: t(15),
                    sender_vk: Vec::new(),
                    signature_valid: false,
                    assignment_hash: [0u8; 32],
                    thread_id: None,
                    in_reply_to: None,
                    quoted_excerpt: None,
                },
                Message {
                    id: 4,
                    from: "freenet-bot".into(),
                    title: "Your weekly digest".into(),
                    content: body,
                    read: true,
                    time: t(60 * 24 * 4),
                    sender_vk: Vec::new(),
                    signature_valid: false,
                    assignment_hash: [0u8; 32],
                    thread_id: None,
                    in_reply_to: None,
                    quoted_excerpt: None,
                },
            ]
        } else {
            vec![
                Message {
                    id: 0,
                    from: "Ian Clarke".into(),
                    title: "Welcome to the offline preview".into(),
                    content: body.clone(),
                    read: false,
                    time: t(35),
                    sender_vk: Vec::new(),
                    signature_valid: false,
                    assignment_hash: [0u8; 32],
                    thread_id: None,
                    in_reply_to: None,
                    quoted_excerpt: None,
                },
                Message {
                    id: 1,
                    from: "Jane".into(),
                    title: "Re: design review".into(),
                    content: body,
                    read: false,
                    time: t(60 * 50),
                    sender_vk: Vec::new(),
                    signature_valid: false,
                    assignment_hash: [0u8; 32],
                    thread_id: None,
                    in_reply_to: None,
                    quoted_excerpt: None,
                },
                // ── #287 seeded LEGACY two-party thread (no thread_id) ──────
                // A real back-and-forth between "Carol" and this identity on
                // one subject, but pre-#270 mail carries no shared thread_id.
                // Since the #287 fix, `group_into_threads` keys legacy mail by
                // normalized subject ALONE, so this folds into ONE group
                // carrying both sides — the guard for the "threaded view only
                // shows one side" report. Lives on UserId(1) so it doesn't
                // disturb the address1 row-count assertions in threads.spec.ts.
                Message {
                    id: 2,
                    from: "Carol".into(),
                    title: "Picnic this weekend?".into(),
                    content: "Want to join the picnic on Saturday?".into(),
                    read: true,
                    time: t(60 * 20),
                    sender_vk: Vec::new(),
                    signature_valid: false,
                    assignment_hash: [0u8; 32],
                    thread_id: None,
                    in_reply_to: None,
                    quoted_excerpt: None,
                },
                // NOTE (#310): address2's own reply ("Sounds great — what
                // should I bring?") is NOT an inbox Message — it lives only in
                // the Sent folder (seeded via local_save_sent below) and is
                // folded back into this legacy thread by `folded_sent_rows`.
                // This mirrors production (a reply persists in Sent, not in the
                // received-inbox vec) and is the offline guard for the #310
                // "threaded view shows only one side after refresh" report.
                Message {
                    id: 4,
                    from: "Carol".into(),
                    title: "Re: Picnic this weekend?".into(),
                    content: "Just drinks. See you at noon!".into(),
                    read: false,
                    time: t(60 * 18),
                    sender_vk: Vec::new(),
                    signature_valid: false,
                    assignment_hash: [0u8; 32],
                    thread_id: None,
                    in_reply_to: None,
                    quoted_excerpt: None,
                },
            ]
        };
        let alias = id.alias.to_string();
        // #310: seed address2 (UserId(1))'s own reply into the Sent folder so
        // `folded_sent_rows` folds it back into the legacy "Picnic this
        // weekend?" conversation as an `is-me` row. This exercises the
        // two-sided-thread fold offline / in Playwright (subject-match fold
        // path, since the legacy thread carries no thread_id) WITHOUT seeding a
        // Sent row on address1 (UserId(0)) — several email-app.spec tests
        // assume address1's Sent folder starts empty. Idempotent with the
        // active_id guard at the top of this fn. The matching inbox copy of
        // this reply was removed from the address2 seed below.
        if id.id == UserId(1) {
            crate::local_state::local_save_sent(
                &alias,
                "example-sent-0001",
                freenet_mail_wire_v1::local_state::SentMessage {
                    to: "Carol".into(),
                    subject: "Re: Picnic this weekend?".into(),
                    body: "Sounds great — what should I bring?".into(),
                    sent_at: (now - chrono::Duration::minutes(60 * 19)).timestamp_millis(),
                    ..Default::default()
                },
            );
        }

        self.messages.replace(emails);
        Ok(())
    }

    #[cfg(all(feature = "use-node", not(feature = "no-sync")))]
    fn load_messages(
        &self,
        id: &Identity,
        actions: &Coroutine<NodeAction>,
    ) -> Result<(), DynError> {
        actions.send(NodeAction::LoadMessages(Box::new(id.clone())));
        Ok(())
    }
}

pub(crate) struct User {
    logged: bool,
    identified: bool,
    active_id: Option<UserId>,
    pub identities: Vec<Identity>,
}

impl User {
    #[cfg(feature = "example-data")]
    fn new() -> Self {
        // The in-page delegate holds the example identities' keys, as a
        // node's would. It answers synchronously, so this needs no executor
        // beyond polling once. It outlives a `User`: the storybook host builds
        // a second one, so reuse an identity the delegate already holds
        // rather than creating it again (which it refuses as a conflict).
        let create = |alias: &str, id: usize| {
            let held = futures::executor::block_on(crate::mail_delegate::ops::list_identities())
                .expect("the in-page delegate lists identities")
                .into_iter()
                .find(|info| info.alias == alias);
            let info = match held {
                Some(info) => info,
                None => {
                    futures::executor::block_on(crate::mail_delegate::ops::create_identity(
                        alias.into(),
                        "Mock identity (example-data)".into(),
                    ))
                    .expect("the in-page delegate creates the example identities")
                    .0
                }
            };
            Identity::from_info(&info, UserId(id))
        };
        let identities = vec![create("address1", 0), create("address2", 1)];
        // Register with the shared ALIASES store so IdentifiersList
        // (which reads from ALIASES, not User.identities) sees them.
        for id in &identities {
            Identity::register_example(id.clone());
        }
        // Seed a pre-imported contact so the compose-sheet autocomplete
        // has something to suggest in offline / Playwright test mode.
        // Gated on `not(use-node)` because the fake 0xAA/0xBB key bytes
        // are placeholders and must never be used against a real node.
        #[cfg(not(feature = "use-node"))]
        let _ = address_book::insert_contact(address_book::Contact {
            local_alias: "alice-example".into(),
            suggested_alias: None,
            description: "Example contact for offline testing".into(),
            ml_dsa_vk_bytes: vec![0xAA; 1952],
            ml_kem_ek_bytes: vec![0xBB; 1184],
            required_tier: freenet_mail_wire_v1::aft::Tier::Min10,
            max_age_secs: freenet_mail_wire_v1::inbox::DEFAULT_MAX_AGE_SECS,
            verified: true,
            inbox_wasm_hash: None,
        });
        User {
            logged: false,
            identified: true,
            active_id: None,
            identities,
        }
    }

    #[cfg(not(feature = "example-data"))]
    fn new() -> Self {
        User {
            logged: false,
            identified: true,
            active_id: None,
            identities: vec![],
        }
    }

    /// The active identity, looked up by its id (never by position: removing
    /// an identity shifts the ones after it).
    pub(crate) fn logged_id(&self) -> Option<&Identity> {
        self.active_id
            .and_then(|id| self.identities.iter().find(|i| i.id == id))
    }

    /// Select `id`. An id no identity on the page carries (one removed
    /// meanwhile) selects nothing rather than another identity.
    pub(crate) fn set_logged_id(&mut self, id: UserId) {
        self.active_id = self.identities.iter().any(|i| i.id == id).then_some(id);
    }

    /// Clear the active-identity selection without logging out the user
    /// entirely. Used when an identity is deleted while open.
    pub(crate) fn logout(&mut self) {
        self.logged = false;
        self.active_id = None;
        crate::v2::send::clear_outcome();
    }
}

#[derive(Debug, Clone, Eq)]
pub(crate) struct Message {
    id: u64,
    from: Cow<'static, str>,
    title: Cow<'static, str>,
    content: Cow<'static, str>,
    read: bool,
    /// Sender-stamped (`DecryptedMessage.time`). Used for list-card
    /// short timestamp + detail-header full timestamp + descending
    /// sort. See issue #49.
    time: chrono::DateTime<chrono::Utc>,
    /// Sender's ML-DSA-65 verifying key bytes (FIPS 204 encoded). Empty
    /// for legacy unsigned messages. Used for the per-message verified
    /// badge + sender-fingerprint surface (#51).
    sender_vk: Vec<u8>,
    /// Pure-crypto signature check result. Combined with the address-
    /// book lookup at render time to produce a `VerificationState`.
    signature_valid: bool,
    /// Deterministic per-message hash derived from content + token + sender
    /// (`TokenAssignment.assignment_hash`). Used as the inbox-sort secondary
    /// key so two nodes that hold the same set of messages render them in
    /// the same order regardless of contract-vec position (#233). Zero for
    /// kept-locally rows reconstructed from `KeptMessage` since the
    /// assignment hash isn't persisted there yet.
    assignment_hash: [u8; 32],
    /// Stable conversation id (#270). Shared by every message in a thread.
    /// `None` for legacy messages — those fall back to the heuristic
    /// subject+participant grouping in `crate::threads::group_into_threads`.
    thread_id: Option<String>,
    /// Parent message id this is a reply to (#270). Drives the nested-view
    /// depth calculation. `None` for thread roots and forwards.
    in_reply_to: Option<String>,
    /// The specific parent line being replied to (#270), surfaced as a
    /// collapsible "in reply to" chip. `None` for fresh sends / forwards.
    quoted_excerpt: Option<String>,
}

impl Message {
    /// Three-valued verification: combines crypto check + address-book
    /// trust (#51). Verified-known requires both a signature that
    /// validates AND an address-book contact whose `verified` flag is
    /// set; verified-unknown is a valid signature without a verified
    /// contact; everything else (missing/forged signature) is
    /// unverified.
    fn verification_state(&self) -> crate::inbox::VerificationState {
        use crate::inbox::VerificationState;
        if !self.signature_valid {
            return VerificationState::Unverified;
        }
        match address_book::contact_by_vk(&self.sender_vk) {
            Some(c) if c.verified => VerificationState::VerifiedKnown,
            _ => VerificationState::VerifiedUnknown,
        }
    }

    /// Stable cross-inbox identifier for threading (#270 follow-up).
    ///
    /// `Message.id` is the per-inbox enumerate index of the contract-state
    /// message vec, so it differs between the sender's and recipient's
    /// copies of the same message and even shifts on reload as the vec
    /// reorders. `assignment_hash` (the AFT `TokenAssignment.assignment_hash`)
    /// is derived from content + token + sender, so it is byte-identical in
    /// every inbox that holds the message. Using it as the reply-parent key
    /// makes nested-thread depth survive delivery (the "thread breaks back
    /// to root" bug).
    ///
    /// Returns `None` for rows whose hash is all-zero — sender-side
    /// `KeptMessage` reconstructions that don't persist the assignment hash
    /// yet (see the `assignment_hash` field doc). Such messages fall back to
    /// the legacy numeric-id linkage in [`threads::depth_map`].
    pub(crate) fn stable_ref(&self) -> Option<String> {
        (self.assignment_hash != [0u8; 32])
            .then(|| bs58::encode(self.assignment_hash).into_string())
    }
}

// ── Sort comparators ────────────────────────────────────────────────────────
//
// One function per folder shape.  All comparators sort newest-first with a
// deterministic tie-break so that HashMap-backed collections do not reorder on
// re-render (issue #137).  Use these at every sort site AND in unit tests so
// the two cannot drift apart.

/// Inbox: newest `Message` first; tie-break by `assignment_hash` descending.
///
/// **Why `assignment_hash` and not `id`:** `Message.id` is the *enumerate
/// index* from `InboxModel::from_state` (the position of the row in the
/// contract's `StoredInbox.messages` vec at build time). Vec order is
/// non-deterministic across nodes — `Inbox::merge` appends in
/// `other.messages` iteration order, so the same set of messages received
/// via different paths can sit in different vec positions, giving two
/// clients different `id`s for the same message (#233).
/// `TokenAssignment.assignment_hash` is content-derived (token + content +
/// sender) and stable across nodes by construction, so any two clients
/// holding the same set render the same order.
fn sort_cmp_inbox(a: &Message, b: &Message) -> std::cmp::Ordering {
    b.time
        .cmp(&a.time)
        .then(b.assignment_hash.cmp(&a.assignment_hash))
}

/// Drafts: newest first by `updated_at`; tie-break by UUID string descending
/// (for stability only — UUID v4 ordering is not chronological).
fn sort_cmp_drafts(
    a: &(String, freenet_mail_wire_v1::local_state::Draft),
    b: &(String, freenet_mail_wire_v1::local_state::Draft),
) -> std::cmp::Ordering {
    b.1.updated_at.cmp(&a.1.updated_at).then(b.0.cmp(&a.0))
}

/// Sent: newest first by `sent_at`; tie-break by UUID string descending
/// (for stability only — UUID v4 ordering is not chronological).
fn sort_cmp_sent(
    a: &(String, freenet_mail_wire_v1::local_state::SentMessage),
    b: &(String, freenet_mail_wire_v1::local_state::SentMessage),
) -> std::cmp::Ordering {
    b.1.sent_at.cmp(&a.1.sent_at).then(b.0.cmp(&a.0))
}

/// Archive: newest first by `archived_at`; tie-break by `id` descending for
/// stability.  The `id` key is the stringified `MessageId` used in the
/// archived map — its ordering is for render-stability only, not chronological
/// arrival.
fn sort_cmp_archive(
    a: &(u64, freenet_mail_wire_v1::local_state::ArchivedMessage),
    b: &(u64, freenet_mail_wire_v1::local_state::ArchivedMessage),
) -> std::cmp::Ordering {
    b.1.archived_at.cmp(&a.1.archived_at).then(b.0.cmp(&a.0))
}

// ────────────────────────────────────────────────────────────────────────────

/// Post-send UI follow-up: what the compose handler must do after
/// `inbox.send_message` returns. Captured as a tiny value type so the
/// branching can be unit-tested without spinning up Dioxus runtime
/// (#230).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ComposePostSend {
    /// True only on success: delete the draft from the local stash AND
    /// dispatch the delegate `DeleteDraft` write.
    pub clear_draft: bool,
    /// True only on success: close the compose sheet and return to the
    /// inbox view.
    pub navigate_away: bool,
    /// True only on success: push the green "Sent" toast. The `Err` arm
    /// of `send_message` pushes its own contextual error toast.
    pub push_success_toast: bool,
}

/// One send at a time per compose sheet. Send first checks the draft with
/// the delegate (a round trip), so a second click arriving before that
/// answer would start a second send of the same message. The first click
/// claims the send; later clicks are ignored until it settles
/// ([`release_send`]).
pub(crate) fn claim_send(sending: &mut bool) -> bool {
    if *sending {
        return false;
    }
    *sending = true;
    true
}

/// The send claimed by [`claim_send`] has settled (sent, refused or
/// failed), so Send works again.
pub(crate) fn release_send(sending: &mut bool) {
    *sending = false;
}

/// What the user sees when closing the compose sheet cancelled a send that
/// was still being checked.
#[cfg_attr(not(feature = "use-node"), allow(dead_code))]
const SEND_CANCELLED_BY_CLOSE: &str = "The message was not sent: the compose window closed before it went. Your draft is saved; open it and send again.";

/// Runs its action if dropped before [`OnCancel::disarm`]: for a task that
/// the page can drop midway (a component unmounting), so being cut off is
/// reported instead of passing silently.
#[cfg_attr(not(feature = "use-node"), allow(dead_code))]
pub(crate) struct OnCancel<F: FnOnce()>(Option<F>);

#[cfg_attr(not(feature = "use-node"), allow(dead_code))]
impl<F: FnOnce()> OnCancel<F> {
    pub(crate) fn new(action: F) -> Self {
        Self(Some(action))
    }

    /// The task got past the point where dropping it mattered.
    pub(crate) fn disarm(mut self) {
        self.0 = None;
    }
}

impl<F: FnOnce()> Drop for OnCancel<F> {
    fn drop(&mut self) {
        if let Some(action) = self.0.take() {
            action();
        }
    }
}

/// All-or-nothing decision driven by `send_succeeded`. Encodes the
/// invariant that compose-form-finalization is gated on send success.
pub(crate) fn compose_post_send(send_succeeded: bool) -> ComposePostSend {
    ComposePostSend {
        clear_draft: send_succeeded,
        navigate_away: send_succeeded,
        push_success_toast: send_succeeded,
    }
}

/// Time column shown for a kept-locally row whose live contract entry has
/// been evicted. Prefer the sender's send time (`sent_at`) over the
/// MarkRead click time (`kept_at`). Legacy entries (pre-#229) lack
/// `sent_at`; they fall back to `kept_at` — wrong but matches the
/// pre-#229 behaviour and self-heals the next time the row is read.
fn kept_render_time(
    kept: &freenet_mail_wire_v1::local_state::KeptMessage,
) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp_millis(kept.sent_at.unwrap_or(kept.kept_at))
        .unwrap_or_else(chrono::Utc::now)
}

/// Reconstruct a `Message` from a kept-locally snapshot when the live
/// contract row has been evicted. Propagates verification metadata
/// (`sender_vk`, `signature_valid`) captured at MarkRead so verified
/// senders keep their ✓ badge after eviction (#240). Legacy pre-#240
/// snapshots default both to empty/false and demote to `Unverified` at
/// render time — self-heals on the next MarkRead.
fn kept_to_message(
    mid: freenet_mail_wire_v1::local_state::MessageId,
    kept: freenet_mail_wire_v1::local_state::KeptMessage,
    read: bool,
) -> Message {
    let time = kept_render_time(&kept);
    Message {
        id: mid,
        from: kept.from.into(),
        title: kept.title.into(),
        content: kept.content.into(),
        read,
        time,
        sender_vk: kept.sender_vk,
        signature_valid: kept.signature_valid,
        assignment_hash: [0u8; 32],
        // #270: kept-locally snapshots don't persist threading metadata yet;
        // such rows group via the heuristic fallback (subject+participants).
        thread_id: None,
        in_reply_to: None,
        quoted_excerpt: None,
    }
}

/// Build the inbox-list `Vec<Message>` from the live contract messages plus
/// the kept-locally snapshot. Pulled out of `MessageList` so the merge rules
/// (archive hiding, read-state overlay, kept-row dedup) can be unit-tested
/// without a Dioxus runtime.
///
/// The dedup between `live` and `kept` is by `Message.id` — which is
/// positional (`enumerate` index from `InboxModel::from_state`) and therefore
/// changes when the contract evicts a message. Callers must NOT rely on
/// `Message.id` being stable across contract-state reloads.
fn merge_inbox_list(
    live: Vec<Message>,
    kept: Vec<(
        freenet_mail_wire_v1::local_state::MessageId,
        freenet_mail_wire_v1::local_state::KeptMessage,
    )>,
    is_archived: impl Fn(u64) -> bool,
    is_read: impl Fn(u64) -> bool,
    is_unread_import: impl Fn(u64) -> bool,
) -> Vec<Message> {
    let mut out = Vec::with_capacity(live.len() + kept.len());
    for mut m in live {
        // Hide archived rows from the Inbox list (#47c). Until the
        // contract eviction round-trips, the live contract may still
        // serve a row the user has archived; we drop it client-side.
        if is_archived(m.id) {
            continue;
        }
        // Read-state survives reload because it lives in the
        // mail-local-state delegate, not just `mark_as_read`'s
        // local mutation. See issue #47/47a.
        if is_read(m.id) {
            m.read = true;
        }
        out.push(m);
    }
    // Merge kept-locally messages: rows the inbox contract has already
    // evicted but the user has read. They are read, except an import the
    // delegate's background jobs made, whose flags say unread until the user
    // reads it (a migrated copy has no such flags and stays read). Dedup by
    // id against the live contract messages. Archived rows are excluded —
    // they belong to the Archive folder, not Inbox.
    for (mid, kept) in kept {
        if out.iter().any(|m| m.id == mid) {
            continue;
        }
        if is_archived(mid) {
            continue;
        }
        let read = is_read(mid) || !is_unread_import(mid);
        out.push(kept_to_message(mid, kept, read));
    }
    out
}

/// Whether `id` is a v2 row the list has shown (a refresh replaces them all,
/// and Archive and Delete go to the delegate's stored copy).
fn is_v2_row(id: u64) -> bool {
    crate::v2::owner::row(id).is_some()
}

/// The mail drained into `addr`'s v2 inbox, as inbox rows. The sender is
/// shown by petname, else by the label they suggest, else by their address.
fn v2_rows(addr: &freenet_mail_protocol::Addr, is_read: impl Fn(u64) -> bool) -> Vec<Message> {
    crate::v2::owner::inbound(addr, false)
        .into_iter()
        .map(|m| v2_message(*addr, m, &is_read))
        .collect()
}

/// What to tell the user about a v2 row's sender (§5.1): the label
/// warnings, whoever sent it, and whether it is a saved contact. A pass
/// says only that they may write here, not who they are.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct V2Sender {
    pub warnings: Vec<String>,
    pub contact: bool,
}

thread_local! {
    static V2_SENDERS: RefCell<std::collections::HashMap<u64, V2Sender>> =
        RefCell::new(std::collections::HashMap::new());
}

/// A v2 row's sender warnings; with `stranger_note`, also that a sender
/// who is not a saved contact chose the name shown.
#[component]
fn V2SenderNotes(
    id: u64,
    #[props(default)] stranger_note: bool,
    #[props(default = true)] warnings: bool,
) -> Element {
    if !is_v2_row(id) {
        return rsx! {};
    }
    let _ = crate::v2::contacts::GEN.read();
    let sender = v2_sender(id);
    rsx! {
        if warnings {
            for w in sender.warnings.iter() {
                span { class: "warn", "data-testid": testid::FM_V2_LABEL_WARNING, "\u{26a0} {w}" }
            }
        }
        if stranger_note && !sender.contact {
            span { class: "fp", "data-testid": testid::FM_V2_NOT_CONTACT,
                "Not in your contacts: this is the name they gave themselves."
            }
        }
    }
}

/// The signed-in identity's address when `id` is a v2 row.
fn v2_owner_of(id: u64, user: &User) -> Option<freenet_mail_protocol::Addr> {
    if !is_v2_row(id) {
        return None;
    }
    user.logged_id().map(|i| i.addr)
}

/// The sender notes of v2 row `id`.
pub(crate) fn v2_sender(id: u64) -> V2Sender {
    V2_SENDERS.with(|s| s.borrow().get(&id).cloned().unwrap_or_default())
}

fn v2_message(
    addr: freenet_mail_protocol::Addr,
    m: crate::v2::owner::Inbound,
    is_read: impl Fn(u64) -> bool,
) -> Message {
    let id = crate::v2::owner::row_id(addr, &m);
    let (name, warnings) = crate::v2::contacts::sender_name(&m.from, m.body.label.as_deref());
    let sender = V2Sender {
        warnings: warnings.iter().map(|w| format!("{name} {w}")).collect(),
        contact: crate::v2::contacts::by_addr(&m.from).is_some(),
    };
    V2_SENDERS.with(|s| s.borrow_mut().insert(id, sender));
    Message {
        id,
        from: name.into(),
        title: m.body.title.into(),
        content: m.body.content.into(),
        read: is_read(id),
        time: chrono::DateTime::from_timestamp_millis(m.body.time_ms)
            .unwrap_or_else(chrono::Utc::now),
        sender_vk: m.sender_vk,
        // The delegate verified the sender's signature at the drain.
        signature_valid: true,
        assignment_hash: m.id,
        thread_id: m.body.thread_id,
        in_reply_to: m.body.in_reply_to,
        quoted_excerpt: m.body.quoted_excerpt,
    }
}

/// The draft the page's `#/compose?draft=<id>` route names: the way back
/// from getting a Ghost Key (§5.5).
fn route_draft() -> Option<String> {
    #[cfg(target_family = "wasm")]
    {
        let hash = web_sys::window()?.location().hash().ok()?;
        crate::ghostkeys::draft_in_route(&hash)
    }
    #[cfg(not(target_family = "wasm"))]
    None
}

/// Open the draft the route names once the identity's drafts are loaded,
/// on load and whenever the route changes, then clear the route.
static ROUTE_DRAFT: GlobalSignal<Option<String>> = Signal::global(route_draft);

fn draft_route(mut menu_selection: Signal<menu::MenuSelection>) {
    let mut wanted = ROUTE_DRAFT.signal();
    // One listener for the page: the signal it sets outlives every view.
    thread_local!(static LISTENING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
    #[cfg(target_family = "wasm")]
    if !LISTENING.with(|l| l.replace(true))
        && let Some(window) = web_sys::window()
    {
        use wasm_bindgen::{JsCast, closure::Closure};
        let on_change = Closure::<dyn FnMut()>::new(move || wanted.set(route_draft()));
        let _ = window
            .add_event_listener_with_callback("hashchange", on_change.as_ref().unchecked_ref());
        on_change.forget();
    }
    let user = use_context::<Signal<User>>();
    use_effect(move || {
        let _ = crate::local_state::GENERATION.read();
        let Some(id) = wanted.read().clone() else {
            return;
        };
        let Some(alias) = user.read().logged_id().map(|i| i.alias.to_string()) else {
            return;
        };
        let Some((_, d)) = crate::local_state::drafts_for(&alias)
            .into_iter()
            .find(|(d, _)| *d == id)
        else {
            return;
        };
        wanted.set(None);
        #[cfg(target_family = "wasm")]
        if let Some(window) = web_sys::window() {
            let _ = window.location().set_hash("");
        }
        menu_selection.write().open_draft(menu::ComposePrefill {
            to: d.to,
            subject: d.subject,
            body: d.body,
            draft_id: Some(id),
            thread_id: d.thread_id,
            in_reply_to: d.in_reply_to,
            quoted_excerpt: d.quoted_excerpt,
        });
    });
}

/// Replace the v2 rows in `emails` with `rows`.
fn merge_v2_rows(emails: &mut Vec<Message>, rows: Vec<Message>) {
    emails.retain(|m| !is_v2_row(m.id));
    emails.extend(rows);
}

impl From<MessageModel> for Message {
    fn from(value: MessageModel) -> Self {
        Message {
            id: value.id,
            from: value.content.from.into(),
            title: value.content.title.into(),
            content: value.content.content.into(),
            read: false,
            time: value.content.time,
            sender_vk: value.sender_vk,
            signature_valid: value.signature_valid,
            assignment_hash: value.token_assignment.assignment_hash,
            // #270: carry the threading metadata through from the decrypted
            // wire message so the inbox-list grouping + threaded detail view
            // can reconstruct conversations.
            thread_id: value.content.thread_id,
            in_reply_to: value.content.in_reply_to,
            quoted_excerpt: value.content.quoted_excerpt,
        }
    }
}

impl PartialEq for Message {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl PartialOrd for Message {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Message {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.id.cmp(&other.id)
    }
}

/// #270 message threading: pure grouping logic.
///
/// `group_into_threads` collapses a flat `&[Message]` into conversations.
/// The primary key is the wire `thread_id`; for legacy messages that predate
/// threading (`thread_id == None`) it falls back to a heuristic key built
/// from the normalized subject (leading `Re:` / `Fwd:` prefixes stripped,
/// repeatedly + case-insensitively) plus the message's participant (the
/// `from` field — inbox `Message`s only carry the sender). Mixed groups
/// (some members carry a `thread_id`, some don't) resolve to the shared
/// `thread_id` so a legacy root + threaded replies still cluster.
///
/// Kept deliberately Dioxus-free so it is unit-testable without a runtime;
/// the phase-2 Nested / Compact views build on the `ThreadGroup` + per-message
/// depth map this module produces.
pub(crate) mod threads {
    use super::Message;
    use std::collections::HashMap;

    /// Maximum nesting depth for the indentation tree (#270). Replies deeper
    /// than this render at the cap so the tree stays readable on narrow
    /// viewports — matches the design's `.depth-4` ceiling.
    pub(crate) const MAX_THREAD_DEPTH: usize = 4;

    /// One collapsed conversation. `messages` is sorted oldest→newest so the
    /// views can render the chain top-down and default-expand the leaf.
    // `PartialEq` so it can be passed as a Dioxus component prop (#270).
    #[derive(Debug, Clone, PartialEq)]
    pub(crate) struct ThreadGroup {
        /// Resolved group key: the shared `thread_id` when any member has one,
        /// else the `heuristic:<normalized-subject>` fallback (or
        /// `heuristic-blank:<id>` for a subjectless legacy message, which
        /// stands alone). See `heuristic_key`.
        pub key: String,
        /// Conversation members, oldest→newest (sender send time, tie-break
        /// by `id`).
        pub messages: Vec<Message>,
        /// `id` of the oldest message — the conversation root for the tree.
        pub root_id: u64,
        /// Number of unread members. Drives the inbox-row count/badge styling.
        pub unread_count: usize,
        /// Total member count — the inbox row's "N messages" badge (#270).
        pub count: usize,
    }

    /// Strip leading reply/forward prefixes (`Re:`, `Fwd:`, `Fw:`),
    /// repeatedly and case-insensitively, then lower-case + trim. Used as the
    /// subject half of the heuristic key so `Re: Re: Lunch` and `Lunch`
    /// collapse together.
    pub(crate) fn normalize_subject(subject: &str) -> String {
        let mut s = subject.trim();
        loop {
            let lower = s.to_ascii_lowercase();
            let stripped = if let Some(rest) = lower.strip_prefix("re:") {
                &s[s.len() - rest.len()..]
            } else if let Some(rest) = lower.strip_prefix("fwd:") {
                &s[s.len() - rest.len()..]
            } else if let Some(rest) = lower.strip_prefix("fw:") {
                &s[s.len() - rest.len()..]
            } else {
                break;
            };
            s = stripped.trim_start();
        }
        s.trim().to_ascii_lowercase()
    }

    /// Heuristic group key for a legacy (thread-id-less) message. Prefixed
    /// `heuristic:` so it can never collide with a real UUID `thread_id`.
    ///
    /// Legacy (no-`thread_id`) mail is grouped by NORMALIZED SUBJECT ALONE.
    ///
    /// #287: keying on `subject|sender` split a two-party back-and-forth into
    /// one single-sided group per author — the threaded view showed only one
    /// side of the conversation. Since every inbox `Message` is addressed to
    /// the same logged-in identity (the recipient half carries no
    /// distinguishing information), two legacy messages that share a normalized
    /// subject are overwhelmingly the same conversation, so we fold them
    /// together regardless of sender.
    ///
    /// Tradeoff: distinct same-subject legacy conversations the user happens to
    /// have (e.g. a recurring mailing-list digest subject) fold into one
    /// heuristic group. That's strictly less wrong than splitting every
    /// two-party thread, and only ever applies to pre-#270 mail — anything sent
    /// via Reply carries a real `thread_id` and threads precisely.
    ///
    /// EXCEPTION (blank subjects): a message whose subject normalizes to the
    /// empty string (`""`, `"Re:"`, whitespace-only) gets a per-message key
    /// keyed on its `id`, NOT the shared empty-subject key. Otherwise every
    /// subjectless legacy message from every sender would collapse into one
    /// giant pseudo-conversation — an over-merge worse than the #287 split. A
    /// blank subject carries no grouping signal, so each such message stands
    /// alone (matching pre-#287 behaviour for these).
    fn heuristic_key(msg: &Message) -> String {
        let subject = normalize_subject(&msg.title);
        if subject.is_empty() {
            format!("heuristic-blank:{}", msg.id)
        } else {
            format!("heuristic:{subject}")
        }
    }

    /// Group `msgs` into conversations (#270).
    ///
    /// Two-pass to handle mixed `thread_id`/legacy conversations:
    /// 1. bucket every message by a provisional key (`thread_id` if present,
    ///    else the heuristic key);
    /// 2. for a legacy (`heuristic:`) bucket that shares its normalized
    ///    subject with a real `thread_id` bucket, fold the legacy bucket into
    ///    the threaded one (deterministically, smallest key wins on ties) so a
    ///    legacy root and its threaded replies cluster. `heuristic-blank:`
    ///    buckets (subjectless legacy mail) never fold.
    ///
    /// The returned groups are NOT ordered — callers sort for display.
    pub(crate) fn group_into_threads(msgs: &[Message]) -> Vec<ThreadGroup> {
        // Pass 1: provisional bucketing.
        let mut buckets: HashMap<String, Vec<Message>> = HashMap::new();
        for m in msgs {
            let key = match &m.thread_id {
                Some(t) => t.clone(),
                None => heuristic_key(m),
            };
            buckets.entry(key).or_default().push(m.clone());
        }

        // Pass 2: fold legacy (heuristic:) buckets into a threaded bucket that
        // shares the same normalized subject. This lets a legacy root message
        // join the thread its replies (which DO carry a thread_id) created.
        // We compute, for each thread_id bucket, the set of normalized
        // subjects it spans; a legacy bucket merges into the first thread_id
        // bucket whose span contains the legacy bucket's subject. Matching on
        // subject alone (not subject+sender) keeps Pass 2 consistent with the
        // sender-agnostic legacy key (#287).
        // A "real thread_id" bucket is anything not produced by heuristic_key:
        // neither the subject-keyed `heuristic:` nor the per-message
        // `heuristic-blank:` (blank subjects never fold — see heuristic_key).
        let is_legacy = |k: &str| k.starts_with("heuristic:") || k.starts_with("heuristic-blank:");
        let thread_subjects: HashMap<String, Vec<String>> = buckets
            .iter()
            .filter(|(k, _)| !is_legacy(k))
            .map(|(k, ms)| {
                let subjects: Vec<String> =
                    ms.iter().map(|m| normalize_subject(&m.title)).collect();
                (k.clone(), subjects)
            })
            .collect();

        // Only subject-keyed legacy buckets fold; `heuristic-blank:` stand alone.
        let legacy_keys: Vec<String> = buckets
            .keys()
            .filter(|k| k.starts_with("heuristic:"))
            .cloned()
            .collect();
        for legacy_key in legacy_keys {
            // Reconstruct the legacy subject from the key: "heuristic:<subj>".
            let subj = legacy_key["heuristic:".len()..].to_string();
            // Find a thread_id bucket whose span contains this subject. When
            // several thread_id buckets share the subject, pick the
            // lexicographically smallest key so the fold target is DETERMINISTIC
            // (buckets is a HashMap with randomized iteration order; an
            // unsorted `find` would fold into a different conversation per
            // process — the #137/#233 determinism class).
            let mut candidates: Vec<&String> = thread_subjects
                .iter()
                .filter(|(_, subjects)| subjects.contains(&subj))
                .map(|(k, _)| k)
                .collect();
            candidates.sort();
            let target = candidates.first().map(|k| (*k).clone());
            if let Some(target_key) = target
                && let Some(moved) = buckets.remove(&legacy_key)
            {
                buckets.entry(target_key).or_default().extend(moved);
            }
        }

        // Finalize: sort each bucket oldest→newest and compute aggregates.
        buckets
            .into_iter()
            .map(|(key, mut messages)| {
                messages.sort_by(|a, b| a.time.cmp(&b.time).then(a.id.cmp(&b.id)));
                let root_id = messages.first().map(|m| m.id).unwrap_or(0);
                let unread_count = messages.iter().filter(|m| !m.read).count();
                let count = messages.len();
                ThreadGroup {
                    key,
                    messages,
                    root_id,
                    unread_count,
                    count,
                }
            })
            .collect()
    }

    /// Flat fallback when threading is disabled (Settings → Appearance,
    /// `threading_enabled = false`). Each message becomes its own
    /// single-member `ThreadGroup`, so the inbox renders one row per
    /// message with no grouping and no count badge. Mirrors the
    /// finalize step of `group_into_threads` for a 1-message bucket.
    pub(crate) fn group_flat(msgs: &[Message]) -> Vec<ThreadGroup> {
        msgs.iter()
            .map(|m| ThreadGroup {
                key: format!("flat:{}", m.id),
                messages: vec![m.clone()],
                root_id: m.id,
                unread_count: usize::from(!m.read),
                count: 1,
            })
            .collect()
    }

    /// Deterministic display order for the grouped inbox list (#270; the
    /// #137/#233 determinism class).
    ///
    /// Primary key is the group's newest member via `super::sort_cmp_inbox`
    /// (newest time first, then `assignment_hash` descending). When two groups'
    /// newest members collide on BOTH time AND `assignment_hash` — e.g. two
    /// seeded example threads, or two messages minted in the same millisecond
    /// with an all-zero hash — that comparator returns `Equal` and `sort_by`'s
    /// stability is no longer enough to guarantee a fixed order across renders
    /// (the upstream `Vec<ThreadGroup>` arrives in `HashMap` iteration order,
    /// which is randomized per process). The FINAL tie-break on `root_id`
    /// descending makes the order total and reproducible.
    pub(crate) fn sort_cmp_group(a: &ThreadGroup, b: &ThreadGroup) -> std::cmp::Ordering {
        let primary = match (a.messages.last(), b.messages.last()) {
            (Some(am), Some(bm)) => super::sort_cmp_inbox(am, bm),
            _ => std::cmp::Ordering::Equal,
        };
        // Total tie-break: largest root_id first. `root_id` is unique per group
        // (it's the oldest member's message id), so this can never itself tie.
        // Ids are content hashes, so this is only a fixed order, not a time.
        primary.then_with(|| b.root_id.cmp(&a.root_id))
    }

    /// Per-message nesting depth for the Nested view (#270).
    ///
    /// Depth is the length of the `in_reply_to` chain from the root, capped at
    /// [`MAX_THREAD_DEPTH`]. Returns a map keyed by `Message.id`. Roots (no
    /// `in_reply_to`, or an `in_reply_to` that doesn't resolve within the
    /// group) are depth 0.
    ///
    /// `in_reply_to` carries the parent's reference string. Since the #270
    /// follow-up this is the parent's STABLE cross-inbox key
    /// ([`Message::stable_ref`] = bs58 of `assignment_hash`), which is
    /// byte-identical in every inbox. Legacy replies (and replies launched
    /// from Archive/Sent rows that lack a persisted assignment hash) carry
    /// the parent's per-inbox numeric id instead. Both are resolved here: a
    /// message registers BOTH its stable_ref and its numeric id as lookup
    /// keys, so an `in_reply_to` in either form maps to the right parent.
    ///
    /// The per-inbox numeric form only resolves when sender and reader share
    /// the same vec ordering (own Sent replies, single-inbox example data) —
    /// that is exactly the "thread breaks back to root after delivery /
    /// reload" failure the stable_ref form fixes for cross-inbox mail.
    pub(crate) fn depth_map(group: &ThreadGroup) -> HashMap<u64, usize> {
        // Any reference string a message can be addressed by → its numeric id.
        // Both the stable_ref (cross-inbox) and the numeric id (legacy /
        // same-inbox) are registered so an `in_reply_to` in either form
        // resolves to the parent's canonical id.
        let id_of_ref: HashMap<String, u64> = group
            .messages
            .iter()
            .flat_map(|m| {
                let mut keys = vec![(m.id.to_string(), m.id)];
                if let Some(sref) = m.stable_ref() {
                    keys.push((sref, m.id));
                }
                keys
            })
            .collect();

        // Resolved parent id for each message, where the parent is present in
        // this group. None for roots and dangling parents.
        let parent_id_of: HashMap<u64, u64> = group
            .messages
            .iter()
            .filter_map(|m| {
                let irt = m.in_reply_to.as_ref()?;
                let parent = *id_of_ref.get(irt)?;
                (parent != m.id).then_some((m.id, parent)) // ignore self-links
            })
            .collect();

        let mut out = HashMap::with_capacity(group.messages.len());
        for m in &group.messages {
            let mut depth = 0usize;
            let mut cursor = m.id;
            // Walk up the parent chain. Guard against cycles (malformed
            // in_reply_to) with a hop budget == group size.
            let mut budget = group.messages.len();
            while let Some(&parent) = parent_id_of.get(&cursor) {
                depth += 1;
                cursor = parent;
                budget = budget.saturating_sub(1);
                if budget == 0 {
                    break;
                }
            }
            out.insert(m.id, depth.min(MAX_THREAD_DEPTH));
        }
        out
    }
}

/// In-app storybook for the #270 thread components (`example-data` builds
/// only). Renders the REAL `ThreadDetail` / `ThreadNested` / `ThreadCompact`
/// from hand-built `ThreadGroup` props — not from URL-seeded mailbox data —
/// so the views can be screenshotted in isolation with prefilled state. Gated
/// twice over: the module only compiles under `feature = "example-data"`, and
/// the host only renders when the URL carries `?story=<name>` (see
/// [`story_param`]). Zero surface in the production `use-node` build.
#[cfg(feature = "example-data")]
pub(crate) mod storybook {
    use super::threads::ThreadGroup;
    use super::{Message, User, UserId};
    use crate::testid;
    use chrono::{TimeZone, Utc};
    use dioxus::prelude::*;
    use std::borrow::Cow;

    /// Read the `story` query parameter from the current URL in WASM. Returns
    /// `Some(name)` when `?story=<name>` is present (and non-empty), else
    /// `None`. Used by `app()` to decide whether to mount the storybook host
    /// instead of the normal login/app routing.
    pub(crate) fn story_param() -> Option<String> {
        query_param("story").filter(|s| !s.is_empty())
    }

    /// Generic single-value query-param reader. Parses
    /// `window.location.search` by hand (no extra dep) — the search string is
    /// `?a=b&c=d`; we split on `&`, then `=`, and URL-decode `+` → space.
    /// `web_sys` is wasm-only (gated in `ui/Cargo.toml`), so on native host
    /// builds (cargo test) this always returns `None`.
    fn query_param(key: &str) -> Option<String> {
        #[cfg(target_family = "wasm")]
        {
            let search = web_sys::window()?.location().search().ok()?;
            let q = search.strip_prefix('?').unwrap_or(&search);
            for pair in q.split('&') {
                let mut it = pair.splitn(2, '=');
                let k = it.next()?;
                if k == key {
                    let v = it.next().unwrap_or("");
                    return Some(v.replace('+', " "));
                }
            }
            None
        }
        #[cfg(not(target_family = "wasm"))]
        {
            let _ = key;
            None
        }
    }

    /// Build a `Message` for a story. `from` is the displayed sender (set it to
    /// the logged-in alias to trigger `.is-me` styling in Nested view).
    #[allow(clippy::too_many_arguments)]
    fn msg(
        id: u64,
        from: &str,
        title: &str,
        content: &str,
        secs: i64,
        read: bool,
        tid: &str,
        irt: Option<u64>,
        quoted: Option<&str>,
    ) -> Message {
        Message {
            id,
            from: Cow::Owned(from.to_string()),
            title: Cow::Owned(title.to_string()),
            content: Cow::Owned(content.to_string()),
            read,
            time: Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap(),
            sender_vk: Vec::new(),
            signature_valid: false,
            assignment_hash: [0u8; 32],
            thread_id: Some(tid.to_string()),
            in_reply_to: irt.map(|p| p.to_string()),
            quoted_excerpt: quoted.map(str::to_string),
        }
    }

    /// Finalize a `Vec<Message>` into a `ThreadGroup` (messages already
    /// oldest→newest). Mirrors the aggregates `group_into_threads` computes.
    fn group(key: &str, messages: Vec<Message>) -> ThreadGroup {
        let root_id = messages.first().map(|m| m.id).unwrap_or(0);
        let unread_count = messages.iter().filter(|m| !m.read).count();
        let count = messages.len();
        ThreadGroup {
            key: key.to_string(),
            messages,
            root_id,
            unread_count,
            count,
        }
    }

    /// Story 1 — interleaved own↔other conversation. Messages alternate
    /// `from = "address1"` (the logged-in identity → `.is-me`) and
    /// `from = "Mary"`, all under one `thread_id`, oldest→newest. Visualizes
    /// the INTENDED look in which the user's Sent messages fold into the inbox
    /// thread. NOTE: production does not yet fold Sent into the inbox thread
    /// (the inbox `Message` vec carries inbound mail only); the storybook
    /// builds the interleaved group directly to show the target rendering.
    pub(crate) fn story_sender_sent() -> ThreadGroup {
        let tid = "story-sender-sent";
        group(
            tid,
            vec![
                msg(
                    0,
                    "Mary",
                    "Lunch tomorrow?",
                    "Are you free for lunch tomorrow around noon?",
                    0,
                    true,
                    tid,
                    None,
                    None,
                ),
                msg(
                    1,
                    "address1",
                    "Re: Lunch tomorrow?",
                    "Yes! Noon works great for me.",
                    60,
                    true,
                    tid,
                    Some(0),
                    Some("Are you free for lunch tomorrow around noon?"),
                ),
                msg(
                    2,
                    "Mary",
                    "Re: Lunch tomorrow?",
                    "Perfect — the usual place?",
                    120,
                    true,
                    tid,
                    Some(1),
                    Some("Yes! Noon works great for me."),
                ),
                msg(
                    3,
                    "address1",
                    "Re: Lunch tomorrow?",
                    "Sounds good, see you there.",
                    180,
                    true,
                    tid,
                    Some(2),
                    Some("Perfect — the usual place?"),
                ),
            ],
        )
    }

    /// Story 2 — a single thread with an `in_reply_to` chain 6 deep
    /// (0←1←2←3←4←5). `depth_map` clamps at `MAX_THREAD_DEPTH = 4`, so the
    /// rendered depths are 0,1,2,3,4,4 — exercising the connector rails and
    /// the cap in `ThreadNested`.
    pub(crate) fn story_deep_nest() -> ThreadGroup {
        let tid = "story-deep-nest";
        let mut messages = Vec::new();
        for i in 0u64..6 {
            let parent = if i == 0 { None } else { Some(i - 1) };
            messages.push(msg(
                i,
                if i % 2 == 0 { "Mary" } else { "address1" },
                if i == 0 {
                    "Deploy plan"
                } else {
                    "Re: Deploy plan"
                },
                &format!("Reply number {i} in the chain — drilling one level deeper."),
                (i as i64) * 60,
                true,
                tid,
                parent,
                if i == 0 {
                    None
                } else {
                    Some("Reply number above in the chain — drilling one level deeper.")
                },
            ));
        }
        group(tid, messages)
    }

    /// Story 3 — a 4-message thread with `quoted_excerpt` chips, rendered both
    /// ways. The spec drives Nested vs Compact via `?view=`; the group itself
    /// is identical for both.
    pub(crate) fn story_nested_vs_compact() -> ThreadGroup {
        let tid = "story-nested-vs-compact";
        group(
            tid,
            vec![
                msg(
                    0,
                    "Mary",
                    "Quarterly roadmap",
                    "Sharing the draft roadmap for Q3. Thoughts welcome.",
                    0,
                    true,
                    tid,
                    None,
                    None,
                ),
                msg(
                    1,
                    "address1",
                    "Re: Quarterly roadmap",
                    "Looks solid. One concern about the timeline on item 2.",
                    60,
                    true,
                    tid,
                    Some(0),
                    Some("Sharing the draft roadmap for Q3. Thoughts welcome."),
                ),
                msg(
                    2,
                    "Mary",
                    "Re: Quarterly roadmap",
                    "Good catch — I'll push item 2 a week.",
                    120,
                    true,
                    tid,
                    Some(1),
                    Some("One concern about the timeline on item 2."),
                ),
                msg(
                    3,
                    "address1",
                    "Re: Quarterly roadmap",
                    "Great, that works. Approving.",
                    180,
                    true,
                    tid,
                    Some(2),
                    Some("I'll push item 2 a week."),
                ),
            ],
        )
    }

    /// Resolve a story name to its `ThreadGroup`. Unknown names fall back to
    /// story 1 so a typo'd URL still renders something.
    fn group_for(story: &str) -> ThreadGroup {
        match story {
            "deep-nest" => story_deep_nest(),
            "nested-vs-compact" => story_nested_vs_compact(),
            _ => story_sender_sent(),
        }
    }

    /// The storybook host. Provides the SAME Dioxus contexts the root `app()`
    /// provides (with mock/default values) so the thread components'
    /// `use_context` reads don't panic, logs in as `address1` so `.is-me`
    /// styling resolves, sets the requested `thread_view`, then renders the
    /// real `ThreadDetail` inside a `.fm-app` wrapper (so the `@scope`d
    /// component CSS applies).
    #[component]
    pub(crate) fn Storybook(story: String) -> Element {
        // Mirror the root-app provider block (app.rs ~149-178) so every
        // `use_context::<…>()` the thread subtree performs resolves.
        use_context_provider(|| Signal::new(super::login::LoginController::new()));
        use_context_provider(|| {
            let mut u = User::new();
            // Log in as the first seeded identity ("address1", UserId(0)) so
            // the active alias matches the story's own-message `from`,
            // lighting up `.is-me` styling in the Nested view.
            u.set_logged_id(UserId(0));
            Signal::new(u)
        });
        let user = use_context::<Signal<User>>();
        use_context_provider(|| Signal::new(super::InboxView::new()));
        use_context_provider(super::InboxesData::new);
        use_context_provider(|| super::AddressBookGen(Signal::new(0u32)));
        use_context_provider(|| crate::toast::ToastQueue::new(Vec::new()));
        use_context_provider(|| Signal::new(super::login::ImportBackup(false)));
        use_context_provider(|| Signal::new(super::login::ImportContact::default()));
        use_context_provider(|| Signal::new(super::login::ShareContact(false)));
        use_context_provider(|| Signal::new(super::login::SharePending::default()));
        // MenuSelection is normally provided by UserInbox, not app(); the
        // thread rows read it, so provide it here too.
        use_context_provider(|| Signal::new(super::menu::MenuSelection::default()));

        // Pick the thread_view from `?view=` (defaults to Nested). Story 3
        // uses this to request each rendering; stories 1 & 2 ignore it and
        // get the Nested default.
        let view = query_param("view").unwrap_or_default();
        let thread_view = if view == "compact" {
            freenet_mail_wire_v1::local_state::ThreadView::Compact
        } else {
            freenet_mail_wire_v1::local_state::ThreadView::Nested
        };
        let mut settings = crate::local_state::global_settings();
        settings.inbox.thread_view = thread_view;
        crate::local_state::local_set_global_settings(settings);

        let _ = user; // touched only to anchor the provider above
        let group = group_for(&story);
        let label = story.clone();

        rsx! {
            div {
                class: "fm-app",
                "data-testid": testid::FM_STORYBOOK,
                "data-story": "{label}",
                "data-font-size": "default",
                div { class: "main",
                    super::ThreadDetail { group }
                }
            }
        }
    }
}

#[cfg(test)]
mod thread_grouping_tests {
    use super::Message;
    use super::threads::{MAX_THREAD_DEPTH, depth_map, group_into_threads, normalize_subject};
    use chrono::{TimeZone, Utc};
    use std::borrow::Cow;

    /// Build a `Message` for grouping tests. `secs` orders messages within a
    /// thread; `from` is the participant; `tid` / `irt` are the threading
    /// linkage.
    #[allow(clippy::too_many_arguments)]
    fn m(
        id: u64,
        from: &'static str,
        title: &'static str,
        secs: i64,
        read: bool,
        tid: Option<&str>,
        irt: Option<&str>,
    ) -> Message {
        m_vk(id, from, title, secs, read, tid, irt, Vec::new(), false)
    }

    /// Like `m`, but with a caller-supplied `sender_vk` + `signature_valid`
    /// so tests can exercise the VK-based reply resolution (#289), including
    /// the security gate that only trusts a VK on a verified signature.
    #[allow(clippy::too_many_arguments)]
    fn m_vk(
        id: u64,
        from: &'static str,
        title: &'static str,
        secs: i64,
        read: bool,
        tid: Option<&str>,
        irt: Option<&str>,
        sender_vk: Vec<u8>,
        signature_valid: bool,
    ) -> Message {
        Message {
            id,
            from: Cow::Borrowed(from),
            title: Cow::Borrowed(title),
            content: Cow::Borrowed("body"),
            read,
            time: Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap(),
            sender_vk,
            signature_valid,
            assignment_hash: [0u8; 32],
            thread_id: tid.map(str::to_string),
            in_reply_to: irt.map(str::to_string),
            quoted_excerpt: None,
        }
    }

    /// Like `m`, but stamps a non-zero `assignment_hash` (the byte index in
    /// every slot) so `Message::stable_ref()` returns `Some(bs58(..))` — the
    /// stable cross-inbox key the #270-follow-up threading depends on. The
    /// returned bs58 string of a given `hash_byte` is what a reply's
    /// `in_reply_to` should carry to nest under that message.
    #[allow(clippy::too_many_arguments)]
    fn m_hash(
        id: u64,
        from: &'static str,
        title: &'static str,
        secs: i64,
        tid: Option<&str>,
        irt: Option<&str>,
        hash_byte: u8,
    ) -> Message {
        let mut msg = m(id, from, title, secs, true, tid, irt);
        msg.assignment_hash = [hash_byte; 32];
        msg
    }

    /// The bs58 stable_ref a message with `assignment_hash = [hash_byte; 32]`
    /// produces — i.e. what a reply's `in_reply_to` must carry to link to it.
    fn sref(hash_byte: u8) -> String {
        bs58::encode([hash_byte; 32]).into_string()
    }

    fn group_with_key<'a>(
        groups: &'a [super::threads::ThreadGroup],
        key: &str,
    ) -> &'a super::threads::ThreadGroup {
        groups
            .iter()
            .find(|g| g.key == key)
            .unwrap_or_else(|| panic!("no group with key {key}; got {:?}", keys(groups)))
    }

    fn keys(groups: &[super::threads::ThreadGroup]) -> Vec<String> {
        groups.iter().map(|g| g.key.clone()).collect()
    }

    fn group_with_key_opt<'a>(
        groups: &'a [super::threads::ThreadGroup],
        key: &str,
    ) -> Option<&'a super::threads::ThreadGroup> {
        groups.iter().find(|g| g.key == key)
    }

    /// (a) Messages sharing a `thread_id` group together regardless of
    /// subject, and the group reports the right count / unread / root / order.
    #[test]
    fn groups_by_thread_id() {
        let msgs = vec![
            m(0, "mary", "Lunch?", 0, true, Some("t1"), None),
            m(2, "mary", "Re: Lunch?", 20, false, Some("t1"), Some("1")),
            m(1, "me", "Re: Lunch?", 10, true, Some("t1"), Some("0")),
        ];
        let groups = group_into_threads(&msgs);
        assert_eq!(groups.len(), 1);
        let g = group_with_key(&groups, "t1");
        assert_eq!(g.count, 3);
        assert_eq!(g.unread_count, 1);
        assert_eq!(g.root_id, 0, "oldest message is root");
        // oldest→newest by time then id
        let order: Vec<u64> = g.messages.iter().map(|x| x.id).collect();
        assert_eq!(order, vec![0, 1, 2]);
    }

    /// Message ids are content hashes and carry no time (#289), so a thread
    /// is ordered by time alone: here the ids run newest→oldest, and the
    /// order, the root and "the newest" must still follow the clock.
    #[test]
    fn a_thread_is_ordered_by_time_never_by_id() {
        let msgs = vec![
            m(u64::MAX >> 2, "mary", "Lunch?", 0, true, Some("t1"), None),
            m(5, "me", "Re: Lunch?", 10, true, Some("t1"), None),
            m(1, "mary", "Re: Lunch?", 20, false, Some("t1"), None),
        ];
        let groups = group_into_threads(&msgs);
        let g = group_with_key(&groups, "t1");
        let order: Vec<u64> = g.messages.iter().map(|x| x.id).collect();
        assert_eq!(order, vec![u64::MAX >> 2, 5, 1], "oldest→newest by time");
        assert_eq!(g.root_id, u64::MAX >> 2, "the root is the oldest message");
        assert_eq!(
            g.messages.last().map(|x| x.id),
            Some(1),
            "the newest is the latest sent"
        );
    }

    /// (b) Legacy messages (no thread_id) group via the heuristic key by
    /// NORMALIZED SUBJECT ALONE, with "Re:"/"Fwd:" normalization. Different
    /// senders on the same subject fold into ONE group (#287) — a two-party
    /// legacy conversation is one thread, not one-per-author.
    #[test]
    fn groups_legacy_by_heuristic_subject_across_senders() {
        let msgs = vec![
            m(0, "jane", "Design review", 0, false, None, None),
            m(1, "jane", "Re: Design review", 10, false, None, None),
            m(2, "jane", "Re: Re: Design review", 20, false, None, None),
            // Different sender, same normalized subject → SAME group (#287).
            m(3, "bob", "Design review", 30, false, None, None),
        ];
        let groups = group_into_threads(&msgs);
        assert_eq!(
            groups.len(),
            1,
            "same normalized subject folds across senders (#287)"
        );
        let g = group_with_key(&groups, "heuristic:design review");
        assert_eq!(g.count, 4, "all four messages in one conversation");
    }

    /// (#287) A two-party LEGACY back-and-forth (both participants alternating
    /// on one subject, NO `thread_id` on any message) FOLDS into a single
    /// conversation carrying both sides.
    ///
    /// Pre-#287 the heuristic key was `subject|sender`, so this split into one
    /// single-sided group per author and the threaded view showed only one
    /// side (#287). The key is now normalized-subject alone, so both sides
    /// merge. Mail carrying a shared `thread_id` (post-#270 Reply) threads the
    /// same way — see `legacy_two_party_with_shared_thread_id_folds` below.
    #[test]
    fn legacy_two_party_back_and_forth_folds_across_senders() {
        // alice and bob alternate four turns on "Project sync", none carrying a
        // thread_id (legacy / pre-#270 mail).
        let msgs = vec![
            m(0, "alice", "Project sync", 0, true, None, None),
            m(1, "bob", "Re: Project sync", 10, true, None, None),
            m(2, "alice", "Re: Project sync", 20, true, None, None),
            m(3, "bob", "Re: Project sync", 30, false, None, None),
        ];
        let groups = group_into_threads(&msgs);
        assert_eq!(
            groups.len(),
            1,
            "legacy two-party back-and-forth folds into one conversation (#287)"
        );
        let g = group_with_key(&groups, "heuristic:project sync");
        assert_eq!(g.count, 4, "all four turns — both sides — in one thread");
        assert_eq!(g.root_id, 0, "oldest message is the thread root");
    }

    /// (#287 review M2) Legacy messages whose subject normalizes to empty
    /// ("", "Re:", whitespace) must each stand ALONE, not collapse into one
    /// giant pseudo-conversation. The blank subject carries no grouping signal,
    /// so the key falls back to per-message `heuristic-blank:<id>`.
    #[test]
    fn blank_subject_legacy_messages_stand_alone() {
        let msgs = vec![
            m(0, "alice", "", 0, false, None, None),
            m(1, "bob", "   ", 10, false, None, None),
            m(2, "carol", "Re:", 20, false, None, None),
        ];
        let groups = group_into_threads(&msgs);
        assert_eq!(
            groups.len(),
            3,
            "blank-subject legacy mail must NOT merge across senders (#287 M2)"
        );
        for id in 0..3 {
            assert!(
                group_with_key_opt(&groups, &format!("heuristic-blank:{id}")).is_some(),
                "message {id} stands alone under its per-id blank key"
            );
        }
    }

    /// (#287 review M1) When two distinct `thread_id` conversations share a
    /// normalized subject and a legacy orphan also carries that subject, the
    /// fold target must be DETERMINISTIC (smallest thread_id key wins), not
    /// dependent on HashMap iteration order (the #137/#233 determinism class).
    #[test]
    fn legacy_fold_target_is_deterministic_across_shared_subject_threads() {
        // The fold target must be the lexicographically SMALLEST thread key,
        // regardless of HashMap iteration order. A single same-seed run cannot
        // observe the old `.find()` nondeterminism (one process = one hasher
        // seed → one fixed iteration order), so instead we assert the property
        // that distinguishes sort-and-pick-first from find-first: which thread
        // wins must follow KEY ORDER, not insertion or iteration order.
        //
        // Two scenarios with the winner's key flipped. The buggy `.find()`
        // (iteration-order dependent) cannot satisfy BOTH deterministically —
        // it would have to pick the orphan's target by subject-iteration, which
        // is independent of which key is smallest. Only sort-by-key + first()
        // makes the smallest key win in both, so a regression to `.find()`
        // fails at least one scenario on most seeds.
        //
        // `aaa` < `zzz`: orphan must fold into the `aaa` thread in BOTH, even
        // though scenario 2 inserts/sees them in the opposite relative position.
        let scenario = |first_key: &str, second_key: &str| {
            let msgs = vec![
                m(0, "a", "Standup", 0, true, Some(first_key), None),
                m(1, "b", "Standup", 10, true, Some(second_key), None),
                m(2, "c", "Re: Standup", 20, false, None, None), // legacy "standup"
            ];
            let groups = group_into_threads(&msgs);
            // Whichever key is smaller must be the one carrying the orphan.
            let (small, large) = if first_key < second_key {
                (first_key, second_key)
            } else {
                (second_key, first_key)
            };
            assert_eq!(
                group_with_key(&groups, small).count,
                2,
                "orphan folds into the lexicographically smallest thread key ({small})",
            );
            assert_eq!(
                group_with_key(&groups, large).count,
                1,
                "the larger key ({large}) never receives the orphan",
            );
        };
        // Run each ordering many times: every run must agree (catches any
        // residual per-call nondeterminism) AND the smaller key must always win.
        for _ in 0..50 {
            scenario("aaa", "zzz"); // smaller listed first
            scenario("zzz", "aaa"); // smaller listed second — winner must flip to follow key order, not position
        }
    }

    /// Counterpart to the split above: the SAME two-party alternating
    /// conversation, but every message carries a shared `thread_id` (as a
    /// post-#270 Reply-button exchange would). Now it folds into ONE group
    /// across both senders. This is the regime in which #270's "two identities
    /// exchanging N messages render as one expandable thread" acceptance holds.
    #[test]
    fn legacy_two_party_with_shared_thread_id_folds() {
        let msgs = vec![
            m(0, "alice", "Project sync", 0, true, Some("ts"), None),
            m(
                1,
                "bob",
                "Re: Project sync",
                10,
                true,
                Some("ts"),
                Some("0"),
            ),
            m(
                2,
                "alice",
                "Re: Project sync",
                20,
                true,
                Some("ts"),
                Some("1"),
            ),
            m(
                3,
                "bob",
                "Re: Project sync",
                30,
                false,
                Some("ts"),
                Some("2"),
            ),
        ];
        let groups = group_into_threads(&msgs);
        assert_eq!(
            groups.len(),
            1,
            "a shared thread_id threads both senders into one conversation"
        );
        let g = group_with_key(&groups, "ts");
        assert_eq!(g.count, 4);
        assert_eq!(g.root_id, 0);
    }

    /// `normalize_subject` strips repeated, mixed-case Re:/Fwd:/Fw: prefixes.
    #[test]
    fn normalize_subject_strips_repeated_prefixes() {
        assert_eq!(normalize_subject("Re: Re: Lunch"), "lunch");
        assert_eq!(normalize_subject("FWD: re: Hello"), "hello");
        assert_eq!(normalize_subject("fw: Status"), "status");
        assert_eq!(normalize_subject("Plain"), "plain");
        assert_eq!(normalize_subject("  Re:  Spaced  "), "spaced");
    }

    /// (c) A mixed conversation — a legacy root (no thread_id) plus threaded
    /// replies sharing the same normalized subject + participant — folds into
    /// a single group keyed by the real thread_id.
    #[test]
    fn mixed_thread_id_and_legacy_fold_together() {
        let msgs = vec![
            // legacy root, no thread_id
            m(0, "mary", "Lunch?", 0, true, None, None),
            // threaded replies carrying the (same-participant) thread_id
            m(1, "mary", "Re: Lunch?", 10, false, Some("t9"), Some("0")),
            m(2, "mary", "Re: Lunch?", 20, false, Some("t9"), Some("1")),
        ];
        let groups = group_into_threads(&msgs);
        assert_eq!(
            groups.len(),
            1,
            "legacy root folds into the threaded bucket"
        );
        let g = group_with_key(&groups, "t9");
        assert_eq!(g.count, 3);
        assert_eq!(g.root_id, 0);
    }

    /// (d) Depth is the in_reply_to chain length from the root, capped at 4.
    #[test]
    fn depth_computed_from_chain_and_capped() {
        // 0 ← 1 ← 2 ← 3 ← 4 ← 5 ← 6 : depths 0,1,2,3,4,4,4 (cap 4)
        let mut msgs = vec![m(0, "a", "Hi", 0, false, Some("t"), None)];
        for i in 1..=6u64 {
            msgs.push(m(
                i,
                "a",
                "Re: Hi",
                (i as i64) * 10,
                false,
                Some("t"),
                Some(&(i - 1).to_string()),
            ));
        }
        let groups = group_into_threads(&msgs);
        let g = group_with_key(&groups, "t");
        let depths = depth_map(g);
        assert_eq!(depths[&0], 0);
        assert_eq!(depths[&1], 1);
        assert_eq!(depths[&2], 2);
        assert_eq!(depths[&3], 3);
        assert_eq!(depths[&4], 4);
        assert_eq!(depths[&5], MAX_THREAD_DEPTH, "capped at 4");
        assert_eq!(depths[&6], MAX_THREAD_DEPTH, "still capped at 4");
    }

    /// A dangling `in_reply_to` (parent not in the group) is treated as a
    /// root branch (depth 0), not an infinite walk.
    #[test]
    fn depth_dangling_parent_is_root() {
        let msgs = vec![
            m(0, "a", "Hi", 0, false, Some("t"), None),
            m(1, "a", "Re: Hi", 10, false, Some("t"), Some("999")),
        ];
        let groups = group_into_threads(&msgs);
        let g = group_with_key(&groups, "t");
        let depths = depth_map(g);
        assert_eq!(depths[&1], 0, "dangling parent → depth 0");
    }

    /// REGRESSION (thread-break bug): `in_reply_to` carrying the parent's
    /// per-inbox enumerate index is meaningless once the same conversation
    /// lands in a DIFFERENT inbox — the recipient's vec orders messages
    /// differently, so the parent sits at another index. This is the
    /// pre-fix on-screen "thread breaks back to root" symptom and the reason
    /// we switched `in_reply_to` to the stable `assignment_hash` key. The
    /// fix is verified in `depth_survives_inbox_index_remap_via_stable_ref`;
    /// this test pins down that the OLD numeric form genuinely cannot work
    /// across a remap (so nobody "fixes" it back).
    #[test]
    fn depth_legacy_numeric_in_reply_to_breaks_across_index_remap() {
        // Recipient inbox: same thread, parents referenced by the SENDER's
        // indices (0,1,2) but stored at recipient indices 7,3,9,5. All-zero
        // assignment_hash (the m() default) so no stable_ref rescue applies.
        let msgs = vec![
            m(7, "lvvor", "Hi", 0, true, Some("t"), None), // root (sender idx 0)
            m(3, "lvvor", "Re: Hi", 10, true, Some("t"), Some("0")), // sender idx 1
            m(9, "lvvor", "Re: Hi", 20, true, Some("t"), Some("1")), // sender idx 2
            m(5, "lvvor", "Re: Hi", 30, true, Some("t"), Some("2")), // sender idx 3
        ];
        let groups = group_into_threads(&msgs);
        let g = group_with_key(&groups, "t");
        let depths = depth_map(g);
        // The "0"/"1"/"2" parents don't resolve to THIS thread's members,
        // so each reply is a dangling root → depth 0. Documents the break.
        assert_eq!(depths[&7], 0, "root");
        assert_eq!(depths[&3], 0, "legacy numeric link can't survive remap");
        assert_eq!(depths[&9], 0, "legacy numeric link can't survive remap");
        assert_eq!(depths[&5], 0, "legacy numeric link can't survive remap");
    }

    /// FIX: with `in_reply_to` carrying the parent's STABLE cross-inbox key
    /// (`stable_ref` = bs58 of `assignment_hash`), nested depth survives the
    /// recipient-side index remap that broke the legacy numeric form above.
    /// Same conversation, parents stored at arbitrary recipient indices
    /// (7,3,9,5), but each reply links by the parent's hash-derived ref —
    /// which is identical in every inbox — so the chain resolves and depth
    /// nests 0,1,2,3 as the user expects.
    #[test]
    fn depth_survives_inbox_index_remap_via_stable_ref() {
        // hash bytes 10/11/12/13 → root..third reply. in_reply_to references
        // the PARENT's hash ref, never the parent's local id.
        let msgs = vec![
            m_hash(7, "lvvor", "Hi", 0, Some("t"), None, 10), // root
            m_hash(3, "lvvor", "Re: Hi", 10, Some("t"), Some(&sref(10)), 11),
            m_hash(9, "lvvor", "Re: Hi", 20, Some("t"), Some(&sref(11)), 12),
            m_hash(5, "lvvor", "Re: Hi", 30, Some("t"), Some(&sref(12)), 13),
        ];
        let groups = group_into_threads(&msgs);
        let g = group_with_key(&groups, "t");
        let depths = depth_map(g);
        assert_eq!(depths[&7], 0, "root");
        assert_eq!(depths[&3], 1, "first reply nests under root via stable ref");
        assert_eq!(depths[&9], 2, "second reply nests two levels");
        assert_eq!(depths[&5], 3, "third reply nests three levels");
    }

    /// (e) A conversation interleaving sent (from "me") and received messages
    /// orders strictly chronologically oldest→newest.
    #[test]
    fn chronological_interleave_of_sent_and_received() {
        let msgs = vec![
            m(2, "me", "Re: Hi", 20, true, Some("t"), Some("0")),
            m(0, "alice", "Hi", 0, true, Some("t"), None),
            m(3, "alice", "Re: Hi", 30, false, Some("t"), Some("2")),
            m(1, "me", "Re: Hi", 10, true, Some("t"), Some("0")),
        ];
        let groups = group_into_threads(&msgs);
        let g = group_with_key(&groups, "t");
        let order: Vec<u64> = g.messages.iter().map(|x| x.id).collect();
        assert_eq!(order, vec![0, 1, 2, 3], "sorted by time then id");
    }

    /// Sanity: standalone (no thread_id, unique subject+participant) messages
    /// each land in their own single-message group, mixed with grouped ones.
    #[test]
    fn standalone_messages_stay_separate() {
        let msgs = vec![
            m(0, "mary", "Lunch?", 0, false, Some("t1"), None),
            m(1, "mary", "Re: Lunch?", 10, false, Some("t1"), Some("0")),
            m(2, "bot", "Weekly digest", 20, false, None, None),
            m(3, "ian", "Welcome", 30, false, None, None),
        ];
        let groups = group_into_threads(&msgs);
        assert_eq!(groups.len(), 3, "one thread + two standalone");
        assert_eq!(group_with_key(&groups, "t1").count, 2);
    }

    /// SHOULD-4 (#270, #137/#233 determinism class): two groups whose newest
    /// members collide on BOTH time AND `assignment_hash` (the `m()` helper
    /// uses an all-zero hash) must still sort into a single, stable order
    /// driven by the final `root_id`-descending tie-break — not by `HashMap`
    /// iteration order. Asserts the comparator is a total order (newest
    /// root_id first) regardless of input order.
    #[test]
    fn groups_with_identical_time_and_hash_sort_deterministically() {
        use super::threads::sort_cmp_group;
        // Two single-message groups, same time (secs=0) and same all-zero
        // assignment_hash, differing only in root_id (5 vs 9).
        let msgs_ab = vec![
            m(5, "a", "Alpha", 0, true, Some("ta"), None),
            m(9, "b", "Beta", 0, true, Some("tb"), None),
        ];
        let mut groups = group_into_threads(&msgs_ab);
        groups.sort_by(sort_cmp_group);
        let order_ab: Vec<u64> = groups.iter().map(|g| g.root_id).collect();
        assert_eq!(order_ab, vec![9, 5], "newest root_id first on a full tie");

        // Reversed input must yield the SAME order — the comparator, not the
        // (randomized) bucket iteration order, decides.
        let msgs_ba = vec![
            m(9, "b", "Beta", 0, true, Some("tb"), None),
            m(5, "a", "Alpha", 0, true, Some("ta"), None),
        ];
        let mut groups2 = group_into_threads(&msgs_ba);
        groups2.sort_by(sort_cmp_group);
        let order_ba: Vec<u64> = groups2.iter().map(|g| g.root_id).collect();
        assert_eq!(order_ba, order_ab, "order is independent of input order");

        // And the comparator never returns Equal for distinct groups.
        assert_ne!(
            sort_cmp_group(&groups[0], &groups[1]),
            std::cmp::Ordering::Equal,
            "distinct groups must compare as a strict order"
        );
    }

    /// #289 fixed: the reply prefill addresses the To field by the
    /// recipient's OWN local label for the sender, resolved via the
    /// sender's stable ML-DSA VK (`Message.sender_vk` →
    /// `address_book::contact_by_vk`) — not by the sender's chosen
    /// display name. Three testers hit the old behavior: a recipient who
    /// imported the sender under a different nickname (or via a bare-bs58
    /// path that dropped `suggested_alias`) got a To string that wouldn't
    /// resolve, blocking the send. Resolving by VK is stable across
    /// relabels and import paths.
    ///
    /// This pins the load-bearing claim. The full UI reply round-trip is
    /// covered by the renamed-sender test in `live-state.spec.ts`.
    #[test]
    fn reply_prefill_resolves_to_local_label_by_vk_289() {
        use crate::app::address_book::{self, Contact};
        use freenet_mail_wire_v1::aft::Tier;
        use freenet_mail_wire_v1::inbox::DEFAULT_MAX_AGE_SECS;

        address_book::clear_for_test();

        // Recipient imported the sender under their own local label "ally",
        // even though the sender advertises themselves as "alice-from-work".
        let sender_vk = vec![42u8; 1952];
        address_book::insert_contact(Contact {
            local_alias: "ally".into(),
            suggested_alias: Some("alice-from-work".into()),
            description: String::new(),
            ml_dsa_vk_bytes: sender_vk.clone(),
            ml_kem_ek_bytes: vec![7u8; 1184],
            required_tier: Tier::Day1,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verified: false,
            inbox_wasm_hash: None,
        })
        .expect("seed contact");

        // A received message whose sender called themselves "alice-from-work"
        // and carries the sender's VK (the real inbox-decode flow populates
        // `sender_vk`; see `From<MessageModel> for Message`).
        let received = m_vk(
            7,
            "alice-from-work",
            "Project kickoff",
            0,
            true,
            Some("thread-x"),
            None,
            sender_vk,
            true, // signature verified — VK is trustworthy for addressing
        );

        let prefill = super::thread_reply_prefill(&received);

        // The reply addresses the recipient's local label, which resolves in
        // the compose send path — the send is no longer blocked.
        assert_eq!(
            prefill.to, "ally",
            "reply To resolves to the recipient's local label via the sender VK (#289 fixed)",
        );
        // Threading metadata unchanged.
        assert_eq!(prefill.thread_id.as_deref(), Some("thread-x"));
        assert_eq!(prefill.in_reply_to.as_deref(), Some("7"));
    }

    /// #289 SECURITY: an UNSIGNED (or forgery-failed) message must NOT have its
    /// `sender_vk` trusted for addressing, even if that VK matches a trusted
    /// contact. Otherwise a forged `sender_vk` stamped with a contact's VK
    /// would prefill that contact's local alias and misdirect the reply.
    #[test]
    fn reply_prefill_ignores_unverified_sender_vk_289() {
        use crate::app::address_book::{self, Contact};
        use freenet_mail_wire_v1::aft::Tier;
        use freenet_mail_wire_v1::inbox::DEFAULT_MAX_AGE_SECS;

        address_book::clear_for_test();

        // A trusted contact "bob" with a known VK.
        let bob_vk = vec![9u8; 1952];
        address_book::insert_contact(Contact {
            local_alias: "bob".into(),
            suggested_alias: None,
            description: String::new(),
            ml_dsa_vk_bytes: bob_vk.clone(),
            ml_kem_ek_bytes: vec![3u8; 1184],
            required_tier: Tier::Day1,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verified: true,
            inbox_wasm_hash: None,
        })
        .expect("seed contact");

        // Mallory's message FORGES Bob's VK but the signature does not validate.
        let forged = m_vk(
            7,
            "Bob",
            "Hi",
            0,
            true,
            Some("thread-z"),
            None,
            bob_vk,
            false, // signature INVALID — VK must not be trusted
        );

        let prefill = super::thread_reply_prefill(&forged);

        assert_eq!(
            prefill.to, "Bob",
            "unverified sender_vk must NOT resolve to the trusted contact's local alias \
             — fall back to the display name (no silent reply misdirection)",
        );
    }

    /// #289 fallback: a SIGNED message whose `sender_vk` matches no contact
    /// (e.g. a verified-unknown sender the user never imported) falls back to
    /// the display name — exercises the `contact_by_vk -> None` flatten branch,
    /// distinct from the empty-VK branch.
    #[test]
    fn reply_prefill_falls_back_when_vk_not_a_contact_289() {
        use crate::app::address_book;
        address_book::clear_for_test();

        let received = m_vk(
            7,
            "stranger-signed",
            "Hi",
            0,
            true,
            Some("thread-w"),
            None,
            vec![5u8; 1952], // signed VK, but not in the address book
            true,
        );
        let prefill = super::thread_reply_prefill(&received);

        assert_eq!(
            prefill.to, "stranger-signed",
            "signed but unknown sender_vk → contact_by_vk None → fall back to display name",
        );
    }

    /// #289 fallback: a legacy/unsigned message with no `sender_vk` (and
    /// any sender not in the address book) still prefills the raw display
    /// name — there's no VK to resolve and the user can hand-edit / import.
    #[test]
    fn reply_prefill_falls_back_to_display_name_without_vk_289() {
        use crate::app::address_book;
        address_book::clear_for_test();

        let received = m(7, "stranger", "Hi", 0, true, Some("thread-y"), None);
        let prefill = super::thread_reply_prefill(&received);

        assert_eq!(
            prefill.to, "stranger",
            "no sender_vk → fall back to the display name",
        );
        assert_eq!(prefill.thread_id.as_deref(), Some("thread-y"));
    }
}

/// Format a timestamp for message-list cards. Buckets:
///   today    → `H:MM`
///   yesterday→ `Yesterday`
///   this week→ short weekday (`Mon`, `Tue`, …)
///   older    → `MMM D` (or `MMM D, YYYY` if a different year)
pub(crate) fn format_time_short(t: chrono::DateTime<chrono::Utc>) -> String {
    use chrono::{Datelike, Local};
    let local: chrono::DateTime<Local> = chrono::DateTime::from(t);
    let now = Local::now();
    let days = now
        .date_naive()
        .signed_duration_since(local.date_naive())
        .num_days();
    if days <= 0 {
        local.format("%-H:%M").to_string()
    } else if days == 1 {
        "Yesterday".into()
    } else if days < 7 {
        local.format("%a").to_string()
    } else if local.year() == now.year() {
        local.format("%b %-d").to_string()
    } else {
        local.format("%b %-d, %Y").to_string()
    }
}

/// Format a timestamp for the detail-header.
///   today    → `Today, H:MM`
///   yesterday→ `Yesterday, H:MM`
///   older    → `MMM D, YYYY · H:MM`
pub(crate) fn format_time_full(t: chrono::DateTime<chrono::Utc>) -> String {
    use chrono::Local;
    let local: chrono::DateTime<Local> = chrono::DateTime::from(t);
    let now = Local::now();
    let days = now
        .date_naive()
        .signed_duration_since(local.date_naive())
        .num_days();
    let hm = local.format("%-H:%M");
    if days <= 0 {
        format!("Today, {hm}")
    } else if days == 1 {
        format!("Yesterday, {hm}")
    } else {
        local.format("%b %-d, %Y · %-H:%M").to_string()
    }
}

mod menu {
    #[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) enum Folder {
        #[default]
        Inbox,
        Quarantine,
        Sent,
        Drafts,
        Archive,
    }

    impl Folder {
        pub fn label(self) -> &'static str {
            match self {
                Folder::Inbox => "Inbox",
                Folder::Quarantine => "Quarantine",
                Folder::Sent => "Sent",
                Folder::Drafts => "Drafts",
                Folder::Archive => "Archive",
            }
        }

        pub fn icon(self) -> &'static str {
            match self {
                Folder::Inbox => "▤",
                Folder::Quarantine => "⚠",
                Folder::Sent => "↗",
                Folder::Drafts => "✎",
                Folder::Archive => "▦",
            }
        }
    }

    /// Initial values handed to the compose sheet on open. `draft_id` is set
    /// when the user re-opens an existing draft from the Drafts folder; the
    /// sheet keeps that id so SaveDraft / DeleteDraft target the same row.
    #[derive(Default, Clone)]
    pub(super) struct ComposePrefill {
        pub to: String,
        pub subject: String,
        pub body: String,
        pub draft_id: Option<String>,
        /// #270 threading linkage carried into the compose sheet. A reply
        /// sets all three: `thread_id` (the parent's, or freshly minted),
        /// `in_reply_to` (parent message id), `quoted_excerpt` (the parent
        /// line being replied to). A fresh compose / forward leaves them
        /// `None`, starting a new conversation on send.
        pub thread_id: Option<String>,
        pub in_reply_to: Option<String>,
        pub quoted_excerpt: Option<String>,
    }

    /// Which Settings screen is open. `None` means the mailbox is showing.
    #[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) enum SettingsScreen {
        #[default]
        Account,
        Privacy,
        Aft,
        Inbox,
        Contacts,
        /// Inbox v2: your address, invites, contacts and their passes.
        Address,
        Appearance,
        Advanced,
    }

    impl SettingsScreen {
        pub fn label(self) -> &'static str {
            match self {
                Self::Account => "Account & profile",
                Self::Privacy => "Privacy & security",
                Self::Aft => "Anti-Flood (AFT)",
                Self::Inbox => "Inbox & folders",
                Self::Contacts => "Contacts",
                Self::Address => "Address & new contacts",
                Self::Appearance => "Appearance",
                Self::Advanced => "Advanced & Diagnostics",
            }
        }

        /// Stable kebab-case identifier for `data-screen` attributes used
        /// by Playwright tests. Decoupled from `label()` (which is user-
        /// facing copy and can change).
        pub fn slug(self) -> &'static str {
            match self {
                Self::Account => "account",
                Self::Privacy => "privacy",
                Self::Aft => "aft",
                Self::Inbox => "inbox",
                Self::Contacts => "contacts",
                Self::Address => "address",
                Self::Appearance => "appearance",
                Self::Advanced => "advanced",
            }
        }

        pub fn is_global(self) -> bool {
            matches!(self, Self::Appearance | Self::Advanced)
        }
    }

    #[derive(Default)]
    pub(super) struct MenuSelection {
        folder: Folder,
        email: Option<u64>,
        sent_id: Option<String>,
        archived_id: Option<u64>,
        /// #270: the `root_id` of the conversation opened from the grouped
        /// inbox list. When set, the Inbox/Quarantine detail pane renders the
        /// whole `ThreadGroup` (Nested or Compact) instead of a single
        /// message. Resolved back to its group by `root_id` in `DetailPanel`.
        thread_root: Option<u64>,
        new_msg: bool,
        search: String,
        compose_prefill: Option<ComposePrefill>,
        settings: Option<SettingsScreen>,
    }

    impl MenuSelection {
        pub fn at_new_msg(&mut self) {
            if self.new_msg {
                self.close_new_msg();
            } else {
                self.new_msg = true;
                self.email = None;
                self.sent_id = None;
                self.archived_id = None;
                self.thread_root = None;
            }
        }

        pub fn close_new_msg(&mut self) {
            self.new_msg = false;
            self.compose_prefill = None;
        }

        pub fn open_draft(&mut self, prefill: ComposePrefill) {
            self.new_msg = true;
            self.email = None;
            self.sent_id = None;
            self.compose_prefill = Some(prefill);
        }

        pub fn open_sent(&mut self, id: String) {
            self.sent_id = Some(id);
        }

        pub fn sent_id(&self) -> Option<&str> {
            self.sent_id.as_deref()
        }

        pub fn open_archived(&mut self, id: u64) {
            self.archived_id = Some(id);
        }

        pub fn archived_id(&self) -> Option<u64> {
            self.archived_id
        }

        pub fn take_compose_prefill(&mut self) -> Option<ComposePrefill> {
            self.compose_prefill.take()
        }

        pub fn is_new_msg(&self) -> bool {
            self.new_msg
        }

        pub fn at_inbox_list(&mut self) {
            self.email = None;
            self.sent_id = None;
            self.archived_id = None;
            self.thread_root = None;
            self.new_msg = false;
            self.compose_prefill = None;
        }

        // #270: Inbox/Quarantine rows now open as threads via `open_thread`;
        // this single-message opener is retained for deep-link / search-result
        // selection (the DetailPanel `OpenMessage` fallback) but currently has
        // no caller, hence the allow.
        #[allow(dead_code)]
        pub fn open_email(&mut self, id: u64) {
            self.email = Some(id);
            // Opening a single message clears any thread selection so the two
            // detail-pane paths can't both fire (#270).
            self.thread_root = None;
        }

        pub fn email(&self) -> Option<u64> {
            self.email
        }

        /// #270: open the conversation rooted at `root_id` (the oldest message
        /// of a `ThreadGroup`). The detail pane renders the whole group.
        pub fn open_thread(&mut self, root_id: u64) {
            self.thread_root = Some(root_id);
            self.email = None;
        }

        pub fn thread_root(&self) -> Option<u64> {
            self.thread_root
        }

        pub fn folder(&self) -> Folder {
            self.folder
        }

        pub fn set_folder(&mut self, f: Folder) {
            if self.folder != f {
                self.folder = f;
                self.email = None;
                self.sent_id = None;
                self.archived_id = None;
                self.thread_root = None;
            }
        }

        pub fn search(&self) -> &str {
            &self.search
        }

        pub fn set_search(&mut self, q: String) {
            self.search = q;
        }

        pub fn settings(&self) -> Option<SettingsScreen> {
            self.settings
        }

        pub fn open_settings(&mut self, screen: SettingsScreen) {
            self.settings = Some(screen);
            self.new_msg = false;
            self.compose_prefill = None;
        }

        pub fn close_settings(&mut self) {
            self.settings = None;
        }
    }
}

thread_local! {
    static DELAYED_ACTIONS: RefCell<Vec<LocalBoxFuture<'static, ()>>> = RefCell::new(Vec::new());
}

/// True when `m`'s sender is in the address book AND verified. Drives the
/// Inbox/Quarantine split: when `quarantine_unknown` is on, only senders for
/// which this returns true stay in the Inbox; everyone else (including
/// signature-less rows) lands in Quarantine. Empty sender-vk never counts as
/// known.
fn is_sender_verified(m: &Message) -> bool {
    if m.sender_vk.is_empty() {
        return false;
    }
    matches!(
        address_book::contact_by_vk(&m.sender_vk),
        Some(c) if c.verified
    )
}

/// Predicate matching the Inbox/Quarantine render filter in `MessageList`
/// (#268). The sidebar badge MUST count only rows that would actually appear
/// in the folder's list — otherwise the badge over-counts deleted/archived
/// rows the list hides, so the number never matches the contents. Keep this in
/// sync with the `visible` filter chain in `MessageList`.
fn is_inbox_row_visible(m: &Message, alias: &str, hide_unsigned: bool) -> bool {
    if crate::local_state::is_archived(alias, m.id) || crate::local_state::is_deleted(alias, m.id) {
        return false;
    }
    if hide_unsigned && (!m.signature_valid || m.sender_vk.is_empty()) {
        return false;
    }
    true
}

fn folder_count(emails: &[Message], folder: menu::Folder, alias: &str) -> usize {
    // Only split Inbox/Quarantine counts when the user opted in; otherwise the
    // Quarantine folder is hidden and every row is an Inbox row.
    let quarantine_on = crate::local_state::global_settings()
        .inbox
        .quarantine_unknown;
    let hide_unsigned = crate::local_state::identity_settings_for(alias)
        .privacy
        .hide_unsigned;
    match folder {
        // Inbox/Quarantine badge = unread count, but only over rows that
        // survive the same archived/deleted/hide_unsigned exclusions the
        // list applies (#268). Search is intentionally NOT applied — the
        // badge reflects the folder, not the current search box.
        menu::Folder::Inbox => emails
            .iter()
            .filter(|m| !m.read)
            .filter(|m| is_inbox_row_visible(m, alias, hide_unsigned))
            .filter(|m| !quarantine_on || is_sender_verified(m))
            .count(),
        menu::Folder::Quarantine => emails
            .iter()
            .filter(|m| !m.read)
            .filter(|m| is_inbox_row_visible(m, alias, hide_unsigned))
            .filter(|m| quarantine_on && !is_sender_verified(m))
            .count(),
        menu::Folder::Drafts => crate::local_state::drafts_for(alias).len(),
        menu::Folder::Sent => crate::local_state::sent_for(alias).len(),
        menu::Folder::Archive => crate::local_state::archived_for(alias).len(),
    }
}

/// Build the visible Inbox/Quarantine message set for `folder`, applying the
/// same archived/deleted/hide-unsigned/quarantine-split filters the
/// `MessageList` render uses, then sorting newest-first. Shared by the list
/// (#270 grouping) and the detail pane (thread resolution) so the two agree
/// on the population a `root_id` is grouped against. `search` is applied only
/// when non-empty — the detail pane passes "" so an open thread isn't lost
/// when the search box changes.
fn visible_inbox_messages(
    emails: &[Message],
    alias: &str,
    folder: menu::Folder,
    search: &str,
) -> Vec<Message> {
    let inbox_settings = crate::local_state::global_settings().inbox;
    let hide_unsigned = crate::local_state::identity_settings_for(alias)
        .privacy
        .hide_unsigned;
    let mut v: Vec<Message> = emails
        .iter()
        .filter(|m| !crate::local_state::is_archived(alias, m.id))
        .filter(|m| !crate::local_state::is_deleted(alias, m.id))
        .filter(|m| matches_search(m, search))
        .filter(|m| {
            if !hide_unsigned {
                return true;
            }
            m.signature_valid && !m.sender_vk.is_empty()
        })
        .filter(|m| {
            if !inbox_settings.quarantine_unknown {
                return matches!(folder, menu::Folder::Inbox);
            }
            if matches!(folder, menu::Folder::Quarantine) {
                !is_sender_verified(m)
            } else {
                is_sender_verified(m)
            }
        })
        .cloned()
        .collect();
    // #310 fix (two-sided threads): fold the user's own Sent messages that
    // belong to a visible conversation back into the inbox population as
    // `is-me` rows. Without this the threaded detail shows only the received
    // half of a back-and-forth — after a refresh the in-memory interleave the
    // compose path produced is lost and the user sees one side only.
    //
    // Only Inbox folds (Quarantine stays received-only). A sent row joins the
    // population only when it matches an already-visible received conversation
    // — by `thread_id` when both carry one, else by normalized subject for
    // legacy mail. This keeps the inbox a view of *received* conversations
    // (now showing replies inline) rather than duplicating the Sent folder.
    if matches!(folder, menu::Folder::Inbox) {
        v.extend(folded_sent_rows(&v, alias, search));
        v.sort_by(sort_cmp_inbox);
    } else {
        v.sort_by(sort_cmp_inbox);
    }
    v
}

/// Build synthetic `is-me` `Message` rows from the logged-in identity's Sent
/// folder for conversations already present in `received` (#310).
///
/// A sent row is folded when it shares a `thread_id` with a received message,
/// or (legacy, thread-id-less) shares a normalized subject. Search filtering
/// mirrors `matches_search` so a filtered list folds consistently.
///
/// Synthetic ids are offset by `SENT_FOLD_ID_BASE` so they never collide with
/// inbox enumerate-index ids (small u64s). The id is derived from the sent
/// UUID so it's stable across renders (the thread detail resolves the open
/// group by `root_id`, which must not flap).
fn folded_sent_rows(received: &[Message], alias: &str, search: &str) -> Vec<Message> {
    if alias.is_empty() {
        return Vec::new();
    }
    // Conversations the received half already shows: thread ids + normalized
    // subjects. A sent row matching either is part of a visible conversation.
    let mut thread_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut subjects: std::collections::HashSet<String> = std::collections::HashSet::new();
    for m in received {
        if let Some(t) = &m.thread_id {
            thread_ids.insert(t.as_str());
        }
        subjects.insert(threads::normalize_subject(&m.title));
    }

    crate::local_state::sent_for(alias)
        .into_iter()
        .filter(|(_, s)| match &s.thread_id {
            Some(t) => thread_ids.contains(t.as_str()),
            None => subjects.contains(&threads::normalize_subject(&s.subject)),
        })
        .map(|(id, s)| sent_message_to_row(&id, &s, alias))
        .filter(|m| matches_search(m, search))
        .collect()
}

/// Offset for synthetic folded-sent `Message.id`s (#310): the half of the id
/// space received messages never use (`local_state::RECEIVED_ID_LIMIT`), so a
/// folded row can never shadow a received one, nor a received one pass for a
/// folded row (#289).
const SENT_FOLD_ID_BASE: u64 = crate::local_state::RECEIVED_ID_LIMIT;

/// Convert a `SentMessage` into an `is-me` `Message` row for thread folding
/// (#310). `from = alias` lights up `.is-me` styling; `read = true` (own mail
/// is never unread); `id` is stable per sent UUID and offset out of the
/// inbox id space.
fn sent_message_to_row(
    id: &str,
    s: &freenet_mail_wire_v1::local_state::SentMessage,
    alias: &str,
) -> Message {
    // Stable, collision-resistant synthetic id from the sent UUID.
    let mut hash: u64 = 1469598103934665603; // FNV-1a offset basis
    for b in id.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(1099511628211);
    }
    let synthetic_id = SENT_FOLD_ID_BASE | (hash & (SENT_FOLD_ID_BASE - 1));
    let time = chrono::DateTime::from_timestamp_millis(s.sent_at).unwrap_or_else(Utc::now);
    Message {
        id: synthetic_id,
        from: Cow::Owned(alias.to_string()),
        title: Cow::Owned(s.subject.clone()),
        content: Cow::Owned(s.body.clone()),
        read: true,
        time,
        sender_vk: Vec::new(),
        signature_valid: false,
        assignment_hash: [0u8; 32],
        thread_id: s.thread_id.clone(),
        in_reply_to: s.in_reply_to.clone(),
        quoted_excerpt: s.quoted_excerpt.clone(),
    }
}

fn matches_search(m: &Message, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    let q = q.to_lowercase();
    m.from.to_lowercase().contains(&q)
        || m.title.to_lowercase().contains(&q)
        || m.content.to_lowercase().contains(&q)
}

#[allow(non_snake_case)]
fn UserInbox() -> Element {
    use_context_provider(|| Signal::new(menu::MenuSelection::default()));
    use_hook(|| crate::log::info("inbox view: mounted"));
    use_drop(|| crate::log::info("inbox view: unmounted"));
    // ImportBackup / ImportContact / ShareContact / SharePending are all
    // provided by app() at the root (lifted in #158 fix) so that the modals
    // are reachable from both the login pane and the inbox view.
    // No re-provides needed here.

    let menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let settings_open = menu_selection.read().settings().is_some();

    // Every confirmed identity's v2 inbox (once per page each): an identity
    // created or confirmed since the load starts here.
    for id in use_context::<Signal<User>>().read().identities.iter() {
        if id.confirmed {
            crate::v2::owner::start(id.addr);
        }
    }
    draft_route(menu_selection);

    let _local_gen = crate::local_state::GENERATION();
    let appearance = crate::local_state::global_settings().appearance;
    let theme_attr = match appearance.theme {
        ::freenet_mail_wire_v1::local_state::Theme::System => "system",
        ::freenet_mail_wire_v1::local_state::Theme::Light => "light",
        ::freenet_mail_wire_v1::local_state::Theme::Dark => "dark",
    };
    let density_attr = match appearance.density {
        ::freenet_mail_wire_v1::local_state::Density::Comfortable => "comfortable",
        ::freenet_mail_wire_v1::local_state::Density::Compact => "compact",
    };
    let font_size_attr = match appearance.font_size {
        ::freenet_mail_wire_v1::local_state::FontSize::Small => "small",
        ::freenet_mail_wire_v1::local_state::FontSize::Default => "default",
        ::freenet_mail_wire_v1::local_state::FontSize::Large => "large",
        ::freenet_mail_wire_v1::local_state::FontSize::Larger => "larger",
    };
    let serif_class = if appearance.serif_subjects {
        " serif-subjects"
    } else {
        ""
    };

    // Mobile off-canvas drawer state. Single source of truth, shared with
    // Topbar (hamburger toggle) and Sidebar (auto-close on nav) via context.
    // Inert on desktop: the `drawer-open` class only drives rules inside the
    // max-width:768px media query.
    let mut drawer_open = use_signal(|| false);
    use_context_provider(|| drawer_open);
    let drawer_class = if drawer_open() { " drawer-open" } else { "" };
    let app_class = format!("fm-app{serif_class}{drawer_class}");

    // Single-pane mobile swap: which of list/detail is showing. Pure derive
    // from the selection model — no extra signal. Inert on desktop (no
    // desktop rule keys off data-view). Settings/new-msg overlay everything
    // as siblings of .main, so they're intentionally excluded here.
    let data_view = {
        let sel = menu_selection.read();
        if sel.email().is_some()
            || sel.thread_root().is_some()
            || sel.sent_id().is_some()
            || sel.archived_id().is_some()
        {
            "detail"
        } else {
            "list"
        }
    };

    let import_contact = use_context::<Signal<crate::app::login::ImportContact>>();
    let share_contact = use_context::<Signal<crate::app::login::ShareContact>>();

    rsx! {
        div {
            class: "{app_class}",
            "data-testid": testid::FM_APP,
            "data-theme": theme_attr,
            "data-density": density_attr,
            "data-font-size": font_size_attr,
            "data-view": data_view,
            Topbar {}
            main {
                id: "fm-mailbox-main",
                class: "main",
                Sidebar {}
                MessageList {}
                DetailPanel {}
                div { class: "sidebar-scrim", onclick: move |_| drawer_open.set(false) }
            }
            if settings_open {
                settings::SettingsShell {}
            }
            if menu_selection.read().is_new_msg() {
                ComposeSheet {}
            }
            ToastView {}
            // Modals rendered inside div.fm-app so that `.veil`/`.modal`
            // CSS rules (scoped to .fm-app via @scope) apply correctly.
            // Signals are provided at app() root so Settings → Contacts
            // buttons can toggle them without re-providing. (#158)
            if share_contact.read().0 {
                login::ShareContactModal {}
            }
            if import_contact.read().open {
                login::ImportContactForm {}
            }
        }
    }
}

// Freenet logo, inlined (vendored in the WASM bundle, not hot-linked to
// freenet.org) so the offline/decentralized build has no clearnet dependency.
// Source: https://freenet.org/freenet_logo.svg
pub(crate) fn brand_logo() -> Element {
    rsx! {
        svg {
            class: "brand-logo",
            view_box: "0 0 640 471",
            xmlns: "http://www.w3.org/2000/svg",
            "aria-label": "Freenet",
            defs {
                linearGradient {
                    id: "freenetBrandGrad",
                    x1: "0%", y1: "50%", x2: "100%", y2: "50%",
                    stop { offset: "0%", "stop-color": "#85c8e6" }
                    stop { offset: "50%", "stop-color": "#3a7bcb" }
                    stop { offset: "100%", "stop-color": "#26569f" }
                }
            }
            path {
                fill: "url(#freenetBrandGrad)",
                fill_rule: "evenodd",
                d: "M358.864 40.470 C 358.605 40.728,354.143 42.467,348.947 44.334 C 284.621 67.446,232.573 113.729,201.443 175.500 C 193.895 190.478,184.375 213.708,185.375 214.708 C 185.621 214.954,187.715 211.857,190.030 207.827 C 211.190 170.984,229.863 146.093,255.968 119.933 C 274.854 101.008,282.998 94.207,302.034 81.466 C 334.671 59.621,367.531 47.376,401.250 44.492 L 409.000 43.829 408.984 47.165 C 408.958 52.704,405.255 68.515,401.010 81.213 C 382.392 136.898,338.799 184.709,277.000 217.224 C 271.225 220.263,263.913 223.788,260.750 225.058 C 254.629 227.517,254.126 228.307,256.511 231.712 C 258.282 234.241,258.484 234.089,249.500 237.002 C 226.868 244.341,200.420 256.771,183.918 267.825 C 173.918 274.522,156.961 289.225,158.000 290.296 C 158.275 290.579,163.450 287.694,169.500 283.883 C 175.550 280.073,186.125 274.083,193.000 270.573 C 264.905 233.856,345.414 226.155,422.387 248.633 C 434.634 252.210,468.194 264.823,465.830 264.961 C 465.461 264.982,459.741 263.440,453.118 261.534 C 422.666 252.769,376.068 246.967,347.500 248.384 C 320.590 249.719,284.052 255.527,283.798 258.510 C 283.694 259.727,291.796 264.541,298.477 267.231 C 306.163 270.326,319.360 270.612,338.812 268.103 C 385.602 262.070,433.627 269.250,469.963 287.712 C 475.721 290.638,480.874 293.474,481.416 294.016 C 482.061 294.661,476.225 295.004,464.450 295.010 C 407.520 295.043,349.853 308.084,300.500 332.086 C 290.412 336.992,272.833 346.834,271.147 348.519 C 269.278 350.389,273.301 349.263,283.966 344.933 C 302.548 337.389,332.479 327.629,351.000 323.074 C 386.266 314.400,413.893 311.393,450.000 312.298 C 474.559 312.914,491.602 315.535,509.306 321.421 C 520.784 325.236,519.954 325.640,504.924 323.552 C 419.615 311.701,330.506 332.225,238.000 385.033 C 224.991 392.460,221.855 394.386,200.762 407.913 C 184.591 418.282,178.817 420.978,172.750 420.990 C 167.060 421.002,164.441 418.869,163.413 413.387 C 160.912 400.055,178.394 366.762,202.136 339.644 L 206.387 334.788 197.443 335.644 C 183.073 337.019,158.519 336.519,150.152 334.681 C 132.833 330.876,120.785 321.947,117.439 310.437 C 112.326 292.850,123.492 270.717,146.912 252.015 C 154.528 245.934,155.702 244.562,156.798 240.464 C 158.983 232.296,168.599 206.900,174.208 194.482 C 184.044 172.710,197.989 150.083,213.332 131.000 C 229.597 110.770,255.612 87.415,277.277 73.590 C 286.990 67.393,310.855 55.436,323.062 50.653 C 335.623 45.730,360.750 38.583,358.864 40.470 M375.000 209.596 C 430.712 216.655,477.541 237.609,509.241 269.661 C 514.049 274.523,518.765 279.625,519.721 281.000 C 521.404 283.419,521.347 283.408,517.980 280.669 C 500.484 266.434,486.556 257.516,468.000 248.668 C 452.323 241.193,438.766 236.261,424.000 232.663 C 395.297 225.667,374.955 223.024,349.705 223.010 C 333.212 223.000,332.865 222.956,330.455 220.545 C 329.105 219.195,328.000 217.046,328.000 215.768 C 328.000 212.845,330.558 209.125,333.357 207.978 C 336.189 206.817,360.536 207.763,375.000 209.596",
            }
        }
    }
}

#[allow(non_snake_case)]
fn Topbar() -> Element {
    let user = use_context::<Signal<User>>();
    let mut menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let alias_initial = user
        .read()
        .logged_id()
        .map(|id| id.alias.chars().next().unwrap_or('·').to_string())
        .unwrap_or_else(|| "·".to_string());
    let search = menu_selection.read().search().to_string();
    let settings_open = menu_selection.read().settings().is_some();
    let app_name = crate::app_name();
    let mut drawer_open = use_context::<Signal<bool>>();
    rsx! {
        header { class: "topbar",
            button {
                id: "fm-hamburger-btn",
                r#type: "button",
                class: "fm-hamburger",
                "data-testid": testid::FM_HAMBURGER,
                "aria-label": "Menu",
                "aria-controls": "fm-sidebar-nav",
                "aria-expanded": if drawer_open() { "true" } else { "false" },
                disabled: settings_open,
                onkeydown: move |ev: KeyboardEvent| {
                    if ev.key() == Key::Escape && drawer_open() {
                        ev.prevent_default();
                        drawer_open.set(false);
                    }
                },
                onclick: move |_| {
                    if menu_selection.read().settings().is_some() {
                        return;
                    }
                    let v = drawer_open();
                    drawer_open.set(!v);
                },
                span { "aria-hidden": "true", "\u{2630}" }
            }
            div { class: "brand",
                {brand_logo()}
                div { class: "brand-text",
                    span { class: "brand-name", "{app_name}" }
                    span { class: "brand-tag", "Private · Decentralized" }
                }
            }
            div { class: "topbar-mid",
                div { class: "search",
                    span { class: "search-icon", "aria-hidden": "true", "⌕" }
                    input {
                        r#type: "text",
                        placeholder: "Search",
                        "aria-label": "Search messages",
                        value: "{search}",
                        disabled: settings_open,
                        "data-testid": testid::FM_SEARCH,
                        oninput: move |ev| { menu_selection.write().set_search(ev.value()); },
                    }
                }
            }
            div { class: "topbar-right",
                button {
                    r#type: "button",
                    class: "fm-icon-btn fm-set-icon",
                    "aria-label": "Settings",
                    title: "Settings",
                    "data-testid": testid::FM_SETTINGS_BTN,
                    onclick: move |_| {
                        let mut sel = menu_selection.write();
                        if sel.settings().is_some() {
                            sel.close_settings();
                        } else {
                            drawer_open.set(false);
                            sel.open_settings(menu::SettingsScreen::Account);
                        }
                    },
                    span { "aria-hidden": "true", "⚙" }
                }
                div { class: "avatar", "aria-hidden": "true", "data-testid": testid::FM_AVATAR, "{alias_initial}" }
            }
        }
    }
}

#[allow(non_snake_case)]
fn Sidebar() -> Element {
    let mut user = use_context::<Signal<User>>();
    let mut menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let mut drawer_open = use_context::<Signal<bool>>();
    let inbox = use_context::<Signal<InboxView>>();
    let emails_snapshot: Vec<Message> = inbox.read().messages.borrow().clone();
    let active = menu_selection.read().folder();
    let (active_alias, active_fp_short, active_fp_full) = {
        let user_ref = user.read();
        match user_ref.logged_id() {
            Some(id) => {
                let words =
                    address_book::fingerprint_words(&id.ml_dsa_vk_bytes(), &id.ml_kem_ek_bytes());
                (
                    id.alias.to_string(),
                    format!("{}-{}-{}", words[0], words[1], words[2]),
                    words.join("-"),
                )
            }
            None => (String::new(), String::new(), String::new()),
        }
    };
    // Track local-state generation so Drafts count re-renders when the
    // user types into the compose sheet (autosave bumps `GENERATION`).
    let _local_gen = crate::local_state::GENERATION();
    rsx! {
        nav {
            id: "fm-sidebar-nav",
            class: "sidebar",
            "aria-label": "Mailbox navigation",
            onkeydown: move |ev: KeyboardEvent| {
                if ev.key() == Key::Escape && drawer_open() {
                    ev.prevent_default();
                    drawer_open.set(false);
                    crate::modal_a11y::focus_element_by_id("fm-hamburger-btn");
                }
            },
            button {
                r#type: "button",
                class: "compose-btn",
                "data-testid": testid::FM_COMPOSE_BTN,
                onclick: move |_| {
                    {
                        let mut sel = menu_selection.write();
                        if !sel.is_new_msg() {
                            sel.at_new_msg();
                        }
                    }
                    drawer_open.set(false);
                },
                span { class: "pen", "aria-hidden": "true", "✎" }
                "New message"
            }
            div { class: "sect-label", "Folders" }
            div { class: "nav",
                {
                    // Quarantine only appears once the user opts in via
                    // Settings > Inbox; until then there's no quarantine concept
                    // so an empty folder would just confuse.
                    let quarantine_on = crate::local_state::global_settings().inbox.quarantine_unknown;
                    let folders: Vec<menu::Folder> = if quarantine_on {
                        vec![
                            menu::Folder::Inbox,
                            menu::Folder::Quarantine,
                            menu::Folder::Sent,
                            menu::Folder::Drafts,
                            menu::Folder::Archive,
                        ]
                    } else {
                        vec![
                            menu::Folder::Inbox,
                            menu::Folder::Sent,
                            menu::Folder::Drafts,
                            menu::Folder::Archive,
                        ]
                    };
                    folders
                        .into_iter()
                        .map(|f| {
                            let cls = if f == active { "nav-item active" } else { "nav-item" };
                            let count = folder_count(&emails_snapshot, f, &active_alias);
                            let count_text = if count > 0 { count.to_string() } else { String::new() };
                            let testid = format!("fm-folder-{}", f.label().to_lowercase());
                            rsx! {
                                button {
                                    r#type: "button",
                                    key: "{testid}",
                                    class: "{cls}",
                                    "data-testid": "{testid}",
                                    "aria-current": if f == active { Some("page") } else { None },
                                    onclick: move |_| {
                                        crate::log::info(format!("folder: clicked {}", f.label()));
                                        menu_selection.write().set_folder(f);
                                        drawer_open.set(false);
                                    },
                                    span { class: "icon", "aria-hidden": "true", "{f.icon()}" }
                                    span { class: "label", "{f.label()}" }
                                    span { class: "count", "{count_text}" }
                                    if count > 0 && matches!(f, menu::Folder::Inbox | menu::Folder::Quarantine) {
                                        span { class: "sr-only", " unread" }
                                    }
                                }
                            }
                        })
                }
            }
            div { class: "sect-label", "People" }
            div { class: "nav",
                button {
                    r#type: "button",
                    class: "nav-item",
                    "data-testid": testid::FM_SIDEBAR_CONTACTS,
                    onclick: move |_| {
                        menu_selection.write().open_settings(menu::SettingsScreen::Contacts);
                        drawer_open.set(false);
                    },
                    span { class: "icon", "aria-hidden": "true", "☺" }
                    span { class: "label", "Contacts" }
                    span { class: "count", "" }
                }
            }
            div { class: "sidebar-bottom",
                div { class: "conn-card",
                    div { class: "conn-row",
                        span { class: "lbl",
                            span { class: "pulse-dot", "aria-hidden": "true" }
                            "connection"
                        }
                        span { class: "val", "live" }
                    }
                    if !active_fp_short.is_empty() {
                        div { class: "conn-row",
                            span { class: "lbl", "key" }
                            span {
                                class: "val",
                                "data-testid": testid::FM_SIDEBAR_FINGERPRINT,
                                title: "{active_fp_full}",
                                "{active_fp_short}"
                            }
                        }
                    }
                    div { class: "conn-row",
                        span { class: "lbl", "version" }
                        span {
                            class: "val",
                            "data-testid": testid::FM_SIDEBAR_VERSION,
                            title: "Webapp build version",
                            "{crate::app_version()}"
                        }
                    }
                }
                button {
                    r#type: "button",
                    class: "nav-item",
                    "data-testid": testid::FM_LOGOUT,
                    onclick: move |_| {
                        {
                            let mut state = user.write();
                            state.logged = false;
                            state.active_id = None;
                            crate::v2::send::clear_outcome();
                            // Clear the per-identity message cache so the next
                            // login re-runs `load_example_messages` instead of
                            // hitting the idempotency guard with stale rows.
                            inbox.read().messages.borrow_mut().clear();
                        }
                        drawer_open.set(false);
                    },
                    span { class: "icon", "aria-hidden": "true", "⏏" }
                    span { class: "label", "Log out" }
                }
            }
        }
    }
}

#[allow(non_snake_case)]
fn MessageList() -> Element {
    let inbox = use_context::<Signal<InboxView>>();
    let inbox_data = use_context::<InboxesData>();
    let mut menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let user = use_context::<Signal<User>>();
    let v2_stored = user.read().logged_id().map_or(0, |id| {
        crate::v2::owner::inbound(&id.addr, false).len()
            + crate::v2::owner::inbound(&id.addr, true).len()
    });

    {
        let current_active_id: UserId = user.read().active_id.unwrap();
        // By owner: a deleted identity's inbox stays in the list with none.
        let current_model = pick_inbox(&inbox_data.snapshot(), current_active_id, inbox_owner);
        if let (Some(current_model), Some(id)) = (current_model, user.read().logged_id()) {
            let inbox = inbox.read();
            let mut emails = inbox.messages.borrow_mut();
            let alias = id.alias.to_string();
            let live: Vec<Message> = current_model
                .borrow()
                .messages
                .iter()
                .cloned()
                .map(Message::from)
                .collect();
            let kept = crate::local_state::kept_for(&alias);
            *emails = merge_inbox_list(
                live,
                kept,
                |id| crate::local_state::is_archived(&alias, id),
                |id| crate::local_state::is_read(&alias, id),
                |id| crate::local_state::is_unread_import(&alias, id),
            );
            crate::log::debug!("active id: {:?}; emails number: {}", id.alias, emails.len());
        }
        // v2 mail, with or without a v1 inbox loaded (the offline build has
        // none).
        if let Some(id) = user.read().logged_id() {
            let alias = id.alias.to_string();
            let rows = v2_rows(&id.addr, |m| crate::local_state::is_read(&alias, m));
            let inbox = inbox.read();
            merge_v2_rows(&mut inbox.messages.borrow_mut(), rows);
        }
    }

    DELAYED_ACTIONS.with(|queue| {
        let mut queue = queue.borrow_mut();
        for fut in queue.drain(..) {
            let _ = spawn(fut);
        }
    });

    let folder = menu_selection.read().folder();
    let search = menu_selection.read().search().to_string();
    // #270: the open conversation's root id, so the grouped inbox row that
    // owns it can show as `selected`. Inbox/Quarantine rows always open as
    // threads now, so the per-message `selected_id` is no longer consulted
    // here (the single-message `OpenMessage` path is a DetailPanel fallback).
    let selected_thread_root = menu_selection.read().thread_root();
    // Touch the local-state generation so this component re-renders when
    // drafts are added/removed.
    let _local_gen = crate::local_state::GENERATION();
    // Subscribe to address-book mutations so verification badges on
    // inbox rows update immediately after a contact is imported (#134).
    let ab_gen_ctx = use_context::<AddressBookGen>();
    let _ab_gen = ab_gen_ctx.0.read();

    let inbox_view = inbox.read();
    let emails = inbox_view.messages.borrow();
    let active_alias = user
        .read()
        .logged_id()
        .map(|id| id.alias.to_string())
        .unwrap_or_default();
    let inbox_settings = crate::local_state::global_settings().inbox;
    // Inbox and Quarantine share every filter except the verified-sender
    // split; `visible_inbox_messages` applies them (and the search box) and
    // sorts newest-first (#49/#137). Shared with `DetailPanel` so the grouped
    // list and the thread it opens agree on the population (#270).
    let visible: Vec<Message> = if matches!(folder, menu::Folder::Inbox | menu::Folder::Quarantine)
    {
        visible_inbox_messages(&emails, &active_alias, folder, &search)
    } else {
        Vec::new()
    };
    let drafts: Vec<(String, freenet_mail_wire_v1::local_state::Draft)> =
        if matches!(folder, menu::Folder::Drafts)
            || (matches!(folder, menu::Folder::Inbox) && inbox_settings.drafts_in_inbox)
        {
            let mut d = crate::local_state::drafts_for(&active_alias);
            // Newest first; tie-break by UUID string for stability only — UUID v4
            // order is not chronological (#137).
            d.sort_by(sort_cmp_drafts);
            d
        } else {
            Vec::new()
        };
    let sent_msgs: Vec<(String, freenet_mail_wire_v1::local_state::SentMessage)> =
        if matches!(folder, menu::Folder::Sent) {
            let mut s = crate::local_state::sent_for(&active_alias);
            // Newest first; tie-break by UUID string for stability only — UUID v4
            // order is not chronological (#137).
            s.sort_by(sort_cmp_sent);
            s
        } else {
            Vec::new()
        };
    let archived_msgs: Vec<(u64, freenet_mail_wire_v1::local_state::ArchivedMessage)> =
        if matches!(folder, menu::Folder::Archive) {
            let mut a = crate::local_state::archived_for(&active_alias);
            // Newest first; tie-break by message id for deterministic order (#137).
            a.sort_by(sort_cmp_archive);
            a
        } else {
            Vec::new()
        };
    let count = match folder {
        menu::Folder::Drafts => drafts.len(),
        menu::Folder::Sent => sent_msgs.len(),
        menu::Folder::Archive => archived_msgs.len(),
        // #310: folded own-Sent rows (synthetic id ≥ SENT_FOLD_ID_BASE) are
        // shown inline in threads but don't count toward the folder's message
        // total — that count tracks received mail, so it doesn't jump when the
        // user sends a reply.
        menu::Folder::Inbox if inbox_settings.drafts_in_inbox => {
            visible.iter().filter(|m| m.id < SENT_FOLD_ID_BASE).count() + drafts.len()
        }
        menu::Folder::Inbox | menu::Folder::Quarantine => {
            visible.iter().filter(|m| m.id < SENT_FOLD_ID_BASE).count()
        }
    };
    let selected_sent_id = menu_selection.read().sent_id().map(str::to_string);
    let selected_archived_id = menu_selection.read().archived_id();

    rsx! {
        section {
            class: "list-col",
            "aria-label": "{folder.label()} messages",
            div { class: "list-head",
                h1 { class: "list-title", "{folder.label()}" }
                span { class: "list-count", "{count}" }
            }
            if let Some(id) = user.read().logged_id() {
                v2_view::ForeignNodeWarning { addr: id.addr }
                v2_view::QueueNotice { addr: id.addr }
                v2_view::LastOutcome { addr: id.addr }
            }
            div { class: "list-scroll", "data-testid": testid::FM_LIST,
                // How many drained v2 messages the delegate holds for this
                // identity: the list hides archived and deleted rows itself,
                // so this is how a test sees that a copy really went.
                "data-v2-stored": "{v2_stored}",
                if matches!(folder, menu::Folder::Archive) {
                    if archived_msgs.is_empty() {
                        div { style: "padding:24px 18px; font-family:'Geist Mono',monospace; font-size:10px; letter-spacing:0.1em; text-transform:uppercase; color:var(--ink4);",
                            "Archive is empty"
                        }
                    } else {
                        {
                            archived_msgs.into_iter().map(|(mid, a)| {
                                let from_disp = if a.from.is_empty() { "(no sender)".to_string() } else { a.from.clone() };
                                let subj_disp = if a.title.is_empty() { "(no subject)".to_string() } else { a.title.clone() };
                                let preview = a.content.clone();
                                let mut classes = String::from("msg-card");
                                if Some(mid) == selected_archived_id { classes.push_str(" selected"); }
                                let time_short = chrono::DateTime::from_timestamp_millis(a.archived_at)
                                    .map(format_time_short)
                                    .unwrap_or_default();
                                rsx! {
                                    article {
                                        class: "{classes}",
                                        role: "button",
                                        tabindex: "0",
                                        "data-testid": testid::FM_ARCHIVE_CARD,
                                        "data-msg-id": "{mid}",
                                        onclick: move |_| {
                                            menu_selection.write().open_archived(mid);
                                        },
                                        onkeydown: move |ev: KeyboardEvent| {
                                            if !ev.modifiers().is_empty() {
                                                return;
                                            }
                                            match ev.key() {
                                                Key::Enter => {
                                                    ev.prevent_default();
                                                    menu_selection.write().open_archived(mid);
                                                }
                                                Key::Character(ref s) if s == " " => {
                                                    ev.prevent_default();
                                                    menu_selection.write().open_archived(mid);
                                                }
                                                _ => {}
                                            }
                                        },
                                        div { class: "msg-row1",
                                            span { class: "msg-sender", "{from_disp}" }
                                            span { class: "msg-time", "{time_short}" }
                                        }
                                        div { class: "msg-subj", "{subj_disp}" }
                                        div { class: "msg-prev", "{preview}" }
                                    }
                                }
                            })
                        }
                    }
                } else if matches!(folder, menu::Folder::Sent) {
                    if sent_msgs.is_empty() {
                        div { style: "padding:24px 18px; font-family:'Geist Mono',monospace; font-size:10px; letter-spacing:0.1em; text-transform:uppercase; color:var(--ink4);",
                            "Sent is empty"
                        }
                    } else {
                        {
                            sent_msgs.into_iter().map(|(id, m)| {
                                let to_disp = if m.to.is_empty() { "(no recipient)".to_string() } else { m.to.clone() };
                                let subj_disp = if m.subject.is_empty() { "(no subject)".to_string() } else { m.subject.clone() };
                                let preview = m.body.clone();
                                let mut classes = String::from("msg-card");
                                if Some(&id) == selected_sent_id.as_ref() { classes.push_str(" selected"); }
                                let id_for_dom = id.clone();
                                let id_for_click = id.clone();
                                // Small inline state pill — Delivered is the
                                // happy path so we hide it; Pending and Failed
                                // are the user-actionable states.
                                let (state_class, state_label): (&'static str, Option<&'static str>) =
                                    match m.delivery_state {
                                        freenet_mail_wire_v1::local_state::DeliveryState::Pending =>
                                            ("badge badge-pending", Some("pending")),
                                        freenet_mail_wire_v1::local_state::DeliveryState::Failed =>
                                            ("badge badge-failed", Some("failed")),
                                        freenet_mail_wire_v1::local_state::DeliveryState::Delivered =>
                                            ("", None),
                                    };
                                let time_short = chrono::DateTime::from_timestamp_millis(m.sent_at)
                                    .map(format_time_short)
                                    .unwrap_or_default();
                                let id_for_key = id.clone();
                                rsx! {
                                    article {
                                        class: "{classes}",
                                        role: "button",
                                        tabindex: "0",
                                        "data-testid": testid::FM_SENT_CARD,
                                        "data-sent-id": "{id_for_dom}",
                                        "data-delivery-state": "{m.delivery_state:?}",
                                        onclick: move |_| {
                                            menu_selection.write().open_sent(id_for_click.clone());
                                        },
                                        onkeydown: move |ev: KeyboardEvent| {
                                            if !ev.modifiers().is_empty() {
                                                return;
                                            }
                                            match ev.key() {
                                                Key::Enter => {
                                                    ev.prevent_default();
                                                    menu_selection.write().open_sent(id_for_key.clone());
                                                }
                                                Key::Character(ref s) if s == " " => {
                                                    ev.prevent_default();
                                                    menu_selection.write().open_sent(id_for_key.clone());
                                                }
                                                _ => {}
                                            }
                                        },
                                        div { class: "msg-row1",
                                            span { class: "msg-sender", "{to_disp}" }
                                            {state_label.map(|l| rsx! {
                                                span { class: "{state_class}", "{l}" }
                                            })}
                                            span { class: "msg-time", "{time_short}" }
                                        }
                                        div { class: "msg-subj", "{subj_disp}" }
                                        div { class: "msg-prev", "{preview}" }
                                    }
                                }
                            })
                        }
                    }
                } else if matches!(folder, menu::Folder::Drafts) {
                    if drafts.is_empty() {
                        div { style: "padding:24px 18px; font-family:'Geist Mono',monospace; font-size:10px; letter-spacing:0.1em; text-transform:uppercase; color:var(--ink4);",
                            "Drafts is empty"
                        }
                    } else {
                        {
                            drafts.into_iter().map(|(id, d)| {
                                let to_disp = if d.to.is_empty() { "(no recipient)".to_string() } else { d.to.clone() };
                                let subj_disp = if d.subject.is_empty() { "(no subject)".to_string() } else { d.subject.clone() };
                                let preview = d.body.clone();
                                let time_short = chrono::DateTime::from_timestamp_millis(d.updated_at)
                                    .map(format_time_short)
                                    .unwrap_or_default();
                                let prefill = menu::ComposePrefill {
                                    to: d.to.clone(),
                                    subject: d.subject.clone(),
                                    body: d.body.clone(),
                                    draft_id: Some(id.clone()),
                                    // #270: carry the draft's persisted thread
                                    // linkage back into compose so reopening a
                                    // reply-draft stays in the same thread.
                                    thread_id: d.thread_id.clone(),
                                    in_reply_to: d.in_reply_to.clone(),
                                    quoted_excerpt: d.quoted_excerpt.clone(),
                                };
                                let id_for_dom = id.clone();
                                let prefill_key = prefill.clone();
                                rsx! {
                                    article {
                                        class: "msg-card",
                                        role: "button",
                                        tabindex: "0",
                                        "data-testid": testid::FM_DRAFT_CARD,
                                        "data-draft-id": "{id_for_dom}",
                                        onclick: move |_| {
                                            menu_selection.write().open_draft(prefill.clone());
                                        },
                                        onkeydown: move |ev: KeyboardEvent| {
                                            if !ev.modifiers().is_empty() {
                                                return;
                                            }
                                            match ev.key() {
                                                Key::Enter => {
                                                    ev.prevent_default();
                                                    menu_selection.write().open_draft(prefill_key.clone());
                                                }
                                                Key::Character(ref s) if s == " " => {
                                                    ev.prevent_default();
                                                    menu_selection.write().open_draft(prefill_key.clone());
                                                }
                                                _ => {}
                                            }
                                        },
                                        div { class: "msg-row1",
                                            span { class: "msg-sender", "{to_disp}" }
                                            span { class: "msg-time", "{time_short}" }
                                        }
                                        div { class: "msg-subj", "{subj_disp}" }
                                        div { class: "msg-prev", "{preview}" }
                                    }
                                }
                            })
                        }
                    }
                } else if visible.is_empty() && drafts.is_empty() {
                    div { style: "padding:24px 18px; font-family:'Geist Mono',monospace; font-size:10px; letter-spacing:0.1em; text-transform:uppercase; color:var(--ink4);",
                        "No messages"
                    }
                } else {
                    // GlobalSettings.inbox.drafts_in_inbox = true → drafts
                    // render at top of Inbox alongside received messages.
                    if matches!(folder, menu::Folder::Inbox) && inbox_settings.drafts_in_inbox {
                        {
                            drafts.iter().map(|(id, d)| {
                                let to_disp = if d.to.is_empty() { "(no recipient)".to_string() } else { d.to.clone() };
                                let subj_disp = if d.subject.is_empty() { "(no subject)".to_string() } else { d.subject.clone() };
                                let preview = d.body.clone();
                                let time_short = chrono::DateTime::from_timestamp_millis(d.updated_at)
                                    .map(format_time_short)
                                    .unwrap_or_default();
                                let prefill = menu::ComposePrefill {
                                    to: d.to.clone(),
                                    subject: d.subject.clone(),
                                    body: d.body.clone(),
                                    draft_id: Some(id.clone()),
                                    // #270: carry the draft's persisted thread
                                    // linkage back into compose so reopening a
                                    // reply-draft stays in the same thread.
                                    thread_id: d.thread_id.clone(),
                                    in_reply_to: d.in_reply_to.clone(),
                                    quoted_excerpt: d.quoted_excerpt.clone(),
                                };
                                let id_for_dom = id.clone();
                                let prefill_key = prefill.clone();
                                rsx! {
                                    article {
                                        class: "msg-card",
                                        role: "button",
                                        tabindex: "0",
                                        "data-testid": testid::FM_DRAFT_CARD,
                                        "data-draft-id": "{id_for_dom}",
                                        onclick: move |_| {
                                            menu_selection.write().open_draft(prefill.clone());
                                        },
                                        onkeydown: move |ev: KeyboardEvent| {
                                            if !ev.modifiers().is_empty() {
                                                return;
                                            }
                                            match ev.key() {
                                                Key::Enter => {
                                                    ev.prevent_default();
                                                    menu_selection.write().open_draft(prefill_key.clone());
                                                }
                                                Key::Character(ref s) if s == " " => {
                                                    ev.prevent_default();
                                                    menu_selection.write().open_draft(prefill_key.clone());
                                                }
                                                _ => {}
                                            }
                                        },
                                        div { class: "msg-row1",
                                            span { class: "msg-sender", "Draft → {to_disp}" }
                                            span { class: "msg-time", "{time_short}" }
                                        }
                                        div { class: "msg-subj", "{subj_disp}" }
                                        div { class: "msg-prev", "{preview}" }
                                    }
                                }
                            })
                        }
                    }
                    {
                        let in_quarantine = matches!(folder, menu::Folder::Quarantine);
                        let card_testid = if in_quarantine {
                            testid::FM_QUARANTINE_CARD
                        } else {
                            testid::FM_MSG_CARD
                        };
                        // #270: collapse back-and-forth conversations into one
                        // row per thread. `visible` is already filtered + sorted
                        // newest-first; group it, then order groups by their
                        // newest member descending so the list stays "newest
                        // conversation on top". A single-message thread renders
                        // like an ordinary row (count badge suppressed).
                        // When threading is disabled globally (Settings →
                        // Appearance), fall back to a flat one-row-per-message
                        // list via `group_flat` — `sort_cmp_group` still orders
                        // newest-first.
                        let threading_on =
                            crate::local_state::global_settings().inbox.threading_enabled;
                        let mut groups = if threading_on {
                            threads::group_into_threads(&visible)
                        } else {
                            threads::group_flat(&visible)
                        };
                        groups.sort_by(threads::sort_cmp_group);
                        groups.into_iter().map(move |group| {
                            // Newest member drives the row's sender / time /
                            // preview; subject is the conversation's normalized
                            // base subject (without the Re:/Fwd: churn).
                            let newest = group.messages.last().cloned().unwrap_or_else(|| group.messages[0].clone());
                            let root_id = group.root_id;
                            let count = group.count;
                            let unread = group.unread_count > 0;
                            // Distinct senders across the conversation, newest
                            // first, for the row's sender label.
                            let mut seen = std::collections::HashSet::new();
                            let mut senders: Vec<String> = Vec::new();
                            for m in group.messages.iter().rev() {
                                let name = m.from.to_string();
                                if seen.insert(name.clone()) {
                                    senders.push(name);
                                }
                            }
                            let sender_label = if senders.len() > 1 {
                                format!("{} +{}", senders[0], senders.len() - 1)
                            } else {
                                senders.first().cloned().unwrap_or_default()
                            };
                            // M1: a v2 sender's label warning shows in the
                            // list, where mail is read.
                            let sender_warning = group
                                .messages
                                .iter()
                                .rev()
                                .find_map(|m| v2_sender(m.id).warnings.first().cloned());
                            let subj = newest.title.clone();
                            let preview = newest.content.clone();
                            let time_short = format_time_short(newest.time);
                            // The .ft-thread-group row mirrors .msg-card so a
                            // conversation and a single-message row sit flush in
                            // the list; the .ft-count badge is the only addition
                            // and is suppressed for one-message threads.
                            let mut classes = String::from("ft-thread-group");
                            if unread { classes.push_str(" unread"); }
                            if Some(root_id) == selected_thread_root { classes.push_str(" selected"); }
                            rsx! {
                                article {
                                    class: "{classes}",
                                    role: "button",
                                    tabindex: "0",
                                    id: "email-inbox-accessor-{root_id}",
                                    "data-testid": testid::FM_THREAD_GROUP,
                                    "data-msg-card-testid": "{card_testid}",
                                    "data-msg-id": "{root_id}",
                                    "data-thread-count": "{count}",
                                    onclick: move |_| { menu_selection.write().open_thread(root_id); },
                                    onkeydown: move |ev: KeyboardEvent| {
                                        if !ev.modifiers().is_empty() {
                                            return;
                                        }
                                        match ev.key() {
                                            Key::Enter => {
                                                ev.prevent_default();
                                                menu_selection.write().open_thread(root_id);
                                            }
                                            Key::Character(ref s) if s == " " => {
                                                ev.prevent_default();
                                                menu_selection.write().open_thread(root_id);
                                            }
                                            _ => {}
                                        }
                                    },
                                    if unread {
                                        span { class: "sr-only", "Unread, " }
                                    }
                                    div { class: "ft-group-row1",
                                        span { class: "ft-group-people", "{sender_label}" }
                                        if let Some(w) = sender_warning {
                                            span {
                                                class: "warn",
                                                "data-testid": testid::FM_V2_LABEL_WARNING,
                                                title: "{w}",
                                                "\u{26a0} {w}"
                                            }
                                        }
                                        if in_quarantine {
                                            span { class: "badge badge-failed", "unverified" }
                                        }
                                        span {
                                            class: "ft-group-time",
                                            "data-testid": testid::FM_MSG_TIME,
                                            "{time_short}"
                                        }
                                    }
                                    div { class: "ft-group-subjwrap",
                                        div { class: "ft-group-subj", "{subj}" }
                                        if count > 1 {
                                            span { class: "ft-count", "{count}" }
                                        }
                                    }
                                    div { class: "ft-group-prev", "{preview}" }
                                }
                            }
                        })
                    }
                }
            }
        }
    }
}

#[allow(non_snake_case)]
fn DetailPanel() -> Element {
    let inbox = use_context::<Signal<InboxView>>();
    let menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let user = use_context::<Signal<User>>();
    let folder = menu_selection.read().folder();
    let selected_id = menu_selection.read().email();
    let selected_thread_root = menu_selection.read().thread_root();
    let selected_sent_id = menu_selection.read().sent_id().map(str::to_string);
    let selected_archived_id = menu_selection.read().archived_id();
    // Subscribe to address-book mutations so re-grouping picks up freshly
    // imported contacts (verification can move a sender Inbox↔Quarantine).
    let ab_gen_ctx = use_context::<AddressBookGen>();
    let _ab_gen = ab_gen_ctx.0.read();
    let view = inbox.read();
    let emails = view.messages.borrow();
    let selected = selected_id.and_then(|id| emails.iter().find(|m| m.id == id).cloned());
    let _local_gen = crate::local_state::GENERATION();

    // Quarantine rows are ordinary inbox Messages keyed by id, so they open
    // through the same OpenMessage path as the Inbox.
    if matches!(folder, menu::Folder::Inbox | menu::Folder::Quarantine) {
        // #270: a conversation was opened from the grouped list — render the
        // whole thread (Nested or Compact per the inbox setting). Resolve the
        // group by `root_id` over the same filtered population the list builds
        // so the row and the detail agree.
        if let Some(root_id) = selected_thread_root {
            let active_alias = user
                .read()
                .logged_id()
                .map(|id| id.alias.to_string())
                .unwrap_or_default();
            let pop = visible_inbox_messages(&emails, &active_alias, folder, "");
            let group = threads::group_into_threads(&pop)
                .into_iter()
                .find(|g| g.root_id == root_id);
            return match group {
                Some(group) => rsx! { ThreadDetail { group } },
                // The conversation evaporated (every member archived/deleted
                // while it was open) — fall back to the empty hint.
                None => rsx! {
                    section { class: "detail-col",
                        div { class: "empty",
                            div { class: "empty-glyph", "aria-hidden": "true", "✉" }
                            div { class: "empty-hint", "Select a message" }
                        }
                    }
                },
            };
        }
        if let Some(msg) = selected {
            // Single message opened directly (e.g. via deep-link / search
            // result) — keep the existing single-message detail.
            rsx! { OpenMessage { msg } }
        } else {
            let hint = if matches!(folder, menu::Folder::Quarantine) {
                "Select a quarantined message"
            } else {
                "Select a message"
            };
            rsx! {
                section { class: "detail-col",
                    div { class: "empty",
                        div { class: "empty-glyph", "aria-hidden": "true", "✉" }
                        div { class: "empty-hint", "{hint}" }
                    }
                }
            }
        }
    } else if matches!(folder, menu::Folder::Archive) {
        let alias = user
            .read()
            .logged_id()
            .map(|id| id.alias.to_string())
            .unwrap_or_default();
        let archived = selected_archived_id.and_then(|aid| {
            crate::local_state::archived_for(&alias)
                .into_iter()
                .find(|(mid, _)| *mid == aid)
        });
        if let Some((mid, msg)) = archived {
            rsx! { OpenArchivedMessage { msg_id: mid, msg } }
        } else {
            rsx! {
                section { class: "detail-col",
                    div { class: "empty",
                        div { class: "empty-glyph", "aria-hidden": "true", "✉" }
                        div { class: "empty-hint", "Select an archived message" }
                    }
                }
            }
        }
    } else if matches!(folder, menu::Folder::Sent) {
        let alias = user
            .read()
            .logged_id()
            .map(|id| id.alias.to_string())
            .unwrap_or_default();
        let sent = selected_sent_id.as_ref().and_then(|id| {
            crate::local_state::sent_for(&alias)
                .into_iter()
                .find(|(sid, _)| sid == id)
        });
        if let Some((sent_id, msg)) = sent {
            rsx! { OpenSentMessage { sent_id, msg } }
        } else {
            rsx! {
                section { class: "detail-col",
                    div { class: "empty",
                        div { class: "empty-glyph", "aria-hidden": "true", "✉" }
                        div { class: "empty-hint", "Select a sent message" }
                    }
                }
            }
        }
    } else {
        rsx! {
            section { class: "detail-col",
                div { class: "empty",
                    div { class: "empty-glyph", "aria-hidden": "true", "✉" }
                    div { class: "empty-hint", "{folder.label()} is empty" }
                }
            }
        }
    }
}

/// #270: the specific parent line surfaced as the reply's collapsible
/// "in reply to" chip (`ComposePrefill.quoted_excerpt`). Replaces the old
/// "> "-prefixed plain-text quote-body hack — replies now start with an
/// empty body and carry the structured excerpt instead. Returns the first
/// non-empty line of the parent body trimmed; `None` for an empty body.
fn reply_excerpt(body: &str) -> Option<String> {
    body.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}

/// #270: map a message's three-valued verification to the `.ft-pill` class
/// suffix + label used in the threaded views. Mirrors the `verif-badge`
/// mapping in `OpenMessage` but in the compact pill vocabulary the design
/// uses (`known` / `unknown` / `unsigned`).
fn thread_pill(m: &Message) -> (&'static str, &'static str) {
    use crate::inbox::VerificationState;
    match m.verification_state() {
        VerificationState::VerifiedKnown => ("ft-pill known", "verified"),
        VerificationState::VerifiedUnknown => ("ft-pill unknown", "signed"),
        VerificationState::Unverified => ("ft-pill unsigned", "unsigned"),
    }
}

/// #270: build the reply prefill for continuing a conversation from a
/// specific message in the thread. Mints a fresh `thread_id` only when the
/// parent lacks one (legacy), links `in_reply_to` to the parent, and carries
/// the parent's first body line as the structured `quoted_excerpt`.
fn thread_reply_prefill(m: &Message) -> menu::ComposePrefill {
    // #289: address the reply by the recipient's LOCAL label for the
    // sender (resolved via the sender's stable VK), not the sender's
    // chosen display name. The display name doesn't resolve in the
    // compose send path when the recipient relabelled the contact or
    // imported via a path that dropped `suggested_alias` — that's the
    // bug three testers hit. Fall back to the display name for
    // legacy/unsigned messages and for senders not in the address book
    // (e.g. own-identity sends, which resolve via the Tier-1
    // own-identity branch in `address_book::lookup`).
    //
    // SECURITY: `sender_vk` is attacker-controlled wire data — only trust
    // it for addressing once `signature_valid` proves the sender holds the
    // matching private key. Without this gate a forged `sender_vk` stamped
    // with a trusted contact's VK would prefill that contact's local alias,
    // silently misdirecting the reply to them (reply-misdirection). Mirrors
    // the same gate in `Message::verification_state`.
    let to = (m.signature_valid && !m.sender_vk.is_empty())
        .then(|| address_book::contact_by_vk(&m.sender_vk))
        .flatten()
        .map(|c| c.local_alias.to_string())
        // A v2 sender who is not a contact: their address, which the
        // delegate verified signed the message.
        .or_else(|| {
            is_v2_row(m.id).then(|| {
                let from = freenet_mail_protocol::address::address_of(&m.sender_vk);
                crate::address::display(&from.0)
            })
        })
        .unwrap_or_else(|| m.from.to_string());
    menu::ComposePrefill {
        to,
        subject: format!("Re: {}", m.title),
        body: String::new(),
        draft_id: None,
        thread_id: Some(
            m.thread_id
                .clone()
                .unwrap_or_else(crate::local_state::new_thread_id),
        ),
        // #270 follow-up: link the reply to its parent by the parent's
        // STABLE cross-inbox key (`assignment_hash`, bs58) rather than the
        // parent's per-inbox enumerate index. The index is meaningless once
        // the reply lands in the recipient's inbox (different vec order), so
        // the old scheme collapsed nested depth to root on the other side.
        // Fall back to the numeric id only for rows that lack a stable hash
        // (KeptMessage reconstructions) — those threads stay same-inbox.
        in_reply_to: Some(m.stable_ref().unwrap_or_else(|| m.id.to_string())),
        quoted_excerpt: reply_excerpt(&m.content),
    }
}

/// #270: the threaded detail pane. Renders an entire `ThreadGroup` as either
/// the Nested indentation tree or the Compact accordion, chosen by the
/// Settings → Inbox `thread_view` preference. Opening a thread marks all of
/// its messages read (same persistence path as `OpenMessage`, applied to the
/// whole set). The bottom reply dock continues the conversation from the
/// newest message.
#[component]
fn ThreadDetail(group: crate::app::threads::ThreadGroup) -> Element {
    let mut menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let client = crate::api::WEB_API_SENDER.get().unwrap();
    let mut inbox = use_context::<Signal<InboxView>>();
    let inbox_data = use_context::<InboxesData>();
    let user = use_context::<Signal<User>>();
    // Re-render the badges when the address book changes (#134).
    let ab_gen_ctx = use_context::<AddressBookGen>();
    let _ab_gen = ab_gen_ctx.0.read();

    let thread_view = crate::local_state::global_settings().inbox.thread_view;

    // Mark every message in the conversation read — opening a thread reads it
    // (#270). Mirrors the single-message path in `OpenMessage`: flip the
    // in-memory flag AND persist a kept snapshot + delegate write per unread
    // member.
    let unread_ids: Vec<u64> = group
        .messages
        .iter()
        .filter(|m| !m.read)
        .map(|m| m.id)
        .collect();
    if !unread_ids.is_empty() {
        let result = inbox
            .write()
            .mark_as_read(client.clone(), &unread_ids, inbox_data)
            .unwrap();
        DELAYED_ACTIONS.with(|queue| {
            queue.borrow_mut().push(result);
        });
        let alias = user
            .read()
            .logged_id()
            .map(|id| id.alias.to_string())
            .unwrap_or_default();
        if !alias.is_empty() {
            for m in group.messages.iter().filter(|m| !m.read) {
                let kept = freenet_mail_wire_v1::local_state::KeptMessage {
                    from: m.from.to_string(),
                    title: m.title.to_string(),
                    content: m.content.to_string(),
                    kept_at: chrono::Utc::now().timestamp_millis(),
                    sent_at: Some(m.time.timestamp_millis()),
                    sender_vk: m.sender_vk.clone(),
                    signature_valid: m.signature_valid,
                };
                crate::local_state::local_mark_read(&alias, m.id, kept.clone());
                #[cfg(feature = "use-node")]
                crate::local_state::persist_read(&alias, m.id, kept, "mark thread message read");
            }
        }
    }

    // Header: normalized subject, facepile of distinct senders, meta line.
    let newest = group
        .messages
        .last()
        .cloned()
        .unwrap_or_else(|| group.messages[0].clone());
    let subject = newest.title.clone();
    let msg_count = group.count;
    let mut seen = std::collections::HashSet::new();
    let mut participants: Vec<String> = Vec::new();
    for m in &group.messages {
        let name = m.from.to_string();
        if seen.insert(name.clone()) {
            participants.push(name);
        }
    }
    let participant_count = participants.len();
    // Up to four avatars in the facepile; the rest fold into the count.
    let facepile: Vec<String> = participants
        .iter()
        .take(4)
        .map(|p| p.chars().next().unwrap_or('·').to_string())
        .collect();

    // Reply continues from the newest message in the conversation.
    let reply_prefill = thread_reply_prefill(&newest);

    rsx! {
        section { class: "detail-col",
            div {
                class: "ft-thread-container",
                "data-testid": testid::FM_THREAD_CONTAINER,
                "data-thread-view": match thread_view {
                    freenet_mail_wire_v1::local_state::ThreadView::Nested => "nested",
                    freenet_mail_wire_v1::local_state::ThreadView::Compact => "compact",
                },
                div { class: "ft-head",
                    h2 { class: "ft-subj", "{subject}" }
                    div { class: "ft-subj-meta",
                        span { class: "ft-facepile", "aria-hidden": "true",
                            {facepile.into_iter().map(|initial| rsx! {
                                span { class: "ft-face sm", "{initial}" }
                            })}
                        }
                        span { "{msg_count} messages" }
                        span { "·" }
                        span { "{participant_count} participants" }
                    }
                }
                div { class: "detail-scroll",
                    match thread_view {
                        freenet_mail_wire_v1::local_state::ThreadView::Nested => rsx! { ThreadNested { group: group.clone() } },
                        freenet_mail_wire_v1::local_state::ThreadView::Compact => rsx! { ThreadCompact { group: group.clone() } },
                    }
                }
                div { class: "toolbar",
                    button {
                        class: "fm-back-btn",
                        "data-testid": testid::FM_BACK,
                        "aria-label": "Back",
                        onclick: move |_| { menu_selection.write().at_inbox_list(); },
                        "\u{2039} Back"
                    }
                    div { class: "spacer" }
                    button {
                        class: "btn btn-primary",
                        "data-testid": testid::FM_REPLY,
                        onclick: move |_| {
                            menu_selection.write().open_draft(reply_prefill.clone());
                        },
                        "Reply"
                    }
                }
            }
        }
    }
}

/// #270 BLOCKER-1: per-message action cluster shared by the Nested and Compact
/// threaded views. Restores the affordances the old single-message
/// `OpenMessage` carried — Reply, Archive, Delete, and (only for a
/// verified-but-unknown sender) Add-to-address-book — onto every row of a
/// thread, routing through the same shared `archive_message` /
/// `delete_message` / `add_sender_to_address_book` helpers `OpenMessage` now
/// uses so behavior can't drift.
///
/// The buttons reuse the existing `FM_REPLY` / `FM_ARCHIVE` / `FM_DELETE` /
/// `FM_ADD_TO_AB` testids; they repeat once per row, so a Playwright spec
/// targets a specific message's actions by first scoping to the row via its
/// `data-msg-id` on the enclosing `FM_THREAD_ROW`, then the action testid
/// within (e.g. `row.getByTestId(testids.fmArchive)`).
///
/// `thread_total` is the conversation's current member count; after an
/// archive/delete the helper stays in the thread while `thread_total - 1 > 0`
/// and otherwise returns to the inbox list.
#[component]
fn ThreadRowActions(msg: Message, root_id: u64, thread_total: usize) -> Element {
    let menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let client = crate::api::WEB_API_SENDER.get().unwrap();
    let inbox = use_context::<Signal<InboxView>>();
    let inbox_data = use_context::<InboxesData>();
    let import_contact = use_context::<Signal<crate::app::login::ImportContact>>();
    let user = use_context::<Signal<User>>();
    let alias = user
        .read()
        .logged_id()
        .map(|id| id.alias.to_string())
        .unwrap_or_default();

    let id = msg.id;
    // #310: a folded own-Sent row (synthetic id ≥ SENT_FOLD_ID_BASE) isn't an
    // inbox message — Archive/Delete here would target a nonexistent inbox id.
    // Such rows offer Reply only; deletion of sent mail lives in the Sent
    // folder's detail toolbar.
    let is_folded_sent = id >= SENT_FOLD_ID_BASE;
    // #289: compute the reply prefill LAZILY in the onclick closure, not
    // eagerly here. `ThreadRowActions` takes `msg` as a prop and `Message`'s
    // PartialEq compares only `id`, so after an address-book change (e.g. the
    // user just added/relabelled this sender via "Add to address book") Dioxus
    // sees equal props and skips re-rendering this component — an eagerly-
    // computed prefill would keep its pre-import value (sender display name)
    // and the reply would address the unresolvable name again. Resolving at
    // click time reads the current address book. (Sibling reply docks in
    // ThreadDetail/OpenMessage subscribe to AddressBookGen and recompute; this
    // component does not, so it must defer.)
    let reply_msg = msg.clone();
    let show_add_to_ab = !is_folded_sent
        && matches!(
            msg.verification_state(),
            crate::inbox::VerificationState::VerifiedUnknown
        );
    let add_to_ab_vk = msg.sender_vk.clone();
    let add_to_ab_from = msg.from.to_string(); // #289: sender display name → modal nickname default
    // After removing this row the thread keeps `thread_total - 1` members.
    let remaining = thread_total.saturating_sub(1);
    let post = PostMessageAction::LeaveThread {
        root_id,
        removed_id: id,
        remaining,
    };

    let archive_client = client.clone();
    let archive_alias = alias.clone();
    let archive_msg = msg.clone();
    let delete_client = client.clone();
    let delete_alias = alias.clone();

    let mut menu_for_reply = menu_selection;

    // Returns just the buttons (a fragment); each view wraps them in its own
    // positioning container (`.ft-nest-actions` hover cluster in Nested, the
    // `.ft-cz-actions` footer row in Compact).
    rsx! {
        button {
            class: "ft-act",
            "data-testid": testid::FM_REPLY,
            title: "Reply",
            onclick: move |_| {
                menu_for_reply
                    .write()
                    .open_draft(thread_reply_prefill(&reply_msg));
            },
            "Reply"
        }
        if show_add_to_ab {
            button {
                class: "ft-act",
                "data-testid": testid::FM_ADD_TO_AB,
                title: "Add sender to address book",
                onclick: move |_| {
                    add_sender_to_address_book(import_contact, &add_to_ab_vk, &add_to_ab_from, v2_owner_of(id, &user.read()));
                },
                "Add to address book"
            }
        }
        if !is_folded_sent {
            button {
                class: "ft-act",
                "data-testid": testid::FM_ARCHIVE,
                title: "Archive",
                onclick: move |_| {
                    archive_message(
                        inbox,
                        menu_selection,
                        archive_client.clone(),
                        inbox_data,
                        &archive_alias,
                        &archive_msg,
                        post,
                    );
                },
                "Archive"
            }
            button {
                class: "ft-act",
                "data-testid": testid::FM_DELETE,
                title: "Delete",
                onclick: move |_| {
                    delete_message(
                        inbox,
                        menu_selection,
                        delete_client.clone(),
                        inbox_data,
                        &delete_alias,
                        id,
                        post,
                    );
                },
                "Delete"
            }
        }
    }
}

/// #270 Nested view: indentation tree. Depth comes from the `in_reply_to`
/// chain (`threads::depth_map`, capped at `MAX_THREAD_DEPTH`); connector
/// rails + per-depth margins are pure CSS (`.ft-nest-msg.depth-N`). Each
/// message carries a collapsible "in reply to" quote chip when it has a
/// `quoted_excerpt`. Default expansion: the leaf of each branch (a message
/// that is no one's parent) is expanded; interior nodes collapse. Any node
/// can be toggled.
#[component]
fn ThreadNested(group: crate::app::threads::ThreadGroup) -> Element {
    let depths = threads::depth_map(&group);
    // A message is a leaf if no other message replies to it. Leaves default
    // to expanded (#270).
    let has_child: std::collections::HashSet<String> = group
        .messages
        .iter()
        .filter_map(|m| m.in_reply_to.clone())
        .collect();
    let active_alias = use_context::<Signal<User>>()
        .read()
        .logged_id()
        .map(|id| id.alias.to_string())
        .unwrap_or_default();

    // Per-message body + quote expansion state, keyed by message id. Seeded so
    // leaves are expanded; interior nodes collapsed.
    let init_open: std::collections::HashMap<u64, bool> = group
        .messages
        .iter()
        .map(|m| (m.id, !has_child.contains(&m.id.to_string())))
        .collect();
    let open = use_signal(|| init_open);
    let quote_open = use_signal(std::collections::HashMap::<u64, bool>::new);

    let root_id = group.root_id;
    let thread_total = group.count;
    let messages = group.messages;
    rsx! {
        div { class: "ft-nest",
            {messages.into_iter().map(move |m| {
                let id = m.id;
                let depth = depths.get(&id).copied().unwrap_or(0);
                let is_me = m.from.as_ref() == active_alias && !active_alias.is_empty();
                let mut classes = format!("ft-nest-msg depth-{depth}");
                if is_me { classes.push_str(" is-me"); }
                let (pill_class, pill_label) = thread_pill(&m);
                let from = m.from.clone();
                let from_initial = from.chars().next().unwrap_or('·').to_string();
                let time_short = format_time_short(m.time);
                let quote = m.quoted_excerpt.clone();
                let content = m.content.clone();
                let body_open = open.read().get(&id).copied().unwrap_or(true);
                let q_open = quote_open.read().get(&id).copied().unwrap_or(false);
                let mut open_sig = open;
                let mut quote_sig = quote_open;
                let actions_msg = m.clone();
                rsx! {
                    div {
                        class: "{classes}",
                        "data-testid": testid::FM_THREAD_ROW,
                        "data-msg-id": "{id}",
                        div { class: "ft-nest-inner",
                            div { class: "ft-msg-head",
                                div { class: "ft-face sm", "aria-hidden": "true", "{from_initial}" }
                                div { class: "ft-msg-id",
                                    div { class: "ft-msg-namerow",
                                        span { class: "ft-msg-name", "{from}" }
                                        V2SenderNotes { id, stranger_note: true }
                                        span { class: "{pill_class}", "{pill_label}" }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "ft-msg-time",
                                    "data-testid": testid::FM_THREAD_EXPAND,
                                    "aria-expanded": if body_open { "true" } else { "false" },
                                    "aria-label": if body_open {
                                        format!("Collapse message from {from}, {time_short}")
                                    } else {
                                        format!("Expand message from {from}, {time_short}")
                                    },
                                    onclick: move |_| {
                                        let cur = open_sig.read().get(&id).copied().unwrap_or(true);
                                        open_sig.write().insert(id, !cur);
                                    },
                                    "{time_short}"
                                }
                            }
                            if let Some(q) = quote {
                                div { class: "ft-quote",
                                    button {
                                        class: "ft-quote-toggle",
                                        r#type: "button",
                                        "aria-expanded": if q_open { "true" } else { "false" },
                                        onclick: move |_| {
                                            let cur = quote_sig.read().get(&id).copied().unwrap_or(false);
                                            quote_sig.write().insert(id, !cur);
                                        },
                                        span {
                                            class: if q_open { "ft-caret open" } else { "ft-caret" },
                                            "aria-hidden": "true",
                                            "›"
                                        }
                                        if q_open { "hide quoted" } else { "in reply to" }
                                    }
                                    if q_open {
                                        div { class: "ft-quote-text", "“{q}”" }
                                    }
                                }
                            }
                            if body_open {
                                div { class: "ft-body-text", style: "margin-top:10px",
                                    {content.split("\n\n").map(|para| rsx! { p { "{para}" } })}
                                }
                            }
                            // #317: actions are LAST in source order. Desktop pins
                            // them absolute (order-independent); on touch they flow
                            // statically below the body, so DOM order == visual order
                            // and tab order reaches them after the message content.
                            div { class: "ft-nest-actions",
                                ThreadRowActions {
                                    msg: actions_msg,
                                    root_id,
                                    thread_total,
                                }
                            }
                        }
                    }
                }
            })}
        }
    }
}

/// #270 Compact view: power-user accordion. One tight row per message
/// (caret, avatar, name, snippet, key-pill, time). Default expansion: the
/// newest message only. Click a row to toggle; the expanded row reveals the
/// body and a `.ft-cz-tokenline` footer (sender + signature scheme).
#[component]
fn ThreadCompact(group: crate::app::threads::ThreadGroup) -> Element {
    let newest_id = group.messages.last().map(|m| m.id).unwrap_or(0);
    let init_open: std::collections::HashMap<u64, bool> = group
        .messages
        .iter()
        .map(|m| (m.id, m.id == newest_id))
        .collect();
    let open = use_signal(|| init_open);

    let root_id = group.root_id;
    let thread_total = group.count;
    let messages = group.messages;
    rsx! {
        div { class: "ft-compact",
            {messages.into_iter().map(move |m| {
                let id = m.id;
                let is_open = open.read().get(&id).copied().unwrap_or(false);
                let (pill_class, pill_label) = thread_pill(&m);
                let from = m.from.clone();
                let from_initial = from.chars().next().unwrap_or('·').to_string();
                let time_short = format_time_short(m.time);
                let snippet = reply_excerpt(&m.content).unwrap_or_default();
                let content = m.content.clone();
                let actions_msg = m.clone();
                // Sender fingerprint short-form for the token footer line.
                let footer_id = if m.sender_vk.is_empty() {
                    "unsigned".to_string()
                } else {
                    let words = address_book::fingerprint_words(&m.sender_vk, &m.sender_vk);
                    format!("{}-{}-{}", words[0], words[1], words[2])
                };
                let mut row_classes = String::from("ft-cz-row");
                if is_open { row_classes.push_str(" is-open"); }
                if !m.read { row_classes.push_str(" unread"); }
                let mut open_sig = open;
                rsx! {
                    div {
                        class: "ft-cz-msg",
                        "data-testid": testid::FM_THREAD_ROW,
                        "data-msg-id": "{id}",
                        button {
                            class: "{row_classes}",
                            r#type: "button",
                            "aria-expanded": if is_open { "true" } else { "false" },
                            "data-testid": testid::FM_THREAD_EXPAND,
                            onclick: move |_| {
                                let cur = open_sig.read().get(&id).copied().unwrap_or(false);
                                open_sig.write().insert(id, !cur);
                            },
                            span {
                                class: if is_open { "ft-caret open" } else { "ft-caret" },
                                "aria-hidden": "true",
                                "›"
                            }
                            if !m.read {
                                span { class: "sr-only", "Unread, " }
                            }
                            span { class: "ft-face sm", "aria-hidden": "true", "{from_initial}" }
                            span { class: "ft-cz-name", "{from}" }
                            V2SenderNotes { id }
                            if !is_open {
                                span { class: "ft-cz-snippet", "{snippet}" }
                            }
                            span { class: "ft-cz-meta",
                                span { class: "{pill_class}", "{pill_label}" }
                                span { "{time_short}" }
                            }
                        }
                        if is_open {
                            div { class: "ft-cz-open",
                                V2SenderNotes { id, stranger_note: true, warnings: false }
                                div { class: "ft-body-text",
                                    {content.split("\n\n").map(|para| rsx! { p { "{para}" } })}
                                }
                                div { class: "ft-cz-tokenline",
                                    span { "{footer_id}" }
                                    span { class: "ft-dot" }
                                    span { "ml-dsa-65" }
                                }
                                div { class: "ft-cz-actions",
                                    ThreadRowActions {
                                        msg: actions_msg,
                                        root_id,
                                        thread_total,
                                    }
                                }
                            }
                        }
                    }
                }
            })}
        }
    }
}

#[component]
fn OpenArchivedMessage(
    msg_id: u64,
    msg: freenet_mail_wire_v1::local_state::ArchivedMessage,
) -> Element {
    let mut menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let user = use_context::<Signal<User>>();

    let from = msg.from.clone();
    let from_initial = from.chars().next().unwrap_or('·').to_string();
    let title = msg.title.clone();
    let content = msg.content.clone();
    let reply_to = from.clone();
    let reply_subj = format!("Re: {title}");
    // #270: reply continues the thread. Carry the parent's thread_id
    // (minting a fresh one for legacy rows that predate threading), the
    // parent message id, and the parent's first body line as the excerpt.
    let reply_thread_id = Some(
        msg.thread_id
            .clone()
            .unwrap_or_else(crate::local_state::new_thread_id),
    );
    let reply_in_reply_to = Some(msg_id.to_string());
    let reply_excerpt = reply_excerpt(&content);
    let time_full = chrono::DateTime::from_timestamp_millis(msg.archived_at)
        .map(format_time_full)
        .unwrap_or_default();

    let alias = user
        .read()
        .logged_id()
        .map(|id| id.alias.to_string())
        .unwrap_or_default();
    let delete_alias = alias.clone();

    rsx! {
        section { class: "detail-col",
            div { class: "detail-head",
                h2 { class: "detail-subj", "{title}" }
                div { class: "detail-from",
                    div { class: "sender-orb", "aria-hidden": "true", "{from_initial}" }
                    div { class: "from-text",
                        span { class: "from-name", "from {from}" }
                        span { class: "from-addr", "archived" }
                    }
                    span {
                        class: "from-time",
                        "data-testid": testid::FM_DETAIL_TIME,
                        "{time_full}"
                    }
                }
            }
            div { class: "toolbar",
                button {
                    class: "fm-back-btn",
                    "data-testid": testid::FM_BACK,
                    "aria-label": "Back",
                    onclick: move |_| { menu_selection.write().at_inbox_list(); },
                    "\u{2039} Back"
                }
                button {
                    class: "btn btn-primary",
                    "data-testid": testid::FM_ARCHIVE_REPLY,
                    onclick: move |_| {
                        menu_selection.write().open_draft(menu::ComposePrefill {
                            to: reply_to.to_string(),
                            subject: reply_subj.clone(),
                            // #270: fresh body; the parent line rides along as
                            // the structured quoted_excerpt instead.
                            body: String::new(),
                            draft_id: None,
                            thread_id: reply_thread_id.clone(),
                            in_reply_to: reply_in_reply_to.clone(),
                            quoted_excerpt: reply_excerpt.clone(),
                        });
                    },
                    "Reply"
                }
                // Unarchive intentionally hidden: blocked on inbox contract
                // OwnerInsert (#60). Showing a no-op button is more confusing
                // than no affordance at all.
                button {
                    class: "btn btn-secondary",
                    "data-testid": testid::FM_ARCHIVE_DELETE,
                    onclick: move |_| {
                        // An archived v2 message whose drained copy is still
                        // stored (the archive could not remove it): that
                        // copy goes too.
                        if is_v2_row(msg_id) {
                            delete_v2_message(&delete_alias, msg_id);
                            menu_selection.write().at_inbox_list();
                            return;
                        }
                        if !delete_alias.is_empty() {
                            crate::local_state::local_delete_message(&delete_alias, msg_id);
                            #[cfg(feature = "use-node")]
                            {
                                let a = delete_alias.clone();
                                // spawn_forever: at_inbox_list() below
                                // navigates away and unmounts this view, which
                                // would cancel a bare spawn() before the
                                // DeleteMessage delegate write committed —
                                // message returns after reload (#286).
                                confirm_when_stored(
                                    "delete_message",
                                    crate::local_state::delete_message(a, msg_id),
                                    &CONFIRM_DELETE,
                                );
                            }
                        }
                        menu_selection.write().at_inbox_list();
                        // Nothing was written that a node must confirm.
                        if delete_alias.is_empty() || cfg!(not(feature = "use-node")) {
                            crate::toast::push_toast(
                                CONFIRM_DELETE.done,
                                crate::toast::ToastLevel::Success,
                            );
                        }
                    },
                    "Delete"
                }
                div { class: "spacer" }
            }
            div { class: "detail-scroll",
                div { class: "detail-body", "data-testid": testid::FM_ARCHIVE_BODY,
                    {
                        content.split("\n\n").map(|para| rsx! {
                            p { "{para}" }
                        })
                    }
                }
            }
        }
    }
}

#[component]
fn OpenSentMessage(
    sent_id: String,
    msg: freenet_mail_wire_v1::local_state::SentMessage,
) -> Element {
    let mut menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let user = use_context::<Signal<User>>();
    let delete_alias = user
        .read()
        .logged_id()
        .map(|id| id.alias.to_string())
        .unwrap_or_default();
    let to = msg.to.clone();
    let to_initial = to.chars().next().unwrap_or('·').to_string();
    let subject = msg.subject.clone();
    let body = msg.body.clone();
    let fingerprint = msg.recipient_fingerprint.clone();
    let fingerprint_full = if msg.recipient_fingerprint_full.is_empty() {
        msg.recipient_fingerprint.clone()
    } else {
        msg.recipient_fingerprint_full.clone()
    };
    let time_full = chrono::DateTime::from_timestamp_millis(msg.sent_at)
        .map(format_time_full)
        .unwrap_or_default();
    let delivery = match msg.delivery_state {
        freenet_mail_wire_v1::local_state::DeliveryState::Pending => "pending",
        freenet_mail_wire_v1::local_state::DeliveryState::Delivered => "delivered",
        freenet_mail_wire_v1::local_state::DeliveryState::Failed => "failed",
    };

    // #270: reply continues the conversation this sent message belonged to,
    // minting a thread id for legacy rows that predate threading. The sent
    // row has no numeric inbox id, so `in_reply_to` stays None (it isn't a
    // node in the recipient's inbox tree); the parent's first line rides as
    // the structured excerpt and the body starts fresh.
    let reply_thread_id = Some(
        msg.thread_id
            .clone()
            .unwrap_or_else(crate::local_state::new_thread_id),
    );
    let reply_excerpt = reply_excerpt(&body);
    // Reply and Resend: to whoever the message went to, found at the click. The
    // message can stay open behind Settings while the user renames contacts, and
    // is not drawn again then.
    let open_to_recipient = use_callback({
        let (to, recorded) = (to.clone(), msg.recipient_fingerprint_full.clone());
        move |prefill: menu::ComposePrefill| {
            menu_selection.write().open_draft(menu::ComposePrefill {
                to: address_book::sent_recipient(&to, &recorded),
                ..prefill
            });
        }
    });
    // Reply: same recipient, "Re: <subject>", thread continues.
    let reply_prefill = menu::ComposePrefill {
        to: String::new(),
        subject: format!("Re: {subject}"),
        body: String::new(),
        draft_id: None,
        thread_id: reply_thread_id,
        in_reply_to: None,
        quoted_excerpt: reply_excerpt,
    };
    // Forward: blank recipient, "Fwd: <subject>". A forward starts a NEW
    // conversation (#270) — no thread_id, no in_reply_to. The original body
    // is kept verbatim so the forwarder can frame it.
    let forward_prefill = menu::ComposePrefill {
        to: String::new(),
        subject: format!("Fwd: {subject}"),
        body: body.clone(),
        draft_id: None,
        thread_id: None,
        in_reply_to: None,
        quoted_excerpt: None,
    };
    // Resend: identical fields, fresh draft id (a new send → new Sent row).
    let resend_prefill = menu::ComposePrefill {
        to: String::new(),
        subject: subject.clone(),
        body: body.clone(),
        draft_id: None,
        thread_id: None,
        in_reply_to: None,
        quoted_excerpt: None,
    };

    rsx! {
        section { class: "detail-col",
            div { class: "detail-head",
                h2 { class: "detail-subj", "{subject}" }
                div { class: "detail-from",
                    div { class: "sender-orb", "aria-hidden": "true", "{to_initial}" }
                    div { class: "from-text",
                        span { class: "from-name", "to {to}" }
                        span {
                            class: "from-addr",
                            "data-testid": testid::FM_SENT_FINGERPRINT,
                            title: "{fingerprint_full}",
                            "fingerprint: {fingerprint}"
                        }
                    }
                    span {
                        class: "from-time",
                        "data-testid": testid::FM_DETAIL_TIME,
                        "{time_full}"
                    }
                    span {
                        class: "from-time",
                        "data-testid": testid::FM_SENT_DELIVERY,
                        "{delivery}"
                    }
                }
            }
            div { class: "toolbar",
                button {
                    class: "fm-back-btn",
                    "data-testid": testid::FM_BACK,
                    "aria-label": "Back",
                    onclick: move |_| { menu_selection.write().at_inbox_list(); },
                    "\u{2039} Back"
                }
                button {
                    class: "btn btn-primary",
                    "data-testid": testid::FM_SENT_REPLY,
                    onclick: move |_| {
                        open_to_recipient.call(reply_prefill.clone());
                    },
                    "Reply"
                }
                button {
                    class: "btn btn-secondary",
                    "data-testid": testid::FM_SENT_FORWARD,
                    onclick: move |_| {
                        menu_selection.write().open_draft(forward_prefill.clone());
                    },
                    "Forward"
                }
                button {
                    class: "btn btn-secondary",
                    "data-testid": testid::FM_SENT_RESEND,
                    onclick: move |_| {
                        open_to_recipient.call(resend_prefill.clone());
                    },
                    "Resend"
                }
                button {
                    class: "btn btn-secondary",
                    "data-testid": testid::FM_SENT_DELETE,
                    onclick: move |_| {
                        if !delete_alias.is_empty() {
                            crate::local_state::local_delete_sent(&delete_alias, &sent_id);
                            #[cfg(feature = "use-node")]
                            {
                                let a = delete_alias.clone();
                                let id = sent_id.clone();
                                // spawn_forever: at_inbox_list() below unmounts
                                // this view; a bare spawn() would cancel before
                                // the DeleteSent delegate write committed, so the
                                // row would return after reload (mirrors #286).
                                confirm_when_stored(
                                    "delete_sent",
                                    crate::local_state::delete_sent(a, id),
                                    &CONFIRM_DELETE,
                                );
                            }
                        }
                        menu_selection.write().at_inbox_list();
                        // Nothing was written that a node must confirm.
                        if delete_alias.is_empty() || cfg!(not(feature = "use-node")) {
                            crate::toast::push_toast(
                                CONFIRM_DELETE.done,
                                crate::toast::ToastLevel::Success,
                            );
                        }
                    },
                    "Delete"
                }
                div { class: "spacer" }
            }
            div { class: "detail-scroll",
                div { class: "detail-body", "data-testid": testid::FM_SENT_BODY,
                    {
                        body.split("\n\n").map(|para| rsx! {
                            p { "{para}" }
                        })
                    }
                }
            }
        }
    }
}

/// Where to navigate after a per-message archive / delete (#270 BLOCKER-1).
///
/// `OpenMessage` (single-message detail) always returns to the inbox list.
/// The threaded views stay inside the open thread as long as it still has
/// members AND the removed message wasn't the thread root — `DetailPanel`
/// resolves the open thread by `root_id`, and removing the root message
/// shifts the surviving group's `root_id` to the next-oldest member, so a
/// re-open of the stale `root_id` would resolve to nothing. In that case we
/// fall back to the inbox list rather than stranding the user on an empty
/// detail pane.
#[derive(Clone, Copy)]
enum PostMessageAction {
    /// Single-message detail: always go back to the inbox list.
    ToInboxList,
    /// Thread row. `root_id` is the thread's current root, `removed_id` the
    /// message being archived/deleted, `remaining` the member count after
    /// removal. Stay in the thread only when members remain AND the root
    /// survives; otherwise return to the inbox list.
    LeaveThread {
        root_id: u64,
        removed_id: u64,
        remaining: usize,
    },
}

impl PostMessageAction {
    /// Apply the navigation to `menu_selection` after the inbox mutation.
    fn apply(self, menu_selection: &mut Signal<menu::MenuSelection>) {
        match self {
            PostMessageAction::ToInboxList => {
                menu_selection.write().at_inbox_list();
            }
            PostMessageAction::LeaveThread {
                root_id,
                removed_id,
                remaining,
            } => {
                if remaining == 0 || removed_id == root_id {
                    menu_selection.write().at_inbox_list();
                } else {
                    // Re-open the (now smaller) thread so the detail pane
                    // re-resolves the group and re-renders without the removed
                    // row. `open_thread` is idempotent on the same root_id.
                    menu_selection.write().open_thread(root_id);
                }
            }
        }
    }
}

/// Shared Archive logic (#270 BLOCKER-1): stash a local copy of the message in
/// mail-local-state (preserving threading metadata so a later Reply continues
/// the conversation), then remove it from the inbox contract. Used by both the
/// single-message `OpenMessage` toolbar and the per-message action clusters in
/// the threaded views, so the behavior can't drift between them.
#[allow(clippy::too_many_arguments)]
fn archive_message(
    mut inbox: Signal<InboxView>,
    mut menu_selection: Signal<menu::MenuSelection>,
    client: WebApiRequestClient,
    inbox_data: InboxesData,
    alias: &str,
    msg: &Message,
    post: PostMessageAction,
) {
    let id = msg.id;
    let archived = freenet_mail_wire_v1::local_state::ArchivedMessage {
        from: msg.from.to_string(),
        title: msg.title.to_string(),
        content: msg.content.to_string(),
        archived_at: chrono::Utc::now().timestamp_millis(),
        thread_id: msg.thread_id.clone(),
        in_reply_to: msg.in_reply_to.clone(),
        quoted_excerpt: msg.quoted_excerpt.clone(),
    };
    // A drained v2 message: its copy is the delegate's, never a v1 inbox's.
    if is_v2_row(id) && !alias.is_empty() {
        // Archive's Reply puts `from` in the To field: the shown name alone
        // (a label, an address prefix) may resolve to nobody.
        let archived = freenet_mail_wire_v1::local_state::ArchivedMessage {
            from: v2_reply_address(msg),
            ..archived
        };
        crate::local_state::local_archive_message(alias, id, archived.clone());
        let (a, undo) = (alias.to_string(), alias.to_string());
        crate::pending_saves::spawn_save(async move {
            let store = crate::local_state::archive_message(a, id, archived);
            let (level, text) = match crate::v2::owner::archive_row(id, store).await {
                Ok(()) => (crate::toast::ToastLevel::Success, CONFIRM_ARCHIVE.done),
                Err((stored, e)) => {
                    crate::log::error(format!("archiving a v2 message: {e}"), None);
                    if stored {
                        (
                            crate::toast::ToastLevel::Warning,
                            "Archived, but the copy in your inbox could not be removed; it shows \
                             there too until you delete it.",
                        )
                    } else {
                        crate::local_state::local_unarchive_message(&undo, id);
                        (crate::toast::ToastLevel::Error, CONFIRM_ARCHIVE.failed)
                    }
                }
            };
            crate::toast::push_toast_detached(text, level);
        });
        post.apply(&mut menu_selection);
        return;
    }
    if !alias.is_empty() {
        crate::local_state::local_archive_message(alias, id, archived.clone());
        #[cfg(feature = "use-node")]
        {
            let a = alias.to_string();
            let ar = archived.clone();
            let undo_alias = alias.to_string();
            // Bound to the inbox shown now: the user may switch identity
            // while the archive write is being confirmed.
            let removal = inbox.read().defer_removal(&[id], inbox_data);
            // The inbox removal is signed and sent only once the archived
            // copy is stored: removing first would lose the message whenever
            // the archive write fails or is never answered.
            confirm_then_remove(
                "archive message",
                crate::local_state::archive_message(a, id, ar),
                &CONFIRM_ARCHIVE,
                move || {
                    let result = removal.run(client);
                    async move {
                        match result {
                            Ok(fut) => fut.await,
                            Err(e) => crate::log::error(
                                format!("removing archived message {id} from the inbox: {e}"),
                                None,
                            ),
                        }
                    }
                },
                move || crate::local_state::local_unarchive_message(&undo_alias, id),
            );
            post.apply(&mut menu_selection);
            return;
        }
    }
    let result = inbox
        .write()
        .remove_messages(client, &[id], inbox_data)
        .unwrap();
    DELAYED_ACTIONS.with(|queue| {
        queue.borrow_mut().push(result);
    });
    post.apply(&mut menu_selection);
    // Nothing was written that a node must confirm.
    crate::toast::push_toast(CONFIRM_ARCHIVE.done, crate::toast::ToastLevel::Success);
}

/// Shared Delete logic (#270 BLOCKER-1): drop any local kept/archived copies
/// AND remove the message from the inbox contract — distinct from Archive
/// because it leaves no trace. Shared between `OpenMessage` and the threaded
/// per-message action clusters.
/// What a v2 message's sender is kept as in its archived copy: the name it
/// showed with the full address (`name@address`), or the bare address when
/// the name is not a label, so a reply from Archive reaches the sender
/// whether or not they are a contact.
fn v2_reply_address(msg: &Message) -> String {
    let from = freenet_mail_protocol::address::address_of(&msg.sender_vk);
    let label = crate::address::normalize_label(&msg.from, false)
        .ok()
        .map(|l| l.0);
    crate::address::full_address(label.as_deref(), &from.0)
}

/// Delete v2 message `id` of `alias`: hidden at once, then every copy is
/// removed (`v2::owner::delete_row`), in a task that outlives the view.
fn delete_v2_message(alias: &str, id: u64) {
    if !alias.is_empty() {
        crate::local_state::local_delete_message(alias, id);
    }
    let alias = alias.to_string();
    crate::pending_saves::spawn_save(async move {
        let (level, text) = match crate::v2::owner::delete_row(alias, id).await {
            Ok(()) => (crate::toast::ToastLevel::Success, CONFIRM_DELETE.done),
            Err(e) => {
                crate::log::error(format!("deleting a v2 message: {e}"), None);
                (crate::toast::ToastLevel::Error, CONFIRM_DELETE.failed)
            }
        };
        crate::toast::push_toast_detached(text, level);
    });
}

fn delete_message(
    mut inbox: Signal<InboxView>,
    mut menu_selection: Signal<menu::MenuSelection>,
    client: WebApiRequestClient,
    inbox_data: InboxesData,
    alias: &str,
    id: u64,
    post: PostMessageAction,
) {
    // A drained v2 message: every copy goes, the delegate's drained one
    // included, and nothing in a v1 inbox.
    if is_v2_row(id) {
        delete_v2_message(alias, id);
        post.apply(&mut menu_selection);
        return;
    }
    if !alias.is_empty() {
        crate::local_state::local_delete_message(alias, id);
        #[cfg(feature = "use-node")]
        {
            let a = alias.to_string();
            // spawn_forever: the caller runs post.apply() right after this,
            // which navigates away and unmounts the message view. A bare
            // spawn() would cancel the DeleteMessage delegate write on
            // unmount, so the deletion never committed to the node and the
            // message returned after reload (#286).
            confirm_when_stored(
                "delete_message",
                crate::local_state::delete_message(a, id),
                &CONFIRM_DELETE,
            );
        }
    }
    let result = inbox
        .write()
        .remove_messages(client, &[id], inbox_data)
        .unwrap();
    DELAYED_ACTIONS.with(|queue| {
        queue.borrow_mut().push(result);
    });
    post.apply(&mut menu_selection);
    // Nothing was written that a node must confirm.
    if alias.is_empty() || cfg!(not(feature = "use-node")) {
        crate::toast::push_toast(CONFIRM_DELETE.done, crate::toast::ToastLevel::Success);
    }
}

/// What the user is told about a local-state write, by outcome.
#[cfg_attr(not(feature = "use-node"), allow(dead_code))]
struct Confirmation {
    /// While the node has not answered.
    pending: &'static str,
    /// The node stored it.
    done: &'static str,
    /// The write failed, or a local-state request was answered with an error
    /// while waiting (not necessarily this one's, so this does not claim the
    /// write was lost).
    failed: &'static str,
    /// No answer in time, or one that could not be attributed.
    unconfirmed: &'static str,
}

const CONFIRM_DELETE: Confirmation = Confirmation {
    pending: "Deleting…",
    done: "Deleted",
    failed: "Couldn't confirm the delete was saved; it may reappear after a reload",
    unconfirmed: "Couldn't confirm the delete was saved; it may reappear after a reload",
};

const CONFIRM_ARCHIVE: Confirmation = Confirmation {
    pending: "Archiving…",
    done: "Archived",
    failed: "Couldn't archive the message; it stays in your inbox",
    unconfirmed: "Couldn't confirm the archive was saved; the message stays in your inbox",
};

/// Run `write`, then `then()` only if the write is stored. Returns the
/// outcome. Shared by archive (the inbox removal must wait for the archived
/// copy) and its tests.
pub(crate) async fn store_then<W, F, R>(write: W, then: F) -> crate::local_state::Stored
where
    W: std::future::Future<Output = Result<(), crate::DynError>>,
    F: FnOnce() -> R,
    R: std::future::Future<Output = ()>,
{
    let result = write.await;
    if let Err(e) = &result {
        crate::log::error(format!("local-state write failed: {e}"), None);
    }
    let outcome = crate::local_state::Stored::of(&result);
    if outcome == crate::local_state::Stored::Yes {
        then().await;
    }
    outcome
}

/// [`confirm_when_stored`], but `then()` runs only once the write is stored,
/// and `undo()` runs when it is not (the optimistic change is reverted).
#[cfg(feature = "use-node")]
fn confirm_then_remove<R: std::future::Future<Output = ()> + 'static>(
    what: &'static str,
    write: impl std::future::Future<Output = Result<(), crate::DynError>> + 'static,
    say: &'static Confirmation,
    then: impl FnOnce() -> R + 'static,
    undo: impl FnOnce() + 'static,
) {
    use crate::local_state::Stored;
    use crate::toast::{ToastLevel, dismiss_toast_in, push_sticky_toast_to, push_toast_to};
    let toasts = use_context::<crate::toast::ToastQueue>();
    let pending = push_sticky_toast_to(toasts, say.pending, ToastLevel::Info);
    crate::pending_saves::spawn_save(async move {
        let outcome = store_then(write, then).await;
        dismiss_toast_in(toasts, pending);
        match outcome {
            Stored::Yes => push_toast_to(toasts, say.done, ToastLevel::Success),
            Stored::Failed => {
                crate::log::error(format!("{what}: not stored"), None);
                undo();
                push_toast_to(toasts, say.failed, ToastLevel::Error)
            }
            Stored::Unknown => {
                undo();
                push_toast_to(toasts, say.unconfirmed, ToastLevel::Warning)
            }
        };
    });
}

/// Run a local-state `write` and confirm it only once it is stored. `pending`
/// shows from now until the mail delegate has acknowledged the write, then
/// `done`. The UI applies the change at once, but until the delegate
/// acknowledges it a reload loses it (#286), so `done` must not appear before
/// then. A write the delegate refuses shows `failed`; one it never answers,
/// `unconfirmed`. Runs as one task so the outcome cannot overtake the write.
///
/// `spawn_forever`: the caller navigates away and unmounts the view right
/// after this, which would cancel a bare `spawn()` before the write is sent.
/// The toast queue is captured here, in the caller's scope: the detached
/// task runs outside the component tree, where `use_context` cannot find it.
#[cfg(feature = "use-node")]
fn confirm_when_stored(
    what: &'static str,
    write: impl std::future::Future<Output = Result<(), crate::DynError>> + 'static,
    say: &'static Confirmation,
) {
    use crate::local_state::Stored;
    use crate::toast::{ToastLevel, dismiss_toast_in, push_sticky_toast_to, push_toast_to};
    let toasts = use_context::<crate::toast::ToastQueue>();
    let pending = push_sticky_toast_to(toasts, say.pending, ToastLevel::Info);
    crate::pending_saves::spawn_save(async move {
        // The delegate acknowledges each write itself, and a call it never
        // answers ends as `Unknown` (never assumed either way). The write is
        // never raced against a timer: dropping it midway would leave a
        // multi-step write half done.
        let result = write.await;
        if let Err(e) = &result {
            crate::log::error(format!("{what} failed: {e}"), None);
        }
        let outcome = Stored::of(&result);
        dismiss_toast_in(toasts, pending);
        match outcome {
            Stored::Yes => push_toast_to(toasts, say.done, ToastLevel::Success),
            Stored::Failed => push_toast_to(toasts, say.failed, ToastLevel::Error),
            Stored::Unknown => push_toast_to(toasts, say.unconfirmed, ToastLevel::Warning),
        };
    });
}

/// Shared Add-to-address-book logic (#270 BLOCKER-1): derive the sender's bs58
/// inbox address from their `sender_vk` and open the import modal pre-seeded
/// with it (#272). Shared between `OpenMessage` and the threaded per-message
/// clusters. Only meaningful when the sender is verified-but-unknown — callers
/// gate on `VerificationState::VerifiedUnknown` before exposing the affordance.
fn add_sender_to_address_book(
    mut import_contact: Signal<crate::app::login::ImportContact>,
    sender_vk: &[u8],
    sender_from: &str,
    v2_owner: Option<freenet_mail_protocol::Addr>,
) {
    // A v2 sender is added by their address, so the label they gave is kept
    // (`V2Notes`) and a reply by name goes with its pass.
    if let Some(identity) = v2_owner {
        let (vk, name) = (sender_vk.to_vec(), sender_from.to_string());
        let _task = dioxus_core::spawn_forever(async move {
            match crate::v2::contacts::add_sender(identity, &vk, &name).await {
                Ok(added) => {
                    crate::toast::push_toast_detached(
                        if added.own {
                            "That is one of your own identities: nothing to add.".to_string()
                        } else {
                            format!("Added {} to your contacts.", added.name)
                        },
                        crate::toast::ToastLevel::Success,
                    );
                }
                Err(e) => {
                    crate::toast::push_toast_detached(
                        format!("Could not add the sender: {e}"),
                        crate::toast::ToastLevel::Error,
                    );
                }
            }
        });
        return;
    }
    // #289: thread the sender's display name (`Message.from`) into the modal
    // so the nickname defaults to it — matching what a reply prefills
    // (`to: Message.from`), so resolution hits the contact's `local_alias`
    // exactly. The advertised name is persisted as `suggested_alias` only if
    // the user relabels (the save filter drops it when it equals local_alias).
    // Blank/whitespace-only display names contribute no suggestion.
    let alias = {
        let trimmed = sender_from.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    };
    match crate::inbox::inbox_address_bs58_from_vk_bytes(sender_vk) {
        Ok(addr) => {
            *import_contact.write() = crate::app::login::ImportContact::opened_with(addr, alias);
        }
        Err(e) => {
            crate::toast::push_toast(
                format!("Could not derive sender address: {e}"),
                crate::toast::ToastLevel::Error,
            );
        }
    }
}

#[component]
fn OpenMessage(msg: Message) -> Element {
    let mut menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let client = crate::api::WEB_API_SENDER.get().unwrap();
    let mut inbox = use_context::<Signal<InboxView>>();
    let inbox_data = use_context::<InboxesData>();
    let user = use_context::<Signal<User>>();
    let import_contact = use_context::<Signal<crate::app::login::ImportContact>>();
    let email_id = [msg.id];

    let result = inbox
        .write()
        .mark_as_read(client.clone(), &email_id, inbox_data)
        .unwrap();
    DELAYED_ACTIONS.with(|queue| {
        queue.borrow_mut().push(result);
    });

    // Persist read flag + a local snapshot of the message in the
    // mail-local-state delegate (issue #47/47a). Read mail stays in the
    // inbox contract — `mark_as_read` only flips the in-memory flag — so
    // this is the durable record of "user has read this". The local
    // snapshot also lets the UI keep showing the message if the contract
    // ever does evict it (e.g. via an explicit Archive/Delete).
    {
        let alias = user
            .read()
            .logged_id()
            .map(|id| id.alias.to_string())
            .unwrap_or_default();
        if !alias.is_empty() {
            let kept = freenet_mail_wire_v1::local_state::KeptMessage {
                from: msg.from.to_string(),
                title: msg.title.to_string(),
                content: msg.content.to_string(),
                kept_at: chrono::Utc::now().timestamp_millis(),
                sent_at: Some(msg.time.timestamp_millis()),
                sender_vk: msg.sender_vk.clone(),
                signature_valid: msg.signature_valid,
            };
            crate::local_state::local_mark_read(&alias, msg.id, kept.clone());
            #[cfg(feature = "use-node")]
            crate::local_state::persist_read(&alias, msg.id, kept, "mark message read");
        }
    }

    let from = msg.from.clone();
    let from_initial = from.chars().next().unwrap_or('·').to_string();
    let title = msg.title.clone();
    let content = msg.content.clone();
    let id = msg.id;
    let reply_to = from.clone();
    let reply_subj = format!("Re: {}", title);
    // #270: reply continues this message's thread (minting a fresh thread id
    // for legacy messages without one), links to this message via
    // `in_reply_to`, and carries the parent's first line as the structured
    // quoted_excerpt. The body starts fresh — the old "> "-prefix quote hack
    // is gone.
    let reply_thread_id = Some(
        msg.thread_id
            .clone()
            .unwrap_or_else(crate::local_state::new_thread_id),
    );
    // #270 follow-up: link by the parent's STABLE cross-inbox key
    // (`assignment_hash`, bs58), not the per-inbox enumerate index, so
    // nested depth survives delivery into the recipient's inbox. Fall back
    // to the numeric id for hash-less rows (KeptMessage reconstructions).
    let reply_in_reply_to = Some(msg.stable_ref().unwrap_or_else(|| id.to_string()));
    let reply_excerpt = reply_excerpt(&content);
    let time_full = format_time_full(msg.time);
    // Subscribe to address-book mutations so the verification badge
    // updates immediately when the user imports the sender's contact
    // without requiring a full page reload (#134).
    let ab_gen_ctx = use_context::<AddressBookGen>();
    let _ab_gen = ab_gen_ctx.0.read();
    // Sender trust state (#51) — three-valued: verified-known (sig OK +
    // contact verified), verified-unknown (sig OK, sender VK not in AB),
    // unverified (no sig / forged sig). Fingerprint short-form is shown
    // when the VK is present (i.e. the message was signed).
    let verification = msg.verification_state();
    let (verif_class, verif_label) = match verification {
        crate::inbox::VerificationState::VerifiedKnown => ("verif-badge verif-known", "verified"),
        crate::inbox::VerificationState::VerifiedUnknown => {
            ("verif-badge verif-unknown", "signed · unknown sender")
        }
        crate::inbox::VerificationState::Unverified => ("verif-badge verif-none", "unverified"),
    };
    let (sender_fp_short, sender_fp_full) = if msg.sender_vk.is_empty() {
        (String::new(), String::new())
    } else {
        // Address-book fingerprint mixes both VK and EK; for messages
        // we only have the sender's VK, so use it twice (the message's
        // unique key here is the VK alone).
        let words = address_book::fingerprint_words(&msg.sender_vk, &msg.sender_vk);
        (
            format!("{}-{}-{}", words[0], words[1], words[2]),
            words.join("-"),
        )
    };
    let show_add_to_ab = matches!(
        verification,
        crate::inbox::VerificationState::VerifiedUnknown
    );
    let add_to_ab_vk = msg.sender_vk.clone();
    let add_to_ab_from = msg.from.to_string(); // #289: sender display name → modal nickname default

    let active_alias = user
        .read()
        .logged_id()
        .map(|id| id.alias.to_string())
        .unwrap_or_default();
    // #270 BLOCKER-1: the single-message detail's Archive / Delete reuse the
    // shared `archive_message` / `delete_message` helpers (same code the
    // threaded per-message rows call). A clone of the message carries the
    // threading metadata into the helper so a reply launched from Archive
    // continues the conversation.
    let archive_client = client.clone();
    let archive_msg = msg.clone();
    let archive_alias = active_alias.clone();
    let delete_client = client.clone();
    let delete_alias = active_alias.clone();

    rsx! {
        section { class: "detail-col",
            div { class: "detail-head",
                h2 { class: "detail-subj", "{title}" }
                div { class: "detail-from",
                    div { class: "sender-orb", "aria-hidden": "true", "{from_initial}" }
                    div { class: "from-text",
                        span { class: "from-name", "{from}" }
                        V2SenderNotes { id, stranger_note: true }
                        if !sender_fp_short.is_empty() {
                            span {
                                class: "from-addr",
                                "data-testid": testid::FM_DETAIL_FINGERPRINT,
                                title: "{sender_fp_full}",
                                "{sender_fp_short}"
                            }
                        } else {
                            span { class: "from-addr", "" }
                        }
                    }
                    span {
                        class: "{verif_class}",
                        "data-testid": testid::FM_DETAIL_VERIF,
                        "{verif_label}"
                    }
                    span {
                        class: "from-time",
                        "data-testid": testid::FM_DETAIL_TIME,
                        "{time_full}"
                    }
                }
            }
            div { class: "toolbar",
                button {
                    class: "fm-back-btn",
                    "data-testid": testid::FM_BACK,
                    "aria-label": "Back",
                    onclick: move |_| { menu_selection.write().at_inbox_list(); },
                    "\u{2039} Back"
                }
                if show_add_to_ab {
                    button {
                        class: "btn btn-secondary",
                        "data-testid": testid::FM_ADD_TO_AB,
                        onclick: move |_| {
                            add_sender_to_address_book(import_contact, &add_to_ab_vk, &add_to_ab_from, v2_owner_of(id, &user.read()));
                        },
                        "Add to address book"
                    }
                }
                button {
                    class: "btn btn-primary",
                    "data-testid": testid::FM_REPLY,
                    onclick: move |_| {
                        menu_selection.write().open_draft(menu::ComposePrefill {
                            to: reply_to.to_string(),
                            subject: reply_subj.clone(),
                            body: String::new(),
                            draft_id: None,
                            thread_id: reply_thread_id.clone(),
                            in_reply_to: reply_in_reply_to.clone(),
                            quoted_excerpt: reply_excerpt.clone(),
                        });
                    },
                    "Reply"
                }
                button {
                    class: "btn btn-secondary",
                    "data-testid": testid::FM_ARCHIVE,
                    onclick: move |_| {
                        archive_message(
                            inbox,
                            menu_selection,
                            archive_client.clone(),
                            inbox_data,
                            &archive_alias,
                            &archive_msg,
                            PostMessageAction::ToInboxList,
                        );
                    },
                    "Archive"
                }
                button {
                    class: "btn btn-secondary",
                    "data-testid": testid::FM_DELETE,
                    onclick: move |_| {
                        delete_message(
                            inbox,
                            menu_selection,
                            delete_client.clone(),
                            inbox_data,
                            &delete_alias,
                            id,
                            PostMessageAction::ToInboxList,
                        );
                    },
                    "Delete"
                }
                div { class: "spacer" }
            }
            div { class: "detail-scroll",
                div { class: "detail-body", id: "email-content-{id}",
                    {
                        content.split("\n\n").map(|para| rsx! {
                            p { "{para}" }
                        })
                    }
                }
            }
        }
    }
}

use crate::toast::ToastView;

/// Shown when the draft being edited was sent or discarded in another tab.
/// It is not sent from here: that could send it twice.
const DRAFT_GONE_ELSEWHERE: &str = "This draft was sent or discarded in another tab, so it isn't saved or sent from here. Start a new message if you still want to send it.";

/// The compose sheet's autosave state, from the latest autosave token, the
/// last one the delegate stored and the last one that failed: `saved`,
/// `failed` (shown with a retry, never left as `pending`), or `pending`
/// while a save is still on its way. Exposed as `data-autosave`.
/// IdentitySettings.auto_sign + signature: append a separator + the
/// signature block when enabled and the user hasn't already pasted the
/// signature into the body. Idempotent against re-send/forward.
fn with_signature(alias: &str, mut content: String) -> String {
    let id_settings = crate::local_state::identity_settings_for(alias);
    if id_settings.auto_sign && !id_settings.signature.trim().is_empty() {
        let sig = id_settings.signature.trim_end();
        if !content.contains(sig) {
            if !content.ends_with('\n') {
                content.push('\n');
            }
            content.push_str("\n-- \n");
            content.push_str(sig);
        }
    }
    content
}

fn autosave_state(token: u64, saved: u64, failed: u64) -> &'static str {
    if token == 0 {
        "pending"
    } else if saved == token {
        "saved"
    } else if failed == token {
        "failed"
    } else {
        "pending"
    }
}

#[allow(non_snake_case)]
fn ComposeSheet() -> Element {
    let mut menu_selection = use_context::<Signal<menu::MenuSelection>>();
    let client = crate::api::WEB_API_SENDER.get().unwrap();
    let mut inbox = use_context::<Signal<InboxView>>();
    let user = use_context::<Signal<User>>();
    let user_alias = user.read().logged_id().unwrap().alias.to_string();
    let sender_addr = user.read().logged_id().unwrap().addr;
    // "Sending as <fingerprint>" surface (#51) — shows the user which
    // ML-DSA key the outgoing message will be signed under.
    let (sender_fp_short, sender_fp_full) = {
        let user_ref = user.read();
        match user_ref.logged_id() {
            Some(id) => {
                let words =
                    address_book::fingerprint_words(&id.ml_dsa_vk_bytes(), &id.ml_kem_ek_bytes());
                (
                    format!("{}-{}-{}", words[0], words[1], words[2]),
                    words.join("-"),
                )
            }
            None => (String::new(), String::new()),
        }
    };

    let prefill = menu_selection.write().take_compose_prefill();
    let initial_to = prefill.as_ref().map(|p| p.to.clone()).unwrap_or_default();
    let initial_subj = prefill
        .as_ref()
        .map(|p| p.subject.clone())
        .unwrap_or_default();
    let initial_body = prefill.as_ref().map(|p| p.body.clone()).unwrap_or_default();
    // Reuse the draft id when re-opening an existing draft so SaveDraft
    // overwrites the same row instead of creating a duplicate.
    let initial_draft_id = prefill
        .as_ref()
        .and_then(|p| p.draft_id.clone())
        .unwrap_or_else(crate::local_state::new_draft_id);
    // #270: threading linkage carried from the reply/forward prefill into
    // the compose form's signals so it survives onto the wire `send_message`
    // + the local Sent snapshot. None for a brand-new compose.
    let initial_thread_id = prefill.as_ref().and_then(|p| p.thread_id.clone());
    let initial_in_reply_to = prefill.as_ref().and_then(|p| p.in_reply_to.clone());
    let initial_quoted_excerpt = prefill.as_ref().and_then(|p| p.quoted_excerpt.clone());

    let mut to = use_signal(|| initial_to.clone());
    // The address of the recipient chosen in the To field. A reopened draft
    // brings the one it recorded; otherwise the prefilled name is resolved
    // now, which is when it is chosen. Every later edit of the field
    // re-resolves it, and sending goes to this address only
    // (`address_book::resolve_for_send`).
    let reopened_draft = prefill.as_ref().and_then(|p| p.draft_id.clone());
    let alias_for_choice = user_alias.clone();
    // A reopened draft that recorded nothing and whose name has become
    // ambiguous starts with no recipient (`ambiguous_draft`): sending asks
    // the user to choose, and typing or picking a recipient chooses.
    let initial_to_for_choice = initial_to.clone();
    let (initial_address, initially_ambiguous) = use_hook(move || {
        let recorded = reopened_draft
            .as_ref()
            .and_then(|id| crate::local_state::draft_recipient(&alias_for_choice, id));
        address_book::initial_choice(recorded, reopened_draft.is_some(), &initial_to_for_choice)
    });
    let mut chosen_address = use_signal(move || initial_address);
    let mut ambiguous_draft = use_signal(move || initially_ambiguous);
    let mut title = use_signal(|| initial_subj.clone());
    let mut content = use_signal(|| initial_body.clone());
    let draft_id = use_signal(|| initial_draft_id.clone());
    // A key chosen for another message is not this one's.
    use_hook(|| *crate::v2::send::GHOST_CHOICE.write() = None);
    let thread_id = use_signal(|| initial_thread_id.clone());
    let in_reply_to = use_signal(|| initial_in_reply_to.clone());
    let quoted_excerpt = use_signal(|| initial_quoted_excerpt.clone());
    // Autocomplete state: index of the highlighted suggestion (-1 = none).
    let mut ac_highlighted: Signal<i32> = use_signal(|| -1i32);
    // Whether the autocomplete dropdown is open. Closed by default; opened
    // only by oninput or onfocus so the dropdown doesn't appear on mount.
    let mut ac_open: Signal<bool> = use_signal(|| false);
    // Blur-guard: set to true on pointerdown over a suggestion item so that
    // the onblur handler (which fires before click/mouseup on touch) does not
    // prematurely close the dropdown before the selection is committed.
    let mut ac_ignore_blur: Signal<bool> = use_signal(|| false);
    // Monotonic token bumped by every keystroke. The debounced delegate save
    // captures the token at scheduling time and only fires the wire call if
    // it still matches when the timer elapses — older keystrokes are silently
    // dropped. Send / Discard bump the token to cancel a pending save.
    let mut autosave_token = use_signal(|| 0u64);
    // The latest edit's token, outside the signal system: a pending save
    // re-issued when this sheet unmounts reads it after the signals are gone.
    #[cfg(feature = "use-node")]
    let latest_edit = use_hook(|| std::rc::Rc::new(std::cell::Cell::new(0u64)));
    #[cfg(feature = "use-node")]
    let latest_edit_for_delete = latest_edit.clone();
    // Set when an autosave finds this draft removed in another tab
    // (discarded or sent there): autosave stops, so the draft is not brought
    // back, and the sheet says so.
    let draft_gone = use_signal(|| false);
    // The last autosave token whose write the delegate acknowledged. Equal
    // to `autosave_token` when what is on screen is stored; exposed on the
    // sheet as `data-autosave` so a test can wait for it instead of sleeping.
    let saved_token = use_signal(|| 0u64);
    // The last autosave token whose write failed (unanswered, or refused):
    // the sheet then says the draft is not saved and offers a retry, rather
    // than staying "pending" with nothing on screen.
    let failed_token = use_signal(|| 0u64);
    /// Idle window before a draft is flushed to the delegate. Picked to feel
    /// instant for normal typing while still coalescing fast bursts.
    const AUTOSAVE_DEBOUNCE_MS: u32 = 500;

    // Persist the draft on every keystroke. The optimistic local snapshot is
    // updated immediately so the Drafts folder reflects the typing without
    // delay; the delegate roundtrip is debounced to avoid hammering the
    // WebSocket bridge with one SaveDraft per character.
    let alias_for_save = user_alias.clone();
    let autosave = use_callback(move |()| {
        let to_v = to.read().clone();
        let subj_v = title.read().clone();
        let body_v = content.read().clone();
        if (to_v.is_empty() && subj_v.is_empty() && body_v.is_empty()) || *draft_gone.read() {
            return;
        }
        let id = draft_id.read().clone();
        let updated_at = chrono::Utc::now().timestamp_millis();
        // #270: persist the conversation linkage so a reply that's autosaved
        // and reopened keeps the SAME thread_id rather than minting a fresh
        // one. None for a brand-new compose.
        let draft = freenet_mail_wire_v1::local_state::Draft {
            to: to_v,
            subject: subj_v,
            body: body_v,
            updated_at,
            thread_id: thread_id.read().clone(),
            in_reply_to: in_reply_to.read().clone(),
            quoted_excerpt: quoted_excerpt.read().clone(),
        };
        crate::local_state::local_save_draft(&alias_for_save, &id, draft.clone());
        let to_address = chosen_address.read().clone();
        crate::local_state::set_draft_recipient(&alias_for_save, &id, to_address.clone());

        // Bump the token, then schedule a delayed delegate save that
        // double-checks the token before firing. If another keystroke landed
        // first the saved-token won't match and this send is a no-op.
        let my_token = *autosave_token.read() + 1;
        autosave_token.set(my_token);
        #[cfg(feature = "use-node")]
        {
            let alias = alias_for_save.clone();
            let token_signal = autosave_token;
            latest_edit.set(my_token);
            let latest = latest_edit.clone();
            // Counted from the keystroke until this edit is stored, failed,
            // or superseded, so the page knows it is not stored yet
            // (`pending_saves`). The flush guard below owns it.
            let in_flight = crate::pending_saves::begin();
            // Closing the sheet (✕, the veil, navigating away) within the
            // debounce, or while the save is under way, drops the task below:
            // the last edit would then live only in this page and be gone on
            // reload. If it is still the latest edit, save it in a task that
            // outlives the sheet. Built here, not inside the task, so it
            // fires even if the sheet closes before the task first runs;
            // everything it needs is moved in, since the sheet's signals are
            // gone by then.
            let flush = {
                let (alias, id, draft, to_address) =
                    (alias.clone(), id.clone(), draft.clone(), to_address.clone());
                OnCancel::new(move || {
                    // Released when this closure ends, after the flush's own
                    // count is taken: the count never touches zero between.
                    let _edit = in_flight;
                    if latest.get() == my_token {
                        let in_flight = crate::pending_saves::begin();
                        let _task = dioxus_core::spawn_forever(async move {
                            let _in_flight = in_flight;
                            if let Err(e) =
                                crate::local_state::save_draft(alias, id, draft, to_address).await
                            {
                                crate::log::local_state_failure("save draft on close", e);
                            }
                        });
                    }
                })
            };
            spawn(async move {
                gloo_timers::future::TimeoutFuture::new(AUTOSAVE_DEBOUNCE_MS).await;
                if *token_signal.read() != my_token {
                    // A later edit superseded this one; its task saves.
                    flush.disarm();
                    return;
                }
                match crate::local_state::save_draft(alias.clone(), id.clone(), draft, to_address)
                    .await
                {
                    Ok(crate::local_state::DraftSave::GoneElsewhere) => {
                        // Discarded or sent in another tab: stop autosaving
                        // and drop the local copy, so it neither comes back
                        // here nor gets sent twice.
                        let mut gone = draft_gone;
                        gone.set(true);
                        crate::local_state::local_delete_draft(&alias, &id);
                    }
                    Ok(crate::local_state::DraftSave::Stored) => {
                        let mut saved = saved_token;
                        saved.set(my_token);
                    }
                    Ok(crate::local_state::DraftSave::Discarded) => {}
                    Err(e) => {
                        let mut failed = failed_token;
                        failed.set(my_token);
                        crate::log::local_state_failure("save draft", e);
                    }
                }
                flush.disarm();
            });
        }
    });

    // Subscribe to address-book mutations so the recipient badge re-renders
    // when a contact is imported after the alias was already typed (#143).
    let ab_gen_ctx = use_context::<AddressBookGen>();
    let recipient_lookup = use_memo(move || {
        let _ab = ab_gen_ctx.0.read();
        let val = to.read();
        address_book::lookup(&val).or_else(|| address_book::lookup_by_bs58(&val))
    });

    // Autocomplete suggestions: case-insensitive substring over all contacts.
    // Empty when input is blank or exactly matches a known alias / bs58 address.
    let ac_suggestions = use_memo(move || {
        let needle = to.read().clone();
        if needle.is_empty()
            || address_book::lookup(&needle).is_some()
            || address_book::lookup_by_bs58(&needle).is_some()
        {
            return vec![];
        }
        address_book::filter_contacts(&needle, 8)
    });

    let alias = user_alias.clone();
    let alias_for_delete = user_alias.clone();
    // Delete the draft both locally (immediate UI update) and via the
    // delegate. Used on Send (success) and Discard.
    let delete_draft_now = use_callback(move |()| {
        let id = draft_id.read().clone();
        // Invalidate any in-flight debounced SaveDraft so it can't race the
        // DeleteDraft that follows.
        let bumped = *autosave_token.read() + 1;
        autosave_token.set(bumped);
        // The close-flush checks this one: Send or Discard must not fire a
        // save of the draft they just removed.
        #[cfg(feature = "use-node")]
        latest_edit_for_delete.set(bumped);
        crate::local_state::local_delete_draft(&alias_for_delete, &id);
        #[cfg(feature = "use-node")]
        {
            let alias = alias_for_delete.clone();
            // spawn_forever: delete_draft_now fires on Send, which navigates
            // away and unmounts this component. A bare spawn() would cancel
            // the DeleteDraft delegate write on unmount, leaving the draft
            // persisted on the node — it then reappears (and the sent message
            // re-derives as a Draft) after reload (#286).
            crate::pending_saves::spawn_save(async move {
                if let Err(e) = crate::local_state::delete_draft(alias, id).await {
                    crate::log::local_state_failure("delete draft", e);
                }
            });
        }
    });
    let mut confirm_sender = use_signal(|| false);
    let sender = user.read().logged_id().cloned();
    let send_now = use_callback(move |()| {
        // A migrated identity is confirmed by its owner before it first sends.
        // `let ... else` must leave the closure, so nothing below can run
        // for an identity that has not been asked.
        let migration_view::Gate::Go =
            migration_view::gate(user.read().logged_id().map(|i| i.confirmed))
        else {
            confirm_sender.set(true);
            return;
        };
        let to_val = to.read().clone();
        if crate::v2::contacts::is_invite(&to_val) {
            crate::toast::push_toast(
                "This is an invite. Add it as a contact (Settings, Address & new contacts), \
                 then write to them by name.",
                crate::toast::ToastLevel::Error,
            );
            return;
        }
        let route = match crate::v2::contacts::route(
            &to_val,
            chosen_address.read().as_deref(),
            *ambiguous_draft.read(),
        ) {
            Ok(route) => route,
            Err(message) => {
                crate::log::error(
                    format!("couldn't resolve the recipient `{to_val}`: {message}"),
                    Some(TryNodeAction::GetAlias),
                );
                crate::toast::push_toast(message, crate::toast::ToastLevel::Error);
                return;
            }
        };
        // Mail goes to the recipient's v2 inbox: the delegate seals it, and
        // the outcome is reported when the inbox is read back.
        if let crate::v2::contacts::Route::V2(to_addr) = route {
            // The recipient recorded when it was chosen, and "Require known
            // key to send".
            if let Err(message) = crate::v2::send::check_recipient(
                &to_val,
                chosen_address.read().as_deref(),
                *ambiguous_draft.read(),
                crate::local_state::identity_settings_for(&alias)
                    .privacy
                    .verify_on_send,
                &to_addr,
            ) {
                crate::log::error(
                    format!("couldn't send to `{to_val}`: {message}"),
                    Some(TryNodeAction::GetAlias),
                );
                crate::toast::push_toast(message, crate::toast::ToastLevel::Error);
                return;
            }
            let label = crate::address::normalize_label(&alias, false)
                .ok()
                .map(|l| l.0);
            let body = crate::v2::MailBody {
                v: 1,
                label,
                title: title.read().clone(),
                content: with_signature(&alias, content.read().clone()),
                time_ms: chrono::Utc::now().timestamp_millis(),
                thread_id: Some(
                    thread_id
                        .read()
                        .clone()
                        .unwrap_or_else(crate::local_state::new_thread_id),
                ),
                in_reply_to: in_reply_to.read().clone(),
                quoted_excerpt: quoted_excerpt.read().clone(),
            };
            let (to_name, _) = crate::v2::contacts::recipient_name(&to_val, &to_addr);
            crate::v2::send::send_and_record(
                sender_addr,
                alias.clone(),
                to_addr,
                to_name,
                to_val,
                body,
                crate::v2::send::ghost_for(crate::v2::send::GHOST_CHOICE.read().clone(), &to_addr),
            );
            delete_draft_now(());
            menu_selection.write().at_new_msg();
            crate::toast::push_toast("Sending\u{2026}", crate::toast::ToastLevel::Info);
            return;
        }
        // From here on, the v0.2.x way: only in the real-node tests' builds
        // (`v2::V1_SEND`).
        // Mail goes to the address recorded when the recipient was chosen
        // (an alias, a clash label or a pasted bs58 inbox address), and is
        // refused if the field now names a different key.
        let recipient = match address_book::resolve_for_send(
            &to_val,
            chosen_address.read().as_deref(),
            *ambiguous_draft.read(),
        ) {
            Ok(r) => r,
            Err(message) => {
                crate::log::error(
                    format!("couldn't resolve the recipient `{to_val}`: {message}"),
                    Some(TryNodeAction::GetAlias),
                );
                crate::toast::push_toast(message, crate::toast::ToastLevel::Error);
                return;
            }
        };
        // IdentityPrivacyPrefs.verify_on_send: refuse to send if the
        // address-book contact has not been confirmed by the user. Own-
        // identity sends bypass (no verification required to message self).
        let id_privacy = crate::local_state::identity_settings_for(&alias).privacy;
        if id_privacy.verify_on_send && !recipient.verified && !recipient.is_own {
            crate::log::error(
                format!("verify_on_send is on; recipient `{to_val}` is not a verified contact"),
                Some(TryNodeAction::GetAlias),
            );
            crate::toast::push_toast(
                format!(
                    "Recipient `{to_val}` is not verified. Verify the fingerprint in Contacts before sending."
                ),
                crate::toast::ToastLevel::Warning,
            );
            return;
        }
        let recipient_ek = match address_book::ek_from_bytes(&recipient.ml_kem_ek_bytes) {
            Ok(ek) => ek,
            Err(e) => {
                crate::log::error(
                    format!("bad EK for `{to_val}`: {e}"),
                    Some(TryNodeAction::GetAlias),
                );
                return;
            }
        };
        let recipient_vk = match address_book::vk_from_bytes(&recipient.ml_dsa_vk_bytes) {
            Ok(vk) => vk,
            Err(e) => {
                crate::log::error(
                    format!("bad VK for `{to_val}`: {e}"),
                    Some(TryNodeAction::GetAlias),
                );
                return;
            }
        };
        let title_val = title.read().clone();
        let content_val = with_signature(&alias, content.read().clone());

        // Derive the recipient's inbox key BEFORE moving `recipient_vk` into
        // `send_message` so we can pair the eventual UpdateResponse back to
        // the Sent row's `SentId`. #251 improvement 4: derive against the
        // recipient's advertised WASM hash when known so the ack pairing
        // matches the actual contract id the runtime will route to.
        #[cfg(feature = "use-node")]
        let inbox_key_for_ack = crate::inbox::inbox_key_for_with_hash(
            &recipient_vk,
            recipient
                .inbox_wasm_hash
                .as_deref()
                .unwrap_or(crate::inbox::INBOX_CODE_HASH),
        );

        // #221: prefer the live `InboxSettings` cached from the contact's
        // inbox state over the values frozen in the contact card. Cards
        // age out the moment the recipient retunes their tier; the
        // contract enforces against `InboxSettings.minimum_tier` so
        // minting at the card's tier silently fails. The cache is
        // populated by the rehydrate-prime path's Get-with-subscribe
        // (api.rs) — fall back to the card on miss (first send after
        // import, before the GetResponse lands).
        #[cfg(feature = "use-node")]
        let (recipient_required_tier, recipient_max_age_secs) = match inbox_key_for_ack
            .as_ref()
            .ok()
            .and_then(crate::contact_tier_cache::lookup)
        {
            Some(p) => {
                if p.minimum_tier != recipient.required_tier
                    || p.max_age_secs != recipient.max_age_secs
                {
                    crate::log::info(format!(
                        "send: contact-tier-cache hit for `{to_val}` tier={:?} max_age_secs={} (overrides stale card tier={:?} max_age_secs={}) (#221)",
                        p.minimum_tier,
                        p.max_age_secs,
                        recipient.required_tier,
                        recipient.max_age_secs
                    ));
                }
                (p.minimum_tier, p.max_age_secs)
            }
            None => (recipient.required_tier, recipient.max_age_secs),
        };
        #[cfg(not(feature = "use-node"))]
        let (recipient_required_tier, recipient_max_age_secs) =
            (recipient.required_tier, recipient.max_age_secs);

        // Allocate the SentId up-front so the sync enqueue and the async
        // failure-flip both name the same row.
        let sent_id = crate::local_state::new_sent_id();
        let sender_alias = alias.clone();

        // #270: resolve the outgoing message's threading linkage. A reply
        // carries the parent's thread_id (already minted at reply time); a
        // brand-new compose mints a fresh thread_id so the conversation is
        // groupable from the first message. `in_reply_to` / `quoted_excerpt`
        // are non-None only for replies.
        let send_thread_id = Some(
            thread_id
                .read()
                .clone()
                .unwrap_or_else(crate::local_state::new_thread_id),
        );
        let send_in_reply_to = in_reply_to.read().clone();
        let send_quoted_excerpt = quoted_excerpt.read().clone();

        // Build ack_meta only when we have an inbox_key in hand (use-node
        // path). The future will use it to flip Pending → Failed if
        // start_sending errors out post-enqueue.
        #[cfg(feature = "use-node")]
        let ack_meta = inbox_key_for_ack
            .as_ref()
            .ok()
            .map(|k| (sender_alias.clone(), sent_id.clone(), *k));
        #[cfg(not(feature = "use-node"))]
        let ack_meta: Option<(String, String, ContractKey)> = None;

        let send_succeeded = match inbox.write().send_message(
            client.clone(),
            &alias,
            sender_addr,
            recipient_ek,
            recipient_vk,
            recipient_required_tier,
            recipient_max_age_secs,
            recipient.inbox_wasm_hash.clone(),
            &title_val,
            &content_val,
            send_thread_id.clone(),
            send_in_reply_to.clone(),
            send_quoted_excerpt.clone(),
            ack_meta,
        ) {
            Ok(futs) => {
                // spawn_forever, not spawn: send future outlives this
                // component (we navigate away below). spawn() ties the
                // task to the current scope and cancels on unmount,
                // which silently killed every send before the AFT
                // request hit the wire.
                futs.into_iter().for_each(|f| {
                    // Counted from now, not from the task's first poll, so a
                    // reload in between is not an uncounted loss. This covers
                    // the send until its token is requested; the pending-ack
                    // entry queued below (`enqueue_pending_sent_ack`) counts
                    // it from the Send click until its inbox update is
                    // answered, failed or swept.
                    let in_flight = crate::pending_saves::begin();
                    let _task = dioxus_core::spawn_forever(async move {
                        let _in_flight = in_flight;
                        f.await;
                    });
                });
                true
            }
            Err(e) => {
                let msg = e.to_string();
                crate::log::error(msg.clone(), Some(TryNodeAction::SendMessage));
                let user_msg = if msg.contains(crate::aft::NO_TOKEN_RECORD_MSG_PREFIX) {
                    crate::aft::format_no_record_toast()
                } else {
                    format!("Can't send: {msg}. Check Settings → AFT or try again.")
                };
                crate::toast::push_toast(user_msg, crate::toast::ToastLevel::Error);
                false
            }
        };
        // Stash a Sent copy locally. Under `use-node` the real ack is
        // driven by the recipient's inbox UpdateResponse (api.rs flips
        // Pending → Delivered) or by an AFT/UPDATE error (Pending →
        // Failed). Under `example-data,no-sync` the mock delivery is
        // synchronous and unconditional — there is no future ack signal,
        // so we set Delivered up-front. See issue #58.
        if send_succeeded {
            #[cfg(feature = "use-node")]
            let initial_state = freenet_mail_wire_v1::local_state::DeliveryState::Pending;
            #[cfg(not(feature = "use-node"))]
            let initial_state = freenet_mail_wire_v1::local_state::DeliveryState::Delivered;

            let sent_at_ms = chrono::Utc::now().timestamp_millis();
            let sent = freenet_mail_wire_v1::local_state::SentMessage {
                to: to_val.clone(),
                recipient_fingerprint: recipient.fingerprint_short(),
                recipient_fingerprint_full: recipient.fingerprint_full(),
                subject: title_val.clone(),
                body: content_val.clone(),
                sent_at: sent_at_ms,
                delivery_state: initial_state,
                // #270: mirror the threading linkage onto the local Sent row
                // so the Sent folder + reply-from-Sent stay in the thread.
                thread_id: send_thread_id.clone(),
                in_reply_to: send_in_reply_to.clone(),
                quoted_excerpt: send_quoted_excerpt.clone(),
            };
            crate::local_state::local_save_sent(&sender_alias, &sent_id, sent.clone());

            // Enqueue against the recipient's inbox key so the
            // UpdateResponse handler can flip the right Sent row.
            #[cfg(feature = "use-node")]
            let unanswerable = match inbox_key_for_ack {
                Ok(inbox_key) => {
                    crate::inbox::enqueue_pending_sent_ack(
                        inbox_key,
                        sender_alias.clone(),
                        sent_id.clone(),
                        sent_at_ms,
                    );
                    false
                }
                Err(e) => {
                    // Nothing will ever answer this send, so the row must not
                    // stay Pending: fail it now, and store it Failed below.
                    crate::log::error(
                        format!("inbox_key_for failed; marking the sent row failed: {e}"),
                        None,
                    );
                    let _ = crate::local_state::local_set_sent_delivery_state(
                        &sender_alias,
                        &sent_id,
                        freenet_mail_wire_v1::local_state::DeliveryState::Failed,
                    );
                    true
                }
            };

            #[cfg(feature = "use-node")]
            {
                let mut sent = sent;
                if unanswerable {
                    sent.delivery_state = freenet_mail_wire_v1::local_state::DeliveryState::Failed;
                }
                let alias_async = sender_alias.clone();
                let id_async = sent_id.clone();
                // spawn_forever, not spawn: the send handler navigates away
                // (at_new_msg() below) and unmounts this compose component.
                // spawn() ties the task to this scope and cancels it on
                // unmount, so the SaveSent delegate write never reached the
                // wire — the message persisted only in the in-session
                // snapshot and re-derived as a Draft after reload (#286).
                let in_flight = crate::pending_saves::begin();
                let _task = dioxus_core::spawn_forever(async move {
                    let _in_flight = in_flight;
                    if let Err(e) = crate::local_state::save_sent(alias_async, id_async, sent).await
                    {
                        crate::log::local_state_failure("save sent message", e);
                    }
                });
            }
        }
        // On success only: drop the draft, navigate away, surface success
        // toast. On failure the Err arm above already pushed an error toast
        // and the draft must stay so the user can retry. The branching
        // lives in `compose_post_send` so the gating is unit-testable
        // (#230).
        let post = compose_post_send(send_succeeded);
        if post.clear_draft {
            delete_draft_now(());
        }
        if post.navigate_away {
            menu_selection.write().at_new_msg();
        }
        if post.push_success_toast {
            crate::toast::push_toast("Sent", crate::toast::ToastLevel::Success);
        }
    });

    // Before sending, make sure the draft was not sent or discarded in
    // another tab meanwhile: this page may hold it untouched, with no
    // autosave to notice, and sending it would send it twice.
    //
    // Two tabs pressing Send on the same draft within the same couple of
    // delegate round trips can both pass this check; that window is left
    // open. Closing it would mean claiming the draft before sending (a
    // compare-and-swap delete), and then un-claiming it if the send fails.
    let alias_for_check = user_alias.clone();
    // Set while a send is being checked or sent, so a second click in the
    // meantime does not send the message again (`claim_send`).
    let mut sending = use_signal(|| false);
    let send_msg = move |_| {
        if *draft_gone.read() {
            crate::toast::push_toast(DRAFT_GONE_ELSEWHERE, crate::toast::ToastLevel::Warning);
            return;
        }
        if !claim_send(&mut sending.write()) {
            return;
        }
        #[cfg(feature = "use-node")]
        {
            let alias = alias_for_check.clone();
            let id = draft_id.read().clone();
            spawn(async move {
                // Closing the sheet while this check runs drops the task:
                // the message is then not sent, and the user is told so
                // rather than left to assume it went.
                let cancelled = OnCancel::new(|| {
                    crate::toast::push_toast_detached(
                        SEND_CANCELLED_BY_CLOSE,
                        crate::toast::ToastLevel::Warning,
                    );
                });
                let checked =
                    crate::local_state::check_draft_before_send(alias.clone(), id.clone()).await;
                cancelled.disarm();
                // `send_now` is synchronous, so the sheet is still mounted
                // when the send is released below, whatever it did.
                match checked {
                    Ok(crate::local_state::DraftCheck::Current) => send_now(()),
                    Ok(crate::local_state::DraftCheck::GoneElsewhere) => {
                        let mut gone = draft_gone;
                        gone.set(true);
                        crate::local_state::local_delete_draft(&alias, &id);
                        crate::toast::push_toast(
                            DRAFT_GONE_ELSEWHERE,
                            crate::toast::ToastLevel::Warning,
                        );
                    }
                    Err(e) => {
                        crate::log::local_state_failure("check the draft before sending", e);
                        crate::toast::push_toast(
                            "Couldn't confirm this draft wasn't already sent from another tab. Try again.",
                            crate::toast::ToastLevel::Error,
                        );
                    }
                }
                release_send(&mut sending.write());
            });
        }
        #[cfg(not(feature = "use-node"))]
        {
            let _ = &alias_for_check;
            send_now(());
            release_send(&mut sending.write());
        }
    };

    let on_close_compose = use_callback(move |_| {
        menu_selection.write().close_new_msg();
    });
    crate::modal_a11y::use_dialog_a11y("fm-compose-dialog", on_close_compose, None, None);

    rsx! {
        div { class: "veil",
            onclick: move |_| { menu_selection.write().close_new_msg(); },
            div {
                id: "fm-compose-dialog",
                class: "sheet",
                role: "dialog",
                "aria-modal": "true",
                "aria-labelledby": "fm-compose-dialog-title",
                tabindex: "-1",
                "data-testid": testid::FM_COMPOSE_SHEET,
                "data-autosave": autosave_state(*autosave_token.read(), *saved_token.read(), *failed_token.read()),
                onclick: move |ev| { ev.stop_propagation(); },
                div { class: "sheet-head",
                    span { id: "fm-compose-dialog-title", class: "sheet-title", "New message" }
                    button {
                        r#type: "button",
                        class: "sheet-x",
                        title: "Close",
                        "aria-label": "Close",
                        onclick: move |_| { menu_selection.write().close_new_msg(); },
                        span { "aria-hidden": "true", "✕" }
                    }
                }
                div { class: "sheet-field",
                    span { class: "field-lbl", "From" }
                    span { class: "field-input", style: "color:var(--ink2);", "{user_alias}" }
                    if !sender_fp_short.is_empty() {
                        span {
                            class: "from-addr",
                            style: "margin-left:8px;",
                            "data-testid": testid::FM_COMPOSE_SENDING_AS,
                            title: "{sender_fp_full}",
                            "Sending as: {sender_fp_short}"
                        }
                    }
                }
                div { class: "sheet-field compose-autocomplete-wrap",
                    span { class: "field-lbl", "To" }
                    {
                        let dropdown_open = *ac_open.read();
                        let suggestions_len = ac_suggestions.read().len();
                        let has_suggestions = dropdown_open && suggestions_len > 0;
                        let highlighted_idx = *ac_highlighted.read();
                        let active_descendant = if has_suggestions
                            && highlighted_idx >= 0
                            && (highlighted_idx as usize) < suggestions_len
                        {
                            Some(format!("ac-item-{highlighted_idx}"))
                        } else {
                            None
                        };
                        rsx! {
                            input {
                                class: "field-input",
                                r#type: "text",
                                placeholder: "alias or address",
                                "aria-label": "To",
                                value: "{to}",
                                role: "combobox",
                                aria_autocomplete: "list",
                                aria_expanded: "{has_suggestions}",
                                "aria-controls": if has_suggestions { Some("fm-compose-autocomplete-list") } else { None },
                                "aria-activedescendant": active_descendant,
                                oninput: move |ev| {
                                    to.set(ev.value());
                                    chosen_address.set(address_book::address_choice(&to.read()));
                                    ambiguous_draft.set(false);
                                    ac_highlighted.set(-1);
                                    ac_open.set(true);
                                    autosave(());
                                },
                                onkeydown: move |ev| {
                                    let suggestions = ac_suggestions.read();
                                    let len = suggestions.len() as i32;
                                    // Consume Escape only when the dropdown is visible;
                                    // otherwise let the event bubble to parent handlers.
                                    if ev.key() == Key::Escape && *ac_open.read() && len > 0 {
                                        ev.prevent_default();
                                        ev.stop_propagation();
                                        ac_open.set(false);
                                        ac_highlighted.set(-1);
                                        return;
                                    }
                                    if len == 0 || !*ac_open.read() {
                                        return;
                                    }
                                    match ev.key() {
                                        Key::ArrowDown => {
                                            ev.prevent_default();
                                            let next = (*ac_highlighted.read() + 1).min(len - 1);
                                            ac_highlighted.set(next);
                                        }
                                        Key::ArrowUp => {
                                            ev.prevent_default();
                                            let prev = (*ac_highlighted.read() - 1).max(-1);
                                            ac_highlighted.set(prev);
                                        }
                                        Key::Enter => {
                                            let idx = *ac_highlighted.read();
                                            if idx >= 0 && idx < len {
                                                ev.prevent_default();
                                                let alias = suggestions[idx as usize].local_alias.to_string();
                                                chosen_address.set(address_book::address_choice(&alias));
                                                ambiguous_draft.set(false);
                                                to.set(alias);
                                                ac_highlighted.set(-1);
                                                ac_open.set(false);
                                                autosave(());
                                            }
                                        }
                                        _ => {}
                                    }
                                },
                                // Dismiss on blur — but skip if a suggestion item just received
                                // a pointerdown (ac_ignore_blur guard prevents premature close
                                // on long-press and touch devices where blur fires before click).
                                onblur: move |_| {
                                    if *ac_ignore_blur.read() {
                                        // The blur was caused by a pointer interaction with a
                                        // suggestion item; the onpointerdown handler on the item
                                        // will commit the selection and clear the guard.
                                        return;
                                    }
                                    ac_open.set(false);
                                    ac_highlighted.set(-1);
                                },
                                onfocus: move |_| { ac_open.set(true); },
                            }
                        }
                    }
                    // Dropdown — rendered inside the same relative wrapper.
                    {
                        let suggestions = ac_suggestions.read().clone();
                        let highlighted = *ac_highlighted.read();
                        let open = *ac_open.read();
                        let n = suggestions.len();
                        if open && !suggestions.is_empty() {
                            rsx! {
                                div {
                                    id: "fm-compose-autocomplete-list",
                                    class: "compose-autocomplete",
                                    role: "listbox",
                                    "aria-label": "Suggested recipients",
                                    "data-testid": testid::FM_COMPOSE_AUTOCOMPLETE,
                                    for (idx, contact) in suggestions.iter().enumerate() {
                                        {
                                            let alias = contact.local_alias.to_string();
                                            let alias_fill = alias.clone();
                                            let fp_short = contact.fingerprint_short();
                                            let (trust_class, trust_label) = if contact.verified {
                                                ("known", "✓")
                                            } else {
                                                ("unknown", "⚠")
                                            };
                                            let item_class = if highlighted == idx as i32 {
                                                "compose-ac-item highlighted"
                                            } else {
                                                "compose-ac-item"
                                            };
                                            let item_id = format!("ac-item-{idx}");
                                            let _ = n; // silence unused-variable lint
                                            rsx! {
                                                div {
                                                    key: "{alias}",
                                                    id: "{item_id}",
                                                    class: "{item_class}",
                                                    role: "option",
                                                    aria_selected: "{highlighted == idx as i32}",
                                                    "data-testid": testid::FM_COMPOSE_AUTOCOMPLETE_ITEM,
                                                    // pointerdown fires before blur on both mouse and
                                                    // touch, allowing us to set the guard before the
                                                    // input's onblur clears the dropdown.
                                                    onpointerdown: move |ev| {
                                                        ev.prevent_default();
                                                        ac_ignore_blur.set(true);
                                                        chosen_address.set(address_book::address_choice(&alias_fill));
                                                        ambiguous_draft.set(false);
                                                        to.set(alias_fill.clone());
                                                        ac_highlighted.set(-1);
                                                        ac_open.set(false);
                                                        ac_ignore_blur.set(false);
                                                        autosave(());
                                                    },
                                                    span { class: "compose-ac-alias", "{alias}" }
                                                    span { class: "compose-ac-trust {trust_class}", "{trust_label}" }
                                                    span { class: "compose-ac-fp", "{fp_short}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            rsx! {}
                        }
                    }
                }
                {
                    let to_val = to.read().clone();
                    let lookup = recipient_lookup.read().clone();
                    let v2 = crate::v2::contacts::recipient_addr(&to_val).is_some()
                        || crate::v2::contacts::is_invite(&to_val);
                    let note = v2.then(|| {
                        rsx! { v2_view::RecipientNote {
                            to: to_val.clone(),
                            from: sender_addr,
                            draft_id: draft_id.read().clone(),
                            // Offline builds keep drafts only in the page,
                            // which saves them at once.
                            draft_saved: if cfg!(feature = "use-node") {
                                autosave_state(*autosave_token.read(), *saved_token.read(), *failed_token.read()) == "saved"
                            } else {
                                *autosave_token.read() > 0
                            },
                            save_draft: autosave,
                        } }
                    });
                    // Whether the user verified them, for anyone in the
                    // address book.
                    let who = if let Some(r) = lookup {
                        let (badge_class, badge_label): (&str, &str) =
                            if r.is_own {
                                ("badge badge-trust", "you")
                            } else if r.verified {
                                ("badge badge-trust", "verified")
                            } else {
                                ("badge badge-warn", "unverified")
                            };
                        let fp_short = r.fingerprint_short();
                        let fp_full = r.fingerprint_full();
                        rsx! {
                            div { class: "sheet-recipient-badge", "data-testid": "compose-recipient-badge",
                                span {
                                    class: "{badge_class}",
                                    "data-testid": "compose-recipient-badge-label",
                                    "{badge_label}"
                                }
                                span {
                                    class: "badge-fp",
                                    "data-testid": "compose-recipient-fingerprint",
                                    title: "{fp_full}",
                                    "fingerprint: {fp_short}"
                                }
                            }
                        }
                    } else if !v2 && !to_val.trim().is_empty() {
                        rsx! {
                            div {
                                class: "sheet-recipient-hint",
                                "data-testid": testid::FM_COMPOSE_RECIPIENT_HINT,
                                role: "status",
                                "aria-live": "polite",
                                if crate::v2::contacts::is_old_address(&to_val) {
                                    {crate::v2::contacts::OLD_ADDRESS}
                                } else {
                                    "Not in address book — import their contact card first."
                                }
                            }
                        }
                    } else {
                        rsx! {}
                    };
                    rsx! {
                        {note}
                        {who}
                    }
                }
                if *draft_gone.read() {
                    div {
                        class: "sheet-recipient-hint",
                        "data-testid": "compose-draft-gone",
                        role: "status",
                        "aria-live": "polite",
                        "{DRAFT_GONE_ELSEWHERE}"
                    }
                } else if autosave_state(*autosave_token.read(), *saved_token.read(), *failed_token.read()) == "failed" {
                    div {
                        class: "sheet-recipient-hint",
                        "data-testid": "compose-draft-not-saved",
                        role: "alert",
                        "This draft isn't saved. "
                        button {
                            class: "btn btn-secondary",
                            "data-testid": "compose-draft-retry",
                            onclick: move |_| autosave(()),
                            "Retry"
                        }
                    }
                }
                div { class: "sheet-field",
                    span { class: "field-lbl", "Re" }
                    input {
                        class: "field-input",
                        r#type: "text",
                        placeholder: "subject",
                        "aria-label": "Subject",
                        value: "{title}",
                        oninput: move |ev| { title.set(ev.value()); autosave(()); },
                    }
                }
                div { class: "sheet-body",
                    textarea {
                        class: "sheet-textarea",
                        placeholder: "Write something thoughtful…",
                        "aria-label": "Message body",
                        value: "{content}",
                        oninput: move |ev| { content.set(ev.value()); autosave(()); },
                    }
                }
                div { class: "sheet-foot",
                    div { class: "foot-meta",
                        span { class: "pulse-dot" }
                        span { "Encrypted · routed through Freenet" }
                    }
                    div { class: "foot-actions",
                        button {
                            class: "btn btn-ghost",
                            onclick: move |_| {
                                delete_draft_now(());
                                menu_selection.write().close_new_msg();
                            },
                            "Discard"
                        }
                        button {
                            class: "btn btn-primary",
                            "data-testid": testid::FM_SEND,
                            disabled: *sending.read(),
                            onclick: send_msg,
                            if *sending.read() { "Sending…" } else { "Send" }
                        }
                    }
                }
            }
            if *confirm_sender.read() && let Some(identity) = sender.clone() {
                // The prompt sits inside this veil, whose click closes the
                // compose sheet. A click in the prompt must not reach it: the
                // sheet would unmount and take the confirmation, and the send
                // it resumes, with it.
                div { onclick: move |ev| { ev.stop_propagation(); },
                    migration_view::ConfirmIdentityPrompt {
                        identity,
                        on_confirmed: move |_| {
                            confirm_sender.set(false);
                            send_now.call(());
                        },
                        on_cancel: move |_| confirm_sender.set(false),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod deferred_removal_tests {
    use super::{InboxView, UserId};

    /// Inboxes in the order their state arrived, which is not the order of
    /// their owners' ids: bob's state came in first.
    const ARRIVAL_ORDER: [(&str, UserId); 2] =
        [("bob's inbox", UserId(1)), ("alice's inbox", UserId(0))];

    fn owner(inbox: &(&'static str, UserId)) -> Option<UserId> {
        Some(inbox.1)
    }

    /// An archive removes the message only once its write is confirmed, and
    /// the user can switch identity meanwhile: the removal must go to the
    /// inbox that was shown when the archive started, and it is found by its
    /// owner, not by its position in the list.
    #[test]
    fn a_deferred_removal_binds_the_shown_identitys_inbox_by_owner() {
        let view = InboxView::new();
        let (alice, bob) = (UserId(0), UserId(1));
        *view.active_id.borrow_mut() = alice;
        let removal = view.defer_removal_in(&[7], &ARRIVAL_ORDER, owner);
        *view.active_id.borrow_mut() = bob;
        assert_eq!(removal.target, alice);
        assert_eq!(removal.ids, vec![7]);
        assert_eq!(removal.inbox.map(|ib| ib.0), Some("alice's inbox"));
        assert_eq!(view.active_user(), bob);
    }

    /// The archive flow end to end, minus the network: the removal is bound
    /// when the archive starts, the user switches identity while the archive
    /// write is awaited (`store_then`, as archive uses), and the removal then
    /// runs against alice's inbox, not the one shown by then nor the one at
    /// alice's id's position.
    #[test]
    fn a_removal_after_an_identity_switch_mid_wait_goes_to_the_original_inbox() {
        use futures::executor::block_on;
        use std::cell::Cell;
        let view = InboxView::new();
        let (alice, bob) = (UserId(0), UserId(1));
        *view.active_id.borrow_mut() = alice;

        let removal = view.defer_removal_in(&[7], &ARRIVAL_ORDER, owner);
        let picked = Cell::new(None);
        let outcome = block_on(super::store_then(
            async {
                // The user switches identity while the write is confirmed.
                *view.active_id.borrow_mut() = bob;
                Ok(())
            },
            || async {
                picked.set(removal.inbox.map(|ib| ib.0));
            },
        ));
        assert_eq!(outcome, crate::local_state::Stored::Yes);
        assert_eq!(view.active_user(), bob, "the switch happened mid-wait");
        assert_eq!(picked.get(), Some("alice's inbox"));

        // An inbox that is not loaded is reported, never a panic.
        let unloaded = InboxView::new();
        *unloaded.active_id.borrow_mut() = UserId(5);
        assert!(
            unloaded
                .defer_removal_in(&[1], &ARRIVAL_ORDER, owner)
                .inbox
                .is_none()
        );
    }

    /// An inbox whose owner the routing does not know is never chosen, even
    /// when it sits at the target's position.
    #[test]
    fn an_inbox_with_an_unknown_owner_is_never_picked() {
        let inboxes = [("unrouted", None), ("alice's inbox", Some(UserId(0)))];
        let picked = super::pick_inbox(&inboxes, UserId(0), |ib| ib.1);
        assert_eq!(picked.map(|ib| ib.0), Some("alice's inbox"));
        assert_eq!(super::pick_inbox(&inboxes[..1], UserId(0), |ib| ib.1), None);
    }
}

#[cfg(test)]
mod compose_post_send_tests {
    use super::{OnCancel, claim_send, compose_post_send, release_send};

    /// A send task dropped midway (the compose sheet closed during the
    /// check) reports it; one that got past the check does not.
    #[test]
    fn a_send_cut_off_by_closing_the_sheet_is_reported() {
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let f = fired.clone();
        drop(OnCancel::new(move || f.set(true)));
        assert!(fired.get(), "dropped before the check finished");
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let f = fired.clone();
        OnCancel::new(move || f.set(true)).disarm();
        assert!(!fired.get(), "disarmed after the check");
    }

    /// A second Send while the first is still being checked or sent is
    /// ignored, so one message is not sent twice from one tab; once the
    /// first settles, Send works again.
    #[test]
    fn a_second_send_click_while_one_is_in_flight_is_ignored() {
        let mut sending = false;
        assert!(claim_send(&mut sending), "the first click sends");
        assert!(!claim_send(&mut sending), "a double click does not");
        assert!(!claim_send(&mut sending), "nor a third");
        release_send(&mut sending);
        assert!(claim_send(&mut sending), "after it settles, Send works");
    }

    /// Regression for #230. Before the fix, `delete_draft_now`, navigation,
    /// and the green "Sent" toast all ran unconditionally after the
    /// `send_message` match arm, even when send failed. The bug deleted
    /// the user's draft and covered the error toast with a success one.
    /// All three flags must be `false` when `send_succeeded == false`.
    #[test]
    fn failure_does_nothing() {
        let p = compose_post_send(false);
        assert!(!p.clear_draft, "must keep the draft on failure");
        assert!(!p.navigate_away, "must stay on compose on failure");
        assert!(
            !p.push_success_toast,
            "must not push success toast on failure (Err arm already pushed error)"
        );
    }

    /// Sanity: on success all three follow-ups fire.
    #[test]
    fn success_runs_all_follow_ups() {
        let p = compose_post_send(true);
        assert!(p.clear_draft);
        assert!(p.navigate_away);
        assert!(p.push_success_toast);
    }
}

#[cfg(test)]
mod folder_count_tests {
    use super::*;

    fn msg(id: u64, read: bool) -> Message {
        Message {
            id,
            from: "bob".into(),
            title: "t".into(),
            content: "c".into(),
            read,
            time: chrono::Utc::now(),
            sender_vk: Vec::new(),
            signature_valid: false,
            assignment_hash: [0u8; 32],
            thread_id: None,
            in_reply_to: None,
            quoted_excerpt: None,
        }
    }

    /// Reset the shared local-state snapshot so deleted/archived sets don't
    /// leak between tests on the same thread.
    fn reset_state() {
        crate::local_state::replace_snapshot(
            ::freenet_mail_wire_v1::local_state::LocalState::default(),
        );
    }

    /// Repro for #268: the Inbox badge counted unread rows that the list
    /// hides because they're deleted. Badge then exceeds the visible row
    /// count — "folder counts don't match what's in them". After the fix the
    /// badge excludes deleted rows, matching the list.
    #[test]
    fn inbox_badge_excludes_deleted_unread() {
        reset_state();
        let emails = vec![msg(1, false), msg(2, false), msg(3, true)];
        // Two unread (1, 2), one read (3). Badge should be 2.
        assert_eq!(folder_count(&emails, menu::Folder::Inbox, "alice"), 2);

        // User deletes the unread message 2. It vanishes from the list, so
        // the badge must drop to 1 — not stay at 2.
        crate::local_state::local_delete_message("alice", 2);
        assert_eq!(
            folder_count(&emails, menu::Folder::Inbox, "alice"),
            1,
            "deleted unread row must not be counted (#268)",
        );
    }

    /// Same defect for archived rows: archiving an unread message removes it
    /// from the Inbox list, so the badge must not keep counting it.
    #[test]
    fn inbox_badge_excludes_archived_unread() {
        reset_state();
        let emails = vec![msg(10, false), msg(11, false)];
        assert_eq!(folder_count(&emails, menu::Folder::Inbox, "alice"), 2);

        crate::local_state::local_archive_message(
            "alice",
            11,
            ::freenet_mail_wire_v1::local_state::ArchivedMessage {
                from: "bob".into(),
                title: "t".into(),
                content: "c".into(),
                archived_at: 0,
                ..Default::default()
            },
        );
        assert_eq!(
            folder_count(&emails, menu::Folder::Inbox, "alice"),
            1,
            "archived unread row must not be counted (#268)",
        );
    }
}

#[cfg(test)]
mod time_format_tests {
    use super::{format_time_full, format_time_short};
    use chrono::{Duration, Local, Utc};

    /// Noon on the previous calendar day. Not `now - 1 day`: on the 25-hour
    /// day a clock change makes, late evening minus 24 hours is still today.
    fn noon_yesterday() -> chrono::DateTime<Utc> {
        let date = Local::now()
            .date_naive()
            .pred_opt()
            .expect("a previous day");
        date.and_hms_opt(12, 0, 0)
            .expect("noon exists")
            .and_local_timezone(Local)
            .single()
            .expect("noon is not ambiguous")
            .with_timezone(&Utc)
    }

    #[test]
    fn short_today_is_h_colon_mm() {
        let s = format_time_short(Utc::now());
        assert!(s.contains(':'), "expected H:MM, got {s:?}");
        assert!(!s.eq_ignore_ascii_case("yesterday"));
    }

    #[test]
    fn short_yesterday_says_yesterday() {
        assert_eq!(format_time_short(noon_yesterday()), "Yesterday");
    }

    #[test]
    fn short_older_than_week_uses_month_day() {
        let now = Local::now();
        let old = (now - Duration::days(20)).with_timezone(&Utc);
        let s = format_time_short(old);
        assert!(!s.eq_ignore_ascii_case("yesterday"));
        assert!(!s.contains(':'), "{s:?} should not be H:MM");
        assert!(s.chars().any(char::is_alphabetic) && s.chars().any(char::is_numeric));
    }

    #[test]
    fn full_today_starts_with_today() {
        let s = format_time_full(Utc::now());
        assert!(s.starts_with("Today, "), "got {s:?}");
    }

    #[test]
    fn full_yesterday_starts_with_yesterday() {
        let s = format_time_full(noon_yesterday());
        assert!(s.starts_with("Yesterday, "), "got {s:?}");
    }

    #[test]
    fn full_older_uses_month_day_year_dot_time() {
        let now = Local::now();
        let old = (now - Duration::days(40)).with_timezone(&Utc);
        let s = format_time_full(old);
        assert!(s.contains('·'), "got {s:?}");
        assert!(s.contains(':'), "got {s:?}");
    }
}

#[cfg(test)]
mod kept_render_time_tests {
    use super::kept_render_time;
    use freenet_mail_wire_v1::local_state::KeptMessage;

    /// Regression for #229: the live row had time = sender's send time
    /// (9:39). After eviction the kept-path row used to render with
    /// click time (10:20). With the fix the row keeps the send time.
    #[test]
    fn prefers_sent_at_over_kept_at_when_present() {
        let kept = KeptMessage {
            from: "bob".into(),
            title: "hi".into(),
            content: "yo".into(),
            kept_at: 10_000,      // "click time"
            sent_at: Some(1_000), // "send time"
            ..Default::default()
        };
        let t = kept_render_time(&kept);
        assert_eq!(t.timestamp_millis(), 1_000, "must use sender's send time");
    }

    /// Legacy entries (pre-#229 stored snapshots) lack `sent_at` and
    /// must still render with `kept_at` as a graceful fallback.
    #[test]
    fn falls_back_to_kept_at_for_legacy_entries() {
        let kept = KeptMessage {
            from: "bob".into(),
            title: "hi".into(),
            content: "yo".into(),
            kept_at: 5_000,
            sent_at: None,
            ..Default::default()
        };
        let t = kept_render_time(&kept);
        assert_eq!(t.timestamp_millis(), 5_000);
    }

    /// Out-of-range millis (e.g. corrupt or future-dated entries) must
    /// not panic; helper falls back to `Utc::now()`. We just assert the
    /// call returns without panicking — the actual value depends on
    /// wall-clock.
    #[test]
    fn out_of_range_falls_back_to_now() {
        let kept = KeptMessage {
            from: "x".into(),
            title: "x".into(),
            content: "x".into(),
            kept_at: i64::MAX,
            sent_at: Some(i64::MAX),
            ..Default::default()
        };
        let _ = kept_render_time(&kept);
    }
}

#[cfg(test)]
mod kept_to_message_tests {
    use super::kept_to_message;
    use crate::inbox::VerificationState;
    use freenet_mail_wire_v1::local_state::KeptMessage;

    /// Regression for #240: a verified-sender row that gets evicted
    /// from the live contract must keep its `sender_vk` +
    /// `signature_valid` so the badge stays ✓ instead of demoting to ⚠.
    #[test]
    fn propagates_verification_metadata() {
        let kept = KeptMessage {
            from: "bob".into(),
            title: "hi".into(),
            content: "yo".into(),
            kept_at: 100,
            sent_at: Some(50),
            sender_vk: vec![9, 8, 7, 6, 5],
            signature_valid: true,
        };
        let msg = kept_to_message(42, kept, true);
        assert_eq!(&*msg.sender_vk, &[9, 8, 7, 6, 5]);
        assert!(msg.signature_valid);
        assert!(msg.read);
    }

    /// Legacy pre-#240 entries lack the verification fields entirely;
    /// the helper must default `signature_valid` to false so the row
    /// renders as `Unverified` (matches pre-#240 behaviour). It self-
    /// heals on next MarkRead.
    #[test]
    fn legacy_entries_demote_to_unverified() {
        let kept = KeptMessage {
            from: "bob".into(),
            title: "hi".into(),
            content: "yo".into(),
            kept_at: 100,
            sent_at: Some(50),
            ..Default::default()
        };
        let msg = kept_to_message(42, kept, true);
        assert!(msg.sender_vk.is_empty());
        assert!(!msg.signature_valid);
        assert!(matches!(
            msg.verification_state(),
            VerificationState::Unverified
        ));
    }
}

#[cfg(test)]
mod quarantine_tests {
    use super::{Message, is_sender_verified};
    use chrono::Utc;
    use std::borrow::Cow;

    fn msg_with_vk(vk: Vec<u8>) -> Message {
        Message {
            id: 0,
            from: Cow::Borrowed("someone"),
            title: Cow::Borrowed("hi"),
            content: Cow::Borrowed("body"),
            read: false,
            time: Utc::now(),
            sender_vk: vk,
            signature_valid: true,
            assignment_hash: [0u8; 32],
            thread_id: None,
            in_reply_to: None,
            quoted_excerpt: None,
        }
    }

    /// An empty sender-vk (legacy / unsigned) is never a known sender, so it
    /// is diverted to Quarantine when the toggle is on. This is the case the
    /// offline example messages exercise — they all carry an empty vk.
    #[test]
    fn empty_vk_is_unverified() {
        assert!(!is_sender_verified(&msg_with_vk(Vec::new())));
    }

    /// A vk that isn't in the (empty, in this test) address book is unknown,
    /// so even a cryptographically-valid signature lands in Quarantine until
    /// the user verifies the contact.
    #[test]
    fn unknown_vk_is_unverified() {
        assert!(!is_sender_verified(&msg_with_vk(vec![1, 2, 3, 4])));
    }
}

#[cfg(test)]
mod sent_fold_tests {
    use super::{SENT_FOLD_ID_BASE, sent_message_to_row};

    fn sent(
        subject: &str,
        body: &str,
        sent_at: i64,
        thread_id: Option<&str>,
    ) -> freenet_mail_wire_v1::local_state::SentMessage {
        freenet_mail_wire_v1::local_state::SentMessage {
            subject: subject.to_string(),
            body: body.to_string(),
            sent_at,
            thread_id: thread_id.map(str::to_string),
            ..Default::default()
        }
    }

    /// A folded Sent row must look like an `is-me` inbox message: `from` is the
    /// logged-in alias (lights up `.is-me`), it's read, and the threading
    /// metadata carries through so it groups with the received half (#310).
    #[test]
    fn folded_row_is_me_and_carries_thread() {
        let s = sent("Re: Lunch", "on my way", 1_000, Some("tid-7"));
        let row = sent_message_to_row("uuid-abc", &s, "alice");
        assert_eq!(row.from.as_ref(), "alice", "from = alias → .is-me styling");
        assert!(row.read, "own sent mail is never unread");
        assert_eq!(row.thread_id.as_deref(), Some("tid-7"));
        assert_eq!(row.title.as_ref(), "Re: Lunch");
        assert_eq!(row.content.as_ref(), "on my way");
    }

    /// The synthetic id must sit above `SENT_FOLD_ID_BASE` so `ThreadRowActions`
    /// can detect a folded row (id ≥ base) and hide Archive/Delete — those
    /// would otherwise target a nonexistent inbox enumerate-index id (#310).
    #[test]
    fn folded_row_id_is_offset_out_of_inbox_space() {
        let s = sent("Hi", "body", 1, None);
        let row = sent_message_to_row("uuid-1", &s, "alice");
        assert!(
            row.id >= SENT_FOLD_ID_BASE,
            "id offset above inbox id space"
        );
    }

    /// The id is derived from the sent UUID, so it's stable across renders
    /// (the thread detail resolves the open group by `root_id` and must not
    /// flap) and distinct UUIDs don't collide.
    #[test]
    fn folded_row_id_is_stable_and_distinct() {
        let s = sent("Hi", "body", 1, None);
        let a1 = sent_message_to_row("uuid-1", &s, "alice").id;
        let a2 = sent_message_to_row("uuid-1", &s, "alice").id;
        let b = sent_message_to_row("uuid-2", &s, "alice").id;
        assert_eq!(a1, a2, "same UUID → same id across renders");
        assert_ne!(a1, b, "distinct UUIDs → distinct ids");
    }

    // ── `folded_sent_rows` selection logic ──────────────────────────────────
    //
    // These exercise the branch selection (`thread_id`-match — the modern
    // primary path — vs normalized-subject-match for legacy mail vs no-match
    // exclusion) by seeding the thread-local Sent snapshot via
    // `local_save_sent` and matching against a hand-built `received` slice.
    // Each test uses a UNIQUE alias so the shared thread-local SNAPSHOT can't
    // bleed across tests (cargo reuses worker threads).

    use super::{Message, folded_sent_rows};
    use chrono::{TimeZone, Utc};
    use std::borrow::Cow;

    fn received(from: &str, title: &str, thread_id: Option<&str>) -> Message {
        Message {
            id: 1,
            from: Cow::Owned(from.to_string()),
            title: Cow::Owned(title.to_string()),
            content: Cow::Borrowed("body"),
            read: true,
            time: Utc.timestamp_opt(1, 0).unwrap(),
            sender_vk: Vec::new(),
            signature_valid: false,
            assignment_hash: [0u8; 32],
            thread_id: thread_id.map(str::to_string),
            in_reply_to: None,
            quoted_excerpt: None,
        }
    }

    /// The thread_id-match path (the modern primary path): a Sent row sharing a
    /// `thread_id` with a received message folds, even if its subject differs.
    #[test]
    fn folds_sent_row_matching_received_thread_id() {
        let alias = "fold-tid-alias";
        crate::local_state::local_save_sent(
            alias,
            "s-tid",
            sent("anything at all", "my reply", 2_000, Some("tid-match")),
        );
        let recv = vec![received("Mary", "Lunch?", Some("tid-match"))];
        let folded = folded_sent_rows(&recv, alias, "");
        assert_eq!(folded.len(), 1, "thread_id match folds");
        assert_eq!(folded[0].content.as_ref(), "my reply");
        assert_eq!(folded[0].from.as_ref(), alias, "folded row is is-me");
    }

    /// The legacy subject-match path: a thread-id-less Sent row folds when its
    /// normalized subject matches a received message's (Re:/Fwd: stripped).
    #[test]
    fn folds_legacy_sent_row_matching_normalized_subject() {
        let alias = "fold-subj-alias";
        crate::local_state::local_save_sent(
            alias,
            "s-subj",
            sent("Re: Picnic this weekend?", "I'll bring drinks", 2_000, None),
        );
        let recv = vec![received("Carol", "Picnic this weekend?", None)];
        let folded = folded_sent_rows(&recv, alias, "");
        assert_eq!(
            folded.len(),
            1,
            "normalized-subject match folds legacy mail"
        );
        assert_eq!(folded[0].content.as_ref(), "I'll bring drinks");
    }

    /// A Sent row that matches NO visible conversation (neither thread_id nor
    /// subject) must NOT fold — the inbox stays a view of received
    /// conversations, not a duplicate of the Sent folder.
    #[test]
    fn does_not_fold_unrelated_sent_row() {
        let alias = "fold-none-alias";
        crate::local_state::local_save_sent(
            alias,
            "s-none",
            sent("Totally unrelated subject", "hi", 2_000, Some("other-tid")),
        );
        let recv = vec![received("Mary", "Lunch?", Some("tid-match"))];
        let folded = folded_sent_rows(&recv, alias, "");
        assert!(folded.is_empty(), "unrelated sent row must not fold");
    }

    /// An empty alias yields no folded rows (defensive guard — no logged-in
    /// identity means no own-Sent folder to fold).
    #[test]
    fn empty_alias_folds_nothing() {
        let recv = vec![received("Mary", "Lunch?", Some("tid-x"))];
        assert!(folded_sent_rows(&recv, "", "").is_empty());
    }

    /// The search filter applies to folded rows: a folded Sent row whose
    /// subject/body don't match the active query is dropped, mirroring
    /// `matches_search` over received mail.
    #[test]
    fn search_filters_folded_rows() {
        let alias = "fold-search-alias";
        crate::local_state::local_save_sent(
            alias,
            "s-search",
            sent("Re: Lunch?", "see you at noon", 2_000, Some("tid-s")),
        );
        let recv = vec![received("Mary", "Lunch?", Some("tid-s"))];
        // Query matches the body → folds.
        assert_eq!(folded_sent_rows(&recv, alias, "noon").len(), 1);
        // Query matches nothing in the folded row → dropped.
        assert!(folded_sent_rows(&recv, alias, "zzzznomatch").is_empty());
    }
}

#[cfg(test)]
mod inbox_sort_tests {
    use super::{Message, sort_cmp_inbox};
    use chrono::{TimeZone, Utc};
    use std::borrow::Cow;

    fn make_msg(id: u64, timestamp_secs: i64, hash_byte: u8) -> Message {
        let mut assignment_hash = [0u8; 32];
        assignment_hash[0] = hash_byte;
        Message {
            id,
            from: Cow::Borrowed("test@test"),
            title: Cow::Borrowed("subject"),
            content: Cow::Borrowed("body"),
            read: false,
            time: Utc.timestamp_opt(timestamp_secs, 0).unwrap(),
            sender_vk: Vec::new(),
            signature_valid: false,
            assignment_hash,
            thread_id: None,
            in_reply_to: None,
            quoted_excerpt: None,
        }
    }

    /// Messages with distinct timestamps should be sorted newest-first.
    #[test]
    fn sort_by_time_desc() {
        let mut v = [
            make_msg(1, 1_000, 1),
            make_msg(2, 3_000, 2),
            make_msg(3, 2_000, 3),
        ];
        v.sort_by(sort_cmp_inbox);
        let ids: Vec<u64> = v.iter().map(|m| m.id).collect();
        assert_eq!(ids, vec![2, 3, 1]);
    }

    /// When timestamps tie, higher `assignment_hash` comes first. This is the
    /// content-derived per-message hash (`TokenAssignment.assignment_hash`),
    /// stable across nodes by construction — see #233 for why the previous
    /// id-based tie-break was non-deterministic across peers.
    #[test]
    fn tie_break_by_assignment_hash_desc() {
        let ts = 5_000;
        // Vary `id` (enumerate index — non-deterministic across nodes) AND
        // `assignment_hash` independently to assert that the comparator only
        // looks at the hash.
        let mut v = [
            make_msg(10, ts, 0x11),
            make_msg(30, ts, 0x33),
            make_msg(20, ts, 0x22),
        ];
        v.sort_by(sort_cmp_inbox);
        let ids: Vec<u64> = v.iter().map(|m| m.id).collect();
        // Highest hash (0x33 → id 30) first, descending.
        assert_eq!(ids, vec![30, 20, 10]);
    }

    /// Two clients holding the same set of messages in different vec
    /// positions (= different `id`s) must produce the same order after sort.
    /// This is the cross-node consistency guarantee #233 is about.
    #[test]
    fn cross_node_order_matches_when_hashes_match() {
        let ts = 5_000;
        // Node A holds the messages in one order; node B in another. Same
        // logical messages (same assignment_hash), different positions.
        let mut node_a = [
            make_msg(0, ts, 0xAA),
            make_msg(1, ts, 0xBB),
            make_msg(2, ts, 0xCC),
        ];
        let mut node_b = [
            make_msg(0, ts, 0xCC),
            make_msg(1, ts, 0xAA),
            make_msg(2, ts, 0xBB),
        ];
        node_a.sort_by(sort_cmp_inbox);
        node_b.sort_by(sort_cmp_inbox);
        let a_hashes: Vec<u8> = node_a.iter().map(|m| m.assignment_hash[0]).collect();
        let b_hashes: Vec<u8> = node_b.iter().map(|m| m.assignment_hash[0]).collect();
        assert_eq!(a_hashes, b_hashes);
        assert_eq!(a_hashes, vec![0xCC, 0xBB, 0xAA]);
    }

    /// Regression check for #234: a row that transitions from live →
    /// kept_for (eviction on MarkRead) keeps the same position in the
    /// rendered inbox list, because the time-primary key is preserved
    /// (#229) and the assignment_hash tie-break only matters at
    /// identical timestamps. Three messages with distinct send times;
    /// the middle one evicts. The render order must be unchanged.
    #[test]
    fn eviction_preserves_position_for_distinct_timestamps() {
        let live_a = make_msg(100, 3_000, 0xAA);
        let mut live_b = make_msg(200, 2_000, 0xBB);
        let live_c = make_msg(300, 1_000, 0xCC);

        let mut before = [live_a.clone(), live_b.clone(), live_c.clone()];
        before.sort_by(sort_cmp_inbox);
        let positions_before: Vec<u64> = before.iter().map(|m| m.id).collect();

        // Simulate eviction of B: kept_to_message zeroes assignment_hash
        // but `sent_at` (via kept_render_time) preserves the original
        // time, so primary-key ordering is intact.
        live_b.assignment_hash = [0u8; 32];

        let mut after = [live_a, live_b, live_c];
        after.sort_by(sort_cmp_inbox);
        let positions_after: Vec<u64> = after.iter().map(|m| m.id).collect();

        assert_eq!(
            positions_before, positions_after,
            "eviction must not reorder rows with distinct timestamps"
        );
    }

    /// Same idea but stresses the tie-break case: two rows with
    /// identical timestamps where the second one evicts. With the
    /// kept row's hash zeroed, the live row sorts ahead of it (hash
    /// 0xAA > 0x00) — still deterministic, just predictably "live
    /// before kept" when times collide. Asserts the order is stable
    /// across renders, not which row wins (that's an implementation
    /// detail of the hash zero).
    #[test]
    fn eviction_with_tied_timestamps_is_deterministic() {
        let ts = 5_000;
        let live = make_msg(100, ts, 0xAA);
        let mut evicted = make_msg(200, ts, 0xBB);
        evicted.assignment_hash = [0u8; 32];

        let mut v1 = [live.clone(), evicted.clone()];
        v1.sort_by(sort_cmp_inbox);
        let mut v2 = [evicted.clone(), live.clone()];
        v2.sort_by(sort_cmp_inbox);

        let ids1: Vec<u64> = v1.iter().map(|m| m.id).collect();
        let ids2: Vec<u64> = v2.iter().map(|m| m.id).collect();
        assert_eq!(
            ids1, ids2,
            "tied-timestamp order must be insertion-invariant"
        );
    }

    /// Calling sort twice on the same vec must produce the same order —
    /// i.e. the sort is stable and deterministic across re-renders.
    #[test]
    fn sort_is_idempotent() {
        let ts = 7_000;
        let mut v = [
            make_msg(5, ts, 5),
            make_msg(1, ts, 1),
            make_msg(3, ts, 3),
            make_msg(4, 8_000, 4),
        ];
        v.sort_by(sort_cmp_inbox);
        let first: Vec<u64> = v.iter().map(|m| m.id).collect();
        v.sort_by(sort_cmp_inbox);
        let second: Vec<u64> = v.iter().map(|m| m.id).collect();
        assert_eq!(first, second, "sort must be idempotent");
    }
}

#[cfg(test)]
mod merge_inbox_list_tests {
    use super::{Message, merge_inbox_list};
    use chrono::{TimeZone, Utc};
    use freenet_mail_wire_v1::local_state::KeptMessage;
    use std::borrow::Cow;

    fn live(id: u64, from: &'static str) -> Message {
        Message {
            id,
            from: Cow::Borrowed(from),
            title: Cow::Borrowed("subject"),
            content: Cow::Borrowed("body"),
            read: false,
            time: Utc.timestamp_opt(1_000 + id as i64, 0).unwrap(),
            sender_vk: Vec::new(),
            signature_valid: false,
            assignment_hash: [0u8; 32],
            thread_id: None,
            in_reply_to: None,
            quoted_excerpt: None,
        }
    }

    fn kept(from: &str) -> KeptMessage {
        KeptMessage {
            from: from.into(),
            title: "subject".into(),
            content: "body".into(),
            kept_at: 100,
            sent_at: Some(50),
            sender_vk: Vec::new(),
            signature_valid: false,
        }
    }

    /// With the fix in place, clicking a message no longer triggers
    /// contract eviction, so the kept_for path stays empty and the
    /// merge just flips `read=true` on the live row. The latent merge
    /// dedup-by-positional-id bug is documented in
    /// `kept_collides_with_renumbered_live_is_a_latent_bug` below — it
    /// can still bite if a future change re-introduces contract
    /// eviction on read.
    #[test]
    fn read_message_stays_in_inbox_via_is_read_overlay() {
        let live_rows = vec![live(0, "alice"), live(1, "bob")];
        let merged = merge_inbox_list(live_rows, vec![], |_| false, |id| id == 0, |_| false);
        assert_eq!(merged.len(), 2, "both rows must remain after click-to-read");
        assert!(merged[0].read, "clicked row must surface as read");
        assert!(!merged[1].read, "unread row must remain unread");
    }

    /// A kept copy the background jobs imported shows unread, a migrated one
    /// (no unread flags) shows read, and a read mark overrides the flags.
    #[test]
    fn kept_import_is_unread_until_read_and_a_migrated_copy_is_read() {
        let entries = || {
            vec![
                (10u64, kept("imported")),
                (11u64, kept("migrated")),
                (12u64, kept("imported then read")),
            ]
        };
        let merged = merge_inbox_list(
            vec![],
            entries(),
            |_| false,
            |id| id == 12,
            |id| id == 10 || id == 12,
        );
        let read_of = |from: &str| {
            merged
                .iter()
                .find(|m| &*m.from == from)
                .map(|m| m.read)
                .unwrap()
        };
        assert!(!read_of("imported"), "an import is unread");
        assert!(read_of("migrated"), "a migrated copy stays read");
        assert!(read_of("imported then read"), "a read mark overrides it");
    }

    /// Latent bug — kept here as a tripwire. If a future change re-adds
    /// contract eviction on read, the `MessageId` written to
    /// `kept_for` (the positional id at click time) will collide with a
    /// different message after `from_state` re-enumerates the surviving
    /// rows, and the kept row gets dedup'd away. Captured as
    /// `#[should_panic]` so the test suite stays green today while
    /// documenting the constraint.
    #[test]
    #[should_panic(expected = "alice (read, kept-locally) must remain")]
    fn kept_collides_with_renumbered_live_is_a_latent_bug() {
        // Initial state: two messages at positional ids 0 and 1.
        // User clicks id=0 ("alice"), contract evicts it, local kept
        // snapshot records `kept[0] = alice`.
        let kept_entries: Vec<(u64, KeptMessage)> = vec![(0, kept("alice"))];

        // After eviction + state reload, the surviving message
        // (originally id=1) is now id=0.
        let live_after_evict = vec![live(0, "bob")];

        let merged = merge_inbox_list(
            live_after_evict,
            kept_entries,
            |_| false,
            |_| false,
            |_| false,
        );
        let froms: Vec<String> = merged.iter().map(|m| m.from.to_string()).collect();
        assert!(
            froms.iter().any(|f| f == "alice"),
            "alice (read, kept-locally) must remain in the inbox list after eviction + renumber; got {froms:?}"
        );
    }
}

#[cfg(test)]
mod folder_sort_tests {
    use super::{sort_cmp_archive, sort_cmp_drafts, sort_cmp_sent};
    use freenet_mail_wire_v1::local_state::{ArchivedMessage, Draft, SentMessage};

    fn make_draft(id: &str, updated_at: i64) -> (String, Draft) {
        (
            id.to_string(),
            Draft {
                to: "a@b".to_string(),
                subject: "s".to_string(),
                body: "b".to_string(),
                updated_at,
                ..Default::default()
            },
        )
    }

    fn make_sent(id: &str, sent_at: i64) -> (String, SentMessage) {
        (
            id.to_string(),
            SentMessage {
                to: "a@b".to_string(),
                recipient_fingerprint: String::new(),
                recipient_fingerprint_full: String::new(),
                subject: "s".to_string(),
                body: "b".to_string(),
                sent_at,
                delivery_state: freenet_mail_wire_v1::local_state::DeliveryState::Delivered,
                ..Default::default()
            },
        )
    }

    fn make_archived(id: u64, archived_at: i64) -> (u64, ArchivedMessage) {
        (
            id,
            ArchivedMessage {
                from: "a@b".to_string(),
                title: "t".to_string(),
                content: "c".to_string(),
                archived_at,
                ..Default::default()
            },
        )
    }

    // ── Drafts ───────────────────────────────────────────────────────────────

    /// Drafts should appear newest-first by `updated_at`.
    #[test]
    fn drafts_sort_time_desc() {
        let mut d = [
            make_draft("id-1", 1_000),
            make_draft("id-2", 3_000),
            make_draft("id-3", 2_000),
        ];
        d.sort_by(sort_cmp_drafts);
        let ids: Vec<&str> = d.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["id-2", "id-3", "id-1"]);
    }

    /// Drafts with the same `updated_at` must tie-break deterministically
    /// (UUID string descending — for stability, not chronological ordering).
    #[test]
    fn drafts_tie_break_by_id_desc() {
        let ts = 5_000;
        let mut d = [
            make_draft("aaa", ts),
            make_draft("ccc", ts),
            make_draft("bbb", ts),
        ];
        d.sort_by(sort_cmp_drafts);
        let ids: Vec<&str> = d.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["ccc", "bbb", "aaa"]);
    }

    /// Sorting drafts twice must produce the same order.
    #[test]
    fn drafts_sort_idempotent() {
        let ts = 7_000;
        let mut d = [
            make_draft("x", ts),
            make_draft("y", ts),
            make_draft("z", ts),
            make_draft("w", 8_000),
        ];
        d.sort_by(sort_cmp_drafts);
        let first: Vec<String> = d.iter().map(|(id, _)| id.clone()).collect();
        d.sort_by(sort_cmp_drafts);
        let second: Vec<String> = d.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(first, second, "drafts sort must be idempotent");
    }

    // ── Sent ─────────────────────────────────────────────────────────────────

    /// Sent messages should appear newest-first by `sent_at`.
    #[test]
    fn sent_sort_time_desc() {
        let mut s = [
            make_sent("id-1", 1_000),
            make_sent("id-2", 3_000),
            make_sent("id-3", 2_000),
        ];
        s.sort_by(sort_cmp_sent);
        let ids: Vec<&str> = s.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["id-2", "id-3", "id-1"]);
    }

    /// Sent messages with the same `sent_at` must tie-break deterministically.
    #[test]
    fn sent_tie_break_by_id_desc() {
        let ts = 5_000;
        let mut s = [
            make_sent("aaa", ts),
            make_sent("ccc", ts),
            make_sent("bbb", ts),
        ];
        s.sort_by(sort_cmp_sent);
        let ids: Vec<&str> = s.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["ccc", "bbb", "aaa"]);
    }

    /// Sorting sent twice must produce the same order.
    #[test]
    fn sent_sort_idempotent() {
        let ts = 7_000;
        let mut s = [
            make_sent("x", ts),
            make_sent("y", ts),
            make_sent("z", ts),
            make_sent("w", 8_000),
        ];
        s.sort_by(sort_cmp_sent);
        let first: Vec<String> = s.iter().map(|(id, _)| id.clone()).collect();
        s.sort_by(sort_cmp_sent);
        let second: Vec<String> = s.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(first, second, "sent sort must be idempotent");
    }

    // ── Archive ───────────────────────────────────────────────────────────────

    /// Archived messages should appear newest-first by `archived_at`.
    #[test]
    fn archive_sort_time_desc() {
        let mut a = [
            make_archived(1, 1_000),
            make_archived(2, 3_000),
            make_archived(3, 2_000),
        ];
        a.sort_by(sort_cmp_archive);
        let ids: Vec<u64> = a.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, vec![2, 3, 1]);
    }

    /// Archived messages with the same `archived_at` must tie-break by id
    /// descending (monotonic u64).
    #[test]
    fn archive_tie_break_by_id_desc() {
        let ts = 5_000;
        let mut a = [
            make_archived(10, ts),
            make_archived(30, ts),
            make_archived(20, ts),
        ];
        a.sort_by(sort_cmp_archive);
        let ids: Vec<u64> = a.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, vec![30, 20, 10]);
    }

    /// Sorting archived twice must produce the same order.
    #[test]
    fn archive_sort_idempotent() {
        let ts = 7_000;
        let mut a = [
            make_archived(5, ts),
            make_archived(1, ts),
            make_archived(3, ts),
            make_archived(4, 8_000),
        ];
        a.sort_by(sort_cmp_archive);
        let first: Vec<u64> = a.iter().map(|(id, _)| *id).collect();
        a.sort_by(sort_cmp_archive);
        let second: Vec<u64> = a.iter().map(|(id, _)| *id).collect();
        assert_eq!(first, second, "archive sort must be idempotent");
    }
}

#[cfg(test)]
mod autosave_state_tests {
    use super::autosave_state;

    /// A save that failed shows as failed (with a retry), never as
    /// `pending` for ever; a newer keystroke's save is pending again.
    #[test]
    fn a_failed_autosave_is_shown_as_failed_not_pending() {
        assert_eq!(autosave_state(0, 0, 0), "pending");
        assert_eq!(autosave_state(3, 0, 0), "pending");
        assert_eq!(autosave_state(3, 3, 0), "saved");
        assert_eq!(autosave_state(3, 2, 3), "failed");
        assert_eq!(autosave_state(4, 2, 3), "pending");
        assert_eq!(autosave_state(4, 4, 3), "saved");
    }
}

#[cfg(test)]
mod detached_save_tests {
    use dioxus::prelude::*;
    use std::cell::RefCell;

    thread_local! {
        static COUNTED: RefCell<Vec<(&'static str, u32)>> = const { RefCell::new(Vec::new()) };
    }

    /// How many saves `start` added to the pending ones by the time it returns.
    fn count(what: &'static str, start: impl FnOnce()) {
        let before = crate::pending_saves::pending();
        start();
        let added = crate::pending_saves::pending() - before;
        COUNTED.with(|c| c.borrow_mut().push((what, added)));
    }

    /// A read mark, a delete and an archive each read from the node before they
    /// write. They count as pending from the click, not from that write: a
    /// reload in between lost the change with no warning.
    #[test]
    fn a_save_in_a_detached_task_is_counted_from_when_it_starts() {
        fn app() -> Element {
            use_context_provider(|| crate::toast::ToastQueue::new(Vec::new()));
            count("v2 delete", || super::delete_v2_message("", u64::MAX));
            #[cfg(feature = "use-node")]
            {
                let kept = freenet_mail_wire_v1::local_state::KeptMessage {
                    from: "bob".into(),
                    title: "hi".into(),
                    content: "hi".into(),
                    kept_at: 0,
                    sent_at: None,
                    sender_vk: Vec::new(),
                    signature_valid: false,
                };
                count("read mark", || {
                    crate::local_state::persist_read("counted-read", 1, kept, "test");
                });
                count("confirmed", || {
                    super::confirm_when_stored(
                        "test",
                        std::future::pending(),
                        &super::CONFIRM_DELETE,
                    );
                });
                count("confirmed, then removed", || {
                    super::confirm_then_remove(
                        "test",
                        std::future::pending(),
                        &super::CONFIRM_ARCHIVE,
                        || std::future::ready(()),
                        || (),
                    );
                });
            }
            rsx! {}
        }
        let before = crate::pending_saves::pending();
        let mut dom = VirtualDom::new(app);
        dom.rebuild_in_place();
        let counted = COUNTED.with(|c| c.borrow().clone());
        assert!(!counted.is_empty());
        assert!(counted.iter().all(|(_, added)| *added == 1), "{counted:?}");
        drop(dom);
        assert_eq!(
            crate::pending_saves::pending(),
            before,
            "released when the tasks end"
        );
    }
}

#[cfg(test)]
mod archive_order_tests {
    use super::store_then;
    use crate::local_state::Stored;
    use std::cell::Cell;
    use std::rc::Rc;

    fn run(write: Result<(), crate::DynError>) -> (Stored, bool) {
        let removed = Rc::new(Cell::new(false));
        let r = removed.clone();
        let outcome = futures::executor::block_on(store_then(async move { write }, move || {
            r.set(true);
            async {}
        }));
        (outcome, removed.get())
    }

    #[test]
    fn the_inbox_removal_waits_for_the_archived_copy() {
        assert_eq!(run(Ok(())), (Stored::Yes, true));
    }

    #[test]
    fn a_failed_archive_write_leaves_the_message_in_the_inbox() {
        assert_eq!(run(Err("store refused".into())), (Stored::Failed, false));
    }

    #[test]
    fn an_unanswered_archive_write_leaves_the_message_in_the_inbox() {
        let unknown: crate::DynError =
            Box::new(crate::mail_delegate::CallError::Unknown("no answer".into()));
        assert_eq!(run(Err(unknown)), (Stored::Unknown, false));
    }
}

#[cfg(test)]
mod v2_sender_tests {
    use super::*;
    use crate::v2::{MailBody, owner::Inbound};

    fn contact(alias: &str, seed: u8) -> address_book::Contact {
        address_book::Contact {
            local_alias: alias.into(),
            suggested_alias: None,
            description: String::new(),
            ml_dsa_vk_bytes: vec![seed; 1952],
            ml_kem_ek_bytes: vec![seed; 1184],
            required_tier: freenet_mail_wire_v1::aft::Tier::Day1,
            max_age_secs: 0,
            verified: false,
            inbox_wasm_hash: None,
        }
    }

    fn mail(sender_vk: Vec<u8>, label: &str) -> Inbound {
        Inbound {
            id: [0x3a; 32],
            from: freenet_mail_protocol::address::address_of(&sender_vk),
            sender_vk,
            admission: freenet_mail_protocol::inbox_v2::KIND_PASS,
            body: MailBody {
                v: 1,
                label: Some(label.into()),
                title: "hi".into(),
                content: String::new(),
                time_ms: 0,
                thread_id: None,
                in_reply_to: None,
                quoted_excerpt: None,
            },
            item_id: vec![0x3a; 32],
            generation: 1,
        }
    }

    /// M1: a sender who is not a saved contact (a pass holder all the same)
    /// labelled like a contact is shown with the warning.
    /// S5: a stranger can not take the name of one of your own identities
    /// unflagged either.
    #[test]
    fn a_stranger_named_like_an_own_identity_is_flagged() {
        address_book::clear_for_test();
        let info = freenet_mail_protocol::IdentityInfo {
            addr: freenet_mail_protocol::Addr([0x22; 24]),
            vk: crate::test_util::real_vk_bytes(0x22).into(),
            ek: vec![0x22; 1184].into(),
            alias: "work".to_string(),
            description: String::new(),
            confirmed: true,
            generation: 1,
        };
        address_book::register_identity(&login::Identity::from_info(&info, UserId::new()));
        let me = freenet_mail_protocol::Addr([0x11; 24]);
        let row = v2_message(me, mail(vec![0xef; 1952], "work"), |_| false);
        let sender = v2_sender(row.id);
        assert!(
            sender
                .warnings
                .iter()
                .any(|w| w.contains("looks like your contact \u{201c}work\u{201d}")),
            "{sender:?}"
        );
    }

    /// P2: an archived v2 message keeps a sender a reply reaches. A sender
    /// who is not a contact shows as their label or an address prefix,
    /// neither of which resolves; the archived copy holds the address.
    #[test]
    fn an_archived_v2_senders_address_resolves_for_a_reply() {
        address_book::clear_for_test();
        let me = freenet_mail_protocol::Addr([0x11; 24]);
        for label in ["stranger", "not a label!"] {
            let vk = vec![0xe1; 1952];
            let from = freenet_mail_protocol::address::address_of(&vk);
            let row = v2_message(me, mail(vk, label), |_| false);
            let kept = v2_reply_address(&row);
            assert_eq!(
                crate::v2::contacts::recipient_addr(&kept),
                Some(from),
                "{kept}"
            );
        }
    }

    #[test]
    fn a_non_contact_named_like_a_contact_is_flagged() {
        address_book::clear_for_test();
        address_book::insert_contact(contact("alice", 0xa1)).unwrap();
        let me = freenet_mail_protocol::Addr([0x11; 24]);
        let row = v2_message(me, mail(vec![0xee; 1952], "alice"), |_| false);
        assert_eq!(row.from.as_ref(), "alice");
        let sender = v2_sender(row.id);
        assert!(!sender.contact);
        assert!(
            sender
                .warnings
                .iter()
                .any(|w| w.contains("looks like your contact")),
            "{sender:?}"
        );
    }
}
