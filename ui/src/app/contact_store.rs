//! Contacts in the mail delegate: one `ItemKind::Contact` item per contact,
//! keyed by the contact's 24-byte address (so an alias can change without
//! moving the record, and an identity and a contact can never share one).
//!
//! The address book (`address_book`) stays the in-memory view the UI reads.
//! Writes update it at once and persist in a task that outlives the view
//! that started it (`spawn_forever`: a scoped task would be cancelled when
//! that view unmounts); a write the delegate refuses or never answers is
//! reported, not silently dropped.

use freenet_mail_protocol::address::address_of;
use freenet_mail_protocol::{ItemKind, ItemRef};
use serde::{Deserialize, Serialize};

use super::address_book::{Contact, StoredContactKeys};
use crate::mail_delegate::{CallError, ops};
use crate::pending_saves::PendingSave;

/// One contact as stored. `v` lets a later layout be told apart.
#[derive(Serialize, Deserialize)]
struct ContactRecord {
    v: u8,
    local_alias: String,
    description: String,
    keys: StoredContactKeys,
    /// Present once the contact was added by a new address or an invite.
    /// Absent from the record of one carried over from v0.2.x, which then
    /// encodes as before. It does not say how to reach the contact: the
    /// address follows from the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    v2: Option<V2Notes>,
}

/// What the page keeps about a contact beyond its keys: labels and invites.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct V2Notes {
    /// The label the contact suggested for themselves (cosmetic).
    #[serde(default)]
    pub label: Option<String>,
    /// Identities of yours that hold an invite from this contact.
    #[serde(default)]
    pub invited: Vec<[u8; 24]>,
}

thread_local! {
    /// The v2 notes of each contact, by verifying key: read with the
    /// contacts, and written back with them, since a save rebuilds the
    /// record from the address book's `Contact`.
    static V2: std::cell::RefCell<std::collections::HashMap<Vec<u8>, V2Notes>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

pub(crate) fn v2_notes(vk: &[u8]) -> Option<V2Notes> {
    V2.with(|n| n.borrow().get(vk).cloned())
}

pub(crate) fn set_v2_notes(vk: &[u8], notes: V2Notes) {
    V2.with(|n| n.borrow_mut().insert(vk.to_vec(), notes));
}

/// The item a contact with ML-DSA verifying key `vk` is stored under.
pub(crate) fn item_for(vk: &[u8]) -> ItemRef {
    ItemRef {
        kind: ItemKind::Contact,
        owner: None,
        id: address_of(vk).0.to_vec(),
    }
}

pub(crate) fn encode(contact: &Contact) -> Vec<u8> {
    encode_keys(
        &contact.local_alias,
        &contact.description,
        StoredContactKeys {
            ml_dsa_vk_bytes: contact.ml_dsa_vk_bytes.clone(),
            ml_kem_ek_bytes: contact.ml_kem_ek_bytes.clone(),
            suggested_alias: contact.suggested_alias.as_deref().map(str::to_string),
            verified: contact.verified,
            required_tier: contact.required_tier,
            max_age_secs: contact.max_age_secs,
            inbox_wasm_hash: contact.inbox_wasm_hash.clone(),
        },
    )
}

/// The stored record for a contact under `alias`.
pub(crate) fn encode_keys(alias: &str, description: &str, keys: StoredContactKeys) -> Vec<u8> {
    let record = ContactRecord {
        v: 1,
        local_alias: alias.to_string(),
        description: description.to_string(),
        v2: v2_notes(&keys.ml_dsa_vk_bytes),
        keys,
    };
    serde_json::to_vec(&record).expect("a contact record always encodes")
}

/// A stored contact, or `None` for a record this build cannot read, or one
/// whose keys do not match the address it is stored under.
pub(crate) fn decode(item: &ItemRef, body: &[u8]) -> Option<Contact> {
    let record: ContactRecord = serde_json::from_slice(body).ok()?;
    if item_for(&record.keys.ml_dsa_vk_bytes) != *item {
        return None;
    }
    // Notes the page already holds are at least as new, and a contact removed
    // while this was being read has none.
    let vk = &record.keys.ml_dsa_vk_bytes;
    if let Some(notes) = record.v2
        && v2_notes(vk).is_none()
        && !super::address_book::was_removed(vk)
    {
        set_v2_notes(vk, notes);
    }
    Some(
        record
            .keys
            .into_contact(record.local_alias.into(), record.description),
    )
}

thread_local! {
    /// The signals that redraw what shows contacts, from the app root.
    static VIEW: std::cell::Cell<
        Option<(
            dioxus::prelude::Signal<super::login::LoginController>,
            super::AddressBookGen,
        )>,
    > = const { std::cell::Cell::new(None) };
}

/// Remember the app root's signals (set where the root provides them), for a
/// load running in a detached task, where `use_context` cannot find them.
pub(crate) fn set_view(
    login_controller: dioxus::prelude::Signal<super::login::LoginController>,
    ab_gen: super::AddressBookGen,
) {
    VIEW.with(|v| v.set(Some((login_controller, ab_gen))));
}

fn redraw() {
    use dioxus::prelude::{ReadableExt, WritableExt};
    if let Some((mut login_controller, mut ab_gen)) = VIEW.with(std::cell::Cell::get) {
        login_controller.write().updated = true;
        let prev = *ab_gen.0.peek();
        ab_gen.0.set(prev.wrapping_add(1));
    }
}

/// Retries of a contacts load before it is reported as failed (about 15 s).
#[cfg(any(test, feature = "use-node", feature = "example-data"))]
const LOAD_RETRIES: u32 = 4;

/// Load the stored contacts into the address book: at startup, and again when
/// the migration has brought more. A failed load is retried, then reported: an
/// empty address book must never look like having no contacts. Never await it
/// in the node loop, which is what delivers the delegate's answers.
#[cfg(any(test, feature = "use-node", feature = "example-data"))]
pub(crate) async fn load_and_report() {
    let loaded =
        super::identity_store::with_retries("loading contacts", LOAD_RETRIES, load_all).await;
    let added = match loaded {
        Ok(contacts) => add_loaded(contacts),
        Err(e) => {
            crate::log::error(format!("loading contacts failed: {e}"), None);
            crate::toast::push_toast_detached(
                format!(
                    "Couldn't load your contacts ({e}). Some or all are missing from your address book until it loads: reload the page to try again."
                ),
                crate::toast::ToastLevel::Error,
            );
            return;
        }
    };
    for text in added.notices() {
        crate::toast::push_toast_detached(text, crate::toast::ToastLevel::Warning);
    }
    redraw();
    // #191: prime their inboxes, so that the first send to each works.
    #[cfg(feature = "use-node")]
    for contact in &added.contacts {
        crate::api::prime_loaded_contact(contact).await;
    }
}

/// What a load added to the address book, and what the user must be told.
#[cfg(any(test, feature = "use-node", feature = "example-data"))]
#[derive(Debug, Default)]
struct Added {
    /// The contacts, as they are now shown.
    #[cfg_attr(not(any(test, feature = "use-node")), allow(dead_code))]
    contacts: Vec<Contact>,
    /// Names that more than one entry has.
    clashed: Vec<String>,
    /// Two contacts share a signing key and not the encryption key.
    conflicting: bool,
    /// Contacts the address book refused.
    rejected: usize,
}

#[cfg(any(test, feature = "use-node", feature = "example-data"))]
impl Added {
    fn notices(&self) -> Vec<String> {
        let mut texts = Vec::new();
        if !self.clashed.is_empty() {
            texts.push(format!(
                "Some contacts share a name ({}). Each is shown with the start of its address; rename them in Contacts.",
                self.clashed.join(", ")
            ));
        }
        if self.conflicting {
            texts.push("Two contacts have the same signing key with different encryption keys, so one may be forged. Sending to them is refused until you verify with the contact and delete the wrong entry in Contacts.".to_string());
        }
        if self.rejected > 0 {
            texts.push(format!(
                "{} stored contact(s) can't be used, because they carry the key of one of your identities. You can remove them in Contacts.",
                self.rejected
            ));
        }
        texts
    }
}

/// Add the loaded contacts the address book does not show yet. It only adds:
/// a contact already shown is as new as the stored one or newer (a change is
/// shown before it is stored), and one the user removed stays removed. So it
/// does not matter what the page changed during the load, or which of two
/// loads ends first.
#[cfg(any(test, feature = "use-node", feature = "example-data"))]
fn add_loaded(contacts: Vec<Contact>) -> Added {
    use super::address_book;
    let mut added = Added::default();
    let (own, new): (Vec<_>, Vec<_>) = contacts
        .into_iter()
        .filter(|c| !address_book::shows(c) && !address_book::was_removed(&c.ml_dsa_vk_bytes))
        .partition(|c| address_book::is_own_signing_key(&c.ml_dsa_vk_bytes));
    added.rejected = own.len();
    for contact in own {
        address_book::set_aside(contact);
    }
    // A contact already shown under one of the names gives it up too, or mail
    // to that name would go to whichever contact came first.
    for contact in &new {
        address_book::make_ambiguous(&contact.local_alias);
    }
    let (new, clashed) = disambiguate(new, |alias| {
        super::login::Identity::get_alias(alias).is_some()
            || address_book::holds_label(alias)
            || address_book::is_ambiguous_name(alias)
    });
    added.clashed = clashed;
    for contact in new {
        match address_book::load_contact(contact.clone()) {
            Ok(()) => {
                added.conflicting |= address_book::key_conflict(&contact.ml_dsa_vk_bytes);
                added.contacts.push(contact);
            }
            Err(e) => {
                crate::log::error(format!("address book rejected stored contact: {e}"), None);
                added.rejected += 1;
            }
        }
    }
    added
}

/// Every stored contact.
pub(crate) async fn load_all() -> Result<Vec<Contact>, CallError> {
    let items = ops::list_all_items(ItemKind::Contact, None).await?;
    Ok(items
        .iter()
        .filter_map(|item| {
            let contact = decode(&item.item, &item.body);
            if contact.is_none() {
                crate::log::error("skipping an unreadable stored contact", None);
            }
            contact
        })
        .collect())
}

/// Store `contact`, replacing what is stored for its address.
///
/// Saving a contact is the user asking for it to exist, so it is created
/// even if a deletion lands between this write's read and its put (another
/// tab removing it, or this page's own remove of a contact it is re-adding).
/// That is why this does not use `put_item_merged`, whose "existed, then
/// gone" rule is right for drafts and wrong here.
///
/// The name stored is the one the user gave ([`address_book::given_name`]),
/// not the clash label the contact may be shown under.
///
/// [`address_book::given_name`]: super::address_book::given_name
pub(crate) async fn save(contact: &Contact) -> Result<(), CallError> {
    save_as(
        contact,
        super::address_book::given_name(&contact.local_alias),
    )
    .await
}

async fn save_as(contact: &Contact, name: std::rc::Rc<str>) -> Result<(), CallError> {
    let item = item_for(&contact.ml_dsa_vk_bytes);
    store_replacing(
        encode(&Contact {
            local_alias: name,
            ..contact.clone()
        }),
        || ops::get_item(item.clone()),
        |body, generation| ops::put_item(item.clone(), body, generation),
    )
    .await
}

/// Write `body`, replacing whatever is stored, retrying a lost
/// compare-and-swap from a fresh read. An item deleted meanwhile reads as
/// absent and is created again (generation 0), never dropped. A stored
/// contact that cannot be read (`Unreadable`) is replaced: the write goes
/// with no expected generation, which is what the delegate takes as
/// "replace what cannot be read", and the user is told once.
async fn store_replacing<G, GF, P, PF>(
    body: Vec<u8>,
    mut get: G,
    mut put: P,
) -> Result<(), CallError>
where
    G: FnMut() -> GF,
    GF: std::future::Future<Output = Result<Option<freenet_mail_protocol::Item>, CallError>>,
    P: FnMut(Vec<u8>, Option<u64>) -> PF,
    PF: std::future::Future<Output = Result<u64, CallError>>,
{
    // From before the read, which the write's own count does not cover.
    let _in_flight = crate::pending_saves::begin();
    let mut attempt = 0;
    loop {
        let generation = match get().await {
            Ok(Some(stored)) if stored.body.as_slice() == body.as_slice() => return Ok(()),
            Ok(Some(stored)) => Some(stored.generation),
            Ok(None) => Some(0),
            Err(e) if ops::is_unreadable(&e) => {
                ops::notice_unreadable();
                None
            }
            Err(e) => return Err(e),
        };
        match put(body.clone(), generation).await {
            Ok(_) => return Ok(()),
            Err(e)
                if matches!(
                    e.code(),
                    Some(freenet_mail_protocol::FailureCode::Conflict { .. })
                ) && attempt < ops::MERGE_RETRIES =>
            {
                attempt += 1;
                ops::pause_ms(50 * 2u32.pow(attempt)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Remove the contact with verifying key `vk`. Absent is success.
pub(crate) async fn remove(vk: &[u8]) -> Result<(), CallError> {
    let item = item_for(vk);
    remove_with(
        || ops::get_item(item.clone()),
        |generation| ops::delete_item(item.clone(), generation),
    )
    .await
}

/// Delete what `get` reads. A contact that cannot be read (`Unreadable`) is
/// deleted all the same: the delegate removes an unreadable item without
/// comparing its generation, so the user can still get rid of it.
async fn remove_with<G, GF, D, DF>(get: G, delete: D) -> Result<(), CallError>
where
    G: FnOnce() -> GF,
    GF: std::future::Future<Output = Result<Option<freenet_mail_protocol::Item>, CallError>>,
    D: FnOnce(u64) -> DF,
    DF: std::future::Future<Output = Result<(), CallError>>,
{
    match get().await {
        Ok(Some(stored)) => delete(stored.generation).await,
        Ok(None) => Ok(()),
        Err(e) if ops::is_unreadable(&e) => delete(0).await,
        Err(e) => Err(e),
    }
}

/// Add `contact` to the address book and, only if it is accepted there,
/// persist it. The address book is what refuses a clash (an alias taken by
/// another contact or by one of your identities); persisting first stored a
/// contact the user was told was rejected, which a later load could let
/// claim the alias.
pub(crate) fn accept(contact: Contact) -> Result<(), String> {
    accept_with(contact, save_in_background)
}

fn accept_with(contact: Contact, persist: impl FnOnce(Contact)) -> Result<(), String> {
    super::address_book::insert_contact(contact.clone())?;
    persist(contact);
    Ok(())
}

/// Rename `contact` in the address book and store it. A refusal (a name that is
/// taken, say) is for the user to read, and changes nothing.
pub(crate) fn rename(contact: &Contact, new: &str) -> Result<(), String> {
    rename_with(contact, new, save_in_background)?;
    redraw();
    crate::v2::contacts::bump();
    Ok(())
}

fn rename_with(contact: &Contact, new: &str, persist: impl FnOnce(Contact)) -> Result<(), String> {
    persist(super::address_book::rename_contact(contact, new)?);
    Ok(())
}

/// Delete the stored record of a contact that carries an identity's own key
/// (`address_book::contacts_set_aside`). The identity is stored apart from it.
pub(crate) fn remove_set_aside(contact: &Contact) {
    remove_set_aside_with(contact, remove_in_background);
    redraw();
}

fn remove_set_aside_with(contact: &Contact, delete: impl FnOnce(String, Vec<u8>)) {
    super::address_book::forget_set_aside(&contact.ml_dsa_vk_bytes);
    delete(
        contact.local_alias.to_string(),
        contact.ml_dsa_vk_bytes.clone(),
    );
}

/// The label a stored contact is shown under when its alias clashes:
/// the alias plus the start of its address, which is what tells the
/// contacts apart.
pub(crate) fn clash_label(contact: &Contact) -> std::rc::Rc<str> {
    let addr = address_of(&contact.ml_dsa_vk_bytes);
    let prefix: String = addr.0[..3].iter().map(|b| format!("{b:02x}")).collect();
    format!("{}~{prefix}", contact.local_alias).into()
}

/// Stored contacts, made safe to load into the address book. A contact is
/// its address; its alias is a label, and stored contacts can share one
/// (stored before the address book's check ran, or carried over from older
/// data), or share one with your own identity (`taken`). Whichever loaded
/// first would take the alias, and mail addressed to it would go there, so
/// none of them keeps the bare alias: each is shown as `alias~<address>`
/// until the user renames it. Returns the contacts, in address order, and
/// the aliases that clashed.
pub(crate) fn disambiguate(
    mut contacts: Vec<Contact>,
    taken: impl Fn(&str) -> bool,
) -> (Vec<Contact>, Vec<String>) {
    contacts.sort_by_key(|c| address_of(&c.ml_dsa_vk_bytes).0);
    let mut uses: std::collections::HashMap<std::rc::Rc<str>, usize> =
        std::collections::HashMap::new();
    for c in &contacts {
        *uses.entry(c.local_alias.clone()).or_default() += 1;
    }
    let mut clashed: Vec<String> = Vec::new();
    // A clash label must not land on a name another contact keeps, on an
    // identity's name, or on a label already given out here: inserting it
    // would then fail and the contact would be dropped.
    let mut assigned: std::collections::HashSet<std::rc::Rc<str>> =
        std::collections::HashSet::new();
    for c in &mut contacts {
        if uses[&c.local_alias] > 1 || taken(&c.local_alias) {
            if !clashed.iter().any(|a| **a == *c.local_alias) {
                clashed.push(c.local_alias.to_string());
            }
            let original = c.local_alias.clone();
            c.local_alias = super::address_book::free_label_by(clash_label(c), |label| {
                uses.contains_key(label) || taken(label) || assigned.contains(label)
            });
            assigned.insert(c.local_alias.clone());
            super::address_book::note_relabelled(&c.local_alias, &original);
        }
    }
    (contacts, clashed)
}

/// A contact write waiting its turn.
enum Write {
    Save {
        contact: Contact,
        /// The name to store, settled when the save is queued: the clash that
        /// gave the contact its label may be over when the write starts.
        name: std::rc::Rc<str>,
    },
    Remove {
        alias: String,
    },
}

/// Writes for one contact, run strictly in the order the user made them.
/// Independent tasks could interleave: a remove landing after the save that
/// re-added the contact would delete what the user just added back.
struct KeyQueue<T> {
    pending: std::collections::HashMap<Vec<u8>, std::collections::VecDeque<T>>,
}

impl<T> KeyQueue<T> {
    fn new() -> Self {
        Self {
            pending: std::collections::HashMap::new(),
        }
    }

    /// Queue `op` for `key`. True when no writer is running for `key`, so
    /// the caller must start one.
    fn push(&mut self, key: Vec<u8>, op: T) -> bool {
        let queue = self.pending.entry(key).or_default();
        queue.push_back(op);
        queue.len() == 1
    }

    /// The next write for `key` once the current one (at the front) is done,
    /// or `None` when the queue is empty and the writer must stop.
    fn finish_and_next(&mut self, key: &[u8]) -> Option<&T> {
        let queue = self.pending.get_mut(key)?;
        queue.pop_front();
        if queue.is_empty() {
            self.pending.remove(key);
            return None;
        }
        self.pending.get(key).and_then(|q| q.front())
    }

    fn front(&self, key: &[u8]) -> Option<&T> {
        self.pending.get(key).and_then(|q| q.front())
    }
}

thread_local! {
    /// Each write with its count as a save in flight, held from when it is
    /// queued until it is done: the writer reads before it stores, and a
    /// reload then loses the write.
    static WRITES: std::cell::RefCell<KeyQueue<(Write, PendingSave)>> =
        std::cell::RefCell::new(KeyQueue::new());
}

/// Queue `write`; `true` when it is the first for its contact (so a writer
/// must be started).
fn queue_write(vk: &[u8], write: Write) -> bool {
    // The record goes, so its v2 notes go with it: the same key imported
    // again as a legacy contact must route by v1.
    if matches!(write, Write::Remove { .. }) {
        V2.with(|n| n.borrow_mut().remove(vk));
    }
    let in_flight = crate::pending_saves::begin();
    WRITES.with(|w| w.borrow_mut().push(vk.to_vec(), (write, in_flight)))
}

/// Queue a save of `contact` (see [`queue_write`]).
fn queue_save(contact: Contact) -> bool {
    let name = super::address_book::given_name(&contact.local_alias);
    queue_write(
        &contact.ml_dsa_vk_bytes.clone(),
        Write::Save { contact, name },
    )
}

fn start_writer(vk: Vec<u8>) {
    let _task = dioxus::core::spawn_forever(run_writes(vk));
}

/// Run the writes queued for `vk`, in order, until none is left.
async fn run_writes(vk: Vec<u8>) {
    loop {
        // Take what to do without holding the borrow across an await.
        let op = WRITES.with(|w| {
            w.borrow().front(&vk).map(|(op, _)| match op {
                Write::Save { contact, name } => Write::Save {
                    contact: contact.clone(),
                    name: name.clone(),
                },
                Write::Remove { alias } => Write::Remove {
                    alias: alias.clone(),
                },
            })
        });
        match op {
            Some(Write::Save { contact, name }) => {
                if let Err(e) = save_as(&contact, name).await {
                    report(
                        &format!("Couldn't save contact {}", contact.local_alias),
                        &e,
                    );
                }
            }
            Some(Write::Remove { alias }) => {
                if let Err(e) = remove(&vk).await {
                    report(&format!("Couldn't remove contact {alias}"), &e);
                }
            }
            None => return,
        }
        if WRITES.with(|w| w.borrow_mut().finish_and_next(&vk).is_none()) {
            return;
        }
    }
}

/// Persist `contact` in the background, after any earlier write for the
/// same contact, reporting a failure.
pub(crate) fn save_in_background(contact: Contact) {
    let vk = contact.ml_dsa_vk_bytes.clone();
    if queue_save(contact) {
        start_writer(vk);
    }
}

/// Remove a contact in the background, after any earlier write for the same
/// contact, reporting a failure.
pub(crate) fn remove_in_background(alias: String, vk: Vec<u8>) {
    if queue_write(&vk, Write::Remove { alias }) {
        start_writer(vk);
    }
}

fn report(what: &str, e: &CallError) {
    crate::log::error(format!("{what}: {e}"), None);
    crate::toast::push_toast_detached(report_text(what, e), crate::toast::ToastLevel::Error);
}

/// The user-facing text for a failed contact write: a reached storage limit
/// says so rather than hiding behind a bare "couldn't save".
fn report_text(what: &str, e: &CallError) -> String {
    match e {
        CallError::Unknown(_) => format!("{what}: no answer from your node"),
        CallError::Failed(_) => match crate::mail_delegate::cap_reached_text(&e.to_string()) {
            Some(cap) => format!("{what}: {cap}"),
            None => what.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::address_book;
    use super::*;

    fn contact(vk: Vec<u8>) -> Contact {
        StoredContactKeys {
            ml_dsa_vk_bytes: vk,
            ml_kem_ek_bytes: vec![2; 1184],
            suggested_alias: Some("bob".into()),
            verified: true,
            required_tier: freenet_mail_wire_v1::aft::Tier::Min10,
            max_age_secs: 7,
            inbox_wasm_hash: Some("hash".into()),
        }
        .into_contact("Bob".into(), "from work".into())
    }

    fn named(byte: u8, alias: &str) -> Contact {
        let mut c = contact(vec![byte; 1952]);
        c.local_alias = alias.into();
        c.suggested_alias = None;
        c
    }

    fn shown_names() -> Vec<String> {
        address_book::all_contacts()
            .iter()
            .map(|c| c.local_alias.to_string())
            .collect()
    }

    fn labelled(contact: &Contact) -> String {
        clash_label(contact).to_string()
    }

    /// A load brings a second "bob". The first, already shown under the bare
    /// name, must give it up: were it left there, mail to "bob" would go to
    /// whichever contact came first. What the page knows about it is kept.
    #[test]
    fn a_loaded_contact_and_a_shown_one_with_its_name_both_lose_the_name() {
        address_book::clear_for_test();
        let (stored, mut first, second) =
            (named(0x81, "bob"), named(0x81, "bob"), named(0x82, "bob"));
        assert!(add_loaded(vec![stored.clone()]).notices().is_empty());
        assert_eq!(shown_names(), ["bob"]);
        // Edited on this page while the load ran.
        first.description = "edited".into();
        address_book::insert_contact(first.clone()).unwrap();

        let added = add_loaded(vec![stored, second.clone()]);
        assert_eq!(added.clashed, ["bob"]);
        assert_eq!((added.contacts.len(), added.rejected), (1, 0));
        let mut labels = [labelled(&first), labelled(&second)];
        labels.sort();
        assert_eq!(shown_names(), labels, "each once, neither as bob");
        assert!(address_book::lookup("bob").is_none());
        let shown = address_book::contact_by_vk(&first.ml_dsa_vk_bytes).unwrap();
        assert_eq!(shown.description, "edited");
        address_book::clear_for_test();
    }

    /// Two contacts share "bob", and one is stored under its label, as
    /// unreleased builds stored a contact the user verified. A later load,
    /// which finds one "bob" stored, must not give the name to the other; nor
    /// to a third that arrives.
    #[test]
    fn a_later_load_does_not_give_an_ambiguous_name_to_one_of_its_contacts() {
        address_book::clear_for_test();
        let (first, second) = (named(0x83, "bob"), named(0x84, "bob"));
        add_loaded(vec![first.clone(), second.clone()]);
        let names = shown_names();
        let mut verified = first.clone();
        verified.local_alias = clash_label(&first);
        address_book::insert_contact(verified.clone()).unwrap();

        let added = add_loaded(vec![verified.clone(), second.clone()]);
        assert!(added.contacts.is_empty() && added.notices().is_empty());
        assert_eq!(shown_names(), names);

        let third = named(0x85, "bob");
        add_loaded(vec![verified, second, third.clone()]);
        assert!(address_book::lookup("bob").is_none());
        assert!(shown_names().contains(&labelled(&third)));
        address_book::clear_for_test();
    }

    /// The delegate still held the contact when the load read it.
    #[test]
    fn a_load_does_not_bring_back_a_removed_contact() {
        address_book::clear_for_test();
        let gone = named(0x86, "bob");
        set_v2_notes(&gone.ml_dsa_vk_bytes, V2Notes::default());
        let stored = encode(&gone);
        add_loaded(vec![gone.clone()]);
        address_book::remove_contact("bob");
        V2.with(|n| n.borrow_mut().remove(&gone.ml_dsa_vk_bytes));

        let read = decode(&item_for(&gone.ml_dsa_vk_bytes), &stored).unwrap();
        assert!(v2_notes(&gone.ml_dsa_vk_bytes).is_none());
        assert!(add_loaded(vec![read]).contacts.is_empty());
        assert!(shown_names().is_empty());

        // Adding it again is the user's choice, and holds.
        address_book::insert_contact(gone.clone()).unwrap();
        add_loaded(vec![gone]);
        assert_eq!(shown_names(), ["bob"]);
        address_book::clear_for_test();
    }

    /// Two entries had one signing key, and the user deleted the forged one.
    /// The stored record can still be the forged one's when a load reads it.
    #[test]
    fn a_load_does_not_bring_back_the_deleted_side_of_a_key_conflict() {
        address_book::clear_for_test();
        let kept = named(0x87, "bob");
        let mut forged = named(0x87, "mallory");
        forged.ml_kem_ek_bytes = vec![9; 1184];
        assert!(add_loaded(vec![kept, forged.clone()]).conflicting);
        address_book::remove_contact("mallory");
        add_loaded(vec![forged]);
        assert_eq!(shown_names(), ["bob"]);
        address_book::clear_for_test();
    }

    /// A stored contact with an identity's own key is refused without taking a
    /// label, which would make the identity's name ambiguous for good.
    #[test]
    fn a_loaded_contact_with_an_identitys_key_is_refused_and_leaves_no_label() {
        address_book::clear_for_test();
        let info = freenet_mail_protocol::IdentityInfo {
            addr: freenet_mail_protocol::Addr([44; 24]),
            vk: crate::test_util::real_vk_bytes(44).into(),
            ek: vec![44; 1184].into(),
            alias: "me".into(),
            description: String::new(),
            confirmed: true,
            generation: 1,
        };
        let me = super::super::login::Identity::from_info(&info, crate::app::UserId::new());
        address_book::register_identity(&me);
        let mut own = named(0, "me");
        own.ml_dsa_vk_bytes = me.ml_dsa_vk_bytes();
        let added = add_loaded(vec![own.clone()]);
        assert_eq!((added.contacts.len(), added.rejected), (0, 1));
        assert!(added.clashed.is_empty());
        assert!(!address_book::is_ambiguous_name("me"));
        // The user is told once, not at every load.
        assert!(add_loaded(vec![own.clone()]).notices().is_empty());
        assert_eq!(address_book::contacts_set_aside(), [own.clone()]);
        // Deleted by the user, its record goes, and a load that read it before
        // does not bring it back.
        let mut deleted = None;
        remove_set_aside_with(&own, |_, vk| deleted = Some(vk));
        assert_eq!(deleted.as_ref(), Some(&own.ml_dsa_vk_bytes));
        add_loaded(vec![own]);
        assert!(address_book::contacts_set_aside().is_empty());
        address_book::clear_for_test();
    }

    /// The startup load can still be retrying when the migration's load
    /// begins and ends. What it read may lack what the other showed.
    #[test]
    fn two_loads_show_the_same_whichever_ends_first() {
        let early = || vec![named(0x88, "bob")];
        let late = || vec![named(0x88, "bob"), named(0x89, "bob"), named(0x8a, "carol")];
        address_book::clear_for_test();
        add_loaded(early());
        add_loaded(late());
        let in_order = shown_names();
        address_book::clear_for_test();
        add_loaded(late());
        add_loaded(early());
        assert_eq!(shown_names(), in_order);
        assert_eq!(in_order.len(), 3);
        address_book::clear_for_test();
    }

    /// Reading a contact's stored record does not undo the v2 notes the page
    /// has written since.
    #[test]
    fn a_load_does_not_put_back_older_v2_notes() {
        let c = contact(vec![0x8b; 1952]);
        let vk = &c.ml_dsa_vk_bytes;
        let notes = |label: &str| V2Notes {
            label: Some(label.into()),
            invited: Vec::new(),
        };
        set_v2_notes(vk, notes("old"));
        let stored = encode(&c);
        set_v2_notes(vk, notes("new"));
        decode(&item_for(vk), &stored).unwrap();
        assert_eq!(v2_notes(vk), Some(notes("new")));
        V2.with(|n| n.borrow_mut().remove(vk));
        decode(&item_for(vk), &stored).unwrap();
        assert_eq!(v2_notes(vk), Some(notes("old")), "read when it has none");
        V2.with(|n| n.borrow_mut().remove(vk));
    }

    /// What the migration calls once it has written contacts: they are in the
    /// address book with no page load.
    #[cfg(all(feature = "local-delegate", not(feature = "use-node")))]
    #[test]
    fn contacts_stored_since_startup_are_shown_by_another_load() {
        use futures::executor::block_on;
        address_book::clear_for_test();
        block_on(load_and_report());
        let c = named(0x8c, "moved over");
        block_on(save(&c)).unwrap();
        assert!(!shown_names().contains(&"moved over".to_string()));
        block_on(load_and_report());
        assert!(shown_names().contains(&"moved over".to_string()));
        block_on(remove(&c.ml_dsa_vk_bytes)).unwrap();
        address_book::clear_for_test();
    }

    /// Writes for one contact run in the order they were made; a writer is
    /// started only for the first, and stops when the queue drains.
    #[test]
    fn contact_writes_run_in_the_order_they_were_made() {
        let mut q: KeyQueue<&str> = KeyQueue::new();
        let k = b"bob".to_vec();
        assert!(
            q.push(k.clone(), "remove"),
            "the first write starts a writer"
        );
        assert!(!q.push(k.clone(), "save"), "a later one waits its turn");
        assert!(
            q.push(b"carol".to_vec(), "save"),
            "other contacts are independent"
        );
        assert_eq!(q.front(&k), Some(&"remove"));
        assert_eq!(q.finish_and_next(&k), Some(&"save"));
        assert_eq!(q.finish_and_next(&k), None, "drained: the writer stops");
        assert!(
            q.push(k.clone(), "save"),
            "and the next write starts a new one"
        );
    }

    /// A contact deleted between a save's read and its put (another tab's
    /// remove, or this page's remove of a contact it re-adds) is created
    /// again. The earlier merged-write path took "existed, then gone" as a
    /// reason to stop, so the re-added contact was silently not stored.
    #[test]
    fn a_save_racing_a_delete_still_stores_the_contact() {
        use freenet_mail_protocol::{Failure, FailureCode, Item};
        use futures::executor::block_on;
        use std::cell::RefCell;
        let item = item_for(&[7; 1952]);
        let stored: RefCell<Option<Item>> = RefCell::new(Some(Item {
            item: item.clone(),
            body: serde_bytes::ByteBuf::from(b"old".to_vec()),
            generation: 4,
        }));
        let reads = RefCell::new(0);
        let get = || {
            *reads.borrow_mut() += 1;
            let now = stored.borrow().clone();
            // Right after the first read, the contact is deleted.
            if *reads.borrow() == 1 {
                *stored.borrow_mut() = None;
            }
            async move { Ok(now) }
        };
        let put = |body: Vec<u8>, expected: Option<u64>| {
            let current = stored.borrow().as_ref().map_or(0, |i| i.generation);
            let expected = expected.expect("a readable contact is written by generation");
            let result = if current == expected {
                *stored.borrow_mut() = Some(Item {
                    item: item.clone(),
                    body: serde_bytes::ByteBuf::from(body),
                    generation: expected + 1,
                });
                Ok(expected + 1)
            } else {
                Err(CallError::Failed(Failure {
                    code: FailureCode::Conflict {
                        current_gen: current,
                    },
                    detail: String::new(),
                }))
            };
            async move { result }
        };
        block_on(store_replacing(b"new".to_vec(), get, put)).unwrap();
        assert_eq!(
            stored.borrow().as_ref().map(|i| i.body.to_vec()),
            Some(b"new".to_vec()),
            "the contact is stored, not dropped"
        );
    }

    fn unreadable() -> CallError {
        use freenet_mail_protocol::{Failure, FailureCode};
        CallError::Failed(Failure {
            code: FailureCode::Unreadable,
            detail: String::new(),
        })
    }

    /// A stored contact that cannot be read is replaced by a save (the
    /// write goes with no expected generation), instead of every save
    /// failing for good.
    #[test]
    fn saving_a_contact_that_cannot_be_read_replaces_it() {
        use futures::executor::block_on;
        use std::cell::RefCell;
        let written = RefCell::new(None);
        let get = || async { Err(unreadable()) };
        let put = |body: Vec<u8>, expected: Option<u64>| {
            *written.borrow_mut() = Some((body, expected));
            async { Ok(1) }
        };
        block_on(store_replacing(b"new".to_vec(), get, put)).unwrap();
        assert_eq!(*written.borrow(), Some((b"new".to_vec(), None)));
    }

    /// A stored contact that cannot be read is still deleted by a remove.
    #[test]
    fn removing_a_contact_that_cannot_be_read_deletes_it() {
        use futures::executor::block_on;
        use std::cell::RefCell;
        let deleted = RefCell::new(false);
        let get = || async { Err(unreadable()) };
        let delete = |_generation: u64| {
            *deleted.borrow_mut() = true;
            async { Ok(()) }
        };
        block_on(remove_with(get, delete)).unwrap();
        assert!(*deleted.borrow(), "an unreadable contact must be removable");
    }

    /// A contact write refused at the contact cap says the limit was reached
    /// (it used to be a bare "couldn't save"), and other failures stay bare.
    /// Also pins that `CallError`'s text starts a failure with its code,
    /// which `cap_reached_text` reads.
    #[test]
    fn a_full_address_book_is_reported_as_a_reached_limit() {
        use freenet_mail_protocol::{Failure, FailureCode};
        let cap = CallError::Failed(Failure {
            code: FailureCode::CapReached,
            detail: "too many items of this kind".into(),
        });
        assert!(cap.to_string().starts_with("CapReached:"), "{cap}");
        let text = report_text("Couldn't save the contact", &cap);
        assert!(text.contains("storage limit"), "{text}");
        let other = CallError::Failed(Failure {
            code: FailureCode::BadInput,
            detail: "x".into(),
        });
        assert_eq!(
            report_text("Couldn't save the contact", &other),
            "Couldn't save the contact"
        );
    }

    #[test]
    fn a_contact_round_trips_through_its_record() {
        let c = contact(vec![1; 1952]);
        let item = item_for(&c.ml_dsa_vk_bytes);
        let back = decode(&item, &encode(&c)).unwrap();
        assert_eq!(back.local_alias, c.local_alias);
        assert_eq!(back.description, c.description);
        assert_eq!(back.ml_dsa_vk_bytes, c.ml_dsa_vk_bytes);
        assert_eq!(back.ml_kem_ek_bytes, c.ml_kem_ek_bytes);
        assert_eq!(back.suggested_alias, c.suggested_alias);
        assert!(back.verified);
        assert_eq!(back.max_age_secs, 7);
        assert_eq!(back.inbox_wasm_hash.as_deref(), Some("hash"));
    }

    /// A contact the address book refuses is never persisted.
    #[test]
    fn a_rejected_contact_is_not_persisted() {
        let mut persisted = Vec::new();
        let mut first = contact(vec![11; 1952]);
        first.local_alias = "acc-bob".into();
        accept_with(first, |c| persisted.push(c)).unwrap();
        let mut clash = contact(vec![12; 1952]);
        clash.local_alias = "acc-bob".into();
        assert!(accept_with(clash, |c| persisted.push(c)).is_err());
        assert_eq!(persisted.len(), 1, "only the accepted contact is saved");
        assert_eq!(persisted[0].ml_dsa_vk_bytes, vec![11; 1952]);
    }

    #[test]
    fn clashing_stored_contacts_are_all_relabelled_never_routed_by_load_order() {
        let mut a = contact(vec![21; 1952]);
        a.local_alias = "bob".into();
        let mut b = contact(vec![22; 1952]);
        b.local_alias = "bob".into();
        let mut own = contact(vec![23; 1952]);
        own.local_alias = "me".into();
        let mut fine = contact(vec![24; 1952]);
        fine.local_alias = "carol".into();
        for order in [
            vec![a.clone(), b.clone(), own.clone(), fine.clone()],
            vec![fine.clone(), own.clone(), b.clone(), a.clone()],
        ] {
            let (out, clashed) = disambiguate(order, |alias| alias == "me");
            let labels: Vec<String> = out.iter().map(|c| c.local_alias.to_string()).collect();
            assert!(
                !labels.iter().any(|l| l == "bob" || l == "me"),
                "{labels:?}"
            );
            assert!(labels.contains(&"carol".to_string()));
            assert_eq!(clashed, vec!["bob".to_string(), "me".to_string()]);
            // The same contact gets the same label whatever the load order.
            let label_of = |vk: &[u8]| {
                out.iter()
                    .find(|c| c.ml_dsa_vk_bytes == vk)
                    .map(|c| c.local_alias.to_string())
                    .unwrap()
            };
            assert_eq!(label_of(&a.ml_dsa_vk_bytes), clash_label(&a).to_string());
            assert_ne!(label_of(&a.ml_dsa_vk_bytes), label_of(&b.ml_dsa_vk_bytes));
        }
    }

    /// Load `contacts` into an empty address book, as opening the page does.
    #[cfg(all(feature = "local-delegate", not(feature = "use-node")))]
    fn load_afresh(contacts: Vec<Contact>) -> Vec<Contact> {
        address_book::clear_for_test();
        add_loaded(contacts).contacts
    }

    /// Two contacts are named "bob" and the user verifies one, which saves it.
    /// Were its clash label saved as its name, the next load would find one
    /// "bob", the unverified one, and send it the mail addressed to "bob".
    #[cfg(all(feature = "local-delegate", not(feature = "use-node")))]
    #[test]
    fn saving_a_relabelled_contact_keeps_the_name_the_user_gave() {
        use futures::executor::block_on;
        let (mut a, b) = (named(0x91, "bob"), named(0x92, "bob"));
        a.verified = false;
        let stored = || -> Vec<Contact> {
            let mut all = block_on(load_all()).unwrap();
            all.retain(|c| {
                [&a, &b]
                    .iter()
                    .any(|x| x.ml_dsa_vk_bytes == c.ml_dsa_vk_bytes)
            });
            all
        };
        block_on(save(&a)).unwrap();
        block_on(save(&b)).unwrap();
        load_afresh(stored());
        assert!(address_book::lookup("bob").is_none());

        let shown = address_book::contact_by_vk(&a.ml_dsa_vk_bytes).unwrap();
        assert_eq!(shown.local_alias, clash_label(&a));
        let verified = address_book::mark_verified(&shown).unwrap();
        accept_with(verified, |c| block_on(save(&c)).unwrap()).unwrap();

        load_afresh(stored());
        assert!(
            address_book::lookup("bob").is_none(),
            "mail to bob would go to the contact the user did not verify"
        );
        let shown = address_book::contact_by_vk(&a.ml_dsa_vk_bytes).unwrap();
        assert!(shown.verified);
        assert_eq!(shown.local_alias, clash_label(&a), "one label, not two");

        // A name the user gave is stored as it is, whatever its shape.
        let work = named(0x91, "bob~work");
        address_book::clear_for_test();
        block_on(save(&work)).unwrap();
        assert!(stored().iter().any(|c| &*c.local_alias == "bob~work"));
        for c in [&a, &b] {
            block_on(remove(&c.ml_dsa_vk_bytes)).unwrap();
        }
    }

    /// What the clash warning asks for. Renaming one of two contacts named
    /// "bob" gives the other its name back, at once and after a reload, and
    /// neither loses its verification.
    #[cfg(all(feature = "local-delegate", not(feature = "use-node")))]
    #[test]
    fn renaming_one_of_two_contacts_with_a_name_settles_the_clash() {
        use futures::executor::block_on;
        let (a, b) = (named(0x96, "bob"), named(0x97, "bob"));
        let stored = || -> Vec<Contact> {
            let mut all = block_on(load_all()).unwrap();
            all.retain(|c| [&a, &b].iter().any(|x| address_book::same_contact(x, c)));
            all
        };
        for c in [&a, &b] {
            block_on(save(c)).unwrap();
        }
        load_afresh(stored());
        let shown = address_book::contact_by_vk(&a.ml_dsa_vk_bytes).unwrap();
        assert_eq!(shown.local_alias, clash_label(&a));

        rename_with(&shown, " robert ", |c| block_on(save(&c)).unwrap()).unwrap();
        let settled = || {
            assert_eq!(shown_names(), ["bob", "robert"]);
            for (name, contact) in [("robert", &a), ("bob", &b)] {
                let found = address_book::lookup(name).unwrap();
                assert_eq!(found.ml_dsa_vk_bytes, contact.ml_dsa_vk_bytes, "{name}");
                assert!(found.verified);
            }
            assert!(!address_book::is_ambiguous_name("bob"));
        };
        settled();
        assert!(load_afresh(stored()).len() == 2);
        settled();
        address_book::clear_for_test();
        for c in [&a, &b] {
            block_on(remove(&c.ml_dsa_vk_bytes)).unwrap();
        }
    }

    /// A refused rename changes nothing and stores nothing.
    #[test]
    fn a_refused_rename_changes_nothing() {
        address_book::clear_for_test();
        let (carol, dave) = (named(0x98, "carol"), named(0x99, "dave"));
        let (bob, other_bob) = (named(0x9a, "bob"), named(0x9b, "bob"));
        add_loaded(vec![carol.clone(), dave.clone(), bob, other_bob]);
        let before = shown_names();
        for (name, why) in [
            ("  ", "empty"),
            ("dave", "another contact"),
            // Nobody is shown as "bob", and carol must not be: mail meant for
            // either of them would go to her.
            ("bob", "other contacts share"),
        ] {
            let refusal = rename_with(&carol, name, |_| panic!("stored")).unwrap_err();
            assert!(refusal.contains(why), "{refusal}");
        }
        assert_eq!(shown_names(), before);

        // Two contacts with one signing key share one stored record: saving
        // one would replace the other.
        let mut forged = named(0x98, "mallory");
        forged.ml_kem_ek_bytes = vec![9; 1184];
        address_book::load_contact(forged).unwrap();
        let refusal = rename_with(&carol, "caroline", |_| panic!("stored")).unwrap_err();
        assert!(refusal.contains("may be forged"), "{refusal}");

        address_book::remove_contact("dave");
        let refusal = rename_with(&dave, "david", |_| panic!("stored")).unwrap_err();
        assert!(refusal.contains("no longer"), "{refusal}");
        address_book::clear_for_test();
    }

    /// The name to store is settled when the save is queued: deleting the
    /// other "bob" ends the clash, and with it the record of what the label
    /// stood for, possibly before the write starts.
    #[cfg(all(feature = "local-delegate", not(feature = "use-node")))]
    #[test]
    fn a_queued_save_keeps_the_given_name_when_the_clash_ends_first() {
        use futures::executor::block_on;
        WRITES.with(|w| *w.borrow_mut() = KeyQueue::new());
        let shown = load_afresh(vec![named(0x93, "bob"), named(0x94, "bob")]);
        let vk = shown[0].ml_dsa_vk_bytes.clone();
        queue_save(shown[0].clone());
        address_book::remove_contact(&shown[1].local_alias);
        assert!(address_book::lookup("bob").is_some());
        block_on(run_writes(vk.clone()));
        let stored = block_on(load_all()).unwrap();
        let saved = stored.iter().find(|c| c.ml_dsa_vk_bytes == vk).unwrap();
        assert_eq!(&*saved.local_alias, "bob");
        block_on(remove(&vk)).unwrap();
        address_book::clear_for_test();
    }

    /// "Add a contact" saves without the queue, and a save reads what is
    /// stored before it writes: that read counts as pending too, or a reload
    /// during it loses a contact the page already shows, without a warning.
    #[test]
    fn a_save_is_counted_as_pending_while_it_reads_what_is_stored() {
        use futures::executor::block_on;
        let before = crate::pending_saves::pending();
        let get = || async {
            assert_eq!(crate::pending_saves::pending(), before + 1);
            Ok(None)
        };
        block_on(store_replacing(b"new".to_vec(), get, |_, _| async {
            Ok(1)
        }))
        .unwrap();
        assert_eq!(crate::pending_saves::pending(), before, "answered");
    }

    /// A contact write counts as pending from when it is queued. The writer
    /// first reads what is stored, and a reload during that read lost a contact
    /// just imported, while the page said nothing was in flight.
    #[cfg(all(feature = "local-delegate", not(feature = "use-node")))]
    #[test]
    fn a_contact_write_is_counted_as_pending_from_when_it_is_queued() {
        use futures::executor::block_on;
        let before = crate::pending_saves::pending();
        let c = named(0x95, "queued");
        let vk = c.ml_dsa_vk_bytes.clone();
        assert!(queue_save(c));
        assert_eq!(crate::pending_saves::pending(), before + 1);
        let remove = Write::Remove {
            alias: "queued".into(),
        };
        assert!(!queue_write(&vk, remove));
        assert_eq!(crate::pending_saves::pending(), before + 2);
        block_on(run_writes(vk));
        assert_eq!(crate::pending_saves::pending(), before, "both answered");
    }

    /// What shows contacts redraws when a load ends, in the inbox (which reads
    /// the generation) as in Contacts.
    #[test]
    fn a_load_redraws_what_shows_contacts() {
        use dioxus::prelude::*;
        fn app() -> Element {
            rsx! {}
        }
        let mut dom = VirtualDom::new(app);
        dom.rebuild_in_place();
        dom.in_scope(ScopeId::ROOT, || {
            let login = Signal::new(crate::app::login::LoginController::new());
            let ab_gen = crate::app::AddressBookGen(Signal::new(0));
            set_view(login, ab_gen);
            redraw();
            assert_eq!(*ab_gen.0.peek(), 1);
            assert!(login.peek().updated);
            VIEW.with(|v| v.set(None));
        });
    }

    #[test]
    fn a_record_under_another_address_is_refused() {
        let c = contact(vec![1; 1952]);
        let elsewhere = item_for(&[3; 1952]);
        assert!(decode(&elsewhere, &encode(&c)).is_none());
    }

    #[test]
    fn the_item_id_is_the_contacts_address() {
        let vk = vec![5; 1952];
        let item = item_for(&vk);
        assert_eq!(item.kind, ItemKind::Contact);
        assert_eq!(item.owner, None);
        assert_eq!(item.id, address_of(&vk).0.to_vec());
    }

    #[cfg(all(feature = "local-delegate", not(feature = "use-node")))]
    #[test]
    fn contacts_save_load_and_remove_through_the_delegate() {
        use futures::executor::block_on;
        let c = contact(vec![6; 1952]);
        block_on(save(&c)).unwrap();
        // Saving the same contact again writes nothing new.
        block_on(save(&c)).unwrap();
        let loaded = block_on(load_all()).unwrap();
        assert!(
            loaded
                .iter()
                .any(|l| l.ml_dsa_vk_bytes == c.ml_dsa_vk_bytes)
        );
        block_on(remove(&c.ml_dsa_vk_bytes)).unwrap();
        block_on(remove(&c.ml_dsa_vk_bytes)).unwrap();
        let loaded = block_on(load_all()).unwrap();
        assert!(
            loaded
                .iter()
                .all(|l| l.ml_dsa_vk_bytes != c.ml_dsa_vk_bytes)
        );
    }

    /// Removing the last contact for a key clears its v2 notes, so the same
    /// key imported again as a legacy contact is not routed by v2.
    #[test]
    fn removing_a_contact_clears_its_v2_notes() {
        let vk = vec![77; 1952];
        set_v2_notes(&vk, V2Notes::default());
        assert!(v2_notes(&vk).is_some());
        queue_write(
            &vk,
            Write::Remove {
                alias: "Bob".into(),
            },
        );
        assert!(v2_notes(&vk).is_none());
    }
}
