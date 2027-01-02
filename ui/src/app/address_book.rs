//! Local address book — single owner of all alias→entry mappings.
//!
//! Public surface:
//!   - `lookup(alias)` → `Option<Recipient>` — used by the compose picker
//!   - `insert_contact(alias, contact)` / `remove_contact(alias)` — mutators
//!   - `ContactCard` — wire format for sharing / importing contacts
//!   - `fingerprint_words(vk, ek)` — 6-word BIP-39-like fingerprint

use std::{cell::RefCell, collections::HashMap, rc::Rc, sync::OnceLock};

use freenet_mail_wire_v1::aft::Tier;
use freenet_mail_wire_v1::inbox::{DEFAULT_MAX_AGE_SECS, Inbox as InboxState};
use freenet_stdlib::prelude::blake3;
use ml_dsa::{MlDsa65, VerifyingKey as MlDsaVerifyingKey};
use ml_kem::{EncapsulationKey, MlKem768};
use serde::{Deserialize, Serialize};

use crate::app::login::Identity;

/// BIP-39 English wordlist (2048 words). Source: bitcoin/bips repo,
/// `bip-0039/english.txt`. Public domain — no attribution required.
const BIP39_WORDS: &str = include_str!("bip39_english.txt");

fn wordlist() -> &'static [&'static str] {
    static WORDLIST: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDLIST.get_or_init(|| BIP39_WORDS.split_whitespace().collect())
}

/// Six-word fingerprint over `BLAKE3(vk_bytes || ek_bytes)`.
///
/// 66 bits of entropy (six 11-bit indices into the BIP-39 English
/// wordlist). Adequate for casual verbal confirmation; not a substitute
/// for a full key fingerprint.
pub fn fingerprint_words(vk_bytes: &[u8], ek_bytes: &[u8]) -> [&'static str; 6] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(vk_bytes);
    hasher.update(ek_bytes);
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();

    let wl = wordlist();
    debug_assert_eq!(wl.len(), 2048);

    // Pack the first 12 bytes as a u128 (big-endian) so we can pull six
    // 11-bit windows with shift+mask. 6×11 = 66 bits; the low 30 bits of
    // the u128 are unused.
    let mut packed = [0u8; 16];
    packed[..12].copy_from_slice(&bytes[..12]);
    let n = u128::from_be_bytes(packed);
    let mut out = [""; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = 128 - 11 * (i + 1);
        *slot = wl[((n >> shift) & 0x7FF) as usize];
    }
    out
}

// ── Wire format ───────────────────────────────────────────────────────────────

/// Paste-friendly contact card exchanged out-of-band (text, QR, etc.).
/// Carries the bs58-encoded inbox `ContractInstanceId` — the recipient's
/// pubkeys are fetched from the inbox contract state at import time, not
/// embedded in the card.
///
/// Neither `suggested_alias` nor `suggested_description` are authoritative —
/// the recipient chooses their own local label.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ContactCard {
    pub version: u32,
    pub inbox_address: String,
    pub suggested_alias: Option<String>,
    pub suggested_description: Option<String>,
}

/// Default AFT tier for `StoredContactKeys` rows that pre-date the
/// `required_tier` field. Must match `IdentityAftPrefs::default().required_tier`
/// so the AFT delegate does not mint at a stale default.
fn default_tier() -> Tier {
    Tier::Min10
}

fn default_max_age_secs() -> u64 {
    DEFAULT_MAX_AGE_SECS
}

impl ContactCard {
    pub const VERSION: u32 = 3;

    /// Returns the bare bs58 inbox address. No URI prefix, no base64 over
    /// JSON — a ContactCard is the address plus optional local metadata,
    /// and it's the address users actually share.
    pub fn encode(&self) -> String {
        self.inbox_address.clone()
    }

    /// Parse a pasted address into a `ContactCard`. Accepts the bare
    /// bs58-encoded `ContractInstanceId`. Re-normalizes through
    /// `ContractInstanceId`'s codec so the stored address is canonical
    /// (whitespace stripped, length validated by the stdlib).
    pub fn decode(input: &str) -> Result<Self, String> {
        use std::str::FromStr;
        let trimmed = input.trim();
        let id = freenet_stdlib::prelude::ContractInstanceId::from_str(trimmed)
            .map_err(|e| format!("invalid inbox address: {e}"))?;
        Ok(Self {
            version: Self::VERSION,
            inbox_address: id.encode(),
            suggested_alias: None,
            suggested_description: None,
        })
    }

    pub fn from_identity(identity: &Identity) -> Self {
        let inbox_address = identity_inbox_address(identity)
            .unwrap_or_else(|e| format!("<address derivation error: {e}>"));
        Self {
            version: Self::VERSION,
            inbox_address,
            suggested_alias: Some(identity.alias.to_string()),
            suggested_description: if identity.description.is_empty() {
                None
            } else {
                Some(identity.description.clone())
            },
        }
    }
}

/// What Share gives for `identity`: its address and, on a second line, the six
/// words its contact compares. Both "Add a contact" and "Import contact" take
/// it whole.
pub(crate) fn share_text(identity: &Identity) -> String {
    share_text_in(crate::v2::V1_SEND, identity)
}

fn share_text_in(v1_send: bool, identity: &Identity) -> String {
    // The tests' v1 sender reaches people by their v0.2.x address.
    let address = if v1_send {
        ContactCard::from_identity(identity).encode()
    } else {
        crate::address::own_address(&identity.alias, &identity.addr.0)
    };
    let words = fingerprint_words(&identity.ml_dsa_vk_bytes(), &identity.ml_kem_ek_bytes());
    format!("{address}\nverify: {}", words.join("-"))
}

/// Compute the bs58-encoded inbox `ContractInstanceId` for the given
/// identity. Goes through `inbox_key_for` so the derivation stays in
/// lockstep with the send path and the contract id check in
/// `is_contact_inbox_key`.
pub fn identity_inbox_address(identity: &Identity) -> Result<String, String> {
    use crate::inbox::inbox_key_for;
    let vk = vk_from_bytes(&identity.ml_dsa_vk_bytes())?;
    let key = inbox_key_for(&vk).map_err(|e| format!("derive inbox key: {e}"))?;
    Ok(key.id().encode())
}

// ── Storage types ─────────────────────────────────────────────────────────────

/// A contact whose public keys were imported via a `ContactCard`.
#[derive(Clone, Debug, PartialEq)]
pub struct Contact {
    pub local_alias: Rc<str>,
    /// The alias the sender chose for themselves on their shared card
    /// (`ContactCard.suggested_alias`). Retained so the To field can
    /// still resolve the contact when the importer relabelled them with
    /// a different `local_alias` but types the name the *sender*
    /// advertised. `None` for cards with no suggested alias or contacts
    /// imported before this field shipped.
    pub suggested_alias: Option<Rc<str>>,
    pub description: String,
    pub ml_dsa_vk_bytes: Vec<u8>,
    pub ml_kem_ek_bytes: Vec<u8>,
    /// AFT tier the recipient requires. Carried on the contact so the
    /// sender can construct `InboxParams` and `AllocationCriteria`
    /// without a state fetch (#85).
    pub required_tier: Tier,
    pub max_age_secs: u64,
    /// True when the user explicitly confirmed the fingerprint with the sender.
    pub verified: bool,
    /// bs58-encoded inbox contract WASM code hash for this contact's
    /// inbox, captured at import time (#251 improvement 4). `None`
    /// for contacts that pre-date this field. See
    /// `StoredContactKeys.inbox_wasm_hash`.
    pub inbox_wasm_hash: Option<String>,
}

impl Contact {
    pub fn fingerprint(&self) -> [&'static str; 6] {
        fingerprint_words(&self.ml_dsa_vk_bytes, &self.ml_kem_ek_bytes)
    }

    pub fn fingerprint_short(&self) -> String {
        let fp = self.fingerprint();
        format!("{}-{}-{}", fp[0], fp[1], fp[2])
    }

    pub fn fingerprint_full(&self) -> String {
        self.fingerprint().join("-")
    }
}

/// Internal storage variant — keeps `Identity` (own) and `Contact` separate.
/// `Identity` is large (contains key material), so it is boxed to equalise
/// the enum variant sizes and avoid the `large_enum_variant` lint.
#[derive(Clone)]
enum Entry {
    Own(Box<Identity>),
    Contact(Contact),
}

/// A resolved recipient ready for message composition.
/// Carries everything the send path needs without exposing private material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    pub local_alias: Rc<str>,
    pub ml_dsa_vk_bytes: Vec<u8>,
    pub ml_kem_ek_bytes: Vec<u8>,
    pub fingerprint: [&'static str; 6],
    /// Recipient's anti-flood policy (#85). Used by the send path to
    /// derive `InboxParams` and `AllocationCriteria` so the AFT delegate
    /// mints at the tier the recipient hashed into their contract id.
    pub required_tier: Tier,
    pub max_age_secs: u64,
    /// True only for contacts whose fingerprint was confirmed by the user.
    pub verified: bool,
    pub is_own: bool,
    /// Recipient's inbox WASM code hash (#251 improvement 4). `None`
    /// means "fall back to the sender's embedded `INBOX_CODE_HASH`"
    /// — preserves pre-#251 behaviour for own identities and for
    /// contacts imported before this field shipped.
    pub inbox_wasm_hash: Option<String>,
}

impl Recipient {
    /// First three fingerprint words joined with `-`. Compact disambiguator
    /// shown in the compose picker; hover for full six-word value.
    pub fn fingerprint_short(&self) -> String {
        format!(
            "{}-{}-{}",
            self.fingerprint[0], self.fingerprint[1], self.fingerprint[2]
        )
    }

    pub fn fingerprint_full(&self) -> String {
        self.fingerprint.join("-")
    }
}

// ── Address book ──────────────────────────────────────────────────────────────

thread_local! {
    /// Single source of truth for alias → entry.  Local aliases are unique.
    static ADDRESS_BOOK: RefCell<HashMap<String, Entry>> = RefCell::new(HashMap::new());

    /// #255: cache of on-chain inbox `ContractInstanceId` → `Recipient`,
    /// rebuilt lazily from `ADDRESS_BOOK` when stale. `lookup_by_bs58` is on
    /// the per-keystroke compose-form resolver path; without this it ran an
    /// ML-DSA-65 decode (~ms-class) + key derivation for every contact on
    /// every keystroke (O(N) per keystroke). The cache makes lookup O(1).
    ///
    /// Keyed by the derived `ContractInstanceId`, which already bakes in each
    /// contact's per-contact `inbox_wasm_hash` (#251 improvement 4), so the
    /// cache is hash-aware by construction. It must be REBUILT (not patched)
    /// on any write, since a contact's hash is a build input to its key.
    static BS58_LOOKUP_CACHE: RefCell<Option<(
        u64,
        HashMap<freenet_stdlib::prelude::ContractInstanceId, Recipient>,
    )>> = const { RefCell::new(None) };

    /// Generation counter bumped by every `ADDRESS_BOOK` mutator
    /// (`register_identity`, `insert_contact`, `rename_contact`,
    /// `remove_contact`). The cache
    /// stores the gen it was built at and rebuilds when it falls behind. Kept
    /// module-internal rather than piggy-backing on `AddressBookGen` because
    /// some writers (own-identity register, offline seed) don't bump that
    /// signal.
    static ADDRESS_BOOK_GEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };

    /// Contacts shown under a clash label because their alias was ambiguous:
    /// label → the alias they clashed on. Tracked explicitly, not inferred
    /// from the label's shape, so a contact the user named `bob~work` is an
    /// ordinary contact.
    static RELABELLED: RefCell<HashMap<String, Rc<str>>> = RefCell::new(HashMap::new());

    /// The signing keys of contacts removed on this page. A load can read a
    /// contact before its removal is stored, and must not bring it back. Also
    /// those set aside ([`set_aside`]), so that the user is told once.
    static REMOVED: RefCell<std::collections::HashSet<Vec<u8>>> =
        RefCell::new(std::collections::HashSet::new());

    /// Stored contacts that carry the signing key of one of the user's own
    /// identities. Mail is never addressed by them, so they are no entries of
    /// the address book; they are kept only for the user to delete.
    static SET_ASIDE: RefCell<Vec<Contact>> = const { RefCell::new(Vec::new()) };
}

/// Record that the contact now shown as `label` lost the alias `original`.
pub(crate) fn note_relabelled(label: &str, original: &str) {
    RELABELLED.with(|r| r.borrow_mut().insert(label.to_string(), original.into()));
}

/// The name the user gave the contact now shown as `label`: what is stored,
/// so that a clash label lasts only as long as the clash.
pub(crate) fn given_name(label: &str) -> Rc<str> {
    RELABELLED
        .with(|r| r.borrow().get(label).cloned())
        .unwrap_or_else(|| label.into())
}

/// Whether `label` is a clash label given to a contact (see
/// [`note_relabelled`]).
fn is_relabelled(label: &str) -> bool {
    RELABELLED.with(|r| r.borrow().contains_key(label))
}

/// The labels of contacts moved off `alias` because it was ambiguous.
pub fn relabelled_from(alias: &str) -> Vec<String> {
    let mut labels: Vec<String> = RELABELLED.with(|r| {
        r.borrow()
            .iter()
            .filter(|(_, original)| original.as_ref() == alias)
            .map(|(label, _)| label.clone())
            .collect()
    });
    labels.sort();
    labels
}

/// Whether typing `alias` is ambiguous: a contact that used to answer to it
/// was moved to a clash label, so what the user means by it is not certain,
/// even if an entry has that name now.
pub fn is_ambiguous_name(alias: &str) -> bool {
    !relabelled_from(alias).is_empty()
}

/// `base`, or the first `base-2`, `base-3`, … that no entry holds.
fn free_label(ab: &HashMap<String, Entry>, base: Rc<str>) -> Rc<str> {
    free_label_by(base, |label| ab.contains_key(label))
}

/// `base`, or the first `base-2`, `base-3`, … for which `taken` is false.
pub(crate) fn free_label_by(base: Rc<str>, taken: impl Fn(&str) -> bool) -> Rc<str> {
    if !taken(&base) {
        return base;
    }
    (2..)
        .map(|n| Rc::<str>::from(format!("{base}-{n}")))
        .find(|label| !taken(label))
        .expect("an unused label exists")
}

/// The address to record when the user types or picks `typed` in the To
/// field: the one recipient it names, or `None` when it names nobody. A
/// typed or picked name means the entry that holds it now, so it is never
/// refused as ambiguous; only a reopened draft that recorded nothing is
/// (see [`initial_choice`]).
pub fn address_choice(typed: &str) -> Option<String> {
    lookup(typed)
        .or_else(|| lookup_by_bs58(typed))
        .as_ref()
        .map(recipient_address)
}

/// The recipient a compose sheet starts with: what the draft recorded
/// (`recorded`), or else the name in the To field resolved now, which is
/// when it is chosen. A reopened draft (`reopened`) that recorded nothing,
/// carried over from older data, whose name has become ambiguous since
/// ([`is_ambiguous_name`]) is not resolved to a guess: it starts with no
/// recipient and `true`, and sending asks the user to choose again.
pub fn initial_choice(
    recorded: Option<String>,
    reopened: bool,
    initial_to: &str,
) -> (Option<String>, bool) {
    if recorded.is_some() {
        return (recorded, false);
    }
    if reopened && is_ambiguous_name(initial_to) {
        return (None, true);
    }
    (address_choice(initial_to), false)
}

/// Prefix of a recorded recipient address. What follows is the
/// recipient's identity address (`freenet_mail_protocol::address::address_of`
/// of their verifying key) in bs58. Unlike an inbox contract id it does not
/// depend on the inbox contract's code, so it survives a new inbox
/// generation.
const RECIPIENT_PREFIX: &str = "fmail-addr:";

/// A recipient's address, as a draft records it: the identity address of
/// their verifying key. It names exactly one key, unlike an alias, and stays
/// the same whichever inbox contract they are on; the inbox is resolved
/// from the key at send time.
pub fn recipient_address(recipient: &Recipient) -> String {
    let addr = freenet_mail_protocol::address::address_of(&recipient.ml_dsa_vk_bytes);
    format!("{RECIPIENT_PREFIX}{}", bs58::encode(addr.0).into_string())
}

/// What a recorded recipient address resolves to now.
enum Recorded {
    Found(Recipient),
    /// More than one entry has this address's key (data from before each
    /// key was kept unique): only the entry the user named can settle it.
    Several(Vec<Recipient>),
    /// A well-formed address that nobody in the address book has now.
    Removed,
    /// Not an address this build can resolve.
    Unresolvable,
}

fn resolve_recorded(address: &str) -> Recorded {
    let Some(encoded) = address.strip_prefix(RECIPIENT_PREFIX) else {
        // Recorded by an earlier build as an inbox contract id, which
        // resolves only while the recipient is still on the inbox it named.
        return lookup_by_bs58(address).map_or(Recorded::Unresolvable, Recorded::Found);
    };
    let Some(addr) = bs58::decode(encoded)
        .into_vec()
        .ok()
        .and_then(|b| <[u8; 24]>::try_from(b).ok())
    else {
        return Recorded::Unresolvable;
    };
    let mut found: Vec<Recipient> = ADDRESS_BOOK.with(|ab| {
        ab.borrow()
            .values()
            .map(entry_to_recipient)
            .filter(|r| freenet_mail_protocol::address::address_of(&r.ml_dsa_vk_bytes).0 == addr)
            .collect()
    });
    found.dedup_by(|a, b| same_keys(a, b));
    match found.len() {
        0 => Recorded::Removed,
        1 => Recorded::Found(found.remove(0)),
        _ => Recorded::Several(found),
    }
}

/// Whether two recipients have the same keys: the signing key AND the
/// encryption key. A card can carry someone's signing key with another
/// encryption key, so the signing key alone does not name a recipient.
fn same_keys(a: &Recipient, b: &Recipient) -> bool {
    a.ml_dsa_vk_bytes == b.ml_dsa_vk_bytes && a.ml_kem_ek_bytes == b.ml_kem_ek_bytes
}

/// The recipient to send to, given what the To field says (`typed`), the
/// address recorded when the recipient was chosen (`chosen`), and whether
/// the sheet is a reopened draft whose name is ambiguous and was not
/// chosen again (`ambiguous`, see [`initial_choice`]). Mail goes to the
/// recorded address and nowhere else: if `typed` has since come to name a
/// different key (an identity created under a contact's name), or the
/// recorded recipient is gone, the send is refused with a message saying
/// so, and the user chooses again.
pub fn resolve_for_send(
    typed: &str,
    chosen: Option<&str>,
    ambiguous: bool,
) -> Result<Recipient, String> {
    let named = lookup(typed).or_else(|| lookup_by_bs58(typed));
    match chosen {
        Some(address) => {
            let recorded = match resolve_recorded(address) {
                Recorded::Found(r) => r,
                // Settled by the entry the To field names, and only if it
                // has exactly the keys of one of them.
                Recorded::Several(all) => match &named {
                    Some(now) if all.iter().any(|r| same_keys(r, now)) => now.clone(),
                    _ => {
                        return Err("More than one contact has the key this message was addressed to. Retype or pick the recipient you mean.".to_string());
                    }
                },
                Recorded::Removed => {
                    return Err("The recipient this message was addressed to is no longer in your address book. Choose the recipient again.".to_string());
                }
                Recorded::Unresolvable => {
                    return Err("Couldn't work out who this message was addressed to. Choose the recipient again.".to_string());
                }
            };
            match named {
                Some(now) if !same_keys(&now, &recorded) => Err(format!(
                    "\"{typed}\" now names a different key than the recipient this message was addressed to. Retype the recipient to choose again."
                )),
                _ => refuse_conflicting(recorded),
            }
        }
        None if ambiguous || (named.is_none() && is_ambiguous_name(typed)) => Err(format!(
            "\"{typed}\" is ambiguous: a contact that used that name is now shown as {}. Retype or pick the recipient you mean.",
            relabelled_from(typed).join(", ")
        )),
        None => named
            .ok_or_else(|| {
                format!(
                    "Recipient `{typed}` is not in your address book. Import their contact before sending."
                )
            })
            .and_then(refuse_conflicting),
    }
}

/// Mail never goes to a signing key two contacts carry with different
/// encryption keys: one card may be forged, and nothing says which.
fn refuse_conflicting(recipient: Recipient) -> Result<Recipient, String> {
    if key_conflict(&recipient.ml_dsa_vk_bytes) {
        return Err("Two contacts have this recipient's signing key with different encryption keys, so one may be forged. Verify with them, then delete the wrong one in Contacts.".to_string());
    }
    Ok(recipient)
}

/// Bump the address-book generation so the bs58 lookup cache rebuilds on next
/// access. Called from every `ADDRESS_BOOK` mutator.
fn bump_address_book_gen() {
    ADDRESS_BOOK_GEN.with(|g| g.set(g.get().wrapping_add(1)));
}

/// Ensure an own `Identity` is registered.  Idempotent — a second call for
/// the same alias updates the stored identity (covers the reload path).
///
/// Contacts and identities load in separate tasks, so a stored contact can
/// take an alias before the identity of the same name arrives. The contact
/// is never overwritten silently: it moves to its clash label
/// (`alias~<address>`, as [`super::contact_store::disambiguate`] would have
/// given it) and the user is told, whichever loaded first.
///
/// A contact that carries the identity's signing key is taken out, as
/// [`load_contact`] would have refused it had the identity come first: its
/// card may name another encryption key.
pub fn register_identity(identity: &Identity) {
    let vk = identity.ml_dsa_vk_bytes();
    let mut own_cards = false;
    // Looked up afresh each time: removing one can give another its name back.
    while let Some(card) = contact_by_vk(&vk) {
        let name = given_name(&card.local_alias);
        remove_contact(&card.local_alias);
        set_aside(Contact {
            local_alias: name,
            ..card
        });
        own_cards = true;
    }
    if own_cards {
        crate::toast::push_toast_detached(
            format!(
                "A contact carries the key of your identity \"{}\", so it can't be used as a contact. You can remove it in Contacts.",
                identity.alias
            ),
            crate::toast::ToastLevel::Warning,
        );
    }
    let moved = ADDRESS_BOOK.with(|ab| {
        let mut ab = ab.borrow_mut();
        let moved = relabel_contact(&mut ab, &identity.alias);
        ab.insert(
            identity.alias.to_string(),
            Entry::Own(Box::new(identity.clone())),
        );
        moved
    });
    if moved {
        crate::toast::push_toast_detached(
            format!(
                "A contact shares the name \"{}\" with your identity. The contact is shown with the start of its address; rename it in Contacts.",
                identity.alias
            ),
            crate::toast::ToastLevel::Warning,
        );
    }
    bump_address_book_gen();
}

/// Insert a contact. Errors if:
/// - the contact's keys match one of the user's own identities (self-import),
/// - the alias is already taken by an own identity, or
/// - the alias is already taken by a contact with a *different* fingerprint.
///
/// Re-inserting a contact with the same alias and same fingerprint succeeds
/// (allows overwrite of metadata like description / verified flag).
pub fn insert_contact(contact: Contact) -> Result<(), String> {
    insert(contact, false)
}

/// Add a contact the mail delegate already holds (`contact_store`'s load). Unlike
/// [`insert_contact`] it keeps a contact whose signing key another one
/// shares: stored data must not vanish on load (which of the two survived
/// would depend on load order). Two entries with one signing key and
/// different encryption keys are a conflict that [`resolve_for_send`]
/// refuses to send to until the user deletes one ([`key_conflict`]).
pub fn load_contact(contact: Contact) -> Result<(), String> {
    insert(contact, true)
}

/// Whether `a` and `b` are the same contact: both keys, whatever the name.
pub(crate) fn same_contact(a: &Contact, b: &Contact) -> bool {
    a.ml_dsa_vk_bytes == b.ml_dsa_vk_bytes && a.ml_kem_ek_bytes == b.ml_kem_ek_bytes
}

/// Whether this very contact (both keys) is shown, under any name.
pub(crate) fn shows(contact: &Contact) -> bool {
    ADDRESS_BOOK.with(|ab| {
        ab.borrow()
            .values()
            .any(|e| matches!(e, Entry::Contact(c) if same_contact(c, contact)))
    })
}

/// Keep `contact`, which carries an identity's own signing key, out of the
/// address book, where the user can still delete it. Later loads on this page
/// pass it over, as they do a removed one.
pub(crate) fn set_aside(contact: Contact) {
    forget_set_aside(&contact.ml_dsa_vk_bytes);
    REMOVED.with(|r| r.borrow_mut().insert(contact.ml_dsa_vk_bytes.clone()));
    SET_ASIDE.with(|s| s.borrow_mut().push(contact));
}

/// The contacts set aside, while the identity whose key they carry is there.
pub(crate) fn contacts_set_aside() -> Vec<Contact> {
    let mut contacts = SET_ASIDE.with(|s| s.borrow().clone());
    contacts.retain(|c| is_own_signing_key(&c.ml_dsa_vk_bytes));
    contacts
}

/// The stored record for signing key `vk` is deleted: it is no longer listed.
pub(crate) fn forget_set_aside(vk: &[u8]) {
    SET_ASIDE.with(|s| s.borrow_mut().retain(|c| c.ml_dsa_vk_bytes != vk));
}

/// Whether the contact with signing key `vk` was removed on this page.
pub(crate) fn was_removed(vk: &[u8]) -> bool {
    REMOVED.with(|r| r.borrow().contains(vk))
}

/// Whether `vk` is the signing key of one of the user's own identities.
pub(crate) fn is_own_signing_key(vk: &[u8]) -> bool {
    ADDRESS_BOOK.with(|ab| {
        ab.borrow()
            .values()
            .any(|e| matches!(e, Entry::Own(id) if id.ml_dsa_vk_bytes() == vk))
    })
}

/// Another contact named `alias` is about to be shown: a contact shown under
/// that name moves to its clash label, so that the name stands for neither. A
/// clash label itself stays where it is; the newcomer gets another.
pub(crate) fn make_ambiguous(alias: &str) {
    if is_relabelled(alias) {
        return;
    }
    if ADDRESS_BOOK.with(|ab| relabel_contact(&mut ab.borrow_mut(), alias)) {
        bump_address_book_gen();
    }
}

/// Move the contact shown as `alias`, if there is one, to its clash label.
fn relabel_contact(ab: &mut HashMap<String, Entry>, alias: &str) -> bool {
    let Some(Entry::Contact(c)) = ab.get(alias) else {
        return false;
    };
    let mut c = c.clone();
    // `alias` may itself be a clash label, which an identity now takes.
    let given = given_name(alias);
    RELABELLED.with(|r| r.borrow_mut().remove(alias));
    c.local_alias = given.clone();
    // Never onto an entry that already holds the clash label.
    c.local_alias = free_label(ab, super::contact_store::clash_label(&c));
    note_relabelled(&c.local_alias, &given);
    ab.remove(alias);
    ab.insert(c.local_alias.to_string(), Entry::Contact(c));
    true
}

/// Whether an entry of any kind is shown under `label`.
pub(crate) fn holds_label(label: &str) -> bool {
    ADDRESS_BOOK.with(|ab| ab.borrow().contains_key(label))
}

/// Whether two contacts carry `vk` with different encryption keys: one of
/// the cards may be forged, so neither is sent to.
pub fn key_conflict(vk: &[u8]) -> bool {
    ADDRESS_BOOK.with(|ab| {
        let ab = ab.borrow();
        let mut eks = ab.values().filter_map(|e| match e {
            Entry::Contact(c) if c.ml_dsa_vk_bytes == vk => Some(&c.ml_kem_ek_bytes),
            _ => None,
        });
        let first = eks.next();
        eks.any(|ek| Some(ek) != first)
    })
}

fn insert(contact: Contact, keep_shared_signing_key: bool) -> Result<(), String> {
    ADDRESS_BOOK
        .with(|ab| {
            let mut ab = ab.borrow_mut();
            // Self-import guard: enforced here so any caller path (UI form,
            // future API, test harness) gets the same protection.
            for (alias, entry) in ab.iter() {
                match entry {
                    Entry::Own(id) if id.ml_dsa_vk_bytes() == contact.ml_dsa_vk_bytes => {
                        return Err(if id.ml_kem_ek_bytes() == contact.ml_kem_ek_bytes {
                            "cannot import your own identity as a contact".into()
                        } else {
                            format!(
                                "this card carries the signing key of your identity \"{alias}\" with a different encryption key; it was not imported"
                            )
                        });
                    }
                    // One entry per signing key: a second card with the same
                    // key under another name would make which keys a
                    // message goes to depend on the name typed, and a card
                    // with a substituted encryption key could pass for the
                    // real contact.
                    Entry::Contact(c)
                        if !keep_shared_signing_key
                            && c.ml_dsa_vk_bytes == contact.ml_dsa_vk_bytes
                            && *alias != *contact.local_alias =>
                    {
                        return Err(format!(
                            "this contact is already in your address book as \"{alias}\"; to change its name, rename it in Contacts"
                        ));
                    }
                    _ => {}
                }
            }
            if let Some(existing) = ab.get(contact.local_alias.as_ref()) {
                match existing {
                    Entry::Own(_) => {
                        return Err(format!(
                            "\"{}\" is one of your own identities",
                            contact.local_alias
                        ));
                    }
                    Entry::Contact(c) => {
                        // Allow overwrite only when BOTH key halves match;
                        // otherwise the alias is taken by a different contact
                        // and the import must be rejected. Comparing only the
                        // ML-DSA VK would let a card with a substituted ML-KEM
                        // key silently overwrite the recipient's encryption
                        // material under an existing trusted alias.
                        if c.ml_dsa_vk_bytes != contact.ml_dsa_vk_bytes
                            || c.ml_kem_ek_bytes != contact.ml_kem_ek_bytes
                        {
                            return Err(format!(
                                "alias \"{}\" is already used by a different contact",
                                contact.local_alias
                            ));
                        }
                    }
                }
            }
            ab.insert(contact.local_alias.to_string(), Entry::Contact(contact));
            Ok(())
        })
        .inspect(|()| bump_address_book_gen())
}

/// What deleting the contact with signing key `vk` must do to the stored
/// record, once it is gone from the address book. The delegate keeps one
/// record per signing key, so when the deleted entry was one side of a key
/// conflict the record is the KEPT entry's too: it is rewritten to the
/// kept entry, not deleted (deleting it lost the kept contact on reload).
pub enum PersistAfterRemoval {
    Delete,
    Rewrite(Contact),
}

pub fn persist_after_removal(vk: &[u8]) -> PersistAfterRemoval {
    match all_contacts().into_iter().find(|c| c.ml_dsa_vk_bytes == vk) {
        Some(kept) => PersistAfterRemoval::Rewrite(kept),
        None => PersistAfterRemoval::Delete,
    }
}

/// Remove a contact by alias.  No-op if the alias does not exist or is an
/// own identity (own identities are never removed via this path).
///
/// The name it had may go back to another contact (see [`give_name_back`]).
pub fn remove_contact(alias: &str) {
    let removed = ADDRESS_BOOK.with(|ab| {
        let mut ab = ab.borrow_mut();
        let Some(Entry::Contact(c)) = ab.get(alias) else {
            return None;
        };
        let vk = c.ml_dsa_vk_bytes.clone();
        ab.remove(alias);
        Some(vk)
    });
    let Some(vk) = removed else {
        return;
    };
    forget_set_aside(&vk);
    REMOVED.with(|r| r.borrow_mut().insert(vk));
    give_name_back(alias);
    bump_address_book_gen();
}

/// The entry shown as `label` is gone from under it. When it was one of two
/// contacts that clashed on a name, the name is unambiguous now: if exactly
/// one contact is still shown under a clash label for it and nothing holds the
/// bare name, that contact gets it back, as it would on the next load.
fn give_name_back(label: &str) {
    let name = given_name(label);
    RELABELLED.with(|r| r.borrow_mut().remove(label));
    let [last] = &relabelled_from(&name)[..] else {
        return;
    };
    ADDRESS_BOOK.with(|ab| {
        let mut ab = ab.borrow_mut();
        if ab.contains_key(name.as_ref()) {
            return;
        }
        if let Some(Entry::Contact(mut c)) = ab.remove(last) {
            c.local_alias = name.clone();
            ab.insert(name.to_string(), Entry::Contact(c));
            RELABELLED.with(|r| r.borrow_mut().remove(last));
        }
    });
}

/// Give `contact` the name `new`, and return it as it is now shown. It is found
/// by its keys: its name may have changed since the editor was opened. Refuses a
/// name that would not stand for this contact alone. The name it had may go back
/// to another contact (see [`give_name_back`]).
pub(crate) fn rename_contact(contact: &Contact, new: &str) -> Result<Contact, String> {
    let new = new.trim();
    if new.is_empty() {
        return Err("The name cannot be empty.".into());
    }
    let mut renamed = all_contacts()
        .into_iter()
        .find(|c| same_contact(c, contact))
        .ok_or("This contact is no longer in your address book.")?;
    // The two share one stored record: saving this one would replace the other.
    if key_conflict(&renamed.ml_dsa_vk_bytes) {
        return Err(
            "Another contact has the same signing key, so one of the two may be forged. Remove the wrong one first."
                .into(),
        );
    }
    let old = renamed.local_alias.clone();
    // The user may keep the clash label it is shown under: that is then its
    // name, and the clash is over.
    if *old == *new && !is_relabelled(&old) {
        return Ok(renamed);
    }
    // The To field reads these as the address they spell, not as a name.
    if crate::address::parse_recipient(new).is_ok() {
        return Err("That is an address. Choose a name.".into());
    }
    if *old != *new && holds_label(new) {
        return Err(if is_contact_name(new) {
            format!("\"{new}\" is the name of another contact.")
        } else {
            format!("\"{new}\" is the name of one of your identities.")
        });
    }
    if relabelled_from(new).iter().any(|label| **label != *old) {
        return Err(format!(
            "\"{new}\" is a name that other contacts share. Choose another."
        ));
    }
    // A name the user took from the contact no longer finds it, not even as the
    // one it suggested for itself ([`lookup`]).
    let given = given_name(&old);
    renamed
        .suggested_alias
        .take_if(|s| **s == *given || **s == *new);
    renamed.local_alias = new.into();
    ADDRESS_BOOK.with(|ab| {
        let mut ab = ab.borrow_mut();
        ab.remove(old.as_ref());
        ab.insert(new.to_string(), Entry::Contact(renamed.clone()));
    });
    give_name_back(&old);
    bump_address_book_gen();
    Ok(renamed)
}

/// Re-key an own identity's entry after a rename: drop the entry under its
/// old name (matched by keys, not name) and register it under the new one.
/// Until this runs, the old name would still send to it and the new name
/// would not resolve at all.
pub fn rename_own_identity(identity: &Identity, new: &str) {
    remove_own_identity(identity);
    let mut renamed = identity.clone();
    renamed.alias = std::rc::Rc::from(new);
    register_identity(&renamed);
}

/// A contact with filler keys, for tests elsewhere in the crate.
#[cfg(test)]
pub(crate) fn contact_for_test(alias: &str, vk: u8) -> Contact {
    Contact {
        local_alias: alias.into(),
        suggested_alias: None,
        description: String::new(),
        ml_dsa_vk_bytes: vec![vk; 1952],
        ml_kem_ek_bytes: vec![vk; 1184],
        required_tier: Tier::Day1,
        max_age_secs: DEFAULT_MAX_AGE_SECS,
        verified: false,
        inbox_wasm_hash: None,
    }
}

/// Whether `alias` names a contact (not one of the user's own identities):
/// renaming an identity onto it would leave two entries answering to it.
pub fn is_contact_name(alias: &str) -> bool {
    ADDRESS_BOOK.with(|ab| {
        ab.borrow()
            .get(alias)
            .is_some_and(|e| matches!(e, Entry::Contact(_)))
    })
}

/// Remove an own identity's entry (it was deleted), matched by its keys, not
/// its name. Until this runs, typing its name would still send to an inbox
/// nobody can read any more.
pub fn remove_own_identity(identity: &Identity) {
    ADDRESS_BOOK.with(|ab| {
        ab.borrow_mut().retain(|_, e| {
            !matches!(e, Entry::Own(id) if id.ml_dsa_vk_bytes() == identity.ml_dsa_vk_bytes())
        })
    });
    bump_address_book_gen();
}

/// The `Recipient` an address-book entry sends to.
fn entry_to_recipient(entry: &Entry) -> Recipient {
    match entry {
        Entry::Own(id) => {
            let ml_dsa_vk_bytes = id.ml_dsa_vk_bytes();
            let ml_kem_ek_bytes = id.ml_kem_ek_bytes();
            let fingerprint = fingerprint_words(&ml_dsa_vk_bytes, &ml_kem_ek_bytes);
            Recipient {
                local_alias: id.alias.clone(),
                ml_dsa_vk_bytes,
                ml_kem_ek_bytes,
                fingerprint,
                required_tier: id.required_tier,
                max_age_secs: id.max_age_secs,
                verified: true,
                is_own: true,
                inbox_wasm_hash: None,
            }
        }
        Entry::Contact(c) => {
            let fingerprint = c.fingerprint();
            Recipient {
                local_alias: c.local_alias.clone(),
                ml_dsa_vk_bytes: c.ml_dsa_vk_bytes.clone(),
                ml_kem_ek_bytes: c.ml_kem_ek_bytes.clone(),
                fingerprint,
                required_tier: c.required_tier,
                max_age_secs: c.max_age_secs,
                verified: c.verified,
                is_own: false,
                inbox_wasm_hash: c.inbox_wasm_hash.clone(),
            }
        }
    }
}

/// What to put in the To field to write again to the recipient of a sent
/// message, which was addressed as `to` and recorded who that was: their
/// address, or for a message from v0.2.x all their fingerprint words. The name
/// may be another contact's by now, so it is used only if nothing was recorded.
pub(crate) fn sent_recipient(to: &str, recorded: &str) -> String {
    if recorded.is_empty() {
        return to.to_string();
    }
    let holder = ADDRESS_BOOK.with(|ab| {
        ab.borrow().iter().find_map(|(name, entry)| {
            let r = entry_to_recipient(entry);
            let addr = freenet_mail_protocol::address::address_of(&r.ml_dsa_vk_bytes);
            (crate::address::display(&addr.0) == recorded || r.fingerprint_full() == recorded)
                .then(|| name.clone())
        })
    });
    if let Some(name) = holder {
        return name;
    }
    if crate::address::parse_address(recorded).is_ok() {
        return recorded.to_string();
    }
    // Words name nobody here: whoever has the name now is someone else.
    match lookup(to) {
        Some(_) => String::new(),
        None => to.to_string(),
    }
}

/// Resolve an alias to a `Recipient`.  Walks both own identities and contacts.
///
/// Matching order: first the exact `local_alias` HashMap key, then — only
/// on a miss — a scan for a contact whose sender-advertised
/// `suggested_alias` equals `alias`. The fallback lets a user who
/// relabelled a contact on import still address them by the name the
/// sender shared. Exact local-alias matches always win, so relabelling
/// is never shadowed by someone else's suggested alias. A name that contacts
/// lost because they shared it ([`is_ambiguous_name`]) has no fallback.
pub fn lookup(alias: &str) -> Option<Recipient> {
    ADDRESS_BOOK.with(|ab| {
        let ab = ab.borrow();
        // Exact local-alias / own-identity-alias match wins.
        if let Some(entry) = ab.get(alias) {
            return Some(entry_to_recipient(entry));
        }
        // A name taken from contacts that shared it stands for nobody, so it
        // is not a contact's that merely suggests it.
        if is_ambiguous_name(alias) {
            return None;
        }
        // Fallback: the one contact whose sender-advertised suggested_alias
        // matches. Only contacts carry a suggested_alias, so this never
        // collides with an own identity. A contact moved to a clash label
        // lost the bare alias because it is ambiguous, and two contacts
        // advertising the same name are ambiguous too: neither resolves
        // it, or mail could go to whichever matched first.
        let mut matches = ab.values().filter(|entry| match entry {
            Entry::Contact(c) => {
                c.suggested_alias.as_deref() == Some(alias) && !is_relabelled(&c.local_alias)
            }
            Entry::Own(_) => false,
        });
        let only = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(entry_to_recipient(only))
    })
}

/// Look up a contact by their bs58 inbox address. Returns a `Recipient`
/// only if a contact with that exact inbox key is already in the address
/// book — i.e. the user has imported them and (presumably) verified the
/// fingerprint. Unknown addresses return `None`; the UI surfaces "import
/// as contact first".
/// Build the bs58 lookup map from the current `ADDRESS_BOOK` — one ML-DSA
/// decode + key derivation per entry. Called only on cache miss / staleness.
fn build_bs58_lookup_map() -> HashMap<freenet_stdlib::prelude::ContractInstanceId, Recipient> {
    use crate::inbox::{INBOX_CODE_HASH, inbox_key_for, inbox_key_for_with_hash};
    ADDRESS_BOOK.with(|ab| {
        let mut map = HashMap::new();
        for entry in ab.borrow().values() {
            match entry {
                Entry::Contact(c) => {
                    let Ok(vk) = vk_from_bytes(&c.ml_dsa_vk_bytes) else {
                        continue;
                    };
                    // #251 improvement 4: derive under the contact's advertised
                    // hash, not the sender's `INBOX_CODE_HASH`. A cross-version
                    // contact's id differs from `inbox_key_for(vk)`.
                    let code_hash = c.inbox_wasm_hash.as_deref().unwrap_or(INBOX_CODE_HASH);
                    let Ok(key) = inbox_key_for_with_hash(&vk, code_hash) else {
                        continue;
                    };
                    let fingerprint = c.fingerprint();
                    map.insert(
                        *key.id(),
                        Recipient {
                            local_alias: c.local_alias.clone(),
                            ml_dsa_vk_bytes: c.ml_dsa_vk_bytes.clone(),
                            ml_kem_ek_bytes: c.ml_kem_ek_bytes.clone(),
                            fingerprint,
                            required_tier: c.required_tier,
                            max_age_secs: c.max_age_secs,
                            verified: c.verified,
                            is_own: false,
                            inbox_wasm_hash: c.inbox_wasm_hash.clone(),
                        },
                    );
                }
                Entry::Own(id) => {
                    let Ok(vk) = vk_from_bytes(&id.ml_dsa_vk_bytes()) else {
                        continue;
                    };
                    let Ok(key) = inbox_key_for(&vk) else {
                        continue;
                    };
                    let ml_dsa_vk_bytes = id.ml_dsa_vk_bytes();
                    let ml_kem_ek_bytes = id.ml_kem_ek_bytes();
                    let fingerprint = fingerprint_words(&ml_dsa_vk_bytes, &ml_kem_ek_bytes);
                    map.insert(
                        *key.id(),
                        Recipient {
                            local_alias: id.alias.clone(),
                            ml_dsa_vk_bytes,
                            ml_kem_ek_bytes,
                            fingerprint,
                            required_tier: id.required_tier,
                            max_age_secs: id.max_age_secs,
                            verified: true,
                            is_own: true,
                            inbox_wasm_hash: None,
                        },
                    );
                }
            }
        }
        map
    })
}

/// Resolve a bs58 inbox `ContractInstanceId` to a `Recipient`. O(1) after a
/// one-time per-generation cache build (#255). On the per-keystroke compose
/// resolver path, so this must not re-decode every contact each call.
pub fn lookup_by_bs58(addr: &str) -> Option<Recipient> {
    use std::str::FromStr;
    let trimmed = addr.trim();
    let target = freenet_stdlib::prelude::ContractInstanceId::from_str(trimmed).ok()?;

    let cur_gen = ADDRESS_BOOK_GEN.with(|g| g.get());
    BS58_LOOKUP_CACHE.with(|cell| {
        let mut cell = cell.borrow_mut();
        let needs_rebuild = match cell.as_ref() {
            Some((cached_gen, _)) => *cached_gen != cur_gen,
            None => true,
        };
        if needs_rebuild {
            *cell = Some((cur_gen, build_bs58_lookup_map()));
        }
        cell.as_ref().and_then(|(_, map)| map.get(&target).cloned())
    })
}

/// True if `key` is the inbox `ContractKey` of any known contact.
///
/// Used by the api.rs GetResponse handler to swallow responses produced by
/// the rehydrate-prime / CreateContact-prime paths (#191). The webapp
/// can't render a contact's inbox (the messages are encrypted to the
/// contact's ml_kem key, not ours) — the prime is fire-and-forget.
pub fn is_contact_inbox_key(key: &freenet_stdlib::prelude::ContractKey) -> bool {
    use crate::inbox::{INBOX_CODE_HASH, inbox_key_for_with_hash};
    ADDRESS_BOOK.with(|ab| {
        ab.borrow().values().any(|e| match e {
            // #251 improvement 4: derive each contact's inbox key under
            // the contact's advertised WASM hash. A cross-version
            // contact's actual `key.id()` is derived from THAT hash, not
            // the sender's `INBOX_CODE_HASH`; falling back to the
            // sender's hash here silently failed to match
            // UpdateNotifications + GetResponses for cross-version
            // contacts, breaking tier-cache priming + ack pairing.
            Entry::Contact(c) => match vk_from_bytes(&c.ml_dsa_vk_bytes) {
                Ok(vk) => {
                    let code_hash = c.inbox_wasm_hash.as_deref().unwrap_or(INBOX_CODE_HASH);
                    match inbox_key_for_with_hash(&vk, code_hash) {
                        Ok(contact_key) => contact_key.id() == key.id(),
                        Err(_) => false,
                    }
                }
                Err(_) => false,
            },
            Entry::Own(_) => false,
        })
    })
}

/// The user's own identities: (alias, ML-DSA verifying key).
pub fn own_names() -> Vec<(String, Vec<u8>)> {
    ADDRESS_BOOK.with(|ab| {
        ab.borrow()
            .iter()
            .filter_map(|(alias, e)| match e {
                Entry::Own(id) => Some((alias.clone(), id.ml_dsa_vk_bytes())),
                Entry::Contact(_) => None,
            })
            .collect()
    })
}

/// All contacts (non-own entries), sorted by alias.
pub fn all_contacts() -> Vec<Contact> {
    ADDRESS_BOOK.with(|ab| {
        let mut contacts: Vec<Contact> = ab
            .borrow()
            .values()
            .filter_map(|e| match e {
                Entry::Contact(c) => Some(c.clone()),
                Entry::Own(_) => None,
            })
            .collect();
        contacts.sort_by(|a, b| a.local_alias.cmp(&b.local_alias));
        contacts
    })
}

/// Filter contacts by a case-insensitive substring needle.
///
/// Match tiers (highest priority first):
///   1. Alias prefix match  — the alias starts with `needle`
///   2. Alias substring match — the alias contains `needle` (but not as prefix)
///   3. Fingerprint-short match — the three-word fingerprint contains `needle`
///
/// Description is **not** matched to prevent a contact whose description
/// happens to equal another contact's alias from shadowing that alias in the
/// dropdown (adversarial shadowing). Within each tier, verified contacts
/// sort before unverified; ties are broken alphabetically by alias.
///
/// Returns up to `limit` matches. Returns an empty `Vec` when `needle` is
/// empty so callers never show the dropdown on a blank To field.
pub fn filter_contacts(needle: &str, limit: usize) -> Vec<Contact> {
    if needle.is_empty() {
        return vec![];
    }
    let needle_lc = needle.to_lowercase();

    // Assign a tier score: 0 = alias prefix, 1 = alias substring, 2 = fp match.
    // Contacts that match none are excluded.
    let mut scored: Vec<(u8, Contact)> = all_contacts()
        .into_iter()
        .filter_map(|c| {
            let alias_lc = c.local_alias.to_lowercase();
            if alias_lc.starts_with(&needle_lc) {
                Some((0u8, c))
            } else if alias_lc.contains(&needle_lc) {
                Some((1u8, c))
            } else {
                // Perf: compute fingerprint only when alias didn't match.
                // fingerprint_short() does BLAKE3 + 3 BIP-39 lookups; calling
                // it once here (and only for non-alias matches) avoids
                // recomputing it per keystroke for every contact in the book.
                let fp = c.fingerprint_short().to_lowercase();
                if fp.contains(&needle_lc) {
                    Some((2u8, c))
                } else {
                    None
                }
            }
        })
        .collect();

    // Stable sort: tier ASC, then verified DESC (true > false → invert),
    // then alias ASC for ties within the same tier+trust bucket.
    scored.sort_by(|(t_a, c_a), (t_b, c_b)| {
        t_a.cmp(t_b)
            .then(c_b.verified.cmp(&c_a.verified)) // verified-first
            .then(c_a.local_alias.cmp(&c_b.local_alias))
    });

    scored.into_iter().map(|(_, c)| c).take(limit).collect()
}

/// Look up a contact by ML-DSA verifying key (#51 — sender trust). Returns
/// `None` for unknown VKs and for the user's own identities (which are
/// stored as `Own` entries, not contacts).
pub fn contact_by_vk(vk_bytes: &[u8]) -> Option<Contact> {
    ADDRESS_BOOK.with(|ab| {
        ab.borrow().values().find_map(|e| match e {
            Entry::Contact(c) if c.ml_dsa_vk_bytes == vk_bytes => Some(c.clone()),
            _ => None,
        })
    })
}

/// The contact the user has just verified in a dialog opened on `opened`, as
/// it is now, marked verified. It is found by its keys, which are what the
/// user compared: its name may have changed to a clash label since. `None`
/// when it is no longer in the address book.
pub(crate) fn mark_verified(opened: &Contact) -> Option<Contact> {
    let mut contact = all_contacts()
        .into_iter()
        .find(|c| same_contact(c, opened))?;
    contact.verified = true;
    Some(contact)
}

/// Test-only: clear the address book and bump the generation so the
/// bs58 lookup cache can't carry a prior test's contacts forward. The
/// test runner reuses threads, so the thread-local state persists across
/// tests in the same thread — every test that touches `ADDRESS_BOOK`
/// must reset first. Exposed (rather than the private
/// `tests::reset_address_book`) so sibling modules' tests (e.g. the
/// `crate::app` reply-prefill tests) can seed contacts deterministically.
#[cfg(test)]
pub fn clear_for_test() {
    ADDRESS_BOOK.with(|ab| ab.borrow_mut().clear());
    RELABELLED.with(|r| r.borrow_mut().clear());
    REMOVED.with(|r| r.borrow_mut().clear());
    SET_ASIDE.with(|s| s.borrow_mut().clear());
    bump_address_book_gen();
}

/// Check whether a fingerprint matches one of the user's own identities
/// (used to reject self-import during contact import).
pub fn is_own_fingerprint(vk_bytes: &[u8], ek_bytes: &[u8]) -> bool {
    ADDRESS_BOOK.with(|ab| {
        ab.borrow().values().any(|e| {
            matches!(e, Entry::Own(id)
                if id.ml_dsa_vk_bytes() == vk_bytes && id.ml_kem_ek_bytes() == ek_bytes)
        })
    })
}

/// Serialised form stored in the identity-management delegate under a contact alias.
///
/// Layout (serde_json):
/// ```json
/// { "ml_dsa_vk_bytes": [...], "ml_kem_ek_bytes": [...],
///   "suggested_alias": "...", "verified": false }
/// ```
#[derive(Serialize, Deserialize, Clone)]
pub struct StoredContactKeys {
    pub ml_dsa_vk_bytes: Vec<u8>,
    pub ml_kem_ek_bytes: Vec<u8>,
    pub suggested_alias: Option<String>,
    pub verified: bool,
    #[serde(default = "default_tier")]
    pub required_tier: Tier,
    #[serde(default = "default_max_age_secs")]
    pub max_age_secs: u64,
    /// bs58-encoded inbox contract WASM code hash for this contact's
    /// inbox, captured from the GetResponse at import time
    /// (#251 improvement 4). The sender uses this hash to derive the
    /// recipient's inbox `ContractKey`, so a non-upgraded recipient
    /// still receives messages from an upgraded sender. `None` for
    /// contacts imported before this field shipped — send path falls
    /// back to the sender's embedded `INBOX_CODE_HASH` (pre-#251
    /// behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox_wasm_hash: Option<String>,
}

impl StoredContactKeys {
    /// Build the persisted contact record from a fetched inbox state. The
    /// recipient's ML-DSA vk comes from the inbox params (via the supplied
    /// `vk_bytes`); the ek + tier policy come from the state itself
    /// (`Inbox::owner_ek_bytes` + `Inbox::settings`).
    #[allow(dead_code)] // hook for future inbox-prime path; ImportContactForm currently
    // builds `StoredContactKeys` inline from `fetched_keys` for clarity.
    pub fn from_inbox_state(
        vk_bytes: Vec<u8>,
        state: &InboxState,
        suggested_alias: Option<String>,
        verified: bool,
    ) -> Self {
        Self {
            ml_dsa_vk_bytes: vk_bytes,
            ml_kem_ek_bytes: state.owner_ek_bytes.clone(),
            suggested_alias,
            verified,
            required_tier: state.settings.minimum_tier,
            max_age_secs: state.settings.max_age_secs,
            inbox_wasm_hash: None,
        }
    }

    pub fn into_contact(self, local_alias: Rc<str>, description: String) -> Contact {
        Contact {
            local_alias,
            suggested_alias: self.suggested_alias.map(Rc::from),
            description,
            ml_dsa_vk_bytes: self.ml_dsa_vk_bytes,
            ml_kem_ek_bytes: self.ml_kem_ek_bytes,
            required_tier: self.required_tier,
            max_age_secs: self.max_age_secs,
            verified: self.verified,
            inbox_wasm_hash: self.inbox_wasm_hash,
        }
    }
}

/// Decode an ML-KEM encapsulation key from raw bytes. Thin wrapper over
/// `MlKemEncapsKey::to_key` to keep the address-book module's error type
/// uniform.
pub fn ek_from_bytes(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768>, String> {
    crate::inbox::MlKemEncapsKey(bytes.to_vec())
        .to_key()
        .map_err(|e| format!("{e}"))
}

/// Decode an ML-DSA-65 verifying key from raw bytes (1952 bytes expected).
pub fn vk_from_bytes(bytes: &[u8]) -> Result<MlDsaVerifyingKey<MlDsa65>, String> {
    use ml_dsa::EncodedVerifyingKey;
    let arr: EncodedVerifyingKey<MlDsa65> = bytes
        .try_into()
        .map_err(|_| format!("ML-DSA VK wrong length (got {})", bytes.len()))?;
    Ok(MlDsaVerifyingKey::<MlDsa65>::decode(&arr))
}

// ── Migration scaffolding ─────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Reset the address book between tests. Bumps the generation so the
    /// bs58 lookup cache (#255) can't carry a prior test's contacts into
    /// this one — the test runner reuses threads, so the thread-local cache
    /// would otherwise persist across tests. A bare `ADDRESS_BOOK.clear()`
    /// alone leaves the cache stale.
    fn reset_address_book() {
        clear_for_test();
    }

    #[test]
    fn fingerprint_is_six_bip39_words() {
        let vk = vec![0u8; 1952];
        let ek = vec![0u8; 1184];
        let words = fingerprint_words(&vk, &ek);
        let wl = wordlist();
        for word in &words {
            assert!(wl.contains(word), "word {word} not in wordlist");
        }
    }

    #[test]
    fn fingerprint_differs_for_different_keys() {
        let vk1 = vec![1u8; 1952];
        let vk2 = vec![2u8; 1952];
        let ek = vec![0u8; 1184];
        assert_ne!(fingerprint_words(&vk1, &ek), fingerprint_words(&vk2, &ek));
    }

    /// A release shares the new address, which both forms take; only the
    /// tests' v1 sender shares the v0.2.x one.
    #[test]
    fn share_gives_the_new_address() {
        use crate::address::{Recipient, parse_recipient};
        let mut me = real_own_identity("Alice", 0x31);
        let text = share_text_in(false, &me);
        let Ok(Recipient::Address { label, addr }) = parse_recipient(&text) else {
            panic!("not a new address: {text}")
        };
        assert_eq!((label.as_deref(), addr), (Some("alice"), me.addr.0));
        let words = fingerprint_words(&me.ml_dsa_vk_bytes(), &me.ml_kem_ek_bytes()).join("-");
        assert!(text.ends_with(&format!("\nverify: {words}")), "{text}");

        // A name that others' forms would refuse is left out.
        me.alias = "Alice Smith".into();
        let Ok(Recipient::Address { label, addr }) = parse_recipient(&share_text_in(false, &me))
        else {
            panic!("not a new address")
        };
        assert_eq!((label, addr), (None, me.addr.0));

        let old = share_text_in(true, &me);
        let first = old.lines().next().unwrap();
        assert_eq!(first, identity_inbox_address(&me).unwrap());
        assert!(ContactCard::decode(first).is_ok());
    }

    #[test]
    fn contact_card_encode_decode_round_trip() {
        let addr = "EqJ5YpEEV3XLqEvKWLQHFhGAac2qXzSUoE6k2zbdnXBr";
        let card = ContactCard {
            version: ContactCard::VERSION,
            inbox_address: addr.to_string(),
            suggested_alias: Some("alice".into()),
            suggested_description: None,
        };
        let encoded = card.encode();
        assert_eq!(encoded, addr);
        let decoded = ContactCard::decode(&encoded).expect("decode should succeed");
        assert_eq!(decoded.inbox_address, addr);
    }

    #[test]
    fn contact_card_decode_trims_whitespace() {
        let addr = "EqJ5YpEEV3XLqEvKWLQHFhGAac2qXzSUoE6k2zbdnXBr";
        let decoded = ContactCard::decode(&format!("  {addr}\n")).expect("trim + decode");
        assert_eq!(decoded.inbox_address, addr);
    }

    #[test]
    fn contact_card_decode_rejects_invalid_bs58() {
        // Non-bs58 alphabet ('l' / '0' / 'O' / 'I' are excluded; whitespace).
        assert!(ContactCard::decode("not a real address").is_err());
        // Way too long — the stdlib decoder asserts exactly 32 bytes.
        let too_long = "z".repeat(128);
        assert!(ContactCard::decode(&too_long).is_err());
    }

    /// `default_tier()` must match `IdentityAftPrefs::default().required_tier` so
    /// that a freshly-created inbox and a v1 contact card for that inbox agree on
    /// the required AFT tier. A mismatch would cause the sender to mint at the
    /// wrong tier and get rejected by `verify_token_policy` in the inbox contract.
    #[test]
    fn default_tier_matches_aft_prefs_default() {
        use freenet_mail_wire_v1::local_state::IdentityAftPrefs;
        // IdentityAftPrefs uses String; parse the tier name for comparison.
        let prefs_tier_str = IdentityAftPrefs::default().required_tier;
        let prefs_tier: Tier = match prefs_tier_str.as_str() {
            "Min1" => Tier::Min1,
            "Min5" => Tier::Min5,
            "Min10" => Tier::Min10,
            "Min30" => Tier::Min30,
            "Hour1" => Tier::Hour1,
            "Hour3" => Tier::Hour3,
            "Hour6" => Tier::Hour6,
            "Hour12" => Tier::Hour12,
            "Day1" => Tier::Day1,
            "Day7" => Tier::Day7,
            "Day15" => Tier::Day15,
            "Day30" => Tier::Day30,
            "Day90" => Tier::Day90,
            "Day180" => Tier::Day180,
            "Day365" => Tier::Day365,
            other => panic!("unrecognised tier from IdentityAftPrefs::default(): {other}"),
        };
        assert_eq!(
            default_tier(),
            prefs_tier,
            "ContactCard v1 back-compat default tier must match the AFT prefs default \
             so freshly-created inboxes accept tokens minted from v1 cards",
        );
    }

    /// Older delegate payloads omit `inbox_wasm_hash` entirely. They
    /// must still decode and default to `None` so existing contacts
    /// keep working after the #251 improvement 4 schema bump.
    #[test]
    fn stored_contact_keys_missing_inbox_wasm_hash_defaults_to_none() {
        let json = br#"{
            "ml_dsa_vk_bytes":[1,2,3],
            "ml_kem_ek_bytes":[4,5,6],
            "suggested_alias":null,
            "verified":false
        }"#;
        let decoded: StoredContactKeys =
            serde_json::from_slice(json).expect("legacy payload must decode");
        assert_eq!(decoded.inbox_wasm_hash, None);
    }

    /// New payloads with `inbox_wasm_hash` round-trip cleanly so the
    /// sender always sees the recipient's advertised hash after a
    /// delegate reload.
    #[test]
    fn stored_contact_keys_with_inbox_wasm_hash_round_trips() {
        let original = StoredContactKeys {
            ml_dsa_vk_bytes: vec![1; 1952],
            ml_kem_ek_bytes: vec![2; 1184],
            suggested_alias: Some("alice".into()),
            verified: true,
            required_tier: Tier::Min10,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            inbox_wasm_hash: Some("EeAHzLBKgFG2dF7TdpeP3JLrHEqKnaznT7WVtnutaQXH".into()),
        };
        let bytes = serde_json::to_vec(&original).expect("serialise");
        let decoded: StoredContactKeys = serde_json::from_slice(&bytes).expect("deserialise");
        assert_eq!(decoded.inbox_wasm_hash, original.inbox_wasm_hash);
    }

    fn make_contact(alias: &str, vk: u8, ek: u8) -> Contact {
        Contact {
            local_alias: alias.into(),
            suggested_alias: None,
            description: String::new(),
            ml_dsa_vk_bytes: vec![vk; 1952],
            ml_kem_ek_bytes: vec![ek; 1184],
            required_tier: Tier::Day1,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verified: false,
            inbox_wasm_hash: None,
        }
    }

    #[test]
    fn insert_contact_rejects_alias_with_different_vk() {
        // Use a thread-local scope by clearing first.
        reset_address_book();
        insert_contact(make_contact("bob", 1, 2)).unwrap();
        let err =
            insert_contact(make_contact("bob", 3, 2)).expect_err("different VK should be rejected");
        assert!(err.contains("different contact"), "got: {err}");
    }

    /// A forged card with a known contact's signing key and another
    /// encryption key, under a new name, is refused: one entry per signing
    /// key, so which keys a message goes to can never depend on the name.
    #[test]
    fn a_second_contact_with_a_stored_signing_key_is_refused() {
        reset_address_book();
        insert_contact(make_contact("dupvk-bob", 41, 2)).unwrap();
        let err = insert_contact(make_contact("dupvk-bob2", 41, 9)).unwrap_err();
        assert!(err.contains("already in your address book"), "got: {err}");
        let err = insert_contact(make_contact("dupvk-bob3", 41, 2)).unwrap_err();
        assert!(err.contains("\"dupvk-bob\""), "got: {err}");
        // Updating the existing entry still works.
        insert_contact(make_contact("dupvk-bob", 41, 2)).unwrap();
    }

    /// Two entries with one signing key and different encryption keys (data
    /// from before keys were kept unique, or a forged card): a draft recorded
    /// for that key goes to neither, whichever name the To field holds,
    /// since nothing says which card is real. Same keys under two names
    /// are not a conflict.
    #[test]
    fn a_recorded_key_shared_by_two_entries_is_held_until_resolved() {
        reset_address_book();
        let real = make_contact("shared-bob", 42, 2);
        let forged = make_contact("shared-bob2", 42, 9);
        ADDRESS_BOOK.with(|ab| {
            let mut ab = ab.borrow_mut();
            ab.insert("shared-bob".into(), Entry::Contact(real.clone()));
            ab.insert("shared-bob2".into(), Entry::Contact(forged));
        });
        bump_address_book_gen();
        // Both names record the same address (it derives from the signing
        // key alone); neither may be sent to while the cards disagree.
        let chosen = recipient_address(&lookup("shared-bob").unwrap());
        for typed in ["shared-bob", "shared-bob2"] {
            let err = resolve_for_send(typed, Some(&chosen), false).unwrap_err();
            assert!(err.contains("may be forged"), "{typed}: {err}");
        }
        // Naming neither settles nothing.
        assert!(resolve_for_send("someone-else", Some(&chosen), false).is_err());
        // The same keys under a second name are no conflict.
        ADDRESS_BOOK.with(|ab| {
            ab.borrow_mut().remove("shared-bob2");
            ab.borrow_mut().insert(
                "shared-bob-too".into(),
                Entry::Contact(make_contact("shared-bob-too", 42, 2)),
            );
        });
        bump_address_book_gen();
        let r = resolve_for_send("shared-bob", Some(&chosen), false).unwrap();
        assert_eq!(r.ml_kem_ek_bytes, real.ml_kem_ek_bytes);
    }

    fn make_contact_suggested(local: &str, suggested: Option<&str>, vk: u8, ek: u8) -> Contact {
        Contact {
            suggested_alias: suggested.map(Rc::from),
            ..make_contact(local, vk, ek)
        }
    }

    #[test]
    fn lookup_resolves_by_local_alias() {
        reset_address_book();
        insert_contact(make_contact_suggested("7511", Some("test7511"), 1, 2)).unwrap();
        let r = lookup("7511").expect("exact local alias resolves");
        assert_eq!(&*r.local_alias, "7511");
        assert!(!r.is_own);
    }

    #[test]
    fn lookup_falls_back_to_suggested_alias() {
        // The user relabelled the contact "7511" but types the name the
        // sender advertised ("test7511"). The fallback must still resolve.
        reset_address_book();
        insert_contact(make_contact_suggested("7511", Some("test7511"), 1, 2)).unwrap();
        let r = lookup("test7511").expect("suggested alias resolves on local-alias miss");
        assert_eq!(
            &*r.local_alias, "7511",
            "resolved recipient keeps the local alias, not the suggested one"
        );
    }

    #[test]
    fn lookup_exact_local_alias_wins_over_suggested() {
        // If one contact's local_alias equals another contact's
        // suggested_alias, the exact local-alias match must win.
        reset_address_book();
        insert_contact(make_contact_suggested("shared", Some("other"), 1, 2)).unwrap();
        insert_contact(make_contact_suggested("real", Some("shared"), 3, 4)).unwrap();
        let r = lookup("shared").expect("resolves");
        assert_eq!(
            &*r.local_alias, "shared",
            "exact local-alias match must win over a suggested-alias collision"
        );
    }

    #[test]
    fn lookup_unknown_alias_returns_none() {
        reset_address_book();
        insert_contact(make_contact_suggested("7511", Some("test7511"), 1, 2)).unwrap();
        assert!(lookup("nobody").is_none());
    }

    #[test]
    fn lookup_no_suggested_alias_is_local_only() {
        reset_address_book();
        insert_contact(make_contact_suggested("7511", None, 1, 2)).unwrap();
        assert!(lookup("7511").is_some());
        assert!(lookup("anything-else").is_none());
    }

    fn own_identity(alias: &str) -> Identity {
        let info = freenet_mail_protocol::IdentityInfo {
            addr: freenet_mail_protocol::Addr([0x77; 24]),
            vk: Vec::new().into(),
            ek: Vec::new().into(),
            alias: alias.to_string(),
            description: String::new(),
            confirmed: true,
            generation: 1,
        };
        Identity::from_info(&info, crate::app::UserId::new())
    }

    /// A contact with a real verifying key, so its inbox address derives.
    fn real_contact(alias: &str, seed: u8) -> Contact {
        Contact {
            ml_dsa_vk_bytes: crate::test_util::real_vk_bytes(seed),
            ..make_contact(alias, 0, seed)
        }
    }

    /// An identity with a real verifying key.
    fn real_own_identity(alias: &str, seed: u8) -> Identity {
        let info = freenet_mail_protocol::IdentityInfo {
            addr: freenet_mail_protocol::Addr([seed; 24]),
            vk: crate::test_util::real_vk_bytes(seed).into(),
            ek: vec![seed; 1184].into(),
            alias: alias.to_string(),
            description: String::new(),
            confirmed: true,
            generation: 1,
        };
        Identity::from_info(&info, crate::app::UserId::new())
    }

    /// A draft addressed to contact "alice" must not go to your own
    /// identity once one takes the name "alice": the draft recorded the
    /// contact's address, and the send is refused with a message instead of
    /// silently routing elsewhere.
    #[test]
    fn a_draft_for_a_contact_is_not_sent_to_an_identity_that_took_its_name() {
        reset_address_book();
        insert_contact(real_contact("rfs-alice", 21)).unwrap();
        let chosen = address_choice("rfs-alice").expect("the contact resolves to an address");
        assert_eq!(
            resolve_for_send("rfs-alice", Some(&chosen), false).map(|r| r.is_own),
            Ok(false)
        );

        // An identity named "rfs-alice" arrives; the contact is relabelled.
        register_identity(&real_own_identity("rfs-alice", 22));
        let err = resolve_for_send("rfs-alice", Some(&chosen), false).unwrap_err();
        assert!(err.contains("now names a different key"), "got: {err}");

        // Choosing the contact again by its label goes to the contact.
        let label = relabelled_from("rfs-alice")
            .pop()
            .expect("the contact was relabelled");
        let again = address_choice(&label).expect("the label resolves");
        assert_eq!(again, chosen, "same contact, same address");
        let r = resolve_for_send(&label, Some(&again), false).unwrap();
        assert!(!r.is_own);
    }

    /// An older draft with no recorded address whose name became ambiguous
    /// is not resolved to a guess: the user is asked to choose.
    #[test]
    fn an_unaddressed_draft_with_an_ambiguous_name_asks_the_user() {
        reset_address_book();
        insert_contact(real_contact("amb-bob", 31)).unwrap();
        register_identity(&real_own_identity("amb-bob", 32));
        let (chosen, ambiguous) = initial_choice(None, true, "amb-bob");
        assert_eq!(chosen, None, "nothing is recorded for it");
        assert!(ambiguous);
        let err = resolve_for_send("amb-bob", None, ambiguous).unwrap_err();
        assert!(err.contains("ambiguous"), "got: {err}");

        // A fresh compose prefilled with the name is not a reopened draft:
        // the name is chosen now, and means the entry that holds it.
        let (chosen, ambiguous) = initial_choice(None, false, "amb-bob");
        assert!(chosen.is_some() && !ambiguous);
    }

    /// Typing or picking a name means the entry that holds it now, even if a
    /// contact was moved off that name: your own identity that took a
    /// contact's name can be written to.
    #[test]
    fn a_typed_name_an_identity_took_from_a_contact_is_sendable() {
        reset_address_book();
        insert_contact(real_contact("took-bob", 51)).unwrap();
        register_identity(&real_own_identity("took-bob", 52));
        assert!(is_ambiguous_name("took-bob"), "a contact was moved off it");
        let chosen = address_choice("took-bob").expect("the typed name is chosen");
        let r = resolve_for_send("took-bob", Some(&chosen), false).unwrap();
        assert!(r.is_own, "it goes to the identity that holds the name");
        let r = resolve_for_send("took-bob", None, false).unwrap();
        assert!(r.is_own);
    }

    /// Two contacts that clashed on a name were both moved off it; a new
    /// contact given that name afterwards can be sent to by it.
    #[test]
    fn a_new_contact_reusing_a_clashed_name_is_sendable() {
        reset_address_book();
        let (contacts, clashed) = crate::app::contact_store::disambiguate(
            vec![real_contact("re-bob", 61), real_contact("re-bob", 62)],
            |_| false,
        );
        assert_eq!(clashed, vec!["re-bob".to_string()]);
        for c in contacts {
            insert_contact(c).unwrap();
        }
        let fresh = real_contact("re-bob", 63);
        let fresh_vk = fresh.ml_dsa_vk_bytes.clone();
        insert_contact(fresh).unwrap();
        let chosen = address_choice("re-bob").expect("the new contact is chosen");
        let r = resolve_for_send("re-bob", Some(&chosen), false).unwrap();
        assert_eq!(r.ml_dsa_vk_bytes, fresh_vk, "it goes to the new contact");
    }

    /// A draft records the recipient's key, not their inbox contract: the
    /// same contact on a different inbox contract code (a new inbox
    /// generation) is still the recorded recipient.
    #[test]
    fn a_recorded_recipient_survives_a_change_of_inbox_contract() {
        reset_address_book();
        let on_old = Contact {
            inbox_wasm_hash: Some(crate::inbox::LEGACY_INBOX_CODE_HASHES[0].to_string()),
            ..real_contact("gen-erin", 71)
        };
        insert_contact(on_old.clone()).unwrap();
        let chosen = address_choice("gen-erin").unwrap();
        // The contact re-imported on the current inbox contract.
        insert_contact(Contact {
            inbox_wasm_hash: None,
            ..on_old.clone()
        })
        .unwrap();
        let r = resolve_for_send("gen-erin", Some(&chosen), false)
            .expect("the recorded recipient still resolves");
        assert_eq!(r.ml_dsa_vk_bytes, on_old.ml_dsa_vk_bytes);
        assert_eq!(r.inbox_wasm_hash, None, "sent to their current inbox");
    }

    /// Removing one of two contacts that clashed on a name gives the other
    /// its name back, without a reload.
    #[test]
    fn removing_one_of_two_clashed_contacts_frees_the_name() {
        reset_address_book();
        let (contacts, _) = crate::app::contact_store::disambiguate(
            vec![real_contact("two-gil", 91), real_contact("two-gil", 92)],
            |_| false,
        );
        let labels: Vec<String> = contacts.iter().map(|c| c.local_alias.to_string()).collect();
        let kept_vk = contacts[1].ml_dsa_vk_bytes.clone();
        for c in contacts {
            insert_contact(c).unwrap();
        }
        assert!(is_ambiguous_name("two-gil"));
        remove_contact(&labels[0]);
        assert!(!is_ambiguous_name("two-gil"), "one contact is left");
        let r = lookup("two-gil").expect("the remaining contact has the name back");
        assert_eq!(r.ml_dsa_vk_bytes, kept_vk);
        assert!(lookup(&labels[1]).is_none(), "its clash label is gone");

        // With an identity holding the name, the contact keeps its label.
        reset_address_book();
        let (contacts, _) = crate::app::contact_store::disambiguate(
            vec![real_contact("idg", 93), real_contact("idg", 94)],
            |_| false,
        );
        let first = contacts[0].local_alias.to_string();
        for c in contacts {
            insert_contact(c).unwrap();
        }
        register_identity(&real_own_identity("idg", 95));
        remove_contact(&first);
        assert_eq!(entry_is_own("idg"), Some(true), "the identity keeps it");
    }

    /// A clash label never lands on a name another stored contact has, so
    /// no contact is dropped when the labelled ones are inserted.
    #[test]
    fn a_clash_label_never_collides_with_another_stored_contact() {
        reset_address_book();
        let a = real_contact("col-hal", 101);
        let label = crate::app::contact_store::clash_label(&a).to_string();
        let squatter = real_contact(&label, 102);
        let (contacts, _) = crate::app::contact_store::disambiguate(
            vec![a, real_contact("col-hal", 103), squatter],
            |_| false,
        );
        for c in contacts {
            insert_contact(c).expect("every stored contact is inserted");
        }
        assert_eq!(entry_is_own(&label), Some(false));
        assert_eq!(
            ADDRESS_BOOK.with(|ab| ab.borrow().len()),
            3,
            "all three contacts are in the address book"
        );
    }

    /// "Removed" and "can't resolve" are told apart.
    #[test]
    fn an_unresolvable_recorded_recipient_says_so() {
        reset_address_book();
        insert_contact(real_contact("bad-fay", 81)).unwrap();
        let err = resolve_for_send("bad-fay", Some("fmail-addr:not-bs58!"), false).unwrap_err();
        assert!(err.contains("Couldn't work out"), "got: {err}");
        let err = resolve_for_send("bad-fay", Some("fmail-addr:2"), false).unwrap_err();
        assert!(err.contains("Couldn't work out"), "a short address: {err}");
    }

    /// A recorded recipient that has since been removed is refused, not
    /// replaced by whoever now has the name.
    #[test]
    fn a_removed_recorded_recipient_is_refused() {
        reset_address_book();
        insert_contact(real_contact("gone-carol", 41)).unwrap();
        let chosen = address_choice("gone-carol").unwrap();
        remove_contact("gone-carol");
        insert_contact(real_contact("gone-carol", 42)).unwrap();
        let err = resolve_for_send("gone-carol", Some(&chosen), false).unwrap_err();
        assert!(err.contains("no longer in your address book"), "got: {err}");
    }

    /// Moving a contact to its clash label never overwrites whatever holds
    /// that label already.
    #[test]
    fn a_clash_label_never_overwrites_an_existing_entry() {
        reset_address_book();
        let contact = make_contact("lbl-dan", 5, 6);
        let label = crate::app::contact_store::clash_label(&contact);
        // Something already holds the clash label.
        insert_contact(make_contact(&label, 7, 8)).unwrap();
        insert_contact(contact).unwrap();
        register_identity(&own_identity("lbl-dan"));
        let holder = ADDRESS_BOOK.with(|ab| match ab.borrow().get(label.as_ref()) {
            Some(Entry::Contact(c)) => Some(c.ml_dsa_vk_bytes[0]),
            _ => None,
        });
        assert_eq!(holder, Some(7), "the existing entry keeps the label");
        let moved = relabelled_from("lbl-dan");
        assert_eq!(moved, vec![format!("{label}-2")]);
        assert_eq!(entry_is_own(&moved[0]), Some(false));
    }

    fn entry_is_own(alias: &str) -> Option<bool> {
        ADDRESS_BOOK.with(|ab| ab.borrow().get(alias).map(|e| matches!(e, Entry::Own(_))))
    }

    /// Contacts and identities load in separate tasks. Whichever arrives
    /// first, an identity and a stored contact sharing an alias both stay
    /// in the address book: the identity has the bare alias, and the contact
    /// moves to its clash label rather than being silently overwritten.
    #[test]
    fn an_identity_arriving_after_a_same_named_contact_does_not_drop_it() {
        reset_address_book();
        let contact = make_contact("clash-alice", 5, 6);
        let label = crate::app::contact_store::clash_label(&contact);
        insert_contact(contact).unwrap();
        register_identity(&own_identity("clash-alice"));
        assert_eq!(entry_is_own("clash-alice"), Some(true));
        assert_eq!(
            entry_is_own(&label),
            Some(false),
            "the contact is kept, under its clash label"
        );

        // Identity first, then the contact: the load's `disambiguate` sees
        // the identity and labels the contact the same way.
        reset_address_book();
        register_identity(&own_identity("clash-alice"));
        let (contacts, clashed) = crate::app::contact_store::disambiguate(
            vec![make_contact("clash-alice", 5, 6)],
            |alias| entry_is_own(alias) == Some(true),
        );
        assert_eq!(clashed, vec!["clash-alice".to_string()]);
        for c in contacts {
            insert_contact(c).unwrap();
        }
        assert_eq!(entry_is_own("clash-alice"), Some(true));
        assert_eq!(entry_is_own(&label), Some(false));
    }

    /// A stored card can carry the signing key of one of your identities, with
    /// an encryption key that is not yours. It is not sent to, whichever of
    /// the two arrives first, and a later load does not bring it back.
    #[test]
    fn a_contact_with_an_identitys_signing_key_goes_when_the_identity_arrives() {
        reset_address_book();
        let me = real_own_identity("own-me", 41);
        let card = |alias: &str| Contact {
            ml_kem_ek_bytes: vec![42; 1184],
            ..real_contact(alias, 41)
        };
        insert_contact(real_contact("own-bob", 43)).unwrap();
        load_contact(card("own-card")).unwrap();
        register_identity(&me);
        assert_eq!(entry_is_own("own-me"), Some(true));
        assert_eq!(entry_is_own("own-card"), None);
        assert_eq!(entry_is_own("own-bob"), Some(false), "others stay");
        assert!(was_removed(&me.ml_dsa_vk_bytes()));
        let names = || -> Vec<String> {
            contacts_set_aside()
                .iter()
                .map(|c| c.local_alias.to_string())
                .collect()
        };
        assert_eq!(names(), ["own-card"], "the user can still delete it");

        // The same under the identity's own name: it leaves no label behind
        // that would make the name ambiguous.
        reset_address_book();
        load_contact(card("own-me")).unwrap();
        register_identity(&me);
        assert_eq!(entry_is_own("own-me"), Some(true));
        assert!(all_contacts().is_empty());
        assert!(!is_ambiguous_name("own-me"));

        // Two such cards that shared a name both go: taking the first out
        // gives the second the name back.
        reset_address_book();
        let other = Contact {
            ml_kem_ek_bytes: vec![43; 1184],
            ..card("own-card")
        };
        let (cards, _) =
            crate::app::contact_store::disambiguate(vec![card("own-card"), other], |_| false);
        for c in cards {
            load_contact(c).unwrap();
        }
        assert_eq!(all_contacts().len(), 2);
        register_identity(&me);
        assert!(all_contacts().is_empty());
        assert_eq!(names(), ["own-card"], "they share one stored record");
        // It is an ordinary contact's key once the identity is gone.
        remove_own_identity(&me);
        assert!(names().is_empty());
        reset_address_book();
    }

    /// A contact given its clash label while its Verify dialog is open is still
    /// the one the user verified; one deleted meanwhile is not brought back.
    #[test]
    fn verifying_finds_the_contact_by_its_keys() {
        reset_address_book();
        let opened = make_contact("mv-bob", 5, 6);
        insert_contact(opened.clone()).unwrap();
        register_identity(&own_identity("mv-bob"));
        let label = crate::app::contact_store::clash_label(&opened);

        let verified = mark_verified(&opened).expect("it is still a contact");
        assert_eq!(verified.local_alias, label);
        insert_contact(verified).expect("the address book takes it");
        assert!(contact_by_vk(&opened.ml_dsa_vk_bytes).unwrap().verified);

        // Another encryption key has other words: not what was verified.
        let other_card = make_contact("mv-bob", 5, 7);
        assert!(mark_verified(&other_card).is_none());

        remove_contact(&label);
        assert!(mark_verified(&opened).is_none());
        reset_address_book();
    }

    /// An identity took the contact's name. The contact can be given another,
    /// not the identity's, and once the identity is gone it can have its own
    /// name back: only it was moved off that name.
    #[test]
    fn a_contact_moved_off_an_identitys_name_can_be_renamed() {
        reset_address_book();
        let opened = make_contact("rn-bob", 5, 6);
        insert_contact(opened.clone()).unwrap();
        let me = own_identity("rn-bob");
        register_identity(&me);
        let refusal = rename_contact(&opened, "rn-bob").unwrap_err();
        assert!(refusal.contains("your identities"), "{refusal}");

        let renamed = rename_contact(&opened, "rn-robert").unwrap();
        assert_eq!(&*renamed.local_alias, "rn-robert");
        assert_eq!(&*given_name("rn-robert"), "rn-robert");
        assert!(!is_ambiguous_name("rn-bob"), "it is the identity's alone");
        assert_eq!(entry_is_own("rn-bob"), Some(true));

        reset_address_book();
        insert_contact(opened.clone()).unwrap();
        register_identity(&me);
        remove_own_identity(&me);
        rename_contact(&opened, "rn-bob").unwrap();
        assert_eq!(entry_is_own("rn-bob"), Some(false));
        assert!(!is_ambiguous_name("rn-bob"));
        reset_address_book();
    }

    /// The editor starts with the clash label. Saving it as it is keeps it as
    /// the contact's name, which settles the clash like any other name.
    #[test]
    fn a_clash_label_can_be_kept_as_the_name() {
        reset_address_book();
        let two = vec![make_contact("kl-bob", 1, 2), make_contact("kl-bob", 3, 4)];
        let (two, _) = crate::app::contact_store::disambiguate(two, |_| false);
        for c in &two {
            load_contact(c.clone()).unwrap();
        }
        let label = two[0].local_alias.clone();
        assert_eq!(rename_contact(&two[0], &label).unwrap().local_alias, label);
        assert_eq!(given_name(&label), label, "what is stored");
        let other = lookup("kl-bob").unwrap();
        assert_eq!(other.ml_dsa_vk_bytes, two[1].ml_dsa_vk_bytes);
        // An ordinary name saved as it is stays, and is not "taken".
        assert!(rename_contact(&two[1], "kl-bob").is_ok());
        assert_eq!(all_contacts().len(), 2);
        reset_address_book();
    }

    /// A card from v0.2.x suggests a name for its owner, which finds the
    /// contact too. Once the user has renamed it, that name does not.
    #[test]
    fn the_name_a_contact_was_renamed_from_no_longer_finds_it() {
        reset_address_book();
        let a = make_contact_suggested("sn-bob", Some("sn-bob"), 1, 2);
        let b = make_contact("sn-bob", 3, 4);
        let (two, _) = crate::app::contact_store::disambiguate(vec![a, b], |_| false);
        for c in &two {
            load_contact(c.clone()).unwrap();
        }
        for (c, name) in two.iter().zip(["sn-home", "sn-work"]) {
            rename_contact(c, name).unwrap();
        }
        assert!(lookup("sn-bob").is_none());
        // A suggested name the user never used for it still does.
        reset_address_book();
        let c = make_contact_suggested("sn-carol", Some("sn-caz"), 5, 6);
        insert_contact(c.clone()).unwrap();
        rename_contact(&c, "sn-caroline").unwrap();
        assert!(lookup("sn-caz").is_some());
        reset_address_book();
    }

    /// The To field reads an address as an address, so as a name it would send
    /// mail to someone else or to nobody.
    #[test]
    fn an_address_is_refused_as_a_name() {
        reset_address_book();
        let bob = make_contact("ad-bob", 1, 2);
        insert_contact(bob.clone()).unwrap();
        let addr = crate::address::display(&[7; 24]);
        let legacy = bs58::encode([7u8; 32]).into_string();
        for name in [addr.clone(), format!("carol@{addr}"), legacy] {
            let refusal = rename_contact(&bob, &name).unwrap_err();
            assert!(refusal.contains("address"), "{name}: {refusal}");
        }
        rename_contact(&bob, "Bob (work) @ home").unwrap();
        reset_address_book();
    }

    /// Reply and Resend on a sent message write to whoever it went to, though
    /// the name it was addressed by is another contact's now.
    #[test]
    fn a_sent_message_is_answered_to_its_recipient_after_a_rename() {
        reset_address_book();
        let (a, b) = (make_contact("sr-bob", 1, 2), make_contact("sr-b", 3, 4));
        insert_contact(a.clone()).unwrap();
        insert_contact(b.clone()).unwrap();
        let addr = freenet_mail_protocol::address::address_of(&a.ml_dsa_vk_bytes);
        let recorded = [crate::address::display(&addr.0), a.fingerprint_full()];
        rename_contact(&a, "sr-robert").unwrap();
        rename_contact(&b, "sr-bob").unwrap();
        for r in &recorded {
            assert_eq!(sent_recipient("sr-bob", r), "sr-robert");
        }
        // Not in the address book any more: their address still reaches them,
        // but words do not, and the name is someone else's.
        remove_contact("sr-robert");
        assert_eq!(sent_recipient("sr-bob", &recorded[0]), recorded[0]);
        assert_eq!(sent_recipient("sr-bob", &recorded[1]), "");
        assert_eq!(sent_recipient("sr-gone", &recorded[1]), "sr-gone");
        assert_eq!(sent_recipient("sr-bob", ""), "sr-bob", "nothing recorded");
        reset_address_book();
    }

    /// A third contact was given the name that two contacts had lost. Once it
    /// gives the name up and one of the two is left, that one gets it back, as
    /// the next load would do.
    #[test]
    fn renaming_the_holder_of_a_clashed_name_gives_it_to_the_last_contact_that_lost_it() {
        reset_address_book();
        let bob = make_contact("gb-bob", 1, 2);
        insert_contact(bob.clone()).unwrap();
        make_ambiguous("gb-bob");
        let newer = make_contact("gb-bob", 3, 4);
        insert_contact(newer.clone()).unwrap();
        rename_contact(&newer, "gb-new").unwrap();
        assert_eq!(
            lookup("gb-bob").unwrap().ml_dsa_vk_bytes,
            bob.ml_dsa_vk_bytes
        );
        assert_eq!(
            lookup("gb-new").unwrap().ml_dsa_vk_bytes,
            newer.ml_dsa_vk_bytes
        );
        reset_address_book();
    }

    /// An identity can be given the very name of a contact's clash label. The
    /// contact moves to another label and keeps the name the user gave it.
    #[test]
    fn a_contact_moved_off_its_label_keeps_its_given_name() {
        reset_address_book();
        let bob = make_contact("bob", 5, 6);
        insert_contact(bob.clone()).unwrap();
        register_identity(&own_identity("bob"));
        let label = crate::app::contact_store::clash_label(&bob);
        register_identity(&own_identity(&label));
        assert_eq!(entry_is_own(&label), Some(true));
        let shown = contact_by_vk(&bob.ml_dsa_vk_bytes).unwrap().local_alias;
        assert_ne!(shown, label);
        assert_eq!(&*given_name(&shown), "bob");
        assert_eq!(relabelled_from("bob"), [shown.to_string()]);
        assert!(!is_ambiguous_name(&label), "it is the identity's name now");
        reset_address_book();
    }

    /// A name that contacts share is refused as ambiguous, naming them; it is
    /// not said to be missing from the address book.
    #[test]
    fn a_shared_name_is_refused_as_ambiguous() {
        reset_address_book();
        let two = vec![make_contact("bob", 1, 2), make_contact("bob", 3, 4)];
        let (two, _) = crate::app::contact_store::disambiguate(two, |_| false);
        for c in &two {
            load_contact(c.clone()).unwrap();
        }
        let refusal = resolve_for_send("bob", None, false).unwrap_err();
        assert!(refusal.contains("ambiguous"), "{refusal}");
        for c in &two {
            assert!(refusal.contains(&*c.local_alias), "{refusal}");
        }
        reset_address_book();
    }

    /// A contact moved to its clash label lost the bare alias because it is
    /// ambiguous; the suggested-alias fallback must not hand that alias back
    /// to it, and two contacts advertising one name resolve to neither.
    #[test]
    fn the_suggested_alias_fallback_never_resolves_an_ambiguous_alias() {
        reset_address_book();
        let relabelled = Contact {
            local_alias: "bob~0a0b0c".into(),
            ..make_contact_suggested("x", Some("bob"), 1, 2)
        };
        insert_contact(relabelled).unwrap();
        note_relabelled("bob~0a0b0c", "bob");
        assert!(
            lookup("bob").is_none(),
            "a relabelled contact does not get its bare alias back"
        );
        insert_contact(make_contact_suggested("bob-work", Some("bob"), 3, 4)).unwrap();
        assert!(
            lookup("bob").is_none(),
            "nor does another contact that suggests the name take it"
        );

        // A contact the user deliberately named with a `~` is not a clash
        // label, so its suggested alias still resolves.
        reset_address_book();
        let named = Contact {
            local_alias: "bob~work".into(),
            ..make_contact_suggested("x", Some("bob"), 1, 2)
        };
        insert_contact(named).unwrap();
        assert_eq!(
            lookup("bob").map(|r| r.local_alias.to_string()).as_deref(),
            Some("bob~work"),
            "a `~` in a name the user chose is not a relabel"
        );

        reset_address_book();
        insert_contact(make_contact_suggested("bob-one", Some("bob"), 1, 2)).unwrap();
        insert_contact(make_contact_suggested("bob-two", Some("bob"), 3, 4)).unwrap();
        assert!(
            lookup("bob").is_none(),
            "two contacts suggest it: neither wins"
        );

        reset_address_book();
        insert_contact(make_contact_suggested("bob-one", Some("bob"), 1, 2)).unwrap();
        assert_eq!(
            lookup("bob").map(|r| r.local_alias.to_string()).as_deref(),
            Some("bob-one"),
            "a single unambiguous suggestion still resolves"
        );
    }

    #[test]
    fn insert_contact_rejects_alias_with_different_ek() {
        // Same VK but a substituted EK must also be rejected, otherwise an
        // attacker who knows the recipient's signing pubkey could swap in
        // their own encryption key under a trusted alias.
        reset_address_book();
        insert_contact(make_contact("alice", 4, 5)).unwrap();
        let err = insert_contact(make_contact("alice", 4, 9))
            .expect_err("different EK should be rejected");
        assert!(err.contains("different contact"), "got: {err}");
    }

    /// Contacts the delegate holds that share a signing key with different
    /// encryption keys (data from before each key was kept unique, or a
    /// forged card) are both kept on load, whatever their order, and mail
    /// to that key is refused until one is deleted.
    #[test]
    fn stored_contacts_sharing_a_signing_key_are_kept_and_held() {
        for order in [["bob", "bob2"], ["bob2", "bob"]] {
            reset_address_book();
            for alias in order {
                let ek = if alias == "bob" { 5 } else { 9 };
                load_contact(make_contact(alias, 4, ek)).unwrap();
            }
            assert!(lookup("bob").is_some() && lookup("bob2").is_some());
            let real = lookup("bob").unwrap();
            assert!(key_conflict(&real.ml_dsa_vk_bytes));
            // Neither by name, nor by an address recorded earlier.
            let chosen = recipient_address(&real);
            for (typed, chosen) in [
                ("bob", None),
                ("bob2", None),
                ("bob", Some(chosen.as_str())),
            ] {
                let err = resolve_for_send(typed, chosen, false).unwrap_err();
                assert!(err.contains("may be forged"), "{typed}: {err}");
            }
            // Resolved by deleting the wrong one.
            remove_contact("bob2");
            assert!(!key_conflict(&real.ml_dsa_vk_bytes));
            assert!(resolve_for_send("bob", None, false).is_ok());
            // The one stored record (one per signing key) is rewritten to
            // the kept entry, not deleted with the other (round-8 X4).
            match persist_after_removal(&real.ml_dsa_vk_bytes) {
                PersistAfterRemoval::Rewrite(kept) => {
                    assert_eq!(&*kept.local_alias, "bob");
                    assert_eq!(kept.ml_kem_ek_bytes, real.ml_kem_ek_bytes);
                }
                PersistAfterRemoval::Delete => panic!("the kept contact's record was deleted"),
            }
        }
        // A new import still refuses a second entry for one signing key.
        reset_address_book();
        insert_contact(make_contact("bob", 4, 5)).unwrap();
        assert!(insert_contact(make_contact("bob2", 4, 9)).is_err());
    }

    #[test]
    fn insert_contact_overwrites_when_keys_match() {
        reset_address_book();
        let mut c = make_contact("carol", 7, 8);
        insert_contact(c.clone()).unwrap();
        c.description = "updated".into();
        c.verified = true;
        insert_contact(c.clone()).expect("same fingerprint should overwrite");
        let stored = all_contacts()
            .into_iter()
            .find(|x| &*x.local_alias == "carol")
            .unwrap();
        assert_eq!(stored.description, "updated");
        assert!(stored.verified);
    }

    #[test]
    fn lookup_finds_inserted_contact() {
        reset_address_book();
        insert_contact(make_contact("dave", 11, 12)).unwrap();
        let r = lookup("dave").expect("contact should resolve");
        assert!(!r.is_own);
        assert!(!r.verified);
        assert_eq!(r.ml_dsa_vk_bytes.len(), 1952);
        assert_eq!(r.ml_kem_ek_bytes.len(), 1184);
        assert_eq!(
            r.fingerprint,
            fingerprint_words(&vec![11; 1952], &vec![12; 1184])
        );
    }

    #[test]
    fn lookup_misses_for_unknown_alias() {
        reset_address_book();
        assert!(lookup("nobody").is_none());
    }

    #[test]
    fn remove_contact_clears_lookup() {
        reset_address_book();
        insert_contact(make_contact("eve", 13, 14)).unwrap();
        assert!(lookup("eve").is_some());
        remove_contact("eve");
        assert!(lookup("eve").is_none());
    }

    #[test]
    fn filter_contacts_empty_needle_returns_nothing() {
        reset_address_book();
        insert_contact(make_contact("alice", 1, 2)).unwrap();
        assert!(
            filter_contacts("", 8).is_empty(),
            "blank needle must return []"
        );
    }

    #[test]
    fn filter_contacts_case_insensitive_alias_substring() {
        reset_address_book();
        insert_contact(make_contact("Alice", 1, 2)).unwrap();
        insert_contact(make_contact("bob", 3, 4)).unwrap();
        insert_contact(make_contact("alice-work", 5, 6)).unwrap();

        // "ali" should match "Alice" and "alice-work", not "bob".
        let results = filter_contacts("ali", 8);
        assert_eq!(results.len(), 2, "expected 2 matches for 'ali'");
        // Both "Alice" and "alice-work" contain "ali" as a prefix; alphabetical
        // order within the same tier puts "Alice" before "alice-work".
        assert_eq!(&*results[0].local_alias, "Alice");
        assert_eq!(&*results[1].local_alias, "alice-work");

        // Case-insensitive: "ALI" should also match both.
        let upper = filter_contacts("ALI", 8);
        assert_eq!(upper.len(), 2, "case-insensitive match for 'ALI'");
    }

    /// Description matches are intentionally NOT surfaced (adversarial-shadowing
    /// fix). A contact whose description contains the needle must not appear.
    #[test]
    fn filter_contacts_does_not_match_description() {
        reset_address_book();
        let mut c = make_contact("carol", 7, 8);
        c.description = "work colleague".into();
        insert_contact(c).unwrap();

        // "colleague" only appears in the description, not the alias or
        // fingerprint — must return no results.
        let results = filter_contacts("colleague", 8);
        assert!(
            results.is_empty(),
            "description-only match must be suppressed (adversarial shadowing fix)"
        );
    }

    /// Alias-prefix matches sort before alias-substring matches, and verified
    /// contacts sort before unverified within the same tier.
    #[test]
    fn filter_contacts_tier_and_verified_sort() {
        reset_address_book();
        // "alice" is a prefix match for "ali" — tier 0.
        let mut alice = make_contact("alice", 1, 2);
        alice.verified = true;
        insert_contact(alice).unwrap();
        // "alice-work" is also a prefix match for "ali" — tier 0, not verified.
        insert_contact(make_contact("alice-work", 5, 6)).unwrap();
        // "malice" contains "ali" but doesn't start with it — tier 1.
        insert_contact(make_contact("malice", 9, 10)).unwrap();

        let results = filter_contacts("ali", 8);
        assert_eq!(results.len(), 3);
        // Tier 0 verified: "alice"
        assert_eq!(&*results[0].local_alias, "alice");
        // Tier 0 unverified: "alice-work"
        assert_eq!(&*results[1].local_alias, "alice-work");
        // Tier 1 (substring): "malice"
        assert_eq!(&*results[2].local_alias, "malice");
    }

    #[test]
    fn filter_contacts_respects_limit() {
        reset_address_book();
        for i in 0..10u8 {
            insert_contact(make_contact(&format!("user{i}"), i, i.wrapping_add(1))).unwrap();
        }
        // "user" matches all 10, but limit=3 caps the result.
        let results = filter_contacts("user", 3);
        assert_eq!(results.len(), 3);
    }

    /// Identity → bs58 address derivation must match `inbox_key_for`, so
    /// the address sender pastes round-trips through the contract id used
    /// internally for routing + AFT alloc.
    #[test]
    fn identity_inbox_address_round_trips_through_inbox_key_for() {
        use ml_dsa::{MlDsa65, signature::Keypair as MlDsaKeypair};
        use std::str::FromStr;
        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[42u8; 32].into());
        let vk = MlDsaKeypair::verifying_key(&sk);
        let vk_bytes = vk.encode().to_vec();
        let key = crate::inbox::inbox_key_for(&vk).expect("inbox_key_for");
        let expected = key.id().encode();

        // Build a minimal Identity-like shim by hand isn't ergonomic; do
        // the derivation directly via the vk → ContractInstanceId path
        // the function uses internally so the test stays self-contained.
        let id = freenet_stdlib::prelude::ContractInstanceId::from_str(&expected).unwrap();
        assert_eq!(*key.id(), id);
        // And that vk_from_bytes ↔ inbox_key_for stays consistent.
        let vk2 = vk_from_bytes(&vk_bytes).expect("vk_from_bytes");
        let key2 = crate::inbox::inbox_key_for(&vk2).expect("inbox_key_for");
        assert_eq!(key.id(), key2.id());
    }

    /// Regression for the api.rs:1467 panic ("tried to get wrong contract
    /// key: …"): GetResponse for a contact's inbox key (produced by the
    /// rehydrate-prime / CreateContact-prime paths from #191) must be
    /// recognisable so the api.rs handler can swallow it instead of
    /// panicking.
    ///
    /// We exercise the helper end-to-end with a real ML-DSA-65 keypair
    /// so `vk_from_bytes` and `inbox_key_for` produce the same key the
    /// node would echo back in a GetResponse.
    #[test]
    fn is_contact_inbox_key_recognises_imported_contact() {
        use ml_dsa::{MlDsa65, signature::Keypair as MlDsaKeypair};
        reset_address_book();

        // Real ML-DSA-65 keypair so vk_from_bytes succeeds.
        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[7u8; 32].into());
        let vk_bytes = MlDsaKeypair::verifying_key(&sk).encode().to_vec();

        let contact = Contact {
            local_alias: "bob".into(),
            suggested_alias: None,
            description: String::new(),
            ml_dsa_vk_bytes: vk_bytes.clone(),
            ml_kem_ek_bytes: vec![0u8; 1184],
            required_tier: Tier::Day1,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verified: false,
            inbox_wasm_hash: None,
        };
        insert_contact(contact).unwrap();

        let vk = vk_from_bytes(&vk_bytes).expect("vk decodes");
        let key = crate::inbox::inbox_key_for(&vk).expect("inbox_key_for");
        assert!(
            is_contact_inbox_key(&key),
            "is_contact_inbox_key must return true for an imported contact's inbox key",
        );
    }

    #[test]
    fn is_contact_inbox_key_returns_false_for_unrelated_key() {
        use ml_dsa::{MlDsa65, signature::Keypair as MlDsaKeypair};
        reset_address_book();

        // Insert one contact.
        let sk_a = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[1u8; 32].into());
        let vk_a_bytes = MlDsaKeypair::verifying_key(&sk_a).encode().to_vec();
        insert_contact(Contact {
            local_alias: "alice".into(),
            suggested_alias: None,
            description: String::new(),
            ml_dsa_vk_bytes: vk_a_bytes,
            ml_kem_ek_bytes: vec![0u8; 1184],
            required_tier: Tier::Day1,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verified: false,
            inbox_wasm_hash: None,
        })
        .unwrap();

        // Probe with a *different* keypair's inbox key — must not match.
        let sk_b = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[2u8; 32].into());
        let vk_b = MlDsaKeypair::verifying_key(&sk_b);
        let other_key = crate::inbox::inbox_key_for(&vk_b).expect("inbox_key_for");
        assert!(
            !is_contact_inbox_key(&other_key),
            "is_contact_inbox_key must return false for a key that is not any known contact's inbox",
        );
    }

    /// Pasting a known contact's bs58 inbox address resolves through
    /// `lookup_by_bs58` to the same `Recipient` the alias path returns.
    #[test]
    fn lookup_by_bs58_finds_imported_contact() {
        use ml_dsa::{MlDsa65, signature::Keypair as MlDsaKeypair};
        reset_address_book();

        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[9u8; 32].into());
        let vk = MlDsaKeypair::verifying_key(&sk);
        let vk_bytes = vk.encode().to_vec();
        let inbox_key = crate::inbox::inbox_key_for(&vk).expect("inbox_key_for");
        let addr = inbox_key.id().encode();

        insert_contact(Contact {
            local_alias: "alice".into(),
            suggested_alias: None,
            description: String::new(),
            ml_dsa_vk_bytes: vk_bytes.clone(),
            ml_kem_ek_bytes: vec![0xCC; 1184],
            required_tier: Tier::Day1,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verified: true,
            inbox_wasm_hash: None,
        })
        .unwrap();

        let by_alias = lookup("alice").expect("alias lookup");
        let by_bs58 = lookup_by_bs58(&addr).expect("bs58 lookup");
        assert_eq!(by_alias.ml_dsa_vk_bytes, by_bs58.ml_dsa_vk_bytes);
        assert_eq!(by_alias.ml_kem_ek_bytes, by_bs58.ml_kem_ek_bytes);
        assert_eq!(by_alias.fingerprint, by_bs58.fingerprint);
        assert!(by_bs58.verified);
    }

    /// #255: the lookup cache must rebuild when the address book changes —
    /// a contact removed after a prior lookup must no longer resolve.
    #[test]
    fn lookup_by_bs58_cache_invalidates_on_remove_255() {
        use ml_dsa::{MlDsa65, signature::Keypair as MlDsaKeypair};
        reset_address_book();

        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[11u8; 32].into());
        let vk = MlDsaKeypair::verifying_key(&sk);
        let vk_bytes = vk.encode().to_vec();
        let addr = crate::inbox::inbox_key_for(&vk)
            .expect("inbox_key_for")
            .id()
            .encode();

        insert_contact(Contact {
            local_alias: "bob".into(),
            suggested_alias: None,
            description: String::new(),
            ml_dsa_vk_bytes: vk_bytes,
            ml_kem_ek_bytes: vec![0xCC; 1184],
            required_tier: Tier::Day1,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verified: true,
            inbox_wasm_hash: None,
        })
        .unwrap();

        // Prime the cache.
        assert!(
            lookup_by_bs58(&addr).is_some(),
            "contact resolves before removal",
        );

        // Removal must invalidate — a stale cache would still return bob.
        remove_contact("bob");
        assert!(
            lookup_by_bs58(&addr).is_none(),
            "removed contact must not resolve (cache rebuilt) (#255)",
        );
    }

    #[test]
    fn lookup_by_bs58_returns_none_for_unknown_address() {
        reset_address_book();
        // Valid bs58 32-byte string but no matching contact.
        let id = freenet_stdlib::prelude::ContractInstanceId::new([7u8; 32]);
        assert!(lookup_by_bs58(&id.encode()).is_none());
    }

    #[test]
    fn lookup_by_bs58_returns_none_for_invalid_address() {
        reset_address_book();
        assert!(lookup_by_bs58("not bs58 at all").is_none());
    }

    #[test]
    fn is_contact_inbox_key_empty_book_returns_false() {
        use ml_dsa::{MlDsa65, signature::Keypair as MlDsaKeypair};
        reset_address_book();

        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[3u8; 32].into());
        let vk = MlDsaKeypair::verifying_key(&sk);
        let key = crate::inbox::inbox_key_for(&vk).expect("inbox_key_for");
        assert!(
            !is_contact_inbox_key(&key),
            "is_contact_inbox_key on an empty address book must return false",
        );
    }

    /// #289 (resolver-half characterization): a contact imported under a
    /// local label that differs from the sender's own send-alias cannot be
    /// resolved by that send-alias through the alias-keyed `lookup` — that's
    /// the address-book behavior that made the OLD reply path (which addressed
    /// by the sender's display name) miss. The reply path is now fixed in
    /// `thread_reply_prefill` (app.rs): it resolves by the sender's verified
    /// ML-DSA VK and prefills the recipient's LOCAL label, so it no longer
    /// depends on this `lookup`-by-send-alias path. This test still documents
    /// the `lookup` semantics it characterizes (exact local-alias keying with
    /// a suggested-alias fallback); see
    /// `reply_prefill_resolves_to_local_label_by_vk_289` in app.rs for the
    /// fix itself.
    #[test]
    fn lookup_misses_when_contact_imported_under_different_nickname_289() {
        use ml_dsa::{MlDsa65, signature::Keypair as MlDsaKeypair};
        reset_address_book();

        // Alice sends under her own alias "alice-from-work". The recipient
        // imports her contact card but labels it locally as "ally".
        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[42u8; 32].into());
        let vk_bytes = MlDsaKeypair::verifying_key(&sk).encode().to_vec();
        insert_contact(Contact {
            local_alias: "ally".into(),
            suggested_alias: None,
            description: String::new(),
            ml_dsa_vk_bytes: vk_bytes,
            ml_kem_ek_bytes: vec![0u8; 1184],
            required_tier: Tier::Day1,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verified: true,
            inbox_wasm_hash: None,
        })
        .unwrap();

        // The reply To carries Alice's send-alias, not the local label.
        assert!(
            lookup("alice-from-work").is_none(),
            "resolving by the sender's own alias must MISS when the contact \
             was imported under a different local nickname (#289)",
        );
        // The same contact IS resolvable by the local label the user chose —
        // proving the contact exists and only the addressing handle is wrong.
        assert!(
            lookup("ally").is_some(),
            "the contact resolves under its local label; #289 is purely an \
             addressing-handle mismatch, not a missing contact",
        );
    }

    #[test]
    fn lookup_resolves_by_sender_alias_when_suggested_preserved_289() {
        use ml_dsa::{MlDsa65, signature::Keypair as MlDsaKeypair};
        reset_address_book();

        // Same scenario as the miss test above, but the import preserved
        // the sender's advertised alias ("alice-from-work") as
        // suggested_alias even though the user relabelled locally to "ally".
        // This is the #289 fix: the reply To resolves by the sender's
        // alias via the suggested_alias fallback.
        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[42u8; 32].into());
        let vk_bytes = MlDsaKeypair::verifying_key(&sk).encode().to_vec();
        insert_contact(Contact {
            local_alias: "ally".into(),
            suggested_alias: Some("alice-from-work".into()),
            description: String::new(),
            ml_dsa_vk_bytes: vk_bytes,
            ml_kem_ek_bytes: vec![0u8; 1184],
            required_tier: Tier::Day1,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            verified: true,
            inbox_wasm_hash: None,
        })
        .unwrap();

        let r = lookup("alice-from-work")
            .expect("sender alias resolves via suggested_alias fallback (#289)");
        assert_eq!(
            &*r.local_alias, "ally",
            "resolved recipient keeps the user's local label",
        );
        assert!(lookup("ally").is_some(), "local label still resolves too");
    }
}
