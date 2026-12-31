//! Joining the copies v0.2.x saved with the messages they were made from.
//!
//! v0.2.x leaves a read message in its inbox and saves a copy too, and a
//! message it archived can return to the inbox from another node. A copy does
//! not say which message it is of, so the walk files it under a hash of itself.
//! Left there, read mail shows twice and archived mail is back in the inbox.
//!
//! Once both are here, what the copy records moves to its message: the message
//! is archived, or marked read, under its own id, and the copy is deleted. The
//! message stays the one on show, since only it has its conversation. It makes
//! no difference whether the delegate's background jobs imported the message
//! before the walk brought its copy.
//!
//! Read copies nearly always name the send time and the sender's key, so they
//! are matched for certain, and every copy of a message goes (v0.2.x could save
//! several). An archived copy has neither. It is matched by name, title, text,
//! conversation and "not sent after it was archived", and it takes one message
//! out of the inbox at most, so of two messages with the same text one stays.
//! Documented limits, because v0.2.x data cannot tell these apart:
//! - A message, read or not, that agrees with an archived copy in all of these
//!   is taken for it, though the archived one may have been its twin. A copy
//!   archived from a saved copy names no conversation and agrees with any. The
//!   same goes for a read copy too old to name its send time.
//! - If the sender's clock ran ahead by more than the time until the message was
//!   archived, it reads as sent afterwards and is not matched.
//!
//! The copy of a message deleted here stays: of two rows for one message, the
//! user may have deleted the one they took for the extra.
//!
//! Nothing moves until every imported row's snapshot is written
//! ([`super::scrub::recorded`]): before that, a copy that is gone would read as
//! one that never arrived, and the old data would never be cleared.

use freenet_mail_protocol::{Addr, Item, ItemKind, ItemRef, Op, Reply};
use freenet_mail_wire_v1::local_state::{ArchivedMessage, KeptMessage};

use super::ledger::list_items;
use super::legacy_delegates::id16;
use super::successor::{MailStore, MergedFlags, get_item, is_conflict, merged_put, put_item};
use crate::mail_delegate::CallError;

/// A received message under its own id.
#[derive(Clone, Debug)]
pub(crate) struct Received {
    pub id: [u8; 16],
    /// What a read copy of it holds. `kept_at` is not used.
    pub kept: KeptMessage,
    /// Its `thread_id` and `in_reply_to`; `None` if they are not known, which
    /// is so once it has left the inbox.
    pub thread: Option<(Option<String>, Option<String>)>,
}

/// A received message and what the mail delegate holds of it.
struct Held {
    message: Received,
    archived: Option<Vec<u8>>,
    deleted: bool,
}

impl Held {
    fn in_inbox(&self) -> bool {
        !self.deleted && self.archived.is_none()
    }
}

enum Record {
    Kept(KeptMessage),
    Archived(ArchivedMessage),
}

/// A copy the walk filed.
struct Copy {
    item: Item,
    record: Record,
}

/// The copy in `item`, if the walk filed it: only then is its id the hash of
/// its body.
fn copy(item: &Item) -> Option<Copy> {
    if item.item.id != id16(&[&item.body]) {
        return None;
    }
    let record = match item.item.kind {
        ItemKind::Kept => Record::Kept(serde_json::from_slice(&item.body).ok()?),
        ItemKind::Archived => Record::Archived(serde_json::from_slice(&item.body).ok()?),
        _ => return None,
    };
    Some(Copy {
        item: item.clone(),
        record,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Likeness {
    /// Nothing the copy records differs, but it lacks what would settle it.
    Possible,
    /// Also the same conversation.
    Likely,
    /// The same send time and sender.
    Certain,
}

/// Whether `record` was made from `message`; `None` if it was not.
fn likeness(record: &Record, message: &Received) -> Option<Likeness> {
    let m = &message.kept;
    let sent = m.sent_at?;
    let (from, title, content) = match record {
        Record::Kept(k) => (&k.from, &k.title, &k.content),
        Record::Archived(a) => (&a.from, &a.title, &a.content),
    };
    if (from, title, content) != (&m.from, &m.title, &m.content) {
        return None;
    }
    match record {
        Record::Kept(k) if !k.sender_vk.is_empty() && k.sender_vk != m.sender_vk => None,
        Record::Kept(k) => match k.sent_at {
            Some(at) => (at == sent).then_some(Likeness::Certain),
            None => (sent <= k.kept_at).then_some(Likeness::Possible),
        },
        Record::Archived(a) if sent > a.archived_at => None,
        Record::Archived(a) => {
            let copied = (a.thread_id.clone(), a.in_reply_to.clone());
            match &message.thread {
                // Archived from a saved copy, which has no conversation.
                _ if copied == (None, None) => Some(Likeness::Possible),
                Some(thread) => (copied == *thread).then_some(Likeness::Likely),
                None => Some(Likeness::Possible),
            }
        }
    }
}

/// Which message each copy goes to, as positions in the two lists. Archived
/// copies come first: archiving is the later act, so it wins over a read copy.
fn pair(copies: &[Copy], held: &[Held]) -> Vec<(usize, usize)> {
    let read_for_certain: Vec<bool> = held
        .iter()
        .map(|h| {
            let is_kept = |c: &&Copy| matches!(c.record, Record::Kept(_));
            let mut kept = copies.iter().filter(is_kept);
            kept.any(|c| likeness(&c.record, &h.message) == Some(Likeness::Certain))
        })
        .collect();
    let mut taken = vec![false; held.len()];
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    // A move cut off before it deleted its copy.
    for (c, copy) in copies.iter().enumerate() {
        let same = |h: &Held| h.archived.as_deref() == Some(copy.item.body.as_slice());
        if matches!(copy.record, Record::Archived(_))
            && let Some(h) = held.iter().position(same)
        {
            pairs.push((c, h));
        }
    }
    // The surest matches first, so a vaguer copy does not take their message.
    for wanted in [Likeness::Likely, Likeness::Possible] {
        for (c, copy) in copies.iter().enumerate() {
            if !matches!(copy.record, Record::Archived(_)) || pairs.iter().any(|(p, _)| *p == c) {
                continue;
            }
            // A message with a read copy of its own is less likely the one.
            let free = (0..held.len())
                .filter(|h| held[*h].in_inbox() && !taken[*h])
                .filter(|h| likeness(&copy.record, &held[*h].message) == Some(wanted));
            if let Some(h) = free.min_by_key(|h| read_for_certain[*h]) {
                taken[h] = true;
                pairs.push((c, h));
            }
        }
    }
    for (c, copy) in copies.iter().enumerate() {
        if !matches!(copy.record, Record::Kept(_)) {
            continue;
        }
        let like = |h: &usize| likeness(&copy.record, &held[*h].message);
        // It may be archived by now: this is still a copy of it.
        let certain = (0..held.len())
            .filter(|h| !held[*h].deleted)
            .find(|h| like(h) == Some(Likeness::Certain));
        let found = certain.or_else(|| {
            let mut free = (0..held.len())
                .filter(|h| held[*h].in_inbox() && !taken[*h] && !read_for_certain[*h]);
            let h = free.find(|h| like(h) == Some(Likeness::Possible))?;
            taken[h] = true;
            Some(h)
        });
        pairs.extend(found.map(|h| (c, h)));
    }
    pairs
}

async fn delete<S: MailStore>(store: &mut S, item: &Item) -> Result<(), CallError> {
    let op = Op::DeleteItem {
        item: item.item.clone(),
        expected_gen: item.generation,
    };
    match store.call(op).await? {
        Reply::Deleted => Ok(()),
        other => Err(crate::mail_delegate::unexpected(&other)),
    }
}

/// Store `body` unless something is there. A message's own record stands.
async fn create<S: MailStore>(
    store: &mut S,
    item: ItemRef,
    body: Vec<u8>,
) -> Result<bool, CallError> {
    match put_item(store, item, body, None).await {
        Ok(_) => Ok(true),
        Err(e) if is_conflict(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Move what `copy` records to `message`, then delete the copy. The copy goes
/// last, so stopping anywhere leaves it to be moved again. Returns whether it
/// moved: not if the user has deleted the message, or archived it here.
async fn file<S: MailStore>(
    store: &mut S,
    owner: Addr,
    copy: &Copy,
    message: &Received,
) -> Result<bool, CallError> {
    let at = |kind| ItemRef {
        kind,
        owner: Some(owner),
        id: message.id.to_vec(),
    };
    merged_put(store, at(ItemKind::Flags), |stored| {
        let present: MergedFlags = stored
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or_default();
        let read = MergedFlags {
            read: true,
            ..present
        };
        (!present.deleted && read != present)
            .then(|| serde_json::to_vec(&read).expect("flags always encode"))
    })
    .await?;
    let written = match &copy.record {
        Record::Archived(_) => {
            let body = copy.item.body.to_vec();
            let created = create(store, at(ItemKind::Archived), body).await?;
            if !created {
                // Its own archive stands, unless that is this copy: a move cut
                // off before the end.
                let own = get_item(store, at(ItemKind::Archived)).await?;
                if own.is_none_or(|own| own.body != copy.item.body) {
                    return Ok(false);
                }
            }
            if let Some(kept) = get_item(store, at(ItemKind::Kept)).await? {
                delete(store, &kept).await?;
            }
            created.then_some(ItemKind::Archived)
        }
        Record::Kept(k) => {
            let archived = get_item(store, at(ItemKind::Archived)).await?;
            let kept = KeptMessage {
                kept_at: k.kept_at,
                ..message.kept.clone()
            };
            let body = serde_json::to_vec(&kept).expect("a kept copy always encodes");
            let created = archived.is_none() && create(store, at(ItemKind::Kept), body).await?;
            created.then_some(ItemKind::Kept)
        }
    };
    // The user can delete the message while this runs: take back what was
    // written, as a read mark does.
    let flags = get_item(store, at(ItemKind::Flags)).await?;
    let flags = flags.and_then(|f| serde_json::from_slice::<MergedFlags>(&f.body).ok());
    if flags.is_some_and(|f| f.deleted) {
        if let Some(kind) = written
            && let Some(item) = get_item(store, at(kind)).await?
        {
            delete(store, &item).await?;
        }
        return Ok(false);
    }
    delete(store, &copy.item).await?;
    Ok(true)
}

/// What one pass over an identity's copies did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Joined {
    /// Copies moved to their message.
    pub moved: usize,
    /// Copies left where they are.
    pub left: usize,
}

/// Join `owner`'s copies with `inbox`, the messages its v0.2.x inbox holds,
/// and with those the delegate imported that have since left it.
pub(crate) async fn join<S: MailStore>(
    store: &mut S,
    owner: Addr,
    inbox: Vec<Received>,
) -> Result<Joined, CallError> {
    let kept = list_items(store, ItemKind::Kept, Some(owner)).await?;
    let archived = list_items(store, ItemKind::Archived, Some(owner)).await?;
    let copies: Vec<Copy> = kept.iter().chain(&archived).filter_map(copy).collect();
    if copies.is_empty() {
        return Ok(Joined::default());
    }
    let mut messages = inbox;
    for item in kept.iter().filter(|i| copy(i).is_none()) {
        let Ok(id) = <[u8; 16]>::try_from(item.item.id.as_slice()) else {
            continue;
        };
        if messages.iter().all(|m| m.id != id)
            && let Ok(kept) = serde_json::from_slice(&item.body)
        {
            messages.push(Received {
                id,
                kept,
                thread: None,
            });
        }
    }
    // Two tabs must give an archived copy to the same one of two twins.
    messages.sort_by_key(|m| (m.kept.sent_at, m.id));
    let flags = list_items(store, ItemKind::Flags, Some(owner)).await?;
    let held: Vec<Held> = messages
        .into_iter()
        .map(|message| {
            let own = |i: &&Item| i.item.id == message.id;
            let body = |items: &[Item]| items.iter().find(own).map(|i| i.body.to_vec());
            let flags = body(&flags).and_then(|b| serde_json::from_slice::<MergedFlags>(&b).ok());
            Held {
                archived: body(&archived),
                deleted: flags.is_some_and(|f| f.deleted),
                message,
            }
        })
        .collect();
    let mut moved = 0;
    for (c, h) in pair(&copies, &held) {
        match file(store, owner, &copies[c], &held[h].message).await {
            Ok(done) => moved += usize::from(done),
            Err(e) => {
                crate::log::error(format!("a migrated copy was not joined: {e}"), None);
                // A refusal is this copy's own. No answer would be the same
                // for the rest, each after a long wait.
                if matches!(e, CallError::Unknown(_)) {
                    break;
                }
            }
        }
    }
    Ok(Joined {
        moved,
        left: copies.len() - moved,
    })
}

pub(crate) use page::{copies_added, recorded};
#[cfg(feature = "use-node")]
pub(crate) use page::{forget, inbox_read};

/// When the page joins them: once the migration is recorded and the inbox has
/// been read, and again each time it is read.
mod page {
    use std::cell::{Cell, RefCell};
    use std::collections::{HashMap, HashSet};
    use std::rc::Rc;

    use freenet_mail_protocol::Addr;
    use freenet_mail_wire_v1::local_state::KeptMessage;

    use super::super::PageStore;
    use super::{Received, join};
    use crate::inbox::{InboxModel, MessageModel};

    type Model = Rc<RefCell<InboxModel>>;

    thread_local! {
        static RECORDED: Cell<bool> = const { Cell::new(false) };
        static INBOXES: RefCell<HashMap<Addr, Model>> = RefCell::new(HashMap::new());
        /// Identities with no copies left: nothing more to do on this page.
        static DONE: RefCell<HashSet<Addr>> = RefCell::new(HashSet::new());
        /// Two passes at once could give one copy to two messages.
        static ONE_PASS: Rc<futures::lock::Mutex<()>> = Rc::new(futures::lock::Mutex::new(()));
    }

    fn received(m: &MessageModel) -> Option<Received> {
        Some(Received {
            id: crate::local_state::full_id_of(m.id)?,
            kept: KeptMessage {
                from: m.content.from.clone(),
                title: m.content.title.clone(),
                content: m.content.content.clone(),
                kept_at: 0,
                sent_at: Some(m.content.time.timestamp_millis()),
                sender_vk: m.sender_vk.clone(),
                signature_valid: m.signature_valid,
            },
            thread: Some((m.content.thread_id.clone(), m.content.in_reply_to.clone())),
        })
    }

    /// The migration's imports are recorded, so `owners`' copies may move.
    pub(crate) async fn recorded(owners: impl IntoIterator<Item = Addr>) {
        RECORDED.with(|r| r.set(true));
        for owner in owners {
            join_now(owner).await;
        }
    }

    /// `owner`'s inbox was read and decrypted.
    #[cfg(feature = "use-node")]
    pub(crate) fn inbox_read(owner: Addr, model: Model) {
        INBOXES.with(|i| i.borrow_mut().insert(owner, model));
        crate::app::identity_store::spawn_detached(join_now(owner));
    }

    #[cfg(feature = "use-node")]
    pub(crate) fn forget(owner: &Addr) {
        INBOXES.with(|i| i.borrow_mut().remove(owner));
        DONE.with(|d| d.borrow_mut().remove(owner));
    }

    /// The user gave `owner` mail that had no identity.
    pub(crate) async fn copies_added(owner: Addr) {
        DONE.with(|d| d.borrow_mut().remove(&owner));
        join_now(owner).await;
    }

    /// Join `owner`'s copies with the inbox this page has read, and show it. A
    /// failure is left for the next read of the inbox or the next load.
    async fn join_now(owner: Addr) {
        if !RECORDED.with(Cell::get) || DONE.with(|d| d.borrow().contains(&owner)) {
            return;
        }
        let one_pass = ONE_PASS.with(Rc::clone);
        let this_pass = one_pass.lock().await;
        // Without the inbox the best match for a copy may be missing.
        let Some(model) = INBOXES.with(|i| i.borrow().get(&owner).cloned()) else {
            return;
        };
        let inbox = model
            .borrow()
            .messages
            .iter()
            .filter_map(received)
            .collect();
        let joined = join(&mut PageStore, owner, inbox).await;
        drop(this_pass);
        match joined {
            Ok(joined) => {
                if joined.left == 0 {
                    DONE.with(|d| d.borrow_mut().insert(owner));
                }
                if joined.moved > 0 {
                    crate::app::identity_store::load_identities().await;
                }
            }
            Err(e) => crate::log::error(
                format!("joining migrated copies with their messages failed: {e}"),
                None,
            ),
        }
    }
}
