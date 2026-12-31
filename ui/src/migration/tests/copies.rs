//! Copies v0.2.x saved, joined with their messages over the real delegate.

use freenet_mail_protocol::ItemRef;

use super::super::copies::{Joined, Received, join};
use super::super::legacy_delegates::id16;
use super::super::scrub;
use super::super::successor::put_item;
use super::*;

const SENT: i64 = 1_793_613_600_000;
const MINUTE: i64 = 60_000;

/// A message saying "hi", told from its twins by `id`.
fn hi(id: u8, sent_at: i64, thread: Option<&str>) -> Received {
    Received {
        id: [id; 16],
        kept: KeptMessage {
            from: "bob".into(),
            title: "hi".into(),
            content: "the same text".into(),
            kept_at: 0,
            sent_at: Some(sent_at),
            sender_vk: vec![7; 4],
            signature_valid: true,
        },
        thread: Some((thread.map(Into::into), None)),
    }
}

/// What v0.2.x saves of `message` when it is read.
fn read_copy(message: &Received, sent_at: Option<i64>, kept_at: i64) -> Vec<u8> {
    let kept = KeptMessage {
        kept_at,
        sent_at,
        ..message.kept.clone()
    };
    serde_json::to_vec(&kept).unwrap()
}

/// What v0.2.x saves when a message is archived, a minute after `SENT`.
fn archived_copy(thread: Option<&str>) -> Vec<u8> {
    serde_json::to_vec(&ArchivedMessage {
        from: "bob".into(),
        title: "hi".into(),
        content: "the same text".into(),
        archived_at: SENT + MINUTE,
        thread_id: thread.map(Into::into),
        in_reply_to: None,
        quoted_excerpt: None,
    })
    .unwrap()
}

/// A delegate that holds alice and nothing of hers.
fn delegate() -> Delegate {
    let node = Node::default();
    node.set(im(206), answer(golden("identity_state_seeded")));
    let delegate = Delegate::new();
    walk(&delegate, &node, no_inbox());
    assert_eq!(delegate.identities().len(), 1);
    delegate
}

fn put(delegate: &Delegate, kind: ItemKind, id: [u8; 16], body: Vec<u8>) {
    let item = ItemRef {
        kind,
        owner: Some(alice()),
        id: id.to_vec(),
    };
    block_on(put_item(&mut delegate.clone(), item, body, None)).unwrap();
}

/// Store a copy as the walk does.
fn migrate(delegate: &Delegate, kind: ItemKind, body: &[u8]) -> [u8; 16] {
    let id = id16(&[body]);
    put(delegate, kind, id, body.to_vec());
    id
}

/// Store `message` as the delegate's background import does.
fn import(delegate: &Delegate, message: &Received) {
    let body = read_copy(message, message.kept.sent_at, SENT + 5 * MINUTE);
    put(delegate, ItemKind::Kept, message.id, body);
}

fn joined(delegate: &Delegate, inbox: &[Received]) -> Joined {
    block_on(join(&mut delegate.clone(), alice(), inbox.to_vec())).unwrap()
}

fn ids(delegate: &Delegate, kind: ItemKind) -> Vec<Vec<u8>> {
    let items = delegate.list(kind, Some(alice()));
    let mut ids: Vec<Vec<u8>> = items.into_iter().map(|i| i.item.id).collect();
    ids.sort();
    ids
}

/// Both orders of the delegate importing `messages` and the walk bringing
/// `copies`. The join ends the same, and doing it again changes nothing.
fn either_order(
    copies: &[(ItemKind, Vec<u8>)],
    messages: &[Received],
    moved: usize,
    check: impl Fn(&Delegate),
) {
    for imported in [false, true] {
        let delegate = delegate();
        if imported {
            messages.iter().for_each(|m| import(&delegate, m));
        }
        for (kind, body) in copies {
            migrate(&delegate, *kind, body);
        }
        let left = copies.len() - moved;
        assert_eq!(joined(&delegate, messages), Joined { moved, left });
        check(&delegate);
        let before = visible(&delegate);
        assert_eq!(joined(&delegate, messages), Joined { moved: 0, left });
        assert_eq!(visible(&delegate), before);
    }
}

#[test]
fn a_read_message_appears_once_under_its_own_id() {
    let message = hi(1, SENT, Some("t"));
    for sent_at in [Some(SENT), None] {
        let copy = read_copy(&message, sent_at, SENT + MINUTE);
        let copies = [(ItemKind::Kept, copy)];
        either_order(&copies, std::slice::from_ref(&message), 1, |d| {
            assert_eq!(ids(d, ItemKind::Kept), [[1; 16]]);
            assert_eq!(read_marks(d), [[1; 16]]);
        });
    }
}

/// v0.2.x saves another copy when a message is opened at another position.
#[test]
fn every_copy_of_a_read_message_goes() {
    let message = hi(1, SENT, None);
    let copies = [1, 2, 3].map(|n| {
        let copy = read_copy(&message, Some(SENT), SENT + n * MINUTE);
        (ItemKind::Kept, copy)
    });
    either_order(&copies, std::slice::from_ref(&message), 3, |d| {
        assert_eq!(ids(d, ItemKind::Kept), [[1; 16]]);
    });
}

#[test]
fn an_archived_message_does_not_return_to_the_inbox() {
    // A copy archived from a saved copy lacks its thread.
    for (copied, thread) in [(Some("t"), Some("t")), (None, None), (None, Some("t"))] {
        let copies = [(ItemKind::Archived, archived_copy(copied))];
        either_order(&copies, &[hi(1, SENT, thread)], 1, |d| {
            assert_eq!(ids(d, ItemKind::Archived), [[1; 16]]);
            assert!(ids(d, ItemKind::Kept).is_empty());
        });
    }
}

#[test]
fn an_archived_copy_takes_one_of_two_messages_with_the_same_text() {
    let (first, second) = (hi(1, SENT, Some("t")), hi(2, SENT + 1, Some("t")));
    let copies = [(ItemKind::Archived, archived_copy(Some("t")))];
    // The same one whatever order a tab lists them in.
    for twins in [[first.clone(), second.clone()], [second, first]] {
        either_order(&copies, &twins, 1, |d| {
            assert_eq!(ids(d, ItemKind::Archived), [[1; 16]]);
            assert_eq!(read_marks(d), [[1; 16]]);
        });
    }
}

#[test]
fn a_read_copy_marks_only_its_own_twin() {
    let twins = [hi(1, SENT, None), hi(2, SENT + 1, None)];
    let copy = read_copy(&twins[1], Some(SENT + 1), SENT + MINUTE);
    either_order(&[(ItemKind::Kept, copy)], &twins, 1, |d| {
        assert_eq!(read_marks(d), [[2; 16]]);
    });
}

/// One twin read, the other archived and back in the inbox, in either order.
#[test]
fn a_read_and_an_archived_twin_each_get_their_own_copy() {
    let (read, archived) = (hi(1, SENT, None), hi(2, SENT + 1, None));
    let copies = [
        (ItemKind::Kept, read_copy(&read, Some(SENT), SENT + MINUTE)),
        (ItemKind::Archived, archived_copy(None)),
    ];
    for messages in [
        [read.clone(), archived.clone()],
        [archived.clone(), read.clone()],
    ] {
        either_order(&copies, &messages, 2, |d| {
            assert_eq!(ids(d, ItemKind::Archived), [[2; 16]]);
            assert!(!ids(d, ItemKind::Archived).contains(&vec![1; 16]));
        });
    }
}

/// Read, then archived: archiving came later.
#[test]
fn an_archived_copy_wins_over_a_read_copy() {
    let message = hi(1, SENT, None);
    let copies = [
        (
            ItemKind::Kept,
            read_copy(&message, Some(SENT), SENT + MINUTE),
        ),
        (ItemKind::Archived, archived_copy(None)),
    ];
    either_order(&copies, &[message], 2, |d| {
        assert_eq!(ids(d, ItemKind::Archived), [[1; 16]]);
        assert!(ids(d, ItemKind::Kept).is_empty());
    });
}

/// The likelier copy goes first, so a vaguer one is left for its own message.
#[test]
fn a_message_takes_the_copy_that_fits_best() {
    let messages = [hi(1, SENT, Some("t")), hi(2, SENT, Some("u"))];
    let copies = [Some("t"), None].map(|t| (ItemKind::Archived, archived_copy(t)));
    either_order(&copies, &messages, 2, |d| {
        assert_eq!(ids(d, ItemKind::Archived), [[1; 16], [2; 16]]);
    });
}

/// Every way a second message with the same text differs from the copied one.
#[test]
fn another_message_is_not_taken_for_the_copied_one() {
    let copied = hi(9, SENT, Some("t"));
    let after = SENT + 5 * MINUTE;
    let read = |sent_at| (ItemKind::Kept, read_copy(&copied, sent_at, SENT + MINUTE));
    let archived = |thread| (ItemKind::Archived, archived_copy(thread));
    let with = |edit: fn(&mut KeptMessage)| {
        let mut message = hi(1, SENT, Some("t"));
        edit(&mut message.kept);
        message
    };
    let mut cases = vec![
        (read(Some(SENT)), hi(1, SENT - 1, Some("t"))),
        (read(None), hi(1, after, Some("t"))),
        (read(Some(SENT)), with(|k| k.sender_vk[0] ^= 1)),
        (archived(None), hi(1, after, None)),
        (archived(Some("t")), hi(1, SENT, Some("u"))),
        (archived(Some("t")), hi(1, SENT, None)),
    ];
    let edits: [fn(&mut KeptMessage); 3] = [
        |k| k.from.push('2'),
        |k| k.title.push('2'),
        |k| k.content.push('2'),
    ];
    for edit in edits {
        cases.push((read(Some(SENT)), with(edit)));
        cases.push((archived(None), with(edit)));
    }
    for (copy, message) in cases {
        let id = id16(&[&copy.1]).to_vec();
        either_order(std::slice::from_ref(&copy), &[message], 0, |d| {
            assert!(ids(d, copy.0).contains(&id));
            assert!(ids(d, ItemKind::Flags).is_empty());
        });
    }
}

/// Its message was imported and has left the inbox: the import is all there is.
#[test]
fn a_copy_joins_an_import_whose_message_has_left_the_inbox() {
    let message = hi(1, SENT, Some("t"));
    let read = read_copy(&message, Some(SENT), SENT + MINUTE);
    for (kind, copy) in [
        (ItemKind::Kept, read),
        (ItemKind::Archived, archived_copy(Some("t"))),
    ] {
        let delegate = delegate();
        import(&delegate, &message);
        migrate(&delegate, kind, &copy);
        assert_eq!(joined(&delegate, &[]), Joined { moved: 1, left: 0 });
        assert_eq!(ids(&delegate, kind), [[1; 16]]);
        let kept = ids(&delegate, ItemKind::Kept).len();
        assert_eq!(kept + ids(&delegate, ItemKind::Archived).len(), 1);
    }
}

/// Of two rows for one message the user deleted one: the other is all that is
/// left of it.
#[test]
fn the_copy_of_a_deleted_message_stays() {
    let message = hi(1, SENT, None);
    for (kind, copy) in [
        (
            ItemKind::Kept,
            read_copy(&message, Some(SENT), SENT + MINUTE),
        ),
        (ItemKind::Archived, archived_copy(None)),
    ] {
        let delegate = delegate();
        let id = migrate(&delegate, kind, &copy);
        let flags = br#"{"read":true,"deleted":true}"#.to_vec();
        put(&delegate, ItemKind::Flags, message.id, flags);
        let before = visible(&delegate);
        let done = joined(&delegate, std::slice::from_ref(&message));
        assert_eq!(done, Joined { moved: 0, left: 1 });
        assert_eq!(visible(&delegate), before);
        assert_eq!(ids(&delegate, kind), [id]);
    }
}

/// A store in which the user deletes message 1 just before its record is
/// written.
struct DeletedMeanwhile(Delegate);

impl MailStore for DeletedMeanwhile {
    async fn call(&mut self, op: Op) -> Result<Reply, CallError> {
        if let Op::PutItem { item, .. } = &op
            && matches!(item.kind, ItemKind::Kept | ItemKind::Archived)
        {
            let item = ItemRef {
                kind: ItemKind::Flags,
                ..item.clone()
            };
            let deleted = |_: Option<&[u8]>| Some(br#"{"read":true,"deleted":true}"#.to_vec());
            super::super::successor::merged_put(&mut self.0, item, deleted).await?;
        }
        self.0.call(op).await
    }
}

#[test]
fn a_message_deleted_while_its_copy_moves_stays_deleted() {
    let message = hi(1, SENT, None);
    for (kind, copy) in [
        (
            ItemKind::Kept,
            read_copy(&message, Some(SENT), SENT + MINUTE),
        ),
        (ItemKind::Archived, archived_copy(None)),
    ] {
        let delegate = delegate();
        let id = migrate(&delegate, kind, &copy);
        let mut store = DeletedMeanwhile(delegate.clone());
        let done = block_on(join(&mut store, alice(), vec![message.clone()])).unwrap();
        assert_eq!(done, Joined { moved: 0, left: 1 });
        assert_eq!(ids(&delegate, kind), [id]);
    }
}

/// A tab that dies at any write is finished by the next load, and the twin of
/// a message already moved is not taken for it.
#[test]
fn a_join_cut_off_anywhere_is_finished_by_the_next() {
    let messages = [
        hi(1, SENT, None),
        hi(2, SENT + 1, None),
        hi(3, SENT + 2, None),
    ];
    let seeded = || {
        let delegate = delegate();
        let copy = read_copy(&messages[0], Some(SENT), SENT + MINUTE);
        migrate(&delegate, ItemKind::Kept, &copy);
        migrate(&delegate, ItemKind::Archived, &archived_copy(None));
        import(&delegate, &messages[1]);
        delegate
    };
    let whole = seeded();
    joined(&whole, &messages);
    let whole = visible(&whole);
    let mut cuts = 0;
    loop {
        let delegate = seeded();
        delegate.die_after(cuts);
        let cut = block_on(join(&mut delegate.clone(), alice(), messages.to_vec()));
        delegate.revive();
        joined(&delegate, &messages);
        assert_eq!(visible(&delegate), whole, "cut after {cuts} writes");
        if cut.is_ok_and(|joined| joined.left == 0) {
            break;
        }
        cuts += 1;
    }
    assert!(cuts >= 4, "{cuts}");
}

/// A full store refuses one kind: the copies of the other still join.
#[test]
fn a_refused_copy_does_not_hold_up_the_rest() {
    let messages = [hi(1, SENT, None), hi(2, SENT + 1, None)];
    let delegate = delegate();
    let copy = read_copy(&messages[0], Some(SENT), SENT + MINUTE);
    migrate(&delegate, ItemKind::Kept, &copy);
    let refused = migrate(&delegate, ItemKind::Archived, &archived_copy(None));
    delegate.faults.borrow_mut().capped = Some(ItemKind::Archived);
    assert_eq!(joined(&delegate, &messages), Joined { moved: 1, left: 1 });
    assert_eq!(ids(&delegate, ItemKind::Kept), [[1; 16]]);
    assert_eq!(ids(&delegate, ItemKind::Archived), [refused]);
}

/// The page's three calls: without any of them copies stay beside their
/// messages, and only a real node would show it.
#[test]
fn the_page_joins_once_recorded_and_whenever_an_inbox_is_read() {
    let view = include_str!("../../app/migration_view.rs");
    let code = function_code(view, "pub(crate) async fn after_listing");
    let at = |call: &str| code.find(call).expect(call);
    assert!(at("scrub::run(") < at("scrub::recorded("));
    assert!(at("if recorded {") < at("copies::recorded("));
    let api = include_str!("../../api.rs");
    for reads in ["fn set_inbox_state(", "fn spawn_decrypt("] {
        assert!(function_code(api, reads).contains("note_inbox_read(&inboxes, &key)"));
    }
    let note = function_code(api, "fn note_inbox_read(");
    assert!(note.contains(".decrypting()") && note.contains("copies::inbox_read("));
}

/// An older row that answers on a later load brings the same copy again.
#[test]
fn a_copy_that_comes_back_joins_the_same_message() {
    let twins = [hi(1, SENT, None), hi(2, SENT + 1, None)];
    let delegate = delegate();
    let copy = archived_copy(None);
    migrate(&delegate, ItemKind::Archived, &copy);
    joined(&delegate, &twins);
    let before = visible(&delegate);
    migrate(&delegate, ItemKind::Archived, &copy);
    assert_eq!(joined(&delegate, &twins), Joined { moved: 1, left: 0 });
    assert_eq!(visible(&delegate), before);
}

/// The walk files the copies where the join looks for them.
#[test]
fn scenario_the_copies_a_walk_brings_are_joined() {
    let delegate = Delegate::new();
    walk(&delegate, &populated_node(), six_messages());
    let message = |id, sent_at, thread: Option<&str>| Received {
        kept: KeptMessage {
            title: "t".into(),
            content: "c".into(),
            sender_vk: vec![1],
            ..hi(id, sent_at, None).kept
        },
        ..hi(id, sent_at, thread)
    };
    let inbox = [message(0xa, 4, None), message(0xb, 5, Some("t"))];
    assert_eq!(joined(&delegate, &inbox), Joined { moved: 2, left: 0 });
    assert_eq!(ids(&delegate, ItemKind::Kept), [[0xa; 16]]);
    assert_eq!(ids(&delegate, ItemKind::Archived), [[0xb; 16]]);
}

/// Before the snapshot a missing copy reads as one that never arrived.
#[test]
fn copies_wait_for_the_snapshot_of_every_row() {
    let delegate = Delegate::new();
    let outcome = walk(&delegate, &populated_node(), six_messages());
    let recorded = |built_in| {
        let mut store = delegate.clone();
        block_on(scrub::recorded_in(&mut store, &outcome, built_in))
    };
    assert!(!recorded(true));
    assert!(recorded(false), "a build without scrub has no snapshots");
    let mut store = delegate.clone();
    block_on(scrub::run_built(
        &mut store,
        populated_node(),
        &outcome,
        || {},
    ));
    assert!(recorded(true));
}
