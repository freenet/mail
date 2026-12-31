//! The inbox v2 jobs, end to end through the merged contract: what a run
//! sends is applied with the contract's own merge, and the node's store (the
//! `MemEnv` contracts) holds what the network holds.

use std::collections::{BTreeMap, BTreeSet};

use freenet_email_inbox_v2::apply;
use freenet_email_inbox_v2::merge::{Rules, WEBAPP_REQUESTOR};
use freenet_mail_protocol::inbox_v2::{self as w, InboxDelta};
use freenet_mail_protocol::{
    Addr, ChangeOutcome, Hash32, ImportKind, ImportSource, JobsRun, Op, OwnerChange, Reply,
    SealContent, SendAdmission, SendNotice,
};
use freenet_stdlib::prelude::{ContractInstanceId, OutboundDelegateMsg, UpdateData, WrappedState};
use serde_bytes::{ByteArray, ByteBuf};

use super::inbox_v2::{
    DAY, World, env_or, inbound_stored, loaded, texts, with_the_index_unreadable_from_each_read,
};
use super::{PROD, call};
use crate::env::mem::{Faults, MemEnv};
use crate::inbox_jobs;
use crate::inbox_v2::{self as v2, STRANGERS_KEPT};
use crate::jobs::{Tick, Trigger};
use crate::store::Origin;
use crate::watch;

const PAGE: Trigger = Trigger::RunJobs(Origin([PROD; 32]));

fn id_of(world: &World, addr: &Addr) -> [u8; 32] {
    inbox_jobs::inbox_id(addr, &world.master).unwrap()
}

/// The node holds every inbox as the network does.
fn sync(world: &mut World) {
    let ids: Vec<_> = world
        .inboxes
        .iter()
        .map(|(a, st)| (id_of(world, a), st.clone()))
        .collect();
    world.env.contracts.extend(ids);
}

/// One run of the jobs for `trigger`. Every update it sends goes through the
/// contract. Returns the run and the updates, by inbox.
fn run(world: &mut World, trigger: Trigger) -> (JobsRun, Vec<(Addr, InboxDelta)>) {
    sync(world);
    let (done, out) = watch::run(&mut world.env, trigger);
    let by_id: BTreeMap<[u8; 32], Addr> = world
        .inboxes
        .keys()
        .map(|a| (id_of(world, a), *a))
        .collect();
    let mut updates = Vec::new();
    for m in out {
        if let OutboundDelegateMsg::UpdateContractRequest(r) = m {
            let id: [u8; 32] = r.contract_id.as_bytes().try_into().unwrap();
            let UpdateData::Delta(d) = r.update else {
                panic!("a job sends deltas");
            };
            let addr = by_id[&id];
            world.publish(&addr, d.as_ref());
            updates.push((addr, w::decode(d.as_ref()).unwrap()));
        }
    }
    sync(world);
    (done, updates)
}

/// Page runs, of every origin in use, until nothing more is sent.
fn settle(world: &mut World) -> Vec<(Addr, InboxDelta)> {
    let mut origins: BTreeSet<u8> = world.origins.values().copied().collect();
    origins.insert(PROD);
    let mut all = Vec::new();
    // A clock far behind catches up a week a run (the guard).
    for _ in 0..80 {
        let mut quiet = true;
        for o in &origins {
            let (_, updates) = run(world, Trigger::RunJobs(Origin([*o; 32])));
            quiet &= updates.is_empty();
            all.extend(updates);
        }
        if quiet {
            return all;
        }
    }
    panic!("the jobs never settle");
}

fn hold(world: &mut World, addr: &Addr, pass: w::Pass) {
    let origin = world.origin(addr);
    call(&mut world.env, origin, Op::HoldPass { addr: *addr, pass }).unwrap();
}

fn admission(sealed: &freenet_mail_protocol::SealedV2) -> w::Admission {
    w::decode::<w::Message>(&sealed.message).unwrap().admission
}

/// System messages a set of updates carried to `to`.
fn messages_to(updates: &[(Addr, InboxDelta)], to: &Addr) -> usize {
    updates
        .iter()
        .filter(|(a, _)| a == to)
        .map(|(_, d)| d.messages.len())
        .sum()
}

/// Alice gave Bob a contact pass out of band and never writes to him. Bob
/// writes to her with it. The renew job keeps his pass alive through a
/// silent system message sent with the pass he gave her, so past the first
/// certificate's expiry his mail still goes by pass.
#[test]
fn a_renewal_reaches_a_contact_who_is_never_written_to() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass.clone());
    let (hello, landed) = world.send(&b, &a, "hello");
    assert!(landed);
    assert_eq!(hello.admission, SendAdmission::Pass);
    settle(&mut world);
    let pass_id = pass.cert.pass_id;
    let first = world.ledger(&a, pass_id.as_slice());
    assert_eq!(first.delivered, first.expiry, "handed over by the page");

    let mut renewals = 0;
    let mut terms = 0;
    let mut expiry = first.expiry;
    let mut day = 0;
    while world.env.now.unwrap() < first.expiry + 10 * DAY {
        world.advance(DAY);
        day += 1;
        let updates = settle(&mut world);
        renewals += messages_to(&updates, &b);
        let now_expiry = world.ledger(&a, pass_id.as_slice()).expiry;
        if now_expiry != expiry {
            terms += 1;
            expiry = now_expiry;
        }
        if day % 30 == 0 {
            let (sealed, landed) = world.send(&b, &a, &format!("day {day}"));
            assert!(landed, "day {day}");
            assert_eq!(sealed.admission, SendAdmission::Pass, "day {day}");
        }
    }
    let now = world.env.now.unwrap();
    let after = world.ledger(&a, pass_id.as_slice());
    assert!(after.expiry > now, "renewed before it lapsed");
    assert_eq!(
        after.delivered, after.expiry,
        "and read back from Bob's inbox"
    );
    assert!(terms >= 1, "renewed");
    assert_eq!(renewals, terms, "one silent message a renewal, no resend");
    // Alice never wrote: Bob's mail holds nothing.
    assert!(world.inbound(&b).is_empty());
    let (late, landed) = world.send(&b, &a, "after the first expiry");
    assert!(landed);
    let w::Admission::Pass { cert, .. } = admission(&late) else {
        panic!("Bob fell back to quarantine");
    };
    assert_eq!((cert.pass_id, cert.expiry), (pass_id, after.expiry));
    assert!(now > first.expiry);
}

/// A renewal not seen in the contact's inbox is sealed again: a lost update
/// does not leave the contact to lapse.
#[test]
fn a_renewal_that_does_not_land_is_sent_again() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass.clone());
    world.send(&b, &a, "hello");
    settle(&mut world);
    let first = world.ledger(&a, pass.cert.pass_id.as_slice());
    world.advance(first.renew_at - world.env.now.unwrap() + 1);
    // The run's update to Bob is lost.
    let bob_before = world.inboxes[&b].clone();
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
    assert_eq!(messages_to(&updates, &b), 1);
    world.inboxes.insert(b, bob_before.clone());
    let pending = world
        .ledger(&a, pass.cert.pass_id.as_slice())
        .pending
        .unwrap();
    // Not again before RESEND_AFTER.
    world.advance(v2::RESEND_AFTER - 60);
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
    assert_eq!(messages_to(&updates, &b), 0);
    world.advance(120);
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
    assert_eq!(messages_to(&updates, &b), 1, "sealed again");
    let again = world
        .ledger(&a, pass.cert.pass_id.as_slice())
        .pending
        .unwrap();
    assert_ne!(again.id, pending.id, "a fresh message");
    assert_eq!(again.expiry, pending.expiry, "of the same certificate");
    // Read back at the next look.
    world.advance(v2::RESEND_AFTER);
    settle(&mut world);
    let done = world.ledger(&a, pass.cert.pass_id.as_slice());
    assert_eq!(done.delivered, done.expiry);
    assert!(done.pending.is_none());
}

/// Alice and Bob a day after an emergency bump of Alice's, at a moment where
/// Alice's `step` draws a reissued certificate that expires no later than the
/// one Bob had. Returns that world after `step`, the pass id and Bob's inbox
/// as it was before.
fn reissued_with_an_earlier_expiry(
    step: impl Fn(&mut World, &Addr, &Addr),
) -> (World, Addr, Addr, w::B16, Vec<u8>) {
    let mut base = World::new();
    let a = base.identity("alice");
    let b = base.identity("bob");
    let pass = base.issue(&a, Some(b), None);
    hold(&mut base, &b, pass.clone());
    base.send(&b, &a, "hello");
    settle(&mut base);
    let id = pass.cert.pass_id;
    base.advance(DAY);
    base.change(&a, OwnerChange::BumpEpoch { emergency: true });
    let bob_before = base.inboxes[&b].clone();
    // A job draws the lifetime from the time, a page's call from its entropy:
    // look for a short enough one.
    for _ in 0..64 {
        base.advance(1);
        base.entropy();
        let mut world = base.clone();
        step(&mut world, &a, &b);
        let e = world.ledger(&a, id.as_slice());
        assert_eq!(e.epoch, 2, "reissued");
        if e.expiry <= pass.cert.expiry {
            return (world, a, b, id, bob_before);
        }
    }
    panic!("no reissue drew an earlier expiry");
}

/// A reissue after a bump is another certificate even when it expires before
/// the one it replaces: lost, it is sent again, until the contact has it.
#[test]
fn a_lost_reissue_that_expires_earlier_is_sent_again() {
    let (mut world, a, b, id, bob_before) = reissued_with_an_earlier_expiry(|world, _, b| {
        let (_, updates) = run(world, Trigger::Tick(Tick::Renew));
        assert_eq!(messages_to(&updates, b), 1);
    });
    // The run's update to Bob is lost.
    world.inboxes.insert(b, bob_before);
    let e = world.ledger(&a, id.as_slice());
    assert_eq!(
        e.pending.expect("read back until it lands").expiry,
        e.expiry
    );
    world.advance(v2::RESEND_AFTER);
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
    assert_eq!(messages_to(&updates, &b), 1, "sealed again");
    world.advance(v2::RESEND_AFTER);
    let more = settle(&mut world);
    assert_eq!(messages_to(&more, &b), 0, "it landed");
    let e = world.ledger(&a, id.as_slice());
    assert!(e.pending.is_none());
    assert_eq!((e.delivered_epoch, e.delivered), (2, e.expiry));
    let due = world.record(&a).due[&ByteArray::new(b.0)];
    assert_eq!(due, e.renew_at, "and the next look is its renewal");
    let (sealed, landed) = world.send(&b, &a, "new epoch");
    assert!(landed);
    let w::Admission::Pass { cert, .. } = admission(&sealed) else {
        panic!("Bob fell back to quarantine");
    };
    assert_eq!((cert.pass_id, cert.epoch), (id, 2));
}

/// The page hands the reissued pass over itself: it counts as delivered
/// though it expires before the one of the old epoch, and nothing is sent.
#[test]
fn a_reissue_handed_over_by_the_page_is_not_sent_again() {
    let (mut world, a, b, id, _) = reissued_with_an_earlier_expiry(|world, a, b| {
        world.issue(a, Some(*b), None);
    });
    for _ in 0..4 {
        world.advance(v2::RESEND_AFTER);
        assert_eq!(messages_to(&settle(&mut world), &b), 0);
    }
    let e = world.ledger(&a, id.as_slice());
    let due = world.record(&a).due[&ByteArray::new(b.0)];
    assert_eq!(due, e.renew_at);
}

/// Alice's node was off past the expiry of Bob's pass. The new pass it issues
/// him is lost, again and again, past the window of the first message: it is
/// sent until it lands, since he had one before.
#[test]
fn a_lost_replacement_of_an_expired_pass_is_sent_until_it_lands() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass.clone());
    world.send(&b, &a, "hello");
    settle(&mut world);
    // Bob renewed the pass he gave Alice; hers to him lapses.
    world.advance(pass.cert.expiry - 10 * DAY - world.env.now.unwrap());
    let from_bob = world.issue(&b, Some(a), None);
    hold(&mut world, &a, from_bob);
    world.advance(11 * DAY);
    let bob_before = world.inboxes[&b].clone();
    for lost in 0..(2 * w::WINDOW_BACK / v2::RESEND_AFTER) {
        let (_, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
        assert_eq!(messages_to(&updates, &b), 1, "after {lost} lost");
        world.inboxes.insert(b, bob_before.clone());
        world.advance(v2::RESEND_AFTER);
    }
    // The next one lands.
    settle(&mut world);
    world.advance(v2::RESEND_AFTER);
    settle(&mut world);
    let id = world.record(&a).issued[&ByteArray::new(b.0)];
    assert_ne!(id, pass.cert.pass_id, "a new pass");
    let e = world.ledger(&a, id.as_slice());
    assert_eq!((e.delivered, e.pending), (e.expiry, None));
    let (sealed, landed) = world.send(&b, &a, "with the new pass");
    assert!(landed);
    let w::Admission::Pass { cert, .. } = admission(&sealed) else {
        panic!("Bob fell back to quarantine");
    };
    assert_eq!(cert.pass_id, id);
}

/// Takes the clock past the renewal of `pass`, its expiry, and the time
/// `issuer` prunes a dead pass at, with the jobs run on the way. Returns what
/// they sent. The steps are counted, not taken until the record shows the time:
/// a record that is never saved must fail the test, not hang it.
fn let_lapse(world: &mut World, issuer: &Addr, pass: &w::Pass) -> Vec<(Addr, InboxDelta)> {
    world.advance(pass.cert.expiry - DAY - world.env.now.unwrap());
    let mut updates = settle(world);
    world.advance(DAY + 1);
    updates.extend(settle(world));
    for _ in 0..3 {
        world.advance(7 * DAY);
        updates.extend(settle(world));
    }
    assert!(
        world.record(issuer).max_owner_time >= pass.cert.expiry + w::WINDOW_BACK + 7 * DAY,
        "the inbox's time is past where a dead pass is pruned"
    );
    updates
}

/// Bob's pass expires while Alice holds none of his to send the new one
/// through, whether his inbox is Open or asks for a Ghost Key. The lapsed
/// pass stays as it is, and Alice's node keeps asking, so once Bob writes,
/// his new pass goes out without her writing to him.
#[test]
fn an_expired_pass_is_replaced_once_there_is_a_way_to_send_it() {
    for mode in [
        w::QuarantineMode::Open,
        w::QuarantineMode::RequireGhost { min_usd: None },
    ] {
        let mut world = World::new();
        let a = world.identity("alice");
        let b = world.identity("bob");
        let pass = world.issue(&a, Some(b), None);
        hold(&mut world, &b, pass.clone());
        world.change(&b, OwnerChange::SetQuarantine(mode));
        let updates = let_lapse(&mut world, &a, &pass);
        assert_eq!(
            messages_to(&updates, &b),
            0,
            "{mode:?}: never through quarantine"
        );
        assert!(
            world.record(&a).due.contains_key(&ByteArray::new(b.0)),
            "{mode:?}: still looked at"
        );
        let id = world.record(&a).issued[&ByteArray::new(b.0)];
        assert_eq!(id, pass.cert.pass_id, "{mode:?}: not replaced unsent");
        let e = world.ledger(&a, id.as_slice());
        assert_eq!(e.expiry, pass.cert.expiry, "{mode:?}: nor renewed");
        let (sealed, landed) = world.send(&b, &a, "my pass from you lapsed");
        assert!(landed);
        assert_eq!(sealed.admission, SendAdmission::Quarantine);
        for _ in 0..2 {
            settle(&mut world);
            world.advance(v2::NO_PASS_RETRY);
        }
        settle(&mut world);
        let (sealed, landed) = world.send(&b, &a, "with the new pass");
        assert!(landed);
        assert_eq!(sealed.admission, SendAdmission::Pass, "{mode:?}");
    }
}

/// The user revokes a contact whose pass has lapsed and whom Alice's node is
/// still trying to reach: the inbox takes the update, and the node stops.
#[test]
fn revoking_a_lapsed_pass_ends_its_renewals() {
    for mode in [
        w::QuarantineMode::Open,
        w::QuarantineMode::RequireGhost { min_usd: None },
    ] {
        let mut world = World::new();
        let a = world.identity("alice");
        let b = world.identity("bob");
        let pass = world.issue(&a, Some(b), None);
        hold(&mut world, &b, pass.clone());
        world.change(&b, OwnerChange::SetQuarantine(mode));
        let_lapse(&mut world, &a, &pass);
        let key = ByteArray::new(b.0);
        assert!(world.record(&a).due.contains_key(&key));
        let pass_id = freenet_mail_protocol::PassId(pass.cert.pass_id.into_array());
        world.change(&a, OwnerChange::Revoke { pass_id });
        let rec = world.record(&a);
        assert!(!rec.due.contains_key(&key) && !rec.issued.contains_key(&key));
        // The inbox still takes what Alice signs.
        let before = world.state(&a).time.owner_time;
        world.advance(7 * DAY);
        assert_eq!(messages_to(&settle(&mut world), &b), 0);
        assert!(world.state(&a).time.owner_time > before);
    }
}

/// Alice's node replaces Bob's lapsed pass, every update is lost until the
/// replacement expires as well, and the one after that is sent again and again
/// just the same.
#[test]
fn a_replacement_that_lapsed_unseen_is_replaced_and_sent() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let key = ByteArray::new(b.0);
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass.clone());
    let bob_before = world.inboxes[&b].clone();
    let mut end = pass.cert.expiry;
    let mut last = pass.cert.pass_id;
    for _ in 0..2 {
        // Bob renewed the pass he gave Alice; hers to him lapses.
        world.advance(end - 100 * DAY - world.env.now.unwrap());
        let from_bob = world.issue(&b, Some(a), None);
        hold(&mut world, &a, from_bob);
        world.advance(end + 1 - world.env.now.unwrap());
        for _ in 0..3 {
            let (_, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
            assert_eq!(messages_to(&updates, &b), 1);
            world.inboxes.insert(b, bob_before.clone());
            world.advance(v2::RESEND_AFTER);
        }
        let id = world.record(&a).issued[&key];
        assert_ne!(id, last, "replaced");
        last = id;
        end = world.ledger(&a, id.as_slice()).expiry;
    }
}

/// Alice composes to Bob and never sends it, and does so again once the pass
/// made for the first draft has expired: her node writes nothing to him.
#[test]
fn a_replaced_pass_nobody_was_seen_to_get_sends_nothing() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let key = ByteArray::new(b.0);
    world.seal(&a, &b, "never sent").unwrap();
    let first = world.record(&a).issued[&key];
    let end = world.ledger(&a, first.as_slice()).expiry;
    world.advance(end - 100 * DAY - world.env.now.unwrap());
    let from_bob = world.issue(&b, Some(a), None);
    hold(&mut world, &a, from_bob);
    world.advance(end + 1 - world.env.now.unwrap());
    let draft = world.seal(&a, &b, "never sent either").unwrap();
    assert_eq!(
        draft.admission,
        SendAdmission::Pass,
        "there is a way to him"
    );
    assert_ne!(world.record(&a).issued[&key], first, "replaced");
    for _ in 0..12 {
        world.advance(v2::RESEND_AFTER);
        assert_eq!(messages_to(&settle(&mut world), &b), 0);
    }
}

/// A full ledger gives up lapsed passes, a contact's current one included, by
/// the inbox's time: one dead only by the clock may still be admitted there.
/// Still full after that, it names no pass it gave up.
#[test]
fn a_full_ledger_makes_room_from_lapsed_passes() {
    use freenet_mail_protocol::{FailureCode::CapReached, ItemKind::PassLedger};
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let c = world.identity("carol");
    let pass = world.issue(&a, Some(b), None);
    let bob = ByteArray::new(b.0);
    world.advance(pass.cert.expiry + w::WINDOW_BACK - world.env.now.unwrap());
    fill_ledger_index(&mut world, &a, crate::store::cap(PassLedger));
    assert_eq!(new_pass(&mut world, &a, Some(c), None), Err(CapReached));
    assert!(has_entry(&mut world, &a, &pass.cert.pass_id));
    assert!(world.record(&a).issued.contains_key(&bob));
    let now = world.env.now.unwrap();
    edit_record(&mut world, &a, |rec| rec.max_owner_time = now);
    let lapsed = world.env.clone();
    world.issue(&a, Some(c), None);
    let rec = world.record(&a);
    assert!(!rec.issued.contains_key(&bob), "given up");
    assert!(rec.issued.contains_key(&ByteArray::new(c.0)));
    assert_eq!(
        rec.pruned_to, None,
        "only the drain's prune goes on from it"
    );
    // One more than fits, so giving up Bob's makes no room.
    world.env = lapsed;
    fill_ledger_index(&mut world, &a, crate::store::cap(PassLedger) + 1);
    assert_eq!(new_pass(&mut world, &a, Some(c), None), Err(CapReached));
    assert!(!has_entry(&mut world, &a, &pass.cert.pass_id));
    assert!(!world.record(&a).issued.contains_key(&bob));
}

/// Deletes that a prune could not finish are finished by the next one, whether
/// the entry or only its place in the index was left: none keeps a full ledger
/// full.
#[test]
fn a_full_ledger_finishes_the_deletes_a_prune_could_not() {
    use freenet_mail_protocol::ItemKind::PassLedger;
    let mut world = World::new();
    let a = world.identity("alice");
    let dead = [(); 3].map(|()| world.issue(&a, None, Some(1)).cert.pass_id);
    world.advance(18 * DAY);
    let now = world.env.now.unwrap();
    edit_record(&mut world, &a, |rec| rec.max_owner_time = now);
    fill_ledger_index(&mut world, &a, crate::store::cap(PassLedger));
    let full = world.env.clone();
    for (fails, stored) in [("/it/pl/", true), ("/ix/pl/", false)] {
        world.env = full.clone();
        world.env.fail_keys_containing = Some(fails.into());
        assert!(new_pass(&mut world, &a, None, Some(1)).is_err());
        world.env.fail_keys_containing = None;
        for id in &dead {
            assert_eq!(has_entry(&mut world, &a, id), stored, "{fails}");
        }
        let pass = new_pass(&mut world, &a, None, Some(1));
        assert!(pass.is_ok(), "{fails}: {pass:?}");
        let ix = crate::store::index_rel(PassLedger, Some(&a));
        let s = crate::store::Space::new(&mut world.env, Origin([PROD; 32]));
        let (_, listed) = s.index(&ix).unwrap();
        for id in &dead {
            assert!(!listed.contains(id.as_slice()), "{fails}");
            assert!(!has_entry(&mut world, &a, id), "{fails}");
        }
    }
}

/// List made-up passes in `a`'s ledger index until it names `len`.
fn fill_ledger_index(world: &mut World, a: &Addr, len: usize) {
    let ix = crate::store::index_rel(freenet_mail_protocol::ItemKind::PassLedger, Some(a));
    let mut s = crate::store::Space::new(&mut world.env, Origin([PROD; 32]));
    let (generation, mut ids) = s.index(&ix).unwrap();
    let mut made = 1u128..;
    while ids.len() < len {
        ids.insert(made.next().unwrap().to_be_bytes().to_vec());
    }
    let ids: Vec<_> = ids.into_iter().map(serde_bytes::ByteBuf::from).collect();
    let body = freenet_mail_protocol::to_cbor(&ids).unwrap();
    s.write_if(&ix, generation, &body).unwrap();
}

/// Whether the ledger entry of `pass_id` is stored.
fn has_entry(world: &mut World, a: &Addr, pass_id: &w::B16) -> bool {
    let at = v2::item(freenet_mail_protocol::ItemKind::PassLedger, a, &pass_id[..]);
    let s = crate::store::Space::new(&mut world.env, Origin([PROD; 32]));
    s.read(&crate::store::item_rel(&at)).unwrap().is_some()
}

/// What the ledger lets go: a lapsed pass its contact has had only when the
/// ledger is full, one nobody was seen to get, or a revoked one, at once.
#[test]
fn a_lapsed_pass_its_contact_had_goes_only_from_a_full_ledger() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass = world.issue(&a, Some(b), None);
    let id = pass.cert.pass_id;
    let rec = world.record(&a);
    let had = world.ledger(&a, id.as_slice());
    let gone = pass.cert.expiry + w::WINDOW_BACK;
    assert!(!v2::prunable(&rec, &id, &had, gone - 1, true), "not dead");
    assert!(!v2::prunable(&rec, &id, &had, gone, false));
    assert!(v2::prunable(&rec, &id, &had, gone, true));
    let mut never = had.clone();
    never.delivered = 0;
    assert!(v2::prunable(&rec, &id, &never, gone, false));
    never.established = true;
    assert!(!v2::prunable(&rec, &id, &never, gone, false));
    let mut revoked = had.clone();
    revoked.revoked = true;
    assert!(v2::prunable(&rec, &id, &revoked, gone, false));
    let mut replaced = rec.clone();
    replaced.issued.clear();
    assert!(v2::prunable(&replaced, &id, &had, gone, false));
}

/// A ledger entry from before the delivered epoch was kept still reads. Its
/// contact counts as reached, its certificate as one to send once more.
#[test]
fn a_ledger_entry_without_a_delivered_epoch_still_reads() {
    #[derive(serde::Serialize)]
    struct OldPending {
        id: w::B32,
        expiry: u64,
        at: u64,
    }
    #[derive(serde::Serialize)]
    struct OldEntry {
        v: u8,
        issued_for: Option<w::B24>,
        contact: Option<w::B24>,
        nonce: w::B32,
        class: w::PassClass,
        epoch: u32,
        expiry: u64,
        max_expiry: u64,
        renew_at: u64,
        revoked: bool,
        drained: BTreeMap<w::B32, u64>,
        delivered: u64,
        pending: Option<OldPending>,
    }
    let old = OldEntry {
        v: 1,
        issued_for: None,
        contact: None,
        nonce: ByteArray::new([1; 32]),
        class: w::PassClass::Contact,
        epoch: 1,
        expiry: 9 * DAY,
        max_expiry: 9 * DAY,
        renew_at: DAY,
        revoked: false,
        drained: Default::default(),
        delivered: 9 * DAY,
        pending: Some(OldPending {
            id: ByteArray::new([2; 32]),
            expiry: 9 * DAY,
            at: 7,
        }),
    };
    let bytes = freenet_mail_protocol::to_cbor(&old).unwrap();
    let e: v2::LedgerEntry = freenet_mail_protocol::from_cbor(&bytes).unwrap();
    assert!(e.reached_contact());
    assert!(!e.has_current());
    assert!(e.current_pending().is_none());
}

/// With no live pass to the contact, a renewal is not sent through
/// quarantine: it waits, and the next mail carries it.
#[test]
fn a_renewal_never_goes_through_quarantine() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass.clone());
    let first = world.ledger(&a, pass.cert.pass_id.as_slice());
    // Alice holds no pass of Bob's: he never wrote.
    world.advance(first.renew_at - world.env.now.unwrap() + 1);
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
    assert_eq!(messages_to(&updates, &b), 0);
    assert!(
        world
            .ledger(&a, pass.cert.pass_id.as_slice())
            .pending
            .is_none()
    );
    let due = world.record(&a).due[&ByteArray::new(b.0)];
    assert_eq!(due, world.env.now.unwrap() + v2::NO_PASS_RETRY);
    // Mail to Bob carries it and is read back like a renewal.
    let (sealed, landed) = world.send(&a, &b, "a letter");
    assert!(landed);
    assert_eq!(sealed.admission, SendAdmission::Quarantine);
    let e = world.ledger(&a, pass.cert.pass_id.as_slice());
    assert_eq!(e.pending.unwrap().id.into_array(), sealed.id.0);
    world.advance(v2::RESEND_AFTER);
    settle(&mut world);
    let e = world.ledger(&a, pass.cert.pass_id.as_slice());
    assert_eq!(e.delivered, e.expiry);
}

/// Alice seals a reply to Bob, who wrote first, and the page never sends
/// it. Nothing goes to Bob for it: composing to someone never makes the
/// node write to them. Mail she does send is then read back as before.
#[test]
fn a_sealed_message_never_sent_sends_nothing() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    world.send(&b, &a, "hello");
    world.change(&a, OwnerChange::Drain);
    let draft = world.seal(&a, &b, "never sent").unwrap();
    assert_eq!(
        draft.admission,
        SendAdmission::Pass,
        "Alice holds Bob's pass"
    );
    let mut sent = 0;
    for _ in 0..12 {
        world.advance(v2::RESEND_AFTER);
        let (_, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
        sent += messages_to(&updates, &b);
        sent += messages_to(&settle(&mut world), &b);
    }
    assert_eq!(sent, 0);
    assert!(world.record(&a).due.is_empty(), "nothing left to look at");
    // Past the window the draft could not land; mail sealed now replaces it.
    let (letter, landed) = world.send(&a, &b, "a letter");
    assert!(landed);
    let pass_id = *world.record(&a).issued.values().next().unwrap();
    let e = world.ledger(&a, pass_id.as_slice());
    assert_eq!(e.pending.unwrap().id.into_array(), letter.id.0);
    world.advance(v2::RESEND_AFTER);
    settle(&mut world);
    let e = world.ledger(&a, pass_id.as_slice());
    assert_eq!(e.delivered, e.expiry);
}

/// The clock job drains first and signs the new time in the same update; a
/// message that cannot be stored holds the time back only as far as keeps it
/// in the window.
#[test]
fn the_clock_advances_owner_time_after_draining() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let (sealed, _) = world.send(&b, &a, "before the tick");
    // Three days on, the node's time would drop it.
    world.advance(3 * DAY);
    world.env.fail_keys_containing = Some("it/in/".into());
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Clock));
    let (_, delta) = updates.iter().find(|(addr, _)| *addr == a).unwrap();
    let edge = sealed.sent_time + w::WINDOW_BACK;
    assert_eq!(delta.time.as_ref().unwrap().owner_time, edge);
    assert!(delta.owner.is_none(), "nothing tombstoned");
    assert_eq!(world.state(&a).messages.len(), 1, "the message stays");
    world.env.fail_keys_containing = None;
    // Stored now, it goes with the time that drops it: no tombstone needed.
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Clock));
    let (_, delta) = updates.iter().find(|(addr, _)| *addr == a).unwrap();
    let now = world.env.now.unwrap();
    assert_eq!(
        delta.time.as_ref().unwrap().owner_time,
        now,
        "the guard allows it"
    );
    assert!(world.state(&a).messages.is_empty());
    assert_eq!(texts(&world.inbound(&a)), ["before the tick"]);
    // Not again while it is less than CLOCK_LAG behind.
    world.advance(v2::CLOCK_LAG - 60);
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Clock));
    assert!(updates.is_empty());
    // A long gap is crossed a week at a time.
    world.advance(30 * DAY);
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Clock));
    let t = updates[0].1.time.as_ref().unwrap().owner_time;
    assert_eq!(t, now + 7 * DAY);
}

/// One drain run of the jobs over a faulty host: every tombstone an update
/// carries names a message already stored, and once the host heals
/// everything arrives.
fn job_drain_run(
    base: &World,
    a: &Addr,
    mail: &BTreeMap<[u8; 32], String>,
    faults: Faults,
) -> Result<(u64, u64), String> {
    let mut world = base.clone();
    world.env.faults = Some(faults);
    let mut injected = (0, 0);
    for call in 0..14 {
        if call == 8 {
            injected = world
                .env
                .faults
                .take()
                .map_or((0, 0), |f| (f.injected.get(), f.observed.get()));
        }
        sync(&mut world);
        let (_, out) = watch::run(&mut world.env, PAGE);
        for m in out {
            let OutboundDelegateMsg::UpdateContractRequest(r) = m else {
                continue;
            };
            let UpdateData::Delta(d) = r.update else {
                return Err("not a delta".into());
            };
            let delta: InboxDelta = w::decode(d.as_ref()).unwrap();
            for id in delta.owner.iter().flat_map(|o| o.tombstones.keys()) {
                if mail.contains_key(&**id) && !inbound_stored(&world, a, id) {
                    return Err(format!("{} tombstoned before it was stored", mail[&**id]));
                }
            }
            if r.contract_id == ContractInstanceId::new(id_of(&world, a)) {
                world.publish(a, d.as_ref());
            }
        }
    }
    if !world.state(a).messages.is_empty() {
        return Err("mail left in the inbox after healing".into());
    }
    let got = texts(&world.inbound(a));
    let mut want: Vec<String> = mail.values().cloned().collect();
    want.push("first".into());
    want.sort();
    if got != want {
        return Err(format!("stored {got:?}, sent {want:?}"));
    }
    Ok(injected)
}

/// Never lose a message in a background drain: the jobs over a host that
/// misses reads and refuses writes at `JOB_DRAIN_RATE` per mille (default
/// 60), and with `JOB_DRAIN_BLIND` lets one key at a time go unreadable.
#[test]
fn a_job_drain_over_a_faulty_host_never_tombstones_what_it_did_not_store() {
    let (base, a, mail) = loaded();
    let seeds = env_or("JOB_DRAIN_SEEDS", 40);
    let rate = env_or("JOB_DRAIN_RATE", 60) as u32;
    let blind = env_or("JOB_DRAIN_BLIND", 0) as u32;
    let from = env_or("JOB_DRAIN_FROM", 1);
    let (mut injected, mut seen) = (0u64, 0u64);
    let mut failures = Vec::new();
    for seed in from..from + seeds {
        let faults = Faults::seeded_with_blindness(seed, rate, blind);
        match job_drain_run(&base, &a, &mail, faults) {
            Ok((n, m)) => {
                injected += n;
                seen += m;
            }
            Err(e) => failures.push(format!("seed {seed}: {e}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(injected > seeds, "only {injected} faults injected");
    // A sweep that asks for unreadable keys must have made some unreadable and
    // had the code read them: a blind rate that never hits one tests nothing.
    assert!(
        blind == 0 || seen > 0,
        "no unreadable key was ever read as missing in {seeds} seeds at blind rate {blind}"
    );
}

/// What the sweep below sees of every update the jobs send to Alice: the
/// owner version, the signed time and the epoch only ever move forward.
struct Monotonic {
    version: u64,
    time: u64,
    epoch: u32,
}

impl Monotonic {
    fn of(state: &w::InboxState) -> Self {
        Monotonic {
            version: state.owner.version,
            time: state.time.owner_time,
            epoch: state.owner.pass_epoch,
        }
    }

    fn see(&mut self, updates: &[(Addr, InboxDelta)], a: &Addr) -> Result<(), String> {
        for (_, d) in updates.iter().filter(|(to, _)| to == a) {
            if let Some(o) = &d.owner {
                if o.version <= self.version {
                    return Err(format!(
                        "owner version {} after {}",
                        o.version, self.version
                    ));
                }
                if o.pass_epoch < self.epoch {
                    return Err(format!("epoch {} after {}", o.pass_epoch, self.epoch));
                }
                self.version = o.version;
                self.epoch = o.pass_epoch;
            }
            if let Some(t) = &d.time {
                if t.owner_time < self.time {
                    return Err(format!("owner_time {} after {}", t.owner_time, self.time));
                }
                self.time = t.owner_time;
            }
        }
        Ok(())
    }
}

/// Alice with three contacts who hold her passes, one message each already
/// drained. Returns each contact with its pass id and the pass's first expiry.
fn with_contacts() -> (World, Addr, Vec<(Addr, w::B16, u64)>) {
    let mut world = World::new();
    let a = world.identity("alice");
    let mut contacts = Vec::new();
    for name in ["bob", "carol", "dave"] {
        let c = world.identity(name);
        let pass = world.issue(&a, Some(c), None);
        hold(&mut world, &c, pass.clone());
        world.send(&c, &a, "hi");
        let id = pass.cert.pass_id;
        let expiry = world.ledger(&a, id.as_slice()).expiry;
        contacts.push((c, id, expiry));
    }
    settle(&mut world);
    (world, a, contacts)
}

/// One run of the time-driven jobs over a faulty host: the clock, every
/// renewal and a routine bump with its reissues all happen under faults, over
/// the better part of a year. Mail the contacts send on the way is drained
/// under the same faults. Nothing is tombstoned before it is stored, no
/// message is lost or stored twice, no version, time or epoch goes back, and
/// once the host heals every contact holds a pass the node has seen arrive.
fn job_time_run(
    base: &World,
    a: &Addr,
    contacts: &[(Addr, w::B16, u64)],
    faults: Faults,
) -> Result<(u64, u64), String> {
    let mut world = base.clone();
    let mut seen = Monotonic::of(&world.state(a));
    let latest = contacts
        .iter()
        .map(|(_, id, _)| world.ledger(a, id.as_slice()).renew_at)
        .max()
        .unwrap();
    let mut mail: BTreeMap<[u8; 32], String> = BTreeMap::new();
    let mut ops = 0;
    world.env.faults = Some(faults);

    let step = |world: &mut World,
                seen: &mut Monotonic,
                mail: &BTreeMap<[u8; 32], String>,
                secs: u64|
     -> Result<(), String> {
        world.advance(secs);
        let (_, updates) = run(world, PAGE);
        seen.see(&updates, a)?;
        for id in updates
            .iter()
            .filter(|(to, _)| to == a)
            .flat_map(|(_, d)| d.owner.iter().flat_map(|o| o.tombstones.keys()))
        {
            if mail.contains_key(&**id) && !inbound_stored(world, a, id) {
                return Err(format!("{} tombstoned before it was stored", mail[&**id]));
            }
        }
        Ok(())
    };
    // A contact writes now and then; a refused seal is just a message not sent.
    let write = |world: &mut World, mail: &mut BTreeMap<[u8; 32], String>, n: usize| {
        let (c, _, _) = &contacts[n % contacts.len()];
        if let Ok(sealed) = world.seal(c, a, &format!("mail {n}")) {
            let message: w::Message = w::decode(&sealed.message).unwrap();
            let delta = InboxDelta {
                messages: [(ByteArray::new(sealed.id.0), message)].into(),
                ..InboxDelta::default()
            };
            world.publish(a, &w::encode(&delta));
            if w::delivered(&world.state(a), &sealed.id.0) {
                mail.insert(sealed.id.0, format!("mail {n}"));
            }
        }
    };

    // The clock, then every renewal, a few days at a time.
    let mut n = 0;
    while world.env.now.unwrap() < latest + 5 * DAY {
        step(&mut world, &mut seen, &mail, 5 * DAY)?;
        ops += 1;
        if ops % 8 == 0 {
            write(&mut world, &mut mail, n);
            n += 1;
        }
    }
    // A routine bump, tried until it is signed (a host this faulty may refuse
    // all of a few tries), then the reissues over its grace.
    let bump = |world: &mut World, seen: &mut Monotonic, tries: usize| -> Result<bool, String> {
        for _ in 0..tries {
            let Ok(u) = world.update(a, OwnerChange::BumpEpoch { emergency: false }) else {
                continue;
            };
            if let Some(delta) = &u.update {
                let decoded: InboxDelta = w::decode(delta).unwrap();
                seen.see(&[(*a, decoded)], a)?;
                world.publish(a, delta);
            }
            if u.remaining == 0 && u.change == ChangeOutcome::Signed {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let bumped = bump(&mut world, &mut seen, 20)?;
    write(&mut world, &mut mail, n);
    for _ in 0..28 {
        step(&mut world, &mut seen, &mail, 12 * 3600)?;
    }
    // Healed: everything catches up, and a bump that never got through is
    // signed now, with its whole grace still to run.
    let injected = world
        .env
        .faults
        .take()
        .map_or((0, 0), |f| (f.injected.get(), f.observed.get()));
    if !bumped && !bump(&mut world, &mut seen, 3)? {
        return Err("the bump was never signed on a healed host".into());
    }
    for _ in 0..64 {
        step(&mut world, &mut seen, &mail, 6 * 3600)?;
    }
    settle(&mut world);

    if !world.state(a).messages.is_empty() {
        return Err("mail left in the inbox after healing".into());
    }
    let mut origin_probe = MemEnv::default();
    let space = crate::store::Space::new(&mut origin_probe, Origin([PROD; 32]));
    for (id, text) in &mail {
        let key = space.full_key(&crate::store::item_rel(&freenet_mail_protocol::ItemRef {
            kind: freenet_mail_protocol::ItemKind::Inbound,
            owner: Some(*a),
            id: id.to_vec(),
        }));
        match world.env.writes.get(&key) {
            Some(1) => {}
            other => return Err(format!("{text} was written {other:?} times")),
        }
    }
    let stored = world.inbound(a).len();
    if stored != mail.len() + contacts.len() {
        return Err(format!(
            "{stored} messages stored, {} sent",
            mail.len() + contacts.len()
        ));
    }
    let rec = world.record(a);
    for (c, id, first) in contacts {
        let e = world.ledger(a, id.as_slice());
        if e.pending.is_some() {
            return Err(format!("{c:?}: a renewal is still pending after healing"));
        }
        if e.expiry <= *first || e.epoch != rec.pass_epoch {
            return Err(format!(
                "{c:?}: pass of epoch {} expiring {} (first {first}) in epoch {}",
                e.epoch, e.expiry, rec.pass_epoch
            ));
        }
        // What matters is what the contact holds: the current certificate.
        let origin = Origin([world.origin(c); 32]);
        let space = crate::store::Space::new(&mut world.env, origin);
        let held: Vec<w::Pass> = v2::load(
            &space,
            &v2::item(freenet_mail_protocol::ItemKind::HeldPass, c, &a.0),
        )
        .ok()
        .flatten()
        .map(|(_, held)| held)
        .ok_or_else(|| format!("{c:?} holds no pass of Alice's"))?;
        if !held
            .iter()
            .any(|p| p.cert.pass_id == *id && p.cert.epoch == e.epoch && p.cert.expiry == e.expiry)
        {
            return Err(format!(
                "{c:?} holds epoch {:?} of a pass now at epoch {} expiring {} (delivered {})",
                held.iter()
                    .map(|p| (p.cert.epoch, p.cert.expiry))
                    .collect::<Vec<_>>(),
                e.epoch,
                e.expiry,
                e.delivered
            ));
        }
    }
    if world.state(a).owner.pass_epoch != 2 {
        return Err("the bump never landed".into());
    }
    // The clock kept up through all of it.
    let lag = world
        .env
        .now
        .unwrap()
        .saturating_sub(world.state(a).time.owner_time);
    if lag > v2::CLOCK_LAG + 6 * 3600 {
        return Err(format!("owner_time {lag} s behind the node's clock"));
    }
    Ok(injected)
}

/// The time-driven jobs over a host that misses reads and refuses writes at
/// `JOB_TIME_RATE` per mille (default 60), over `JOB_TIME_SEEDS` seeds
/// (default 6; a long run uses thousands).
#[test]
fn the_clock_renewals_and_a_bump_over_a_faulty_host_lose_and_double_nothing() {
    let (base, a, contacts) = with_contacts();
    let seeds = env_or("JOB_TIME_SEEDS", 6);
    let rate = env_or("JOB_TIME_RATE", 60) as u32;
    let blind = env_or("JOB_TIME_BLIND", 0) as u32;
    let from = env_or("JOB_TIME_FROM", 1);
    let (mut injected, mut seen) = (0u64, 0u64);
    let mut failures = Vec::new();
    for seed in from..from + seeds {
        let faults = Faults::seeded_with_blindness(seed, rate, blind);
        match job_time_run(&base, &a, &contacts, faults) {
            Ok((n, m)) => {
                injected += n;
                seen += m;
            }
            Err(e) => failures.push(format!("seed {seed}: {e}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(injected > seeds, "only {injected} faults injected");
    // A sweep that asks for unreadable keys must have made some unreadable and
    // had the code read them: a blind rate that never hits one tests nothing.
    assert!(
        blind == 0 || seen > 0,
        "no unreadable key was ever read as missing in {seeds} seeds at blind rate {blind}"
    );
}

/// The job drain tombstoned a message it had not stored when the index write's
/// `Conflict` was taken for "already stored". The write raises one when the
/// index reads as absent just after it was read, so it stops reading at each of
/// its reads in turn.
#[test]
fn a_job_drain_over_an_unreadable_index_never_tombstones_what_it_did_not_store() {
    let (base, a, mail) = loaded();
    with_the_index_unreadable_from_each_read(&base, &a, |f| job_drain_run(&base, &a, &mail, f));
}

/// Seeds found at 20% faults with unreadable keys, where a contact's ledger
/// entry read as absent and its renewal schedule was deleted for good: after
/// the host healed its pass was never reissued after the bump.
#[test]
fn an_unreadable_ledger_entry_never_costs_a_contact_its_renewals() {
    let (base, a, contacts) = with_contacts();
    for seed in [66, 82, 137, 138, 290] {
        let faults = Faults::seeded_with_blindness(seed, 200, 20);
        if let Err(e) = job_time_run(&base, &a, &contacts, faults) {
            panic!("seed {seed}: {e}");
        }
    }
}

/// A routine bump: every contact pass is reissued at its own drawn point of
/// the 14-day grace, through the contact's pass, and each contact writes
/// with the new epoch once the old one is gone.
#[test]
fn a_bump_reissues_each_pass_at_its_own_point_of_the_grace() {
    let mut world = World::new();
    let a = world.identity("alice");
    let names = ["bob", "carol", "dave", "erin", "frank"];
    let mut contacts = Vec::new();
    for name in names {
        let c = world.identity(name);
        let pass = world.issue(&a, Some(c), None);
        hold(&mut world, &c, pass.clone());
        world.send(&c, &a, "hi");
        contacts.push((c, pass.cert.pass_id));
    }
    settle(&mut world);
    world.change(&a, OwnerChange::BumpEpoch { emergency: false });
    let bumped = world.env.now.unwrap();
    let rec = world.record(&a);
    let points: BTreeSet<u64> = contacts
        .iter()
        .map(|(c, _)| rec.due[&ByteArray::new(c.0)])
        .collect();
    assert_eq!(points.len(), contacts.len(), "each its own point");
    assert!(
        points
            .iter()
            .all(|t| (bumped..bumped + v2::EPOCH_GRACE).contains(t))
    );

    let mut arrived = BTreeMap::new();
    for hour in 0..(15 * 24) {
        world.advance(3600);
        let updates = settle(&mut world);
        for (c, _) in &contacts {
            if messages_to(&updates, c) > 0 {
                arrived.entry(*c).or_insert(hour);
            }
        }
    }
    assert_eq!(arrived.len(), contacts.len(), "every contact got one");
    let hours: BTreeSet<_> = arrived.values().collect();
    assert!(hours.len() > 1, "not all at once: {arrived:?}");
    // Past the grace only epoch 2 is admitted, and every contact has it.
    assert!(world.state(&a).time.owner_time >= world.state(&a).owner.prev_epoch_until);
    for (c, pass_id) in &contacts {
        let (sealed, landed) = world.send(c, &a, "new epoch");
        assert!(landed);
        let w::Admission::Pass { cert, .. } = admission(&sealed) else {
            panic!("fell back to quarantine");
        };
        assert_eq!((cert.pass_id, cert.epoch), (*pass_id, 2));
    }
}

/// A send queued past two days falls out of the recipient's window, and the
/// contract drops it without an error. Sealed again at `reseal_at` it lands.
#[test]
fn a_send_queued_past_two_days_is_sealed_again() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let queued = world.seal(&b, &a, "queued").unwrap();
    let lead = v2::TIME_LEAD_MAX + v2::RESEAL_MARGIN;
    assert_eq!(queued.reseal_at, queued.sent_time + w::WINDOW_BACK - lead);
    // Alice's node keeps her clock moving.
    for _ in 0..3 {
        world.advance(DAY);
        settle(&mut world);
    }
    assert!(world.env.now.unwrap() >= queued.reseal_at);
    let message: w::Message = w::decode(&queued.message).unwrap();
    let delta = InboxDelta {
        messages: [(ByteArray::new(queued.id.0), message)].into(),
        ..InboxDelta::default()
    };
    world.publish(&a, &w::encode(&delta));
    assert!(
        !w::delivered(&world.state(&a), &queued.id.0),
        "dropped silently"
    );
    let (_, landed) = world.send(&b, &a, "queued");
    assert!(landed, "sealed again");
}

/// Decision 21: strangers keep the newest `STRANGERS_KEPT` drained messages,
/// stored copies and tombstones both. The drain never stops on them, and a
/// contact's message is never what gives way.
#[test]
fn strangers_give_way_earliest_first_and_never_a_contact() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let d = world.identity("dave");
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass);
    world.send(&b, &a, "from a contact");
    let extra = env_or("STRANGER_EXTRA", 40) as usize;
    let total = STRANGERS_KEPT + extra;
    let contact_id = world.state(&a).messages.keys().next().unwrap().into_array();
    let mut dropped = 0;
    let mut ids = Vec::new();
    // The stranger messages each drain took, as `ids` indexes. The first
    // also holds the contact's message, so it takes one stranger fewer.
    let mut batches = Vec::new();
    let mut from = 0;
    for n in 0..total {
        let (sealed, landed) = world.send(&d, &a, &format!("s{n:05}"));
        assert!(landed, "s{n}");
        ids.push(sealed.id.0);
        if world.state(&a).messages.len() >= w::QUARANTINE_SLOTS || n + 1 == total {
            let u = world
                .update(&a, OwnerChange::Drain)
                .expect("the drain goes on");
            assert_eq!(u.full, 0);
            dropped += u.strangers_dropped as usize;
            world.publish(&a, &u.update.unwrap());
            batches.push(from..n + 1);
            from = n + 1;
        }
    }
    assert_eq!(dropped, extra);
    assert_eq!(world.record(&a).strangers_dropped, extra as u64);
    assert!(
        inbound_stored(&world, &a, &contact_id),
        "the contact's message"
    );
    // The earliest drained are the ones gone. A drain takes what one call
    // holds in id order, so the order is kept to the drain: every batch
    // drained wholly before the `extra`th message is gone, and every one
    // drained wholly after it is kept.
    let gone = ids
        .iter()
        .filter(|id| !inbound_stored(&world, &a, id))
        .count();
    assert_eq!(gone, extra);
    assert!(batches.len() > 2);
    for batch in &batches {
        for n in batch.clone() {
            if batch.end <= extra {
                assert!(!inbound_stored(&world, &a, &ids[n]), "s{n} kept");
            }
            if batch.start >= extra {
                assert!(inbound_stored(&world, &a, &ids[n]), "s{n} dropped");
            }
        }
    }
    let state = world.state(&a);
    assert!(state.messages.is_empty());
    assert!(state.owner.tombstones.len() <= STRANGERS_KEPT + 1);
}

/// The Ghost Key proof for a RequireGhost inbox, made with the contract's
/// own fixture certificates: the payload the sender gets back is what the
/// contract checks, and the recipient reads the key it names.
#[test]
fn a_ghost_key_proof_from_the_fixtures_passes_the_contract() {
    let (master, ghosts) = ghost_fixture();
    let mut world = World::with_master(master);
    let a = world.identity("alice");
    let b = world.identity("bob");
    // The same inbox before it asks for a Ghost Key, for the control below.
    let mut open = world.clone();
    world.change(
        &a,
        OwnerChange::SetQuarantine(w::QuarantineMode::RequireGhost { min_usd: Some(5) }),
    );
    let seal = |world: &mut World, ghost: &ed25519_dalek::SigningKey| {
        let ghost_vk = ghost.verifying_key().to_bytes();
        let ui_entropy = world.entropy();
        match call(
            &mut world.env,
            PROD,
            Op::SealV2 {
                from: b,
                to: a,
                to_state: ByteBuf::from(world.inboxes[&a].clone()),
                content: SealContent::Mail(ByteBuf::from(b"proven".to_vec())),
                ghost_vk: Some(Hash32(ghost_vk)),
                ui_entropy,
                reseals: 0,
            },
        ) {
            Ok(Reply::SealedV2(s)) => s,
            other => panic!("{other:?}"),
        }
    };
    let try_land = |world: &mut World, sealed: &freenet_mail_protocol::SealedV2, proof| {
        let mut message: w::Message = w::decode(&sealed.message).unwrap();
        message.admission = w::Admission::Quarantine { ghost: proof };
        let delta = InboxDelta {
            messages: [(ByteArray::new(sealed.id.0), message)].into(),
            ..InboxDelta::default()
        };
        world.publish(&a, &w::encode(&delta));
        w::delivered(&world.state(&a), &sealed.id.0)
    };
    let (usd5_sk, usd5_cert) = ghosts
        .iter()
        .find(|g| g.0 == 5)
        .map(|g| (&g.1, &g.2))
        .unwrap();
    let (usd1_sk, usd1_cert) = ghosts
        .iter()
        .find(|g| g.0 == 1)
        .map(|g| (&g.1, &g.2))
        .unwrap();

    // No proof is filtered for the missing proof, and for nothing else: the
    // message carries its own id (the contract's id of a quarantine message
    // with no proof), so only the proof differs from one an inbox that asks
    // for none accepts.
    let sealed = seal(&mut world, usd5_sk);
    let bare = {
        let m: w::Message = w::decode(&sealed.message).unwrap();
        let ct_hash = *blake3::hash(&m.ciphertext).as_bytes();
        let id = w::message_id(&a.0, &ct_hash, m.sent_time, w::KIND_QUARANTINE, &[]);
        let message = w::Message {
            admission: w::Admission::Quarantine { ghost: None },
            ..m
        };
        InboxDelta {
            messages: [(ByteArray::new(id), message)].into(),
            ..InboxDelta::default()
        }
    };
    let bare_id = *bare.messages.keys().next().unwrap();
    open.publish(&a, &w::encode(&bare));
    assert!(
        w::delivered(&open.state(&a), &bare_id),
        "control: an inbox that asks for no proof takes this message"
    );
    world.publish(&a, &w::encode(&bare));
    assert!(
        !w::delivered(&world.state(&a), &bare_id),
        "a RequireGhost inbox refuses it for the missing proof"
    );
    let wrong = ghost_proof(usd5_sk, usd5_cert, b"not the payload".to_vec());
    assert!(!try_land(&mut world, &sealed, Some(wrong)));
    // A $1 key is below this inbox's tier.
    let low = seal(&mut world, usd1_sk);
    let proof = ghost_proof(
        usd1_sk,
        usd1_cert,
        low.ghost_payload.clone().unwrap().into_vec(),
    );
    assert!(!try_land(&mut world, &low, Some(proof)));
    // The payload the delegate returned, signed by the $5 key, lands.
    let payload = sealed.ghost_payload.clone().expect("a payload to sign");
    let proof = ghost_proof(usd5_sk, usd5_cert, payload.into_vec());
    assert!(try_land(&mut world, &sealed, Some(proof)));
    // A page's state is trusted with a proof only as far as the node holds
    // the same message.
    sync(&mut world);
    world.change(&a, OwnerChange::Drain);
    let got = world.inbound(&a);
    assert_eq!(texts(&got), ["proven"]);
    assert_eq!(
        got[0].ghost_vk.unwrap().into_array(),
        usd5_sk.verifying_key().to_bytes()
    );
    assert_eq!(got[0].admission, w::KIND_QUARANTINE);
}

type Ghost = (u64, ed25519_dalek::SigningKey, Vec<u8>);

/// The contract's fixture: a test master and Ghost Key certificates under it
/// (`contracts/inbox-v2/tests/fixtures/README.md`).
fn ghost_fixture() -> ([u8; 32], Vec<Ghost>) {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let text = include_str!("../../../../contracts/inbox-v2/tests/fixtures/ghost-keys.txt");
    let mut master = [0; 32];
    let mut ghosts = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "master_vk" => master.copy_from_slice(&hex(f[1])),
            "cert" => ghosts.push((
                f[1].parse().unwrap(),
                ed25519_dalek::SigningKey::from_bytes(&hex(f[2]).try_into().unwrap()),
                hex(f[3]),
            )),
            other => panic!("fixture line {other}"),
        }
    }
    (master, ghosts)
}

/// What the ghostkey vault returns for `payload`, scoped to the mail app.
fn ghost_proof(sk: &ed25519_dalek::SigningKey, cert: &[u8], payload: Vec<u8>) -> w::GhostProof {
    use ed25519_dalek::Signer as _;
    let scoped = ghostkey_common::to_cbor(&ghostkey_common::ScopedPayload {
        requestor: ghostkey_common::SignatureRequestor::WebApp(ContractInstanceId::new(
            WEBAPP_REQUESTOR,
        )),
        payload,
    })
    .unwrap();
    w::GhostProof {
        cert: ByteBuf::from(cert.to_vec()),
        ghost_sig: ByteArray::new(sk.sign(&scoped).to_bytes()),
        scoped_payload: ByteBuf::from(scoped),
    }
}

/// Key-only restore: on a new node with only the recovery key, the inbox is
/// taken over, its mail drains and it sends. Passes issued before the
/// restore cannot be renewed (the ledger is gone), so they lapse at expiry:
/// the contact falls back to quarantine and gets a new pass once answered.
#[test]
fn a_restored_identity_drains_and_sends_and_old_passes_lapse() {
    let mut world = World::new();
    let ui_entropy = world.entropy();
    let Ok(Reply::CreatedIdentity {
        identity,
        recovery_key,
    }) = call(
        &mut world.env,
        PROD,
        Op::CreateIdentity {
            alias: "alice".into(),
            description: String::new(),
            ui_entropy,
        },
    )
    else {
        panic!("create");
    };
    let a = identity.addr;
    let Ok(Reply::InboxV2State(state)) = call(
        &mut world.env,
        PROD,
        Op::CreateInboxV2 {
            addr: a,
            ghost_master: Hash32(world.master),
            existing: None,
        },
    ) else {
        panic!("inbox");
    };
    world.inboxes.insert(a, state.into_vec());
    // Bob on his own node, which the restore leaves alone.
    let b = world.identity_in("bob", BOB_NODE);
    let old = world.issue(&a, Some(b), None);
    hold(&mut world, &b, old.clone());
    world.send(&b, &a, "before");
    settle(&mut world);

    // A new node: the recovery key and nothing else.
    world.env = MemEnv {
        now: world.env.now,
        contracts: world.env.contracts.clone(),
        secrets: node_of(&world.env, BOB_NODE),
        ..MemEnv::default()
    };
    call(
        &mut world.env,
        PROD,
        Op::ImportIdentity {
            source: ImportSource::RecoveryKey(recovery_key),
            kind: ImportKind::UserRestore,
            alias: "alice".into(),
            description: String::new(),
        },
    )
    .unwrap();
    let Ok(Reply::InboxV2State(taken)) = call(
        &mut world.env,
        PROD,
        Op::CreateInboxV2 {
            addr: a,
            ghost_master: Hash32(world.master),
            existing: Some(ByteBuf::from(world.inboxes[&a].clone())),
        },
    ) else {
        panic!("take over");
    };
    let merged = apply(
        &Rules::V1,
        &world.params(&a),
        &world.inboxes[&a],
        vec![UpdateData::State(
            WrappedState::new(taken.into_vec()).into(),
        )],
    )
    .expect("the contract accepts the taken-over state");
    world.inboxes.insert(a, merged);

    // Bob's old pass still admits, and the restored node drains it.
    let (by_old, landed) = world.send(&b, &a, "to the restored node");
    assert!(landed);
    assert_eq!(by_old.admission, SendAdmission::Pass);
    settle(&mut world);
    assert_eq!(texts(&world.inbound(&a)), ["to the restored node"]);

    // Past the old pass's expiry: quarantine, said plainly.
    while world.env.now.unwrap() <= old.cert.expiry {
        world.advance(7 * DAY);
        settle(&mut world);
    }
    let (lapsed, landed) = world.send(&b, &a, "after expiry");
    assert!(landed);
    assert_eq!(lapsed.notice, Some(SendNotice::PassLapsed));
    assert_eq!(lapsed.admission, SendAdmission::Quarantine);
    settle(&mut world);
    // Alice answers: a new pass rides along, and Bob writes by pass again.
    let (_, landed) = world.send(&a, &b, "welcome back");
    assert!(landed);
    settle(&mut world);
    let (again, landed) = world.send(&b, &a, "by the new pass");
    assert!(landed);
    let w::Admission::Pass { cert, .. } = admission(&again) else {
        panic!("still quarantine");
    };
    assert_ne!(cert.pass_id, old.cert.pass_id);
}

/// The origin standing for Bob's node.
const BOB_NODE: u8 = 2;

/// What one origin's namespace holds: in these tests, one node's store.
fn node_of(env: &MemEnv, origin: u8) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut probe = MemEnv::default();
    let prefix = crate::store::Space::new(&mut probe, Origin([origin; 32])).full_key("");
    env.secrets
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// A run's work stays inside the budgets: at most the per-run message slice
/// and inbox count, one update per inbox, and no more than the per-minute
/// writes to one contract.
#[test]
fn a_run_drains_at_most_its_slice_and_writes_within_the_limit() {
    let (mut world, a, mail) = loaded();
    let (done, updates) = run(&mut world, Trigger::Tick(Tick::Rescan));
    let to_a = updates.iter().filter(|(x, _)| *x == a).count();
    assert_eq!(to_a, 1, "one update per inbox a run");
    assert!(done.imported as usize <= crate::jobs::MAX_MESSAGES_PER_RUN);
    settle(&mut world);
    assert_eq!(texts(&world.inbound(&a)).len(), mail.len() + 1);
}

/// No more than `MAX_WRITES_PER_MINUTE` updates to one contract a minute;
/// another contract and the next minute are not held back.
#[test]
fn updates_to_one_contract_stop_at_the_minute_limit() {
    use crate::jobs::{Budget, MAX_WRITES_PER_MINUTE};
    let now = 1_800_000_000;
    let mut b = Budget::new(now);
    for _ in 0..MAX_WRITES_PER_MINUTE {
        assert!(b.may_write(&[1; 32]));
        b.take_write([1; 32]);
    }
    assert!(!b.may_write(&[1; 32]));
    assert!(b.may_write(&[2; 32]));
    b.advance(now + 60);
    assert!(b.may_write(&[1; 32]));
}

/// Alice with `n` messages from Bob waiting in her inbox.
fn with_waiting(n: usize) -> (World, Addr) {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    for i in 0..n {
        let (_, landed) = world.send(&b, &a, &format!("waiting {i}"));
        assert!(landed);
    }
    (world, a)
}

/// A node-started run drains the message slice less the owner update's share
/// (`OWNER_SLOTS`), and not a message more: 11 of 12 slots go to messages, and
/// what is left waits for the next run, which takes it.
#[test]
fn a_run_drains_exactly_its_slice_less_the_owner_updates_share() {
    // 12 slots to a run, one of them the owner update's.
    let cap = 11;
    for (waiting, imported, left) in [
        (cap - 1, cap - 1, 0),
        (cap, cap, 0),
        (cap + 1, cap, 1),
        (cap + 3, cap, 3),
    ] {
        let (mut world, a) = with_waiting(waiting);
        let (done, _) = run(&mut world, Trigger::Tick(Tick::Rescan));
        assert_eq!(
            (done.imported as usize, done.remaining as usize),
            (imported, left),
            "{waiting} waiting"
        );
        assert_eq!(texts(&world.inbound(&a)).len(), imported);
        let (done, _) = run(&mut world, Trigger::Tick(Tick::Rescan));
        assert_eq!(done.imported as usize, left, "the next run takes the rest");
        assert_eq!(texts(&world.inbound(&a)).len(), waiting);
    }
}

/// What `inbox_jobs::run` does for `trigger` with a budget that has already
/// written to the contracts in `spent` as often as a minute allows (and, with
/// `advance_budget`, a minute later).
fn run_with_spent(
    world: &mut World,
    trigger: Trigger,
    spent: &[[u8; 32]],
    advance_budget: bool,
) -> (JobsRun, Vec<OutboundDelegateMsg>) {
    sync(world);
    let now = world.env.now.unwrap();
    let origin = Origin([PROD; 32]);
    let owns: Vec<_> = world
        .inboxes
        .keys()
        .filter_map(|a| {
            let s = crate::store::Space::new(&mut world.env, origin);
            inbox_jobs::own(&s, a, now).unwrap()
        })
        .collect();
    let mut budget = crate::jobs::Budget::new(now);
    for id in spent {
        for _ in 0..crate::jobs::MAX_WRITES_PER_MINUTE {
            budget.take_write(*id);
        }
    }
    // A minute on, the node's clock and the budget both: the budget starts over.
    let now = if advance_budget {
        world.advance(60);
        budget.advance(now + 60);
        now + 60
    } else {
        now
    };
    let mut left = crate::jobs::MAX_MESSAGES_PER_RUN;
    let mut done = JobsRun::default();
    let d = inbox_jobs::run(
        &mut world.env,
        trigger,
        &owns,
        &mut budget,
        now,
        &mut left,
        &mut done,
    );
    (done, d.out)
}

/// No more than `MAX_WRITES_PER_MINUTE` updates to one contract a minute, in
/// the jobs themselves: a drain of an inbox written to that often waits for
/// the next minute (and the message stays in the inbox), and so does a
/// renewal to a contact written to that often, which is looked at again in
/// 60 s. Another contract is not held back.
#[test]
fn the_jobs_stop_updating_a_contract_at_the_minute_limit() {
    let (mut world, a) = with_waiting(2);
    let id = id_of(&world, &a);
    let (done, out) = run_with_spent(&mut world, Trigger::Tick(Tick::Rescan), &[id], false);
    assert_eq!(
        (done.imported, out.len()),
        (0, 0),
        "a spent contract is not written to"
    );
    assert_eq!(
        world.state(&a).messages.len(),
        2,
        "the mail waits in the inbox"
    );
    let (done, out) = run_with_spent(&mut world, Trigger::Tick(Tick::Rescan), &[[7; 32]], false);
    assert_eq!(
        (done.imported, out.len()),
        (2, 1),
        "another contract's budget is not Alice's"
    );
    // The renewal: Alice reissues Bob's pass; Bob's contract is spent.
    let (mut world, a) = with_waiting(0);
    let c = world.identity_in("carol", 2);
    let pass = world.issue(&a, Some(c), None);
    hold(&mut world, &c, pass);
    world.send(&c, &a, "hi");
    settle(&mut world);
    world.change(&a, OwnerChange::BumpEpoch { emergency: true });
    let now = world.env.now.unwrap();
    let key = ByteArray::new(c.0);
    assert!(world.record(&a).due[&key] <= now, "the reissue is due");
    let spent = id_of(&world, &c);
    let (_, out) = run_with_spent(&mut world, PAGE, &[spent], false);
    assert!(
        out.is_empty(),
        "no renewal to a contract written to that often"
    );
    assert_eq!(
        world.record(&a).due[&key],
        now + 60,
        "looked at again in a minute"
    );
    let (_, out) = run_with_spent(&mut world, PAGE, &[spent], true);
    assert_eq!(out.len(), 1, "the next minute it goes");
}

/// Alice with `n` contacts, each holding her pass, after an emergency bump:
/// every reissue is due now, at the times in `due` (by contact order).
fn with_due_contacts(n: usize) -> (World, Addr, Vec<Addr>) {
    let mut world = World::new();
    let a = world.identity("alice");
    let mut contacts: Vec<Addr> = (0..n)
        .map(|i| {
            let c = world.identity_in(&format!("contact{i}"), 2);
            let pass = world.issue(&a, Some(c), None);
            hold(&mut world, &c, pass);
            // Writing once gives Alice the pass a renewal is sent through.
            world.send(&c, &a, "hi");
            c
        })
        .collect();
    contacts.sort_by_key(|c| c.0);
    settle(&mut world);
    world.change(&a, OwnerChange::BumpEpoch { emergency: true });
    (world, a, contacts)
}

/// A run sends at most `RENEW_PER_RUN` renewals however many are due, and the
/// next run sends the next ones: after k runs, 4k.
#[test]
fn a_run_sends_at_most_its_renewals_and_the_next_run_the_next() {
    const PER_RUN: usize = 4;
    let n = PER_RUN * 2 + 1;
    let (mut world, a, contacts) = with_due_contacts(n);
    let mut reached = BTreeSet::new();
    for k in 1..=3 {
        let (_, updates) = run(&mut world, PAGE);
        let sent: usize = contacts.iter().map(|c| messages_to(&updates, c)).sum();
        assert_eq!(sent, PER_RUN.min(n - reached.len()), "run {k}");
        reached.extend(
            contacts
                .iter()
                .filter(|c| messages_to(&updates, c) > 0)
                .copied(),
        );
        assert_eq!(reached.len(), n.min(PER_RUN * k));
    }
    let _ = a;
}

/// A run looks at no more than `RENEW_LOOKS_PER_RUN` contacts, found or not:
/// contacts whose inboxes this node does not hold cost a look each, and the
/// rest wait for the next run.
#[test]
fn a_run_looks_at_no_more_contacts_than_its_looks() {
    const LOOKS: usize = 16;
    let n = LOOKS + 4;
    let mut world = World::new();
    let a = world.identity("alice");
    // Contacts whose inboxes the node does not hold.
    let contacts: Vec<Addr> = (1..=n as u8).map(|i| Addr([i; 24])).collect();
    for c in &contacts {
        world.issue(&a, Some(*c), None);
    }
    world.change(&a, OwnerChange::BumpEpoch { emergency: true });
    let now = world.env.now.unwrap();
    let looked = |world: &mut World| {
        let rec = world.record(&a);
        contacts
            .iter()
            .filter(|c| rec.due[&ByteArray::new(c.0)] > now)
            .count()
    };
    assert_eq!(looked(&mut world), 0, "all due");
    run(&mut world, Trigger::Tick(Tick::Rescan));
    assert_eq!(looked(&mut world), LOOKS, "one look each, and no more");
    run(&mut world, Trigger::Tick(Tick::Rescan));
    assert_eq!(looked(&mut world), n, "the next run looks at the rest");
}

/// Due contacts are taken oldest first, so a contact that has waited longest
/// is not passed over by newer ones however the addresses sort.
#[test]
fn due_contacts_are_served_oldest_first() {
    const PER_RUN: usize = 4;
    let n = PER_RUN + 2;
    let (mut world, a, contacts) = with_due_contacts(n);
    let now = world.env.now.unwrap();
    // The largest address has waited longest, the smallest least.
    {
        let origin = Origin([PROD; 32]);
        let mut s = crate::store::Space::new(&mut world.env, origin);
        let (generation, mut rec) = v2::record(&s, &a).unwrap();
        for (i, c) in contacts.iter().enumerate() {
            rec.due
                .insert(ByteArray::new(c.0), now - 10 * (i as u64 + 1));
        }
        v2::save(
            &mut s,
            v2::item(freenet_mail_protocol::ItemKind::InboxV2, &a, &[]),
            &rec,
            generation,
        )
        .unwrap();
    }
    let (_, updates) = run(&mut world, PAGE);
    let served: BTreeSet<Addr> = contacts
        .iter()
        .filter(|c| messages_to(&updates, c) > 0)
        .copied()
        .collect();
    let oldest: BTreeSet<Addr> = contacts.iter().rev().take(PER_RUN).copied().collect();
    assert_eq!(served, oldest);
}

/// A host that counts writes, to compare what an import and a drain do.
struct Counting<'a> {
    inner: &'a mut MemEnv,
    writes: u64,
}

impl crate::env::Env for Counting<'_> {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.get(key)
    }
    fn set(&mut self, key: &[u8], value: &[u8]) -> bool {
        self.writes += 1;
        self.inner.set(key, value)
    }
    fn remove(&mut self, key: &[u8]) -> bool {
        self.writes += 1;
        self.inner.remove(key)
    }
    fn host_random(&mut self) -> [u8; 32] {
        self.inner.host_random()
    }
    fn now_secs(&self) -> Option<u64> {
        self.inner.now_secs()
    }
    fn contract_state(&self, id: &[u8; 32]) -> Option<Vec<u8>> {
        self.inner.contract_state(id)
    }
}

/// What a message costs a run, measured against the v1 import whose cost on
/// a real node is `MESSAGE_COST_MS` (120 ms, B4): the same run code, the same
/// host, natively. A v2 drain decrypts with ML-KEM and checks ML-DSA as the
/// import does, and writes more (the stored copy, the reply pass it keeps).
/// Printed as `COST` lines; run with `--release -- --nocapture` for numbers.
/// The test holds the write count, which is deterministic. Measured (2026-11-03):
/// an import writes 35.3 a message, a drained message 24, a renewal 22. A
/// drained message and a renewal are each charged what an import is, so the
/// test fails if either ever writes more than an import does: the estimate
/// the budgets use would no longer be an upper bound.
#[test]
fn a_drained_message_costs_about_what_an_import_does() {
    use std::time::Instant;
    const N: usize = 6;
    // v1: N arrivals imported by one page run.
    let mut env = MemEnv {
        now: Some(super::inbox_v2::START),
        ..MemEnv::default()
    };
    let me = super::create(&mut env, PROD, "alice");
    let messages: Vec<Vec<u8>> = (0..N)
        .map(|n| super::jobs::sealed(&me, &format!("m{n}")))
        .collect();
    super::jobs::deliver(&mut env, &me, &messages);
    let mut host = Counting {
        inner: &mut env,
        writes: 0,
    };
    let t = Instant::now();
    let (done, _) = watch::run(&mut host, PAGE);
    let v1 = t.elapsed();
    assert_eq!(done.imported as usize, N);
    let v1_writes = host.writes;
    let empty = {
        let t = Instant::now();
        watch::run(&mut host, PAGE);
        t.elapsed()
    };

    // v2: N arrivals drained by one page run, signed in one owner update.
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    for n in 0..N {
        world.send(&b, &a, &format!("m{n}"));
    }
    sync(&mut world);
    let mut host = Counting {
        inner: &mut world.env,
        writes: 0,
    };
    let t = Instant::now();
    let (done, out) = watch::run(&mut host, PAGE);
    let v2 = t.elapsed();
    assert_eq!(done.imported as usize, N);
    assert!(!out.is_empty());
    let v2_writes = host.writes;

    let per = |d: std::time::Duration| d.as_secs_f64() * 1000.0 / N as f64;
    println!(
        "COST v1 import per message {:.2} ms native, {} writes",
        per(v1),
        v1_writes as f64 / N as f64
    );
    println!(
        "COST v2 drain per message {:.2} ms native, {} writes",
        per(v2),
        v2_writes as f64 / N as f64
    );
    println!("COST an empty run {:.2} ms", empty.as_secs_f64() * 1000.0);
    // Bob's first message makes Alice keep his pass back; later ones change
    // nothing, so per message a drain writes less than an import does
    // (measured 24 against 35).
    assert!(
        v2_writes <= v1_writes,
        "a drain writes {v2_writes} for {N} messages, an import {v1_writes}"
    );

    // One renewal, alone in its run.
    out_updates(&mut world, out);
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass.clone());
    world.send(&b, &a, "for the way back");
    settle(&mut world);
    let e = world.ledger(&a, pass.cert.pass_id.as_slice());
    world.advance(e.renew_at - world.env.now.unwrap() + 1);
    sync(&mut world);
    let mut host = Counting {
        inner: &mut world.env,
        writes: 0,
    };
    let t = Instant::now();
    let (_, out) = watch::run(&mut host, Trigger::Tick(Tick::Renew));
    let renew = t.elapsed();
    // Bob's pass back to Alice may fall due in the same run.
    let sent = out.len() as u64;
    assert!(sent >= 1, "a renewal sent");
    let renew_writes = host.writes / sent;
    println!(
        "COST a renewal {:.2} ms native, {renew_writes} writes",
        renew.as_secs_f64() * 1000.0 / sent as f64
    );
    // No more than an import's worth (measured 22 against 35).
    assert!(
        renew_writes * N as u64 <= v1_writes,
        "a renewal writes {renew_writes}, an import {} a message",
        v1_writes / N as u64
    );
}

/// Apply what a run sent, as `run` does.
fn out_updates(world: &mut World, out: Vec<OutboundDelegateMsg>) -> Vec<(Addr, InboxDelta)> {
    let mut updates = Vec::new();
    for m in out {
        if let OutboundDelegateMsg::UpdateContractRequest(r) = m {
            let id: [u8; 32] = r.contract_id.as_bytes().try_into().unwrap();
            let addr = *world
                .inboxes
                .keys()
                .find(|a| id_of(world, a) == id)
                .unwrap();
            let UpdateData::Delta(d) = r.update else {
                panic!("a job sends deltas");
            };
            world.publish(&addr, d.as_ref());
            updates.push((addr, w::decode(d.as_ref()).unwrap()));
        }
    }
    sync(world);
    updates
}

/// The issuer and pass keys must sign exactly as the contract verifies:
/// the delegate's own lockfile, which `build-wasm.sh` builds with
/// `--locked`, holds the contract's ed25519-dalek and no other. (The manifest
/// cannot say `=2.2.0`: the UI's workspace links this crate beside the
/// frozen container's `=2.1.1`, and two of one crate's semver-compatible
/// versions cannot be in one graph.)
#[test]
fn the_shipped_build_links_the_contracts_ed25519_dalek() {
    let lock = include_str!("../../Cargo.lock");
    let contract = include_str!("../../../../contracts/inbox-v2/Cargo.toml");
    assert!(contract.contains(r#"ed25519-dalek = { version = "=2.2.0""#));
    let versions: Vec<&str> = lock
        .split("[[package]]")
        .filter(|p| p.contains("name = \"ed25519-dalek\"\n"))
        .filter_map(|p| p.lines().find_map(|l| l.strip_prefix("version = ")))
        .collect();
    assert_eq!(versions, ["\"2.2.0\""]);
}

// ── Review round 2: drain, renewal and caps ─────────────────────────────────

/// Renewals Alice sends to `h` while contact `p` (sorting first) has revoked
/// her pass and turned on RequireGhost (`poison`), or not.
fn renewals_to_healthy(poison: bool) -> (usize, World, Addr, Addr) {
    let mut world = World::new();
    let a = world.identity("alice");
    let x = world.identity("xavier");
    let y = world.identity("yolanda");
    let (p, h) = if x.0 < y.0 { (x, y) } else { (y, x) };
    for c in [p, h] {
        let pass = world.issue(&a, Some(c), None);
        hold(&mut world, &c, pass);
        let (_, landed) = world.send(&c, &a, "hi");
        assert!(landed);
    }
    settle(&mut world);
    if poison {
        let mine = world.record(&p).issued[&ByteArray::new(a.0)];
        world.change(
            &p,
            OwnerChange::Revoke {
                pass_id: freenet_mail_protocol::PassId(mine.into_array()),
            },
        );
        world.change(
            &p,
            OwnerChange::SetQuarantine(w::QuarantineMode::RequireGhost { min_usd: None }),
        );
    }
    let rec = world.record(&a);
    let latest = rec
        .issued
        .values()
        .map(|id| world.clone().ledger(&a, id.as_slice()).renew_at)
        .max()
        .unwrap();
    world.advance(latest - world.env.now.unwrap() + 1);
    let mut to_h = 0;
    for _ in 0..8 {
        let (_, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
        to_h += messages_to(&updates, &h);
        world.advance(7 * 3600);
    }
    (to_h, world, a, p)
}

/// One contact whose renewal cannot be sent (it revoked our pass and asks
/// for a Ghost Key) never stops the renewals of the contacts after it.
#[test]
fn a_contact_whose_renewal_fails_never_stops_the_others() {
    let (control, ..) = renewals_to_healthy(false);
    assert!(control >= 1, "control: the healthy contact is renewed");
    let (poisoned, mut world, a, p) = renewals_to_healthy(true);
    assert_eq!(
        poisoned, control,
        "the healthy contact is renewed all the same"
    );
    // The failing contact is looked at on the first run, and again on the
    // first run a full day later (the 5th, 28 hours on), each time asking
    // again in exactly a day: not every run, and not on the shorter backoff
    // of a contact that cannot be found.
    let due = world.record(&a).due[&ByteArray::new(p.0)];
    let started = world.env.now.unwrap() - 8 * 7 * 3600;
    assert_eq!(due, started + 4 * 7 * 3600 + DAY);
}

/// A message stored once counts as stored whatever path stored it: a page's
/// drain the node could not confirm, whose update was lost, never holds the
/// inbox for good. The stored copy is the same whichever drain stores it.
#[test]
fn a_message_stored_by_a_lost_drain_is_drained_again() {
    let (master, ghosts) = ghost_fixture();
    let mut world = World::with_master(master);
    let a = world.identity("alice");
    let b = world.identity("bob");
    world.change(
        &a,
        OwnerChange::SetQuarantine(w::QuarantineMode::RequireGhost { min_usd: Some(5) }),
    );
    let (sk, cert) = ghosts
        .iter()
        .find(|g| g.0 == 5)
        .map(|g| (&g.1, &g.2))
        .unwrap();
    let ui_entropy = world.entropy();
    let Ok(Reply::SealedV2(sealed)) = call(
        &mut world.env,
        PROD,
        Op::SealV2 {
            from: b,
            to: a,
            to_state: ByteBuf::from(world.inboxes[&a].clone()),
            content: SealContent::Mail(ByteBuf::from(b"proven".to_vec())),
            ghost_vk: Some(Hash32(sk.verifying_key().to_bytes())),
            ui_entropy,
            reseals: 0,
        },
    ) else {
        panic!()
    };
    let mut message: w::Message = w::decode(&sealed.message).unwrap();
    message.admission = w::Admission::Quarantine {
        ghost: Some(ghost_proof(
            sk,
            cert,
            sealed.ghost_payload.clone().unwrap().into_vec(),
        )),
    };
    let delta = InboxDelta {
        messages: [(ByteArray::new(sealed.id.0), message)].into(),
        ..InboxDelta::default()
    };
    world.publish(&a, &w::encode(&delta));
    // The page drains before this node holds the inbox; its update is lost.
    assert!(world.env.contracts.is_empty());
    let _lost = world.update(&a, OwnerChange::Drain).expect("page drain");
    // The node's drain stores it and tombstones it.
    let (_, updates) = run(&mut world, PAGE);
    let (_, d) = updates.iter().find(|(to, _)| *to == a).expect("an update");
    let owner = d.owner.as_ref().expect("tombstones");
    assert!(owner.tombstones.contains_key(&ByteArray::new(sealed.id.0)));
    assert!(world.state(&a).messages.is_empty());
    let got = world.inbound(&a);
    assert_eq!(texts(&got), ["proven"]);
    assert_eq!(
        got[0].ghost_vk.unwrap().into_array(),
        sk.verifying_key().to_bytes(),
        "the proof the contract checked"
    );
    world.change(&a, OwnerChange::AdvanceTime);
}

/// Mail is a contact's by its sender, whatever the admission, and a contact's
/// mail is never counted in or evicted by the stranger budget.
#[test]
fn a_contacts_quarantine_mail_is_never_evicted_as_a_strangers() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let d = world.identity("dave");
    // Alice wrote to Bob (he is in her `issued`), but Bob holds no pass of
    // hers that admits: he writes by quarantine.
    world.issue(&a, Some(b), None);
    let (from_bob, landed) = world.send(&b, &a, "from a contact");
    assert!(landed);
    assert_eq!(from_bob.admission, SendAdmission::Quarantine);
    world.change(&a, OwnerChange::Drain);
    assert!(inbound_stored(&world, &a, &from_bob.id.0));
    for n in 0..STRANGERS_KEPT + 16 {
        let (_, landed) = world.send(&d, &a, &format!("s{n:05}"));
        assert!(landed);
        if world.state(&a).messages.len() >= w::QUARANTINE_SLOTS {
            world.change(&a, OwnerChange::Drain);
        }
    }
    world.change(&a, OwnerChange::Drain);
    assert!(
        inbound_stored(&world, &a, &from_bob.id.0),
        "the contact's message"
    );
}

/// Invites have their own cap, so they never fill the ledger: a new
/// correspondent still gets a pass when every invite slot is taken.
#[test]
fn invites_never_fill_the_pass_ledger() {
    let mut world = World::new();
    let a = world.identity("alice");
    let mut refused = 0;
    for _ in 0..crate::store::MAX_MESSAGES {
        let ui_entropy = world.entropy();
        match world.call_as(
            &a,
            Op::IssuePass {
                addr: a,
                contact: None,
                invite: Some(1),
                ui_entropy,
            },
        ) {
            Ok(_) => {}
            Err(freenet_mail_protocol::FailureCode::CapReached) => refused += 1,
            other => panic!("{other:?}"),
        }
    }
    assert!(refused > 0, "the invite cap is surfaced");
    let e = world.identity("erin");
    world
        .seal(&a, &e, "hello erin")
        .expect("a new correspondent");
}

/// Whether `id` counts against Alice's stranger budget.
fn in_stranger_budget(world: &mut World, a: &Addr, id: &[u8; 32]) -> bool {
    world
        .record(a)
        .strangers
        .values()
        .any(|(s, _)| s.into_array() == *id)
}

/// A contact's mail through quarantine is not stranger mail: after its pass
/// lapsed, after a revoke and re-add, and after an emergency bump. A
/// stranger's mail leaves the budget once the user writes back.
#[test]
fn contact_mail_is_never_in_the_stranger_budget() {
    let mut world = World::new();
    let a = world.identity("alice");
    let [b, c, d, e] = ["bob", "carol", "dave", "erin"].map(|n| world.identity(n));
    for x in [b, c, d] {
        let pass = world.issue(&a, Some(x), None);
        hold(&mut world, &x, pass);
    }
    // Carol's pass lapses: Alice's clock stays, the sender's runs past it.
    let mut at_carol = world.clone();
    at_carol.advance(400 * DAY);
    let (lapsed, landed) = at_carol.send(&c, &a, "lapsed");
    assert!(landed);
    assert_eq!(lapsed.admission, SendAdmission::Quarantine);
    at_carol.change(&a, OwnerChange::Drain);
    assert!(inbound_stored(&at_carol, &a, &lapsed.id.0));
    assert!(
        !in_stranger_budget(&mut at_carol, &a, &lapsed.id.0),
        "lapsed"
    );
    // Dave's pass is revoked and a new one issued he does not hold yet.
    let old = world.record(&a).issued[&ByteArray::new(d.0)];
    world.change(
        &a,
        OwnerChange::Revoke {
            pass_id: freenet_mail_protocol::PassId(old.into_array()),
        },
    );
    world.issue(&a, Some(d), None);
    let (readded, _) = world.send(&d, &a, "re-added");
    assert_eq!(readded.admission, SendAdmission::Quarantine);
    world.change(&a, OwnerChange::Drain);
    assert!(!in_stranger_budget(&mut world, &a, &readded.id.0), "re-add");
    // An emergency bump: Bob's held pass is of the old epoch.
    world.change(&a, OwnerChange::BumpEpoch { emergency: true });
    let (bumped, _) = world.send(&b, &a, "after the bump");
    assert_eq!(bumped.admission, SendAdmission::Quarantine);
    world.change(&a, OwnerChange::Drain);
    assert!(!in_stranger_budget(&mut world, &a, &bumped.id.0), "bump");
    // Erin is a stranger until Alice writes back.
    let (hello, _) = world.send(&e, &a, "hello");
    world.change(&a, OwnerChange::Drain);
    assert!(in_stranger_budget(&mut world, &a, &hello.id.0));
    world.seal(&a, &e, "hello erin").unwrap();
    assert!(!in_stranger_budget(&mut world, &a, &hello.id.0), "replied");
}

/// A page's older state never signs an owner version without the
/// tombstones a job already published, and never brings back a message the
/// user deleted after the job drained it.
#[test]
fn a_stale_page_state_keeps_what_a_job_tombstoned() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let (sealed, _) = world.send(&b, &a, "drained by the node");
    let stale = world.inboxes[&a].clone();
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Rescan));
    assert!(messages_to(&updates, &a) == 0 && !updates.is_empty());
    let id = ByteArray::new(sealed.id.0);
    assert!(world.state(&a).owner.tombstones.contains_key(&id));
    // The user deletes it; the page still holds the state from before the
    // job's update.
    assert!(inbound_stored(&world, &a, &sealed.id.0));
    let item = freenet_mail_protocol::ItemRef {
        kind: freenet_mail_protocol::ItemKind::Inbound,
        owner: Some(a),
        id: sealed.id.0.to_vec(),
    };
    let Ok(Reply::Item(Some(stored))) = world.call_as(&a, Op::GetItem { item: item.clone() })
    else {
        panic!("the stored copy");
    };
    let expected_gen = stored.generation;
    world
        .call_as(&a, Op::DeleteItem { item, expected_gen })
        .unwrap();
    world.inboxes.insert(a, stale.clone());
    let u = world
        .update(
            &a,
            OwnerChange::SetQuarantine(w::QuarantineMode::RequireGhost { min_usd: None }),
        )
        .unwrap();
    assert_eq!(u.change, ChangeOutcome::Signed);
    let delta: InboxDelta = w::decode(&u.update.unwrap()).unwrap();
    assert!(delta.owner.unwrap().tombstones.contains_key(&id));
    assert!(
        !inbound_stored(&world, &a, &sealed.id.0),
        "not brought back"
    );
}

/// Full storage blocks only what would drop the mail it could not store:
/// the message stays untombstoned, a revoke of another pass is signed, and a
/// revoke of the pass that carried it waits, and says why.
#[test]
fn full_storage_blocks_only_the_changes_that_drop_unstored_mail() {
    let mut world = World::new();
    let a = world.identity("alice");
    let [b, c] = ["bob", "carol"].map(|n| world.identity(n));
    let mut passes = Vec::new();
    for x in [b, c] {
        let pass = world.issue(&a, Some(x), None);
        hold(&mut world, &x, pass.clone());
        passes.push(pass.cert.pass_id);
    }
    let (from_bob, _) = world.send(&b, &a, "unstored");
    world.env.fail_keys_containing = Some("it/in/".into());
    let revoke = |p: w::B16| OwnerChange::Revoke {
        pass_id: freenet_mail_protocol::PassId(p.into_array()),
    };
    let u = world.update(&a, revoke(passes[1])).unwrap();
    assert_eq!((u.change, u.full), (ChangeOutcome::Signed, 1));
    let delta: InboxDelta = w::decode(u.update.as_ref().unwrap()).unwrap();
    assert!(delta.revoked.contains_key(&passes[1]));
    let unstored = ByteArray::new(from_bob.id.0);
    assert!(
        delta
            .owner
            .is_none_or(|o| !o.tombstones.contains_key(&unstored))
    );
    world.publish(&a, &u.update.unwrap());
    let u = world.update(&a, revoke(passes[0])).unwrap();
    assert_eq!(u.change, ChangeOutcome::WaitsForStorage);
    assert!(u.update.is_none());
    assert!(w::delivered(&world.state(&a), &from_bob.id.0));
    world.env.fail_keys_containing = None;
    world.change(&a, revoke(passes[0]));
    assert!(inbound_stored(&world, &a, &from_bob.id.0));
    assert!(world.state(&a).revoked.contains_key(&passes[0]));
}

/// The ledger is pruned as time moves: a revoked pass goes once its
/// revocation is pruned (here by an emergency bump), and an invite past its
/// expiry and the window frees its slot.
#[test]
fn the_ledger_is_pruned_as_time_moves() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass = world.issue(&a, Some(b), None);
    let invite = world.issue(&a, None, Some(1));
    world.change(
        &a,
        OwnerChange::Revoke {
            pass_id: freenet_mail_protocol::PassId(pass.cert.pass_id.into_array()),
        },
    );
    world.change(&a, OwnerChange::BumpEpoch { emergency: true });
    world.advance(20 * DAY);
    settle(&mut world);
    let gone = |world: &mut World, id: &w::B16| {
        world.call_as(
            &a,
            Op::GetItem {
                item: freenet_mail_protocol::ItemRef {
                    kind: freenet_mail_protocol::ItemKind::PassLedger,
                    owner: Some(a),
                    id: id.to_vec(),
                },
            },
        ) == Ok(Reply::Item(None))
    };
    assert!(
        gone(&mut world, &pass.cert.pass_id),
        "revoked, revocation pruned"
    );
    assert!(
        gone(&mut world, &invite.cert.pass_id),
        "invite past its window"
    );
    assert!(world.record(&a).invites.is_empty());
}

/// The record that moves the time is saved before the ledger entries it gives
/// up go: a save that fails keeps the old time, which still needs them.
#[test]
fn a_time_that_is_not_saved_prunes_nothing() {
    let mut world = World::new();
    let a = world.identity("alice");
    let id = world.issue(&a, None, Some(1)).cert.pass_id;
    world.advance(18 * DAY);
    // A week a step: the third is past the invite's window.
    world.change(&a, OwnerChange::AdvanceTime);
    world.change(&a, OwnerChange::AdvanceTime);
    assert!(has_entry(&mut world, &a, &id));
    world.env.fail_keys_containing = Some("/it/v2/".into());
    assert!(world.update(&a, OwnerChange::AdvanceTime).is_err());
    world.env.fail_keys_containing = None;
    assert!(has_entry(&mut world, &a, &id));
    world.change(&a, OwnerChange::AdvanceTime);
    assert!(!has_entry(&mut world, &a, &id));
    assert!(world.record(&a).invites.is_empty());
}

/// A full invite list gives up only invites dead by the inbox's time, which
/// can trail the clock. One dead by the clock alone would come back with an
/// inbox signed again after the network lost it: a revoked one without its
/// revocation, a used one without its count.
#[test]
fn a_full_invite_list_keeps_what_the_inbox_still_needs() {
    use freenet_mail_protocol::FailureCode::CapReached;
    let mut world = World::new();
    let a = world.identity("alice");
    let used = world.issue(&a, None, Some(1)).cert.pass_id;
    let revoked = world.issue(&a, None, Some(1)).cert.pass_id;
    world.change(
        &a,
        OwnerChange::Revoke {
            pass_id: freenet_mail_protocol::PassId(revoked.into_array()),
        },
    );
    edit_record(&mut world, &a, |rec| {
        rec.invites.insert(used, 1);
        let mut made = 1u128..;
        while rec.invites.len() < v2::MAX_INVITES {
            let id = made.next().unwrap().to_be_bytes();
            rec.invites.insert(ByteArray::new(id), 0);
        }
    });
    world.advance(18 * DAY);
    assert_eq!(new_pass(&mut world, &a, None, Some(1)), Err(CapReached));
    let mut republish = || {
        let op = Op::RepublishInboxV2 { addr: a };
        let Ok(Reply::InboxV2State(state)) = world.call_as(&a, op) else {
            panic!("republish");
        };
        w::decode::<w::InboxState>(&state).unwrap()
    };
    let state = republish();
    assert!(state.revoked.contains_key(&revoked), "let back in");
    assert_eq!(state.usage.get(&used).map(|u| u.used), Some(1));
    // Two more weeks of its time, and both are dead there too.
    republish();
    republish();
    assert!(new_pass(&mut world, &a, None, Some(1)).is_ok());
    assert!(!has_entry(&mut world, &a, &revoked));
}

/// The clock moves with no message slice left and on the rescan, as far as
/// keeps every undrained message, and the rotation moves past an inbox only
/// once it is served.
#[test]
fn the_clock_runs_on_rescan_whatever_the_slice() {
    let mut world = World::new();
    let a = world.identity("alice");
    let d = world.identity("dave");
    for n in 0..w::QUARANTINE_SLOTS {
        world.send(&d, &a, &format!("flood {n}"));
    }
    world.advance(DAY);
    let before = world.state(&a).time.owner_time;
    let (_, updates) = run(&mut world, Trigger::Tick(Tick::Rescan));
    assert!(updates.iter().any(|(to, _)| *to == a));
    let after = world.state(&a).time.owner_time;
    assert!(after > before, "the clock moved with mail still pending");
    for m in world.state(&a).messages.values() {
        assert!(m.sent_time + w::WINDOW_BACK >= after, "nothing dropped");
    }
}

/// A contact whose inbox is not held here is looked at again later and
/// later, doubling to a day, rather than every hour.
#[test]
fn a_vanished_contact_backs_off() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass.clone());
    world.send(&b, &a, "hello");
    settle(&mut world);
    let e = world.ledger(&a, pass.cert.pass_id.as_slice());
    world.advance(e.renew_at - world.env.now.unwrap() + 1);
    let mut waits = Vec::new();
    for _ in 0..8 {
        world.inboxes.remove(&b);
        world.env.contracts.clear();
        sync(&mut world);
        let now = world.env.now.unwrap();
        let _ = watch::run(&mut world.env, Trigger::Tick(Tick::Renew));
        let due = world.record(&a).due[&ByteArray::new(b.0)];
        waits.push(due - now);
        world.advance(due - now);
    }
    assert_eq!(
        waits,
        [1, 2, 4, 8, 16, 24, 24, 24].map(|h| h * 3600),
        "doubling to a day"
    );
}

/// A contact whose ledger entry cannot be found while the record still
/// names its pass is asked about on the same doubling backoff, counted in the
/// record across runs, not at the first wait for good.
#[test]
fn a_missing_ledger_entry_backs_off_across_runs() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass.clone());
    world.send(&b, &a, "hello");
    settle(&mut world);
    let id = pass.cert.pass_id;
    let e = world.ledger(&a, id.as_slice());
    {
        let item = freenet_mail_protocol::ItemRef {
            kind: freenet_mail_protocol::ItemKind::PassLedger,
            owner: Some(a),
            id: id.to_vec(),
        };
        let mut s = crate::store::Space::new(&mut world.env, Origin([PROD; 32]));
        let (generation, _) = s.read(&crate::store::item_rel(&item)).unwrap().unwrap();
        crate::handlers::delete_item(&mut s, item, generation).unwrap();
    }
    world.advance(e.renew_at - world.env.now.unwrap() + 1);
    let mut waits = Vec::new();
    for _ in 0..8 {
        sync(&mut world);
        let now = world.env.now.unwrap();
        let _ = watch::run(&mut world.env, Trigger::Tick(Tick::Renew));
        let due = world.record(&a).due[&ByteArray::new(b.0)];
        waits.push(due - now);
        world.advance(due - now);
    }
    assert_eq!(
        waits,
        [1, 2, 4, 8, 16, 24, 24, 24].map(|h| h * 3600),
        "doubling to a day"
    );
}

/// A look that finds the contact's inbox starts the backoff over: after it,
/// the contact that vanishes again is asked about in an hour, not at the
/// delay it had reached.
#[test]
fn a_contact_that_comes_back_starts_the_backoff_over() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass = world.issue(&a, Some(b), None);
    hold(&mut world, &b, pass.clone());
    world.send(&b, &a, "hello");
    settle(&mut world);
    let id = pass.cert.pass_id;
    let e = world.ledger(&a, id.as_slice());
    world.advance(e.renew_at - world.env.now.unwrap() + 1);
    let held = world.inboxes[&b].clone();
    let key = ByteArray::new(b.0);
    for expected in 1..=3 {
        world.inboxes.remove(&b);
        world.env.contracts.clear();
        sync(&mut world);
        let _ = watch::run(&mut world.env, Trigger::Tick(Tick::Renew));
        assert_eq!(world.ledger(&a, id.as_slice()).misses, expected);
        let due = world.record(&a).due[&key];
        world.advance(due - world.env.now.unwrap());
    }
    // Back: found, and the count starts over.
    world.inboxes.insert(b, held);
    sync(&mut world);
    let _ = watch::run(&mut world.env, Trigger::Tick(Tick::Renew));
    assert_eq!(world.ledger(&a, id.as_slice()).misses, 0);
    // Gone again: the first wait, not the fourth.
    world.advance(7 * 3600);
    world.inboxes.remove(&b);
    world.env.contracts.clear();
    sync(&mut world);
    let now = world.env.now.unwrap();
    let _ = watch::run(&mut world.env, Trigger::Tick(Tick::Renew));
    assert_eq!(world.ledger(&a, id.as_slice()).misses, 1);
    assert_eq!(world.record(&a).due[&key] - now, 3600);
}

/// Renewal throughput comes from the duty budget: after an emergency bump,
/// every contact is reissued within a day of node runs.
#[test]
fn renewals_after_a_bump_keep_pace_with_the_budget() {
    let mut world = World::new();
    let a = world.identity("alice");
    let n = env_or("RENEW_CONTACTS", 24) as usize;
    let mut contacts = Vec::new();
    for i in 0..n {
        // Sixteen identities a store: the contacts live on other nodes.
        let c = world.identity_in(&format!("c{i}"), 2 + (i / 15) as u8);
        let pass = world.issue(&a, Some(c), None);
        hold(&mut world, &c, pass);
        world.send(&c, &a, "hi");
        contacts.push(c);
    }
    settle(&mut world);
    world.change(&a, OwnerChange::BumpEpoch { emergency: true });
    let mut reached = BTreeSet::new();
    // A day of rescans, the node's runs only.
    for _ in 0..96 {
        world.advance(900);
        let (_, updates) = run(&mut world, Trigger::Tick(Tick::Rescan));
        for c in &contacts {
            if messages_to(&updates, c) > 0 {
                reached.insert(*c);
            }
        }
    }
    assert_eq!(reached.len(), n, "every contact within a day");
}

/// `reseal_at` keeps a margin, is never at once for a recipient whose clock
/// trails, and a message is resealed a bounded number of times.
#[test]
fn reseal_has_a_margin_and_a_limit() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    // Alice's clock trails by five days.
    world.advance(5 * DAY);
    let sealed = world.seal(&b, &a, "to a stale clock").unwrap();
    let now = world.env.now.unwrap();
    assert!(sealed.reseal_at >= now + v2::RESEAL_MARGIN);
    let ui_entropy = world.entropy();
    let refused = world.call_as(
        &b,
        Op::SealV2 {
            from: b,
            to: a,
            to_state: ByteBuf::from(world.inboxes[&a].clone()),
            content: SealContent::Mail(ByteBuf::from(b"again".to_vec())),
            ghost_vk: None,
            ui_entropy,
            reseals: freenet_mail_protocol::MAX_RESEALS + 1,
        },
    );
    assert_eq!(refused, Err(freenet_mail_protocol::FailureCode::Refused));
}

/// A contact whose renewal fails on a host error, not a refusal, is caught
/// the same way: the others are renewed and it gets its own retry time.
#[test]
fn a_contact_whose_renewal_errors_never_stops_the_others() {
    let (control, ..) = renewals_to_healthy(false);
    let mut world = World::new();
    let a = world.identity("alice");
    let x = world.identity("xavier");
    let y = world.identity("yolanda");
    let (p, h) = if x.0 < y.0 { (x, y) } else { (y, x) };
    for c in [p, h] {
        let pass = world.issue(&a, Some(c), None);
        hold(&mut world, &c, pass);
        world.send(&c, &a, "hi");
    }
    settle(&mut world);
    let rec = world.record(&a);
    let latest = rec
        .issued
        .values()
        .map(|id| world.clone().ledger(&a, id.as_slice()).renew_at)
        .max()
        .unwrap();
    world.advance(latest - world.env.now.unwrap() + 1);
    // Every write of Alice's pass for P fails.
    let to_p = rec.issued[&ByteArray::new(p.0)];
    world.env.fail_keys_containing = Some(crate::store::hex(to_p.as_slice()));
    let mut to_h = 0;
    let mut unknown = 0;
    for _ in 0..8 {
        let (done, updates) = run(&mut world, Trigger::Tick(Tick::Renew));
        to_h += messages_to(&updates, &h);
        unknown += done.unknown;
        world.advance(7 * 3600);
    }
    assert_eq!(to_h, control, "the healthy contact is renewed all the same");
    assert!(unknown > 0, "the failure is counted");
}

/// A copy under a message's id counts as that message stored only if it
/// reads back and decodes as that message (an earlier drain's copy:
/// `a_drain_that_proves_the_ghost_key_upgrades_the_copy_and_tombstones`).
/// Bytes that are not a message are not known to be it: the message stays in
/// the inbox, untombstoned and counted, and the rest drain.
#[test]
fn a_copy_under_the_id_with_other_content_is_not_taken_for_the_message() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let (sealed, _) = world.send(&b, &a, "the message");
    world.send(&b, &a, "another");
    let item = freenet_mail_protocol::ItemRef {
        kind: freenet_mail_protocol::ItemKind::Inbound,
        owner: Some(a),
        id: sealed.id.0.to_vec(),
    };
    let mut s = crate::store::Space::new(&mut world.env, Origin([PROD; 32]));
    crate::handlers::put_item(&mut s, item, b"an earlier copy".to_vec(), None).unwrap();
    let u = world
        .update(&a, OwnerChange::Drain)
        .expect("the drain goes on");
    assert_eq!((u.drained, u.full), (1, 1));
    let delta: InboxDelta = w::decode(&u.update.clone().unwrap()).unwrap();
    let tombstoned = delta.owner.iter().flat_map(|o| o.tombstones.keys());
    assert!(tombstoned.filter(|id| ***id == sealed.id.0).count() == 0);
    world.publish(&a, &u.update.unwrap());
    let left: Vec<_> = world.state(&a).messages.keys().copied().collect();
    assert_eq!(
        left,
        [ByteArray::new(sealed.id.0)],
        "only that message stays"
    );
}

/// What "already stored" means: a copy that reads back and decodes as this
/// message (the id binds its content), whatever its derived fields say, and
/// nothing else.
#[test]
fn only_a_copy_that_reads_back_as_this_message_counts_as_stored() {
    let mut world = World::new();
    let a = world.identity("alice");
    let id = ByteArray::new([5; 32]);
    let other = ByteArray::new([6; 32]);
    let item = freenet_mail_protocol::ItemRef {
        kind: freenet_mail_protocol::ItemKind::Inbound,
        owner: Some(a),
        id: id.to_vec(),
    };
    let copy = w::InboundMessage {
        id,
        sender_vk: ByteBuf::from(vec![1, 2, 3]),
        sent_time: 7,
        admission: w::KIND_QUARANTINE,
        ghost_vk: None,
        body: ByteBuf::from(b"copy".to_vec()),
    };
    let origin = Origin([PROD; 32]);
    {
        let mut s = crate::store::Space::new(&mut world.env, origin);
        crate::handlers::put_item(&mut s, item.clone(), w::encode(&copy), None).unwrap();
        assert_eq!(
            v2::stored_copy(&s, &a, &id).map(|c| c.1),
            Some(copy.clone())
        );
        assert!(v2::stored_copy(&s, &a, &other).is_none(), "no copy");
    }
    {
        // Bytes that are not a message, and a message of another id.
        let mut s = crate::store::Space::new(&mut world.env, origin);
        let (generation, _) = s.read(&crate::store::item_rel(&item)).unwrap().unwrap();
        crate::handlers::put_item(&mut s, item.clone(), b"garbage".to_vec(), Some(generation))
            .unwrap();
        assert!(v2::stored_copy(&s, &a, &id).is_none(), "undecodable");
        let (generation, _) = s.read(&crate::store::item_rel(&item)).unwrap().unwrap();
        let wrong = w::InboundMessage {
            id: other,
            ..copy.clone()
        };
        crate::handlers::put_item(&mut s, item.clone(), w::encode(&wrong), Some(generation))
            .unwrap();
        assert!(v2::stored_copy(&s, &a, &id).is_none(), "another message");
        let (generation, _) = s.read(&crate::store::item_rel(&item)).unwrap().unwrap();
        crate::handlers::put_item(&mut s, item.clone(), w::encode(&copy), Some(generation))
            .unwrap();
    }
    // The same copy, unreadable: Unknown, so not counted.
    let key = {
        let mut probe = MemEnv::default();
        let space = crate::store::Space::new(&mut probe, origin);
        String::from_utf8(space.full_key(&crate::store::item_rel(&item))).unwrap()
    };
    world.env.faults = Some(Faults::blind(&key));
    let s = crate::store::Space::new(&mut world.env, origin);
    assert!(v2::stored_copy(&s, &a, &id).is_none(), "unreadable");
}

/// A copy stored without the Ghost Key (a drain that could not prove it) is
/// this message: a later drain that proves it tombstones the message once
/// and upgrades the stored copy, rather than leaving it in the inbox for good.
#[test]
fn a_drain_that_proves_the_ghost_key_upgrades_the_copy_and_tombstones() {
    let (master, ghosts) = ghost_fixture();
    let mut world = World::with_master(master);
    let a = world.identity("alice");
    let b = world.identity("bob");
    // Bob's sender key, from an ordinary message drained first.
    world.send(&b, &a, "twin");
    world.change(&a, OwnerChange::Drain);
    let sender_vk = world.inbound(&a)[0].sender_vk.clone();
    world.change(
        &a,
        OwnerChange::SetQuarantine(w::QuarantineMode::RequireGhost { min_usd: Some(5) }),
    );
    let (sk, cert) = ghosts
        .iter()
        .find(|g| g.0 == 5)
        .map(|g| (&g.1, &g.2))
        .unwrap();
    let ui_entropy = world.entropy();
    let Ok(Reply::SealedV2(sealed)) = call(
        &mut world.env,
        PROD,
        Op::SealV2 {
            from: b,
            to: a,
            to_state: ByteBuf::from(world.inboxes[&a].clone()),
            content: SealContent::Mail(ByteBuf::from(b"proven".to_vec())),
            ghost_vk: Some(Hash32(sk.verifying_key().to_bytes())),
            ui_entropy,
            reseals: 0,
        },
    ) else {
        panic!()
    };
    let mut message: w::Message = w::decode(&sealed.message).unwrap();
    message.admission = w::Admission::Quarantine {
        ghost: Some(ghost_proof(
            sk,
            cert,
            sealed.ghost_payload.clone().unwrap().into_vec(),
        )),
    };
    let sent_time = message.sent_time;
    let delta = InboxDelta {
        messages: [(ByteArray::new(sealed.id.0), message)].into(),
        ..InboxDelta::default()
    };
    world.publish(&a, &w::encode(&delta));
    // The earlier copy, as a drain without the proof stores it.
    let without = w::InboundMessage {
        id: ByteArray::new(sealed.id.0),
        sender_vk,
        sent_time,
        admission: w::KIND_QUARANTINE,
        ghost_vk: None,
        body: ByteBuf::from(b"proven".to_vec()),
    };
    {
        let item = freenet_mail_protocol::ItemRef {
            kind: freenet_mail_protocol::ItemKind::Inbound,
            owner: Some(a),
            id: sealed.id.0.to_vec(),
        };
        let mut s = crate::store::Space::new(&mut world.env, Origin([PROD; 32]));
        crate::handlers::put_item(&mut s, item, w::encode(&without), None).unwrap();
    }
    // The node's drain has the proof.
    let (_, updates) = run(&mut world, PAGE);
    let (_, d) = updates.iter().find(|(to, _)| *to == a).expect("an update");
    let owner = d.owner.as_ref().expect("tombstones");
    let id = ByteArray::new(sealed.id.0);
    assert!(owner.tombstones.contains_key(&id));
    assert_eq!(owner.tombstones.keys().filter(|k| **k == id).count(), 1);
    assert!(world.state(&a).messages.is_empty());
    let got: Vec<_> = world
        .inbound(&a)
        .into_iter()
        .filter(|m| m.id == id)
        .collect();
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0],
        w::InboundMessage {
            ghost_vk: Some(ByteArray::new(sk.verifying_key().to_bytes())),
            ..without
        },
        "the proven copy is kept"
    );
}

/// The rotation moves past an inbox only once it is served: an inbox the
/// slice did not reach is the next run's first, however busy the other.
#[test]
fn an_inbox_the_slice_did_not_reach_comes_first_next_run() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let d = world.identity("dave");
    for to in [a, b] {
        for n in 0..w::QUARANTINE_SLOTS {
            world.send(&d, &to, &format!("to {n}"));
        }
    }
    let left = |world: &World, x: &Addr| world.state(x).messages.len();
    run(&mut world, PAGE);
    let (first, second) = if left(&world, &a) < left(&world, &b) {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(
        left(&world, &second),
        w::QUARANTINE_SLOTS,
        "the slice ran out"
    );
    // The first fills up again; the second still comes first.
    for n in 0..w::QUARANTINE_SLOTS {
        world.send(&d, &first, &format!("again {n}"));
    }
    run(&mut world, PAGE);
    assert!(left(&world, &second) < w::QUARANTINE_SLOTS, "reached");
}

/// Alice on this node (`world.env`) and, from her recovery key, on a second
/// node (`other`); her inbox published by this one. Bob writes from his own.
fn alice_on_two_nodes() -> (World, MemEnv, Addr, Addr) {
    let mut world = World::new();
    let ui_entropy = world.entropy();
    let Ok(Reply::CreatedIdentity {
        identity,
        recovery_key,
    }) = call(
        &mut world.env,
        PROD,
        Op::CreateIdentity {
            alias: "alice".into(),
            description: String::new(),
            ui_entropy,
        },
    )
    else {
        panic!("create");
    };
    let a = identity.addr;
    let Ok(Reply::InboxV2State(state)) = call(
        &mut world.env,
        PROD,
        Op::CreateInboxV2 {
            addr: a,
            ghost_master: Hash32(world.master),
            existing: None,
        },
    ) else {
        panic!("inbox");
    };
    world.inboxes.insert(a, state.into_vec());
    let b = world.identity_in("bob", BOB_NODE);
    let mut other = MemEnv {
        now: world.env.now,
        ..MemEnv::default()
    };
    call(
        &mut other,
        PROD,
        Op::ImportIdentity {
            source: ImportSource::RecoveryKey(recovery_key),
            kind: ImportKind::UserRestore,
            alias: "alice".into(),
            description: String::new(),
        },
    )
    .unwrap();
    (world, other, a, b)
}

/// The second node takes Alice's inbox over from the network's state and
/// publishes the version it signs.
fn other_node_signs(world: &mut World, other: &mut MemEnv, a: &Addr) {
    let Ok(Reply::InboxV2State(taken)) = call(
        other,
        PROD,
        Op::CreateInboxV2 {
            addr: *a,
            ghost_master: Hash32(world.master),
            existing: Some(ByteBuf::from(world.inboxes[a].clone())),
        },
    ) else {
        panic!("take over");
    };
    let merged = apply(
        &Rules::V1,
        &world.params(a),
        &world.inboxes[a],
        vec![UpdateData::State(
            WrappedState::new(taken.into_vec()).into(),
        )],
    )
    .expect("the contract accepts the other node's state");
    world.inboxes.insert(*a, merged);
}

/// `a`'s takeover by `other`, whose state never lands; returns what `other`
/// then signs again from its record for a network that has no inbox.
fn takeover_lost_then_signed_again(world: &mut World, other: &mut MemEnv, a: &Addr) -> Vec<u8> {
    let Ok(Reply::InboxV2State(_lost)) = call(
        other,
        PROD,
        Op::CreateInboxV2 {
            addr: *a,
            ghost_master: Hash32(world.master),
            existing: Some(ByteBuf::from(world.inboxes[a].clone())),
        },
    ) else {
        panic!("take over");
    };
    let Ok(Reply::InboxV2State(again)) = call(other, PROD, Op::RepublishInboxV2 { addr: *a })
    else {
        panic!("republish");
    };
    let again = again.into_vec();
    assert!(freenet_email_inbox_v2::is_valid(
        &Rules::V1,
        &world.params(a),
        &again
    ));
    again
}

/// A takeover keeps the deletions it took over: signed again from its
/// record, the inbox still tombstones mail drained before the takeover.
#[test]
fn a_takeover_signed_again_keeps_the_tombstones_it_took_over() {
    let (mut world, mut other, a, b) = alice_on_two_nodes();
    let (sealed, landed) = world.send(&b, &a, "drained");
    assert!(landed);
    world.change(&a, OwnerChange::Drain);
    assert!(world.state(&a).owner.tombstones.contains_key(&sealed.id.0));
    let again = takeover_lost_then_signed_again(&mut world, &mut other, &a);
    let again: w::InboxState = w::decode(&again).unwrap();
    assert!(
        again.owner.tombstones.contains_key(&sealed.id.0),
        "a deletion from before the takeover"
    );
}

/// A takeover has no ledger for the revocations it took over, so signed
/// again from its record it bumps the epoch with no grace: the revoked pass
/// is still refused.
#[test]
fn a_takeover_signed_again_keeps_the_revocations_it_took_over() {
    let (mut world, mut other, a, _) = alice_on_two_nodes();
    let c = world.identity_in("carol", BOB_NODE);
    let invite = world.issue(&a, None, Some(3));
    world
        .call_as(
            &c,
            Op::HoldPass {
                addr: c,
                pass: invite.clone(),
            },
        )
        .unwrap();
    let held_back = world.seal(&c, &a, "held back").unwrap();
    world.change(
        &a,
        OwnerChange::Revoke {
            pass_id: freenet_mail_protocol::PassId(*invite.cert.pass_id),
        },
    );
    let epoch = world.state(&a).owner.pass_epoch;
    let again = takeover_lost_then_signed_again(&mut world, &mut other, &a);
    world.inboxes.insert(a, again);
    let st = world.state(&a);
    assert_eq!(st.owner.pass_epoch, epoch + 1, "bumped");
    assert_eq!(st.owner.prev_epoch_until, 0, "no grace");
    let message: w::Message = w::decode(&held_back.message).unwrap();
    let delta = InboxDelta {
        messages: BTreeMap::from([(ByteArray::new(held_back.id.0), message)]),
        ..InboxDelta::default()
    };
    world.publish(&a, &w::encode(&delta));
    assert!(
        !w::delivered(&world.state(&a), &held_back.id.0),
        "the revoked pass is refused"
    );
}

/// Alice, Carol and an invite of Alice's for `max` messages that Carol holds.
fn with_invite(max: u8) -> (World, Addr, Addr, w::B16) {
    let mut world = World::new();
    let a = world.identity("alice");
    let c = world.identity("carol");
    let invite = world.issue(&a, None, Some(max));
    let id = invite.cert.pass_id;
    hold(&mut world, &c, invite);
    (world, a, c, id)
}

/// `from` writes to `to` as a client that never saw a usage entry would: with
/// the pass, whatever its count. Says whether the contract let it in.
fn send_unaware_of_usage(world: &mut World, from: &Addr, to: &Addr, text: &str) -> bool {
    let real = world.inboxes[to].clone();
    let mut unaware = world.state(to);
    unaware.usage.clear();
    world.inboxes.insert(*to, w::encode(&unaware));
    let sealed = world.seal(from, to, text).expect("seal");
    world.inboxes.insert(*to, real);
    assert_eq!(sealed.admission, SendAdmission::Pass);
    let delta = InboxDelta {
        messages: [(
            ByteArray::new(sealed.id.0),
            w::decode(&sealed.message).unwrap(),
        )]
        .into(),
        ..InboxDelta::default()
    };
    world.publish(to, &w::encode(&delta));
    w::delivered(&world.state(to), &sealed.id.0)
}

fn used(world: &World, a: &Addr, pass_id: &w::B16) -> Option<u8> {
    world.state(a).usage.get(pass_id).map(|u| u.used)
}

/// A message drained after its window needs no tombstone, since the time that
/// goes out with it drops it, but its invite was used all the same: the count
/// is published, so an invite for one message never admits a second.
#[test]
fn an_invites_use_is_published_when_the_time_passes_its_message() {
    // Half a day on, the drain tombstones the message; three days on, not.
    for (later, tombstones) in [(13 * 3600, 1), (3 * DAY + 13 * 3600, 0)] {
        let (mut world, a, c, id) = with_invite(1);
        assert!(world.send(&c, &a, "by invite").1);
        world.advance(later);
        settle(&mut world);
        assert_eq!(texts(&world.inbound(&a)), ["by invite"]);
        assert_eq!(world.state(&a).owner.tombstones.len(), tombstones);
        assert_eq!(used(&world, &a, &id), Some(1), "{later} s later");
        assert!(!send_unaware_of_usage(&mut world, &c, &a, "a second"));
        // Published once: the next drain sees it and signs nothing more.
        let next = world.update(&a, OwnerChange::Drain).unwrap();
        assert_eq!(next.update, None);
    }
}

/// The update that carried an invite's count is lost: the next one carries
/// it again, though its message is drained and tombstoned already.
#[test]
fn an_invites_use_is_published_again_when_its_update_was_lost() {
    for later in [3600, 3 * DAY + 13 * 3600] {
        let (mut world, a, c, id) = with_invite(1);
        assert!(world.send(&c, &a, "by invite").1);
        world.advance(later);
        let lost = world.update(&a, OwnerChange::AdvanceTime).unwrap();
        let lost: InboxDelta = w::decode(&lost.update.unwrap()).unwrap();
        assert_eq!(lost.usage[&id].used, 1);
        assert_eq!(used(&world, &a, &id), None);
        settle(&mut world);
        assert!(world.state(&a).messages.is_empty());
        assert_eq!(used(&world, &a, &id), Some(1), "{later} s later");
        assert!(!send_unaware_of_usage(&mut world, &c, &a, "a second"));
    }
}

/// One run of the node's drain of `a`'s inbox with room for `limit` messages.
fn drain_some(world: &mut World, a: &Addr, limit: usize) -> freenet_mail_protocol::InboxV2Update {
    let state = world.state(a);
    let now = world.env.now.unwrap();
    let mut s = crate::store::Space::new(&mut world.env, Origin([PROD; 32]));
    let me = v2::me(&s, a).unwrap();
    let mut rng = v2::background_rng(&mut s, &me, "test", now, &[]);
    let change = OwnerChange::Drain;
    let update = v2::owner_update(&mut s, &me, &state, change, now, &mut rng, limit, true);
    update.unwrap().0
}

/// The update that drops a stored message is lost, and the next run has no
/// slice left for messages. The stored one leaves with its count, and the one
/// that nobody has stored keeps its place.
#[test]
fn an_invites_stored_message_leaves_with_its_count_and_no_other() {
    let (mut world, a, c, id) = with_invite(2);
    assert!(world.send(&c, &a, "first").1);
    world.advance(3 * DAY + 13 * 3600);
    world.update(&a, OwnerChange::AdvanceTime).unwrap(); // lost
    let (second, landed) = world.send(&c, &a, "second");
    assert!(landed);
    let u = drain_some(&mut world, &a, 0);
    assert_eq!(u.remaining, 1);
    world.publish(&a, &u.update.unwrap());
    assert_eq!(used(&world, &a, &id), Some(1));
    let left: Vec<_> = world.state(&a).messages.into_keys().collect();
    assert_eq!(left, [ByteArray::new(second.id.0)]);
    settle(&mut world);
    assert_eq!(texts(&world.inbound(&a)), ["first", "second"]);
    assert_eq!(used(&world, &a, &id), Some(2));
}

/// A time that makes a tombstone needless may be lost. Until the network has
/// it, the tombstone still goes out with every owner record: without it, the
/// count of an earlier update that comes late finds its message still there
/// and takes the place of one nobody has stored.
#[test]
fn a_tombstone_is_kept_until_the_network_has_the_time_past_it() {
    for republish in [false, true] {
        let (mut world, a, c, id) = with_invite(2);
        let d = world.identity("dave");
        let (first, landed) = world.send(&c, &a, "first");
        assert!(landed);
        world.advance(w::WINDOW_BACK + 3600);
        let late = world.update(&a, OwnerChange::Drain).unwrap();
        world.advance(3600);
        // Lost, whichever carries the time.
        if republish {
            world.call_as(&a, Op::RepublishInboxV2 { addr: a }).unwrap();
        } else {
            world.update(&a, OwnerChange::AdvanceTime).unwrap();
        }
        // The next run gets to a stranger's message only.
        for n in 0.. {
            assert!(world.send(&d, &a, &format!("dave's {n}")).1);
            if world.state(&a).messages.keys().next() != Some(&ByteArray::new(first.id.0)) {
                break;
            }
        }
        let u = drain_some(&mut world, &a, 1);
        world.publish(&a, &u.update.unwrap());
        assert!(send_unaware_of_usage(&mut world, &c, &a, "second"));
        world.publish(&a, &late.update.unwrap());
        settle(&mut world);
        let got = texts(&world.inbound(&a));
        assert!(got.contains(&"second".into()), "{got:?}");
        assert_eq!(used(&world, &a, &id), Some(2));
    }
}

/// The same when the time reached only a page's copy, and the page then drains
/// that copy: what the copy shows is not what the network has.
#[test]
fn a_pages_copy_never_makes_the_record_forget_a_tombstone() {
    let (mut world, a, c, id) = with_invite(2);
    let d = world.identity("dave");
    let (first, landed) = world.send(&c, &a, "first");
    assert!(landed);
    let first = ByteArray::new(first.id.0);
    world.advance(w::WINDOW_BACK + 3600);
    let late = world.update(&a, OwnerChange::Drain).unwrap();
    world.advance(3600);
    // Only the page's copy gets the time past "first".
    let real = world.inboxes[&a].clone();
    let u = world.update(&a, OwnerChange::AdvanceTime).unwrap();
    world.publish(&a, &u.update.unwrap());
    assert!(world.state(&a).messages.is_empty());
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    // The copy needs no tombstone, so none is signed over and over for it.
    assert_eq!(u.update, None);
    world.inboxes.insert(a, real);
    assert!(world.record(&a).tombstones.contains_key(&first));
    // The node's next run has room for a stranger's message only.
    for n in 0.. {
        assert!(world.send(&d, &a, &format!("dave's {n}")).1);
        if world.state(&a).messages.keys().next() != Some(&first) {
            break;
        }
    }
    let u = drain_some(&mut world, &a, 1);
    world.publish(&a, &u.update.unwrap());
    assert!(send_unaware_of_usage(&mut world, &c, &a, "second"));
    world.publish(&a, &late.update.unwrap());
    settle(&mut world);
    let got = texts(&world.inbound(&a));
    assert!(got.contains(&"second".into()), "{got:?}");
    assert_eq!(used(&world, &a, &id), Some(2));
    // The node's own copy, once it has the time, lets the record forget.
    world.advance(3 * DAY);
    settle(&mut world);
    drain_some(&mut world, &a, 1);
    assert!(!world.record(&a).tombstones.contains_key(&first));
}

/// Tombstones only the node's copy still needs never keep a page's drain from
/// signing new ones: with the record full of them, the earliest gives way.
#[test]
fn tombstones_a_pages_copy_is_past_give_way_when_the_record_is_full() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let t0 = world.state(&a).time.owner_time;
    let id = |n: u32| {
        let mut id = [0xee; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        ByteArray::new(id)
    };
    edit_record(&mut world, &a, |rec| {
        rec.tombstones = (0..w::MAX_TOMBSTONES as u32)
            .map(|n| (id(n), t0 + u64::from(n)))
            .collect();
    });
    // The page's copy alone gets a time past them all.
    world.advance(4 * DAY);
    let u = world.update(&a, OwnerChange::AdvanceTime).unwrap();
    world.publish(&a, &u.update.unwrap());
    assert_eq!(world.record(&a).tombstones.len(), w::MAX_TOMBSTONES);
    let (sent, landed) = world.send(&b, &a, "new mail");
    assert!(landed);
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    assert_eq!((u.drained, u.full), (1, 0));
    world.publish(&a, &u.update.unwrap());
    assert!(world.state(&a).messages.is_empty());
    let kept = world.record(&a).tombstones;
    assert_eq!(kept.len(), w::MAX_TOMBSTONES);
    assert!(kept.contains_key(&ByteArray::new(sent.id.0)));
    assert!(!kept.contains_key(&id(0)));
    assert!(kept.contains_key(&id(1)));
}

/// An inbox record with every list at its cap still saves, so new mail still
/// leaves the inbox, and a page can still read the record.
#[test]
fn a_record_with_every_list_full_still_saves() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let now = world.env.now.unwrap();
    fn id<const N: usize>(tag: u8, n: usize) -> ByteArray<N> {
        let mut id = [tag; N];
        id[..4].copy_from_slice(&(n as u32).to_be_bytes());
        ByteArray::new(id)
    }
    // A sequence number this high takes the most bytes one plausibly does.
    let seq = 1u64 << 31;
    edit_record(&mut world, &a, |rec| {
        rec.tombstones = (0..w::MAX_TOMBSTONES).map(|n| (id(1, n), now)).collect();
        rec.stranger_seq = seq + STRANGERS_KEPT as u64;
        for n in 0..STRANGERS_KEPT {
            // Strangers' messages are among the tombstones.
            let at = seq + 1 + n as u64;
            rec.strangers.insert(at, (id(1, n), Some(id(2, n))));
            rec.stranger_held.insert(id(2, n), at);
        }
        rec.invites = (0..v2::MAX_INVITES).map(|n| (id(3, n), 255)).collect();
        for n in 0..v2::MAX_CONTACT_PASSES {
            rec.issued.insert(id(4, n), id(5, n));
            rec.due.insert(id(4, n), now);
            rec.absent_looks.insert(id(4, n), u32::MAX);
        }
    });
    assert!(world.send(&b, &a, "new mail").1);
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    assert_eq!((u.drained, u.full), (1, 0));
    world.publish(&a, &u.update.unwrap());
    assert!(world.state(&a).messages.is_empty());
    assert_eq!(texts(&world.inbound(&a)), ["new mail"]);
    let rec = world.record(&a);
    assert_eq!(rec.tombstones.len(), w::MAX_TOMBSTONES);
    assert_eq!(rec.strangers.len(), STRANGERS_KEPT);
    assert_eq!(rec.stranger_held.len(), STRANGERS_KEPT);
    assert_eq!(rec.invites.len(), v2::MAX_INVITES);
    assert_eq!(rec.issued.len(), v2::MAX_CONTACT_PASSES);
}

/// Fill Alice's contact passes up to their cap, beside those she has, each
/// with a live ledger entry like that of `like`.
fn fill_contact_passes(world: &mut World, a: &Addr, like: &w::B16) {
    let kind = freenet_mail_protocol::ItemKind::PassLedger;
    let entry = world.ledger(a, like.as_slice());
    let have = world.record(a).issued.len();
    let made: Vec<(w::B24, w::B16)> = (have..v2::MAX_CONTACT_PASSES)
        .map(|n| {
            let (mut contact, mut pass_id) = ([0xee; 24], [0xee; 16]);
            contact[..4].copy_from_slice(&(n as u32).to_be_bytes());
            pass_id[..4].copy_from_slice(&(n as u32).to_be_bytes());
            (ByteArray::new(contact), ByteArray::new(pass_id))
        })
        .collect();
    let mut s = crate::store::Space::new(&mut world.env, Origin([PROD; 32]));
    let ix = crate::store::index_rel(kind, Some(a));
    let (generation, mut ids) = s.index(&ix).unwrap();
    for (contact, pass_id) in &made {
        let mut e = entry.clone();
        e.issued_for = Some(*contact);
        e.max_expiry = u64::MAX;
        let at = crate::store::item_rel(&v2::item(kind, a, pass_id.as_slice()));
        let body = freenet_mail_protocol::to_cbor(&e).unwrap();
        s.write_if(&at, 0, &body).unwrap();
        ids.insert(pass_id.to_vec());
    }
    let ids: Vec<_> = ids.into_iter().map(serde_bytes::ByteBuf::from).collect();
    let body = freenet_mail_protocol::to_cbor(&ids).unwrap();
    s.write_if(&ix, generation, &body).unwrap();
    edit_record(world, a, |rec| rec.issued.extend(made));
}

fn new_pass(
    world: &mut World,
    a: &Addr,
    contact: Option<Addr>,
    invite: Option<u8>,
) -> Result<Reply, freenet_mail_protocol::FailureCode> {
    let ui_entropy = world.entropy();
    let op = Op::IssuePass {
        addr: *a,
        contact,
        invite,
        ui_entropy,
    };
    world.call_as(a, op)
}

/// Contact passes have a cap, so they never make the record too big to save.
/// Past it no pass goes to anyone new, and no mail, until a dead one gives
/// way; those who have one keep it.
#[test]
fn contact_passes_stop_at_their_cap_until_a_dead_one_gives_way() {
    use freenet_mail_protocol::FailureCode::CapReached;
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let c = world.identity("carol");
    let first = world.issue(&a, Some(b), None);
    fill_contact_passes(&mut world, &a, &first.cert.pass_id);
    assert_eq!(new_pass(&mut world, &a, Some(c), None), Err(CapReached));
    assert_eq!(world.seal(&a, &c, "refused").err(), Some(CapReached));
    let again = world.issue(&a, Some(b), None);
    assert_eq!(again.cert.pass_id, first.cert.pass_id);
    // Bob's is dead by the inbox's time.
    let bob = ByteArray::new(b.0);
    edit_record(&mut world, &a, |rec| {
        rec.max_owner_time += v2::LIFETIME_MAX + 3 * DAY;
        rec.absent_looks.insert(bob, 1);
    });
    assert!(new_pass(&mut world, &a, Some(c), None).is_ok());
    let rec = world.record(&a);
    assert_eq!(rec.issued.len(), v2::MAX_CONTACT_PASSES);
    assert!(!rec.issued.contains_key(&bob));
    assert!(!rec.absent_looks.contains_key(&bob));
}

/// A prune that fails or is cut off leaves no name without its ledger entry,
/// which would hold a place under the cap for good.
#[test]
fn a_prune_that_was_cut_off_holds_no_place_under_the_caps() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let c = world.identity("carol");
    let first = world.issue(&a, Some(b), None).cert.pass_id;
    let bob = ByteArray::new(b.0);
    fill_contact_passes(&mut world, &a, &first);
    edit_record(&mut world, &a, |rec| {
        rec.max_owner_time += v2::LIFETIME_MAX + 3 * DAY;
        rec.absent_looks.insert(bob, 1);
    });
    let full = world.env.clone();
    // The record cannot be written, or an entry, or the index.
    for (fails, named) in [("/it/v2/", true), ("/it/pl/", false), ("/ix/pl/", false)] {
        world.env = full.clone();
        world.env.fail_keys_containing = Some(fails.into());
        assert!(new_pass(&mut world, &a, Some(c), None).is_err());
        world.env.fail_keys_containing = None;
        assert_eq!(world.record(&a).issued.contains_key(&bob), named, "{fails}");
        assert!(!named || has_entry(&mut world, &a, &first), "{fails}");
        let pass = new_pass(&mut world, &a, Some(c), None);
        assert!(pass.is_ok(), "{fails}: {pass:?}");
        let rec = world.record(&a);
        assert_eq!(rec.issued.len(), v2::MAX_CONTACT_PASSES);
        assert!(!rec.issued.contains_key(&bob) && !rec.due.contains_key(&bob));
        assert!(!rec.absent_looks.contains_key(&bob), "{fails}");
    }
}

/// A revoked pass leaves nothing of its contact in the record's lists.
#[test]
fn a_revoked_pass_leaves_no_count_of_absent_looks() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let pass_id =
        freenet_mail_protocol::PassId(world.issue(&a, Some(b), None).cert.pass_id.into_array());
    let bob = ByteArray::new(b.0);
    edit_record(&mut world, &a, |rec| {
        rec.absent_looks.insert(bob, 1);
    });
    world.update(&a, OwnerChange::Revoke { pass_id }).unwrap();
    let rec = world.record(&a);
    assert!(!rec.issued.contains_key(&bob) && !rec.due.contains_key(&bob));
    assert!(!rec.absent_looks.contains_key(&bob));
}

/// A stranger's message that gave way takes its tombstone out of the record,
/// also when the page's copy is past it; the others past it stay.
#[test]
fn a_strangers_tombstone_that_gave_way_leaves_the_record() {
    let mut world = World::new();
    let a = world.identity("alice");
    let b = world.identity("bob");
    let t0 = world.state(&a).time.owner_time;
    let id = |n: usize| {
        let mut id = [0xee; 32];
        id[..4].copy_from_slice(&(n as u32).to_be_bytes());
        ByteArray::new(id)
    };
    edit_record(&mut world, &a, |rec| {
        rec.stranger_seq = STRANGERS_KEPT as u64;
        for n in 0..STRANGERS_KEPT {
            rec.strangers.insert(1 + n as u64, (id(n), None));
            rec.tombstones.insert(id(n), t0);
        }
    });
    // The page's copy alone gets a time past them all.
    world.advance(4 * DAY);
    let u = world.update(&a, OwnerChange::AdvanceTime).unwrap();
    world.publish(&a, &u.update.unwrap());
    assert!(world.send(&b, &a, "new mail").1);
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    assert_eq!(u.strangers_dropped, 1);
    let kept = world.record(&a).tombstones;
    assert!(!kept.contains_key(&id(0)));
    assert!(kept.contains_key(&id(1)));
}

/// Change Alice's inbox record as if an earlier run had left it so.
fn edit_record(world: &mut World, a: &Addr, edit: impl FnOnce(&mut v2::InboxRecord)) {
    let mut s = crate::store::Space::new(&mut world.env, Origin([PROD; 32]));
    let (generation, mut rec) = v2::record(&s, a).unwrap();
    edit(&mut rec);
    let at = v2::item(freenet_mail_protocol::ItemKind::InboxV2, a, &[]);
    v2::save(&mut s, at, &rec, generation).unwrap();
}

/// The stored bytes of the ledger entry of `pass_id`.
fn ledger_bytes<'a>(world: &'a mut World, a: &Addr, pass_id: &w::B16) -> &'a mut Vec<u8> {
    let at = v2::item(freenet_mail_protocol::ItemKind::PassLedger, a, &pass_id[..]);
    let key = crate::store::Space::new(&mut world.env, Origin([PROD; 32]))
        .full_key(&crate::store::item_rel(&at));
    world.env.secrets.get_mut(&key).expect("a ledger entry")
}

/// With room for one more tombstone, two messages of an invite for two are
/// drained at once and one stays in the inbox: the count says one, so the
/// invite admits no third, and nothing undrained is dropped, whether or not
/// the state a page gives shows the message that stayed.
#[test]
fn an_invites_use_with_the_tombstones_full_counts_what_left() {
    let (mut world, a, c, id) = with_invite(2);
    let sent = world.state(&a).time.owner_time;
    edit_record(&mut world, &a, |rec| {
        for n in 1..w::MAX_TOMBSTONES as u32 {
            let mut other = [0xee; 32];
            other[..4].copy_from_slice(&n.to_be_bytes());
            rec.tombstones.insert(ByteArray::new(other), sent);
        }
    });
    let empty = world.inboxes[&a].clone();
    assert!(world.send(&c, &a, "first").1);
    assert!(world.send(&c, &a, "second").1);
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    assert_eq!((u.drained, u.full), (2, 1));
    world.publish(&a, &u.update.unwrap());
    assert_eq!(world.state(&a).messages.len(), 1);
    assert_eq!(used(&world, &a, &id), Some(1));
    // The contract keeps the earlier of the invite's messages.
    world.advance(3600);
    assert!(!send_unaware_of_usage(&mut world, &c, &a, "a third"));

    // A page's state from before either message came counts neither.
    let real = world.inboxes.insert(a, empty).unwrap();
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    let delta: InboxDelta = w::decode(&u.update.unwrap()).unwrap();
    assert!(delta.usage.is_empty());
    world.inboxes.insert(a, real);

    // At the last time that still admits the one that stayed, it does stay,
    // and is not counted.
    let mut edge = world.clone();
    let sent = edge.state(&a).messages.values().next().unwrap().sent_time;
    edge.env.now = Some(sent + w::WINDOW_BACK);
    let u = edge.update(&a, OwnerChange::AdvanceTime).unwrap();
    edge.publish(&a, &u.update.unwrap());
    assert_eq!(edge.state(&a).time.owner_time, sent + w::WINDOW_BACK);
    assert_eq!(edge.state(&a).messages.len(), 1);
    assert_eq!(used(&edge, &a, &id), Some(1));
    // Nor when the inbox is signed again: the network may hold it after all.
    let again = lost_and_signed_again(&mut world.clone(), &a);
    assert_eq!(again.usage[&id].used, 1);

    // Once the window is past the one that stayed, all of it is counted.
    world.advance(3 * DAY);
    settle(&mut world);
    assert_eq!(used(&world, &a, &id), Some(2));
    assert_eq!(texts(&world.inbound(&a)), ["first", "second"]);
}

/// A page's state is not trusted to say how much of an invite is used: only
/// an entry this identity signed is a count to go on from, and only beside the
/// owner record it was signed with, whose tombstones hold what it counts.
#[test]
fn a_page_cannot_make_up_a_count() {
    for made_up in [true, false] {
        let (mut world, a, c, id) = with_invite(1);
        assert!(world.send(&c, &a, "by invite").1);
        let lost = world.update(&a, OwnerChange::Drain).unwrap();
        let lost: InboxDelta = w::decode(&lost.update.unwrap()).unwrap();
        let real = world.inboxes[&a].clone();
        let mut st = world.state(&a);
        let mut entry = lost.usage[&id].clone();
        assert!(entry.owner_version > st.owner.version);
        if made_up {
            entry.used = 9;
            entry.owner_version = st.owner.version;
        }
        st.usage.insert(id, entry);
        world.inboxes.insert(a, w::encode(&st));
        let u = world.update(&a, OwnerChange::Drain).unwrap();
        world.inboxes.insert(a, real);
        world.publish(&a, &u.update.unwrap());
        assert_eq!(used(&world, &a, &id), Some(1), "made up: {made_up}");
        assert!(world.state(&a).messages.is_empty());
    }
}

/// A page's copy may hold an update the network lost. An update made from it
/// carries what the copy shows as well, so the message that update removed
/// never leaves the network without its count, whether by the tombstone of
/// the next owner record or by the next time.
#[test]
fn an_update_from_a_page_carries_what_its_copy_shows() {
    for (later, then) in [
        (3600, OwnerChange::Drain),
        (3 * DAY + 13 * 3600, OwnerChange::Drain),
        (3600, OwnerChange::AdvanceTime),
    ] {
        let (mut world, a, c, id) = with_invite(1);
        let d = world.identity("dave");
        assert!(world.send(&c, &a, "by invite").1);
        world.advance(later);
        let real = world.inboxes[&a].clone();
        let lost = world.update(&a, OwnerChange::AdvanceTime).unwrap();
        world.publish(&a, &lost.update.unwrap());
        assert!(world.state(&a).messages.is_empty());
        assert_eq!(used(&world, &a, &id), Some(1));
        let mut mail = vec!["by invite"];
        if then == OwnerChange::Drain {
            assert!(world.send(&d, &a, "dave's").1);
            mail.push("dave's");
        } else {
            world.advance(3 * DAY);
        }
        let u = world.update(&a, then.clone()).unwrap();
        world.inboxes.insert(a, real);
        world.publish(&a, &u.update.unwrap());
        let case = format!("{later} s later, {then:?}");
        assert!(world.state(&a).messages.is_empty(), "{case}");
        assert_eq!(used(&world, &a, &id), Some(1), "{case}");
        assert!(!send_unaware_of_usage(&mut world, &c, &a, "a second"));
        assert_eq!(texts(&world.inbound(&a)), mail, "{case}");
        assert!(
            world
                .update(&a, OwnerChange::Drain)
                .unwrap()
                .update
                .is_none()
        );
    }
}

/// The one way a use is not counted, and it loses no mail: a page signs from a
/// copy without a message that a job has drained, here one older than the
/// message, with the job's update lost. The tombstone goes out, and the copy
/// shows nothing to count. The invite then admits one more; the use is never
/// charged later, when it could take the place of a message that came since.
#[test]
fn a_copy_older_than_a_lost_update_counts_too_few_and_loses_nothing() {
    let (mut world, a, c, id) = with_invite(1);
    let d = world.identity("dave");
    let old = world.inboxes[&a].clone();
    assert!(world.send(&c, &a, "first").1);
    world.update(&a, OwnerChange::Drain).unwrap(); // lost
    let real = world.inboxes.insert(a, old).unwrap();
    assert!(world.send(&d, &a, "dave's").1);
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    world.inboxes.insert(a, real);
    world.publish(&a, &u.update.unwrap());
    assert!(world.state(&a).messages.is_empty());
    assert_eq!(used(&world, &a, &id), None);
    // One more than the invite was for, and it is safe from then on.
    assert!(send_unaware_of_usage(&mut world, &c, &a, "second"));
    settle(&mut world);
    assert_eq!(texts(&world.inbound(&a)), ["dave's", "first", "second"]);
    assert_eq!(used(&world, &a, &id), Some(1));
    assert!(!send_unaware_of_usage(&mut world, &c, &a, "a third"));
}

/// A page's copy may be at a time the network never got. A message only that
/// time drops is still in the inbox, so it is not counted yet: counted, it
/// would take two of the invite's places.
#[test]
fn a_use_never_rests_on_a_time_only_the_page_has() {
    let (mut world, a, c, id) = with_invite(2);
    assert!(world.send(&c, &a, "first").1);
    world.advance(3 * DAY + 13 * 3600);
    let real = world.inboxes[&a].clone();
    let lost = world.update(&a, OwnerChange::AdvanceTime).unwrap();
    let mut lost: InboxDelta = w::decode(&lost.update.unwrap()).unwrap();
    lost.usage.clear();
    world.publish(&a, &w::encode(&lost));
    assert!(world.state(&a).messages.is_empty());
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    world.inboxes.insert(a, real);
    if let Some(delta) = u.update {
        world.publish(&a, &delta);
    }
    assert_eq!(world.state(&a).messages.len(), 1);
    assert_eq!(used(&world, &a, &id), None);
    assert!(send_unaware_of_usage(&mut world, &c, &a, "second"));
    assert_eq!(world.state(&a).messages.len(), 2, "none was dropped");
    settle(&mut world);
    assert_eq!(texts(&world.inbound(&a)), ["first", "second"]);
    assert_eq!(used(&world, &a, &id), Some(2));
}

/// One run of the jobs over a faulty host that also loses every third update,
/// with a spent invite's mail waiting, `step` seconds between runs. The count
/// published is always that of the messages that left the inbox, and no mail
/// is lost.
fn job_invite_run(
    base: &World,
    a: &Addr,
    id: &w::B16,
    faults: Faults,
    step: u64,
) -> Result<(), String> {
    let sent = base.state(a).messages.len();
    let mut world = base.clone();
    world.env.faults = Some(faults);
    for call in 0..9 {
        let before = world.inboxes.clone();
        run(&mut world, PAGE);
        if call % 3 == 0 {
            world.inboxes = before;
        }
        let left = sent - world.state(a).messages.len();
        let count = used(&world, a, id).unwrap_or(0);
        if usize::from(count) != left {
            return Err(format!(
                "run {call}: counted {count}, {left} left the inbox"
            ));
        }
        world.advance(step);
    }
    world.env.faults = None;
    settle(&mut world);
    let got = texts(&world.inbound(a));
    if got != ["one"] {
        return Err(format!("stored {got:?}"));
    }
    let count = usize::from(used(&world, a, id).unwrap_or(0));
    if count != sent {
        return Err(format!("counted {count} of {sent}"));
    }
    Ok(())
}

/// Takes the drain sweep's `JOB_DRAIN_*` settings, with some keys unreadable
/// by default. Every other seed runs past the messages' window.
#[test]
fn an_invites_uses_are_all_counted_over_a_faulty_host() {
    let mut world = World::new();
    let a = world.identity("alice");
    let c = world.identity("carol");
    let invite = world.issue(&a, None, Some(2));
    let id = invite.cert.pass_id;
    hold(&mut world, &c, invite.clone());
    assert!(world.send(&c, &a, "one").1);
    let junk = junk_by(&world, &a, &invite, 1);
    assert!(deliver(&mut world, &a, junk));
    let seeds = env_or("JOB_DRAIN_SEEDS", 40);
    let rate = env_or("JOB_DRAIN_RATE", 60) as u32;
    let blind = env_or("JOB_DRAIN_BLIND", 20) as u32;
    let from = env_or("JOB_DRAIN_FROM", 1);
    let failures: Vec<String> = (from..from + seeds)
        .filter_map(|seed| {
            let faults = Faults::seeded_with_blindness(seed, rate, blind);
            let run = job_invite_run(&world, &a, &id, faults, [5, 12][(seed % 2) as usize] * 3600);
            run.err().map(|e| format!("seed {seed}: {e}"))
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A ledger entry that does not decode holds up neither its own invite's
/// count, nor another's, nor the time.
#[test]
fn an_unreadable_ledger_entry_holds_up_neither_uses_nor_the_time() {
    let (mut world, a, c, one) = with_invite(1);
    let d = world.identity("dave");
    let invite = world.issue(&a, None, Some(1));
    let two = invite.cert.pass_id;
    hold(&mut world, &d, invite);
    assert!(world.send(&c, &a, "carol's").1);
    assert!(world.send(&d, &a, "dave's").1);
    // Both drained, their update lost.
    world.update(&a, OwnerChange::Drain).unwrap();
    let (bad, good) = (one.min(two), one.max(two));
    let whole = ledger_bytes(&mut world, &a, &bad).clone();
    // The generation reads; the body does not decode.
    let n = whole.len();
    ledger_bytes(&mut world, &a, &bad)[n - 1] ^= 0xff;
    ledger_bytes(&mut world, &a, &bad).truncate(n - 1);
    let before = world.state(&a).time.owner_time;
    world.advance(DAY);
    settle(&mut world);
    assert_eq!(used(&world, &a, &good), Some(1));
    assert_eq!(used(&world, &a, &bad), Some(1));
    assert!(world.state(&a).time.owner_time > before);
}

/// With the usage set full, an update from a page (which carries that set
/// too) holds as many entries as the contract takes, rather than being
/// refused whole. They are the ones the contract keeps, the smallest pass
/// ids, and a count that is cut is not signed over and over.
#[test]
fn an_update_carries_no_more_uses_than_the_contract_takes() {
    assert_eq!(w::MAX_USAGE, Rules::V1.usage);
    use ed25519_dalek::Signer as _;
    let (mut world, a, c, id) = with_invite(1);
    let expiry = world.ledger(&a, &id[..]).max_expiry;
    let mut st = world.state(&a);
    let me = v2::me(
        &crate::store::Space::new(&mut world.env, Origin([PROD; 32])),
        &a,
    )
    .unwrap();
    for n in 0..w::MAX_USAGE as u32 {
        let mut other = [0; 16];
        other[12..].copy_from_slice(&n.to_be_bytes());
        let pass_id = ByteArray::new(other);
        let version = st.owner.version;
        let bytes = w::usage_bytes(&a.0, &pass_id, 1, expiry, version);
        st.usage.insert(
            pass_id,
            w::PassUsage {
                pass_id,
                used: 1,
                expiry,
                owner_version: version,
                sig: ByteArray::new(me.issuer.sign(&bytes).to_bytes()),
            },
        );
    }
    world.inboxes.insert(a, w::encode(&st));
    assert!(world.send(&c, &a, "by invite").1);
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    let u = u.update.unwrap();
    let delta: InboxDelta = w::decode(&u).unwrap();
    assert_eq!(delta.usage, st.usage);
    world.publish(&a, &u);
    assert!(world.state(&a).messages.is_empty());
    assert_eq!(world.state(&a).usage, st.usage);
    assert!(settle(&mut world).is_empty(), "once");
}

/// `a`'s inbox signed again from its record, as for a network that lost it.
fn lost_and_signed_again(world: &mut World, a: &Addr) -> w::InboxState {
    let Ok(Reply::InboxV2State(state)) = world.call_as(a, Op::RepublishInboxV2 { addr: *a }) else {
        panic!("republish");
    };
    let state = state.into_vec();
    assert!(freenet_email_inbox_v2::is_valid(
        &Rules::V1,
        &world.params(a),
        &state
    ));
    world.inboxes.insert(*a, state);
    world.state(a)
}

/// The network lost the inbox after an invite was used: signed again, it
/// still says so, and the invite admits only what it had left.
#[test]
fn an_inbox_signed_again_keeps_its_invites_uses() {
    // With the message's tombstone still needed, and long past it.
    for later in [3600, 5 * DAY] {
        let (mut world, a, c, id) = with_invite(2);
        assert!(world.send(&c, &a, "first").1);
        settle(&mut world);
        world.advance(later);
        settle(&mut world);
        let again = lost_and_signed_again(&mut world, &a);
        assert_eq!(again.usage[&id].used, 1, "{later} s later");
        assert!(send_unaware_of_usage(&mut world, &c, &a, "second"));
        settle(&mut world);
        assert_eq!(used(&world, &a, &id), Some(2));
        assert!(!send_unaware_of_usage(&mut world, &c, &a, "a third"));
        // Lost once more, before any update.
        let again = lost_and_signed_again(&mut world, &a);
        assert_eq!(again.usage[&id].used, 2);
    }
}

/// Only what the contract would keep is signed again: nothing for an unused
/// invite, a revoked one, or one past its expiry.
#[test]
fn an_inbox_signed_again_carries_only_live_uses() {
    let (mut world, a, c, id) = with_invite(2);
    assert!(lost_and_signed_again(&mut world, &a).usage.is_empty());
    assert!(world.send(&c, &a, "first").1);
    settle(&mut world);
    let mut revoked = world.clone();
    revoked.change(
        &a,
        OwnerChange::Revoke {
            pass_id: freenet_mail_protocol::PassId(*id),
        },
    );
    let again = lost_and_signed_again(&mut revoked, &a);
    assert!(again.revoked.contains_key(&id));
    assert!(again.usage.is_empty());
    // Of an epoch no longer admitted.
    let mut bumped = world.clone();
    bumped.change(&a, OwnerChange::BumpEpoch { emergency: true });
    assert!(
        lost_and_signed_again(&mut bumped, &a).usage.is_empty(),
        "bumped"
    );
    // Past its expiry, before any prune has seen the ledger entry.
    let expiry = world.ledger(&a, &id[..]).max_expiry;
    world.advance(expiry + 3 * DAY - world.env.now.unwrap());
    edit_record(&mut world, &a, |rec| {
        rec.max_owner_time = expiry + 3 * DAY;
    });
    let again = lost_and_signed_again(&mut world, &a);
    assert!(again.usage.is_empty());
}

/// A message signed with `pass` whose ciphertext nobody can open.
fn junk_by(world: &World, a: &Addr, pass: &w::Pass, n: u8) -> (w::B32, w::Message) {
    use ed25519_dalek::Signer as _;
    let sent_time = v2::sent_time_for(
        world.env.now.unwrap(),
        world.state(a).time.owner_time,
        w::QUARANTINE_FORWARD,
    );
    let ciphertext = vec![n; w::CIPHERTEXT_SIZES[0]];
    let hash = *blake3::hash(&ciphertext).as_bytes();
    let sig = ed25519_dalek::SigningKey::from_bytes(&pass.pass_sk)
        .sign(&w::admit_bytes(&a.0, sent_time, &hash));
    let id = w::message_id(&a.0, &hash, sent_time, w::KIND_PASS, &pass.cert.pass_id[..]);
    let m = w::Message {
        ciphertext: ByteBuf::from(ciphertext),
        sent_time,
        admission: w::Admission::Pass {
            cert: pass.cert.clone(),
            msg_sig: ByteArray::new(sig.to_bytes()),
        },
    };
    (ByteArray::new(id), m)
}

/// Put `m` in `a`'s inbox if the contract admits it.
fn deliver(world: &mut World, a: &Addr, (id, m): (w::B32, w::Message)) -> bool {
    let delta = InboxDelta {
        messages: [(id, m)].into(),
        ..InboxDelta::default()
    };
    world.publish(a, &w::encode(&delta));
    w::delivered(&world.state(a), &id)
}

/// A message that does not open was still admitted by the invite, so it is
/// one of its uses: an invite cannot send such messages without end.
#[test]
fn an_invites_use_is_counted_for_mail_that_does_not_open() {
    let mut world = World::new();
    let a = world.identity("alice");
    let invite = world.issue(&a, None, Some(2));
    let id = invite.cert.pass_id;
    for n in 1..=2 {
        let junk = junk_by(&world, &a, &invite, n);
        assert!(deliver(&mut world, &a, junk));
        settle(&mut world);
        assert!(world.state(&a).messages.is_empty());
        assert_eq!(used(&world, &a, &id), Some(n));
    }
    let junk = junk_by(&world, &a, &invite, 3);
    assert!(!deliver(&mut world, &a, junk), "the invite is spent");
    assert!(world.inbound(&a).is_empty());
    assert_eq!(world.ledger(&a, &id[..]).contact, None, "nobody known");
}

/// A page's state is not the contract's: one message under many ids is not
/// many uses, nor is one beside the count it is in already, which that
/// state's own tombstones or time say is gone.
#[test]
fn a_page_cannot_count_one_message_as_many_uses() {
    let mut world = World::new();
    let a = world.identity("alice");
    let d = world.identity("dave");
    let invite = world.issue(&a, None, Some(5));
    let id = invite.cert.pass_id;
    let (real, m) = junk_by(&world, &a, &invite, 1);
    let honest = world.inboxes[&a].clone();
    let mut st = world.state(&a);
    st.messages.insert(real, m.clone());
    for n in 0..3 {
        st.messages.insert(ByteArray::new([n; 32]), m.clone());
    }
    world.inboxes.insert(a, w::encode(&st));
    let u = world.update(&a, OwnerChange::Drain).unwrap();
    let delta: InboxDelta = w::decode(&u.update.unwrap()).unwrap();
    assert_eq!(delta.usage[&id].used, 1);

    for later in [3600, 3 * DAY] {
        let mut world = world.clone();
        world.inboxes.insert(a, honest.clone());
        assert!(deliver(&mut world, &a, (real, m.clone())));
        world.advance(later);
        settle(&mut world);
        assert_eq!(used(&world, &a, &id), Some(1));
        assert!(world.send(&d, &a, "dave's").1);
        let mut st = world.state(&a);
        st.messages.insert(real, m.clone());
        world.inboxes.insert(a, w::encode(&st));
        let u = world.update(&a, OwnerChange::Drain).unwrap();
        let delta: InboxDelta = w::decode(&u.update.unwrap()).unwrap();
        assert_eq!(delta.usage[&id].used, 1, "{later} s later");
    }
}

/// How a ledger entry can fail its delegate.
const LEDGER_FAULTS: [&str; 3] = ["reads as absent", "does not decode", "refuses a write"];

/// Make the ledger entry of `id` fail. Returns its whole bytes, for
/// [`mend_ledger`].
fn break_ledger(world: &mut World, a: &Addr, id: &w::B16, fault: &str) -> Vec<u8> {
    let whole = ledger_bytes(world, a, id).clone();
    let at = v2::item(freenet_mail_protocol::ItemKind::PassLedger, a, &id[..]);
    let key = crate::store::Space::new(&mut world.env, Origin([PROD; 32]))
        .full_key(&crate::store::item_rel(&at));
    let key = String::from_utf8(key).unwrap();
    match fault {
        "reads as absent" => world.env.faults = Some(Faults::blind(&key)),
        "does not decode" => ledger_bytes(world, a, id).truncate(whole.len() - 1),
        _ => world.env.fail_keys_containing = Some(key),
    }
    whole
}

fn mend_ledger(world: &mut World, a: &Addr, id: &w::B16, fault: &str, whole: Vec<u8>) {
    world.env.faults = None;
    world.env.fail_keys_containing = None;
    if fault == "does not decode" {
        *ledger_bytes(world, a, id) = whole;
    }
}

/// A count needs nothing from the invite's ledger entry: however that fails,
/// the message is stored and leaves with its count, a later one is refused,
/// and the time moves on.
#[test]
fn an_invites_use_is_counted_whatever_its_ledger_entry_does() {
    for fault in LEDGER_FAULTS {
        let (mut world, a, c, id) = with_invite(1);
        assert!(world.send(&c, &a, "by invite").1);
        let whole = break_ledger(&mut world, &a, &id, fault);
        settle(&mut world);
        assert_eq!(texts(&world.inbound(&a)), ["by invite"], "{fault}");
        assert!(world.state(&a).messages.is_empty(), "{fault}");
        assert_eq!(used(&world, &a, &id), Some(1), "{fault}");
        world.advance(3 * DAY);
        settle(&mut world);
        let behind = world.env.now.unwrap() - world.state(&a).time.owner_time;
        assert!(behind < DAY, "{fault}");
        assert!(
            !send_unaware_of_usage(&mut world, &c, &a, "second"),
            "{fault}"
        );
        // Nor does it wait for the entry to be known to a later republish.
        mend_ledger(&mut world, &a, &id, fault, whole);
        let again = lost_and_signed_again(&mut world, &a);
        assert_eq!(again.usage[&id].used, 1, "{fault}");
    }
}

/// Many invites whose ledger entries all fail never keep other mail waiting,
/// nor stop the time.
#[test]
fn broken_ledger_entries_hold_no_other_mail_up() {
    let (mut world, a, c, _) = with_invite(1);
    for n in 0..16 {
        let invite = world.issue(&a, None, Some(2));
        for m in 0..2 {
            let junk = junk_by(&world, &a, &invite, 2 * n + m);
            assert!(deliver(&mut world, &a, junk));
        }
    }
    assert!(world.send(&c, &a, "carol's").1);
    // Every write to the pass ledger is refused.
    let at = v2::item(freenet_mail_protocol::ItemKind::PassLedger, &a, &[1; 16]);
    let key = crate::store::Space::new(&mut world.env, Origin([PROD; 32]))
        .full_key(&crate::store::item_rel(&at));
    let key = String::from_utf8(key).unwrap();
    let (ledger, _) = key.rsplit_once('/').unwrap();
    world.env.fail_keys_containing = Some(format!("{ledger}/"));
    settle(&mut world);
    assert_eq!(texts(&world.inbound(&a)), ["carol's"]);
    assert!(world.state(&a).messages.is_empty());
    world.advance(3 * DAY);
    settle(&mut world);
    assert!(world.env.now.unwrap() - world.state(&a).time.owner_time < DAY);
}

/// The update that counted a message is lost, and the invite's ledger entry
/// fails when its tombstone goes out again: the count goes with it, not
/// later, when it could take the place of a message that came since.
#[test]
fn a_count_is_never_later_than_its_tombstone() {
    let (mut world, a, c, id) = with_invite(1);
    assert!(world.send(&c, &a, "first").1);
    world.update(&a, OwnerChange::Drain).unwrap();
    let fault = "reads as absent";
    let whole = break_ledger(&mut world, &a, &id, fault);
    settle(&mut world);
    assert!(world.state(&a).messages.is_empty());
    assert_eq!(used(&world, &a, &id), Some(1));
    assert!(!send_unaware_of_usage(&mut world, &c, &a, "second"));
    mend_ledger(&mut world, &a, &id, fault, whole);
    assert!(settle(&mut world).is_empty());
}

/// Lost, late and stale updates, from the jobs and from a page, in any order:
/// an invite's count never passes the number of its messages that left the
/// inbox, and no message it was entitled to is lost.
fn mixed_updates_run(seed: u64, max: u8) -> Result<(), String> {
    let (mut world, a, c, id) = with_invite(max);
    let d = world.identity("dave");
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut roll = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 20) % n
    };
    let mut sent: BTreeMap<w::B32, String> = BTreeMap::new();
    let mut copy = (world.env.now.unwrap(), world.inboxes[&a].clone());
    let mut late: Option<Vec<u8>> = None;
    let held = |world: &World| {
        let by_pass = |m: &&w::Message| matches!(m.admission, w::Admission::Pass { .. });
        world.state(&a).messages.values().filter(by_pass).count()
    };
    for step in 0..24 {
        let now = world.env.now.unwrap();
        // A page's copy is at most a day old.
        if now > copy.0 + DAY {
            copy = (now, world.inboxes[&a].clone());
        }
        let change = match roll(2) {
            0 => OwnerChange::Drain,
            _ => OwnerChange::AdvanceTime,
        };
        if roll(4) == 0 {
            world.send(&d, &a, &format!("dave {step:02}"));
        }
        let real = world.inboxes[&a].clone();
        match roll(8) {
            0 | 1 if held(&world) < 2 => {
                let text = format!("mail {step:02}");
                let before: BTreeSet<_> = world.state(&a).messages.into_keys().collect();
                if send_unaware_of_usage(&mut world, &c, &a, &text) {
                    let mut after = world.state(&a).messages.into_keys();
                    let new = after.find(|m| !before.contains(m)).unwrap();
                    sent.insert(new, text);
                }
            }
            0..=2 => {
                run(&mut world, PAGE);
            }
            // The network loses it, or gets it later.
            3 => {
                let u = world.update(&a, change).unwrap();
                late = u.update.map(ByteBuf::into_vec).or(late);
            }
            4 => {
                if let Some(delta) = late.take() {
                    world.publish(&a, &delta);
                }
            }
            // A page whose copy is old, or has an update nobody else got.
            5 => {
                world.inboxes.insert(a, copy.1.clone());
                let u = world.update(&a, change).unwrap();
                if let Some(delta) = u.update {
                    world.publish(&a, &delta);
                    copy.1 = world.inboxes[&a].clone();
                    world.inboxes.insert(a, real);
                    if roll(2) == 0 {
                        world.publish(&a, &delta);
                    }
                } else {
                    world.inboxes.insert(a, real);
                }
            }
            6 => {
                let u = drain_some(&mut world, &a, roll(3) as usize);
                if let Some(delta) = u.update {
                    world.publish(&a, &delta);
                }
            }
            _ => copy = (now, real),
        }
        let st = world.state(&a);
        let left = sent
            .keys()
            .filter(|m| !st.messages.contains_key(*m))
            .count();
        let count = used(&world, &a, &id).unwrap_or(0);
        if usize::from(count) > left {
            return Err(format!("step {step}: counted {count}, {left} left"));
        }
        world.advance(roll(10) * 3600);
    }
    settle(&mut world);
    let want: Vec<_> = sent
        .into_values()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut got = texts(&world.inbound(&a));
    got.retain(|text| text.starts_with("mail"));
    if want.len() <= usize::from(max) && got != want {
        return Err(format!("sent {want:?}, stored {got:?}"));
    }
    Ok(())
}

/// `MIXED_SEEDS` runs from `MIXED_FROM`, with an invite soon spent and one
/// that is not.
#[test]
fn lost_late_and_stale_updates_never_count_too_many_or_lose_mail() {
    let from = env_or("MIXED_FROM", 1);
    let failures: Vec<String> = (from..from + env_or("MIXED_SEEDS", 30))
        .flat_map(|seed| [(seed, 3), (seed, 40)])
        .filter_map(|(seed, max)| {
            let run = mixed_updates_run(seed, max);
            run.err().map(|e| format!("seed {seed}, for {max}: {e}"))
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A takeover days after the inbox last moved its time: mail that waited,
/// and the revocation and usage entry near their end, are all still in the
/// state it returns, which the contract accepts as a PUT. The time moves only
/// with the drains that follow, so the restored node gets the mail.
#[test]
fn a_takeover_keeps_what_waited_longer_than_the_window() {
    let (mut world, mut other, a, b) = alice_on_two_nodes();
    let c = world.identity_in("carol", BOB_NODE);
    let invite = world.issue(&a, None, Some(3));
    world
        .call_as(
            &c,
            Op::HoldPass {
                addr: c,
                pass: invite.clone(),
            },
        )
        .unwrap();
    assert!(world.send(&c, &a, "by invite").1);
    world.change(&a, OwnerChange::Drain);
    world.change(
        &a,
        OwnerChange::Revoke {
            pass_id: freenet_mail_protocol::PassId(*invite.cert.pass_id),
        },
    );
    // Both entries go at the invite's expiry plus the window: stop just short.
    let gone_at = invite.cert.expiry + w::WINDOW_BACK;
    while world.state(&a).time.owner_time + 5 * DAY < gone_at {
        assert!(world.env.now.unwrap() < gone_at, "the inbox's time stopped");
        world.advance(DAY);
        world.change(&a, OwnerChange::AdvanceTime);
    }
    let (waiting, landed) = world.send(&b, &a, "waiting");
    assert!(landed);
    let before = world.state(&a);
    assert!(before.revoked.contains_key(&invite.cert.pass_id));
    assert!(before.usage.contains_key(&invite.cert.pass_id));

    // Alice's first node is gone; she restores on another days later.
    world.advance(6 * DAY);
    let now = world.env.now.unwrap();
    assert!(now > waiting.sent_time + w::WINDOW_BACK && now > gone_at);
    other.now = world.env.now;
    let Ok(Reply::InboxV2State(taken)) = call(
        &mut other,
        PROD,
        Op::CreateInboxV2 {
            addr: a,
            ghost_master: Hash32(world.master),
            existing: Some(ByteBuf::from(world.inboxes[&a].clone())),
        },
    ) else {
        panic!("take over");
    };
    assert!(
        freenet_email_inbox_v2::is_valid(&Rules::V1, &world.params(&a), &taken),
        "the node refuses the PUT"
    );
    let merged = apply(
        &Rules::V1,
        &world.params(&a),
        &world.inboxes[&a],
        vec![UpdateData::State(
            WrappedState::new(taken.into_vec()).into(),
        )],
    )
    .expect("the contract accepts the taken-over state");
    world.inboxes.insert(a, merged);
    let after = world.state(&a);
    assert_eq!(after.owner.version, before.owner.version + 1);
    assert_eq!(after.messages, before.messages);
    assert_eq!(after.revoked, before.revoked);
    assert_eq!(after.usage, before.usage);
    assert_eq!(after.time.owner_time, before.time.owner_time);

    // The restored node's own runs drain it, then move the time.
    world.env = other;
    assert_eq!(world.record(&a).max_owner_time, before.time.owner_time);
    settle(&mut world);
    assert_eq!(texts(&world.inbound(&a)), ["waiting"]);
    assert!(world.state(&a).time.owner_time > before.time.owner_time);
}

/// An inbox taken over counts the uses of the invites that came with it,
/// though the delegate has no ledger entry for them.
#[test]
fn a_takeover_counts_the_invites_it_took_over() {
    let (mut world, mut other, a, _) = alice_on_two_nodes();
    let c = world.identity_in("carol", BOB_NODE);
    let pass = world.issue(&a, None, Some(1));
    let id = pass.cert.pass_id;
    world.call_as(&c, Op::HoldPass { addr: c, pass }).unwrap();
    let taken = call(
        &mut other,
        PROD,
        Op::CreateInboxV2 {
            addr: a,
            ghost_master: Hash32(world.master),
            existing: Some(ByteBuf::from(world.inboxes[&a].clone())),
        },
    );
    assert!(matches!(taken, Ok(Reply::InboxV2State(_))));
    assert!(world.send(&c, &a, "by invite").1);
    other.now = world.env.now;
    let first = std::mem::replace(&mut world.env, other);
    settle(&mut world);
    assert_eq!(texts(&world.inbound(&a)), ["by invite"]);
    assert_eq!(used(&world, &a, &id), Some(1));
    world.env = first;
    assert!(!send_unaware_of_usage(&mut world, &c, &a, "a second"));
}

/// Decision 25, a higher version: another node signed past this one. The
/// delegate notes it before its own drain signs past it, so a background
/// drain that runs first (every tab closed) does not hide it, and a later
/// version of its own never clears it.
#[test]
fn a_higher_owner_version_from_another_node_is_kept_through_a_background_drain() {
    let (mut world, mut other, a, b) = alice_on_two_nodes();
    world.send(&b, &a, "before");
    run(&mut world, Trigger::NodeStarted);
    assert_eq!(texts(&world.inbound(&a)), ["before"]);
    assert_eq!(world.record(&a).foreign_seen, None, "its own versions");

    other_node_signs(&mut world, &mut other, &a);
    let theirs = world.state(&a).owner.version;
    assert!(theirs > world.record(&a).max_version);
    world.send(&b, &a, "after");
    // The node's own run drains first and signs past the other version.
    run(&mut world, Trigger::NodeStarted);
    assert_eq!(texts(&world.inbound(&a)).len(), 2, "drained");
    let rec = world.record(&a);
    assert!(rec.max_version > theirs, "signed past it");
    assert_eq!(rec.foreign_seen.map(|f| f.version), Some(theirs));
    // More of its own versions leave it as it is.
    world.send(&b, &a, "later");
    settle(&mut world);
    assert_eq!(
        world.record(&a).foreign_seen.map(|f| f.version),
        Some(theirs)
    );
}

/// Decision 25, the same version: both nodes signed one version number
/// with different records (this node's never landed). Seen as well.
#[test]
fn the_same_owner_version_with_other_bytes_is_another_nodes() {
    let (mut world, mut other, a, _) = alice_on_two_nodes();
    // This node signs version 2; its update is lost.
    let lost = world
        .update(
            &a,
            OwnerChange::SetQuarantine(w::QuarantineMode::RequireGhost { min_usd: None }),
        )
        .unwrap();
    let lost: InboxDelta = w::decode(&lost.update.unwrap()).unwrap();
    let mine = lost.owner.unwrap().version;
    // The other node, reading version 1, signs version 2 too.
    other_node_signs(&mut world, &mut other, &a);
    assert_eq!(world.state(&a).owner.version, mine);
    assert_eq!(world.record(&a).foreign_seen, None);
    world.update(&a, OwnerChange::Drain).unwrap();
    assert_eq!(world.record(&a).foreign_seen.map(|f| f.version), Some(mine));
}

/// Decision 25 on the node that took the inbox over: its takeover's version
/// never landed, and the first node signed the same version number with
/// another record. The taking-over node sees it, from the record it signed
/// when it took over.
#[test]
fn a_takeover_sees_the_same_version_signed_by_the_first_node() {
    let (mut world, mut other, a, _) = alice_on_two_nodes();
    // The takeover signs version 2; its PUT never lands.
    let Ok(Reply::InboxV2State(taken)) = call(
        &mut other,
        PROD,
        Op::CreateInboxV2 {
            addr: a,
            ghost_master: Hash32(world.master),
            existing: Some(ByteBuf::from(world.inboxes[&a].clone())),
        },
    ) else {
        panic!("take over");
    };
    let taken: w::InboxState = w::decode(&taken).unwrap();
    // The first node signs version 2 as well, and that one lands.
    world.change(
        &a,
        OwnerChange::SetQuarantine(w::QuarantineMode::RequireGhost { min_usd: None }),
    );
    assert_eq!(world.state(&a).owner.version, taken.owner.version);
    let ui_entropy = world.entropy();
    call(
        &mut other,
        PROD,
        Op::UpdateInboxV2 {
            addr: a,
            state: ByteBuf::from(world.inboxes[&a].clone()),
            change: OwnerChange::Drain,
            ui_entropy,
        },
    )
    .unwrap();
    let Ok(Reply::Item(Some(item))) = call(
        &mut other,
        PROD,
        Op::GetItem {
            item: freenet_mail_protocol::ItemRef {
                kind: freenet_mail_protocol::ItemKind::InboxV2,
                owner: Some(a),
                id: Vec::new(),
            },
        },
    ) else {
        panic!("record");
    };
    let rec: v2::InboxRecord = freenet_mail_protocol::from_cbor(&item.body).unwrap();
    assert_eq!(
        rec.foreign_seen.map(|f| f.version),
        Some(taken.owner.version)
    );
}
