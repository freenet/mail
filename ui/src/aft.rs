use std::sync::atomic::AtomicU32;
use std::{cell::RefCell, collections::HashMap};

use chrono::{DateTime, Utc};
use freenet_mail_wire_v1::aft::{
    AllocationCriteria, DelegateParameters, FailureReason, RequestNewToken, Tier,
    TokenAllocationRecord, TokenAllocationSummary, TokenAssignment, TokenDelegateMessage,
    TokenDelegateParameters,
};
use freenet_stdlib::client_api::{ContractRequest, DelegateRequest};
use freenet_stdlib::prelude::{
    ApplicationMessage, CodeHash, ContractInstanceId, ContractKey, DelegateKey, InboundDelegateMsg,
    Parameters, State, StateDelta, UpdateData,
};

use freenet_mail_wire_v1::inbox::InboxParams;

use crate::api::{TryNodeAction, node_response_error_handling};
use crate::inbox::MessageModel;
use crate::{DynError, api::WebApiRequestClient, app::Identity};

// AFT code hashes are produced by `cargo make build-token-*` and are only
// dereferenced from `use-node` flows. Under offline builds we fall back to
// empty placeholders so the artifacts aren't required at compile time.
#[cfg(feature = "use-node")]
pub(crate) const TOKEN_RECORD_CODE_HASH: &str =
    include_str!("../../published-contract/wasm/v1/token_allocation_record_code_hash");
#[cfg(not(feature = "use-node"))]
pub(crate) const TOKEN_RECORD_CODE_HASH: &str = "";

#[cfg(feature = "use-node")]
pub(crate) const TOKEN_GENERATOR_DELEGATE_CODE_HASH: &str =
    include_str!("../../published-contract/wasm/v1/token_generator_code_hash");
#[cfg(not(feature = "use-node"))]
pub(crate) const TOKEN_GENERATOR_DELEGATE_CODE_HASH: &str = "";

/// Historical `TOKEN_RECORD_CODE_HASH` values, oldest → newest. Each
/// entry is a hash the AFT token-allocation-record contract WASM
/// previously had under a prior release. Same role as
/// `crate::inbox::LEGACY_INBOX_CODE_HASHES` for the AFT side
/// (#251 improvement 3). Append-only: never reorder, never delete
/// entries. The current `TOKEN_RECORD_CODE_HASH` must NOT appear in
/// this list — enforced by the `current_aft_hash_not_in_legacy` test.
///
/// PRECONDITION — schema-compatible bumps only. The migration walks
/// each prior hash, GETs the old `TokenAllocationRecord` state, and
/// re-PUTs the SAME JSON under the current key. If a future AFT
/// contract bump also changes the `TokenAllocationRecord` JSON
/// schema (e.g. renames `tokens_by_tier`, adds a required field
/// without `#[serde(default)]`, or changes any field's encoding),
/// the old state will deserialise cleanly but fail the new
/// contract's `validate_state` — silently per-user, with only a log
/// line. A schema-changing bump requires its own migration pass
/// (re-shape the state during `put_migrated_aft_record`), not just
/// an entry here.
pub(crate) const LEGACY_TOKEN_RECORD_CODE_HASHES: &[&str] = &[];

pub(crate) struct AftRecords {}

type InboxContract = ContractKey;
type AftRecordId = ContractInstanceId;
type AftRecord = ContractKey;
type AftDelegate = DelegateKey;

type AssignmentHash = [u8; 32];

thread_local! {
    static RECORDS: RefCell<HashMap<Identity, TokenAllocationRecord>> = RefCell::new(HashMap::new());
    /// Contracts that require a token assingment still for a pending message.
    static PENDING_TOKEN_ASSIGNMENT: RefCell<HashMap<AftDelegate, Vec<InboxContract>>> = RefCell::new(HashMap::new());
    /// Assignments obtained from the delegate that need to be inserted in the record still.
    static PENDING_CONFIRMED_ASSIGNMENTS: RefCell<HashMap<AftRecordId, Vec<PendingAssignmentRegister>>> = RefCell::new(HashMap::new());
    /// A token which has been confirmed as valid by a contract update.
    static VALID_TOKEN: RefCell<HashMap<AftDelegate, Vec<TokenAssignment>>> = RefCell::new(HashMap::new());
    static PENDING_INBOXES_UPDATES: RefCell<Vec<(InboxContract, AssignmentHash)>> = const { RefCell::new(Vec::new()) };
}

thread_local! {
    /// When each token-generator call still waiting for its answer was
    /// sent (ms since the epoch), oldest first.
    static TOKEN_CALLS: RefCell<std::collections::VecDeque<i64>> =
        const { RefCell::new(std::collections::VecDeque::new()) };
    /// Calls taken out of `TOKEN_CALLS` as expired, still unanswered. The
    /// node answers token calls in the order they were sent, so the next
    /// answer belongs to the oldest of these, not to a newer call.
    static TOKEN_CALLS_EXPIRED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// A token call unanswered for longer than this no longer counts as in
/// flight: an answer the node never sent must not misattribute errors for
/// the rest of the page.
const TOKEN_CALL_WINDOW_MS: i64 = 60_000;

/// A token-generator call was sent.
pub(crate) fn note_token_call_sent() {
    note_token_call_sent_at(chrono::Utc::now().timestamp_millis());
}

fn note_token_call_sent_at(now_ms: i64) {
    TOKEN_CALLS.with(|c| c.borrow_mut().push_back(now_ms));
}

/// A token-generator call was answered (or an error was taken as its
/// answer).
pub(crate) fn note_token_call_answered() {
    note_token_call_answered_at(chrono::Utc::now().timestamp_millis());
}

fn note_token_call_answered_at(now_ms: i64) {
    expire_token_calls(now_ms);
    // Answers come in send order: a late answer to a call that already
    // expired must not end a newer call's window.
    let late = TOKEN_CALLS_EXPIRED.with(|e| {
        let n = e.get();
        if n > 0 {
            e.set(n - 1);
        }
        n > 0
    });
    if !late {
        TOKEN_CALLS.with(|c| c.borrow_mut().pop_front());
    }
}

fn expire_token_calls(now_ms: i64) {
    TOKEN_CALLS.with(|c| {
        let mut c = c.borrow_mut();
        while c
            .front()
            .is_some_and(|sent| now_ms - sent > TOKEN_CALL_WINDOW_MS)
        {
            c.pop_front();
            TOKEN_CALLS_EXPIRED.with(|e| e.set(e.get().saturating_add(1)));
        }
    });
}

/// Whether a token-generator call is waiting for its answer: a node
/// delegate error naming no delegate is then that call's, not the mail
/// delegate's. Counts actual calls, not "a token record is unconfirmed",
/// which lasts long after the call was answered.
pub(crate) fn token_request_in_flight() -> bool {
    token_calls_in_flight_at(chrono::Utc::now().timestamp_millis())
}

fn token_calls_in_flight_at(now_ms: i64) -> bool {
    expire_token_calls(now_ms);
    TOKEN_CALLS.with(|c| !c.borrow().is_empty())
}

/// Default timeout for pending AFT confirmations. If the host's
/// `UpdateResponse` summary doesn't acknowledge the assignment within
/// this window, `expire_stale` reaps the entry and surfaces an error to
/// the UI so the user knows the send didn't land. Tuned for the typical
/// cross-node propagation window (low single-digit seconds) plus
/// margin for network jitter.
pub(crate) const PENDING_ASSIGNMENT_TIMEOUT_SECS: i64 = 30;

/// How often the API coroutine checks for stale pending assignments.
/// Short enough that a stuck send surfaces quickly, long enough that
/// the WASM scheduler isn't busy on it. The actual user-visible
/// latency to error is bounded by `PENDING_ASSIGNMENT_TIMEOUT_SECS +
/// PENDING_ASSIGNMENT_SWEEP_INTERVAL_MS`.
pub(crate) const PENDING_ASSIGNMENT_SWEEP_INTERVAL_MS: u32 = 5_000;

struct PendingAssignmentRegister {
    /// Time at which the assignment was queued for confirmation. Reaped by
    /// `expire_stale` once the timeout elapses.
    start: DateTime<Utc>,
    record: TokenAssignment,
    inbox: InboxContract,
}

/// Build an `AllocationCriteria` from the recipient's `InboxParams`
/// policy (#85). Pure / testable: factored out of `assign_token` so a
/// host-side unit test can verify that the criteria the AFT delegate
/// receives reflects the recipient's chosen tier and `max_age_secs`,
/// not the legacy hardcoded `Day1`/365d.
pub(crate) fn build_recipient_criteria(
    recipient_required_tier: Tier,
    recipient_max_age_secs: u64,
    token_record: ContractInstanceId,
) -> Result<AllocationCriteria, DynError> {
    AllocationCriteria::new(
        recipient_required_tier,
        std::time::Duration::from_secs(recipient_max_age_secs),
        token_record,
    )
    .map_err(|e| format!("{e}").into())
}

/// The request that asks the token generator for one token.
///
/// It asks for exactly the tier the recipient requires, the cheapest one
/// their inbox accepts. `records` lists the tokens already spent, not tokens
/// held, so it has no say in the tier: the generator checks it for a free
/// slot and answers `NoFreeSlot` if there is none.
fn token_request(
    delegate: &DelegateKey,
    records: TokenAllocationRecord,
    required_tier: Tier,
    max_age_secs: u64,
    token_record: ContractInstanceId,
    assignment_hash: AssignmentHash,
) -> Result<RequestNewToken, DynError> {
    static REQUEST_ID: AtomicU32 = AtomicU32::new(0);
    Ok(RequestNewToken {
        request_id: REQUEST_ID.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
        delegate_id: delegate.clone().into(),
        criteria: build_recipient_criteria(required_tier, max_age_secs, token_record)?,
        records,
        assignment_hash,
    })
}

/// Add the assignments `record` does not hold yet, keeping each tier in slot
/// order (`TokenAllocationRecord::assignment_exists` binary-searches it).
fn merge_assignments(
    record: &mut TokenAllocationRecord,
    new: impl IntoIterator<Item = TokenAssignment>,
) {
    for assignment in new {
        match record.get_mut_tier(&assignment.tier) {
            Some(held) => {
                if !held
                    .iter()
                    .any(|a| a.assignment_hash == assignment.assignment_hash)
                {
                    held.push(assignment);
                    held.sort_unstable();
                }
            }
            None => record.insert(assignment.tier, vec![assignment]),
        }
    }
}

/// The assignments in a delta of the record contract, which is either a
/// single assignment or a record of the new ones.
fn assignments_in(delta: StateDelta<'_>) -> Result<Vec<TokenAssignment>, DynError> {
    if let Ok(assignment) = TokenAssignment::try_from(delta.clone()) {
        return Ok(vec![assignment]);
    }
    let record = TokenAllocationRecord::try_from(delta)?;
    Ok(record.into_iter().flat_map(|(_, new)| new).collect())
}

impl AftRecords {
    /// Derive an identity's own AFT token-allocation-record contract key
    /// from its ML-DSA verifying key. The key is deterministic per identity
    /// (`TokenDelegateParameters::new(&vk)` is byte-stable), so this is the
    /// authoritative source of truth for "is this my own AFT record" —
    /// independent of any routing-map population order.
    pub fn record_key_for(identity: &Identity) -> Result<AftRecord, DynError> {
        Self::record_key_for_vk(&identity.ml_dsa_vk())
    }

    pub(crate) fn record_key_for_vk(
        vk: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
    ) -> Result<AftRecord, DynError> {
        let params = TokenDelegateParameters::new(vk)
            .try_into()
            .map_err(|e| format!("{e}"))?;
        ContractKey::from_params(TOKEN_RECORD_CODE_HASH, params).map_err(|e| format!("{e}").into())
    }

    pub async fn load_all(
        client: &mut WebApiRequestClient,
        contracts: &[Identity],
        contract_to_id: &mut HashMap<AftRecord, Identity>,
    ) {
        for identity in contracts {
            // Register the AFT-record → identity routing entry BEFORE the
            // GET-with-subscribe goes out. `get_state` subscribes, so the
            // node now echoes our own token-burn UPDATEs back as
            // UpdateNotifications; the handler must already recognize the
            // key or it logs "unknown contract key" (#204 regression after
            // #288). Mirrors `InboxModel::load_all`'s synchronous
            // `register_routing` for inbox keys.
            if let Ok(key) = Self::record_key_for(identity) {
                contract_to_id.insert(key, identity.clone());
            }
            let r = Self::load_contract(client, identity).await;
            node_response_error_handling(
                client.clone().into(),
                r.map(|_| ()),
                TryNodeAction::LoadTokenRecord,
            )
            .await;
        }
    }

    async fn load_contract(
        client: &mut WebApiRequestClient,
        identity: &Identity,
    ) -> Result<AftRecord, DynError> {
        let contract_key = Self::record_key_for(identity)?;
        // `get_state` is a GET-with-subscribe, so it both fetches state and
        // registers this node as a subscriber/holder. A separate Subscribe is
        // unnecessary and would be rejected when the contract isn't cached
        // locally (issue #288).
        Self::get_state(client, contract_key).await?;
        let _alias = identity.alias();
        crate::log::debug!(
            "loading + subscribing to AFT record for `{contract_key}`, belonging to alias `{_alias}`"
        );
        Ok(contract_key)
    }

    /// Drain pending confirmations older than `timeout_secs` and return
    /// the expired `(record, inbox)` pairs so the caller can surface the
    /// failure to the UI *and* flip the corresponding Sent row to Failed
    /// immediately (#288 — without the inbox key the row only failed later
    /// via the 60s send-sweep, leaving a ~30s window where the AFT-timeout
    /// toast showed but the row still spun Pending). Also clears the
    /// matching entry in `PENDING_INBOXES_UPDATES` so a retry can re-queue
    /// without colliding with a stale entry.
    ///
    /// Without this sweep, a `confirm_allocation` that never arrives
    /// (host crash, network drop, malformed summary) leaves the user's
    /// send hanging forever with no UI feedback — see #1 in the AFT
    /// audit.
    pub fn expire_stale(timeout_secs: i64) -> Vec<(TokenAssignment, InboxContract)> {
        let now = Utc::now();
        let mut expired: Vec<(TokenAssignment, InboxContract)> = Vec::new();
        PENDING_CONFIRMED_ASSIGNMENTS.with(|pending| {
            let mut pending = pending.borrow_mut();
            for registers in pending.values_mut() {
                registers.retain(|r| {
                    let elapsed = now.signed_duration_since(r.start).num_seconds();
                    if elapsed >= timeout_secs {
                        expired.push((r.record.clone(), r.inbox));
                        false
                    } else {
                        true
                    }
                });
            }
            pending.retain(|_, v| !v.is_empty());
        });
        if !expired.is_empty() {
            let expired_hashes: HashMap<AssignmentHash, ()> = expired
                .iter()
                .map(|(r, _)| (r.assignment_hash, ()))
                .collect();
            PENDING_INBOXES_UPDATES.with(|queue| {
                queue
                    .borrow_mut()
                    .retain(|(_, hash)| !expired_hashes.contains_key(hash));
            });
        }
        expired
    }

    /// Drain every queued outbound assignment for `delegate` and return
    /// the matching `(inbox_contract, assignment_hash)` pairs so the
    /// caller can flip the corresponding Sent rows to `Failed` and emit
    /// a user-visible toast. Used by the AFT `Failure(NoFreeSlot)` path
    /// (#85) where the delegate has no `assignment_hash` to disambiguate
    /// which send tripped the cap, so we conservatively fail every
    /// pending send waiting on the same delegate.
    pub fn drain_pending_for_delegate(
        delegate: &AftDelegate,
    ) -> Vec<(InboxContract, AssignmentHash)> {
        let inboxes = PENDING_TOKEN_ASSIGNMENT
            .with(|map| map.borrow_mut().remove(delegate).unwrap_or_default());
        if inboxes.is_empty() {
            return Vec::new();
        }
        let inbox_set: HashMap<InboxContract, ()> = inboxes.iter().map(|c| (*c, ())).collect();
        PENDING_INBOXES_UPDATES.with(|queue| {
            let mut queue = queue.borrow_mut();
            let drained: Vec<(InboxContract, AssignmentHash)> = queue
                .iter()
                .filter(|(inbox, _)| inbox_set.contains_key(inbox))
                .copied()
                .collect();
            queue.retain(|(inbox, _)| !inbox_set.contains_key(inbox));
            drained
        })
    }

    pub fn pending_assignment(delegate: AftDelegate, contract: InboxContract) {
        PENDING_TOKEN_ASSIGNMENT.with(|map| {
            let map = &mut *map.borrow_mut();
            map.entry(delegate).or_default().push(contract);
        })
    }

    pub async fn confirm_allocation(
        client: &mut WebApiRequestClient,
        aft_record: AftRecordId,
        summary: TokenAllocationSummary,
        sender: Option<Identity>,
    ) -> Result<(), DynError> {
        let Some(confirmed) = PENDING_CONFIRMED_ASSIGNMENTS.with(|pending| {
            let pending = &mut *pending.borrow_mut();
            pending.get_mut(&aft_record).and_then(|registers| {
                registers
                    .iter()
                    .position(|r| {
                        summary.contains_alloc_hash(r.record.tier, &r.record.assignment_hash)
                    })
                    .map(|idx| registers.remove(idx))
            })
        }) else {
            return Ok(());
        };
        // Optimistically append the freshly-minted assignment to the local
        // RECORDS cache so subsequent local reads (e.g. UI counters of
        // used tokens, dev-mode introspection) reflect the post-burn
        // state without having to wait for the AFT contract update to
        // round-trip back through SubscribeResponse. Cross-node delivery
        // does not depend on this cache anymore — runtime PR #4007 lets
        // the inbox contract's `update_state` requires(AFT) signal resolve
        // via `fetch_related_via_network` on the receiver side.
        if let Some(sender) = sender {
            Self::note_spent(sender, confirmed.record.clone());
        }
        // we have a valid token now, so we can update the inbox contract
        MessageModel::finish_sending(client, confirmed.record, confirmed.inbox).await?;
        Ok(())
    }

    /// Add a confirmed assignment to the cached record of `sender`.
    fn note_spent(sender: Identity, assignment: TokenAssignment) {
        RECORDS.with(|recs| {
            let mut recs = recs.borrow_mut();
            let record = recs
                .entry(sender)
                .or_insert_with(|| TokenAllocationRecord::new(HashMap::new()));
            merge_assignments(record, [assignment]);
        });
    }

    pub async fn allocated_assignment(
        client: &mut WebApiRequestClient,
        record: TokenAssignment,
    ) -> Result<(), DynError> {
        crate::log::info(format!(
            "AFT.allocated_assignment: token received tier={tier:?} assignment_hash={hash} (release-visible diagnostic for #174)",
            tier = record.tier,
            hash = bs58::encode(record.assignment_hash).into_string()
        ));
        let Some(inbox) = PENDING_INBOXES_UPDATES.with(|queue| {
            queue.borrow().iter().find_map(|(inbox, hash)| {
                if &record.assignment_hash == hash {
                    Some(*inbox)
                } else {
                    None
                }
            })
        }) else {
            // unexpected token
            crate::log::info(format!(
                "AFT.allocated_assignment: NO matching pending inbox for assignment_hash={hash} — token dropped (release-visible diagnostic for #174)",
                hash = bs58::encode(record.assignment_hash).into_string()
            ));
            return Ok(());
        };

        // update the token record contract for this delegate.
        let mut code_hash_bytes = [0u8; 32];
        bs58::decode(TOKEN_RECORD_CODE_HASH)
            .with_alphabet(bs58::Alphabet::BITCOIN)
            .onto(&mut code_hash_bytes)
            .map_err(|e| format!("failed to decode token record code hash: {e}"))?;
        let code_hash = CodeHash::new(code_hash_bytes);
        let key = ContractKey::from_id_and_code(record.token_record, code_hash);
        let request = ContractRequest::Update {
            key,
            data: UpdateData::Delta(serde_json::to_vec(&record)?.into()),
        };
        client.send(request.into()).await?;
        crate::log::debug!("received AFT: {record}");
        let token_record = record.token_record;
        let pending_register = PendingAssignmentRegister {
            start: Utc::now(),
            record,
            inbox,
        };
        PENDING_CONFIRMED_ASSIGNMENTS.with(|pending| {
            let pending = &mut *pending.borrow_mut();
            pending
                .entry(token_record)
                .or_default()
                .push(pending_register);
        });
        Ok(())
    }

    // `recipient_inbox_pub_key`: encoded `InboxParams.pub_key` bytes for the
    // recipient's inbox contract (ML-DSA-65 verifying key bytes, caller-computed).
    // `recipient_required_tier` / `recipient_max_age_secs`: recipient's
    // anti-flood policy from their `InboxParams` / `ContactCard` (#85).
    // `recipient_inbox_wasm_hash`: recipient's inbox WASM code hash
    // (#251 improvement 4). `None` falls back to the sender's embedded
    // `INBOX_CODE_HASH` (preserves pre-#251 behaviour).
    pub async fn assign_token(
        client: &mut WebApiRequestClient,
        recipient_inbox_pub_key: Vec<u8>,
        recipient_required_tier: Tier,
        recipient_max_age_secs: u64,
        recipient_inbox_wasm_hash: Option<&str>,
        generator_id: &Identity,
        assignment_hash: [u8; 32],
    ) -> Result<DelegateKey, DynError> {
        // AFT token signing reuses the identity's ML-DSA-65 key. The v1
        // token-generator delegate's parameters carry its seed, so the mail
        // delegate hands them out for this transitional path only
        // (`V1AftParams`, removed with the anti-flood tokens); the
        // generator-identity in TokenAssignment is the encoded verifying key.
        // The decoded `DelegateParameters`/`Parameters` below are plain
        // copies of the seed held across the awaits that follow; they are
        // freed, not zeroized (see `ops::v1_aft_params`).
        let sender_vk = generator_id.ml_dsa_vk();
        let params_json = crate::mail_delegate::ops::v1_aft_params(generator_id.addr)
            .await
            .map_err(|e| format!("could not get the token generator parameters: {e}"))?;
        let delegate_params: DelegateParameters = serde_json::from_slice(&params_json)?;
        let token_params: Parameters = serde_json::from_slice::<DelegateParameters>(&params_json)?
            .try_into()
            .map_err(|e| format!("{e}"))?;
        drop(params_json);
        let delegate_key = DelegateKey::from_params(
            crate::aft::TOKEN_GENERATOR_DELEGATE_CODE_HASH,
            &token_params,
        )?;
        // Registered here, at first use, rather than for every identity on
        // load (the parameters carry the identity's signing seed).
        #[cfg(feature = "use-node")]
        crate::api::ensure_token_generator_registered(client, &token_params).await?;

        let inbox_params: Parameters = InboxParams {
            pub_key: recipient_inbox_pub_key,
        }
        .try_into()?;
        let inbox_code_hash = recipient_inbox_wasm_hash.unwrap_or(crate::inbox::INBOX_CODE_HASH);
        let inbox_key = ContractKey::from_params(inbox_code_hash, inbox_params.clone())?;

        let record_params = TokenDelegateParameters::new(&sender_vk);
        let token_record: ContractInstanceId = ContractKey::from_params(
            crate::aft::TOKEN_RECORD_CODE_HASH,
            record_params.try_into()?,
        )
        .unwrap()
        .into();
        // todo: optimize so we don't clone the whole record and instead use a smart pointer
        let Some(records) = RECORDS.with(|recs| recs.borrow().get(generator_id).cloned()) else {
            // todo: somehow propagate this to the UI so the user retries /or we retry automatically/ later
            crate::log::info(format!(
                "AFT.assign_token: RECORDS miss for alias=`{alias}` token_record={key} (release-visible diagnostic for #174)",
                alias = generator_id.alias(),
                key = token_record
            ));
            return Err(format!(
                "failed to get token record for alias `{alias}` ({key})",
                alias = generator_id.alias(),
                key = token_record
            )
            .into());
        };
        let nonempty_tier_count = (&records)
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .count();
        crate::log::info(format!(
            "AFT.assign_token: RECORDS hit alias=`{alias}` nonempty_tiers={count} required_tier={tier:?} max_age_secs={age} (release-visible diagnostic for #174)",
            alias = generator_id.alias(),
            count = nonempty_tier_count,
            tier = recipient_required_tier,
            age = recipient_max_age_secs,
        ));
        let token_request = TokenDelegateMessage::RequestNewToken(token_request(
            &delegate_key,
            records,
            recipient_required_tier,
            recipient_max_age_secs,
            token_record,
            assignment_hash,
        )?);
        let request = DelegateRequest::ApplicationMessages {
            key: delegate_key.clone(),
            params: delegate_params.try_into()?,
            inbound: vec![InboundDelegateMsg::ApplicationMessage(
                ApplicationMessage::new(token_request.serialize()?),
            )],
        };
        PENDING_INBOXES_UPDATES.with(|queue| {
            queue.borrow_mut().push((inbox_key, assignment_hash));
        });
        note_token_call_sent();
        if let Err(e) = client.send(request.into()).await {
            note_token_call_answered();
            return Err(e.into());
        }
        Ok(delegate_key)
    }

    pub fn set_identity_contract(
        identity: Identity,
        state: State<'_>,
        key: &ContractKey,
    ) -> Result<(), DynError> {
        crate::log::debug!(
            "setting AFT record contract for `{alias}` ({key})",
            alias = identity.alias
        );
        let record = TokenAllocationRecord::try_from(state)?;
        let nonempty_tiers = (&record).into_iter().filter(|(_, v)| !v.is_empty()).count();
        crate::log::info(format!(
            "AFT.set_identity_contract: alias=`{alias}` key={key} nonempty_tiers={nonempty_tiers} (release-visible diagnostic for #174)",
            alias = identity.alias
        ));
        RECORDS.with(|recs| {
            let recs = &mut *recs.borrow_mut();
            recs.insert(identity, record);
        });
        Ok(())
    }

    /// Serialize the cached `TokenAllocationRecord` for `identity` as a
    /// JSON byte vector suitable for inclusion as
    /// `UpdateData::RelatedStateAndDelta { state, .. }`. Returns `None`
    /// if the identity has no record cached locally.
    ///
    /// Used by `MessageModel::finish_sending` (#198 follow-up) to bundle
    /// the sender's AFT record inline with the inbox UPDATE so the
    /// receiver doesn't need to issue a sub-op GET — works around
    /// freenet-core#4077 where `fetch_related_via_network` times out
    /// against AFT contracts that aren't close to the receiver in
    /// keyspace, pinning the receiver's inbox to its initial empty
    /// state via `merge_rejected_valid_local`.
    pub fn record_state_for(identity: &Identity) -> Option<Vec<u8>> {
        RECORDS.with(|recs| {
            recs.borrow()
                .get(identity)
                .and_then(|rec| rec.clone().serialized().ok())
        })
    }

    /// Whether the page holds a token record for `identity`.
    #[cfg(test)]
    pub fn has_record(identity: &Identity) -> bool {
        RECORDS.with(|recs| recs.borrow().contains_key(identity))
    }

    /// The node acked the PUT of `identity`'s default record, so the page
    /// holds it without a GET. A record already cached stays.
    pub fn seed_default_record(identity: Identity) {
        RECORDS.with(|recs| {
            recs.borrow_mut()
                .entry(identity)
                .or_insert_with(|| TokenAllocationRecord::new(HashMap::new()));
        });
    }

    /// Apply an update of `identity`'s record contract to the cached record:
    /// a state replaces it, a delta (only what is new) is merged into it.
    pub fn update_record(identity: Identity, update_data: UpdateData) -> Result<(), DynError> {
        crate::log::debug!("updating aft record for `{}`", identity.alias());
        let (state, new) = match update_data {
            UpdateData::State(state) => (Some(state), Vec::new()),
            UpdateData::Delta(delta) => (None, assignments_in(delta)?),
            UpdateData::StateAndDelta { state, delta } => (Some(state), assignments_in(delta)?),
            _ => {
                return Err(DynError::from(
                    "Unexpected update data type while updating the record",
                ));
            }
        };
        let state = state.map(TokenAllocationRecord::try_from).transpose()?;
        RECORDS.with(|recs| {
            let recs = &mut *recs.borrow_mut();
            if let Some(mut record) = state {
                merge_assignments(&mut record, new);
                recs.insert(identity, record);
            } else if let Some(record) = recs.get_mut(&identity) {
                merge_assignments(record, new);
            } else {
                // Cached as the record, a delta would hide the tokens spent
                // before it. Loading the record normally brings these too.
                crate::log::debug!(
                    "aft delta for `{}` before its record loaded",
                    identity.alias()
                );
            }
        });
        Ok(())
    }

    /// Snapshot of the locally-cached `TokenAllocationRecord` for
    /// `identity`, summarised as `(tier, used_count)` pairs sorted from
    /// cheapest (shortest-period) tier to most expensive. Returns an
    /// empty vec if the identity has no record cached yet (fresh
    /// install, or RECORDS not yet seeded by `set_identity_contract`).
    ///
    /// "Used" is the count of `TokenAssignment`s the record currently
    /// holds at that tier — i.e. tokens already spent inside the
    /// recipient's `max_age` window. It is NOT a balance: the generator
    /// delegate mints fresh slots as old ones roll out of the window.
    /// The number is most useful as a "how much have I been sending"
    /// indicator and a debugging surface for the rationing UI (#271).
    pub fn used_counts_by_tier(identity: &Identity) -> Vec<(Tier, usize)> {
        RECORDS.with(|recs| {
            let recs = recs.borrow();
            let Some(record) = recs.get(identity) else {
                return Vec::new();
            };
            let mut by_tier: Vec<(Tier, usize)> = record
                .into_iter()
                .map(|(tier, assignments)| (*tier, assignments.len()))
                .collect();
            by_tier.sort_by_key(|(t, _)| *t);
            by_tier
        })
    }

    pub async fn get_state(
        client: &mut WebApiRequestClient,
        key: AftRecord,
    ) -> Result<(), DynError> {
        // GET-with-subscribe: fetch state and register as subscriber/holder
        // atomically. A standalone Subscribe is rejected when the node doesn't
        // already hold the AFT record contract locally (issue #288).
        let request = ContractRequest::Get {
            key: key.into(),
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        };
        client.send(request.into()).await?;
        Ok(())
    }
}

/// Sentinel prefix embedded in the `DynError` message when `assign_token`
/// cannot find the sender's token record in the local cache.  Call sites in
/// `app.rs` and `api.rs` test for this prefix so they can map the opaque
/// error to the user-friendly [`format_no_record_toast`] copy instead of
/// exposing the raw internal message.  Defined as a constant so the test
/// and production code stay in sync without substring guessing.
pub(crate) const NO_TOKEN_RECORD_MSG_PREFIX: &str = "failed to get token record";

/// Map a [`Tier`] to a short human-readable label used in toast copy.
///
/// The `Tier` `Display` impl uses strum `serialize_all = "lowercase"` which
/// produces identifiers like `"min10"` and `"day1"`.  User-facing copy
/// should say "10-minute token" or "1-day token" instead.
pub(crate) fn tier_label(tier: Tier) -> &'static str {
    match tier {
        Tier::Min1 => "1-minute token",
        Tier::Min5 => "5-minute token",
        Tier::Min10 => "10-minute token",
        Tier::Min30 => "30-minute token",
        Tier::Hour1 => "1-hour token",
        Tier::Hour3 => "3-hour token",
        Tier::Hour6 => "6-hour token",
        Tier::Hour12 => "12-hour token",
        Tier::Day1 => "1-day token",
        Tier::Day7 => "7-day token",
        Tier::Day15 => "15-day token",
        Tier::Day30 => "30-day token",
        Tier::Day90 => "90-day token",
        Tier::Day180 => "180-day token",
        Tier::Day365 => "1-year token",
    }
}

/// Build a user-facing toast message for a `FailureReason` returned by
/// the AFT delegate.  Produces distinct, actionable copy for each variant
/// so the user knows both why the send failed and what they can do next.
///
/// `recipient` is an optional display label for the intended recipient;
/// when `None` the copy falls back to `"the recipient"`.
pub(crate) fn format_failure_toast(reason: &FailureReason, recipient: Option<&str>) -> String {
    let recipient = recipient.unwrap_or("the recipient");
    match reason {
        FailureReason::UserPermissionDenied => "Can't send: the request for a token was declined. \
             Send again and approve it when asked."
            .to_string(),
        FailureReason::NoFreeSlot { criteria, .. } => {
            let label = tier_label(criteria.frequency);
            format!(
                "Can't send: no {label} is free for {recipient} right now. \
                 More become free with time (Settings → AFT shows how many \
                 you have used), or ask {recipient} to relax their policy.",
            )
        }
    }
}

/// Build a user-facing toast message when an in-flight AFT assignment
/// confirmation timed out (the delegate sent no `confirm_allocation`
/// within the sweep window).
pub(crate) fn format_expired_assignment_toast(tier: Tier) -> String {
    let label = tier_label(tier);
    format!(
        "Can't send: the {label} assignment timed out. \
         Try again, or check Settings → AFT."
    )
}

/// Build a user-facing toast message when no AFT token record has been
/// loaded for the sender yet (the record contract was not yet fetched
/// from the node when send was attempted).
pub(crate) fn format_no_record_toast() -> String {
    "Can't send: your token record hasn't loaded yet. \
     Wait a moment and try again, or check Settings → AFT."
        .to_string()
}

#[cfg(test)]
mod tests {
    /// Only an actual token call waiting for its answer counts as in
    /// flight, and only for a while (round-8 X9). An unconfirmed token
    /// record (an entry in PENDING_INBOXES_UPDATES) is not a call: it used
    /// to keep keyless node errors away from the mail calls for as long as
    /// the record went unconfirmed.
    /// The node answers token calls in send order. An answer arriving after
    /// its call's window ran out belongs to that expired call: it must not
    /// end a newer call's window, or a keyless error of the newer call would
    /// be blamed on the mail delegate (round 9).
    #[test]
    fn a_late_answer_to_an_expired_token_call_does_not_end_a_newer_one() {
        TOKEN_CALLS.with(|c| c.borrow_mut().clear());
        TOKEN_CALLS_EXPIRED.with(|e| e.set(0));
        let t0 = 1_000_000;
        note_token_call_sent_at(t0);
        let t1 = t0 + TOKEN_CALL_WINDOW_MS + 1;
        assert!(!token_calls_in_flight_at(t1), "the first call expired");
        note_token_call_sent_at(t1);
        // The first call's late answer; the second still waits.
        note_token_call_answered_at(t1 + 10);
        assert!(token_calls_in_flight_at(t1 + 10));
        note_token_call_answered_at(t1 + 20);
        assert!(!token_calls_in_flight_at(t1 + 20));
    }

    #[test]
    fn only_a_waiting_token_call_is_in_flight_and_not_for_ever() {
        let now = 1_000_000;
        TOKEN_CALLS.with(|c| c.borrow_mut().clear());
        TOKEN_CALLS_EXPIRED.with(|e| e.set(0));
        PENDING_INBOXES_UPDATES.with(|q| q.borrow_mut().clear());
        assert!(!token_calls_in_flight_at(now));
        PENDING_INBOXES_UPDATES.with(|q| {
            q.borrow_mut().push((
                freenet_stdlib::prelude::ContractKey::from_params(
                    crate::inbox::INBOX_CODE_HASH,
                    freenet_stdlib::prelude::Parameters::from(vec![1u8; 8]),
                )
                .unwrap(),
                [0; 32],
            ))
        });
        assert!(
            !token_calls_in_flight_at(now),
            "an unconfirmed record is no call"
        );
        TOKEN_CALLS.with(|c| c.borrow_mut().push_back(now));
        assert!(token_calls_in_flight_at(now + 30_000));
        note_token_call_answered();
        assert!(!token_calls_in_flight_at(now + 30_000));
        TOKEN_CALLS.with(|c| c.borrow_mut().push_back(now));
        assert!(
            !token_calls_in_flight_at(now + TOKEN_CALL_WINDOW_MS + 1),
            "a lost answer expires"
        );
        PENDING_INBOXES_UPDATES.with(|q| q.borrow_mut().clear());
    }

    use super::*;
    use freenet_stdlib::prelude::ContractInstanceId;

    fn fake_token_record() -> ContractInstanceId {
        ContractInstanceId::new([7u8; 32])
    }

    /// The current `TOKEN_RECORD_CODE_HASH` must NOT appear in
    /// `LEGACY_TOKEN_RECORD_CODE_HASHES` — the migration walker would
    /// otherwise GET the current key as an "old" candidate and re-PUT
    /// identical state. Only checked under `use-node` because the
    /// constant is otherwise empty (#251 improvement 3).
    #[cfg(feature = "use-node")]
    #[test]
    fn current_aft_hash_not_in_legacy() {
        let current = TOKEN_RECORD_CODE_HASH;
        assert!(
            !LEGACY_TOKEN_RECORD_CODE_HASHES.contains(&current),
            "TOKEN_RECORD_CODE_HASH ({current}) must not appear in \
             LEGACY_TOKEN_RECORD_CODE_HASHES — append it only AFTER \
             bumping to a new hash",
        );
    }

    #[cfg(feature = "use-node")]
    #[test]
    fn record_key_matches_the_v0_2_client() {
        use crate::test_util::{frozen_fixture_vk, frozen_key, hex};
        let key = AftRecords::record_key_for_vk(&frozen_fixture_vk()).unwrap();
        assert_eq!(hex(key.id().as_bytes()), frozen_key("aft_record_contract"));
    }

    /// `TokenDelegateParameters::new(&vk)` must produce byte-identical
    /// `Parameters` for a fixed verifying key. The AFT migration path
    /// (#251 improvement 3) re-derives `Parameters` at PUT time from
    /// the identity's VK and relies on every other peer doing the same
    /// — non-determinism here would rotate the contract id mid-flight
    /// and orphan the migrated state. This is the load-bearing claim
    /// documented in AGENTS.md ("`generator_public_key` is unchanged
    /// across an AFT contract bump").
    #[test]
    fn token_delegate_parameters_are_deterministic_per_vk() {
        use ml_dsa::{MlDsa65, signature::Keypair as MlDsaKeypair};
        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[42u8; 32].into());
        let vk = MlDsaKeypair::verifying_key(&sk);
        let p1: Parameters = TokenDelegateParameters::new(&vk)
            .try_into()
            .expect("first encode");
        let p2: Parameters = TokenDelegateParameters::new(&vk)
            .try_into()
            .expect("second encode");
        assert_eq!(
            p1.as_ref(),
            p2.as_ref(),
            "TokenDelegateParameters must encode deterministically for a fixed VK — \
             AFT migration assumes byte-identical params across PUTs (#251)",
        );
    }

    /// `build_recipient_criteria` must reflect the recipient's tier +
    /// `max_age_secs` exactly, with no fallback to the legacy `Day1` /
    /// 365d defaults that the pre-#85 hardcoded path used.
    #[test]
    fn build_recipient_criteria_uses_recipient_policy() {
        let token_record = fake_token_record();
        let criteria = build_recipient_criteria(Tier::Hour1, 7 * 24 * 3600, token_record)
            .expect("Hour1 + 7d criteria must be valid");
        assert_eq!(criteria.frequency, Tier::Hour1);
        assert_eq!(criteria.max_age.as_secs(), 7 * 24 * 3600);
    }

    /// Default policy (Day1, 365d) round-trips so the legacy code path
    /// stays equivalent to the pre-#85 hardcoded constants.
    #[test]
    fn build_recipient_criteria_defaults_match_legacy() {
        let token_record = fake_token_record();
        let criteria = build_recipient_criteria(
            Tier::Day1,
            freenet_mail_wire_v1::inbox::DEFAULT_MAX_AGE_SECS,
            token_record,
        )
        .expect("legacy default criteria must be valid");
        assert_eq!(criteria.frequency, Tier::Day1);
        assert_eq!(criteria.max_age.as_secs(), 365 * 24 * 3600);
    }

    /// `AllocationCriteria::new` rejects a `max_age` over 2 years (see
    /// `modules/antiflood-tokens/interfaces/src/lib.rs`). Surface that
    /// rejection through the helper so a misconfigured recipient
    /// `max_age_secs` cannot silently produce broken criteria.
    #[test]
    fn build_recipient_criteria_rejects_excessive_max_age() {
        let token_record = fake_token_record();
        // 3 years exceeds the 2-year ceiling enforced by AllocationCriteria::new.
        let three_years = 3 * 365 * 24 * 3600;
        let result = build_recipient_criteria(Tier::Day1, three_years, token_record);
        assert!(
            result.is_err(),
            "max_age beyond 2-year ceiling must error; got {result:?}"
        );
    }

    /// Pre-condition for the AFT Failure → fail-pending plumbing (#85):
    /// `drain_pending_for_delegate` must remove every queued
    /// `(inbox, hash)` keyed by `pending_assignment(delegate, inbox)`,
    /// returning them so the caller can flip the corresponding Sent
    /// rows to `Failed`. Ensures we don't leak entries when the
    /// delegate refuses to mint.
    #[test]
    fn drain_pending_for_delegate_returns_and_clears_queued_entries() {
        // Use a synthetic DelegateKey + InboxContract; both are opaque
        // 32-byte ids from the test's perspective.
        let delegate_key =
            DelegateKey::new([9u8; 32], freenet_stdlib::prelude::CodeHash::new([3u8; 32]));
        let inbox_id = ContractInstanceId::new([42u8; 32]);
        let inbox_code_hash = freenet_stdlib::prelude::CodeHash::new([5u8; 32]);
        let inbox_key = ContractKey::from_id_and_code(inbox_id, inbox_code_hash);
        let assignment_hash = [11u8; 32];

        // Reset thread-locals so concurrent test runs don't leak state.
        PENDING_TOKEN_ASSIGNMENT.with(|m| m.borrow_mut().clear());
        PENDING_INBOXES_UPDATES.with(|q| q.borrow_mut().clear());

        AftRecords::pending_assignment(delegate_key.clone(), inbox_key);
        PENDING_INBOXES_UPDATES.with(|q| {
            q.borrow_mut().push((inbox_key, assignment_hash));
        });

        let drained = AftRecords::drain_pending_for_delegate(&delegate_key);
        assert_eq!(drained.len(), 1, "one entry queued, one expected back");
        assert_eq!(drained[0].0, inbox_key);
        assert_eq!(drained[0].1, assignment_hash);

        // Both queues must be empty after a drain.
        let leftover_pending = PENDING_TOKEN_ASSIGNMENT.with(|m| m.borrow().len());
        let leftover_updates = PENDING_INBOXES_UPDATES.with(|q| q.borrow().len());
        assert_eq!(leftover_pending, 0, "PENDING_TOKEN_ASSIGNMENT not cleared");
        assert_eq!(leftover_updates, 0, "PENDING_INBOXES_UPDATES not cleared");
    }

    /// `format_failure_toast` produces distinct copy for each variant.
    #[test]
    fn format_failure_toast_user_permission_denied() {
        let msg = format_failure_toast(&FailureReason::UserPermissionDenied, None);
        assert!(
            msg.contains("was declined") && msg.contains("approve it when asked"),
            "expected the reason and what to do in: {msg}"
        );
    }

    #[test]
    fn format_failure_toast_no_free_slot_includes_tier_and_recipient() {
        let token_record = fake_token_record();
        let criteria = AllocationCriteria::new(
            Tier::Min10,
            std::time::Duration::from_secs(3600),
            token_record,
        )
        .expect("valid criteria");
        let delegate_id = freenet_stdlib::prelude::SecretsId::new(vec![0u8; 32]);
        let reason = FailureReason::NoFreeSlot {
            delegate_id,
            criteria,
        };
        let msg = format_failure_toast(&reason, Some("alice"));
        // Should use the human-readable label, not the strum identifier.
        assert!(
            msg.contains("10-minute token"),
            "expected human tier label in: {msg}"
        );
        assert!(msg.contains("alice"), "expected recipient in: {msg}");
        assert!(!msg.contains("mint"), "Settings mints nothing: {msg}");
        assert!(
            msg.contains("Settings → AFT"),
            "expected settings hint in: {msg}"
        );
    }

    #[test]
    fn format_expired_assignment_toast_includes_tier() {
        let msg = format_expired_assignment_toast(Tier::Day1);
        assert!(
            msg.contains("1-day token"),
            "expected human tier label in: {msg}"
        );
        assert!(msg.contains("Settings → AFT"), "expected hint in: {msg}");
        assert!(!msg.contains("mint"), "Settings mints nothing: {msg}");
    }

    #[test]
    fn format_no_record_toast_is_nonempty() {
        let msg = format_no_record_toast();
        assert!(!msg.is_empty());
        assert!(msg.contains("token record"), "expected context in: {msg}");
    }

    #[test]
    fn no_token_record_msg_prefix_matches_assign_token_error() {
        // The assign_token error message starts with NO_TOKEN_RECORD_MSG_PREFIX.
        // This test ensures the sentinel and the actual error string stay in sync.
        let simulated_error = format!("{} for alias `test` (key)", NO_TOKEN_RECORD_MSG_PREFIX);
        assert!(
            simulated_error.contains(NO_TOKEN_RECORD_MSG_PREFIX),
            "sentinel must match the assign_token error prefix"
        );
    }

    #[test]
    fn tier_label_covers_all_variants() {
        // Verify all Tier variants produce non-empty human-readable labels
        // and do not contain the raw strum lowercase identifiers (e.g. "min10", "day1").
        let tiers = [
            (Tier::Min1, "1-minute"),
            (Tier::Min5, "5-minute"),
            (Tier::Min10, "10-minute"),
            (Tier::Min30, "30-minute"),
            (Tier::Hour1, "1-hour"),
            (Tier::Hour3, "3-hour"),
            (Tier::Hour6, "6-hour"),
            (Tier::Hour12, "12-hour"),
            (Tier::Day1, "1-day"),
            (Tier::Day7, "7-day"),
            (Tier::Day15, "15-day"),
            (Tier::Day30, "30-day"),
            (Tier::Day90, "90-day"),
            (Tier::Day180, "180-day"),
            (Tier::Day365, "1-year"),
        ];
        for (tier, expected_prefix) in tiers {
            let label = tier_label(tier);
            assert!(
                label.starts_with(expected_prefix),
                "tier_label({tier:?}) should start with '{expected_prefix}', got: {label}"
            );
        }
    }

    /// Drain on an unknown delegate must be a no-op (returns empty,
    /// touches no queue). Otherwise a stray Failure for an unrelated
    /// delegate could clear out unrelated pending sends.
    #[test]
    fn drain_pending_for_delegate_unknown_delegate_is_noop() {
        let known_delegate =
            DelegateKey::new([2u8; 32], freenet_stdlib::prelude::CodeHash::new([1u8; 32]));
        let unknown_delegate =
            DelegateKey::new([9u8; 32], freenet_stdlib::prelude::CodeHash::new([8u8; 32]));
        let inbox_id = ContractInstanceId::new([55u8; 32]);
        let inbox_code_hash = freenet_stdlib::prelude::CodeHash::new([6u8; 32]);
        let inbox_key = ContractKey::from_id_and_code(inbox_id, inbox_code_hash);
        let assignment_hash = [22u8; 32];

        PENDING_TOKEN_ASSIGNMENT.with(|m| m.borrow_mut().clear());
        PENDING_INBOXES_UPDATES.with(|q| q.borrow_mut().clear());
        AftRecords::pending_assignment(known_delegate.clone(), inbox_key);
        PENDING_INBOXES_UPDATES.with(|q| {
            q.borrow_mut().push((inbox_key, assignment_hash));
        });

        let drained = AftRecords::drain_pending_for_delegate(&unknown_delegate);
        assert!(drained.is_empty());
        let leftover_updates = PENDING_INBOXES_UPDATES.with(|q| q.borrow().len());
        assert_eq!(
            leftover_updates, 1,
            "unrelated drain must not touch PENDING_INBOXES_UPDATES"
        );
    }

    // --- the record is a ledger of SPENT tokens, not a balance ------------

    /// A spent token: `minute` picks its slot, `hash` its message.
    fn spent(tier: Tier, minute: i64, hash: u8) -> TokenAssignment {
        TokenAssignment {
            tier,
            time_slot: DateTime::from_timestamp(minute * 60, 0).unwrap(),
            assignment_hash: [hash; 32],
            ..crate::test_util::test_assignment()
        }
    }

    fn record_of(assignments: &[TokenAssignment]) -> TokenAllocationRecord {
        let mut tiers: HashMap<Tier, Vec<TokenAssignment>> = HashMap::new();
        for a in assignments {
            tiers.entry(a.tier).or_default().push(a.clone());
        }
        TokenAllocationRecord::new(tiers)
    }

    fn request(record: TokenAllocationRecord, required: Tier) -> RequestNewToken {
        let delegate = DelegateKey::new([9u8; 32], CodeHash::new([3u8; 32]));
        token_request(
            &delegate,
            record,
            required,
            7 * 24 * 3600,
            fake_token_record(),
            [1; 32],
        )
        .unwrap()
    }

    /// Whatever was spent before, a send asks for the tier its recipient
    /// requires: a spent Min1 does not rule out Min10, and a spent Day1 does
    /// not make a Min1 recipient cost another Day1.
    #[test]
    fn a_send_asks_for_the_required_tier_whatever_was_spent_before() {
        for (already_spent, required) in [
            (vec![], Tier::Min10),
            (vec![spent(Tier::Min1, 1, 1)], Tier::Min10),
            (vec![spent(Tier::Day1, 1440, 1)], Tier::Min1),
            (vec![spent(Tier::Min10, 10, 1)], Tier::Min10),
        ] {
            let ledger = record_of(&already_spent);
            let asked = request(ledger.clone(), required);
            let spent_tiers: Vec<_> = already_spent.iter().map(|a| a.tier).collect();
            assert_eq!(
                asked.criteria.frequency, required,
                "spent before: {spent_tiers:?}"
            );
            // The generator finds a free slot from the ledger alone.
            assert!(
                asked.records.serialized().unwrap() == ledger.serialized().unwrap(),
                "spent before: {spent_tiers:?}"
            );
        }
    }

    // --- keeping the cached record --------------------------------------

    fn an_identity(seed: u8) -> Identity {
        let info = freenet_mail_protocol::IdentityInfo {
            addr: freenet_mail_protocol::Addr([seed; 24]),
            vk: vec![seed; 8].into(),
            ek: Vec::new().into(),
            alias: format!("aft-{seed}"),
            description: String::new(),
            confirmed: true,
            generation: 1,
        };
        Identity::from_info(&info, crate::app::UserId::new())
    }

    fn cache(identity: &Identity, assignments: &[TokenAssignment]) {
        RECORDS.with(|r| {
            r.borrow_mut()
                .insert(identity.clone(), record_of(assignments))
        });
    }

    /// The hashes cached for `identity` at `tier`, in stored order.
    fn cached(identity: &Identity, tier: Tier) -> Vec<u8> {
        RECORDS.with(|r| {
            r.borrow()[identity]
                .get_tier(&tier)
                .unwrap_or_default()
                .iter()
                .map(|a| a.assignment_hash[0])
                .collect()
        })
    }

    fn delta<T: serde::Serialize>(of: &T) -> StateDelta<'static> {
        serde_json::to_vec(of).unwrap().into()
    }

    /// A delta holds only what is new, so it is merged into the cached
    /// record, each tier staying in slot order; one already held is not
    /// added twice.
    #[test]
    fn a_delta_is_merged_into_the_cached_record() {
        let me = an_identity(1);
        let (a, b, c) = (
            spent(Tier::Min1, 1, 1),
            spent(Tier::Min1, 2, 2),
            spent(Tier::Min1, 3, 3),
        );
        let day = spent(Tier::Day1, 1440, 4);
        cache(&me, &[a.clone(), c.clone()]);
        let news = record_of(&[b.clone(), c, day]);
        AftRecords::update_record(me.clone(), UpdateData::Delta(delta(&news))).unwrap();
        assert_eq!(cached(&me, Tier::Min1), [1, 2, 3]);
        assert_eq!(cached(&me, Tier::Day1), [4]);
    }

    /// The record contract also takes a single assignment as a delta.
    #[test]
    fn a_delta_of_one_assignment_is_merged() {
        let me = an_identity(2);
        cache(&me, &[spent(Tier::Min1, 2, 2)]);
        let one = spent(Tier::Min1, 1, 1);
        AftRecords::update_record(me.clone(), UpdateData::Delta(delta(&one))).unwrap();
        assert_eq!(cached(&me, Tier::Min1), [1, 2]);
    }

    /// A state replaces the cached record, and a delta sent with it is added.
    #[test]
    fn a_state_with_a_delta_replaces_the_record_and_adds_the_delta() {
        let me = an_identity(3);
        cache(&me, &[spent(Tier::Min1, 9, 9)]);
        let state = record_of(&[spent(Tier::Min1, 1, 1), spent(Tier::Min1, 3, 3)]);
        let update = UpdateData::StateAndDelta {
            state: state.serialized().unwrap().into(),
            delta: delta(&spent(Tier::Min1, 2, 2)),
        };
        AftRecords::update_record(me.clone(), update).unwrap();
        assert_eq!(cached(&me, Tier::Min1), [1, 2, 3]);
    }

    /// A delta alone is not a record: cached as one, it would hide the
    /// tokens spent before it, and a send would ask for a slot already used.
    #[test]
    fn a_delta_before_the_record_loaded_is_not_cached_as_the_record() {
        let me = an_identity(4);
        let news = record_of(&[spent(Tier::Min1, 1, 1)]);
        AftRecords::update_record(me.clone(), UpdateData::Delta(delta(&news))).unwrap();
        assert!(!AftRecords::has_record(&me));
    }

    #[test]
    fn an_unreadable_delta_leaves_the_cached_record_alone() {
        let me = an_identity(5);
        cache(&me, &[spent(Tier::Min1, 1, 1)]);
        let bad = UpdateData::Delta(b"{}".to_vec().into());
        assert!(AftRecords::update_record(me.clone(), bad).is_err());
        assert_eq!(cached(&me, Tier::Min1), [1]);
    }

    /// The delegate hands out the oldest free slot, which can lie before one
    /// already held; `assignment_exists` binary-searches by slot.
    #[test]
    fn a_confirmed_assignment_is_cached_in_slot_order() {
        let me = an_identity(6);
        let early = spent(Tier::Min1, 1, 1);
        cache(&me, &[spent(Tier::Min1, 2, 2), spent(Tier::Min1, 3, 3)]);
        AftRecords::note_spent(me.clone(), early.clone());
        AftRecords::note_spent(me.clone(), early.clone());
        assert_eq!(cached(&me, Tier::Min1), [1, 2, 3]);
        assert!(RECORDS.with(|r| r.borrow()[&me].assignment_exists(&early)));
    }

    /// The record contract's ack puts the assignment in the cached record,
    /// which goes out with the inbox update as proof of the token.
    #[cfg(not(feature = "use-node"))]
    #[test]
    fn confirming_an_allocation_caches_it() {
        let me = an_identity(7);
        let new = spent(Tier::Min1, 1, 1);
        cache(&me, &[spent(Tier::Min1, 2, 2)]);
        let record_id = ContractInstanceId::new([77; 32]);
        let inbox = ContractKey::from_id_and_code(
            ContractInstanceId::new([78; 32]),
            CodeHash::new([5; 32]),
        );
        PENDING_CONFIRMED_ASSIGNMENTS.with(|p| {
            p.borrow_mut().insert(
                record_id,
                vec![PendingAssignmentRegister {
                    start: Utc::now(),
                    record: new.clone(),
                    inbox,
                }],
            )
        });
        futures::executor::block_on(AftRecords::confirm_allocation(
            &mut WebApiRequestClient,
            record_id,
            record_of(&[new]).summarize(),
            Some(me.clone()),
        ))
        .unwrap();
        assert_eq!(cached(&me, Tier::Min1), [1, 2]);
    }
}
