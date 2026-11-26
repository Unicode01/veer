//! Port of internal/app/plugin_control_net_journal.go: the crash-safe
//! journal of route, rule and neighbour mutations (`plugin_net_transactions`
//! rows, journal version 2; version 1 rows still recover). A transaction
//! writes its journal before the first kernel change, advances
//! `started_count` before each, and deletes the row when it completes;
//! recovery (at start, before every reconcile and before a mutation of the
//! same slots) undoes the started entries newest first and restores the
//! leases they replaced.
//!
//! The journal rows are an external contract: a journal the Go daemon
//! wrote recovers here and the other way round. The state JSON is
//! `veer_gocompat::json` of the generated `PluginNetTransactionState`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, Decoder, GoMap, GoSlice, RawJson, Unmarshal};
use veer_store::{Db, PluginNetTransaction, PluginOwnedResource, RuleStore};

use crate::config::go_trim_space;
use crate::model::{
    PluginControlNetNamespaceIdentity, PluginControlNetNeighRequest, PluginControlNetRouteRequest, PluginControlNetRouteState,
    PluginControlNetRuleRequest, PluginNetLeaseSnapshot, PluginNetTransactionEntry, PluginNetTransactionLinkIdentity, PluginNetTransactionState,
    PluginOwnedLinkClaim, PluginOwnedRouteLinkIdentity,
};
use crate::plugin_control_net::pending::{
    clone_plugin_control_net_route_states, normalize_plugin_control_neigh_request, normalize_plugin_control_route_request,
    normalize_plugin_control_rule_request, plugin_control_net_neigh_lease_key, plugin_control_net_route_interfaces,
    plugin_control_net_route_lease_key, plugin_control_net_route_request_for_state, plugin_control_net_rule_lease_key,
    plugin_control_net_scoped_resource_key, plugin_owned_link_identity_matches, plugin_ownership_boot_id, validate_plugin_control_route_request,
    PluginOwnedResourceRef, PLUGIN_OWNED_RESOURCE_TYPE_LINK, PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR,
    PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, PLUGIN_OWNED_RESOURCE_TYPE_RULE,
};
use crate::plugin_control_net::PluginControlNetAdmin;
use crate::plugin_control_net_batch::{
    PluginControlNetNeighBatchItem, PluginControlNetRouteBatchItem, PluginControlNetRuleBatchItem, PLUGIN_CONTROL_NET_BATCH_MAX_OPERATIONS,
};
use crate::plugin_control_net_locks::{lock_plugin_net_resources, plugin_net_resource_slot};
use crate::plugin_control_runtime::{PluginControlHost, GO_NIL_DEREFERENCE};

pub use pending::plugin_control_net_admin_for_owned_namespace;

/// Go `pluginNetTransactionJournalVersion`.
pub const PLUGIN_NET_TRANSACTION_JOURNAL_VERSION: i64 = 2;
/// Go `pluginNetTransactionStateMaxBytes`.
pub const PLUGIN_NET_TRANSACTION_STATE_MAX_BYTES: usize = 2 << 20;
pub const PLUGIN_NET_TRANSACTION_KIND_ROUTE: &str = "route";
pub const PLUGIN_NET_TRANSACTION_KIND_RULE: &str = "rule";
pub const PLUGIN_NET_TRANSACTION_KIND_NEIGHBOR: &str = "neighbor";

fn nil_store() -> anyhow::Error {
    anyhow!("{GO_NIL_DEREFERENCE}")
}

fn marshal_text<T: json::Marshal + ?Sized>(value: &T) -> Result<String> {
    let raw = json::marshal(value).map_err(|err| anyhow!("{err}"))?;
    Ok(String::from_utf8(raw).expect("encoding/json output is UTF-8"))
}

fn unmarshal_into<T: Unmarshal>(data: &str, out: &mut T) -> Result<()> {
    json::unmarshal(data.as_bytes(), out).map_err(|err| anyhow!("{err}"))
}

// ======== begin, mark, complete ========

/// Go `beginPluginRouteNetTransaction`.
pub fn begin_plugin_route_net_transaction(db: Option<&Db>, plugin_id: &str, items: &[PluginControlNetRouteBatchItem]) -> Result<PluginNetTransaction> {
    let entries = items
        .iter()
        .map(|item| PluginNetTransactionEntry {
            link_identities: item.links.clone().into(),
            present: item.present,
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_ROUTE.to_string(),
            resource_key: plugin_control_net_route_lease_key(&item.request),
            lease_before: item.lease_before.clone(),
            namespace_identity: item.namespace_id.clone(),
            route_request: Some(Box::new(item.request.clone())),
            route_original: clone_plugin_control_net_route_states(&item.original).into(),
            ..Default::default()
        })
        .collect();
    begin_plugin_net_transaction(db, plugin_id, PLUGIN_NET_TRANSACTION_KIND_ROUTE, entries)
}

/// Go `beginPluginRuleNetTransaction`.
pub fn begin_plugin_rule_net_transaction(db: Option<&Db>, plugin_id: &str, items: &[PluginControlNetRuleBatchItem]) -> Result<PluginNetTransaction> {
    let entries = items
        .iter()
        .map(|item| PluginNetTransactionEntry {
            link_identities: item.links.clone().into(),
            present: item.present,
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_RULE.to_string(),
            resource_key: plugin_control_net_rule_lease_key(&item.request),
            lease_before: item.lease_before.clone(),
            namespace_identity: item.namespace_id.clone(),
            rule_request: Some(Box::new(item.request.clone())),
            rule_original: GoSlice::appended(item.original.clone()),
            ..Default::default()
        })
        .collect();
    begin_plugin_net_transaction(db, plugin_id, PLUGIN_NET_TRANSACTION_KIND_RULE, entries)
}

/// Go `beginPluginNeighNetTransaction`.
pub fn begin_plugin_neigh_net_transaction(db: Option<&Db>, plugin_id: &str, items: &[PluginControlNetNeighBatchItem]) -> Result<PluginNetTransaction> {
    let entries = items
        .iter()
        .map(|item| PluginNetTransactionEntry {
            link_identities: item.links.clone().into(),
            present: item.present,
            resource_type: PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR.to_string(),
            resource_key: plugin_control_net_neigh_lease_key(&item.request),
            lease_before: item.lease_before.clone(),
            namespace_identity: item.namespace_id.clone(),
            neigh_request: Some(Box::new(item.request.clone())),
            neigh_original: GoSlice::appended(item.original.clone()),
            ..Default::default()
        })
        .collect();
    begin_plugin_net_transaction(db, plugin_id, PLUGIN_NET_TRANSACTION_KIND_NEIGHBOR, entries)
}

/// Go `beginPluginNetTransaction`: the journal row, written before any
/// kernel change (`started_count` 0).
pub fn begin_plugin_net_transaction(db: Option<&Db>, plugin_id: &str, kind: &str, entries: GoSlice<PluginNetTransactionEntry>) -> Result<PluginNetTransaction> {
    let Some(db) = db else { return Err(anyhow!("plugin network transaction journal is unavailable")) };
    let transaction_id = new_plugin_net_transaction_id()?;
    let state = marshal_text(&PluginNetTransactionState {
        version: PLUGIN_NET_TRANSACTION_JOURNAL_VERSION,
        boot_id: plugin_ownership_boot_id(),
        entries,
    })?;
    if state.is_empty() || state.len() > PLUGIN_NET_TRANSACTION_STATE_MAX_BYTES {
        return Err(anyhow!("plugin network transaction state size {} exceeds limit {}", state.len(), PLUGIN_NET_TRANSACTION_STATE_MAX_BYTES));
    }
    let record = PluginNetTransaction {
        transaction_id,
        plugin_id: plugin_id.to_string(),
        kind: kind.to_string(),
        state_json: state,
        ..Default::default()
    };
    veer_store::add_plugin_net_transaction(db, &record)?;
    Ok(record)
}

/// Go `newPluginNetTransactionID`: 16 random bytes in hex.
pub fn new_plugin_net_transaction_id() -> Result<String> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|err| anyhow!("generate plugin network transaction id: {err}"))?;
    Ok(raw.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Go `markPluginNetTransactionStarted`: `count` entries may have touched
/// the kernel.
pub fn mark_plugin_net_transaction_started(db: Option<&Db>, record: &mut PluginNetTransaction, count: i64) -> Result<()> {
    if count < 1 {
        return Err(anyhow!("plugin network transaction journal is invalid"));
    }
    let Some(db) = db else { return Err(nil_store()) };
    veer_store::update_plugin_net_transaction_started(db, &record.transaction_id, count)?;
    record.started_count = count;
    Ok(())
}

/// Go `completePluginNetTransaction`.
pub fn complete_plugin_net_transaction(db: Option<&Db>, record: &PluginNetTransaction) -> Result<()> {
    let Some(db) = db else { return Err(nil_store()) };
    veer_store::delete_plugin_net_transaction(db, &record.transaction_id)
}

// ======== recovery ========

/// Go `recoverPendingPluginNetTransactions`: every journal, newest first.
pub fn recover_pending_plugin_net_transactions(db: Option<&Db>, admin: Option<&Arc<dyn PluginControlNetAdmin>>) -> Result<()> {
    recover_plugin_net_transactions_for_resources(db, admin, &[], "")
}

/// Go `recoverPluginNetTransactionsForResources`: the journals that touch
/// `refs` (transitively through overlapping journals; all with no refs),
/// optionally of one plugin only, undone newest first. A journal that
/// fails fences its slots for the older journals of this walk; a malformed
/// started journal fences its plugin's journals of the same kind.
pub fn recover_plugin_net_transactions_for_resources(
    db: Option<&Db>,
    admin: Option<&Arc<dyn PluginControlNetAdmin>>,
    refs: &[PluginOwnedResourceRef],
    plugin_id: &str,
) -> Result<()> {
    let Some(db) = db else { return Ok(()) };
    // Recovery walks overlapping snapshots in reverse order. Two concurrent
    // walks must not interleave an older restore with a newer failed restore.
    let _recovery = lock_plugin_net_resources(Some(db), &[PluginOwnedResourceRef::new("net-recovery", "journals")]);
    let records = veer_store::get_plugin_net_transactions(db)?;
    let mut failures: Vec<String> = Vec::new();
    let mut blocked: HashSet<String> = HashSet::new();
    let mut blocked_kinds: HashSet<String> = HashSet::new();
    let mut refs: Vec<PluginOwnedResourceRef> = refs.to_vec();
    if !refs.is_empty() {
        // Include overlapping journals transitively. Otherwise retrying X in a
        // journal containing X/Y could bypass a newer failed journal for Y.
        let mut selected: HashSet<String> = HashSet::new();
        let mut changed = true;
        while changed {
            changed = false;
            for record in &records {
                if selected.contains(&record.transaction_id) || !plugin_net_transaction_touches(record, &refs) {
                    continue;
                }
                selected.insert(record.transaction_id.clone());
                changed = true;
                if let Ok(state) = decode_plugin_net_transaction_state(record) {
                    for entry in state.entries.iter() {
                        refs.push(PluginOwnedResourceRef::new(&entry.resource_type, &entry.resource_key));
                    }
                }
            }
        }
    }
    // Undo newer snapshots first. If a newer entry cannot be recovered, its
    // older snapshots must wait; unrelated entries can still make progress.
    for record in records.iter().rev() {
        if !plugin_id.is_empty() && record.plugin_id != plugin_id {
            continue;
        }
        if !refs.is_empty() && !plugin_net_transaction_touches(record, &refs) {
            continue;
        }
        let scope = format!("{}\x00{}", record.plugin_id, record.kind);
        if blocked_kinds.contains(&scope) {
            failures.push(format!("{}: newer journal is invalid", record.transaction_id));
            continue;
        }
        if let Err(err) = decode_plugin_net_transaction_state(record) {
            if record.started_count != 0 {
                blocked_kinds.insert(scope);
                failures.push(format!("{}: {err:#}", record.transaction_id));
                continue;
            }
        }
        let mut record = record.clone();
        if let Err(err) = rollback_pending_plugin_net_transaction_with_blocked(db, admin, &mut record, Some(&mut blocked)) {
            failures.push(format!("{}: {err:#}", record.transaction_id));
        }
    }
    if !failures.is_empty() {
        return Err(anyhow!("recover plugin network transactions: {}", failures.join("; ")));
    }
    Ok(())
}

/// Go `rollbackPendingPluginNetTransactionWithBlocked`: the journal's slot
/// locks first (an unstarted journal belongs to an in-flight operation
/// until they are released), then the rollback.
fn rollback_pending_plugin_net_transaction_with_blocked(
    db: &Db,
    admin: Option<&Arc<dyn PluginControlNetAdmin>>,
    record: &mut PluginNetTransaction,
    blocked: Option<&mut HashSet<String>>,
) -> Result<()> {
    let (state, err) = decode_plugin_net_transaction_state_partial(record);
    if let Some(err) = err {
        if record.started_count != 0 {
            return Err(err);
        }
    }
    let refs = plugin_net_transaction_refs(&state);
    let _unlock = lock_plugin_net_resources(Some(db), &refs);
    rollback_pending_plugin_net_transaction_locked_with_blocked(db, admin, record, blocked)
}

/// Go `rollbackPendingPluginNetTransactionLocked(db, admin, record, nil)`:
/// the caller holds the resource locks (a transaction rolling itself
/// back).
pub fn rollback_pending_plugin_net_transaction_locked(
    db: Option<&Db>,
    admin: Option<&Arc<dyn PluginControlNetAdmin>>,
    record: &PluginNetTransaction,
) -> Result<()> {
    let Some(db) = db else { return Err(anyhow!("plugin network transaction recovery is unavailable")) };
    let mut record = record.clone();
    rollback_pending_plugin_net_transaction_locked_with_blocked(db, admin, &mut record, None)
}

/// Go `rollbackPendingPluginNetTransactionLocked`. Durable progress is
/// re-read so retries never replay resolved slots.
fn rollback_pending_plugin_net_transaction_locked_with_blocked(
    db: &Db,
    admin: Option<&Arc<dyn PluginControlNetAdmin>>,
    record: &mut PluginNetTransaction,
    mut blocked: Option<&mut HashSet<String>>,
) -> Result<()> {
    let Some(current) = veer_store::plugin_net_transaction_or_nil(db, &record.transaction_id)? else { return Ok(()) };
    *record = current;
    if record.started_count < 0 {
        return Err(anyhow!("journal started_count {} is invalid", record.started_count));
    }
    if record.started_count == 0 {
        if let Err(err) = veer_store::delete_plugin_net_transaction(db, &record.transaction_id) {
            if !veer_store::is_no_rows(&err) {
                return Err(anyhow!("delete unstarted journal: {err:#}"));
            }
        }
        return Ok(());
    }
    let Some(admin) = admin else { return Err(anyhow!("plugin network transaction recovery is unavailable")) };
    let mut state = decode_plugin_net_transaction_state(record)?;
    let boot_id = plugin_ownership_boot_id();
    let mut failures: Vec<String> = Vec::new();
    for index in (0..record.started_count as usize).rev() {
        let mut entry = state.entries[index].clone();
        if entry.resolved {
            continue;
        }
        let slot = plugin_net_resource_slot(&PluginOwnedResourceRef::new(&entry.resource_type, &entry.resource_key));
        let mut fail = |err: String, blocked: &mut Option<&mut HashSet<String>>| {
            failures.push(format!("operation {index}: {err}"));
            if let Some(blocked) = blocked.as_deref_mut() {
                blocked.insert(slot.clone());
            }
        };
        if blocked.as_deref().is_some_and(|blocked| blocked.contains(&slot)) {
            fail("newer recovery for this slot is still pending".to_string(), &mut blocked);
            continue;
        }
        let owned = match veer_store::plugin_owned_resource_or_nil(db, &entry.resource_type, &entry.resource_key) {
            Ok(owned) => owned,
            Err(err) => {
                fail(format!("{err:#}"), &mut blocked);
                continue;
            }
        };
        // A superseded journal cannot delete or restore the new owner's state.
        let mut superseded = owned.as_ref().is_some_and(|owned| owned.plugin_id != record.plugin_id);
        if let Some(owned) = owned.as_ref().filter(|_| !superseded) {
            match plugin_net_transaction_lease_superseded(&entry, owned) {
                Ok(value) => superseded = value,
                Err(err) => {
                    fail(format!("{err:#}"), &mut blocked);
                    continue;
                }
            }
        }
        if state.version == 1 && !superseded {
            match hydrate_legacy_plugin_net_transaction_identity(db, &record.plugin_id, &mut state, entry.clone(), owned.as_ref()) {
                Ok(hydrated) => {
                    entry = hydrated;
                    state.entries[index] = entry.clone();
                }
                Err(err) => {
                    fail(format!("{err:#}"), &mut blocked);
                    continue;
                }
            }
        }
        let mut stale = !state.boot_id.is_empty() && !boot_id.is_empty() && state.boot_id != boot_id;
        if !superseded && !stale {
            match plugin_net_transaction_links_changed(admin, &entry) {
                Ok(changed) => stale = changed,
                Err(err) => {
                    fail(format!("{err:#}"), &mut blocked);
                    continue;
                }
            }
        }
        // Name-based policy rules survive link deletion. If the lease still
        // belongs to this generation, remove that exact rule without restoring
        // its old interface selectors onto a newly created interface.
        if stale
            && !superseded
            && record.kind == PLUGIN_NET_TRANSACTION_KIND_RULE
            && (state.boot_id.is_empty() || boot_id.is_empty() || state.boot_id == boot_id)
            && owned.as_ref().is_some_and(|owned| plugin_net_transaction_owns_old_generation(&state, &entry, owned))
        {
            let mut stale_entry = entry.clone();
            stale_entry.rule_original = GoSlice::nil();
            if let Err(err) = restore_plugin_net_transaction_kernel_entry(admin, &record.kind, stale_entry) {
                fail(format!("{err:#}"), &mut blocked);
                continue;
            }
        }
        if !superseded && !stale {
            if let Err(err) = restore_plugin_net_transaction_kernel_entry(admin, &record.kind, entry.clone()) {
                fail(format!("{err:#}"), &mut blocked);
                continue;
            }
        }
        state.entries[index].resolved = true;
        let committed = (|| -> Result<()> {
            let tx = db.begin()?;
            if !superseded && !stale {
                restore_plugin_net_transaction_lease_in_tx(&tx, &record.plugin_id, &entry)?;
            }
            if stale && !superseded && owned.as_ref().is_some_and(|owned| plugin_net_transaction_owns_old_generation(&state, &entry, owned)) {
                veer_store::delete_plugin_owned_resource(&tx, &record.plugin_id, &entry.resource_type, &entry.resource_key)?;
            }
            let raw = marshal_text(&state)?;
            veer_store::update_plugin_net_transaction_state(&tx, &record.transaction_id, &raw)?;
            tx.commit()
        })();
        if let Err(err) = committed {
            state.entries[index].resolved = false;
            fail(format!("{err:#}"), &mut blocked);
        }
    }
    if !failures.is_empty() {
        return Err(anyhow!("rollback failed: {}", failures.join("; ")));
    }
    if let Err(err) = veer_store::delete_plugin_net_transaction(db, &record.transaction_id) {
        if !veer_store::is_no_rows(&err) {
            return Err(anyhow!("delete recovered journal: {err:#}"));
        }
    }
    Ok(())
}

go_json_struct! {
    /// Go's `struct{}` the trailing-content check decodes into.
    #[derive(Debug, Default)]
    struct PluginNetTrailingValue ["struct {}"] {}
}

/// Go `decodePluginNetTransactionState`.
pub fn decode_plugin_net_transaction_state(record: &PluginNetTransaction) -> Result<PluginNetTransactionState> {
    match decode_plugin_net_transaction_state_partial(record) {
        (state, None) => Ok(state),
        (_, Some(err)) => Err(err),
    }
}

/// Go `decodePluginNetTransactionState` with what it returns beside an
/// error: the state as far as it was decoded (all of it when only the
/// validation failed).
pub fn decode_plugin_net_transaction_state_partial(record: &PluginNetTransaction) -> (PluginNetTransactionState, Option<anyhow::Error>) {
    let mut state = PluginNetTransactionState::default();
    let mut decoder = Decoder::new(record.state_json.as_bytes());
    decoder.disallow_unknown_fields();
    if let Err(err) = decoder.decode(&mut state) {
        return (state, Some(anyhow!("decode journal: {err}")));
    }
    let mut trailing = PluginNetTrailingValue::default();
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => {}
        Ok(()) => return (state, Some(anyhow!("journal contains trailing JSON values"))),
        Err(err) => return (state, Some(anyhow!("decode trailing journal content: {err}"))),
    }
    if let Err(err) = validate_plugin_net_transaction_state(record, &state) {
        return (state, Some(err));
    }
    (state, None)
}

/// Go `validatePluginNetTransactionState`.
pub fn validate_plugin_net_transaction_state(record: &PluginNetTransaction, state: &PluginNetTransactionState) -> Result<()> {
    if (state.version != 1 && state.version != PLUGIN_NET_TRANSACTION_JOURNAL_VERSION)
        || state.entries.is_empty()
        || state.entries.len() as i64 > PLUGIN_CONTROL_NET_BATCH_MAX_OPERATIONS
    {
        return Err(anyhow!("journal shape is invalid"));
    }
    if go_trim_space(&record.plugin_id).is_empty() || record.started_count > state.entries.len() as i64 {
        return Err(anyhow!("journal identity or started_count {} is invalid", record.started_count));
    }
    for (index, entry) in state.entries.iter().enumerate() {
        if let Err(err) = validate_plugin_net_transaction_entry(record, entry) {
            return Err(anyhow!("journal operation {index}: {err:#}"));
        }
    }
    Ok(())
}

/// Go `validatePluginNetTransactionEntry`: the request matches its kind and
/// slot, and every original belongs to the same slot.
pub fn validate_plugin_net_transaction_entry(record: &PluginNetTransaction, entry: &PluginNetTransactionEntry) -> Result<()> {
    if entry.resource_key.is_empty() {
        return Err(anyhow!("resource key is missing"));
    }
    if entry.lease_before.exists {
        if entry.lease_before.plugin_id != record.plugin_id
            || go_trim_space(&entry.lease_before.metadata_json).is_empty()
            || !json::valid(entry.lease_before.metadata_json.as_bytes())
        {
            return Err(anyhow!("previous lease snapshot is invalid"));
        }
    } else if !entry.lease_before.plugin_id.is_empty() || !entry.lease_before.metadata_json.is_empty() {
        return Err(anyhow!("absent lease snapshot contains state"));
    }

    let expected_key = match record.kind.as_str() {
        PLUGIN_NET_TRANSACTION_KIND_ROUTE => {
            let (Some(request), None, None, true) =
                (entry.route_request.as_deref(), &entry.rule_request, &entry.neigh_request, entry.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_ROUTE)
            else {
                return Err(anyhow!("route journal entry is invalid"));
            };
            let normalized = validate_plugin_control_route_request(request).map_err(|err| anyhow!("route request is invalid: {err:#}"))?;
            let expected_key = plugin_control_net_route_lease_key(&normalized);
            for original in entry.route_original.iter() {
                let original_request = plugin_control_net_route_request_for_state(original).map_err(|err| anyhow!("original route is invalid: {err:#}"))?;
                if plugin_control_net_route_lease_key(&original_request) != expected_key {
                    return Err(anyhow!("original route belongs to a different slot"));
                }
            }
            expected_key
        }
        PLUGIN_NET_TRANSACTION_KIND_RULE => {
            let (Some(request), None, None, true) =
                (entry.rule_request.as_deref(), &entry.route_request, &entry.neigh_request, entry.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_RULE)
            else {
                return Err(anyhow!("rule journal entry is invalid"));
            };
            normalize_plugin_control_rule_request(request).map_err(|err| anyhow!("policy rule request is invalid: {err:#}"))?;
            let expected_key = plugin_control_net_rule_lease_key(request);
            for original in entry.rule_original.iter() {
                if plugin_control_net_rule_lease_key(&original.request) != expected_key {
                    return Err(anyhow!("original policy rule belongs to a different slot"));
                }
            }
            expected_key
        }
        PLUGIN_NET_TRANSACTION_KIND_NEIGHBOR => {
            let (Some(request), None, None, true) =
                (entry.neigh_request.as_deref(), &entry.route_request, &entry.rule_request, entry.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR)
            else {
                return Err(anyhow!("neighbor journal entry is invalid"));
            };
            normalize_plugin_control_neigh_request(request, entry.present).map_err(|err| anyhow!("neighbor request is invalid: {err:#}"))?;
            let expected_key = plugin_control_net_neigh_lease_key(request);
            for original in entry.neigh_original.iter() {
                if plugin_control_net_neigh_lease_key(&original.request) != expected_key {
                    return Err(anyhow!("original neighbor belongs to a different slot"));
                }
            }
            expected_key
        }
        kind => return Err(anyhow!("unsupported journal kind {}", veer_gocompat::fmt::quote(kind))),
    };
    if entry.resource_key != expected_key {
        return Err(anyhow!(
            "resource key {} does not match request key {}",
            veer_gocompat::fmt::quote(&entry.resource_key),
            veer_gocompat::fmt::quote(&expected_key)
        ));
    }
    Ok(())
}

/// Go `restorePluginNetTransactionKernelEntry`: delete what the entry put
/// in place (a present entry), then restore the originals, in the entry's
/// namespace while it is still the same one.
pub fn restore_plugin_net_transaction_kernel_entry(admin: &Arc<dyn PluginControlNetAdmin>, kind: &str, mut entry: PluginNetTransactionEntry) -> Result<()> {
    let mut failures: Vec<String> = Vec::new();
    let namespace = plugin_net_transaction_entry_namespace(&entry);
    let (scoped, current_namespace) = plugin_control_net_admin_for_owned_namespace(admin, &namespace, &entry.namespace_identity)?;
    let Some(admin) = scoped.filter(|_| current_namespace) else { return Ok(()) };
    match kind {
        PLUGIN_NET_TRANSACTION_KIND_ROUTE => {
            if entry.route_request.is_none() || entry.rule_request.is_some() || entry.neigh_request.is_some() || entry.resource_type != PLUGIN_OWNED_RESOURCE_TYPE_ROUTE {
                return Err(anyhow!("route journal entry is invalid"));
            }
            if entry.present {
                let indices = plugin_net_transaction_link_indices(&entry.link_identities);
                let request = entry.route_request.as_deref_mut().expect("checked above");
                request.expected_link_indices = indices;
                admin.route_delete(request).map_err(|err| anyhow!("delete intended route: {err:#}"))?;
            }
            let originals = plugin_net_recoverable_route_states(admin.as_ref(), &entry.route_original)?;
            if let Err(err) = admin.route_restore(&originals) {
                failures.push(format!("restore original route: {err:#}"));
            }
        }
        PLUGIN_NET_TRANSACTION_KIND_RULE => {
            if entry.rule_request.is_none() || entry.route_request.is_some() || entry.neigh_request.is_some() || entry.resource_type != PLUGIN_OWNED_RESOURCE_TYPE_RULE {
                return Err(anyhow!("rule journal entry is invalid"));
            }
            if entry.present {
                admin.rule_delete(entry.rule_request.as_deref().expect("checked above")).map_err(|err| anyhow!("delete intended rule: {err:#}"))?;
            }
            if let Err(err) = admin.rule_restore(&entry.rule_original) {
                failures.push(format!("restore original rule: {err:#}"));
            }
        }
        PLUGIN_NET_TRANSACTION_KIND_NEIGHBOR => {
            if entry.neigh_request.is_none() || entry.route_request.is_some() || entry.rule_request.is_some() || entry.resource_type != PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR {
                return Err(anyhow!("neighbor journal entry is invalid"));
            }
            if entry.present {
                let indices = plugin_net_transaction_link_indices(&entry.link_identities);
                let request = entry.neigh_request.as_deref_mut().expect("checked above");
                request.expected_if_index = indices.get(&request.interface).copied().unwrap_or(0);
                admin.neigh_delete(request).map_err(|err| anyhow!("delete intended neighbor: {err:#}"))?;
            }
            if let Err(err) = admin.neigh_restore(&entry.neigh_original) {
                failures.push(format!("restore original neighbor: {err:#}"));
            }
        }
        kind => return Err(anyhow!("unsupported journal kind {}", veer_gocompat::fmt::quote(kind))),
    }
    if !failures.is_empty() {
        return Err(anyhow!("{}", failures.join("; ")));
    }
    Ok(())
}

/// Go `pluginNetTransactionEntryNamespace`.
pub fn plugin_net_transaction_entry_namespace(entry: &PluginNetTransactionEntry) -> String {
    if let Some(req) = &entry.route_request {
        return req.namespace.clone();
    }
    if let Some(req) = &entry.rule_request {
        return req.namespace.clone();
    }
    if let Some(req) = &entry.neigh_request {
        return req.namespace.clone();
    }
    "host".to_string()
}

/// Go `restorePluginNetTransactionLeaseInTx`: the lease row as it was
/// before the transaction.
fn restore_plugin_net_transaction_lease_in_tx(tx: &dyn RuleStore, plugin_id: &str, entry: &PluginNetTransactionEntry) -> Result<()> {
    let current = veer_store::plugin_owned_resource_or_nil(tx, &entry.resource_type, &entry.resource_key)?;
    if let Some(current) = current.as_ref().filter(|current| current.plugin_id != plugin_id) {
        return Err(anyhow!("lease is now owned by plugin {}", current.plugin_id));
    }
    let result = if entry.lease_before.exists {
        if entry.lease_before.plugin_id != plugin_id || go_trim_space(&entry.lease_before.metadata_json).is_empty() {
            return Err(anyhow!("previous lease snapshot is invalid"));
        }
        if current.is_none() {
            veer_store::add_plugin_owned_resource(
                tx,
                &PluginOwnedResource {
                    plugin_id: plugin_id.to_string(),
                    resource_type: entry.resource_type.clone(),
                    resource_key: entry.resource_key.clone(),
                    metadata_json: entry.lease_before.metadata_json.clone(),
                    ..Default::default()
                },
            )
        } else {
            veer_store::update_plugin_owned_resource(tx, plugin_id, &entry.resource_type, &entry.resource_key, &entry.lease_before.metadata_json)
        }
    } else if current.is_some() {
        veer_store::delete_plugin_owned_resource(tx, plugin_id, &entry.resource_type, &entry.resource_key)
    } else {
        Ok(())
    };
    match result {
        Err(err) if !veer_store::is_no_rows(&err) => Err(err),
        _ => Ok(()),
    }
}

/// Go `pluginNetTransactionRefs`: every slot and the links and namespace
/// each depends on.
pub fn plugin_net_transaction_refs(state: &PluginNetTransactionState) -> Vec<PluginOwnedResourceRef> {
    let mut refs = Vec::with_capacity(state.entries.len());
    for entry in state.entries.iter() {
        refs.push(PluginOwnedResourceRef::new(&entry.resource_type, &entry.resource_key));
        refs.extend(plugin_net_transaction_link_refs(entry));
    }
    refs
}

/// Go `pluginNetTransactionLinkRefs`.
pub fn plugin_net_transaction_link_refs(entry: &PluginNetTransactionEntry) -> Vec<PluginOwnedResourceRef> {
    let namespace = plugin_net_transaction_entry_namespace(entry);
    let mut refs = Vec::new();
    if namespace != "host" {
        refs.push(PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, &namespace));
    }
    for name in plugin_net_transaction_interface_names(entry) {
        refs.push(PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_LINK, &plugin_control_net_scoped_resource_key(&namespace, &name)));
    }
    refs
}

/// Go `pluginNetTransactionInterfaceNames`: sorted, unique, without "".
pub fn plugin_net_transaction_interface_names(entry: &PluginNetTransactionEntry) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut add = |name: &str| {
        if !name.is_empty() {
            names.insert(name.to_string());
        }
    };
    if let Some(req) = &entry.route_request {
        for name in plugin_control_net_route_interfaces(req) {
            add(&name);
        }
    }
    if let Some(req) = &entry.rule_request {
        add(&req.iif);
        add(&req.oif);
    }
    if let Some(req) = &entry.neigh_request {
        add(&req.interface);
    }
    names.into_iter().collect()
}

/// Go `pluginNetTransactionTouches`: an unresolved entry of the journal is
/// one of `refs` or depends on one; an undecodable journal touches all.
pub fn plugin_net_transaction_touches(record: &PluginNetTransaction, refs: &[PluginOwnedResourceRef]) -> bool {
    let Ok(state) = decode_plugin_net_transaction_state(record) else { return true };
    for entry in state.entries.iter() {
        if entry.resolved {
            continue;
        }
        let links = plugin_net_transaction_link_refs(entry);
        for item in refs {
            if item.resource_type == entry.resource_type && item.resource_key == entry.resource_key {
                return true;
            }
            if links.contains(item) {
                return true;
            }
        }
    }
    false
}

/// Go `checkPendingPluginNetResources`: refuse slots (and links or
/// namespaces they depend on) with a started, unresolved journal entry.
pub fn check_pending_plugin_net_resources(db: Option<&Db>, plugin_id: &str, refs: &[PluginOwnedResourceRef]) -> Result<()> {
    let Some(db) = db else { return Err(anyhow!("plugin ownership store is unavailable")) };
    let records = veer_store::get_plugin_net_transactions(db)?;
    for record in &records {
        if record.started_count == 0 {
            continue;
        }
        let state = match decode_plugin_net_transaction_state(record) {
            Ok(state) => state,
            Err(err) => {
                if record.plugin_id == plugin_id {
                    return Err(anyhow!("network recovery journal {} is invalid: {err:#}", record.transaction_id));
                }
                continue;
            }
        };
        for entry in state.entries.iter().take(record.started_count as usize) {
            if entry.resolved {
                continue;
            }
            for item in refs {
                if item.resource_type == entry.resource_type && item.resource_key == entry.resource_key {
                    return Err(anyhow!("{} slot {} has pending recovery {}", item.resource_type, item.resource_key, record.transaction_id));
                }
                if item.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_LINK || item.resource_type == PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE {
                    if plugin_net_transaction_link_refs(entry).contains(item) {
                        return Err(anyhow!("interface {} has pending network recovery {}", item.resource_key, record.transaction_id));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Go `capturePluginNetTransactionLinks`: the identity of every interface
/// the entry names, before the transaction.
pub fn capture_plugin_net_transaction_links(admin: &dyn PluginControlNetAdmin, entry: &PluginNetTransactionEntry) -> Result<Vec<PluginNetTransactionLinkIdentity>> {
    let ordered = plugin_net_transaction_interface_names(entry);
    let mut links = Vec::with_capacity(ordered.len());
    for name in ordered {
        let link = admin.link_get(&name).map_err(|err| anyhow!("inspect transaction interface {name}: {err:#}"))?;
        links.push(PluginNetTransactionLinkIdentity { name, if_index: link.if_index, kind: link.kind, mac: link.mac });
    }
    Ok(links)
}

/// Go `pluginNetTransactionLinksChanged`: the namespace or an interface is
/// gone or another one now (ifindex, kind or MAC differ).
pub fn plugin_net_transaction_links_changed(admin: &Arc<dyn PluginControlNetAdmin>, entry: &PluginNetTransactionEntry) -> Result<bool> {
    let (scoped, present) = plugin_control_net_admin_for_owned_namespace(admin, &plugin_net_transaction_entry_namespace(entry), &entry.namespace_identity)?;
    let Some(scoped) = scoped.filter(|_| present) else { return Ok(true) };
    for expected in entry.link_identities.iter() {
        let (current, present) = scoped.link_lookup(&expected.name)?;
        if !present || !plugin_owned_link_identity_matches(&current, expected.if_index, &expected.kind, &expected.mac) {
            return Ok(true);
        }
    }
    Ok(false)
}

impl PluginControlHost {
    /// Go `validatePluginNetTransactionLinks`: namespace and link identity
    /// are stable across carrier/MTU/IP changes, but never across deletion
    /// and recreation of the same name.
    pub fn validate_plugin_net_transaction_links(
        &self,
        namespace_id: &PluginControlNetNamespaceIdentity,
        namespace: &str,
        links: &[PluginNetTransactionLinkIdentity],
    ) -> Result<()> {
        let entry = PluginNetTransactionEntry {
            namespace_identity: namespace_id.clone(),
            link_identities: links.to_vec().into(),
            route_request: Some(Box::new(PluginControlNetRouteRequest { namespace: namespace.to_string(), ..Default::default() })),
            ..Default::default()
        };
        let Some(admin) = self.net_admin() else { return Err(nil_store()) };
        if plugin_net_transaction_links_changed(&admin, &entry)? {
            return Err(anyhow!("network interface or namespace changed during transaction"));
        }
        Ok(())
    }
}

/// Go `pluginNetTransactionLinkIndices` (a non-nil map).
pub fn plugin_net_transaction_link_indices(links: &[PluginNetTransactionLinkIdentity]) -> GoMap<String, i64> {
    let mut indices = GoMap::new();
    for link in links {
        indices.insert(link.name.clone(), link.if_index);
    }
    indices
}

go_json_struct! {
    /// The part of a route, rule or neighbour lease the generation checks
    /// read (Go's anonymous structs).
    #[derive(Debug, Clone, Default)]
    struct PluginNetLeaseGeneration ["struct { BootID string \"json:\\\"boot_id\\\"\"; DevIfIndex int \"json:\\\"dev_ifindex\\\"\"; LinkIdentities []app.pluginOwnedRouteLinkIdentity \"json:\\\"link_identities\\\"\" }"] {
        boot_id: String => "boot_id",
        dev_if_index: i64 => "dev_ifindex" as "int",
        link_identities: GoSlice<PluginOwnedRouteLinkIdentity> => "link_identities",
    }
}

fn link_identity_differs(current: &PluginOwnedRouteLinkIdentity, old: &PluginNetTransactionLinkIdentity) -> bool {
    current.dev == old.name
        && (current.if_index != old.if_index
            || (!current.kind.is_empty() && !old.kind.is_empty() && current.kind != old.kind)
            || (!current.mac.is_empty() && !old.mac.is_empty() && !veer_gocompat::strings::equal_fold(&current.mac, &old.mac)))
}

/// Go `pluginNetTransactionOwnsOldGeneration`: the lease was taken by this
/// journal's boot and interface generation.
pub fn plugin_net_transaction_owns_old_generation(state: &PluginNetTransactionState, entry: &PluginNetTransactionEntry, owned: &PluginOwnedResource) -> bool {
    let mut metadata = PluginNetLeaseGeneration::default();
    if unmarshal_into(&owned.metadata_json, &mut metadata).is_err() {
        return false;
    }
    if !state.boot_id.is_empty() && metadata.boot_id != state.boot_id {
        return false;
    }
    for old in entry.link_identities.iter() {
        if metadata.dev_if_index > 0 && metadata.dev_if_index != old.if_index {
            return false;
        }
        if metadata.link_identities.iter().any(|current| link_identity_differs(current, old)) {
            return false;
        }
    }
    true
}

/// Go `capturePluginNetLeaseSnapshot`: the lease row before a transaction,
/// its metadata decoded into `metadata`.
pub fn capture_plugin_net_lease_snapshot<T: Unmarshal>(
    db: Option<&Db>,
    plugin_id: &str,
    resource_type: &str,
    resource_key: &str,
    metadata: &mut T,
) -> Result<PluginNetLeaseSnapshot> {
    let Some(db) = db else { return Err(anyhow!("plugin ownership store is unavailable")) };
    let Some(owned) = veer_store::plugin_owned_resource_or_nil(db, resource_type, resource_key)? else {
        return Ok(PluginNetLeaseSnapshot::default());
    };
    if owned.plugin_id != plugin_id {
        return Err(anyhow!("{resource_type} slot {resource_key} is owned by plugin {}", owned.plugin_id));
    }
    if let Err(err) = json::unmarshal(owned.metadata_json.as_bytes(), metadata) {
        return Err(anyhow!("decode {resource_type} ownership metadata: {err}"));
    }
    Ok(PluginNetLeaseSnapshot { exists: true, plugin_id: owned.plugin_id, metadata_json: owned.metadata_json })
}

/// Go `pluginNetRecoverableRouteStates`: link removal deletes its routes in
/// the kernel; a stale snapshot must not recreate them on a new device
/// that reuses the name. (Go walked a map; the names are checked in
/// sorted order here.)
pub fn plugin_net_recoverable_route_states(admin: &dyn PluginControlNetAdmin, states: &[PluginControlNetRouteState]) -> Result<Vec<PluginControlNetRouteState>> {
    let mut eligible = Vec::new();
    for state in states {
        let mut identities: BTreeMap<&str, i64> = BTreeMap::new();
        if !state.dev.is_empty() {
            identities.insert(&state.dev, state.dev_if_index);
        }
        for hop in state.nexthops.iter() {
            identities.insert(&hop.dev, hop.dev_if_index);
        }
        let mut valid = true;
        for (name, index) in identities {
            let (current, present) = admin.link_lookup(name)?;
            // Legacy snapshots without an index are still handled by RouteRestore.
            if index > 0 && (!present || current.if_index != index) {
                valid = false;
                break;
            }
        }
        if valid {
            eligible.push(state.clone());
        }
    }
    Ok(eligible)
}

/// Go `hydrateLegacyPluginNetTransactionIdentity`: version 1 journals
/// lacked device identities. Recover only when the existing lease or the
/// owned link still supplies one; guessing from today's interface name
/// would let an old journal mutate a replacement device.
pub fn hydrate_legacy_plugin_net_transaction_identity(
    db: &dyn RuleStore,
    plugin_id: &str,
    state: &mut PluginNetTransactionState,
    mut entry: PluginNetTransactionEntry,
    owned: Option<&PluginOwnedResource>,
) -> Result<PluginNetTransactionEntry> {
    let mut metadata = PluginNetLeaseGeneration::default();
    if let Some(owned) = owned {
        unmarshal_into(&owned.metadata_json, &mut metadata)?;
    }
    let boot_id = plugin_ownership_boot_id();
    if state.boot_id.is_empty() {
        state.boot_id = metadata.boot_id.clone();
    }
    if !state.boot_id.is_empty() && !boot_id.is_empty() && state.boot_id != boot_id {
        return Ok(entry);
    }
    if !entry.link_identities.is_empty() {
        return Ok(entry);
    }
    let names = plugin_net_transaction_interface_names(&entry);
    for name in &names {
        let mut identity = PluginNetTransactionLinkIdentity { name: name.clone(), ..Default::default() };
        for known in metadata.link_identities.iter() {
            if known.dev == *name {
                identity.if_index = known.if_index;
                identity.kind = known.kind.clone();
                identity.mac = known.mac.clone();
            }
        }
        if identity.if_index == 0 && names.len() == 1 {
            identity.if_index = metadata.dev_if_index;
        }
        if identity.if_index == 0 {
            let key = plugin_control_net_scoped_resource_key(&plugin_net_transaction_entry_namespace(&entry), name);
            if let Some(link) = veer_store::plugin_owned_resource_or_nil(db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, &key)? {
                if link.plugin_id == plugin_id {
                    let mut claim = PluginOwnedLinkClaim::default();
                    unmarshal_into(&link.metadata_json, &mut claim)?;
                    identity.if_index = claim.if_index;
                    identity.kind = claim.kind.clone();
                    identity.mac = claim.mac.clone();
                    if state.boot_id.is_empty() {
                        state.boot_id = claim.boot_id.clone();
                    }
                }
            }
        }
        if identity.if_index == 0 {
            return Err(anyhow!("legacy recovery lacks recorded identity for interface {name}"));
        }
        entry.link_identities.push(identity);
    }
    if state.boot_id.is_empty() && !boot_id.is_empty() {
        return Err(anyhow!("legacy recovery lacks a recorded boot identity"));
    }
    Ok(entry)
}

go_json_struct! {
    /// What the supersession check reads from a lease (Go's anonymous
    /// struct).
    #[derive(Debug, Clone, Default)]
    struct PluginNetLeaseCurrent ["struct { Current json.RawMessage \"json:\\\"current\\\"\"; Present bool \"json:\\\"current_present\\\"\"; DevIfIndex int \"json:\\\"dev_ifindex\\\"\"; LinkIdentities []app.pluginOwnedRouteLinkIdentity \"json:\\\"link_identities\\\"\" }"] {
        current: RawJson => "current",
        present: bool => "current_present",
        dev_if_index: i64 => "dev_ifindex" as "int",
        link_identities: GoSlice<PluginOwnedRouteLinkIdentity> => "link_identities",
    }
}

/// Go `pluginNetTransactionLeaseSuperseded`: the lease row no longer is the
/// one this journal wrote (another interface generation, or a newer
/// request of the same plugin).
pub fn plugin_net_transaction_lease_superseded(entry: &PluginNetTransactionEntry, owned: &PluginOwnedResource) -> Result<bool> {
    if entry.lease_before.exists && entry.lease_before.metadata_json == owned.metadata_json {
        return Ok(false);
    }
    let mut metadata = PluginNetLeaseCurrent::default();
    unmarshal_into(&owned.metadata_json, &mut metadata)?;
    for old in entry.link_identities.iter() {
        if metadata.dev_if_index > 0 && metadata.dev_if_index != old.if_index {
            return Ok(true);
        }
        if metadata.link_identities.iter().any(|current| link_identity_differs(current, old)) {
            return Ok(true);
        }
    }
    if metadata.current.is_empty() || metadata.current.as_bytes() == b"null" {
        return Ok(false);
    }
    if metadata.present != entry.present {
        return Ok(true);
    }
    let current_text = std::str::from_utf8(metadata.current.as_bytes()).unwrap_or_default().to_string();
    let (actual, expected) = if let Some(request) = &entry.route_request {
        let mut req = PluginControlNetRouteRequest::default();
        unmarshal_into(&current_text, &mut req)?;
        (marshal_text(&normalize_plugin_control_route_request(&req))?, marshal_text(&normalize_plugin_control_route_request(request))?)
    } else if let Some(request) = &entry.rule_request {
        let mut req = PluginControlNetRuleRequest::default();
        unmarshal_into(&current_text, &mut req)?;
        let normalized = normalize_plugin_control_rule_request(&req)?;
        // Go ignores the error of the journal's own request; the journal
        // was validated with this same normalization, so there is none.
        let expected = normalize_plugin_control_rule_request(request).unwrap_or_else(|_| request.as_ref().clone());
        (marshal_text(&normalized)?, marshal_text(&expected)?)
    } else if let Some(request) = &entry.neigh_request {
        let mut req = PluginControlNetNeighRequest::default();
        unmarshal_into(&current_text, &mut req)?;
        let normalized = normalize_plugin_control_neigh_request(&req, false)?;
        // As above: validated with `require_mac` = present, which is stricter.
        let expected = normalize_plugin_control_neigh_request(request, false).unwrap_or_else(|_| request.as_ref().clone());
        (marshal_text(&normalized)?, marshal_text(&expected)?)
    } else {
        ("null".to_string(), "null".to_string())
    };
    Ok(actual != expected)
}

/// Items of plugin_resource_ownership.go (3c-8) the journal needs.
pub mod pending {
    use std::sync::Arc;

    use anyhow::{anyhow, Result};

    use crate::model::PluginControlNetNamespaceIdentity;
    use crate::plugin_control::normalize_plugin_control_namespace;
    use crate::plugin_control_net::PluginControlNetAdmin;
    use crate::plugin_control_net_scope::plugin_control_net_admin_in_namespace;
    use crate::plugin_control_netns::plugin_control_namespace_identity_equal;

    /// Go `pluginControlNetAdminForOwnedNamespace` (RIIR-NEEDS(3c-8),
    /// faithful): the admin of `namespace` while it is the one with the
    /// `expected` identity (any, when the identity is unset); `(None,
    /// false)` when it is gone or replaced.
    pub fn plugin_control_net_admin_for_owned_namespace(
        admin: &Arc<dyn PluginControlNetAdmin>,
        namespace: &str,
        expected: &PluginControlNetNamespaceIdentity,
    ) -> Result<(Option<Arc<dyn PluginControlNetAdmin>>, bool)> {
        let namespace = normalize_plugin_control_namespace(namespace);
        if namespace == "host" {
            return Ok((Some(admin.clone()), true));
        }
        let Some(provider) = admin.network_provider() else { return Err(anyhow!("network namespace provider is unavailable")) };
        let (info, present) = provider.namespace_lookup(&namespace)?;
        if !present {
            return Ok((None, false));
        }
        if (expected.device != 0 || expected.inode != 0) && !plugin_control_namespace_identity_equal(&info.identity, expected) {
            return Ok((None, false));
        }
        let scoped = plugin_control_net_admin_in_namespace(admin.clone(), &namespace)?;
        Ok((Some(scoped), true))
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod fixture_tests;
#[cfg(all(test, target_os = "linux"))]
mod linux_tests;
