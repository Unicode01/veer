//! Port of internal/app/plugin_control_net_batch.go: `net.route.transaction`,
//! `net.rule.transaction` and `net.neigh.transaction` (and the single
//! replace/delete calls, which are one-item transactions): validation of
//! every item before any lock, then under the locks of every slot and its
//! interfaces the snapshots, the recovery journal (3c-7) and the leases
//! (3c-8), applied in order and rolled back on the first failure.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::anyhow;
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::model::{
    PluginControlNetNamespaceIdentity, PluginControlNetNeighRequest, PluginControlNetNeighState, PluginControlNetRouteRequest, PluginControlNetRouteState,
    PluginControlNetRuleRequest, PluginControlNetRuleState, PluginNetLeaseSnapshot, PluginNetTransactionEntry, PluginNetTransactionLinkIdentity,
    PluginOwnedNeighMutation, PluginOwnedRouteLinkIdentity, PluginOwnedRouteMutation, PluginOwnedRuleMutation,
};
use crate::plugin_control_net::pending::*;
use crate::plugin_control_net::{plugin_net_mutation_error, require_net_access, PluginControlNetAdmin};
use crate::plugin_control_net_scope::normalize_plugin_control_request_namespace;
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};

pub const PLUGIN_CONTROL_NET_BATCH_MAX_OPERATIONS: i64 = 128;

/// Go `pluginControlNetBatchValue`.
pub struct PluginControlNetBatchValue {
    pub operation: String,
    pub request: Value,
}

/// Go `pluginControlNetRouteBatchItem`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlNetRouteBatchItem {
    pub request: PluginControlNetRouteRequest,
    pub namespace_id: PluginControlNetNamespaceIdentity,
    pub present: bool,
    pub original: Vec<PluginControlNetRouteState>,
    pub identities: Vec<PluginOwnedRouteLinkIdentity>,
    pub links: Vec<PluginNetTransactionLinkIdentity>,
    pub lease_before: PluginNetLeaseSnapshot,
}

impl PluginControlNetRouteBatchItem {
    pub fn new(request: PluginControlNetRouteRequest, present: bool) -> Self {
        PluginControlNetRouteBatchItem { request, present, ..Default::default() }
    }
}

/// Go `pluginControlNetRuleBatchItem`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlNetRuleBatchItem {
    pub request: PluginControlNetRuleRequest,
    pub namespace_id: PluginControlNetNamespaceIdentity,
    pub present: bool,
    pub original: Vec<PluginControlNetRuleState>,
    pub links: Vec<PluginNetTransactionLinkIdentity>,
    pub lease_before: PluginNetLeaseSnapshot,
}

impl PluginControlNetRuleBatchItem {
    pub fn new(request: PluginControlNetRuleRequest, present: bool) -> Self {
        PluginControlNetRuleBatchItem { request, present, ..Default::default() }
    }
}

/// Go `pluginControlNetNeighBatchItem`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlNetNeighBatchItem {
    pub request: PluginControlNetNeighRequest,
    pub namespace_id: PluginControlNetNamespaceIdentity,
    pub present: bool,
    pub original: Vec<PluginControlNetNeighState>,
    pub if_index: i64,
    pub links: Vec<PluginNetTransactionLinkIdentity>,
    pub lease_before: PluginNetLeaseSnapshot,
}

impl PluginControlNetNeighBatchItem {
    pub fn new(request: PluginControlNetNeighRequest, present: bool) -> Self {
        PluginControlNetNeighBatchItem { request, present, ..Default::default() }
    }
}

fn route_entry(request: &PluginControlNetRouteRequest, original: &[PluginControlNetRouteState]) -> PluginNetTransactionEntry {
    PluginNetTransactionEntry { route_request: Some(Box::new(request.clone())), route_original: original.to_vec().into(), ..Default::default() }
}

fn rule_entry(request: &PluginControlNetRuleRequest, original: &[PluginControlNetRuleState]) -> PluginNetTransactionEntry {
    PluginNetTransactionEntry { rule_request: Some(Box::new(request.clone())), rule_original: original.to_vec().into(), ..Default::default() }
}

fn neigh_entry(request: &PluginControlNetNeighRequest, original: &[PluginControlNetNeighState]) -> PluginNetTransactionEntry {
    PluginNetTransactionEntry { neigh_request: Some(Box::new(request.clone())), neigh_original: original.to_vec().into(), ..Default::default() }
}

fn completed(operations: usize) -> Value {
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("status".into(), GoValue::String("completed".into()));
    out.insert("operations".into(), GoValue::Int(operations as i64));
    hv::to_value(GoValue::Object(out))
}

/// The tail every transaction shares once its journal is written: each item
/// applied in order, then the leases the result restores released, then
/// the journal completed; the first failure rolls the journal back.
struct NetTransactionRun<'a> {
    host: &'a PluginControlHost,
    api: &'a str,
    record: veer_store::PluginNetTransaction,
}

impl NetTransactionRun<'_> {
    fn fail(&self, err: anyhow::Error) -> hv::Exception {
        let db = self.host.db();
        let admin = self.host.net_admin();
        let rollback = rollback_pending_plugin_net_transaction_locked(db.as_ref(), admin.as_deref(), &self.record).err();
        plugin_net_mutation_error(self.api, &err, rollback.as_ref())
    }

    fn mark_started(&mut self, count: usize) -> HostResult<()> {
        let db = self.host.db();
        if let Err(err) = mark_plugin_net_transaction_started(db.as_ref(), &mut self.record, count as i64) {
            return Err(self.fail(anyhow!("advance recovery journal: {err:#}")));
        }
        Ok(())
    }

    fn complete(&self) -> HostResult<()> {
        let db = self.host.db();
        if let Err(err) = complete_plugin_net_transaction(db.as_ref(), &self.record) {
            return Err(self.fail(anyhow!("commit recovery journal: {err:#}")));
        }
        Ok(())
    }
}

impl PluginControlHost {
    /// Go `netRouteTransaction`: `net.route.transaction([{op, request}])`.
    pub fn net_route_transaction(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.route.transaction";
        let values = self.net_batch_values(call, API)?;
        let mut items = Vec::with_capacity(values.len());
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for value in values {
            let req = self.net_route_request(&FunctionCall { arguments: vec![value.request], ..Default::default() }, API)?;
            self.require_route_net_access(&req, API)?;
            let key = plugin_control_net_route_lease_key(&req);
            if !seen.insert(key.clone()) {
                throwf!("{API}: duplicate route slot {key}");
            }
            items.push(PluginControlNetRouteBatchItem::new(req, value.operation == "replace"));
        }
        self.net_route_transaction_items(items)
    }

    /// Go `netRouteTransactionItems`.
    pub fn net_route_transaction_items(&self, mut items: Vec<PluginControlNetRouteBatchItem>) -> HostResult<Value> {
        const API: &str = "net.route.transaction";
        let refs: Vec<PluginOwnedResourceRef> =
            items.iter().map(|item| PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &plugin_control_net_route_lease_key(&item.request))).collect();
        let related: Vec<PluginOwnedResourceRef> = items.iter().flat_map(|item| plugin_net_transaction_link_refs(&route_entry(&item.request, &[]))).collect();
        let _unlock = self.lock_plugin_net_mutation(&refs, API, &related)?;

        let namespaces: Vec<&str> = items.iter().map(|item| item.request.namespace.as_str()).collect();
        let namespace = self.require_single_plugin_net_batch_namespace(&namespaces, API)?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        let namespace_id = match self.plugin_control_namespace_identity(&namespace) {
            Ok(identity) => identity,
            Err(err) => throwf!("{API}: inspect namespace identity: {err:#}"),
        };
        let db = self.db();
        for item in items.iter_mut() {
            item.namespace_id = namespace_id.clone();
            item.identities = match self.plugin_route_link_identities(admin.as_ref(), &item.request, API) {
                Ok(identities) => identities,
                Err(err) => throwf!("{API}: {err:#}"),
            };
            let mut metadata = PluginOwnedRouteMutation::default();
            let key = plugin_control_net_route_lease_key(&item.request);
            item.lease_before = match capture_plugin_net_lease_snapshot(db.as_ref(), self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, &key, &mut metadata) {
                Ok(snapshot) => snapshot,
                Err(err) => throwf!("{API}: {err:#}"),
            };
            item.original = match admin.route_snapshot(&item.request) {
                Ok(original) => original,
                Err(err) => throwf!("{API}: snapshot current route: {err:#}"),
            };
            item.links = match capture_plugin_net_transaction_links(admin.as_ref(), &route_entry(&item.request, &item.original)) {
                Ok(links) => links,
                Err(err) => throwf!("inspect network transaction interfaces: {err:#}"),
            };
        }
        if self.plugin_route_transaction_writes_nothing(&items) {
            return Ok(completed(items.len()));
        }
        let record = match begin_plugin_route_net_transaction(db.as_ref(), self.plugin().id(), &items) {
            Ok(record) => record,
            Err(err) => throwf!("{API}: create recovery journal: {err:#}"),
        };
        let mut run = NetTransactionRun { host: self, api: API, record };
        for (index, item) in items.iter().enumerate() {
            run.mark_started(index + 1)?;
            if let Err(err) = self.apply_plugin_route_batch_item(admin.as_ref(), item) {
                return Err(run.fail(err));
            }
        }
        for item in &items {
            if let Err(err) = self.release_restored_plugin_route_lease(&item.request, item.present) {
                return Err(run.fail(anyhow!("finalize route lease: {err:#}")));
            }
        }
        run.complete()?;
        Ok(completed(items.len()))
    }

    /// Go `netRuleTransaction`: `net.rule.transaction([{op, request}])`.
    pub fn net_rule_transaction(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.rule.transaction";
        let values = self.net_batch_values(call, API)?;
        let mut items = Vec::with_capacity(values.len());
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for value in values {
            let req = self.net_rule_request(&FunctionCall { arguments: vec![value.request], ..Default::default() }, API)?;
            self.require_rule_net_access(&req, API)?;
            let key = plugin_control_net_rule_lease_key(&req);
            if !seen.insert(key.clone()) {
                throwf!("{API}: duplicate policy rule slot {key}");
            }
            items.push(PluginControlNetRuleBatchItem::new(req, value.operation == "replace"));
        }
        self.net_rule_transaction_items(items)
    }

    /// Go `netRuleTransactionItems`.
    pub fn net_rule_transaction_items(&self, mut items: Vec<PluginControlNetRuleBatchItem>) -> HostResult<Value> {
        const API: &str = "net.rule.transaction";
        let refs: Vec<PluginOwnedResourceRef> =
            items.iter().map(|item| PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_RULE, &plugin_control_net_rule_lease_key(&item.request))).collect();
        let related: Vec<PluginOwnedResourceRef> = items.iter().flat_map(|item| plugin_net_transaction_link_refs(&rule_entry(&item.request, &[]))).collect();
        let _unlock = self.lock_plugin_net_mutation(&refs, API, &related)?;

        let namespaces: Vec<&str> = items.iter().map(|item| item.request.namespace.as_str()).collect();
        let namespace = self.require_single_plugin_net_batch_namespace(&namespaces, API)?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        let namespace_id = match self.plugin_control_namespace_identity(&namespace) {
            Ok(identity) => identity,
            Err(err) => throwf!("{API}: inspect namespace identity: {err:#}"),
        };
        let db = self.db();
        for item in items.iter_mut() {
            item.namespace_id = namespace_id.clone();
            let mut metadata = PluginOwnedRuleMutation::default();
            let key = plugin_control_net_rule_lease_key(&item.request);
            item.lease_before = match capture_plugin_net_lease_snapshot(db.as_ref(), self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_RULE, &key, &mut metadata) {
                Ok(snapshot) => snapshot,
                Err(err) => throwf!("{API}: {err:#}"),
            };
            item.original = match admin.rule_snapshot(&item.request) {
                Ok(original) => original,
                Err(err) => throwf!("{API}: snapshot current policy rule: {err:#}"),
            };
            item.links = match capture_plugin_net_transaction_links(admin.as_ref(), &rule_entry(&item.request, &item.original)) {
                Ok(links) => links,
                Err(err) => throwf!("inspect network transaction interfaces: {err:#}"),
            };
        }
        if self.plugin_rule_transaction_writes_nothing(&items) {
            return Ok(completed(items.len()));
        }
        let record = match begin_plugin_rule_net_transaction(db.as_ref(), self.plugin().id(), &items) {
            Ok(record) => record,
            Err(err) => throwf!("{API}: create recovery journal: {err:#}"),
        };
        let mut run = NetTransactionRun { host: self, api: API, record };
        for (index, item) in items.iter().enumerate() {
            run.mark_started(index + 1)?;
            if let Err(err) = self.apply_plugin_rule_batch_item(admin.as_ref(), item) {
                return Err(run.fail(err));
            }
        }
        for item in &items {
            if let Err(err) = self.release_restored_plugin_rule_lease(&item.request, item.present) {
                return Err(run.fail(anyhow!("finalize policy rule lease: {err:#}")));
            }
        }
        run.complete()?;
        Ok(completed(items.len()))
    }

    /// Go `netNeighTransaction`: `net.neigh.transaction([{op, request}])`.
    pub fn net_neigh_transaction(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "net.neigh.transaction";
        let values = self.net_batch_values(call, API)?;
        let mut items = Vec::with_capacity(values.len());
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for value in values {
            let present = value.operation == "replace";
            let req = self.net_neigh_request(&FunctionCall { arguments: vec![value.request], ..Default::default() }, API, present)?;
            require_net_access(self, "neigh.write", &req.interface, API)?;
            let key = plugin_control_net_neigh_lease_key(&req);
            if !seen.insert(key.clone()) {
                throwf!("{API}: duplicate neighbor slot {key}");
            }
            items.push(PluginControlNetNeighBatchItem::new(req, present));
        }
        self.net_neigh_transaction_items(items)
    }

    /// Go `netNeighTransactionItems`.
    pub fn net_neigh_transaction_items(&self, mut items: Vec<PluginControlNetNeighBatchItem>) -> HostResult<Value> {
        const API: &str = "net.neigh.transaction";
        let refs: Vec<PluginOwnedResourceRef> = items
            .iter()
            .map(|item| PluginOwnedResourceRef::new(PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, &plugin_control_net_neigh_lease_key(&item.request)))
            .collect();
        let related: Vec<PluginOwnedResourceRef> = items.iter().flat_map(|item| plugin_net_transaction_link_refs(&neigh_entry(&item.request, &[]))).collect();
        let _unlock = self.lock_plugin_net_mutation(&refs, API, &related)?;

        let namespaces: Vec<&str> = items.iter().map(|item| item.request.namespace.as_str()).collect();
        let namespace = self.require_single_plugin_net_batch_namespace(&namespaces, API)?;
        let admin = self.net_admin_in_namespace_or_throw(&namespace, API)?;
        let namespace_id = match self.plugin_control_namespace_identity(&namespace) {
            Ok(identity) => identity,
            Err(err) => throwf!("{API}: inspect namespace identity: {err:#}"),
        };
        let db = self.db();
        for item in items.iter_mut() {
            item.namespace_id = namespace_id.clone();
            let dev = match admin.link_get(&item.request.interface) {
                Ok(dev) => dev,
                Err(err) => throwf!("{API}: inspect neighbor interface {}: {err:#}", item.request.interface),
            };
            if let Err(err) = self.plugin_owned_link_state(&item.request.namespace, &item.request.interface, API) {
                throwf!("{API}: {err:#}");
            }
            let mut metadata = PluginOwnedNeighMutation::default();
            let key = plugin_control_net_neigh_lease_key(&item.request);
            item.lease_before = match capture_plugin_net_lease_snapshot(db.as_ref(), self.plugin().id(), PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, &key, &mut metadata) {
                Ok(snapshot) => snapshot,
                Err(err) => throwf!("{API}: {err:#}"),
            };
            item.original = match admin.neigh_snapshot(&item.request) {
                Ok(original) => original,
                Err(err) => throwf!("{API}: snapshot current neighbor: {err:#}"),
            };
            item.if_index = dev.if_index;
            item.links = match capture_plugin_net_transaction_links(admin.as_ref(), &neigh_entry(&item.request, &item.original)) {
                Ok(links) => links,
                Err(err) => throwf!("inspect network transaction interfaces: {err:#}"),
            };
        }
        if self.plugin_neigh_transaction_writes_nothing(&items) {
            return Ok(completed(items.len()));
        }
        let record = match begin_plugin_neigh_net_transaction(db.as_ref(), self.plugin().id(), &items) {
            Ok(record) => record,
            Err(err) => throwf!("{API}: create recovery journal: {err:#}"),
        };
        let mut run = NetTransactionRun { host: self, api: API, record };
        for (index, item) in items.iter().enumerate() {
            run.mark_started(index + 1)?;
            if let Err(err) = self.apply_plugin_neigh_batch_item(admin.as_ref(), item) {
                return Err(run.fail(err));
            }
        }
        for item in &items {
            if let Err(err) = self.release_restored_plugin_neigh_lease(&item.request, item.present) {
                return Err(run.fail(anyhow!("finalize neighbor lease: {err:#}")));
            }
        }
        run.complete()?;
        Ok(completed(items.len()))
    }

    /// Go `requireSinglePluginNetBatchNamespace`.
    pub fn require_single_plugin_net_batch_namespace(&self, namespaces: &[&str], operation: &str) -> HostResult<String> {
        let mut selected = "host".to_string();
        for (index, namespace) in namespaces.iter().enumerate() {
            let normalized = match normalize_plugin_control_request_namespace(namespace) {
                Ok(normalized) => normalized,
                Err(err) => throwf!("{operation}: operation {index}: {err:#}"),
            };
            if index == 0 {
                selected = normalized;
                continue;
            }
            if normalized != selected {
                throwf!("{operation}: all operations must target the same namespace");
            }
        }
        Ok(selected)
    }

    /// Go `netBatchValues`: the `[{op, request}]` array (an item without
    /// `request` is its own request).
    pub fn net_batch_values(&self, call: &FunctionCall, operation: &str) -> HostResult<Vec<PluginControlNetBatchValue>> {
        let first = call.argument(0);
        if call.arguments.is_empty() || first.is_undefined() || first.is_null() {
            throwf!("{operation}: operations are required");
        }
        let array = first.to_object()?;
        if array.class_name() != "Array" {
            throwf!("{operation}: operations must be an array");
        }
        let length_value = array.get("length").unwrap_or_default();
        if length_value.is_undefined() || length_value.is_null() {
            throwf!("{operation}: operations must be an array");
        }
        let length = length_value.to_integer();
        if !(1..=PLUGIN_CONTROL_NET_BATCH_MAX_OPERATIONS).contains(&length) {
            throwf!("{operation}: operation count must be between 1 and {PLUGIN_CONTROL_NET_BATCH_MAX_OPERATIONS}");
        }
        let mut out = Vec::with_capacity(length as usize);
        for i in 0..length {
            let value = match array.get(&i.to_string()) {
                Some(value) if !value.is_undefined() && !value.is_null() => value,
                _ => throwf!("{operation}: operation {i} is missing"),
            };
            let item = value.to_object()?;
            let op = veer_gocompat::strings::to_lower(&crate::plugin_control_net::first_string_object_field(&item, &["op", "operation"]));
            if op != "replace" && op != "delete" {
                throwf!("{operation}: operation {i} op must be replace or delete");
            }
            let mut request = item.get("request").unwrap_or_default();
            if request.is_undefined() || request.is_null() {
                request = value;
            }
            out.push(PluginControlNetBatchValue { operation: op, request });
        }
        Ok(out)
    }

    // A transaction in which every item already holds (the kernel entry is
    // exactly what is asked and the lease is exactly what the claim and
    // release would leave) writes nothing, so it needs no recovery journal:
    // a repair tick that re-asserts its routes, rules and neighbours
    // otherwise wrote and deleted a journal row per call. These checks only
    // read; any doubt or error takes the full path, which reports it.

    /// Go `pluginRouteTransactionWritesNothing`.
    fn plugin_route_transaction_writes_nothing(&self, items: &[PluginControlNetRouteBatchItem]) -> bool {
        items.iter().all(|item| {
            item.present
                && item.original.len() == 1
                && plugin_control_route_request_matches_state(&item.request, &item.original[0])
                && matches!(self.plugin_route_claim_writes_nothing(&item.request, item.present, &item.original, &item.identities), Ok(true))
        })
    }

    /// Go `pluginRuleTransactionWritesNothing`.
    fn plugin_rule_transaction_writes_nothing(&self, items: &[PluginControlNetRuleBatchItem]) -> bool {
        items.iter().all(|item| {
            item.present
                && !item.original.is_empty()
                && matches!(self.plugin_rule_claim_writes_nothing(&item.request, item.present, &item.original, &item.links), Ok(true))
        })
    }

    /// Go `pluginNeighTransactionWritesNothing`.
    fn plugin_neigh_transaction_writes_nothing(&self, items: &[PluginControlNetNeighBatchItem]) -> bool {
        items.iter().all(|item| {
            item.present
                && item.original.len() == 1
                && plugin_control_neigh_request_matches_state(&item.request, &item.original[0])
                && item.original[0].link_if_index == item.if_index
                && matches!(self.plugin_neigh_claim_writes_nothing(&item.request, item.present, &item.original, item.if_index, &item.links), Ok(true))
        })
    }

    /// Go `applyPluginRouteBatchItem`.
    fn apply_plugin_route_batch_item(&self, admin: &dyn PluginControlNetAdmin, item: &PluginControlNetRouteBatchItem) -> anyhow::Result<()> {
        self.validate_plugin_net_transaction_links(&item.namespace_id, &item.request.namespace, &item.links)?;
        self.claim_plugin_route_mutation(&item.request, item.present, &item.original, &item.identities)?;
        let mut request = item.request.clone();
        request.expected_link_indices = plugin_net_transaction_link_indices(&item.links);
        if item.present {
            if item.original.len() == 1 && plugin_control_route_request_matches_state(&request, &item.original[0]) {
                return Ok(());
            }
            return admin.route_replace(&request);
        }
        admin.route_delete(&request)
    }

    /// Go `applyPluginRuleBatchItem`.
    fn apply_plugin_rule_batch_item(&self, admin: &dyn PluginControlNetAdmin, item: &PluginControlNetRuleBatchItem) -> anyhow::Result<()> {
        self.validate_plugin_net_transaction_links(&item.namespace_id, &item.request.namespace, &item.links)?;
        self.claim_plugin_rule_mutation(&item.request, item.present, &item.original, &item.links)?;
        if item.present {
            if !item.original.is_empty() {
                return Ok(());
            }
            return admin.rule_replace(&item.request);
        }
        admin.rule_delete(&item.request)
    }

    /// Go `applyPluginNeighBatchItem`.
    fn apply_plugin_neigh_batch_item(&self, admin: &dyn PluginControlNetAdmin, item: &PluginControlNetNeighBatchItem) -> anyhow::Result<()> {
        self.validate_plugin_net_transaction_links(&item.namespace_id, &item.request.namespace, &item.links)?;
        self.claim_plugin_neigh_mutation(&item.request, item.present, &item.original, item.if_index, &item.links)?;
        let mut request = item.request.clone();
        request.expected_if_index = item.if_index;
        if item.present {
            if item.original.len() == 1
                && plugin_control_neigh_request_matches_state(&request, &item.original[0])
                && item.original[0].link_if_index == item.if_index
            {
                return Ok(());
            }
            return admin.neigh_replace(&request);
        }
        admin.neigh_delete(&request)
    }
}

