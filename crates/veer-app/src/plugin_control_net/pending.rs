//! Items of later groups' Go files the net host methods call, by their Go
//! names. Each is marked with its owner:
//!
//! - "faithful": a copy of the Go code (pure functions and small store
//!   reads) the argument checks and the read paths need; the owner replaces
//!   it with a `pub use` of its real item;
//! - "faithful when empty": Go's behaviour when there is nothing to do (no
//!   journal row, no lease row, nothing to claim), a `todo!` otherwise;
//! - "stub": `todo!` with the owner's `RIIR-NEEDS`; the host catches the
//!   panic as Go's recover and the plugin gets an error.

use anyhow::Result;

pub use crate::plugin_resource_ownership::{plugin_owned_link_identity_matches, plugin_ownership_boot_id};
pub use crate::plugin_control_netns::require_namespace_access;

// ======== plugin_control_netns.go (3c-7) ========

pub use crate::plugin_control_netns::{network_provider_or_throw, plugin_control_namespace_identity_equal, PluginControlNetworkProvider};

// ======== plugin_ipv6_assignment_plan.go (3c-10) ========

/// Go `pluginIPv6SubnetByIndex` as `(*net.IPNet).String()` prints its
/// subnet.
pub fn plugin_ipv6_subnet_by_index(parent: &veer_sys::goip::IpNet, prefix_len: i64, index: u64) -> Result<String> {
    crate::plugin_ipv6_assignment_plan::plugin_ipv6_subnet_by_index(parent, prefix_len, index).map(|subnet| subnet.to_string())
}

// ======== plugin_resource_ownership.go (3c-8) ========

pub use crate::plugin_resource_ownership::{
    as_store, clone_plugin_control_net_route_states, normalize_plugin_control_address_request, normalize_plugin_control_neigh_request,
    normalize_plugin_control_route_ip, normalize_plugin_control_route_request, normalize_plugin_control_rule_request,
    plugin_control_neigh_request_matches_state, plugin_control_net_neigh_lease_key, plugin_control_net_route_interfaces,
    plugin_control_net_route_ip_family_hint, plugin_control_net_route_lease_key, plugin_control_net_route_request_for_state,
    plugin_control_net_rule_lease_key, plugin_control_net_scoped_resource_key, plugin_control_route_request_matches_state,
    plugin_control_rule_request_matches_state, plugin_owned_link_for_restore, plugin_owned_links, plugin_owned_resource_dependencies,
    plugin_owned_resource_views, release_plugin_owned_resource_refs, restore_plugin_owned_resource, valid_plugin_owned_resource_type,
    validate_plugin_control_route_family_ip, validate_plugin_control_route_request, PluginLinkMutationSnapshot, PluginOwnedResourceRef,
    PLUGIN_OWNED_RESOURCE_TYPE_ADDRESS, PLUGIN_OWNED_RESOURCE_TYPE_LINK, PLUGIN_OWNED_RESOURCE_TYPE_LINK_OFFLOAD, PLUGIN_OWNED_RESOURCE_TYPE_LINK_QDISC, PLUGIN_OWNED_RESOURCE_TYPE_LINK_STATE,
    PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE, PLUGIN_OWNED_RESOURCE_TYPE_NEIGHBOR, PLUGIN_OWNED_RESOURCE_TYPE_ROUTE, PLUGIN_OWNED_RESOURCE_TYPE_RULE,
    PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP,
};

// ======== plugin_control_net_journal.go (3c-7) ========

pub use crate::plugin_control_net_journal::{
    begin_plugin_neigh_net_transaction, begin_plugin_route_net_transaction, begin_plugin_rule_net_transaction, capture_plugin_net_lease_snapshot,
    capture_plugin_net_transaction_links, check_pending_plugin_net_resources, complete_plugin_net_transaction, mark_plugin_net_transaction_started,
    plugin_net_transaction_entry_namespace, plugin_net_transaction_interface_names, plugin_net_transaction_link_indices, plugin_net_transaction_link_refs,
    recover_plugin_net_transactions_for_resources, rollback_pending_plugin_net_transaction_locked,
};
