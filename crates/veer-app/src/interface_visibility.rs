//! Port of internal/app/interface_visibility.go: interface lists for users
//! leave out the links plugins own as internal plumbing.
//!
//! Plugins mark the links they own as internal plumbing (for example the
//! pipeline end of a WAN boundary). Names alone cannot distinguish those
//! from an administrator's own devices, so a link is hidden only while its
//! claim still matches the live device on this boot, and a veth only while
//! its peer is the one the same plugin owns.
//!
//! The functions read the store and, through `get`, the live links; they
//! block.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use veer_store::{self as store, RuleStore};

use crate::host_network::{HostNetworkInterface, InterfaceInfo};
use crate::model::PluginOwnedLinkClaim;
use pending::{
    normalize_plugin_control_namespace, plugin_owned_link_identity_matches, plugin_ownership_boot_id, PluginControlNetLinkInfo,
    PLUGIN_OWNED_RESOURCE_TYPE_LINK,
};

/// Go `internalPluginLinkNames`: the names of the internal links whose
/// claims match the live devices. A store error hides nothing.
pub fn internal_plugin_link_names(db: &dyn RuleStore, get: &dyn Fn(&str) -> Result<PluginControlNetLinkInfo>) -> BTreeSet<String> {
    let Ok(owned) = store::get_plugin_owned_resources(db, "") else {
        return BTreeSet::new();
    };
    struct OwnedLink {
        plugin: String,
        claim: PluginOwnedLinkClaim,
    }
    let boot_id = plugin_ownership_boot_id();
    let mut links: BTreeMap<String, OwnedLink> = BTreeMap::new();
    for item in owned {
        if item.resource_type != PLUGIN_OWNED_RESOURCE_TYPE_LINK {
            continue;
        }
        let mut claim = PluginOwnedLinkClaim::default();
        if veer_gocompat::json::unmarshal(item.metadata_json.as_bytes(), &mut claim).is_err() {
            continue;
        }
        if normalize_plugin_control_namespace(&claim.namespace) == "host" && claim.boot_id == boot_id {
            links.insert(claim.name.clone(), OwnedLink { plugin: item.plugin_id, claim });
        }
    }
    let mut hidden = BTreeSet::new();
    for (name, link) in &links {
        let claim = &link.claim;
        if !claim.internal || claim.if_index <= 0 || claim.mac.is_empty() {
            continue;
        }
        let Ok(info) = get(name) else { continue };
        if !plugin_owned_link_identity_matches(&info, claim.if_index, &claim.kind, &claim.mac) {
            continue;
        }
        if claim.kind == "veth" {
            let Some(peer) = links.get(&claim.peer) else { continue };
            if peer.plugin != link.plugin
                || peer.claim.peer != *name
                || peer.claim.kind != "veth"
                || peer.claim.if_index <= 0
                || peer.claim.mac.is_empty()
            {
                continue;
            }
            let Ok(peer_info) = get(&peer.claim.name) else { continue };
            if !plugin_owned_link_identity_matches(&peer_info, peer.claim.if_index, &peer.claim.kind, &peer.claim.mac)
                || info.peer_if_index != peer_info.if_index
                || peer_info.peer_if_index != info.if_index
            {
                continue;
            }
        }
        hidden.insert(name.clone());
    }
    hidden
}

pub fn user_interface_infos(
    db: &dyn RuleStore,
    infos: &[InterfaceInfo],
    get: &dyn Fn(&str) -> Result<PluginControlNetLinkInfo>,
) -> Vec<InterfaceInfo> {
    let hidden = internal_plugin_link_names(db, get);
    infos.iter().filter(|info| !hidden.contains(&info.name)).cloned().collect()
}

pub fn user_host_network_interfaces(
    db: &dyn RuleStore,
    infos: &[HostNetworkInterface],
    get: &dyn Fn(&str) -> Result<PluginControlNetLinkInfo>,
) -> Vec<HostNetworkInterface> {
    let hidden = internal_plugin_link_names(db, get);
    infos.iter().filter(|info| !hidden.contains(&info.name)).cloned().collect()
}

/// Types and functions of later groups this module uses. They are small
/// and pure, so they are faithful copies (the tests need them); the
/// coordinator replaces them with the owners' ports at merge.
pub mod pending {
    use std::sync::OnceLock;

    use crate::config::go_trim_space;

    /// RIIR-NEEDS(3c-8): plugin_resource_ownership.go `pluginOwnedResourceTypeLink`.
    pub const PLUGIN_OWNED_RESOURCE_TYPE_LINK: &str = "net.link";

    /// RIIR-NEEDS(3c-6): plugin_control_net.go `pluginControlNetLinkInfo`
    /// (faithful fields; Go `int` is i64).
    #[derive(Debug, Clone, Default)]
    pub struct PluginControlNetLinkInfo {
        pub namespace: String,
        pub name: String,
        pub alias: String,
        pub created: bool,
        pub if_index: i64,
        pub kind: String,
        pub tun_mode: String,
        pub tun_vnet_header: bool,
        pub parent: String,
        pub mtu: i64,
        pub mac: String,
        pub up: bool,
        pub arp: bool,
        pub oper_state: String,
        pub addresses: Vec<String>,
        pub peer_name: String,
        pub peer_if_index: i64,
        pub master_name: String,
        pub master_if_index: i64,
        pub promiscuous: bool,
        pub gso_max_size: i64,
        pub gso_max_segs: i64,
        pub vlan_id: i64,
        pub vlan_protocol: String,
        pub vrf_table: u32,
        pub statistics: Option<PluginControlNetLinkStatistics>,
    }

    /// RIIR-NEEDS(3c-6): plugin_control_net.go `pluginControlNetLinkStatistics`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginControlNetLinkStatistics {
        pub rx_packets: u64,
        pub tx_packets: u64,
        pub rx_bytes: u64,
        pub tx_bytes: u64,
        pub rx_errors: u64,
        pub tx_errors: u64,
        pub rx_dropped: u64,
        pub tx_dropped: u64,
    }

    /// RIIR-NEEDS(3c-3): plugin_control.go `normalizePluginControlNamespace`.
    pub fn normalize_plugin_control_namespace(namespace: &str) -> String {
        let namespace = go_trim_space(&veer_gocompat::strings::to_lower(namespace)).to_string();
        if namespace.is_empty() {
            return "host".to_string();
        }
        namespace
    }

    /// RIIR-NEEDS(3c-8): plugin_resource_ownership.go
    /// `pluginOwnedLinkIdentityMatches`.
    pub fn plugin_owned_link_identity_matches(info: &PluginControlNetLinkInfo, if_index: i64, kind: &str, mac: &str) -> bool {
        if if_index > 0 && info.if_index != if_index {
            return false;
        }
        if !kind.is_empty() && !info.kind.is_empty() && info.kind != kind {
            return false;
        }
        if !mac.is_empty() && !info.mac.is_empty() && !veer_gocompat::strings::equal_fold(&info.mac, mac) {
            return false;
        }
        true
    }

    /// RIIR-NEEDS(3c-8): plugin_resource_ownership.go `pluginOwnershipBootID`
    /// (read once from /proc/sys/kernel/random/boot_id; Go tests replace the
    /// variable).
    pub fn plugin_ownership_boot_id() -> String {
        static BOOT_ID: OnceLock<String> = OnceLock::new();
        BOOT_ID
            .get_or_init(|| {
                let Ok(raw) = std::fs::read("/proc/sys/kernel/random/boot_id") else {
                    return String::new();
                };
                let raw = String::from_utf8_lossy(&raw);
                let value = go_trim_space(&raw);
                if value.len() > 128 || value.contains(['\0', '\r', '\n']) {
                    return String::new();
                }
                value.to_string()
            })
            .clone()
    }
}

#[cfg(test)]
mod tests {
    //! Port of interface_visibility_test.go.

    use std::collections::BTreeMap;

    use anyhow::anyhow;
    use veer_gocompat::json;

    use super::*;
    use crate::db::test_support::open_test_db;

    fn link(name: &str, if_index: i64, mac: &str, peer_if_index: i64) -> PluginControlNetLinkInfo {
        PluginControlNetLinkInfo {
            name: name.into(),
            if_index,
            kind: "veth".into(),
            mac: mac.into(),
            peer_if_index,
            ..Default::default()
        }
    }

    #[test]
    fn user_interface_infos_hide_only_current_internal_plugin_links() {
        for fault in ["", "index", "mac", "peer", "boot", "namespace", "owner", "missing", "public"] {
            let db = open_test_db();
            let mut links: BTreeMap<String, PluginControlNetLinkInfo> = BTreeMap::new();
            links.insert("wan0".into(), link("wan0", 10, "02:00:00:00:00:01", 11));
            links.insert("pipe0".into(), link("pipe0", 11, "02:00:00:00:00:02", 10));
            for name in ["wan0", "pipe0"] {
                let mut l = links[name].clone();
                let peer = if name == "wan0" { "pipe0" } else { "wan0" };
                let mut claim = PluginOwnedLinkClaim {
                    name: name.into(),
                    kind: "veth".into(),
                    if_index: l.if_index,
                    mac: l.mac.clone(),
                    peer: peer.into(),
                    boot_id: plugin_ownership_boot_id(),
                    ..Default::default()
                };
                let mut owner = "boundary_plugin";
                if name == "pipe0" {
                    claim.internal = fault != "public";
                    match fault {
                        "index" => l.if_index += 1,
                        "mac" => l.mac = "02:00:00:00:99:99".into(),
                        "peer" => l.peer_if_index += 1,
                        "boot" => claim.boot_id = "previous-boot".into(),
                        "namespace" => claim.namespace = "other".into(),
                        "owner" => owner = "other",
                        _ => {}
                    }
                    links.insert(name.into(), l);
                }
                let data = json::marshal(&claim).unwrap();
                store::add_plugin_owned_resource(
                    &*db,
                    &store::PluginOwnedResource {
                        plugin_id: owner.into(),
                        resource_type: PLUGIN_OWNED_RESOURCE_TYPE_LINK.into(),
                        resource_key: name.into(),
                        metadata_json: String::from_utf8(data).unwrap(),
                        ..Default::default()
                    },
                )
                .unwrap();
            }
            if fault == "missing" {
                links.remove("pipe0");
            }
            let infos: Vec<InterfaceInfo> =
                ["eth0", "wan0", "pipe0", "veervpnp9"].iter().map(|n| InterfaceInfo { name: n.to_string(), ..Default::default() }).collect();
            let get = |name: &str| links.get(name).cloned().ok_or_else(|| anyhow!("missing"));
            let got = user_interface_infos(&*db, &infos, &get);
            let want = if fault.is_empty() { 3 } else { 4 };
            assert_eq!(got.len(), want, "fault {fault:?}: visible interfaces {:?}", got.iter().map(|i| &i.name).collect::<Vec<_>>());
            assert_eq!(got.last().unwrap().name, "veervpnp9");

            let host_infos: Vec<HostNetworkInterface> =
                infos.iter().map(|info| HostNetworkInterface { name: info.name.clone(), ..Default::default() }).collect();
            let host_got = user_host_network_interfaces(&*db, &host_infos, &get);
            let host_names: Vec<&str> = host_got.iter().map(|i| i.name.as_str()).collect();
            let names: Vec<&str> = got.iter().map(|i| i.name.as_str()).collect();
            assert_eq!(host_names, names, "fault {fault:?}");
        }
    }

    #[test]
    fn link_identity_matching_ignores_unknown_fields() {
        let info = link("pipe0", 11, "02:00:00:00:00:AA", 10);
        assert!(plugin_owned_link_identity_matches(&info, 11, "veth", "02:00:00:00:00:aa"));
        assert!(plugin_owned_link_identity_matches(&info, 0, "", ""));
        assert!(!plugin_owned_link_identity_matches(&info, 12, "veth", ""));
        assert!(!plugin_owned_link_identity_matches(&info, 0, "macvlan", ""));
        assert_eq!(normalize_plugin_control_namespace("  HOST "), "host");
        assert_eq!(normalize_plugin_control_namespace(""), "host");
    }
}
