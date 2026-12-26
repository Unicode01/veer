//! Port of internal/app/plugin_host_preflight.go: which runtime features
//! this host can offer plugins (kernel capabilities plus the probes of
//! plugin_host_preflight_{linux,other}.go), the features a plugin needs,
//! and the host prerequisite check of a package install.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, Result};
use veer_model::kernelcap::{CapabilityCheck, KernelCapabilities};

use crate::config::go_trim_space;
use crate::model::{LoadedPlugin, PluginHostFeatureStatus};
use crate::plugin_compatibility::PLUGIN_RUNTIME_FEATURES;

#[cfg(target_os = "linux")]
use crate::plugin_host_preflight_linux as probes;
#[cfg(not(target_os = "linux"))]
use crate::plugin_host_preflight_other as probes;

/// Go `pluginHostFeatureAvailability`.
#[derive(Debug, Clone, Default)]
pub struct PluginHostFeatureAvailability {
    /// The available features, sorted.
    pub available: Vec<String>,
    pub status: BTreeMap<String, PluginHostFeatureStatus>,
}

thread_local! {
    /// The tests' replacement of Go's `detectPluginHostKernelCapabilities`
    /// variable, for the calling thread only (Rust tests run in parallel).
    static KERNEL_CAPABILITIES_OVERRIDE: RefCell<Option<KernelCapabilities>> = const { RefCell::new(None) };
}

/// Replaces the kernel capability detection on this thread (Go tests
/// assign `detectPluginHostKernelCapabilities`); None restores it.
pub fn set_plugin_host_kernel_capabilities_override(caps: Option<KernelCapabilities>) {
    KERNEL_CAPABILITIES_OVERRIDE.with(|slot| *slot.borrow_mut() = caps);
}

/// Go `detectPluginHostKernelCapabilities`.
pub fn detect_plugin_host_kernel_capabilities() -> KernelCapabilities {
    if let Some(caps) = KERNEL_CAPABILITIES_OVERRIDE.with(|slot| slot.borrow().clone()) {
        return caps;
    }
    veer_sys::kernelcap::detect_kernel_capabilities()
}

/// The features Go marks unavailable off Linux.
const LINUX_ONLY_FEATURES: &[&str] = &[
    "control.net_admin",
    "control.net_offloads.v1",
    "control.http_client.v1",
    "control.dns_client.v1",
    "control.dns_resolvers.v1",
    "control.http_proxy.v1",
    "control.http_keep_alive.v1",
    "control.net_events.v1",
    "control.net_policy_events.v1",
    "control.net_leases.v1",
    "control.netns_provider.v1",
    "control.netns_scoped.v1",
    "control.net_policy.v1",
    "control.net_qdisc.veer_nat.v1",
    "control.net_qdisc.fq.v1",
    "control.net_transactions.v1",
    "control.raw_l2",
    "control.socket_events.v1",
    "control.sockets",
    "control.tuntap_provider.v1",
    "dataplane.tc_pipeline.v2",
    "dataplane.policy.v1",
    "dataplane.egress_targets.v1",
    "dataplane.egress_targets.ipv6_route.v1",
    "dataplane.egress_targets.ipv6_nptv6.v1",
    "dataplane.egress_targets.tcp_listener.v1",
    "dataplane.flow_evict.v1",
    "dataplane.flow_evict.interfaces.v1",
    "dataplane.accounting.v1",
    "dataplane.tcp_latency.v1",
    "dataplane.kfuncs.handoff.v1",
    "dataplane.kfuncs.handoff_ingress.v1",
    "dataplane.kfuncs.wan.v1",
    "dataplane.xdp_pipeline.v1",
    "dataplane.xdp_tc_fallback.v1",
    "dataplane.xdp_tc_egress.v1",
    "dataplane.idle_maps.v1",
    "dataplane.hook_output.v1",
    "dataplane.netfilter_pipeline.v1",
    "dataplane.netfilter_skb_dynptr.v1",
    "ebpf.bounded_reads.v1",
    "ebpf.map_transactions.v1",
    "ebpf.private_maps",
    "ebpf.map_state.v1",
    "ebpf.map_migration.v1",
    "ebpf.monotonic_clock.v1",
];

/// Go `currentPluginHostFeatureAvailability`.
pub fn current_plugin_host_feature_availability() -> PluginHostFeatureAvailability {
    let mut status: BTreeMap<String, PluginHostFeatureStatus> = BTreeMap::new();
    for feature in PLUGIN_RUNTIME_FEATURES {
        status.insert(feature.to_string(), PluginHostFeatureStatus { available: true, reason: String::new() });
    }
    #[cfg(not(all(target_os = "linux", feature = "veer_kfuncs")))]
    use crate::kernel_module_disabled as kmod;
    #[cfg(all(target_os = "linux", feature = "veer_kfuncs"))]
    use crate::kernel_module_linux as kmod;
    status.insert("dataplane.kfuncs.handoff.v1".into(), kmod::optional_kernel_module_feature_status());
    status.insert("dataplane.kfuncs.handoff_ingress.v1".into(), kmod::optional_kernel_module_ingress_feature_status());
    status.insert("dataplane.kfuncs.wan.v1".into(), kmod::optional_kernel_module_wan_feature_status());
    let caps = detect_plugin_host_kernel_capabilities();
    let mut os_name = go_trim_space(&veer_gocompat::strings::to_lower(&caps.os)).to_string();
    if os_name.is_empty() {
        os_name = crate::host_summary::GOOS.to_string();
    }
    if os_name != "linux" {
        for feature in LINUX_ONLY_FEATURES {
            status.insert(feature.to_string(), PluginHostFeatureStatus { available: false, reason: "feature requires Linux".to_string() });
        }
        return finalize_plugin_host_feature_availability(status);
    }

    let nl = &caps.netlink;
    status.insert("dataplane.tc_pipeline.v2".into(), plugin_host_feature_status_from_checks("TC pipeline", &[&caps.tc]));
    for (feature, name) in [
        ("dataplane.policy.v1", "TC policy record"),
        ("dataplane.egress_targets.v1", "TC egress targets"),
        ("dataplane.accounting.v1", "TC policy accounting"),
        ("dataplane.tcp_latency.v1", "TC handshake times"),
    ] {
        status.insert(feature.into(), plugin_host_feature_status_from_checks(name, &[&caps.tc, &caps.bpf_map_per_cpu_array]));
    }
    // IPv6 route mode: the marks of the TC program and the daemon's
    // policy rules and routing tables; NPTv6 adds TC programs on the exit
    // (with the LPM trie the core object already needs).
    for (feature, name) in
        [("dataplane.egress_targets.ipv6_route.v1", "TC IPv6 egress routes"), ("dataplane.egress_targets.ipv6_nptv6.v1", "TC NPTv6")]
    {
        status.insert(
            feature.into(),
            plugin_host_feature_status_from_checks(name, &[&caps.tc, &caps.bpf_map_per_cpu_array, &nl.route_socket, &nl.route_list]),
        );
    }
    status.insert(
        "dataplane.xdp_pipeline.v1".into(),
        plugin_host_feature_status_from_checks("XDP plugin pipeline", &[&caps.bpfxdp, &caps.bpf_map_prog_array, &nl.link_list]),
    );
    status.insert(
        "dataplane.xdp_tc_fallback.v1".into(),
        plugin_host_feature_status_from_checks("XDP plugin TC fallback", &[&caps.bpfxdp, &caps.bpf_map_prog_array, &nl.link_list, &caps.tc]),
    );
    status.insert(
        "dataplane.xdp_tc_egress.v1".into(),
        plugin_host_feature_status_from_checks("XDP plugin TC egress programs", &[&caps.bpfxdp, &caps.bpf_map_prog_array, &nl.link_list, &caps.tc]),
    );
    if !crate::edition::XDP {
        for feature in XDP_PLUGIN_FEATURES {
            status.insert(feature.to_string(), PluginHostFeatureStatus { available: false, reason: crate::edition::NO_XDP.to_string() });
        }
    }
    status.insert(
        "dataplane.netfilter_pipeline.v1".into(),
        plugin_host_feature_status_from_checks("Netfilter plugin pipeline", &[&caps.bpf_netfilter, &caps.netfilter_attach]),
    );
    status.insert(
        "dataplane.netfilter_skb_dynptr.v1".into(),
        plugin_host_feature_status_from_checks("Netfilter skb dynptr access", &[&caps.bpf_netfilter, &caps.bpf_netfilter_dynptr]),
    );
    let map_status = plugin_host_feature_status_from_checks(
        "eBPF private maps",
        &[&caps.bpf_map_array, &caps.bpf_map_hash, &caps.bpf_map_per_cpu_hash, &caps.bpf_map_per_cpu_array, &caps.bpf_map_prog_array],
    );
    for feature in ["ebpf.private_maps", "ebpf.map_state.v1", "ebpf.map_migration.v1", "ebpf.map_transactions.v1"] {
        status.insert(feature.into(), map_status.clone());
    }
    status.insert(
        "ebpf.bounded_reads.v1".into(),
        plugin_host_feature_status_from_checks(
            "bounded eBPF map reads",
            &[&caps.bpf_map_array, &caps.bpf_map_hash, &caps.bpf_map_per_cpu_hash, &caps.bpf_map_per_cpu_array, &caps.bpf_map_ring_buf],
        ),
    );
    let net_admin = plugin_host_feature_status_from_checks("route netlink", &[&nl.route_socket, &nl.link_list, &nl.route_list]);
    status.insert("control.net_admin".into(), net_admin.clone());
    status.insert("control.net_offloads.v1".into(), probes::plugin_net_offload_feature_status());
    status.insert("control.net_leases.v1".into(), net_admin.clone());
    status.insert("control.net_policy.v1".into(), net_admin.clone());
    status.insert("control.net_transactions.v1".into(), net_admin.clone());
    status.insert(
        "control.net_events.v1".into(),
        plugin_host_feature_status_from_checks(
            "route netlink events",
            &[&nl.link_subscribe, &nl.address_subscribe, &nl.neighbor_subscribe, &nl.route_subscribe],
        ),
    );
    // Rule events need only the routing groups; offload events also need
    // ethtool netlink (Linux 5.6), without which none arrive.
    status.insert("control.net_policy_events.v1".into(), net_admin);
    status.insert("control.raw_l2".into(), probes::plugin_raw_l2_feature_status());
    let netns = probes::plugin_network_namespace_feature_status();
    status.insert("control.netns_provider.v1".into(), netns.clone());
    status.insert("control.netns_scoped.v1".into(), netns);
    status.insert("control.tuntap_provider.v1".into(), probes::plugin_tun_tap_feature_status());
    finalize_plugin_host_feature_availability(status)
}

/// Go `pluginHostFeatureStatusFromChecks`.
pub fn plugin_host_feature_status_from_checks(label: &str, checks: &[&CapabilityCheck]) -> PluginHostFeatureStatus {
    let reasons: Vec<String> = checks
        .iter()
        .filter(|check| !check.available)
        .map(|check| {
            let reason = go_trim_space(&check.reason);
            if reason.is_empty() {
                "required kernel capability is unavailable".to_string()
            } else {
                reason.to_string()
            }
        })
        .collect();
    if reasons.is_empty() {
        return PluginHostFeatureStatus { available: true, reason: String::new() };
    }
    PluginHostFeatureStatus { available: false, reason: format!("{label} unavailable: {}", reasons.join("; ")) }
}

/// Go `finalizePluginHostFeatureAvailability`.
pub fn finalize_plugin_host_feature_availability(status: BTreeMap<String, PluginHostFeatureStatus>) -> PluginHostFeatureAvailability {
    let available = status.iter().filter(|(_, item)| item.available).map(|(feature, _)| feature.clone()).collect();
    PluginHostFeatureAvailability { available, status }
}

/// Go `pluginRequiredHostFeatures`: the host features a plugin's
/// declarations need, sorted.
pub fn plugin_required_host_features(plugin: &LoadedPlugin) -> Vec<String> {
    use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
    use crate::plugin_runtime::{PLUGIN_ENGINE_NETFILTER, PLUGIN_OBJECT_MAP_MIGRATE};
    let mut required: BTreeSet<&'static str> = BTreeSet::new();
    let mut compatibility_features: BTreeSet<String> = BTreeSet::new();
    if let Some(compatibility) = plugin.plugin_manifest__compatibility.as_deref() {
        for feature in compatibility.features.iter() {
            compatibility_features.insert(feature.clone());
        }
    }
    if let Some(control) = plugin.control() {
        if !control.namespace_access.is_empty() {
            required.insert("control.netns_scoped.v1");
        }
        for permission in control.permissions.iter() {
            match permission.as_str() {
                "ebpf.map_read" | "ebpf.map_write" => {
                    required.insert("ebpf.private_maps");
                }
                "dataplane.flow_evict" => {
                    required.insert("dataplane.flow_evict.v1");
                }
                "dataplane.accounting_read" => {
                    required.insert("dataplane.accounting.v1");
                }
                "net.admin" => {
                    required.insert("control.net_admin");
                    required.insert("control.net_leases.v1");
                }
                "net.l2" => {
                    required.insert("control.raw_l2");
                }
                "net.http" => {
                    required.insert("control.http_client.v1");
                }
                "net.dns" => {
                    required.insert("control.dns_client.v1");
                }
                "net.namespace" => {
                    required.insert("control.netns_provider.v1");
                }
                "net.tuntap" => {
                    required.insert("control.tuntap_provider.v1");
                }
                "net.tcp" | "net.udp" => {
                    required.insert("control.sockets");
                }
                "net.icmp" => {
                    required.insert("control.net_icmp.v1");
                }
                _ => {}
            }
        }
    }
    for object in plugin.objects.iter() {
        if !object.variants.is_empty() {
            required.insert("ebpf.object_variants.v1");
        }
        if !object.state_maps.is_empty() {
            required.insert("ebpf.map_state.v1");
        }
        if object.state_maps.iter().any(|state_map| state_map.policy == PLUGIN_OBJECT_MAP_MIGRATE) {
            required.insert("ebpf.map_migration.v1");
        }
    }
    if crate::dataplane_policy::plugin_has_egress_target_plans_resource(plugin) {
        required.insert("dataplane.egress_targets.v1");
    }
    if let Some(ui) = plugin.ui.as_deref() {
        if !ui.navigate.is_empty() {
            required.insert("ui.navigate.v1");
        }
        if !ui.dashboard_widgets.is_empty() {
            required.insert("ui.dashboard_widgets.v1");
        }
    }
    for hook in plugin.hooks.iter() {
        if !hook.policy.is_empty() {
            required.insert("dataplane.policy.v1");
        }
        if hook.policy.iter().any(|item| item == crate::plugin_manifest::PLUGIN_HOOK_POLICY_ACCOUNTING) {
            required.insert("dataplane.accounting.v1");
        }
        if hook.binding_required {
            required.insert("dataplane.hook_bindings.v1");
        }
        if !hook.before.is_empty() || !hook.after.is_empty() {
            required.insert("dataplane.hook_order.v1");
        }
        if hook.engine == KERNEL_ENGINE_TC && crate::plugin_manifest::valid_plugin_dataplane_hook_stage(&hook.stage) {
            required.insert("dataplane.tc_pipeline.v2");
        } else if hook.engine == KERNEL_ENGINE_XDP {
            required.insert("dataplane.xdp_pipeline.v1");
            if !hook.tc_fallback.is_empty() {
                required.insert("dataplane.xdp_tc_fallback.v1");
            }
            if !hook.tc_egress.is_empty() {
                required.insert("dataplane.xdp_tc_egress.v1");
            }
        } else if hook.engine == PLUGIN_ENGINE_NETFILTER {
            required.insert("dataplane.netfilter_pipeline.v1");
        }
    }
    if !plugin.services.is_empty() {
        required.insert("control.typed_services.v1");
    }
    for subscription in plugin.event_subscriptions.iter() {
        if pending::plugin_event_topic_requires_net_admin(&subscription.topic) {
            required.insert("control.net_events.v1");
        }
        match subscription.topic.as_str() {
            "net.rule" | "net.offload" => {
                required.insert("control.net_policy_events.v1");
            }
            "process" | "process.state" => {
                required.insert("control.process_events.v1");
            }
            _ => {}
        }
    }
    let mut out: BTreeSet<String> = required.into_iter().map(str::to_string).collect();
    out.extend(compatibility_features);
    out.into_iter().collect()
}

/// The features of the XDP plugin pipeline, which a build without the `xdp`
/// feature lacks.
const XDP_PLUGIN_FEATURES: &[&str] = &["dataplane.xdp_pipeline.v1", "dataplane.xdp_tc_fallback.v1", "dataplane.xdp_tc_egress.v1"];

/// Go `checkPluginHostPrerequisites`. A plugin with DHCPv4 or IPv6
/// assignment plans also needs the managed networks of this build.
pub fn check_plugin_host_prerequisites(plugin: &LoadedPlugin) -> Result<()> {
    let availability = current_plugin_host_feature_availability();
    let mut failures = Vec::new();
    if !crate::edition::MANAGED_NET {
        let plans = [crate::plugin_dhcpv4_plan::PLUGIN_DHCPV4_PLANS_RESOURCE_ID, crate::plugin_ipv6_assignment_plan::PLUGIN_IPV6_ASSIGNMENT_PLANS_RESOURCE_ID];
        for resource in plugin.resources.iter().filter(|resource| plans.contains(&resource.id.as_str())) {
            failures.push(format!("{}: {}", resource.id, crate::edition::NO_MANAGED_NET));
        }
    }
    for feature in plugin_required_host_features(plugin) {
        let Some(state) = availability.status.get(&feature) else { continue };
        if state.available {
            continue;
        }
        let mut reason = go_trim_space(&state.reason).to_string();
        if reason.is_empty() {
            reason = "feature is unavailable on this host".to_string();
        }
        failures.push(format!("{feature}: {reason}"));
    }
    if !failures.is_empty() {
        return Err(anyhow!("required host capabilities are unavailable: {}", failures.join("; ")));
    }
    Ok(())
}

/// Items of later groups this module uses (faithful copies).
pub mod pending {
    pub use crate::plugin_control_events::plugin_event_topic_requires_net_admin;
}

#[cfg(test)]
mod tests;
