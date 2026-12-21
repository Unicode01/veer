//! The host preflight cases of plugin_compatibility_test.go
//! (TestPluginHostPreflight*), and the pluginRequiredHostFeatures cases of
//! idle_wakeups_test.go, plugin_hook_tc_egress_test.go,
//! plugin_hook_tc_fallback_test.go and plugin_netfilter_test.go.

use super::*;
use crate::model::{PluginCompatibility, PluginControl, PluginEventSubscription, PluginHook, PluginObject, PluginObjectStateMap};
use veer_gocompat::json::GoValue;

fn ok() -> CapabilityCheck {
    CapabilityCheck { available: true, ..Default::default() }
}

fn missing(reason: &str) -> CapabilityCheck {
    CapabilityCheck { available: false, reason: reason.to_string() }
}

/// Go's `detectPluginHostKernelCapabilities = ...` with the cleanup.
struct Override;

impl Override {
    fn set(caps: KernelCapabilities) -> Override {
        set_plugin_host_kernel_capabilities_override(Some(caps));
        Override
    }
}

impl Drop for Override {
    fn drop(&mut self) {
        set_plugin_host_kernel_capabilities_override(None);
    }
}

fn plugin(id: &str) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.to_string();
    plugin.plugin_manifest__version = "1.0.0".to_string();
    plugin.status = "active".to_string();
    plugin.enabled = true;
    plugin
}

fn hook(id: &str, engine: &str, stage: &str, program: &str) -> PluginHook {
    PluginHook { id: id.into(), engine: engine.into(), attach: "ingress".into(), stage: stage.into(), program: program.into(), mode: "observe".into(), ..Default::default() }
}

fn err_text(plugin: &LoadedPlugin) -> String {
    check_plugin_host_prerequisites(plugin).err().map(|err| format!("{err:#}")).unwrap_or_default()
}

/// Go TestPluginHostPreflightRejectsUnavailableInferredXDPFeature.
#[test]
fn rejects_unavailable_inferred_xdp_feature() {
    let mut caps = KernelCapabilities { os: "linux".into(), bpfxdp: missing("test verifier rejected xdp"), bpf_map_prog_array: ok(), ..Default::default() };
    caps.netlink.link_list = ok();
    let mut plugin = plugin("xdp_pipeline");
    let mut xdp = hook("pre", "xdp", "pre_forward", "dataplane:pre");
    xdp.interfaces = vec!["eth0".to_string()].into();
    plugin.hooks = vec![xdp].into();
    {
        let _guard = Override::set(caps.clone());
        let text = err_text(&plugin);
        // A build without XDP gives its own reason.
        let reason = if crate::edition::XDP { "test verifier rejected xdp" } else { crate::edition::NO_XDP };
        assert!(text.contains("dataplane.xdp_pipeline.v1") && text.contains(reason), "XDP preflight error = {text}");
    }
    caps.bpfxdp = ok();
    let _guard = Override::set(caps);
    assert_eq!(check_plugin_host_prerequisites(&plugin).is_ok(), crate::edition::XDP, "{}", err_text(&plugin));
}

// Plans the managed networks carry out need them in this build.
#[test]
fn plans_of_managed_networks_need_them() {
    let mut caps = KernelCapabilities { os: "linux".into(), ..Default::default() };
    caps.netlink.link_list = ok();
    let _guard = Override::set(caps);
    for resource in ["dhcpv4_plans", "ipv6_assignment_plans"] {
        let mut plugin = plugin("lan");
        plugin.resources = vec![crate::model::PluginResource { id: resource.into(), ..Default::default() }].into();
        let text = err_text(&plugin);
        assert_eq!(text.is_empty(), crate::edition::MANAGED_NET, "{resource}: {text}");
        if !crate::edition::MANAGED_NET {
            assert!(text.contains(&format!("{resource}: {}", crate::edition::NO_MANAGED_NET)), "{text}");
        }
    }
    let mut other = plugin("other");
    other.resources = vec![crate::model::PluginResource { id: "egress_nat_plans".into(), ..Default::default() }].into();
    check_plugin_host_prerequisites(&other).unwrap();
}

/// Go TestPluginHostPreflightRejectsUnavailableInferredTCFeature.
#[test]
fn rejects_unavailable_inferred_tc_feature() {
    let mut caps = KernelCapabilities {
        os: "linux".into(),
        bpf_map_array: ok(),
        bpf_map_hash: ok(),
        bpf_map_lru_hash: ok(),
        bpf_map_per_cpu_hash: ok(),
        bpf_map_per_cpu_array: ok(),
        bpf_map_prog_array: ok(),
        bpf_map_ring_buf: ok(),
        bpf_sched_cls: ok(),
        tc: missing("test verifier rejected sched_cls"),
        ..Default::default()
    };
    caps.netlink.route_socket = ok();
    caps.netlink.link_list = ok();
    caps.netlink.route_list = ok();
    let mut plugin = plugin("pipeline");
    plugin.hooks = vec![hook("forward", "tc", "forward", "dataplane:forward")].into();
    {
        let _guard = Override::set(caps.clone());
        let text = err_text(&plugin);
        assert!(text.contains("dataplane.tc_pipeline.v2") && text.contains("test verifier rejected"), "TC preflight error = {text}");
        let capabilities = crate::plugin_runtime::plugin_runtime_capabilities(Some(&crate::plugin_control_runtime::test_support::plugins_enabled_test_config(Default::default())));
        assert!(
            !capabilities.feature_status.get("dataplane.tc_pipeline.v2").is_some_and(|status| status.available)
                && !capabilities.available_features.iter().any(|feature| feature == "dataplane.tc_pipeline.v2"),
            "runtime capability availability = {capabilities:?}"
        );
    }
    caps.tc = ok();
    let _guard = Override::set(caps);
    check_plugin_host_prerequisites(&plugin).unwrap();
}

/// Go TestPluginHostPreflightInfersPrivateMapRequirements.
#[test]
fn infers_private_map_requirements() {
    let mut caps = KernelCapabilities {
        os: "linux".into(),
        bpf_map_array: ok(),
        bpf_map_hash: missing("test hash maps unavailable"),
        bpf_map_per_cpu_hash: ok(),
        bpf_map_per_cpu_array: ok(),
        bpf_map_prog_array: ok(),
        bpf_sched_cls: ok(),
        tc: ok(),
        ..Default::default()
    };
    let mut plugin = plugin("map_plugin");
    plugin.plugin_manifest__control = Some(Box::new(PluginControl { permissions: vec!["ebpf.map_write".to_string()].into(), ..Default::default() }));
    {
        let _guard = Override::set(caps.clone());
        let text = err_text(&plugin);
        assert!(text.contains("ebpf.private_maps") && text.contains("test hash maps unavailable"), "private map preflight error = {text}");
        assert!(!current_plugin_host_feature_availability().status["ebpf.map_transactions.v1"].available);
        plugin.objects = vec![PluginObject {
            state_maps: vec![
                PluginObjectStateMap { name: "sessions_v1".into(), policy: "preserve".into(), schema_version: 1, ..Default::default() },
                PluginObjectStateMap { name: "sessions_v2".into(), policy: "migrate".into(), schema_version: 2, migrate_from: "sessions_v1".into() },
            ]
            .into(),
            ..Default::default()
        }]
        .into();
        assert!(err_text(&plugin).contains("ebpf.map_migration.v1"), "map migration preflight error = {}", err_text(&plugin));
    }
    caps.bpf_map_hash = ok();
    let _guard = Override::set(caps);
    check_plugin_host_prerequisites(&plugin).unwrap();
    assert!(current_plugin_host_feature_availability().status["ebpf.map_transactions.v1"].available);
}

/// Go TestPluginHostPreflightAllowsNetfilterMapsWithoutSchedCLS.
#[test]
fn allows_netfilter_maps_without_sched_cls() {
    let _guard = Override::set(KernelCapabilities {
        os: "linux".into(),
        bpf_map_array: ok(),
        bpf_map_hash: ok(),
        bpf_map_per_cpu_hash: ok(),
        bpf_map_per_cpu_array: ok(),
        bpf_map_prog_array: ok(),
        bpf_sched_cls: missing("sched_cls unavailable"),
        bpf_netfilter: ok(),
        bpf_netfilter_dynptr: ok(),
        netfilter_attach: ok(),
        ..Default::default()
    });
    let mut plugin = plugin("netfilter_maps");
    plugin.plugin_manifest__control = Some(Box::new(PluginControl { permissions: vec!["ebpf.map_write".to_string()].into(), ..Default::default() }));
    plugin.hooks = vec![PluginHook {
        id: "filter".into(),
        engine: "netfilter".into(),
        family: "ipv4".into(),
        netfilter_hook: "output".into(),
        phase: "filter".into(),
        namespace: "host".into(),
        program: "dataplane:filter".into(),
        mode: "drop".into(),
        ..Default::default()
    }]
    .into();
    check_plugin_host_prerequisites(&plugin).unwrap();
    let availability = current_plugin_host_feature_availability();
    assert!(availability.status["ebpf.private_maps"].available && availability.status["dataplane.netfilter_pipeline.v1"].available);
}

/// Go TestPluginHostPreflightSeparatesNetfilterAttachFromSKBDynptr.
#[test]
fn separates_netfilter_attach_from_skb_dynptr() {
    let _guard = Override::set(KernelCapabilities {
        os: "linux".into(),
        bpf_netfilter: ok(),
        bpf_netfilter_dynptr: missing("skb dynptr kfunc unavailable"),
        netfilter_attach: ok(),
        ..Default::default()
    });
    let mut plugin = plugin("simple_netfilter");
    plugin.hooks = vec![PluginHook {
        id: "counter".into(),
        engine: "netfilter".into(),
        family: "inet".into(),
        netfilter_hook: "forward".into(),
        phase: "filter".into(),
        namespace: "host".into(),
        program: "dataplane:counter".into(),
        mode: "observe".into(),
        ..Default::default()
    }]
    .into();
    check_plugin_host_prerequisites(&plugin).unwrap();
    let availability = current_plugin_host_feature_availability();
    assert!(availability.status["dataplane.netfilter_pipeline.v1"].available);
    let dynptr = &availability.status["dataplane.netfilter_skb_dynptr.v1"];
    assert!(!dynptr.available && dynptr.reason.contains("skb dynptr kfunc unavailable"), "{dynptr:?}");
    plugin.plugin_manifest__compatibility = Some(Box::new(PluginCompatibility { features: vec!["dataplane.netfilter_skb_dynptr.v1".to_string()].into(), ..Default::default() }));
    assert!(err_text(&plugin).contains("dataplane.netfilter_skb_dynptr.v1"));
}

/// Go TestPluginHostPreflightMarksLinuxNetworkFeaturesUnavailableOffLinux.
#[test]
fn marks_linux_network_features_unavailable_off_linux() {
    let _guard = Override::set(KernelCapabilities { os: "windows".into(), ..Default::default() });
    let availability = current_plugin_host_feature_availability();
    for feature in ["control.net_offloads.v1", "control.net_policy.v1", "control.net_transactions.v1", "dataplane.xdp_pipeline.v1", "ebpf.map_transactions.v1", "ebpf.map_migration.v1"] {
        let state = &availability.status[feature];
        assert!(!state.available && state.reason.contains("requires Linux"), "{feature}: {state:?}");
    }
    assert!(availability.available.windows(2).all(|pair| pair[0] < pair[1]));
}

/// Go TestPluginEventSubscriptionsRequireTheirHostFeatures.
#[test]
fn event_subscriptions_require_their_host_features() {
    let mut plugin = plugin("events");
    plugin.event_subscriptions = vec![
        PluginEventSubscription { id: "rules".into(), topic: "net.rule".into(), ..Default::default() },
        PluginEventSubscription { id: "procs".into(), topic: "process.state".into(), ..Default::default() },
    ]
    .into();
    let required = plugin_required_host_features(&plugin);
    for feature in ["control.net_events.v1", "control.net_policy_events.v1", "control.process_events.v1"] {
        assert!(required.iter().any(|item| item == feature), "{feature} is not required: {required:?}");
    }
}

/// Go TestPluginRequiredHostFeaturesTCEgress, TestPluginRequiredHostFeaturesTCFallback
/// and TestPluginRequiredHostFeaturesInfersNetfilterPipeline.
#[test]
fn required_host_features_of_hooks() {
    let mut plugin = plugin("fw");
    plugin.hooks = vec![PluginHook { id: "filter".into(), engine: "xdp".into(), stage: "pre_forward".into(), program: "fw:filter".into(), ..Default::default() }].into();
    let features = plugin_required_host_features(&plugin);
    assert!(!features.contains(&"dataplane.xdp_tc_egress.v1".to_string()) && !features.contains(&"dataplane.xdp_tc_fallback.v1".to_string()), "{features:?}");
    plugin.hooks[0].tc_egress = "fw:egress".into();
    plugin.hooks[0].tc_fallback = "fw:filter_tc".into();
    let features = plugin_required_host_features(&plugin);
    for feature in ["dataplane.xdp_tc_egress.v1", "dataplane.xdp_tc_fallback.v1", "dataplane.xdp_pipeline.v1"] {
        assert!(features.contains(&feature.to_string()), "{feature}: {features:?}");
        assert!(PLUGIN_RUNTIME_FEATURES.contains(&feature));
    }
    plugin.hooks = vec![PluginHook { engine: "netfilter".into(), ..Default::default() }].into();
    assert!(plugin_required_host_features(&plugin).contains(&"dataplane.netfilter_pipeline.v1".to_string()));
}

/// Permissions, namespaces, services and objects map to features, sorted
/// and unique (Go's map then sort).
#[test]
fn required_host_features_are_sorted_and_unique() {
    let mut plugin = plugin("all");
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        permissions: ["ebpf.map_read", "ebpf.map_write", "net.admin", "net.l2", "net.http", "net.dns", "net.namespace", "net.tuntap", "net.tcp", "net.udp"]
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .into(),
        namespace_access: vec!["ns1".to_string()].into(),
        ..Default::default()
    }));
    plugin.plugin_manifest__compatibility = Some(Box::new(PluginCompatibility { features: vec!["zz.custom".to_string(), "control.sockets".to_string()].into(), ..Default::default() }));
    let features = plugin_required_host_features(&plugin);
    assert_eq!(
        features,
        [
            "control.dns_client.v1",
            "control.http_client.v1",
            "control.net_admin",
            "control.net_leases.v1",
            "control.netns_provider.v1",
            "control.netns_scoped.v1",
            "control.raw_l2",
            "control.sockets",
            "control.tuntap_provider.v1",
            "ebpf.private_maps",
            "zz.custom"
        ]
        .map(str::to_string)
        .to_vec()
    );
}

/// This host's feature availability against Go's on the same host and in
/// the same namespaces: VEER_GO_HOST_FEATURES names the output of
/// tests/gocompat/plugin_native_fixture_test.go.txt's
/// TestRIIRPluginHostFeatureAvailability. Root, as the probes look at the
/// effective capabilities. A veer_kfuncs build needs the file from a Go
/// test binary built with -tags veer_kfuncs.
#[test]
#[ignore = "root: compares this host's probes with Go's (VEER_GO_HOST_FEATURES)"]
fn root_plugin_host_feature_availability_matches_go() {
    let Ok(path) = std::env::var("VEER_GO_HOST_FEATURES") else {
        eprintln!("skip: VEER_GO_HOST_FEATURES is not set");
        return;
    };
    let want = std::fs::read_to_string(path).unwrap();
    let availability = current_plugin_host_feature_availability();
    let status: BTreeMap<String, GoValue> = availability
        .status
        .iter()
        .map(|(key, value)| (key.clone(), veer_gocompat::json::from_slice(&veer_gocompat::json::marshal(value).unwrap()).unwrap()))
        .collect();
    let got = GoValue::Object(
        [
            ("available".to_string(), GoValue::Array(availability.available.iter().cloned().map(GoValue::String).collect())),
            ("status".to_string(), GoValue::Object(status)),
            ("kernel_release".to_string(), GoValue::String(crate::plugin_host_environment::current_plugin_kernel_release())),
            ("host_triple".to_string(), GoValue::String(crate::plugin_native_manifest::plugin_native_host_triple().to_string())),
        ]
        .into_iter()
        .collect(),
    );
    // Go wrote the struct's fields in order; compare as values.
    let want: GoValue = veer_gocompat::json::from_slice(want.as_bytes()).unwrap();
    let got: GoValue = veer_gocompat::json::from_slice(&veer_gocompat::json::marshal(&got).unwrap()).unwrap();
    assert_eq!(got, want);
}

/// `devices.read` needs no host feature: the device inventory reads
/// netlink and the DHCPv4 servers, which every host has.
#[test]
fn devices_read_needs_no_host_feature() {
    let mut reader = plugin("reader");
    let before = plugin_required_host_features(&reader);
    reader.plugin_manifest__control = Some(Box::new(PluginControl { permissions: vec!["devices.read".to_string()].into(), ..Default::default() }));
    assert_eq!(plugin_required_host_features(&reader), before);
    assert!(!PLUGIN_RUNTIME_FEATURES.iter().any(|feature| feature.starts_with("devices.")));
}

/// The dataplane policy features follow from permissions, the egress
/// target resource, hook policy declarations and the plugin UI.
#[test]
fn required_host_features_of_dataplane_policy_and_ui() {
    let mut steer = plugin("steer");
    assert!(!plugin_required_host_features(&steer).iter().any(|item| item.starts_with("dataplane.") || item.starts_with("ui.")));
    steer.plugin_manifest__control = Some(Box::new(PluginControl {
        permissions: vec!["dataplane.flow_evict".to_string(), "dataplane.accounting_read".to_string()].into(),
        ..Default::default()
    }));
    steer.resources = vec![crate::model::PluginResource { id: "egress_target_plans".into(), ..Default::default() }].into();
    let mut select = hook("select", "tc", "pre_forward", "steer:select");
    select.policy = vec!["egress".to_string()].into();
    steer.hooks = vec![select].into();
    steer.ui = Some(Box::new(crate::model::PluginUI {
        navigate: vec!["core:egress-nats".to_string()].into(),
        dashboard_widgets: vec![crate::model::PluginUIDashboardWidget { id: "exits".into(), ..Default::default() }].into(),
        ..Default::default()
    }));
    let features = plugin_required_host_features(&steer);
    for feature in [
        "dataplane.accounting.v1",
        "dataplane.egress_targets.v1",
        "dataplane.flow_evict.v1",
        "dataplane.policy.v1",
        "ui.dashboard_widgets.v1",
        "ui.navigate.v1",
    ] {
        assert!(features.contains(&feature.to_string()), "{feature}: {features:?}");
        assert!(PLUGIN_RUNTIME_FEATURES.contains(&feature), "{feature} is not a runtime feature");
    }

    // An accounting declaration alone needs the accounting map.
    let mut counter = plugin("counter");
    let mut count = hook("count", "tc", "post_reply", "counter:count");
    count.policy = vec!["accounting".to_string()].into();
    counter.hooks = vec![count].into();
    let features = plugin_required_host_features(&counter);
    assert!(features.contains(&"dataplane.policy.v1".to_string()) && features.contains(&"dataplane.accounting.v1".to_string()), "{features:?}");
    assert!(!features.contains(&"dataplane.egress_targets.v1".to_string()), "{features:?}");
}
