//! Ports of the manifest normalization tests of plugin_runtime_test.go
//! (TestNormalizePluginManifest*, TestNormalizePluginResource*,
//! TestNormalizePluginRuntimeResourceAndAction, TestNormalizePluginHook*),
//! plugin_developer_cli_test.go (TestPluginObjectStateMapContracts,
//! TestPluginObjectVariantsNormalizeAndSelect),
//! plugin_hook_tc_fallback_test.go (TestNormalizePluginObjectAllowsXDPWithTCFallback)
//! and the decoding rules of `PluginManifest.UnmarshalJSON`. The full
//! space of documents and error texts is compared with Go in
//! tests/plugin_manifest_fixtures.rs.

use super::*;
use crate::model::{PluginObjectVariant, PluginResource};

const BASE: &str = r#""api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control""#;

fn manifest_with(extra: &str) -> Result<PluginManifest> {
    let mut manifest = unmarshal_plugin_manifest(format!("{{{BASE},{extra}}}").as_bytes())?;
    normalize_plugin_manifest(&mut manifest)?;
    Ok(manifest)
}

fn err_text(result: Result<impl std::fmt::Debug>) -> String {
    format!("{:#}", result.expect_err("an error"))
}

#[test]
fn decoding_rejects_duplicates_runtime_owned_and_unknown_fields() {
    let decode = |text: &str| unmarshal_plugin_manifest(text.as_bytes()).map(|_| ());
    assert_eq!(err_text(decode(r#"{"id":"a","id":"b"}"#)), "JSON object contains duplicate key \"id\"");
    assert_eq!(err_text(decode(r#"{"id":"a","hooks":[]}"#)), "manifest field \"hooks\" is runtime-owned; declare it under control.register instead");
    assert_eq!(err_text(decode(r#"{"id":"a","typo":true}"#)), "unknown manifest field \"typo\"");
    assert_eq!(err_text(decode(r#"{"ID":"a"}"#)), "unknown manifest field \"ID\"");
    assert_eq!(err_text(decode(r#"{"compatibility":{"runtime_api":"1"}}"#)), "json: unknown field \"runtime_api\"");
    assert_eq!(err_text(decode(r#"{"control":{"main":"x","register":{"actions":[{}],"bogus":[]}}}"#)), "json: unknown field \"bogus\"");
    assert_eq!(err_text(decode("[]")), "json: cannot unmarshal array into Go value of type map[string]json.RawMessage");
    assert_eq!(err_text(decode(r#"{"name":5}"#)), "json: cannot unmarshal number into Go struct field rawPluginManifest.name of type string");
    assert_eq!(err_text(decode("{} {}")), "invalid character '{' after top-level value");
    let manifest = unmarshal_plugin_manifest(br#"{"id":"x","dependencies":[{"id":"y"}],"control":{"register":{"ui":{"entry":"a"}}}}"#).unwrap();
    assert_eq!(manifest.id, "x");
    assert_eq!(manifest.dependencies.len(), 1);
    assert_eq!(manifest.control.unwrap().register.unwrap().ui.as_bytes(), br#"{"entry":"a"}"#);
}

#[test]
fn manifest_json_encodes_like_go() {
    let manifest = manifest_with(r#""description":" d ","control":{"library":{"X86_64-linux-gnu":{"path":"./lib/a.so"}},"register":{"capabilities":["wan"]}}"#).unwrap();
    assert_eq!(
        json::marshal_string(&manifest).unwrap(),
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","description":"d","kind":"control","stability":"lab","control":{"library":{"x86_64-linux-gnu":{"path":"lib/a.so"}},"worker":"shared","register":{"capabilities":["wan"]}}}"#
    );
}

#[test]
fn normalize_plugin_manifest_action_access() {
    let manifest = manifest_with(
        r#""control":{"main":"control.js","permissions":["plugin.action"],"action_access":[{"plugin":"Target_Plugin","actions":["Apply","teardown","apply"]}]}"#,
    )
    .unwrap();
    let control = manifest.control.unwrap();
    assert_eq!(control.permissions.join(","), "plugin.action");
    assert_eq!(control.action_access.len(), 1);
    assert_eq!(control.action_access[0].plugin, "target_plugin");
    assert_eq!(control.action_access[0].actions.join(","), "apply,teardown");
}

#[test]
fn normalize_plugin_manifest_control_main_and_permissions() {
    let manifest = manifest_with(
        r#""control":{"main":"scripts/../control.js","permissions":["KV","ebpf.map_write","secret","crypto","Net.Admin","plugin.resource"],
        "resource_access":[{"plugin":"Target_Plugin","resource":"Settings","methods":["GET","list","get"]}],
        "net_access":[{"interfaces":["Veer*"],"operations":["Link.Create","addr.write","link.create"]}]}"#,
    )
    .unwrap();
    let control = manifest.control.unwrap();
    assert_eq!(control.main, "control.js");
    assert_eq!(control.permissions.join(","), "crypto,ebpf.map_write,kv,net.admin,plugin.resource,secret");
    let access = &control.resource_access[0];
    assert_eq!((access.plugin.as_str(), access.resource.as_str(), access.methods.join(",")), ("target_plugin", "settings", "get,list".to_string()));
    assert_eq!(control.net_access[0].interfaces.join(","), "Veer*");
    assert_eq!(control.net_access[0].operations.join(","), "addr.write,link.create");
}

#[test]
fn normalize_plugin_manifest_keeps_slim_manifest_only() {
    let manifest = manifest_with(r#""control":{"main":"control.js"}"#).unwrap();
    assert_eq!(manifest.stability, PLUGIN_STABILITY_LAB);
    assert_eq!(manifest.control.unwrap().main, "control.js");
}

#[test]
fn normalize_plugin_manifest_rejections() {
    let cases = [
        (r#""control":{"main":"control.js","action_access":[{"plugin":"target_plugin","actions":["apply"]}]}"#, "requires plugin.action permission"),
        (r#""control":{"main":"../control.js"}"#, "control"),
        (
            r#""control":{"main":"control.js","permissions":["plugin.action"],"action_access":[{"plugin":"target_plugin","actions":["apply"]},{"plugin":"target_plugin","actions":["apply"]}]}"#,
            "duplicate action access",
        ),
        (
            r#""control":{"main":"control.js","permissions":["plugin.resource"],"resource_access":[{"plugin":"target_plugin","resource":"settings","methods":["get"]},{"plugin":"target_plugin","resource":"settings","methods":["list"]}]}"#,
            "duplicate resource access",
        ),
        (r#""control":{"main":"control.js","permissions":["net.admin"],"net_access":[{"interfaces":["eth*"],"operations":["root"]}]}"#, "net_access"),
        (r#""control":{"main":"control.js","permissions":["plugin.resource"],"resource_access":[{"plugin":"target_plugin","resource":"settings","methods":["execute"]}]}"#, "resource_access"),
        (r#""stability":"production""#, "stability"),
        (r#""control":{"main":"control.js","net_access":[{"interfaces":["eth*"],"operations":["l2"]}]}"#, "requires net.l2 permission"),
        (r#""control":{"main":"control.js","permissions":["net.admin"]}"#, "net_access is required"),
        (r#""control":{"main":"control.js","permissions":["plugin.action"],"action_access":[{"plugin":"veer_core","actions":["apply"]}]}"#, "reserved for the built-in Veer pipeline"),
        (r#""control":{"main":"control.js","permissions":["plugin.resource"],"resource_access":[{"plugin":"target_plugin","resource":"__kv","methods":["get"]}]}"#, "reserved for plugin control internals"),
        (r#""control":{"main":"control.js","resource_access":[{"plugin":"target_plugin","resource":"settings","methods":["get"]}]}"#, "requires plugin.resource permission"),
    ];
    for (extra, want) in cases {
        let err = err_text(manifest_with(extra));
        assert!(err.contains(want), "{extra}: error {err:?}, want {want:?}");
    }
    for id in [BUILTIN_PLUGIN_ID, BUILTIN_PLUGIN_PIPELINE_ID] {
        let mut manifest = PluginManifest { api_version: "v1".into(), id: id.into(), name: "Reserved".into(), version: "0.1.0".into(), kind: "control".into(), ..Default::default() };
        let err = err_text(normalize_plugin_manifest(&mut manifest));
        assert!(err.contains("reserved for the built-in Veer pipeline"), "{id}: {err}");
    }
}

#[test]
fn normalize_plugin_resource_rules() {
    let mut resource = PluginResource { id: "status".into(), methods: vec!["list".into(), "get".into()].into(), control_methods: vec!["create".into(), "root".into()].into(), ..Default::default() };
    assert!(err_text(normalize_plugin_resource(&mut resource)).contains("method"));
    let mut resource = PluginResource { id: "bindings".into(), methods: vec!["root".into()].into(), ..Default::default() };
    assert!(err_text(normalize_plugin_resource(&mut resource)).contains("method"));
    let mut resource = PluginResource { id: PLUGIN_CONTROL_SECRET_RESOURCE_ID.into(), methods: vec!["list".into()].into(), ..Default::default() };
    assert!(err_text(normalize_plugin_resource(&mut resource)).contains("reserved for plugin control internals"));

    let mut resource = PluginResource {
        id: "Bindings".into(),
        methods: vec!["update".into(), "list".into(), "update".into()].into(),
        control_methods: vec!["delete".into(), "create".into(), "delete".into()].into(),
        max_records: 2,
        max_record_bytes: 128,
        secret_fields: vec!["Password".into()].into(),
        ..Default::default()
    };
    normalize_plugin_resource(&mut resource).unwrap();
    assert_eq!(resource.id, "bindings");
    assert_eq!(resource.methods.join(","), "list,update");
    assert_eq!(resource.control_methods.join(","), "create,delete");
    assert_eq!(resource.secret_fields.join(","), "password");
    assert_eq!(resource.runtime_update, "none");
    let mut action = PluginAction { id: "Apply".into(), runtime_update: "plugin_reconcile".into(), ..Default::default() };
    normalize_plugin_action(&mut action).unwrap();
    assert_eq!(action.id, "apply");
    assert_eq!(action.max_payload_bytes, PLUGIN_ACTION_DEFAULT_MAX_PAYLOAD_BYTES);
}

#[test]
fn normalize_plugin_hook_control_defaults_and_context() {
    let mut hook = PluginHook { id: "configure".into(), engine: "control".into(), stage: "configure".into(), ..Default::default() };
    normalize_plugin_hook(&mut hook).unwrap();
    assert_eq!((hook.attach.as_str(), hook.mode.as_str()), ("none", "control"));
    let mut hook =
        PluginHook { id: "inspect".into(), engine: "control".into(), stage: "configure".into(), context: vec!["host_memory".into()].into(), ..Default::default() };
    assert!(err_text(normalize_plugin_hook(&mut hook)).contains("context"));
    let mut hook = PluginHook {
        id: "nf".into(),
        engine: "netfilter".into(),
        netfilter_hook: "Local-In".into(),
        program: "o:p".into(),
        ..Default::default()
    };
    normalize_plugin_hook(&mut hook).unwrap();
    assert_eq!((hook.family.as_str(), hook.netfilter_hook.as_str(), hook.phase.as_str(), hook.namespace.as_str()), ("inet", "input", "filter", "host"));
}

#[test]
fn plugin_object_state_map_contracts() {
    let map = |name: &str, policy: &str, version: i64, from: &str| PluginObjectStateMap { name: name.into(), policy: policy.into(), schema_version: version, migrate_from: from.into() };
    let mut object = PluginObject {
        id: "stateful".into(),
        path: "stateful.o".into(),
        state_maps: vec![map("z_sessions", " PRESERVE ", 3, ""), map("z_sessions_v4", "MIGRATE", 4, "z_sessions"), map("old_state", "RESET", 0, "")].into(),
        ..Default::default()
    };
    normalize_plugin_object(&mut object).unwrap();
    assert_eq!(object.state_maps[0].name, "old_state");
    assert_eq!((object.state_maps[1].name.as_str(), object.state_maps[1].policy.as_str()), ("z_sessions", PLUGIN_OBJECT_MAP_PRESERVE));
    assert_eq!(object.state_maps[2].policy, PLUGIN_OBJECT_MAP_MIGRATE);

    let cases = [
        (vec![map("sessions", "preserve", 1, ""), map("sessions", "reset", 0, "")], "duplicate map"),
        (vec![map("tc_plugin_ctx_v4", "preserve", 1, "")], "reserved by Veer"),
        (vec![map("sessions", "preserve", 0, "")], "schema_version"),
        (vec![map("sessions", "reset", 1, "")], "must be omitted"),
        (vec![map("sessions", "copy", 1, "")], "preserve, migrate, or reset"),
        (vec![map("sessions_v2", "migrate", 2, "sessions")], "must be declared"),
        (vec![map("sessions", "preserve", 2, ""), map("sessions_v2", "migrate", 2, "sessions")], "must be greater"),
    ];
    for (maps, want) in cases {
        let mut candidate = PluginObject { id: "stateful".into(), path: "stateful.o".into(), state_maps: maps.into(), ..Default::default() };
        let err = err_text(normalize_plugin_object(&mut candidate));
        assert!(err.contains(want), "{err:?}, want {want:?}");
    }
}

#[test]
fn plugin_object_variants_normalize_and_select() {
    let variant = |arch: &str, path: &str, sha: &str| PluginObjectVariant { architecture: arch.into(), path: path.into(), sha256: sha.into() };
    let mut object = PluginObject {
        id: "forward".into(),
        variants: vec![
            variant("x86_64", "build/amd64/main.o", &"a".repeat(64)),
            variant("aarch64", "build/arm64/main.o", &"b".repeat(64)),
            variant("armv7", "build/arm/main.o", &"c".repeat(64)),
        ]
        .into(),
        ..Default::default()
    };
    normalize_plugin_object(&mut object).unwrap();
    let arches: Vec<&str> = object.variants.iter().map(|v| v.architecture.as_str()).collect();
    assert_eq!(arches, ["amd64", "arm64", "arm"]);
    crate::plugin_object::select_plugin_object_variant(&mut object, "arm64").unwrap();
    assert_eq!((object.path.as_str(), object.sha256.clone(), object.selected_arch.as_str()), ("build/arm64/main.o", "b".repeat(64), "arm64"));

    let mut missing = PluginObject { id: "missing".into(), variants: vec![variant("arm64", "arm64.o", "")].into(), ..Default::default() };
    normalize_plugin_object(&mut missing).unwrap();
    assert!(err_text(crate::plugin_object::select_plugin_object_variant(&mut missing, "amd64")).contains("no eBPF object variant"));
    let mut duplicate = PluginObject { id: "duplicate".into(), variants: vec![variant("x86_64", "one.o", ""), variant("amd64", "two.o", "")].into(), ..Default::default() };
    assert!(err_text(normalize_plugin_object(&mut duplicate)).contains("duplicate architecture"));
}

#[test]
fn normalize_plugin_object_allows_xdp_with_tc_fallback() {
    let program = |id: &str, section: &str, kind: &str| PluginObjectProgram { id: id.into(), section: section.into(), r#type: kind.into(), ..Default::default() };
    let mut object = PluginObject {
        id: "fw".into(),
        path: "fw.o".into(),
        programs: vec![program("filter", "xdp/fw", "xdp"), program("filter_tc", "tc/fw", "tc")].into(),
        ..Default::default()
    };
    normalize_plugin_object(&mut object).unwrap();
    object.programs.push(program("nf", "netfilter/fw", "netfilter"));
    assert!(err_text(normalize_plugin_object(&mut object)).contains("cannot mix"));
}

#[test]
fn remote_cidrs_follow_netip() {
    let normalize = |values: &[&str]| normalize_plugin_remote_cidrs(&values.iter().map(|s| s.to_string()).collect::<Vec<_>>()).map(|v| v.to_vec());
    assert_eq!(normalize(&["10.1.2.3/8", "10.0.0.0/8", " 2001:DB8::1/32 ", "fe80::1%eth0", "1.2.3.4"]).unwrap(), ["1.2.3.4/32", "10.0.0.0/8", "2001:db8::/32", "fe80::1/128"]);
    for bad in ["::ffff:1.2.3.4", "10.0.0.0/08", "10.0.0.0/33", "fe80::1%eth0/64", "1.2.3", "10.0.0.0/+8"] {
        assert_eq!(err_text(normalize(&[bad])), format!("CIDR {} is invalid or non-canonical", quote(bad)), "{bad}");
    }
}

fn ui_with(navigate: &[&str], widgets: Vec<crate::model::PluginUIDashboardWidget>) -> PluginUI {
    PluginUI {
        static_dir: "web".into(),
        entry: "index.html".into(),
        page: "steer".into(),
        resources: GoSlice::appended(vec![crate::model::PluginUIResourceAccess {
            resource: "status".into(),
            methods: GoSlice::appended(vec!["get".to_string()]),
        }]),
        actions: GoSlice::appended(vec!["summary".to_string()]),
        navigate: GoSlice::appended(navigate.iter().map(|item| item.to_string()).collect()),
        dashboard_widgets: GoSlice::appended(widgets),
        ..Default::default()
    }
}

fn widget(id: &str, resource: &str, key: &str, action: &str, refresh: i64) -> crate::model::PluginUIDashboardWidget {
    crate::model::PluginUIDashboardWidget {
        id: id.into(),
        title: format!(" {id} "),
        source: crate::model::PluginUIDashboardWidgetSource { resource: resource.into(), key: key.into(), action: action.into() },
        refresh_seconds: refresh,
    }
}

#[test]
fn normalize_plugin_ui_navigate_targets() {
    let mut ui = ui_with(&["Plugin:Firewall", "core:egress-nats", "core:egress-nats", "plugin:wan_core"], Vec::new());
    normalize_plugin_ui(&mut ui).unwrap();
    assert_eq!(ui.navigate.to_vec(), vec!["core:egress-nats", "plugin:firewall", "plugin:wan_core"]);
    for bad in ["core:settings", "plugin:", "https://example.com", "plugin:a/b", "core"] {
        let mut ui = ui_with(&[bad], Vec::new());
        let err = format!("{:#}", normalize_plugin_ui(&mut ui).unwrap_err());
        assert!(err.starts_with("navigate: [0]"), "{bad}: {err}");
    }
    let many: Vec<String> = (0..33).map(|i| format!("plugin:p{i}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(normalize_plugin_ui(&mut ui_with(&refs, Vec::new())).is_err());
}

#[test]
fn normalize_plugin_ui_dashboard_widgets() {
    let mut ui = ui_with(&[], vec![widget("Exits", "status", "summary", "", 0), widget("top", "", "", "summary", 60)]);
    normalize_plugin_ui(&mut ui).unwrap();
    let widgets = ui.dashboard_widgets.to_vec();
    assert_eq!(widgets[0].id, "exits");
    assert_eq!(widgets[0].title, "Exits");
    assert_eq!(widgets[0].refresh_seconds, 30);
    assert_eq!(widgets[1].refresh_seconds, 60);

    let cases: Vec<(Vec<crate::model::PluginUIDashboardWidget>, &str)> = vec![
        (vec![widget("a", "status", "summary", "summary", 30)], "needs either resource and key, or action"),
        (vec![widget("a", "", "", "", 30)], "needs either resource and key, or action"),
        (vec![widget("a", "other", "summary", "", 30)], "needs get in ui.resources"),
        (vec![widget("a", "status", "", "", 30)], "source.key is required"),
        (vec![widget("a", "", "", "apply", 30)], "must be listed in ui.actions"),
        (vec![widget("a", "", "k", "summary", 30)], "only for resource sources"),
        (vec![widget("a", "status", "summary", "", 5)], "refresh_seconds must be between 10 and 300"),
        (vec![widget("a", "status", "summary", "", 301)], "refresh_seconds must be between 10 and 300"),
        (vec![widget("a", "status", "x", "", 30), widget("a", "status", "y", "", 30)], "duplicate widget a"),
        ((0..5).map(|i| widget(&format!("w{i}"), "status", "summary", "", 30)).collect(), "at most 4 widgets"),
    ];
    for (widgets, want) in cases {
        let err = format!("{:#}", normalize_plugin_ui(&mut ui_with(&[], widgets)).unwrap_err());
        assert!(err.starts_with("dashboard_widgets: ") && err.contains(want), "want {want}: {err}");
    }
    let mut pageless = ui_with(&[], vec![widget("a", "status", "summary", "", 30)]);
    pageless.page = String::new();
    assert!(format!("{:#}", normalize_plugin_ui(&mut pageless).unwrap_err()).contains("need a plugin page"));
}

fn flow_cache_hook(flow_cache: &str) -> PluginHook {
    PluginHook {
        id: "steer".into(),
        engine: KERNEL_ENGINE_TC.into(),
        stage: "forward".into(),
        priority: 100,
        program: "o:p".into(),
        flow_cache: flow_cache.into(),
        ..Default::default()
    }
}

#[test]
fn normalize_plugin_hook_flow_cache() {
    let mut hook = flow_cache_hook(" New_Flows ");
    normalize_plugin_hook(&mut hook).unwrap();
    assert_eq!(hook.flow_cache, PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS);
    let mut hook = flow_cache_hook("new_flows");
    hook.policy = vec!["egress".to_string()].into();
    normalize_plugin_hook(&mut hook).unwrap();
    assert_eq!((hook.flow_cache.as_str(), hook.policy.to_vec()), ("new_flows", vec!["egress".to_string()]));
    let mut hook = flow_cache_hook("  ");
    normalize_plugin_hook(&mut hook).unwrap();
    assert_eq!(hook.flow_cache, "");

    let mut hook = flow_cache_hook("all");
    assert_eq!(err_text(normalize_plugin_hook(&mut hook)), "flow_cache \"all\" must be new_flows");
    let mut hook = flow_cache_hook("new_flows");
    hook.policy = vec!["egress".to_string(), "accounting".to_string()].into();
    assert_eq!(err_text(normalize_plugin_hook(&mut hook)), "flow_cache new_flows: a new_flows hook does not see every packet, it cannot account");
    let mut hook = flow_cache_hook("new_flows");
    hook.packet_metadata = vec![crate::model::PluginPacketMetadataBinding { slot: 0, namespace: "steer/mark".into(), ..Default::default() }].into();
    assert!(err_text(normalize_plugin_hook(&mut hook)).starts_with("flow_cache new_flows: a new_flows hook cannot bind packet_metadata"));
    let mut hook = flow_cache_hook("new_flows");
    hook.engine = KERNEL_ENGINE_XDP.into();
    assert_eq!(err_text(normalize_plugin_hook(&mut hook)), "flow_cache is only available to tc hooks");
}

/// Hooks and their runtime views leave `flow_cache` out when it is empty,
/// so manifests, fixtures and API answers without it keep their shape.
#[test]
fn flow_cache_is_omitted_when_empty() {
    let mut hook = flow_cache_hook("");
    normalize_plugin_hook(&mut hook).unwrap();
    let plain = veer_gocompat::json::marshal_string(&hook).unwrap();
    assert!(!plain.contains("flow_cache"), "{plain}");
    hook.flow_cache = PLUGIN_HOOK_FLOW_CACHE_NEW_FLOWS.into();
    let declared = veer_gocompat::json::marshal_string(&hook).unwrap();
    assert!(declared.contains(r#""flow_cache":"new_flows""#), "{declared}");

    let state = crate::model::PluginAttachmentState { hook_id: "steer".into(), ..Default::default() };
    assert!(!veer_gocompat::json::marshal_string(&state).unwrap().contains("flow_cache"));
    let state = crate::model::PluginAttachmentState { hook_id: "steer".into(), flow_cache: "new_flows".into(), ..Default::default() };
    assert!(veer_gocompat::json::marshal_string(&state).unwrap().contains(r#""flow_cache":"new_flows""#));

    let attach = crate::model::PluginControlPipelineAttachment { id: "steer".into(), ..Default::default() };
    assert!(!veer_gocompat::json::marshal_string(&attach).unwrap().contains("flow_cache"));
}

/// A native manifest's pipeline_attach entry carries `flow_cache` through
/// the strict decode of `pipeline.attach`.
#[test]
fn pipeline_attachment_decodes_flow_cache() {
    let mut decoder = veer_gocompat::json::Decoder::new(&br#"{"id":"steer","direction":"forward","program":"o:p","flow_cache":"new_flows"}"#[..]);
    decoder.disallow_unknown_fields();
    let mut spec = crate::model::PluginControlPipelineAttachment::default();
    decoder.decode(&mut spec).unwrap();
    assert_eq!(spec.flow_cache, "new_flows");
}

/// `devices.read` is a control permission of its own (docs/DEVICES.md 6.8).
#[test]
fn devices_read_is_a_control_permission() {
    assert!(valid_plugin_control_permission("devices.read"));
    assert!(!valid_plugin_control_permission("devices.write"));
    assert!(!valid_plugin_control_permission("devices"));
    let mut control = crate::model::PluginControl { main: "control.js".to_string(), permissions: vec!["devices.read".to_string()].into(), ..Default::default() };
    normalize_plugin_control(&mut control).unwrap_or_else(|err| panic!("devices.read: {err:#}"));
    assert_eq!(control.permissions.iter().map(String::as_str).collect::<Vec<_>>(), vec!["devices.read"]);
    let mut control = crate::model::PluginControl { main: "control.js".to_string(), permissions: vec!["devices.write".to_string()].into(), ..Default::default() };
    let err = normalize_plugin_control(&mut control).unwrap_err();
    assert!(format!("{err:#}").starts_with("permission \"devices.write\" must be one of"), "{err:#}");
}

/// `net.icmp` and the `icmp` operation (net.icmp.ping): the permission needs
/// net_access, the operation needs the permission, and only remote_cidrs
/// scope it (ICMP has neither host names nor ports).
#[test]
fn net_icmp_permission_and_operation() {
    use crate::model::{PluginControl, PluginNetAccess};
    let control = |permissions: &[&str], access: Vec<PluginNetAccess>| PluginControl {
        main: "control.js".to_string(),
        permissions: permissions.iter().map(|value| value.to_string()).collect(),
        net_access: access.into(),
        ..Default::default()
    };
    let access = |operations: &[&str], hosts: &[&str], cidrs: &[&str], ports: &[i64]| PluginNetAccess {
        interfaces: vec!["wan*".to_string()].into(),
        operations: operations.iter().map(|value| value.to_string()).collect(),
        remote_hosts: hosts.iter().map(|value| value.to_string()).collect(),
        remote_cidrs: cidrs.iter().map(|value| value.to_string()).collect(),
        remote_ports: ports.to_vec().into(),
    };
    assert!(valid_plugin_control_permission("net.icmp"));
    assert!(valid_plugin_net_operation("icmp"));
    let check = |mut control: PluginControl| normalize_plugin_control(&mut control).map_err(|err| format!("{err:#}"));
    check(control(&["net.icmp"], vec![access(&["icmp"], &[], &["0.0.0.0/0", "::/0"], &[])])).unwrap();
    check(control(&["net.icmp", "net.udp"], vec![access(&["icmp"], &[], &[], &[]), access(&["udp"], &[], &[], &[53])])).unwrap();
    assert_eq!(check(control(&["net.icmp"], vec![])).unwrap_err(), "net_access is required when a network data or administration permission is declared");
    assert_eq!(check(control(&["net.udp"], vec![access(&["icmp"], &[], &[], &[])])).unwrap_err(), "net_access operation \"icmp\" requires net.icmp permission");
    assert_eq!(
        check(control(&["net.icmp", "net.udp"], vec![access(&["icmp", "udp"], &[], &[], &[53])])).unwrap_err(),
        "net_access: [0].remote_ports cannot scope icmp, which has no ports; put icmp in an entry of its own"
    );
    assert_eq!(
        check(control(&["net.icmp"], vec![access(&["icmp"], &["example.com"], &[], &[])])).unwrap_err(),
        "net_access: [0].remote_hosts cannot scope icmp because the raw socket API requires IP addresses"
    );
}
