//! The privileged TC plugin pipeline cases of
//! kernel_runtime_plugin_pipeline_linux_test.go (Go's
//! `FORWARD_RUN_PLUGIN_PIPELINE_TEST` tests): a TC runtime over a plugins
//! directory of test plugins whose control scripts the test engine runs
//! and whose C sources the test compiles with clang, forwarding traffic
//! through Go's dataplane perf topology (crate::dataplane_perf_test_support).
//! `#[ignore]`d `root_*` tests: run them on the test box inside the wrapper
//! of docs/riir/CONVENTIONS.md section 6, one at a time
//! (`--test-threads=1`), with clang (and llvm-strip) and ping on PATH and
//! `VEER_TEST_PLUGINS_DIR` naming a plugins directory with packet_observer
//! and include/ (default: this checkout's plugins/).

use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_ebpf::netlink::HANDLE_MIN_EGRESS;
use veer_ebpf::{Collection, Map};

use crate::dataplane::RULE_ENGINE_KERNEL;
use crate::dataplane_perf_test_support::*;
use crate::db::test_support::TempDir;
use crate::kernel_plugin_pipeline_linux::*;
use crate::kernel_runtime::{KernelRuleApplyResults, KernelRuleRuntime, KernelRuleRuntimeWithPluginCatalog, KERNEL_ENGINE_TC};
use crate::kernel_runtime_linux::*;
use crate::kernel_runtime_stats_linux::lookup_kernel_stats_value;
use crate::model::{Config, PluginAttachmentState, PluginRuntimeState, Rule};
use crate::plugin_control_runtime::test_support::plugins_enabled_test_config;
use crate::plugin_dataplane_linux::LoadedPluginObjectRef;
use crate::plugin_ebpf_maps_linux::find_plugin_loaded_map;
use crate::plugin_integration_test_support::{bundled_plugins_source_dir, copy_dir_for_test};
use crate::plugin_packet_metadata_linux::{KernelTCPluginMetadataBindingV1, KERNEL_PLUGIN_PACKET_METADATA_ACCESS_READ, KERNEL_PLUGIN_PACKET_METADATA_ACCESS_WRITE};
use crate::plugin_runtime::{PLUGIN_OBJECT_MAP_PRESERVE, PLUGIN_OBJECT_MAP_RESET, PLUGIN_PIPELINE_CORE_PRIORITY, PLUGIN_RUNTIME_MODE_DATAPLANE};
use crate::plugin_state_map_migration::PluginEBPFStateMigrationRuntime;

/// Go `dataplanePerfPluginSourceEnv`.
const DATAPLANE_PERF_PLUGIN_SOURCE_ENV: &str = "FORWARD_PERF_PLUGIN_SOURCE_DIR";

/// A TC runtime closed when dropped (Go's `defer rt.Close()`).
struct Tc(LinuxKernelRuleRuntime);

impl Tc {
    fn new(cfg: &Config) -> Tc {
        Tc(new_tc_kernel_rule_runtime(Some(cfg)))
    }

    fn coll(&self) -> Arc<Collection> {
        self.0.state.lock().coll.clone().expect("rt.coll = nil")
    }

    fn mode(&self) -> KernelTCAttachmentProgramMode {
        self.0.state.lock().attachment_mode
    }

    fn loaded(&self) -> Vec<LoadedPluginObjectRef> {
        self.0.state.lock().plugin_pipeline_loaded.clone()
    }

    fn attachment_count(&self) -> usize {
        self.0.state.lock().attachments.len()
    }

    fn state_for(&self, id: &str) -> Option<PluginRuntimeState> {
        self.0.plugin_snapshot().state_for(id)
    }
}

impl Deref for Tc {
    type Target = LinuxKernelRuleRuntime;
    fn deref(&self) -> &LinuxKernelRuleRuntime {
        &self.0
    }
}

impl Drop for Tc {
    fn drop(&mut self) {
        if let Err(err) = KernelRuleRuntime::close(&self.0) {
            eprintln!("close tc runtime: {err:#}");
        }
    }
}

/// Go `pluginsEnabledTestConfig(&Config{PluginsEnabledSetting: &enabled,
/// PluginsDataplaneSetting: &enabled, PluginsDir: root})`.
fn pipeline_cfg(plugins_root: &Path) -> Config {
    plugins_enabled_test_config(Config {
        plugins_enabled_setting: Some(Box::new(true)),
        plugins_dataplane_setting: Some(Box::new(true)),
        plugins_dir: plugins_root.to_string_lossy().into_owned(),
        ..Default::default()
    })
}

/// The same config after Go's `enabled = false`.
fn disabled(cfg: &Config) -> Config {
    Config { plugins_enabled_setting: Some(Box::new(false)), ..cfg.clone() }
}

/// Go `loadPluginCatalog(cfg)`.
fn catalog(cfg: &Config) -> crate::model::PluginCatalog {
    crate::plugin_runtime::load_plugin_catalog(Some(cfg))
}

fn compile(dir: &Path, name: &str) -> bool {
    compile_bpf_object_from_source(&dir.join(format!("{name}.bpf.c")), &dir.join(format!("{name}.o")))
}

fn mkdir(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap_or_else(|err| panic!("MkdirAll({}) error = {err}", dir.display()));
    dir.to_path_buf()
}

fn write(path: &Path, data: &str) {
    std::fs::write(path, data).unwrap_or_else(|err| panic!("WriteFile({}) error = {err}", path.display()));
}

/// The transparent TCP port forward most cases use.
fn transparent_rule(t: &DataplanePerfTopology, remark: &str) -> Rule {
    Rule {
        id: 1,
        in_interface: t.client_host_if.clone(),
        in_ip: DATAPLANE_PERF_FRONT_ADDR.into(),
        in_port: DATAPLANE_PERF_FRONT_PORT,
        out_interface: t.backend_host_if.clone(),
        out_ip: DATAPLANE_PERF_BACKEND_ADDR.into(),
        out_port: DATAPLANE_PERF_BACKEND_PORT,
        protocol: "tcp".into(),
        transparent: true,
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        remark: remark.into(),
        tag: if remark.is_empty() { String::new() } else { "test".into() },
        ..Default::default()
    }
}

fn assert_running_tc(results: &KernelRuleApplyResults, id: i64, context: &str) {
    let result = results.get(&id).cloned().unwrap_or_default();
    assert!(result.running && result.engine == KERNEL_ENGINE_TC && result.error.is_empty(), "{context} = {result:?}, want running tc");
}

fn reconcile_running(rt: &Tc, rules: &[Rule], context: &str) {
    let results = rt.reconcile(rules).unwrap_or_else(|err| panic!("{context} error = {err:#}"));
    for rule in rules {
        assert_running_tc(&results, rule.id, &format!("{context} rule {}", rule.id));
    }
}

/// Go `stateHasAttachmentProgram`.
fn state_has_attachment_program(state: &PluginRuntimeState, program: &str) -> Option<PluginAttachmentState> {
    state.attachments.iter().find(|attachment| attachment.program.trim() == program).cloned()
}

/// Go `kernelPluginPipelineObjectRefForTest`.
fn object_ref(rt: &Tc, plugin_id: &str, object_id: &str) -> LoadedPluginObjectRef {
    let loaded = rt.loaded();
    loaded
        .iter()
        .find(|item| item.plugin_id == plugin_id && item.object_id == object_id && item.coll.is_some())
        .cloned()
        .unwrap_or_else(|| panic!("loaded plugin object {plugin_id}/{object_id} not found: {:?}", loaded.iter().map(|item| (&item.plugin_id, &item.object_id)).collect::<Vec<_>>()))
}

fn pieces_config(coll: &Collection) -> KernelTCPluginConfigV4 {
    let pieces = lookup_kernel_collection_pieces(Some(coll)).expect("lookupKernelCollectionPieces()");
    pieces.plugin_config_v4.expect("plugin config map").lookup(&0u32).expect("lookup plugin config")
}

fn possible_cpus() -> usize {
    veer_ebpf::features::possible_cpu().expect("get possible CPUs")
}

/// Go `packetObserverPluginSourceDirForPipelineTest`.
fn packet_observer_source_dir() -> PathBuf {
    match std::env::var(DATAPLANE_PERF_PLUGIN_SOURCE_ENV) {
        Ok(dir) if !dir.trim().is_empty() => PathBuf::from(dir.trim()),
        _ => bundled_plugins_source_dir().join("packet_observer"),
    }
}

/// Go `copyPacketObserverPluginForPipelineTest`.
fn copy_packet_observer_plugin(plugins_root: &Path) -> PathBuf {
    let source = packet_observer_source_dir();
    let include = source.parent().map(|parent| parent.join("include")).unwrap_or_default();
    if include.is_dir() {
        copy_dir_for_test(&include, &plugins_root.join("include"));
    }
    let dir = plugins_root.join("packet_observer");
    copy_dir_for_test(&source, &dir);
    dir
}

fn plugins_include_dir() -> PathBuf {
    bundled_plugins_source_dir().join("include")
}

/// Go `editPipelineAttachForTest`: rewrites control.register.pipeline_attach
/// in a plugin's manifest.
fn edit_pipeline_attach(plugin_dir: &Path, edit: impl FnOnce(&mut Vec<serde_json::Value>) -> bool) {
    let path = plugin_dir.join("plugin.json");
    let data = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("ReadFile({}) error = {err}", path.display()));
    let mut manifest: serde_json::Value = serde_json::from_str(&data).unwrap_or_else(|err| panic!("decode {}: {err}", path.display()));
    let entries = manifest.pointer_mut("/control/register/pipeline_attach").and_then(|value| value.as_array_mut());
    let mut empty = Vec::new();
    let entries = entries.unwrap_or(&mut empty);
    assert!(edit(entries), "{} declares no pipeline attachment to edit", path.display());
    let encoded = serde_json::to_string_pretty(&manifest).unwrap();
    write(&path, &format!("{encoded}\n"));
}

/// Go `setPipelineAttachInterfacesForTest`.
fn set_pipeline_attach_interfaces(plugin_dir: &Path, names: &[&str]) {
    edit_pipeline_attach(plugin_dir, |entries| match entries.first_mut().and_then(|entry| entry.as_object_mut()) {
        Some(entry) => {
            entry.insert("interfaces".into(), serde_json::json!(names));
            true
        }
        None => false,
    });
}

/// Go `setPipelineAttachModeForTest`.
fn set_pipeline_attach_mode(plugin_dir: &Path, attach: &str) {
    edit_pipeline_attach(plugin_dir, |entries| {
        for entry in entries.iter_mut() {
            if let Some(entry) = entry.as_object_mut() {
                if entry.get("direction").and_then(|value| value.as_str()) == Some("forward") {
                    entry.insert("attach".into(), serde_json::json!(attach));
                    return true;
                }
            }
        }
        false
    });
}

/// Go `breakPacketObserverRegistrationForTest`: the declared hook becomes
/// invalid, so a hot update fails at registration.
fn break_packet_observer_registration(plugin_dir: &Path) {
    let path = plugin_dir.join("plugin.json");
    let data = std::fs::read_to_string(&path).expect("read packet_observer manifest");
    let mut manifest: serde_json::Value = serde_json::from_str(&data).expect("decode packet_observer manifest");
    *manifest.pointer_mut("/control/register/pipeline_attach").expect("pipeline_attach") = serde_json::json!([{"id": "observe-ingress"}]);
    write(&path, &serde_json::to_string_pretty(&manifest).unwrap());
}

/// Go `jsStringListForPipelineTest`.
fn js_string_list(values: &[&str]) -> String {
    if values.is_empty() {
        return "[]".into();
    }
    format!("[{}]", values.iter().map(|value| format!("{value:?}")).collect::<Vec<_>>().join(", "))
}

/// Go `writeControlRegisteredPipelinePluginForTest`.
fn write_control_registered_pipeline_plugin(plugin_dir: &Path, id: &str, name: &str, control_source: &str) {
    let manifest = format!(
        r#"{{
  "api_version": "v1",
  "id": {id:?},
  "name": {name:?},
  "version": "0.1.0",
  "kind": "pipeline",
  "stability": "lab",
  "control": {{
    "main": "control.js",
    "permissions": ["ebpf.load", "hook.attach", "plugin.register"]
  }}
}}"#
    );
    write(&plugin_dir.join("plugin.json"), &manifest);
    write(&plugin_dir.join("control.js"), control_source);
}

/// Go `writeStatefulPipelinePluginForTest`.
fn write_stateful_pipeline_plugin(plugin_dir: &Path, policy: &str, schema_version: i64) {
    let contract = if policy == PLUGIN_OBJECT_MAP_PRESERVE {
        format!("{{name: 'sessions', policy: {policy:?}, schema_version: {schema_version}}}")
    } else {
        format!("{{name: 'sessions', policy: {policy:?}}}")
    };
    write_control_registered_pipeline_plugin(
        plugin_dir,
        "stateful_map",
        "Stateful Map",
        &format!(
            r#"
plugin.capabilities(['stateful', 'tc']);
ebpf.loadObject({{
  id: 'dataplane',
  path: 'stateful_map.o',
  state_maps: [{contract}],
  programs: [{{id: 'tc_stateful', section: 'tc/veer/pre_forward', type: 'tc'}}]
}});
pipeline.attach({{
  id: 'stateful-ingress',
  direction: 'forward',
  priority: 10,
  program: 'dataplane:tc_stateful',
  mode: 'observe',
  interfaces: []
}});
"#
        ),
    );
}

/// Go `writeStatefulPipelineBPFForTest`.
fn write_stateful_pipeline_bpf(source_path: &Path, increment: i64) {
    write(
        source_path,
        &format!(
            r#"#include "../include/veer_plugin_helpers.h"

#define BPF_MAP_TYPE_HASH 1

struct __sk_buff;

struct bpf_map_def SEC("maps") sessions = {{
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 16,
}};

VEER_DECLARE_PROG_CHAIN_V4();

SEC("tc/veer/pre_forward")
int tc_stateful(struct __sk_buff *skb)
{{
	__u32 key = 0;
	__u64 *value = veer_bpf_map_lookup_elem(&sessions, &key);
	if (value)
		*value += {increment};
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}}

char __license[] SEC("license") = "GPL";
"#
        ),
    );
}

/// Go `writeMigratingPipelinePluginForTest`.
fn write_migrating_pipeline_plugin(plugin_dir: &Path, version: i64) {
    let state_maps = if version == 2 {
        "[\n  {name:'sessions_v1', policy:'preserve', schema_version:1},\n  {name:'sessions_v2', policy:'migrate', schema_version:2, migrate_from:'sessions_v1'}\n]"
    } else {
        "[{name:'sessions_v1', policy:'preserve', schema_version:1}]"
    };
    write_control_registered_pipeline_plugin(
        plugin_dir,
        "migrating_map",
        "Migrating Map",
        &format!(
            r#"
plugin.capabilities(['stateful', 'tc']);
ebpf.loadObject({{
  id:'dataplane', path:'migrating_map.o', state_maps:{state_maps},
  programs:[{{id:'tc_stateful', section:'tc/veer/pre_forward', type:'tc'}}]
}});
pipeline.attach({{
  id:'stateful-ingress', direction:'forward', priority:10,
  program:'dataplane:tc_stateful', mode:'observe', interfaces:[]
}});
exports.onReconcile = function () {{}};
"#
        ),
    );
}

/// Go `writeMigratingPipelineBPFForTest`.
fn write_migrating_pipeline_bpf(source_path: &Path, version: i64) {
    let (v2_map, v2_logic) = if version == 2 {
        (
            r#"
struct session_v2 { __u64 value; __u64 marker; };
struct bpf_map_def SEC("maps") sessions_v2 = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct session_v2),
	.max_entries = 16,
};
"#,
            r#"
	struct session_v2 *next = veer_bpf_map_lookup_elem(&sessions_v2, &key);
	if (next && current) {
		next->value += 1;
		*current = next->value;
	} else if (current) {
		*current += 1;
	}
"#,
        )
    } else {
        (
            "",
            r#"
	if (current)
		*current += 1;
"#,
        )
    };
    write(
        source_path,
        &format!(
            r#"#include "../include/veer_plugin_helpers.h"

#define BPF_MAP_TYPE_HASH 1

struct __sk_buff;

struct bpf_map_def SEC("maps") sessions_v1 = {{
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = 16,
}};
{v2_map}
VEER_DECLARE_PROG_CHAIN_V4();

SEC("tc/veer/pre_forward")
int tc_stateful(struct __sk_buff *skb)
{{
	__u32 key = 0;
	__u64 *current = veer_bpf_map_lookup_elem(&sessions_v1, &key);
{v2_logic}
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}}

char __license[] SEC("license") = "GPL";
"#
        ),
    );
}

/// Go `writeDropCorePluginForTest`.
fn write_drop_core_plugin(plugin_dir: &Path, ifname: &str) {
    write_control_registered_pipeline_plugin(
        plugin_dir,
        "drop_core",
        "Drop Core",
        &format!(
            r#"plugin.capabilities(['drop', 'tc']);
ebpf.loadObject({{
  id: 'drop',
  path: 'drop_core.o',
  programs: [{{id: 'tc_drop', section: 'tc/veer/pre_forward', type: 'tc'}}]
}});
hooks.attach({{
  id: 'drop-ingress',
  engine: 'tc',
  attach: 'ingress',
  stage: 'forward',
  priority: {priority},
  program: 'drop:tc_drop',
  mode: 'drop',
  interfaces: {interfaces}
}});
"#,
            priority = PLUGIN_PIPELINE_CORE_PRIORITY - 10,
            interfaces = js_string_list(&[ifname]),
        ),
    );
    write(
        &plugin_dir.join("drop_core.bpf.c"),
        r#"
#define SEC(name) __attribute__((section(name), used))

typedef unsigned int __u32;

#define BPF_MAP_TYPE_PROG_ARRAY 3
#define TC_ACT_SHOT 2

struct __sk_buff;

struct bpf_map_def {
	__u32 type;
	__u32 key_size;
	__u32 value_size;
	__u32 max_entries;
	__u32 map_flags;
};

struct bpf_map_def SEC("maps") tc_prog_chain_v4 = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 111,
};

SEC("tc/veer/pre_forward")
int tc_drop(struct __sk_buff *skb)
{
	return TC_ACT_SHOT;
}

char __license[] SEC("license") = "GPL";
"#,
    );
}

/// Go `redirectCorePluginSpec`.
struct RedirectCorePluginSpec {
    client_host_if: String,
    client_host_idx: i32,
    client_host_mac: String,
    client_ns_mac: String,
    backend_host_if: String,
    backend_host_idx: i32,
    backend_host_mac: String,
    backend_ns_mac: String,
}

/// Go `macLiteralForPluginTest`.
fn mac_literal(value: &str) -> String {
    let bytes: Vec<u8> = value.split(':').map(|part| u8::from_str_radix(part, 16).unwrap_or_else(|err| panic!("ParseMAC({value:?}) error = {err}"))).collect();
    assert_eq!(bytes.len(), 6, "ParseMAC({value:?}) length");
    bytes.iter().map(|b| format!("0x{b:02x}")).collect::<Vec<_>>().join(", ")
}

/// Go `writeRedirectCorePluginForTest`.
fn write_redirect_core_plugin(plugin_dir: &Path, spec: &RedirectCorePluginSpec) {
    write_control_registered_pipeline_plugin(
        plugin_dir,
        "redirect_core",
        "Redirect Core",
        &format!(
            r#"plugin.capabilities(['redirect', 'tc']);
ebpf.loadObject({{
  id: 'redirect',
  path: 'redirect_core.o',
  programs: [{{id: 'tc_redirect', section: 'tc/veer/pre_forward', type: 'tc'}}]
}});
hooks.attach({{
  id: 'redirect-ingress',
  engine: 'tc',
  attach: 'ingress',
  stage: 'forward',
  priority: {priority},
  program: 'redirect:tc_redirect',
  mode: 'redirect',
  interfaces: {interfaces}
}});
"#,
            priority = PLUGIN_PIPELINE_CORE_PRIORITY - 10,
            interfaces = js_string_list(&[&spec.client_host_if, &spec.backend_host_if]),
        ),
    );
    let source = format!(
        r#"
#define SEC(name) __attribute__((section(name), used))

typedef unsigned int __u32;
typedef unsigned long long __u64;

#define BPF_MAP_TYPE_PROG_ARRAY 3
#define BPF_FUNC_skb_store_bytes 9
#define BPF_FUNC_redirect 23
#define TC_ACT_UNSPEC (-1)

#define CLIENT_HOST_IFINDEX {client_idx}
#define BACKEND_HOST_IFINDEX {backend_idx}

struct __sk_buff {{
	__u32 len;
	__u32 pkt_type;
	__u32 mark;
	__u32 queue_mapping;
	__u32 protocol;
	__u32 vlan_present;
	__u32 vlan_tci;
	__u32 vlan_proto;
	__u32 priority;
	__u32 ingress_ifindex;
	__u32 ifindex;
}};

struct bpf_map_def {{
	__u32 type;
	__u32 key_size;
	__u32 value_size;
	__u32 max_entries;
	__u32 map_flags;
}};

static long (*const bpf_skb_store_bytes)(struct __sk_buff *skb, __u32 offset, const void *from, __u32 len, __u64 flags) = (void *)BPF_FUNC_skb_store_bytes;
static long (*const bpf_redirect)(__u32 ifindex, __u64 flags) = (void *)BPF_FUNC_redirect;

struct bpf_map_def SEC("maps") tc_prog_chain_v4 = {{
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 111,
}};

static __inline int redirect_with_l2(struct __sk_buff *skb, __u32 ifindex, const unsigned char *dst, const unsigned char *src)
{{
	if (bpf_skb_store_bytes(skb, 0, dst, 6, 0) < 0)
		return TC_ACT_UNSPEC;
	if (bpf_skb_store_bytes(skb, 6, src, 6, 0) < 0)
		return TC_ACT_UNSPEC;
	return bpf_redirect(ifindex, 0);
}}

SEC("tc/veer/pre_forward")
int tc_redirect(struct __sk_buff *skb)
{{
	if (skb->ifindex == CLIENT_HOST_IFINDEX) {{
		unsigned char dst[6] = {{{backend_ns}}};
		unsigned char src[6] = {{{backend_host}}};
		return redirect_with_l2(skb, BACKEND_HOST_IFINDEX, dst, src);
	}}
	if (skb->ifindex == BACKEND_HOST_IFINDEX) {{
		unsigned char dst[6] = {{{client_ns}}};
		unsigned char src[6] = {{{client_host}}};
		return redirect_with_l2(skb, CLIENT_HOST_IFINDEX, dst, src);
	}}
	return TC_ACT_UNSPEC;
}}

char __license[] SEC("license") = "GPL";
"#,
        client_idx = spec.client_host_idx,
        backend_idx = spec.backend_host_idx,
        backend_ns = mac_literal(&spec.backend_ns_mac),
        backend_host = mac_literal(&spec.backend_host_mac),
        client_ns = mac_literal(&spec.client_ns_mac),
        client_host = mac_literal(&spec.client_host_mac),
    );
    write(&plugin_dir.join("redirect_core.bpf.c"), &source);
}

/// Go `controlScriptInterfacesPropertyForPipelineTest`.
fn control_script_interfaces_property(names: &[&str]) -> String {
    if names.is_empty() {
        return String::new();
    }
    format!("  interfaces: {},\n", js_string_list(names))
}

/// Go `writePacketMetadataPluginPairForTest`.
fn write_packet_metadata_plugin_pair(plugins_root: &Path) -> (PathBuf, PathBuf) {
    let producer_dir = mkdir(&plugins_root.join("metadata_producer"));
    let consumer_dir = mkdir(&plugins_root.join("metadata_consumer"));
    let header = plugins_include_dir().join("veer_plugin_helpers.h");
    for dir in [&producer_dir, &consumer_dir] {
        std::fs::copy(&header, dir.join("veer_plugin_helpers.h")).unwrap_or_else(|err| panic!("copy {}: {err}", header.display()));
    }
    write_control_registered_pipeline_plugin(
        &producer_dir,
        "metadata_producer",
        "Metadata Producer",
        r#"
plugin.capabilities(['packet-metadata', 'tc']);
ebpf.loadObject({
  id: 'producer', path: 'metadata_producer.o',
  programs: [{id: 'tc_produce', section: 'tc/veer/pre_forward', type: 'tc'}]
});
hooks.attach({
  id: 'produce', engine: 'tc', attach: 'ingress', stage: 'pre_forward', priority: 20,
  program: 'producer:tc_produce', mode: 'rewrite',
  packet_metadata: [{slot: 0, namespace: 'metadata_producer/classification', schema_version: 2, max_bytes: 8, access: 'read_write'}]
});
"#,
    );
    write_control_registered_pipeline_plugin(
        &consumer_dir,
        "metadata_consumer",
        "Metadata Consumer",
        r#"
plugin.capabilities(['packet-metadata', 'tc']);
ebpf.loadObject({
  id: 'consumer', path: 'metadata_consumer.o',
  programs: [{id: 'tc_consume', section: 'tc/veer/pre_forward', type: 'tc'}]
});
hooks.attach({
  id: 'consume', engine: 'tc', attach: 'ingress', stage: 'pre_forward', priority: 10,
  after: ['metadata_producer/produce'], program: 'consumer:tc_consume', mode: 'observe',
  packet_metadata: [{slot: 0, namespace: 'metadata_producer/classification', schema_version: 2, max_bytes: 8, access: 'read'}]
});
"#,
    );
    write(
        &producer_dir.join("metadata_producer.bpf.c"),
        r#"#include "veer_plugin_helpers.h"

#define METADATA_MAGIC 0x56454552

struct metadata_payload {
	__u32 magic;
	__u8 family;
	__u8 flags;
	__u16 reserved;
};

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_PACKET_METADATA();

SEC("tc/veer/pre_forward")
int tc_produce(struct __sk_buff *skb)
{
	struct veer_packet_metadata_value_v1 *metadata = veer_packet_metadata_write_begin_for_skb(skb, 0);
	struct metadata_payload *payload;

	if (metadata) {
		payload = (struct metadata_payload *)metadata->payload;
		payload->magic = METADATA_MAGIC;
		payload->family = (__u8)veer_packet_family(skb);
		payload->flags = 1;
		payload->reserved = 0;
		veer_packet_metadata_commit(metadata, sizeof(*payload));
	}
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
"#,
    );
    write(
        &consumer_dir.join("metadata_consumer.bpf.c"),
        r#"#include "veer_plugin_helpers.h"

#define METADATA_MAGIC 0x56454552

struct metadata_payload {
	__u32 magic;
	__u8 family;
	__u8 flags;
	__u16 reserved;
};

struct metadata_observed {
	__u64 ipv4;
	__u64 ipv6;
	__u64 invalid;
};

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_PACKET_METADATA();

struct bpf_map_def SEC("maps") metadata_observed = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct metadata_observed),
	.max_entries = 1,
};

SEC("tc/veer/pre_forward")
int tc_consume(struct __sk_buff *skb)
{
	__u32 key = 0;
	int family = veer_packet_family(skb);
	struct metadata_observed *observed = veer_bpf_map_lookup_elem(&metadata_observed, &key);
	struct veer_packet_metadata_value_v1 *metadata = veer_packet_metadata_read_for_skb(skb, 0);
	struct metadata_payload *payload = metadata ? (struct metadata_payload *)metadata->payload : 0;

	if (observed) {
		if (!metadata || metadata->payload_len != sizeof(*payload) || payload->magic != METADATA_MAGIC || payload->family != family || payload->flags != 1)
			observed->invalid++;
		else if (family == VEER_PACKET_FAMILY_IPV4)
			observed->ipv4++;
		else if (family == VEER_PACKET_FAMILY_IPV6)
			observed->ipv6++;
		else
			observed->invalid++;
	}
	veer_continue_pre_forward(skb);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
"#,
    );
    (producer_dir, consumer_dir)
}

/// Go `writePostApplyObserverPluginForTest`.
fn write_post_apply_observer_plugin(plugin_dir: &Path) {
    write_control_registered_pipeline_plugin(
        plugin_dir,
        "post_apply_observer",
        "Post Apply Observer",
        r#"plugin.capabilities(['observe', 'tc']);
ebpf.loadObject({
  id: 'observer',
  path: 'post_apply_observer.o',
  programs: [
    {id: 'tc_post_apply', section: 'tc/veer/post_apply', type: 'tc'},
    {id: 'tc_reply_apply', section: 'tc/veer/post_reply_apply', type: 'tc'}
  ]
});
pipeline.attach({
  id: 'after-forward-apply',
  direction: 'forward',
  phase: 'after_apply',
  priority: 10,
  program: 'observer:tc_post_apply',
  mode: 'observe'
});
pipeline.attach({
  id: 'after-reply-apply',
  direction: 'reply',
  phase: 'after_apply',
  priority: 10,
  program: 'observer:tc_reply_apply',
  mode: 'observe'
});
"#,
    );
    let header = plugins_include_dir().join("veer_plugin_helpers.h");
    std::fs::copy(&header, plugin_dir.join("veer_plugin_helpers.h")).unwrap_or_else(|err| panic!("copy {}: {err}", header.display()));
    write(
        &plugin_dir.join("post_apply_observer.bpf.c"),
        r#"#include "veer_plugin_helpers.h"

struct post_apply_counts {
	__u64 ipv4_forward_redirect;
	__u64 ipv6_forward_redirect;
	__u64 ipv4_reply_redirect;
	__u64 ipv6_reply_redirect;
};

VEER_DECLARE_PROG_CHAIN_V4();
VEER_DECLARE_PLUGIN_CONTEXTS();

struct bpf_map_def SEC("maps") post_apply_counts = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct post_apply_counts),
	.max_entries = 1,
};

SEC("tc/veer/post_apply")
int tc_post_apply(struct __sk_buff *skb)
{
	__u32 key = 0;
	struct post_apply_counts *counts = veer_bpf_map_lookup_elem(&post_apply_counts, &key);

	if (counts && veer_packet_family(skb) == VEER_PACKET_FAMILY_IPV6) {
		struct tc_plugin_ctx_v6 *ctx = veer_lookup_plugin_ctx_v6_for_skb(skb);
		if (ctx && ctx->have_rule && ctx->final_action == TC_ACT_REDIRECT)
			counts->ipv6_forward_redirect++;
	} else if (counts) {
		struct tc_plugin_ctx_v4 *ctx = veer_lookup_plugin_ctx_v4_for_skb(skb);
		if (ctx && ctx->have_rule && ctx->final_action == TC_ACT_REDIRECT)
			counts->ipv4_forward_redirect++;
	}
	veer_continue_post_apply(skb);
	return TC_ACT_UNSPEC;
}

SEC("tc/veer/post_reply_apply")
int tc_reply_apply(struct __sk_buff *skb)
{
	__u32 key = 0;
	struct post_apply_counts *counts = veer_bpf_map_lookup_elem(&post_apply_counts, &key);

	if (counts && veer_packet_family(skb) == VEER_PACKET_FAMILY_IPV6) {
		struct tc_plugin_ctx_v6 *ctx = veer_lookup_plugin_ctx_v6_for_skb(skb);
		if (ctx && ctx->have_flow && ctx->final_action == TC_ACT_REDIRECT)
			counts->ipv6_reply_redirect++;
	} else if (counts) {
		struct tc_plugin_ctx_v4 *ctx = veer_lookup_plugin_ctx_v4_for_skb(skb);
		if (ctx && ctx->have_flow && ctx->final_action == TC_ACT_REDIRECT)
			counts->ipv4_reply_redirect++;
	}
	veer_continue_reply_apply(skb);
	return TC_ACT_UNSPEC;
}

char __license[] SEC("license") = "GPL";
"#,
    );
}

/// The context structs and helpers rule_observer and reply_observer
/// declare (Go's two sources share them).
const OBSERVER_PRELUDE: &str = r#"#define SEC(name) __attribute__((section(name), used))

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;

#define BPF_MAP_TYPE_PROG_ARRAY 3
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_FUNC_map_lookup_elem 1
#define BPF_FUNC_tail_call 12
#define TC_ACT_UNSPEC (-1)
"#;

const OBSERVER_CONTEXTS: &str = r#"
struct __sk_buff;

struct bpf_map_def {
	__u32 type;
	__u32 key_size;
	__u32 value_size;
	__u32 max_entries;
	__u32 map_flags;
};

struct tc_plugin_ctx_v4 {
	__u32 ifindex;
	__u32 src_addr;
	__u32 dst_addr;
	__u32 rule_id;
	__u32 backend_addr;
	__u32 out_ifindex;
	__u32 nat_addr;
	__u16 src_port;
	__u16 dst_port;
	__u16 backend_port;
	__u16 rule_flags;
	__u8 proto;
	__u8 rule_wildcard_addr;
	__u8 have_rule;
	__u8 have_flow;
	__u8 direction;
	__u8 pad[3];
	__u32 front_addr;
	__u32 client_addr;
	__u16 front_port;
	__u16 client_port;
	__u16 nat_port;
	__u16 pad1;
	int final_action;
};

struct tc_plugin_ctx_v6 {
	__u32 ifindex;
	__u32 rule_id;
	__u32 out_ifindex;
	__u16 src_port;
	__u16 dst_port;
	__u16 backend_port;
	__u16 rule_flags;
	__u8 proto;
	__u8 rule_wildcard_addr;
	__u8 have_rule;
	__u8 have_flow;
	__u8 direction;
	__u8 pad[3];
	__u8 src_addr[16];
	__u8 dst_addr[16];
	__u8 backend_addr[16];
	__u8 nat_addr[16];
	__u8 front_addr[16];
	__u8 client_addr[16];
	__u16 front_port;
	__u16 client_port;
	__u16 nat_port;
	__u16 pad1;
	int final_action;
};

static void *(*const bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static void (*const bpf_tail_call)(void *ctx, void *prog_array_map, __u32 index) = (void *)BPF_FUNC_tail_call;

struct bpf_map_def SEC("maps") tc_prog_chain_v4 = {
	.type = BPF_MAP_TYPE_PROG_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u32),
	.max_entries = 111,
};

struct bpf_map_def SEC("maps") tc_plugin_ctx_v4 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_plugin_ctx_v4),
	.max_entries = 1,
};

struct bpf_map_def SEC("maps") tc_plugin_ctx_v6 = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct tc_plugin_ctx_v6),
	.max_entries = 1,
};
"#;

/// Go `writePostLookupPluginForTest`.
fn write_post_lookup_plugin(plugin_dir: &Path, names: &[&str]) {
    write_control_registered_pipeline_plugin(
        plugin_dir,
        "rule_observer",
        "Rule Observer",
        &format!(
            r#"plugin.capabilities(['observe', 'tc']);
ebpf.loadObject({{
  id: 'observer',
  path: 'rule_observer.o',
  programs: [{{id: 'tc_post_lookup', section: 'tc/veer/post_lookup', type: 'tc'}}]
}});
hooks.attach({{
  id: 'after-rule',
  engine: 'tc',
  attach: 'ingress',
  stage: 'post_lookup',
  priority: 10,
  program: 'observer:tc_post_lookup',
  mode: 'observe',
{interfaces}
}});
"#,
            interfaces = control_script_interfaces_property(names),
        ),
    );
    let source = format!(
        r#"{OBSERVER_PRELUDE}#define VEER_TC_PROG_V4_PLUGIN_POST_LOOKUP_CONTINUE 9
{OBSERVER_CONTEXTS}
SEC("tc/veer/post_lookup")
int tc_post_lookup(struct __sk_buff *skb)
{{
	__u32 key = 0;
	struct tc_plugin_ctx_v4 *ctx = bpf_map_lookup_elem(&tc_plugin_ctx_v4, &key);
	if (ctx && ctx->have_rule == 0)
		return TC_ACT_UNSPEC;
	bpf_tail_call(skb, &tc_prog_chain_v4, VEER_TC_PROG_V4_PLUGIN_POST_LOOKUP_CONTINUE);
	return TC_ACT_UNSPEC;
}}

char __license[] SEC("license") = "GPL";
"#
    );
    write(&plugin_dir.join("rule_observer.bpf.c"), &source);
}

/// Go `writePostReplyPluginForTest`.
fn write_post_reply_plugin(plugin_dir: &Path) {
    write_control_registered_pipeline_plugin(
        plugin_dir,
        "reply_observer",
        "Reply Observer",
        r#"plugin.capabilities(['observe', 'tc']);
ebpf.loadObject({
  id: 'observer',
  path: 'reply_observer.o',
  programs: [{id: 'tc_post_reply', section: 'tc/veer/post_reply', type: 'tc'}]
});
hooks.attach({
  id: 'after-reply',
  engine: 'tc',
  attach: 'ingress',
  stage: 'post_reply',
  priority: 10,
  program: 'observer:tc_post_reply',
  mode: 'observe'
});
"#,
    );
    let source = format!(
        r#"{OBSERVER_PRELUDE}#define VEER_TC_PROG_V4_PLUGIN_POST_REPLY_CONTINUE 28
{OBSERVER_CONTEXTS}
SEC("tc/veer/post_reply")
int tc_post_reply(struct __sk_buff *skb)
{{
	__u32 key = 0;
	struct tc_plugin_ctx_v4 *ctx = bpf_map_lookup_elem(&tc_plugin_ctx_v4, &key);
	if (ctx && ctx->have_flow == 0)
		return TC_ACT_UNSPEC;
	bpf_tail_call(skb, &tc_prog_chain_v4, VEER_TC_PROG_V4_PLUGIN_POST_REPLY_CONTINUE);
	return TC_ACT_UNSPEC;
}}

char __license[] SEC("license") = "GPL";
"#
    );
    write(&plugin_dir.join("reply_observer.bpf.c"), &source);
}

/// Go `assertKernelPluginPipelineClearedForTest`.
fn assert_kernel_plugin_pipeline_cleared(coll: &Collection) {
    let pieces = lookup_kernel_collection_pieces(Some(coll)).expect("lookupKernelCollectionPieces()");
    let config: KernelTCPluginConfigV4 = pieces.plugin_config_v4.expect("plugin config map").lookup(&0u32).expect("lookup plugin config");
    assert!(
        config.pre_forward_count == 0
            && config.post_lookup_count == 0
            && config.pre_reply_count == 0
            && config.post_reply_count == 0
            && config.forward_core_enable == 0
            && config.reply_core_enable == 0,
        "plugin config = {config:?}, want all hook counts cleared"
    );
    let hooks = pieces.plugin_hooks_v4.expect("plugin hooks map");
    for bank in 0..2u32 {
        for stage in [KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP, KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY, KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY] {
            let base = kernel_plugin_pipeline_bank_stage_base(bank, stage).unwrap();
            for i in 0..TC_PLUGIN_HOOK_STAGE_CAPACITY {
                let slot = base + i;
                match hooks.lookup::<u32, u32>(&slot) {
                    Ok(fd) => panic!("tc plugin chain slot {slot} still contains fd {fd}, want deleted"),
                    Err(err) => assert!(err.is_key_not_exist(), "lookup tc plugin chain slot {slot} error = {err}, want ErrKeyNotExist"),
                }
            }
        }
    }
    let interfaces = pieces.plugin_interfaces_v4.expect("plugin interfaces map");
    let mut iter = interfaces.iterate();
    if let Some((key, value)) = iter.next::<KernelTCPluginInterfaceKeyV4, KernelTCPluginInterfaceValueV4>() {
        panic!("tc plugin interface map still contains key={key:?} value={value:?}");
    }
    if let Some(err) = iter.err() {
        panic!("iterate tc plugin interface map: {err}");
    }
}

fn interface_index(name: &str) -> i32 {
    veer_sys::netlink::link_by_name(name).unwrap_or_else(|err| panic!("resolve interface {name}: {err:#}")).attrs().index
}

// TestKernelPluginPipelineRuntimeChainsPreForwardPlugin.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_chains_pre_forward_plugin() {
    let plugins_root = TempDir::new();
    let plugin_dir = copy_packet_observer_plugin(&plugins_root.0);
    if !compile(&plugin_dir, "packet_observer") {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    let rt = Tc::new(&cfg);
    let rule = transparent_rule(&topology, "plugin-pipeline-smoke");

    reconcile_running(&rt, std::slice::from_ref(&rule), "Reconcile()");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode; plugin snapshot = {:?}", rt.plugin_snapshot());
    let snapshot = rt.plugin_snapshot();
    let state = snapshot.state_for("packet_observer").unwrap_or_else(|| panic!("plugin snapshot = {snapshot:?}, want packet_observer state"));
    assert!(state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attached && state.attachment_count == 1, "plugin state = {state:?}, want one chained dataplane attachment");
    assert!(
        state.attachments.len() == 1 && state.attachments[0].interface == KERNEL_PLUGIN_PIPELINE_INTERFACE && state.attachments[0].status == "chained",
        "plugin attachments = {:?}, want chained veer attachment",
        state.attachments
    );
    assert!(
        state.attachments[0].stage == KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD && state.attachments[0].chain_slot == TC_PLUGIN_HOOK_SLOT_PRE_FORWARD as i64,
        "plugin attachment = {:?}, want pre_forward slot {TC_PLUGIN_HOOK_SLOT_PRE_FORWARD}",
        state.attachments[0]
    );

    let coll = rt.coll();
    let pieces = lookup_kernel_collection_pieces(Some(&coll)).expect("lookupKernelCollectionPieces()");
    let config: KernelTCPluginConfigV4 = pieces.plugin_config_v4.unwrap().lookup(&0u32).expect("lookup plugin config");
    assert_eq!(config.pre_forward_count, 1, "pre_forward_count");
    assert_eq!(config.post_lookup_count, 0, "post_lookup_count");
    assert!(config.forward_core_enable == 1 && config.reply_core_enable == 1, "plugin core config = {config:?}, want forward/reply core enabled with prepared rules");
    assert!(config.active_bank == 1 && config.pre_forward_global_mask == 1, "plugin bank config = {config:?}, want initial inactive bank 1 with global pre-forward slot");
    let bank1_slot = TC_PLUGIN_HOOK_BANK_SLOTS + TC_PLUGIN_HOOK_SLOT_PRE_FORWARD;
    let plugin_fd = pieces.plugin_hooks_v4.unwrap().lookup::<u32, u32>(&bank1_slot);
    assert!(matches!(plugin_fd, Ok(fd) if fd != 0), "lookup bank 1 pre-forward plugin slot: {plugin_fd:?}");
    assert!(state_has_attachment_program(&state, "packet_observer:tc_pre_forward").is_some(), "plugin state attachments = {:?}, want packet_observer:tc_pre_forward", state.attachments);
    let observed = run_xdp_fullnat_integration_probe(&topology, "tcp", DATAPLANE_PERF_FRONT_PORT, DATAPLANE_PERF_BACKEND_PORT);
    assert_eq!(observed, DATAPLANE_PERF_CLIENT_ADDR, "initial transparent plugin probe observed source");
    let state = rt.state_for("packet_observer").unwrap();
    let metrics = state_has_attachment_program(&state, "packet_observer:tc_pre_forward").and_then(|attachment| attachment.metrics);
    assert!(metrics.as_ref().is_some_and(|m| m.i_pv4.packets != 0), "initial plugin attachment metrics = {metrics:?}, want observed IPv4 packets");

    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.client_host_if]);
    reconcile_running(&rt, std::slice::from_ref(&rule), "Reconcile(scoped hot update)");
    let coll = rt.coll();
    let pieces = lookup_kernel_collection_pieces(Some(&coll)).expect("lookupKernelCollectionPieces(after hot update)");
    let config: KernelTCPluginConfigV4 = pieces.plugin_config_v4.unwrap().lookup(&0u32).expect("lookup plugin config after hot update");
    assert!(config.active_bank == 0 && config.pre_forward_global_mask == 0, "plugin config after hot update = {config:?}, want atomic switch to bank 0 with scoped hook");
    let key = KernelTCPluginInterfaceKeyV4 { if_index: interface_index(&topology.client_host_if) as u32, bank: config.active_bank, attach: 0 };
    let mask = pieces.plugin_interfaces_v4.unwrap().lookup::<KernelTCPluginInterfaceKeyV4, KernelTCPluginInterfaceValueV4>(&key);
    assert!(matches!(&mask, Ok(value) if value.pre_forward_mask == 1), "scoped interface mask key={key:?} value={mask:?}, want pre-forward bit 0");
    match pieces.plugin_hooks_v4.unwrap().lookup::<u32, u32>(&bank1_slot) {
        Err(err) if err.is_key_not_exist() => {}
        other => panic!("previous bank slot remains after hot-switch grace: {other:?}"),
    }
    let state = rt.state_for("packet_observer").unwrap();
    let metrics = state_has_attachment_program(&state, "packet_observer:tc_pre_forward").and_then(|attachment| attachment.metrics);
    assert!(metrics.as_ref().is_some_and(|m| m.i_pv4.packets == 0), "plugin metrics after chain generation switch = {metrics:?}, want reset IPv4 counters");
    let observed = run_xdp_fullnat_integration_probe(&topology, "tcp", DATAPLANE_PERF_FRONT_PORT, DATAPLANE_PERF_BACKEND_PORT);
    assert_eq!(observed, DATAPLANE_PERF_CLIENT_ADDR, "updated transparent plugin probe observed source");
    let state = rt.state_for("packet_observer").unwrap();
    let metrics = state_has_attachment_program(&state, "packet_observer:tc_pre_forward").and_then(|attachment| attachment.metrics);
    let packets_before_failed_update = match &metrics {
        Some(m) if m.total.packets != 0 => m.total.packets,
        _ => panic!("updated plugin attachment metrics = {metrics:?}, want observed packets"),
    };

    break_packet_observer_registration(&plugin_dir);
    reconcile_running(&rt, std::slice::from_ref(&rule), "Reconcile(broken plugin hot update)");
    let config: KernelTCPluginConfigV4 = pieces.plugin_config_v4.unwrap().lookup(&0u32).expect("lookup plugin config after broken hot update");
    assert!(config.active_bank == 0 && config.pre_forward_count == 1, "plugin config after broken hot update = {config:?}, want previous bank 0 chain retained");
    let state = rt.state_for("packet_observer");
    assert!(
        state.as_ref().is_some_and(|state| state.attached && !state.error.is_empty() && state.reason.contains("previous chain preserved")),
        "plugin state after broken hot update = {state:?}, want attached previous chain with reload error"
    );
    let metrics = state_has_attachment_program(state.as_ref().unwrap(), "packet_observer:tc_pre_forward").and_then(|attachment| attachment.metrics);
    assert!(
        metrics.as_ref().is_some_and(|m| m.total.packets >= packets_before_failed_update),
        "plugin metrics after failed chain update = {metrics:?}, want previous generation counters preserved"
    );

    let results = rt.reconcile_with_plugin_catalog(std::slice::from_ref(&rule), &catalog(&disabled(&cfg))).expect("ReconcileWithPluginCatalog(disabled plugins)");
    assert_running_tc(&results, rule.id, "rule result after disabling plugins");
    assert_ne!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode after disabling plugins, want non-pipeline mode");
    if let Some(state) = rt.state_for("packet_observer") {
        panic!("plugin snapshot still contains packet_observer after disabling plugins with active rule: {state:?}");
    }
    assert_kernel_plugin_pipeline_cleared(&rt.coll());
}

// TestKernelPluginPipelineRuntimePreservesDeclaredMapAcrossObjectUpgrade.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_preserves_declared_map_across_object_upgrade() {
    let plugins_root = TempDir::new();
    copy_dir_for_test(&plugins_include_dir(), &plugins_root.0.join("include"));
    let plugin_dir = mkdir(&plugins_root.0.join("stateful_map"));
    let source = plugin_dir.join("stateful_map.bpf.c");
    write_stateful_pipeline_plugin(&plugin_dir, PLUGIN_OBJECT_MAP_PRESERVE, 1);
    write_stateful_pipeline_bpf(&source, 1);
    if !compile(&plugin_dir, "stateful_map") {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    let rt = Tc::new(&cfg);
    let rule = transparent_rule(&topology, "");
    reconcile_running(&rt, std::slice::from_ref(&rule), "initial reconcile");
    let old_ref = object_ref(&rt, "stateful_map", "dataplane");
    let old_hash = old_ref.object_sha256.clone();
    let (key, want) = (7u32, 0x1122334455667788u64);
    old_ref.map("sessions").expect("old sessions map").put(&key, &want).expect("seed old session map");

    write_stateful_pipeline_bpf(&source, 2);
    if !compile(&plugin_dir, "stateful_map") {
        return;
    }
    reconcile_running(&rt, std::slice::from_ref(&rule), "object upgrade reconcile");
    let new_ref = object_ref(&rt, "stateful_map", "dataplane");
    assert_ne!(new_ref.object_sha256, old_hash, "object hash did not change across compiled program upgrade");
    let got = new_ref.map("sessions").expect("sessions map").lookup::<u32, u64>(&key);
    assert!(matches!(got, Ok(value) if value == want), "state after object upgrade = {got:?}, want {want:#x}");

    write_stateful_pipeline_plugin(&plugin_dir, PLUGIN_OBJECT_MAP_PRESERVE, 2);
    reconcile_running(&rt, std::slice::from_ref(&rule), "incompatible schema reconcile");
    let state = rt.state_for("stateful_map");
    assert!(
        state.as_ref().is_some_and(|state| !state.error.is_empty() && state.reason.contains("previous chain preserved")),
        "state after incompatible schema = {state:?}, want retained chain error"
    );
    let retained = object_ref(&rt, "stateful_map", "dataplane");
    let got = retained.map("sessions").expect("sessions map").lookup::<u32, u64>(&key);
    assert!(matches!(got, Ok(value) if value == want), "state after rejected schema upgrade = {got:?}, want {want:#x}");

    write_stateful_pipeline_plugin(&plugin_dir, PLUGIN_OBJECT_MAP_RESET, 0);
    reconcile_running(&rt, std::slice::from_ref(&rule), "explicit reset reconcile");
    let reset_ref = object_ref(&rt, "stateful_map", "dataplane");
    match reset_ref.map("sessions").expect("sessions map").lookup::<u32, u64>(&key) {
        Err(err) if err.is_key_not_exist() => {}
        other => panic!("state map lookup after explicit reset = {other:?}, want missing key"),
    }
}

veer_ebpf::pod! {
    /// Go's `sessionV2` of the migration case.
    #[derive(Debug, PartialEq, Eq)]
    struct SessionV2 {
        value: u64,
        marker: u64,
    }
}

// TestKernelPluginPipelineRuntimeMigratesStateMapAndRollsBackToPreservedSource.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_migrates_state_map_and_rolls_back_to_preserved_source() {
    let plugins_root = TempDir::new();
    copy_dir_for_test(&plugins_include_dir(), &plugins_root.0.join("include"));
    let plugin_dir = mkdir(&plugins_root.0.join("migrating_map"));
    let source = plugin_dir.join("migrating_map.bpf.c");
    write_migrating_pipeline_plugin(&plugin_dir, 1);
    write_migrating_pipeline_bpf(&source, 1);
    if !compile(&plugin_dir, "migrating_map") {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    let rt = Tc::new(&cfg);
    let rule = transparent_rule(&topology, "");
    reconcile_running(&rt, std::slice::from_ref(&rule), "initial reconcile");
    let v1_ref = object_ref(&rt, "migrating_map", "dataplane");
    let (key, want_v1) = (7u32, 0x1122334455667788u64);
    v1_ref.map("sessions_v1").expect("sessions_v1").put(&key, &want_v1).expect("seed v1 session map");

    write_migrating_pipeline_plugin(&plugin_dir, 2);
    write_migrating_pipeline_bpf(&source, 2);
    if !compile(&plugin_dir, "migrating_map") {
        return;
    }
    reconcile_running(&rt, std::slice::from_ref(&rule), "migration candidate reconcile");
    let v2_ref = object_ref(&rt, "migrating_map", "dataplane");
    let got = v2_ref.map("sessions_v1").expect("sessions_v1").lookup::<u32, u64>(&key);
    assert!(matches!(got, Ok(value) if value == want_v1), "preserved v1 state = {got:?}, want {want_v1:#x}");
    let pending = rt.pending_plugin_ebpf_state_migrations();
    assert!(
        pending.len() == 1 && pending[0].source_map == "sessions_v1" && pending[0].target_map == "sessions_v2",
        "pending migrations = {pending:?}"
    );
    let want_v2 = SessionV2 { value: want_v1, marker: 2 };
    let sessions_v2 = v2_ref.map("sessions_v2").expect("sessions_v2");
    sessions_v2.put(&key, &want_v2).expect("write migrated v2 state");
    let got = sessions_v2.lookup::<u32, SessionV2>(&key);
    assert!(matches!(&got, Ok(value) if *value == want_v2), "migrated v2 state = {got:?}, want {want_v2:?}");
    let observed = run_xdp_fullnat_integration_probe(&topology, "tcp", DATAPLANE_PERF_FRONT_PORT, DATAPLANE_PERF_BACKEND_PORT);
    assert_eq!(observed, DATAPLANE_PERF_CLIENT_ADDR, "traffic through migration candidate observed source");
    rt.complete_plugin_ebpf_state_migrations(&pending);
    let remaining = rt.pending_plugin_ebpf_state_migrations();
    assert!(remaining.is_empty(), "completed migration remains pending: {remaining:?}");

    write_migrating_pipeline_plugin(&plugin_dir, 1);
    write_migrating_pipeline_bpf(&source, 1);
    if !compile(&plugin_dir, "migrating_map") {
        return;
    }
    reconcile_running(&rt, std::slice::from_ref(&rule), "rollback reconcile");
    let rollback_ref = object_ref(&rt, "migrating_map", "dataplane");
    let got = rollback_ref.map("sessions_v1").expect("sessions_v1").lookup::<u32, u64>(&key);
    assert!(matches!(got, Ok(value) if value == want_v1), "v1 state after rollback = {got:?}, want {want_v1:#x}");
    assert!(rollback_ref.map("sessions_v2").is_none(), "v2 candidate map remained loaded after rollback");
    let observed = run_xdp_fullnat_integration_probe(&topology, "tcp", DATAPLANE_PERF_FRONT_PORT, DATAPLANE_PERF_BACKEND_PORT);
    assert_eq!(observed, DATAPLANE_PERF_CLIENT_ADDR, "traffic after migration rollback observed source");
}

veer_ebpf::pod! {
    /// Go's `postApplyCounts`.
    #[derive(Debug)]
    struct PostApplyCounts {
        ipv4_forward_redirect: u64,
        ipv6_forward_redirect: u64,
        ipv4_reply_redirect: u64,
        ipv6_reply_redirect: u64,
    }
}

/// The IPv6 full-NAT rule of the dual-stack cases.
fn ipv6_full_nat_rule(t: &DataplanePerfTopology, id: i64, remark: &str) -> Rule {
    Rule {
        id,
        in_interface: t.client_host_if.clone(),
        in_ip: TC_IPV6_INTEGRATION_FRONT_ADDR.into(),
        in_port: TC_IPV6_INTEGRATION_FRONT_PORT,
        out_interface: t.backend_host_if.clone(),
        out_ip: TC_IPV6_INTEGRATION_BACKEND_ADDR.into(),
        out_source_ip: TC_IPV6_INTEGRATION_BACKEND_HOST.into(),
        out_port: TC_IPV6_INTEGRATION_BACKEND_PORT,
        protocol: "tcp".into(),
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        remark: remark.into(),
        tag: "test".into(),
        ..Default::default()
    }
}

/// The IPv4 full-NAT rule of the dual-stack cases.
fn ipv4_full_nat_rule(t: &DataplanePerfTopology, id: i64, remark: &str) -> Rule {
    Rule {
        id,
        in_interface: t.client_host_if.clone(),
        in_ip: DATAPLANE_PERF_FRONT_ADDR.into(),
        in_port: DATAPLANE_PERF_FRONT_PORT,
        out_interface: t.backend_host_if.clone(),
        out_ip: DATAPLANE_PERF_BACKEND_ADDR.into(),
        out_source_ip: DATAPLANE_PERF_BACKEND_HOST.into(),
        out_port: DATAPLANE_PERF_BACKEND_PORT,
        protocol: "tcp".into(),
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        remark: remark.into(),
        tag: "test".into(),
        ..Default::default()
    }
}

// TestKernelPluginPipelineRuntimeIPv6PostApplyForwardsTraffic.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_ipv6_post_apply_forwards_traffic() {
    let plugins_root = TempDir::new();
    let plugin_dir = mkdir(&plugins_root.0.join("post_apply_observer"));
    write_post_apply_observer_plugin(&plugin_dir);
    if !compile(&plugin_dir, "post_apply_observer") {
        return;
    }
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    seed_tc_ipv6_integration_neighbors(&topology);
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    let rule = ipv6_full_nat_rule(&topology, 1, "plugin-ipv6-post-apply");
    let ipv4_rule = ipv4_full_nat_rule(&topology, 2, "plugin-ipv4-post-apply");
    reconcile_running(&rt, &[rule, ipv4_rule], "Reconcile()");
    let state = rt.state_for("post_apply_observer");
    assert!(state.as_ref().is_some_and(|state| state.attached && state.attachment_count == 2), "plugin state = {state:?}, want forward and reply post-apply attachments");
    let state = state.unwrap();
    let post_apply = state_has_attachment_program(&state, "observer:tc_post_apply");
    assert!(
        post_apply.as_ref().is_some_and(|a| a.stage == KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY && a.chain_slot == TC_PLUGIN_HOOK_SLOT_POST_APPLY as i64),
        "plugin attachments = {:?}, want post_apply slot {TC_PLUGIN_HOOK_SLOT_POST_APPLY}",
        state.attachments
    );
    let reply_apply = state_has_attachment_program(&state, "observer:tc_reply_apply");
    assert!(
        reply_apply.as_ref().is_some_and(|a| a.stage == KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY && a.chain_slot == TC_PLUGIN_HOOK_SLOT_REPLY_APPLY as i64),
        "plugin attachments = {:?}, want post_reply_apply slot {TC_PLUGIN_HOOK_SLOT_REPLY_APPLY}",
        state.attachments
    );

    if let Err(err) = run_tc_ipv6_integration_probe_ports(&topology, "tcp", TC_IPV6_INTEGRATION_FRONT_PORT, TC_IPV6_INTEGRATION_BACKEND_PORT) {
        panic!("IPv6 full-NAT traffic through post-apply plugin failed: {err}");
    }
    let observed = run_xdp_fullnat_integration_probe(&topology, "tcp", DATAPLANE_PERF_FRONT_PORT, DATAPLANE_PERF_BACKEND_PORT);
    assert_eq!(observed, DATAPLANE_PERF_BACKEND_HOST, "IPv4 full-NAT backend observed source");
    let loaded = rt.loaded();
    let count_map = find_plugin_loaded_map(&loaded, "post_apply_observer", "observer", "post_apply_counts").unwrap_or_else(|err| panic!("find post_apply_counts: {err:#}"));
    let values: Vec<PostApplyCounts> = count_map.lookup_per_cpu(&0u32).expect("read post_apply_counts");
    assert_eq!(values.len(), possible_cpus(), "post_apply_counts CPU values");
    let sum = |field: fn(&PostApplyCounts) -> u64| values.iter().map(field).sum::<u64>();
    let (v4_forward, v6_forward, v4_reply, v6_reply) =
        (sum(|v| v.ipv4_forward_redirect), sum(|v| v.ipv6_forward_redirect), sum(|v| v.ipv4_reply_redirect), sum(|v| v.ipv6_reply_redirect));
    assert!(
        v4_forward != 0 && v4_reply != 0 && v6_forward != 0 && v6_reply != 0,
        "post_apply_counts = {values:?}, want IPv4/IPv6 forward and reply redirect observations"
    );
    let snapshot = rt.plugin_snapshot();
    let state = snapshot.state_for("post_apply_observer").unwrap_or_else(|| panic!("plugin snapshot after traffic = {snapshot:?}, want post_apply_observer"));
    for program in ["observer:tc_post_apply", "observer:tc_reply_apply"] {
        let attachment = state_has_attachment_program(&state, program);
        let Some(metrics) = attachment.as_ref().and_then(|a| a.metrics.clone()) else { panic!("attachment {program} = {attachment:?}, want host metrics") };
        assert!(metrics.i_pv4.packets != 0 && metrics.i_pv6.packets != 0, "attachment {program} metrics = {metrics:?}, want IPv4 and IPv6 packets");
        assert!(metrics.i_pv4.continued_packets != 0 && metrics.i_pv6.continued_packets != 0, "attachment {program} metrics = {metrics:?}, want IPv4 and IPv6 continuation");
        assert!(metrics.total.tail_call_misses == 0 && metrics.total.terminal_packets == 0, "attachment {program} metrics = {metrics:?}, want no misses or terminal packets");
    }
}

veer_ebpf::pod! {
    /// Go's `metadataObserved`.
    #[derive(Debug)]
    struct MetadataObserved {
        ipv4: u64,
        ipv6: u64,
        invalid: u64,
    }
}

// TestKernelPluginPipelineRuntimePacketMetadataAcrossPluginsDualStack.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_packet_metadata_across_plugins_dual_stack() {
    let plugins_root = TempDir::new();
    let (producer_dir, consumer_dir) = write_packet_metadata_plugin_pair(&plugins_root.0);
    if !compile(&producer_dir, "metadata_producer") || !compile(&consumer_dir, "metadata_consumer") {
        return;
    }
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    seed_tc_ipv6_integration_neighbors(&topology);
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    let ipv4_rule = ipv4_full_nat_rule(&topology, 1, "plugin-metadata-v4");
    let ipv6_rule = ipv6_full_nat_rule(&topology, 2, "plugin-metadata-v6");
    reconcile_running(&rt, &[ipv4_rule, ipv6_rule], "Reconcile()");

    let producer_state = rt.state_for("metadata_producer");
    let consumer_state = rt.state_for("metadata_consumer");
    assert!(
        producer_state.as_ref().is_some_and(|s| s.attached) && consumer_state.as_ref().is_some_and(|s| s.attached),
        "plugin states producer={producer_state:?} consumer={consumer_state:?}"
    );
    let producer_attachment = state_has_attachment_program(producer_state.as_ref().unwrap(), "producer:tc_produce");
    let consumer_attachment = state_has_attachment_program(consumer_state.as_ref().unwrap(), "consumer:tc_consume");
    assert!(
        producer_attachment.as_ref().is_some_and(|a| a.chain_slot == TC_PLUGIN_HOOK_SLOT_PRE_FORWARD as i64)
            && consumer_attachment.as_ref().is_some_and(|a| a.chain_slot == TC_PLUGIN_HOOK_SLOT_PRE_FORWARD as i64 + 1),
        "metadata attachment order producer={producer_attachment:?} consumer={consumer_attachment:?}"
    );
    let config = pieces_config(&rt.coll());
    assert_eq!(config.pre_forward_metadata_mask, 0x3, "pre-forward metadata mask");

    let producer_ref = object_ref(&rt, "metadata_producer", "producer");
    let consumer_ref = object_ref(&rt, "metadata_consumer", "consumer");
    for (name, reference, access) in [
        ("producer", &producer_ref, KERNEL_PLUGIN_PACKET_METADATA_ACCESS_READ | KERNEL_PLUGIN_PACKET_METADATA_ACCESS_WRITE),
        ("consumer", &consumer_ref, KERNEL_PLUGIN_PACKET_METADATA_ACCESS_READ),
    ] {
        let binding = reference
            .map(KERNEL_TC_PACKET_METADATA_BINDINGS_MAP_NAME)
            .and_then(|m| m.lookup::<u32, KernelTCPluginMetadataBindingV1>(&0).ok())
            .unwrap_or_else(|| panic!("{name} metadata binding map is unavailable"));
        assert!(
            binding.namespace_slot == 0 && binding.schema_version == 2 && binding.max_bytes == 8 && binding.access == access,
            "{name} metadata binding = {binding:?}"
        );
    }

    let observed = run_xdp_fullnat_integration_probe(&topology, "tcp", DATAPLANE_PERF_FRONT_PORT, DATAPLANE_PERF_BACKEND_PORT);
    assert_eq!(observed, DATAPLANE_PERF_BACKEND_HOST, "IPv4 metadata pipeline observed source");
    if let Err(err) = run_tc_ipv6_integration_probe_ports(&topology, "tcp", TC_IPV6_INTEGRATION_FRONT_PORT, TC_IPV6_INTEGRATION_BACKEND_PORT) {
        panic!("IPv6 metadata pipeline traffic failed: {err}");
    }
    let count_map = consumer_ref.map("metadata_observed").expect("consumer metadata_observed map is unavailable");
    let values: Vec<MetadataObserved> = count_map.lookup_per_cpu(&0u32).expect("read metadata_observed");
    assert_eq!(values.len(), possible_cpus(), "metadata_observed CPU values");
    let total = values.iter().fold(MetadataObserved::default(), |acc, v| MetadataObserved { ipv4: acc.ipv4 + v.ipv4, ipv6: acc.ipv6 + v.ipv6, invalid: acc.invalid + v.invalid });
    assert!(total.ipv4 != 0 && total.ipv6 != 0, "metadata observations = {total:?}, want IPv4 and IPv6 payloads");
}

// TestKernelPluginPipelineRuntimeAttachesExplicitInterfaceWithoutRules.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_attaches_explicit_interface_without_rules() {
    let topology = setup_dataplane_perf_topology();
    let plugins_root = TempDir::new();
    let plugin_dir = copy_packet_observer_plugin(&plugins_root.0);
    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.client_host_if]);
    if !compile(&plugin_dir, "packet_observer") {
        return;
    }
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    let results = rt.reconcile(&[]).expect("Reconcile(nil)");
    assert!(results.is_empty(), "results = {results:?}, want no rule results");
    assert!(rt.state.lock().prepared_rules.is_empty(), "preparedRules, want empty rule set");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode");
    assert_ne!(rt.attachment_count(), 0, "attachments = 0, want explicit plugin pipeline attachment");
    let coll = rt.coll();
    let pieces = lookup_kernel_collection_pieces(Some(&coll)).expect("lookupKernelCollectionPieces()");
    let config: KernelTCPluginConfigV4 = pieces.plugin_config_v4.unwrap().lookup(&0u32).expect("lookup plugin config");
    assert!(
        config.pre_forward_count == 1
            && config.post_lookup_count == 0
            && config.pre_reply_count == 0
            && config.post_reply_count == 0
            && config.forward_core_enable == 0
            && config.reply_core_enable == 0,
        "plugin config = {config:?}, want one pre-forward hook with core disabled"
    );
    let snapshot = rt.plugin_snapshot();
    let state = snapshot.state_for("packet_observer").unwrap_or_else(|| panic!("plugin snapshot = {snapshot:?}, want packet_observer state"));
    assert!(state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attached && state.attachment_count == 1, "plugin state = {state:?}, want one chained dataplane attachment");

    let loaded = rt.loaded();
    let packet_count = find_plugin_loaded_map(&loaded, "packet_observer", "packet_observer", "packet_count").unwrap_or_else(|err| panic!("find packet_count before core enable: {err:#}"));
    let want_counts: Vec<u64> = (0..possible_cpus()).map(|cpu| (1u64 << 48) + cpu as u64 + 101).collect();
    packet_count.put_per_cpu(&0u32, &want_counts).expect("seed packet_count before core enable");

    seed_dataplane_perf_neighbors(&topology);
    let rule = transparent_rule(&topology, "");
    reconcile_running(&rt, std::slice::from_ref(&rule), "Reconcile(core enable)");
    let loaded = rt.loaded();
    let packet_count = find_plugin_loaded_map(&loaded, "packet_observer", "packet_observer", "packet_count").unwrap_or_else(|err| panic!("find packet_count after core enable: {err:#}"));
    let got_counts: Vec<u64> = packet_count.lookup_per_cpu(&0u32).expect("read packet_count after core enable");
    assert_eq!(got_counts.len(), want_counts.len(), "packet_count CPU values");
    for (cpu, (got, want)) in got_counts.iter().zip(&want_counts).enumerate() {
        assert!(got >= want, "packet_count CPU {cpu} = {got}, want at least preserved sentinel {want}");
    }
    let config: KernelTCPluginConfigV4 = pieces.plugin_config_v4.unwrap().lookup(&0u32).expect("lookup plugin config after core enable");
    assert!(config.forward_core_enable == 1 && config.reply_core_enable == 1, "plugin config after core enable = {config:?}, want forward/reply core enabled");
}

// TestKernelPluginPipelineRuntimeAttachesExplicitEgressInterfaceWithoutRules.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_attaches_explicit_egress_interface_without_rules() {
    let topology = setup_dataplane_perf_topology();
    let plugins_root = TempDir::new();
    let plugin_dir = copy_packet_observer_plugin(&plugins_root.0);
    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.client_host_if]);
    set_pipeline_attach_mode(&plugin_dir, "egress");
    if !compile(&plugin_dir, "packet_observer") {
        return;
    }
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    rt.reconcile(&[]).expect("Reconcile(nil)");
    let st = rt.state.lock();
    assert_eq!(st.attachments.len(), 2, "attachments, want IPv4 and IPv6 egress attachments");
    let mut want_names: BTreeMap<&str, bool> = [(KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME, false), (KERNEL_FORWARD_EGRESS_PIPELINE_PROGRAM_NAME_V6, false)].into_iter().collect();
    for attachment in &st.attachments {
        let key = attachment.key().unwrap_or_else(|| panic!("attachment {attachment:?} has no position"));
        assert_eq!(key.parent, HANDLE_MIN_EGRESS, "attachment parent, want HANDLE_MIN_EGRESS");
        let name = match (&attachment.filter, &attachment.tcx) {
            (Some(filter), _) => filter.name.clone(),
            (None, Some(tcx)) => tcx.name.clone(),
            (None, None) => String::new(),
        };
        let found = want_names.get_mut(name.as_str()).unwrap_or_else(|| panic!("unexpected egress program {name:?}"));
        *found = true;
    }
    for (name, found) in want_names {
        assert!(found, "missing egress filter {name:?}");
    }
    let ifindex = interface_index(&topology.client_host_if) as i64;
    assert!(st.attachment_rule_sets.forward_egress.contains_key(&ifindex), "attachmentRuleSets = {:?}, want egress ifindex {ifindex}", st.attachment_rule_sets);
    assert!(
        st.attachment_rule_sets.forward_ingress.is_empty() && st.attachment_rule_sets.reply_ingress.is_empty() && st.attachment_rule_sets.reply_egress.is_empty(),
        "attachmentRuleSets = {:?}, egress plugin must not add other directions",
        st.attachment_rule_sets
    );
}

// TestKernelPluginPipelineRuntimeReconcilePluginsBootstrapsExplicitInterfaceWithoutRules.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_reconcile_plugins_bootstraps_explicit_interface_without_rules() {
    let topology = setup_dataplane_perf_topology();
    let plugins_root = TempDir::new();
    let plugin_dir = copy_packet_observer_plugin(&plugins_root.0);
    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.client_host_if]);
    if !compile(&plugin_dir, "packet_observer") {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let rt = Tc::new(&cfg);

    let snapshot = rt.reconcile_plugins(&catalog(&cfg));
    assert!(rt.state.lock().coll.is_some(), "rt.coll = nil, want ReconcilePlugins to bootstrap explicit plugin pipeline");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode");
    assert_ne!(rt.attachment_count(), 0, "attachments = 0, want explicit plugin pipeline attachment");
    let state = snapshot.state_for("packet_observer").unwrap_or_else(|| panic!("plugin snapshot = {snapshot:?}, want packet_observer state"));
    assert!(state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attached && state.attachment_count == 1, "plugin state = {state:?}, want one chained dataplane attachment");

    set_pipeline_attach_interfaces(&plugin_dir, &[&topology.client_host_if, &topology.backend_host_if]);
    let snapshot = rt.reconcile_plugins(&catalog(&cfg));
    assert!(rt.attachment_count() >= 2, "attachments = {}, want ReconcilePlugins to add the second explicit interface", rt.attachment_count());
    let state = snapshot.state_for("packet_observer");
    assert!(
        state.as_ref().is_some_and(|state| state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attached && state.attachment_count == 1),
        "updated plugin state = {state:?}, want chained dataplane attachment after interface update"
    );

    let snapshot = rt.reconcile_plugins(&catalog(&disabled(&cfg)));
    assert!(!rt.state.lock().plugin_pipeline_active, "pluginPipelineActive = true after disabling plugins, want false");
    if let Some(state) = snapshot.state_for("packet_observer") {
        panic!("plugin snapshot still contains packet_observer after disabling plugins: {state:?}");
    }
    let coll = rt.state.lock().coll.clone();
    if let Some(coll) = &coll {
        assert_kernel_plugin_pipeline_cleared(coll);
    }
    let attachments = rt.attachment_count();
    assert!(coll.is_none() && attachments == 0, "runtime after disabling idle plugin pipeline = coll:{} attachments:{attachments}, want fully detached idle runtime", coll.is_some());
}

// TestKernelPluginPipelineRuntimeNoRulePostLookupPluginAttachesWithCoreDisabled.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_no_rule_post_lookup_plugin_attaches_with_core_disabled() {
    let topology = setup_dataplane_perf_topology();
    let plugins_root = TempDir::new();
    let plugin_dir = mkdir(&plugins_root.0.join("rule_observer"));
    write_post_lookup_plugin(&plugin_dir, &[&topology.client_host_if]);
    if !compile(&plugin_dir, "rule_observer") {
        return;
    }
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    let results = rt.reconcile(&[]).expect("Reconcile(nil)");
    assert!(results.is_empty(), "results = {results:?}, want no rule results");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode; plugin snapshot = {:?}", rt.plugin_snapshot());
    let config = pieces_config(&rt.coll());
    assert!(
        config.pre_forward_count == 0
            && config.post_lookup_count == 1
            && config.pre_reply_count == 0
            && config.post_reply_count == 0
            && config.forward_core_enable == 0
            && config.reply_core_enable == 0,
        "plugin config = {config:?}, want post_lookup hook with core disabled"
    );
    let snapshot = rt.plugin_snapshot();
    let state = snapshot.state_for("rule_observer").unwrap_or_else(|| panic!("plugin snapshot = {snapshot:?}, want rule_observer state"));
    assert!(state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attached && state.attachment_count == 1, "plugin state = {state:?}, want one chained dataplane attachment");
    assert!(
        state.attachments.len() == 1 && state.attachments[0].stage == KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP && state.attachments[0].chain_slot == TC_PLUGIN_HOOK_SLOT_POST_LOOKUP as i64,
        "plugin attachment = {:?}, want post_lookup slot {TC_PLUGIN_HOOK_SLOT_POST_LOOKUP}",
        state.attachments
    );
}

fn has_ping() -> bool {
    std::process::Command::new("sh").args(["-c", "command -v ping"]).output().is_ok_and(|output| output.status.success())
}

// TestKernelPluginPipelineRuntimeNoRulePreCorePluginCanDropTraffic.
#[test]
#[ignore = "root: needs clang, ping, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_no_rule_pre_core_plugin_can_drop_traffic() {
    if !has_ping() {
        eprintln!("skipped: ping command is required");
        return;
    }
    let topology = setup_dataplane_perf_topology();
    if let Err(output) = run_dataplane_perf_ping(&topology.client_ns, DATAPLANE_PERF_FRONT_ADDR) {
        panic!("baseline ping failed before plugin drop: {output}");
    }
    let plugins_root = TempDir::new();
    let plugin_dir = mkdir(&plugins_root.0.join("drop_core"));
    write_drop_core_plugin(&plugin_dir, &topology.client_host_if);
    if !compile(&plugin_dir, "drop_core") {
        return;
    }
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    let results = rt.reconcile(&[]).expect("Reconcile(nil)");
    assert!(results.is_empty(), "results = {results:?}, want no rule results");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode");
    let state = rt.state_for("drop_core");
    assert!(
        state.as_ref().is_some_and(|state| state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attached),
        "plugin state = {state:?}, want attached drop_core dataplane plugin"
    );
    if let Ok(output) = run_dataplane_perf_ping(&topology.client_ns, DATAPLANE_PERF_FRONT_ADDR) {
        panic!("ping succeeded after drop plugin attached, want traffic dropped\n{output}");
    }
}

// TestKernelPluginPipelineRuntimeScopesHooksPerInterface.
#[test]
#[ignore = "root: needs clang, ping, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_scopes_hooks_per_interface() {
    if !has_ping() {
        eprintln!("skipped: ping command is required");
        return;
    }
    let topology = setup_dataplane_perf_topology();
    if let Err(output) = run_dataplane_perf_ping(&topology.client_ns, DATAPLANE_PERF_FRONT_ADDR) {
        panic!("client baseline ping failed: {output}");
    }
    if let Err(output) = run_dataplane_perf_ping(&topology.backend_ns, DATAPLANE_PERF_BACKEND_HOST) {
        panic!("backend baseline ping failed: {output}");
    }
    let plugins_root = TempDir::new();
    let observer_dir = copy_packet_observer_plugin(&plugins_root.0);
    set_pipeline_attach_interfaces(&observer_dir, &[&topology.backend_host_if]);
    if !compile(&observer_dir, "packet_observer") {
        return;
    }
    let drop_dir = mkdir(&plugins_root.0.join("drop_core"));
    write_drop_core_plugin(&drop_dir, &topology.client_host_if);
    if !compile(&drop_dir, "drop_core") {
        return;
    }
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    let results = rt.reconcile(&[]).expect("Reconcile(nil)");
    assert!(results.is_empty(), "results = {results:?}, want no rule results");
    assert_eq!(rt.attachment_count(), 4, "attachments, want dual-stack filters on both scoped interfaces");
    let coll = rt.coll();
    let pieces = lookup_kernel_collection_pieces(Some(&coll)).expect("lookupKernelCollectionPieces()");
    let config: KernelTCPluginConfigV4 = pieces.plugin_config_v4.unwrap().lookup(&0u32).expect("lookup plugin config");
    assert_eq!(config.pre_forward_global_mask, 0, "pre-forward global mask, want only scoped hooks");
    let interfaces: &Map = pieces.plugin_interfaces_v4.unwrap();
    let lookup_mask = |ifindex: i32| {
        let key = KernelTCPluginInterfaceKeyV4 { if_index: ifindex as u32, bank: config.active_bank, attach: 0 };
        interfaces.lookup::<KernelTCPluginInterfaceKeyV4, KernelTCPluginInterfaceValueV4>(&key).unwrap_or_else(|err| panic!("lookup interface mask {key:?}: {err}"))
    };
    let client_mask = lookup_mask(interface_index(&topology.client_host_if)).pre_forward_mask;
    let backend_mask = lookup_mask(interface_index(&topology.backend_host_if)).pre_forward_mask;
    assert!(
        client_mask != 0 && backend_mask != 0 && client_mask & backend_mask == 0,
        "scoped pre-forward masks client={client_mask:#x} backend={backend_mask:#x}, want distinct non-zero slots"
    );
    if let Ok(output) = run_dataplane_perf_ping(&topology.client_ns, DATAPLANE_PERF_FRONT_ADDR) {
        panic!("client ping succeeded with client-scoped drop hook\n{output}");
    }
    if let Err(output) = run_dataplane_perf_ping(&topology.backend_ns, DATAPLANE_PERF_BACKEND_HOST) {
        panic!("backend ping was affected by client-scoped drop hook: {output}");
    }
}

// TestKernelPluginPipelineRuntimeNoRulePreCorePluginCanRedirectBetweenInterfaces.
#[test]
#[ignore = "root: needs clang, ping, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_no_rule_pre_core_plugin_can_redirect_between_interfaces() {
    if !has_ping() {
        eprintln!("skipped: ping command is required");
        return;
    }
    let topology = setup_dataplane_perf_topology();
    let _restore = set_dataplane_perf_ipv4_forwarding_for_test(&topology, "0");
    if let Err(output) = run_dataplane_perf_ping(&topology.client_ns, DATAPLANE_PERF_FRONT_ADDR) {
        panic!("client gateway arp warmup failed: {output}");
    }
    if let Err(output) = run_dataplane_perf_ping(&topology.backend_ns, DATAPLANE_PERF_BACKEND_HOST) {
        panic!("backend gateway arp warmup failed: {output}");
    }
    if let Ok(output) = run_dataplane_perf_ping(&topology.client_ns, DATAPLANE_PERF_BACKEND_ADDR) {
        panic!("baseline ping to backend succeeded with ip_forward=0 before plugin redirect, want unreachable\n{output}");
    }
    let plugins_root = TempDir::new();
    let plugin_dir = mkdir(&plugins_root.0.join("redirect_core"));
    write_redirect_core_plugin(
        &plugin_dir,
        &RedirectCorePluginSpec {
            client_host_if: topology.client_host_if.clone(),
            client_host_idx: interface_index(&topology.client_host_if),
            client_host_mac: must_read_host_interface_mac(&topology.client_host_if),
            client_ns_mac: must_read_dataplane_perf_netns_mac(&topology.client_ns, &topology.client_ns_if),
            backend_host_if: topology.backend_host_if.clone(),
            backend_host_idx: interface_index(&topology.backend_host_if),
            backend_host_mac: must_read_host_interface_mac(&topology.backend_host_if),
            backend_ns_mac: must_read_dataplane_perf_netns_mac(&topology.backend_ns, &topology.backend_ns_if),
        },
    );
    if !compile(&plugin_dir, "redirect_core") {
        return;
    }
    let rt = Tc::new(&pipeline_cfg(&plugins_root.0));
    let results = rt.reconcile(&[]).expect("Reconcile(nil)");
    assert!(results.is_empty(), "results = {results:?}, want no rule results");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode");
    assert!(rt.attachment_count() >= 2, "attachments = {}, want both client and backend host interfaces attached", rt.attachment_count());
    if let Err(output) = run_dataplane_perf_ping(&topology.client_ns, DATAPLANE_PERF_BACKEND_ADDR) {
        panic!("plugin redirect ping failed: {output}");
    }
}

// TestKernelPluginPipelineRuntimeChainsPostLookupPlugin.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_chains_post_lookup_plugin() {
    let plugins_root = TempDir::new();
    let plugin_dir = mkdir(&plugins_root.0.join("rule_observer"));
    write_post_lookup_plugin(&plugin_dir, &[]);
    if !compile(&plugin_dir, "rule_observer") {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    let rt = Tc::new(&cfg);
    let rule = transparent_rule(&topology, "plugin-post-lookup-smoke");
    reconcile_running(&rt, std::slice::from_ref(&rule), "Reconcile()");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode; plugin snapshot = {:?}", rt.plugin_snapshot());
    let snapshot = rt.plugin_snapshot();
    let state = snapshot.state_for("rule_observer").unwrap_or_else(|| panic!("plugin snapshot = {snapshot:?}, want rule_observer state"));
    assert!(state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attached && state.attachment_count == 1, "plugin state = {state:?}, want one chained dataplane attachment");
    assert!(
        state.attachments.len() == 1 && state.attachments[0].stage == KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP && state.attachments[0].chain_slot == TC_PLUGIN_HOOK_SLOT_POST_LOOKUP as i64,
        "plugin attachment = {:?}, want post_lookup slot {TC_PLUGIN_HOOK_SLOT_POST_LOOKUP}",
        state.attachments
    );
    let config = pieces_config(&rt.coll());
    assert_eq!(config.pre_forward_count, 0, "pre_forward_count");
    assert_eq!(config.post_lookup_count, 1, "post_lookup_count");
    assert!(config.forward_core_enable == 1 && config.reply_core_enable == 1, "plugin core config = {config:?}, want forward/reply core enabled with prepared rules");
    assert!(state_has_attachment_program(&state, "observer:tc_post_lookup").is_some(), "plugin state attachments = {:?}, want observer:tc_post_lookup", state.attachments);
}

// TestKernelPluginPipelineRuntimeChainsPostReplyPlugin.
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_chains_post_reply_plugin() {
    let plugins_root = TempDir::new();
    let plugin_dir = mkdir(&plugins_root.0.join("reply_observer"));
    write_post_reply_plugin(&plugin_dir);
    if !compile(&plugin_dir, "reply_observer") {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    let rt = Tc::new(&cfg);
    let rule = transparent_rule(&topology, "plugin-post-reply-smoke");
    reconcile_running(&rt, std::slice::from_ref(&rule), "Reconcile()");
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "attachmentMode");
    let snapshot = rt.plugin_snapshot();
    let state = snapshot.state_for("reply_observer").unwrap_or_else(|| panic!("plugin snapshot = {snapshot:?}, want reply_observer state"));
    assert!(state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attached && state.attachment_count == 1, "plugin state = {state:?}, want one chained dataplane attachment");
    assert!(
        state.attachments.len() == 1 && state.attachments[0].stage == KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY && state.attachments[0].chain_slot == TC_PLUGIN_HOOK_SLOT_POST_REPLY as i64,
        "plugin attachment = {:?}, want post_reply slot {TC_PLUGIN_HOOK_SLOT_POST_REPLY}",
        state.attachments
    );
    let config = pieces_config(&rt.coll());
    assert_eq!(config.pre_forward_count, 0, "pre_forward_count");
    assert_eq!(config.post_lookup_count, 0, "post_lookup_count");
    assert_eq!(config.pre_reply_count, 0, "pre_reply_count");
    assert_eq!(config.post_reply_count, 1, "post_reply_count");
    assert!(config.forward_core_enable == 1 && config.reply_core_enable == 1, "plugin core config = {config:?}, want forward/reply core enabled with prepared rules");
    assert!(state_has_attachment_program(&state, "observer:tc_post_reply").is_some(), "plugin state attachments = {:?}, want observer:tc_post_reply", state.attachments);
}

/// Go `waitForKernelPluginReplyFlowV4`: the reply entry of rule `rule_id`
/// (not a front entry; full NAT or not as asked) that `accept` takes,
/// polling every 10 ms until `timeout`. The error carries the last entry
/// seen.
fn wait_for_kernel_plugin_reply_flow_v4(
    flows: &Map,
    rule_id: u32,
    full_nat: bool,
    timeout: Duration,
    accept: impl Fn(&TcFlowValueV4) -> bool,
) -> Result<(TcFlowKeyV4, TcFlowValueV4), (Option<(TcFlowKeyV4, TcFlowValueV4)>, String)> {
    let deadline = Instant::now() + timeout;
    let mut last = None;
    loop {
        let mut iter = flows.iterate();
        while let Some((key, value)) = iter.next::<TcFlowKeyV4, TcFlowValueV4>() {
            if value.rule_id != rule_id || value.flags & KERNEL_FLOW_FLAG_FRONT_ENTRY != 0 {
                continue;
            }
            if (value.flags & KERNEL_FLOW_FLAG_FULL_NAT != 0) != full_nat {
                continue;
            }
            last = Some((key, value));
            if accept(&value) {
                return Ok((key, value));
            }
        }
        if let Some(err) = iter.err() {
            return Err((None, format!("iterate reply flows: {err}")));
        }
        if Instant::now() >= deadline {
            return Err(match last {
                Some((key, value)) => (Some((key, value)), format!("timed out waiting for reply flow state: key={key:?} value={value:?}")),
                None => (None, format!("timed out waiting for reply flow for rule {rule_id}")),
            });
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn reply_flow_snapshot_case(name: &str, transparent: bool) {
    let plugins_root = TempDir::new();
    let plugin_dir = mkdir(&plugins_root.0.join("reply_observer"));
    write_post_reply_plugin(&plugin_dir);
    if !compile(&plugin_dir, "reply_observer") {
        return;
    }
    let cfg = pipeline_cfg(&plugins_root.0);
    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    let backend = start_dataplane_perf_backend(&topology);
    let rt = Tc::new(&cfg);
    let mut rule = transparent_rule(&topology, "plugin-reply-flow-state");
    rule.transparent = transparent;
    if !transparent {
        rule.out_source_ip = DATAPLANE_PERF_BACKEND_HOST.into();
    }
    reconcile_running(&rt, std::slice::from_ref(&rule), &format!("{name}: Reconcile()"));
    assert_eq!(rt.mode(), KernelTCAttachmentProgramMode::PipelineV4, "{name}: attachmentMode");
    let coll = rt.coll();
    let pieces = lookup_kernel_collection_pieces(Some(&coll)).expect("lookupKernelCollectionPieces()");
    let stats_map = coll.maps.get(KERNEL_STATS_MAP_NAME);
    let (Some(flows), Some(stats_map)) = (pieces.flows_v4, stats_map) else {
        panic!("{name}: runtime maps are incomplete: flows={} stats={}", pieces.flows_v4.is_some(), stats_map.is_some());
    };

    let client_ns = topology.client_ns.clone();
    let client = std::thread::spawn(move || run_dataplane_perf_client_benchmark_raw(&client_ns, 1, 1, 16 << 10, 4 << 10, 6));

    let full_nat = !transparent;
    let rule_id = rule.id as u32;
    let stats_active = |label: &str| -> Result<(), String> {
        match lookup_kernel_stats_value(Some(stats_map), rule_id) {
            Err(err) => Err(format!("{err:#}")),
            Ok(Some(stats)) if stats.tcp_active_conns == 1 => Ok(()),
            Ok(stats) => Err(format!("{label} = {:?} (found={}), want 1", stats.map(|s| s.tcp_active_conns), stats.is_some())),
        }
    };
    let mut assertion: Result<(), String> = Ok(());
    let mut initial = None;
    match wait_for_kernel_plugin_reply_flow_v4(flows, rule_id, full_nat, Duration::from_secs(2), |value| {
        value.flags & KERNEL_FLOW_FLAG_REPLY_SEEN != 0 && value.flags & KERNEL_FLOW_FLAG_COUNTED != 0 && value.last_seen_ns != 0
    }) {
        Ok(found) => initial = Some(found),
        Err((_, err)) => assertion = Err(err),
    }
    if assertion.is_ok() {
        assertion = stats_active("initial TCPActiveConns");
    }
    // Clearing last_seen_ns makes the next reply refresh it. The dataplane
    // reads the coarse clock, so a refresh within the tick of the initial
    // value stores the same value, and a packet that read the entry before
    // the clear writes the old value back; clear again until a refresh
    // lands on a later tick.
    if let (Ok(()), Some((flow_key, flow_value))) = (&assertion, initial) {
        let initial_last_seen = flow_value.last_seen_ns;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut current = match flows.lookup::<TcFlowKeyV4, TcFlowValueV4>(&flow_key) {
                Ok(current) => current,
                Err(err) => {
                    assertion = Err(format!("read reply flow: {err}"));
                    break;
                }
            };
            current.last_seen_ns = 0;
            if let Err(err) = flows.put(&flow_key, &current) {
                assertion = Err(format!("clear reply flow last_seen_ns: {err}"));
                break;
            }
            match wait_for_kernel_plugin_reply_flow_v4(flows, rule_id, full_nat, Duration::from_millis(250), |value| {
                value.flags & KERNEL_FLOW_FLAG_REPLY_SEEN != 0 && value.last_seen_ns > initial_last_seen
            }) {
                Ok((_, refreshed)) => {
                    if refreshed.last_seen_ns == 0 {
                        assertion = Err("reply flow last_seen_ns remained zero".into());
                    }
                    break;
                }
                Err((_, err)) => {
                    if Instant::now() > deadline {
                        assertion = Err(format!("reply flow did not refresh after another packet: {err}"));
                        break;
                    }
                }
            }
        }
    }
    if assertion.is_ok() {
        std::thread::sleep(Duration::from_millis(250));
        assertion = stats_active("TCPActiveConns after repeated replies");
    }

    let client = client.join().unwrap_or_else(|_| Err("client panicked".into()));
    match client {
        Err(err) => panic!("{name}: steady TCP client failed: {err}\nbackend logs:\n{}", backend.logs()),
        Ok(result) => assert!(result.payload_bytes > 0, "{name}: steady TCP client transferred no payload: {result:?}"),
    }
    if let Err(err) = assertion {
        panic!("{name}: reply flow state assertion failed: {err}\nbackend logs:\n{}", backend.logs());
    }
    drop(rt);
    drop(backend);
}

// TestKernelPluginPipelineRuntimePersistsReplyFlowSnapshotState (the
// transparent and full-nat subtests, one after the other).
#[test]
#[ignore = "root: needs clang, a forwarding topology and the wrapper's namespaces"]
fn root_kernel_plugin_pipeline_runtime_persists_reply_flow_snapshot_state() {
    reply_flow_snapshot_case("transparent", true);
    reply_flow_snapshot_case("full-nat", false);
}
