//! Port of internal/app/plugin_host_capabilities.go: the declared host
//! method table (method, permissions, phases, contexts, frame limits). It is
//! published in the SDK contract (`control.capabilities`) and checked
//! against the methods the host bindings install (plugin_host_protocol.rs).

use std::sync::OnceLock;

use veer_gocompat::json::GoSlice;

use crate::model::PluginHostControlCapability;
use crate::plugin_host_protocol::{PLUGIN_HOST_MAX_CHILD_FRAME_BYTES, PLUGIN_HOST_MAX_PARENT_FRAME_BYTES};

pub const PLUGIN_HOST_PHASE_REGISTRATION: &str = "registration";
pub const PLUGIN_HOST_PHASE_RUNTIME: &str = "runtime";
pub const PLUGIN_HOST_PHASE_MIGRATION: &str = "migration";
pub const PLUGIN_HOST_PHASE_DATAPLANE_MIGRATION: &str = "dataplane_migration";
pub const PLUGIN_HOST_PHASE_UPGRADE: &str = "upgrade";
pub const PLUGIN_HOST_CONTEXT_MAIN: &str = "main";
pub const PLUGIN_HOST_CONTEXT_WORKER: &str = "worker";

const REGISTRATION: &[&str] = &[PLUGIN_HOST_PHASE_REGISTRATION];
const RUNTIME: &[&str] = &[PLUGIN_HOST_PHASE_RUNTIME];
const RUNTIME_AND_DATAPLANE_MIGRATION: &[&str] = &[PLUGIN_HOST_PHASE_RUNTIME, PLUGIN_HOST_PHASE_DATAPLANE_MIGRATION];
const REGISTRATION_AND_RUNTIME: &[&str] = &[PLUGIN_HOST_PHASE_REGISTRATION, PLUGIN_HOST_PHASE_RUNTIME];
const ALL_PHASES: &[&str] = &[
    PLUGIN_HOST_PHASE_REGISTRATION,
    PLUGIN_HOST_PHASE_RUNTIME,
    PLUGIN_HOST_PHASE_MIGRATION,
    PLUGIN_HOST_PHASE_DATAPLANE_MIGRATION,
    PLUGIN_HOST_PHASE_UPGRADE,
];
const MAIN_AND_WORKER: &[&str] = &[PLUGIN_HOST_CONTEXT_MAIN, PLUGIN_HOST_CONTEXT_WORKER];
const MAIN_ONLY: &[&str] = &[PLUGIN_HOST_CONTEXT_MAIN];
const NAMESPACE_CONDITIONAL: &[&str] = &["net.namespace"];

/// Go `pluginHostCapabilityOptions`.
#[derive(Default)]
struct Options {
    permissions: &'static [&'static str],
    any_permissions: &'static [&'static str],
    conditional_permissions: &'static [&'static str],
    phases: &'static [&'static str],
    contexts: &'static [&'static str],
}

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// Go `append([]string(nil), values...)`: nil for an empty list (so
/// `omitempty` leaves it out and it marshals like Go's).
fn appended(values: &[&str]) -> GoSlice<String> {
    GoSlice::appended(values.iter().map(|value| value.to_string()).collect())
}

/// Go `mustBuildPluginHostControlCapabilities`.
fn must_build_plugin_host_control_capabilities() -> Vec<PluginHostControlCapability> {
    let mut capabilities: Vec<PluginHostControlCapability> = Vec::with_capacity(190);
    let mut add = |methods: &[&str], options: Options| {
        let phases = if options.phases.is_empty() { RUNTIME } else { options.phases };
        let contexts = if options.contexts.is_empty() { MAIN_AND_WORKER } else { options.contexts };
        for method in methods {
            capabilities.push(PluginHostControlCapability {
                method: method.to_string(),
                permissions: appended(options.permissions),
                any_permissions: appended(options.any_permissions),
                conditional_permissions: appended(options.conditional_permissions),
                phases: strings(phases),
                contexts: strings(contexts),
                max_request_bytes: PLUGIN_HOST_MAX_CHILD_FRAME_BYTES,
                max_response_bytes: PLUGIN_HOST_MAX_PARENT_FRAME_BYTES,
            });
        }
    };
    let o = Options::default;

    add(&["plugin.host"], Options { phases: ALL_PHASES, ..o() });
    add(&["plugin.attachments"], o());
    add(&["process.exec"], Options { permissions: &["exec"], ..o() });
    add(
        &["process.start", "process.status", "process.stop", "process.restart", "process.list", "process.logs", "process.clearWorkDir"],
        Options { permissions: &["exec"], contexts: MAIN_ONLY, ..o() },
    );
    add(
        &["process.binaryInstall", "process.binaryStatus", "process.binarySelect", "process.binaryRemove"],
        Options { permissions: &["exec"], contexts: MAIN_ONLY, ..o() },
    );
    add(
        &[
            "plugin.capabilities",
            "plugin.resource",
            "plugin.action",
            "plugin.service",
            "plugin.virtualInterface",
            "plugin.pipelineNode",
            "plugin.handoff",
            "pipeline.node",
            "pipeline.handoff",
        ],
        Options { permissions: &["plugin.register"], phases: REGISTRATION, ..o() },
    );
    add(&["pipeline.attach", "hooks.attach"], Options { permissions: &["hook.attach"], phases: REGISTRATION, ..o() });
    add(&["ebpf.loadObject"], Options { permissions: &["ebpf.load"], phases: REGISTRATION, ..o() });
    add(&["ui.register"], Options { permissions: &["ui"], phases: REGISTRATION, ..o() });
    add(&["events.subscribe"], Options { permissions: &["event", "worker"], phases: REGISTRATION, ..o() });
    add(&["ebpf.ringSubscribe"], Options { permissions: &["ebpf.load", "ebpf.map_read", "worker"], phases: REGISTRATION, ..o() });

    add(&["kv.get", "kv.set", "kv.delete", "kv.list"], Options { permissions: &["kv"], ..o() });
    add(
        &["resources.get", "resources.set", "resources.delete", "resources.list", "resources.transaction"],
        Options { permissions: &["resource"], ..o() },
    );
    add(
        &[
            "operations.begin",
            "operations.get",
            "operations.getByKey",
            "operations.list",
            "operations.claim",
            "operations.checkpoint",
            "operations.complete",
            "operations.retry",
            "operations.fail",
            "operations.cancel",
            "operations.remove",
            "operations.stats",
        ],
        Options { permissions: &["operation"], contexts: MAIN_ONLY, ..o() },
    );
    add(
        &[
            "plugins.resources.get",
            "plugins.resources.list",
            "plugins.resources.set",
            "plugins.resources.delete",
            "plugins.resources.transaction",
        ],
        Options { permissions: &["plugin.resource"], ..o() },
    );
    add(&["plugins.actions.call"], Options { permissions: &["plugin.action"], ..o() });
    add(&["plugins.services.list", "plugins.services.resolve"], Options { any_permissions: &["plugin.action", "plugin.resource"], ..o() });
    add(&["plugins.services.call"], Options { permissions: &["plugin.action"], ..o() });
    add(
        &["ebpf.mapPut", "ebpf.mapTransaction", "ebpf.mapDelete", "ebpf.mapClear"],
        Options { permissions: &["ebpf.map_write"], phases: RUNTIME_AND_DATAPLANE_MIGRATION, ..o() },
    );
    add(
        &["ebpf.mapGet", "ebpf.mapGetPerCPU", "ebpf.mapScan", "ebpf.ringRead", "ebpf.ringStats"],
        Options { permissions: &["ebpf.map_read"], phases: RUNTIME_AND_DATAPLANE_MIGRATION, ..o() },
    );
    add(&["ebpf.mapOpen"], Options { permissions: &["ebpf.map_read"], conditional_permissions: &["ebpf.map_write"], ..o() });
    add(&["ebpf.mapShare"], Options { permissions: &["ebpf.map_read", "ebpf.map_write"], contexts: MAIN_ONLY, ..o() });
    add(&["ebpf.monotonicMs"], Options { phases: RUNTIME_AND_DATAPLANE_MIGRATION, ..o() });
    add(&["dataplane.flows.evict"], Options { permissions: &["dataplane.flow_evict"], ..o() });
    add(&["dataplane.accounting.read"], Options { permissions: &["dataplane.accounting_read"], ..o() });
    add(&["dataplane.egressTargets.list", "dataplane.latency.read"], Options { any_permissions: &["dataplane.flow_evict", "dataplane.accounting_read"], ..o() });
    add(&["devices.list"], Options { permissions: &["devices.read"], ..o() });

    add(
        &["net.l2.send", "net.l2.recv", "net.l2.recvMany", "net.l2.exchange", "net.l2.exchangeMany"],
        Options { permissions: &["net.l2"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() },
    );
    add(
        &["net.udp.send", "net.udp.recv", "net.udp.exchange"],
        Options { permissions: &["net.udp"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() },
    );
    add(&["net.icmp.ping"], Options { permissions: &["net.icmp"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() });
    add(
        &[
            "net.socket.open",
            "net.socket.listen",
            "net.socket.accept",
            "net.socket.read",
            "net.socket.write",
            "net.socket.close",
            "net.socket.status",
            "net.socket.list",
        ],
        Options { any_permissions: &["net.tcp", "net.udp"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() },
    );
    add(
        &["net.socket.watch", "net.socket.unwatch", "net.socket.watchList"],
        Options {
            permissions: &["worker"],
            any_permissions: &["net.tcp", "net.udp"],
            conditional_permissions: NAMESPACE_CONDITIONAL,
            ..o()
        },
    );
    add(&["net.http.request"], Options { permissions: &["net.http"], conditional_permissions: &["net.dns", "net.namespace"], ..o() });
    add(&["net.dns.lookup"], Options { permissions: &["net.dns"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() });
    add(
        &["net.prefix.subnet"],
        Options { phases: &[PLUGIN_HOST_PHASE_REGISTRATION, PLUGIN_HOST_PHASE_RUNTIME, PLUGIN_HOST_PHASE_MIGRATION], ..o() },
    );
    add(&["net.lease.list", "net.lease.restore"], Options { permissions: &["net.admin"], ..o() });
    add(
        &[
            "net.namespace.get",
            "net.namespace.list",
            "net.namespace.ensure",
            "net.namespace.delete",
            "net.namespace.release",
            "net.namespace.owned",
        ],
        Options { permissions: &["net.namespace"], ..o() },
    );
    add(
        &["net.tuntap.ensure", "net.tuntap.close", "net.tuntap.read", "net.tuntap.write", "net.tuntap.list", "net.tuntap.owned"],
        Options { permissions: &["net.tuntap"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() },
    );
    add(
        &[
            "net.link.get",
            "net.link.list",
            "net.link.ensureBridge",
            "net.link.ensureVeth",
            "net.link.ensureDummy",
            "net.link.ensureHelperWAN",
            "net.link.ensureMacvlan",
            "net.link.ensureVLAN",
            "net.link.ensureVRF",
            "net.link.delete",
            "net.link.release",
            "net.link.owned",
            "net.link.setMaster",
            "net.link.clearMaster",
            "net.link.setUp",
            "net.link.setMTU",
            "net.link.setARP",
            "net.link.setPromiscuous",
            "net.link.getOffloads",
            "net.link.setOffloads",
            "net.link.setGSO",
            "net.addr.replace",
            "net.addr.delete",
            "net.route.replace",
            "net.route.delete",
            "net.route.transaction",
            "net.rule.replace",
            "net.rule.delete",
            "net.rule.transaction",
            "net.neigh.list",
            "net.neigh.replace",
            "net.neigh.delete",
            "net.neigh.transaction",
            "net.bridge.fdb.list",
            "net.qdisc.list",
            "net.qdisc.replace",
            "net.qdisc.delete",
        ],
        Options { permissions: &["net.admin"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() },
    );

    add(&["timer.setTimeout", "timer.setInterval", "timer.clear", "timer.list"], Options { permissions: &["timer"], ..o() });
    add(&["timer.local.setTimeout", "timer.local.setInterval", "timer.local.clear", "timer.local.list"], Options { permissions: &["timer"], ..o() });
    add(&["worker.call", "worker.dispatch"], Options { permissions: &["worker"], contexts: MAIN_ONLY, ..o() });
    add(&["worker.list", "worker.stats"], Options { permissions: &["worker"], ..o() });
    add(&["events.publish", "events.deadLetters", "events.retry", "events.discard"], Options { permissions: &["event"], ..o() });
    add(&["events.stats"], Options { permissions: &["event"], phases: REGISTRATION_AND_RUNTIME, ..o() });
    add(
        &["metrics.counter", "metrics.gauge", "metrics.delete", "metrics.clear", "metrics.list"],
        Options { permissions: &["metrics"], ..o() },
    );
    add(&["crypto.md5", "crypto.randomBytes"], Options { permissions: &["crypto"], ..o() });
    add(&["crypto.sha256File"], Options { permissions: &["crypto"], phases: REGISTRATION_AND_RUNTIME, ..o() });
    add(&["secret.get", "secret.set", "secret.delete"], Options { permissions: &["secret"], ..o() });
    add(
        &["blob.begin", "blob.write", "blob.commit", "blob.abort", "blob.put", "blob.read", "blob.stat", "blob.list", "blob.delete", "blob.verify"],
        Options { permissions: &["blob"], ..o() },
    );
    add(&["files.list", "files.stat", "files.read", "files.put", "files.delete"], Options { permissions: &["files"], ..o() });
    add(&["log.info", "log.error", "log.warn", "log.debug"], Options { phases: ALL_PHASES, ..o() });

    // Go sort.Slice by method (methods are unique, so the order is total).
    capabilities.sort_by(|a, b| a.method.cmp(&b.method));
    for (i, capability) in capabilities.iter().enumerate() {
        if capability.method.is_empty() {
            panic!("plugin host capability method is empty");
        }
        if i > 0 && capabilities[i - 1].method == capability.method {
            panic!("duplicate plugin host capability {}", capability.method);
        }
    }
    capabilities
}

/// Go `pluginHostControlCapabilities`: built once, sorted by method.
pub fn plugin_host_control_capability_table() -> &'static [PluginHostControlCapability] {
    static TABLE: OnceLock<Vec<PluginHostControlCapability>> = OnceLock::new();
    TABLE.get_or_init(must_build_plugin_host_control_capabilities)
}

/// The table as an owned list (the SDK contract embeds it).
pub fn plugin_host_control_capabilities() -> Vec<PluginHostControlCapability> {
    plugin_host_control_capability_table().to_vec()
}

/// Go `pluginHostCapabilityMethods`.
pub fn plugin_host_capability_methods(capabilities: &[PluginHostControlCapability]) -> Vec<String> {
    capabilities.iter().map(|capability| capability.method.clone()).collect()
}

/// Go `pluginHostDeclaredControlMethods`.
pub fn plugin_host_declared_control_methods() -> Vec<String> {
    plugin_host_capability_methods(plugin_host_control_capability_table())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_has_every_method_once_and_sorted() {
        let table = plugin_host_control_capability_table();
        assert_eq!(table.len(), 197);
        assert!(table.windows(2).all(|pair| pair[0].method < pair[1].method));
        let kv = table.iter().find(|c| c.method == "kv.get").unwrap();
        assert_eq!(kv.permissions.iter().map(String::as_str).collect::<Vec<_>>(), vec!["kv"]);
        assert!(kv.any_permissions.is_nil() && kv.conditional_permissions.is_nil());
        assert_eq!(kv.phases.iter().map(String::as_str).collect::<Vec<_>>(), vec!["runtime"]);
        assert_eq!(kv.contexts.iter().map(String::as_str).collect::<Vec<_>>(), vec!["main", "worker"]);
        assert_eq!(kv.max_request_bytes, 20 << 20);
        assert_eq!(kv.max_response_bytes, 72 << 20);
    }
}
