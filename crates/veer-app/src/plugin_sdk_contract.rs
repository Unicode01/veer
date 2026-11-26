//! Port of internal/app/plugin_sdk_contract.go: the plugin SDK contract
//! (`GET /api/plugin-sdk-contract`, `veer plugin contract`). Its canonical
//! form is Go `json.Marshal` of the struct and the digest is the sha256 of
//! that text; `sdk/plugin/api-contract.json` is the indented form and must
//! stay byte-identical (tested).

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, Decoder, EmptyStruct, GoSlice};

use crate::model::{PluginSDKAPIContract, PluginSDKControlContract, PluginSDKEventBusContract, PluginSDKOperationContract, PluginSDKRingContract, PluginSDKRuntimeContract, PluginSDKSchemaContract, PluginSDKWebUIContract};
use crate::plugin_compatibility::PLUGIN_RUNTIME_FEATURES;
use crate::plugin_manifest::pending::*;
use crate::plugin_resource_limits::plugin_resource_limits_from_config;
use crate::plugin_schema::{PLUGIN_SCHEMA_MAX_BYTES, PLUGIN_SCHEMA_MAX_VERSION};

/// 19: native plugins only; the goja and module features are gone.
pub const PLUGIN_SDK_CONTRACT_VERSION: i64 = 20;

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// Go `currentPluginSDKAPIContract`.
pub fn current_plugin_sdk_api_contract() -> PluginSDKAPIContract {
    PluginSDKAPIContract {
        version: PLUGIN_SDK_CONTRACT_VERSION,
        web_ui: PluginSDKWebUIContract {
            version: 1,
            host_methods: strings(&["notify", "notifyError", "headerActions"]),
            max_header_actions: 2,
            max_primary_actions: 1,
            max_notification_chars: 2000,
        },
        runtime: PluginSDKRuntimeContract {
            api_version: PLUGIN_API_VERSION_V1.to_string(),
            runtime_version: PLUGIN_RUNTIME_VERSION.to_string(),
            control_apiabi: PLUGIN_CONTROL_API_ABI,
            tc_pipeline_abi: PLUGIN_TC_PIPELINE_ABI,
            core_priority: PLUGIN_PIPELINE_CORE_PRIORITY,
            resource_limits: plugin_resource_limits_from_config(None),
            features: strings(PLUGIN_RUNTIME_FEATURES),
        },
        tc_pipeline: pending::plugin_tc_pipeline_capabilities(),
        packet_metadata: pending::plugin_packet_metadata_capabilities(),
        xdp_pipeline: pending::plugin_xdp_pipeline_capabilities(),
        netfilter_pipeline: pending::plugin_netfilter_pipeline_capabilities(),
        event_bus: PluginSDKEventBusContract {
            max_subscriptions: PLUGIN_EVENT_MAX_SUBSCRIPTIONS,
            default_queue_size: PLUGIN_EVENT_DEFAULT_QUEUE_SIZE,
            max_queue_size: PLUGIN_EVENT_MAX_QUEUE_SIZE,
            max_payload_bytes: PLUGIN_EVENT_MAX_PAYLOAD_BYTES,
            max_access_entries: PLUGIN_EVENT_MAX_ACCESS_ENTRIES as i64,
            max_access_topics: PLUGIN_EVENT_MAX_ACCESS_TOPICS as i64,
            durable_max_attempts: PLUGIN_EVENT_DURABLE_MAX_ATTEMPTS,
            durable_per_plugin_records: PLUGIN_EVENT_DURABLE_PER_PLUGIN_MAX,
            durable_global_records: PLUGIN_EVENT_DURABLE_GLOBAL_MAX,
            system_topics: strings(&[
                PLUGIN_EVENT_TOPIC_NET_LINK,
                PLUGIN_EVENT_TOPIC_NET_ADDR,
                PLUGIN_EVENT_TOPIC_NET_NEIGH,
                PLUGIN_EVENT_TOPIC_NET_ROUTE,
                PLUGIN_EVENT_TOPIC_NET_RULE,
                PLUGIN_EVENT_TOPIC_NET_OFFLOAD,
                PLUGIN_EVENT_TOPIC_PROCESS_STATE,
                PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED,
                PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE,
            ]),
        },
        schemas: PluginSDKSchemaContract {
            draft: "2020-12".to_string(),
            max_bytes: PLUGIN_SCHEMA_MAX_BYTES as i64,
            max_version: PLUGIN_SCHEMA_MAX_VERSION,
        },
        ring_buffers: PluginSDKRingContract {
            max_subscriptions: PLUGIN_RING_MAX_SUBSCRIPTIONS,
            default_queue_size: PLUGIN_RING_DEFAULT_QUEUE_SIZE,
            max_queue_size: PLUGIN_RING_MAX_QUEUE_SIZE,
            default_batch_records: PLUGIN_RING_DEFAULT_BATCH_RECORDS,
            max_batch_records: PLUGIN_RING_MAX_BATCH_RECORDS,
            default_batch_bytes: PLUGIN_RING_DEFAULT_BATCH_BYTES,
            max_batch_bytes: PLUGIN_RING_MAX_BATCH_BYTES,
            default_poll_timeout_ms: PLUGIN_RING_DEFAULT_POLL_TIMEOUT_MS,
            max_poll_timeout_ms: PLUGIN_RING_MAX_POLL_TIMEOUT_MS,
            plugin_pending_byte_limit: PLUGIN_RING_PLUGIN_PENDING_BYTE_LIMIT,
        },
        operations: PluginSDKOperationContract {
            max_records_per_plugin: PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN,
            max_field_bytes: PLUGIN_OPERATION_MAX_FIELD_BYTES,
            max_plugin_bytes: PLUGIN_OPERATION_MAX_PLUGIN_BYTES,
            default_list_limit: PLUGIN_OPERATION_DEFAULT_LIST_LIMIT,
            max_list_limit: PLUGIN_OPERATION_MAX_LIST_LIMIT,
            max_retry_delay_ms: PLUGIN_OPERATION_MAX_RETRY_DELAY_MS,
            statuses: strings(&["pending", "running", "retry_wait", "completed", "failed", "cancelled"]),
        },
        control: PluginSDKControlContract {
            host_protocol_abi: PLUGIN_HOST_PROTOCOL_VERSION,
            max_calls_per_event: PLUGIN_HOST_MAX_CALLS_PER_EVENT,
            max_json_depth: PLUGIN_HOST_MAX_JSON_DEPTH,
            max_request_bytes: PLUGIN_HOST_MAX_CHILD_FRAME_BYTES,
            max_response_bytes: PLUGIN_HOST_MAX_PARENT_FRAME_BYTES,
            capabilities: pending::plugin_host_control_capabilities().into(),
        },
        control_methods: pending::plugin_host_control_methods().into(),
        worker_methods: strings(pending::PLUGIN_NATIVE_WORKER_METHODS),
    }
}

/// Go `encodePluginSDKAPIContract`: the contract (compact with a newline,
/// or indented by two spaces with a newline) and the hex sha256 of its
/// compact form.
pub fn encode_plugin_sdk_api_contract(contract: &PluginSDKAPIContract, indent: bool) -> Result<(Vec<u8>, String)> {
    let mut canonical = json::marshal(contract)?;
    let digest: String = Sha256::digest(&canonical).iter().map(|b| format!("{b:02x}")).collect();
    if !indent {
        canonical.push(b'\n');
        return Ok((canonical, digest));
    }
    let mut pretty = Vec::with_capacity(canonical.len() * 2);
    json::indent(&mut pretty, &canonical, "", "  ")?;
    pretty.push(b'\n');
    Ok((pretty, digest))
}

/// Go `decodePluginSDKAPIContract`: strict, one value.
pub fn decode_plugin_sdk_api_contract(data: &[u8]) -> Result<PluginSDKAPIContract> {
    if data.is_empty() || data.len() as i64 > PLUGIN_PACKAGE_MAX_ENTRY_BYTES {
        return Err(anyhow!("plugin SDK contract size is invalid"));
    }
    let mut contract = PluginSDKAPIContract::default();
    let mut decoder = Decoder::new(data);
    decoder.disallow_unknown_fields();
    decoder.decode(&mut contract)?;
    let mut trailing = EmptyStruct;
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => Ok(contract),
        Ok(()) => Err(anyhow!("plugin SDK contract contains trailing JSON values")),
        Err(err) => Err(anyhow!("decode trailing plugin SDK contract content: {err}")),
    }
}

/// Items of other groups the contract is built from (faithful copies).
pub mod pending {
    use crate::model::{
        PluginHostControlCapability, PluginNetfilterPipelineCapabilities, PluginPacketMetadataCapabilities, PluginTCPipelineCapabilities,
        PluginXDPPipelineCapabilities,
    };
    use crate::plugin_manifest::pending::*;

    use super::strings;

    /// RIIR-NEEDS(3c-3): the `TCPipeline` part of plugin_runtime.go
    /// `pluginRuntimeCapabilities` (faithful).
    pub fn plugin_tc_pipeline_capabilities() -> PluginTCPipelineCapabilities {
        PluginTCPipelineCapabilities {
            program_array_entries: PLUGIN_TC_PIPELINE_PROGRAM_ARRAY_ENTRIES,
            stage_hook_limit: PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT,
            direction_hook_limit: PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT,
            stage_hook_capacity: PLUGIN_TC_PIPELINE_STAGE_HOOK_CAPACITY,
            hook_limit_scope: PLUGIN_HOOK_LIMIT_SCOPE_INTERFACE.to_string(),
            directions: strings(&[PLUGIN_PIPELINE_DIRECTION_FORWARD, PLUGIN_PIPELINE_DIRECTION_REPLY]),
            phases: strings(&[PLUGIN_PIPELINE_PHASE_AROUND_CORE, PLUGIN_PIPELINE_PHASE_AFTER_APPLY]),
            hook_stages: strings(&[
                PLUGIN_PIPELINE_DIRECTION_FORWARD,
                PLUGIN_PIPELINE_DIRECTION_REPLY,
                PLUGIN_PIPELINE_STAGE_PRE_FORWARD,
                PLUGIN_PIPELINE_STAGE_POST_LOOKUP,
                PLUGIN_PIPELINE_STAGE_POST_APPLY,
                PLUGIN_PIPELINE_STAGE_PRE_REPLY,
                PLUGIN_PIPELINE_STAGE_POST_REPLY,
                PLUGIN_PIPELINE_STAGE_REPLY_APPLY,
            ]),
            attaches: strings(&["ingress", "egress", "both"]),
        }
    }

    /// RIIR-NEEDS(3c-3): the `PacketMetadata` part of
    /// `pluginRuntimeCapabilities` (faithful).
    pub fn plugin_packet_metadata_capabilities() -> PluginPacketMetadataCapabilities {
        PluginPacketMetadataCapabilities {
            abi: 1,
            binding_limit: PLUGIN_PACKET_METADATA_BINDING_LIMIT,
            namespace_limit: PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT,
            payload_max_bytes: PLUGIN_PACKET_METADATA_PAYLOAD_MAX_BYTES,
            supported_access: strings(&[PLUGIN_PACKET_METADATA_ACCESS_READ, PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE]),
            requires_tc: true,
            generation_isolated: true,
        }
    }

    /// RIIR-NEEDS(3c-3): the `XDPPipeline` part of
    /// `pluginRuntimeCapabilities` (faithful).
    pub fn plugin_xdp_pipeline_capabilities() -> PluginXDPPipelineCapabilities {
        PluginXDPPipelineCapabilities {
            program_array_entries: PLUGIN_XDP_PIPELINE_PROGRAM_ARRAY_ENTRIES,
            hook_limit: PLUGIN_XDP_PIPELINE_HOOK_LIMIT,
            hook_capacity: PLUGIN_XDP_PIPELINE_HOOK_CAPACITY,
            hook_limit_scope: PLUGIN_HOOK_LIMIT_SCOPE_INTERFACE.to_string(),
            hook_stages: strings(&[PLUGIN_PIPELINE_STAGE_PRE_FORWARD, PLUGIN_PIPELINE_DIRECTION_FORWARD]),
            attaches: strings(&["ingress"]),
            requires_interfaces: true,
        }
    }

    /// RIIR-NEEDS(3c-3): the `NetfilterPipeline` part of
    /// `pluginRuntimeCapabilities` (faithful).
    pub fn plugin_netfilter_pipeline_capabilities() -> PluginNetfilterPipelineCapabilities {
        PluginNetfilterPipelineCapabilities {
            hook_limit: PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT,
            group_limit: PLUGIN_NETFILTER_PIPELINE_GROUP_LIMIT,
            families: strings(&["inet", "ipv4", "ipv6"]),
            hooks: strings(&["prerouting", "input", "forward", "output", "postrouting"]),
            phases: strings(&["early", "raw", "mangle", "dstnat", "filter", "security", "srcnat", "late"]),
            namespace_scoped: true,
            interface_match_scope: false,
        }
    }

    /// RIIR-NEEDS(3c-4): plugin_native_worker.go `pluginNativeWorkerMethods`
    /// (faithful).
    pub const PLUGIN_NATIVE_WORKER_METHODS: &[&str] = &[
        "crypto.md5",
        "crypto.randomBytes",
        "net.l2.exchange",
        "net.l2.exchangeMany",
        "net.l2.recv",
        "net.l2.recvMany",
        "net.l2.send",
        "net.link.get",
        "net.link.getOffloads",
        "net.link.list",
        "net.udp.exchange",
        "net.udp.recv",
        "net.udp.send",
    ];

    const REGISTRATION: &[&str] = &["registration"];
    const RUNTIME: &[&str] = &["runtime"];
    const RUNTIME_AND_DATAPLANE_MIGRATION: &[&str] = &["runtime", "dataplane_migration"];
    const REGISTRATION_AND_RUNTIME: &[&str] = &["registration", "runtime"];
    const ALL_PHASES: &[&str] = &["registration", "runtime", "migration", "dataplane_migration", "upgrade"];
    const MAIN_AND_WORKER: &[&str] = &["main", "worker"];
    const MAIN_ONLY: &[&str] = &["main"];
    const NAMESPACE_CONDITIONAL: &[&str] = &["net.namespace"];

    #[derive(Default)]
    struct Options {
        permissions: &'static [&'static str],
        any_permissions: &'static [&'static str],
        conditional_permissions: &'static [&'static str],
        phases: &'static [&'static str],
        contexts: &'static [&'static str],
    }

    /// RIIR-NEEDS(3c-4): plugin_host_capabilities.go
    /// `pluginHostControlCapabilities` (faithful): every host method with
    /// its permissions, phases and contexts, sorted by method.
    pub fn plugin_host_control_capabilities() -> Vec<PluginHostControlCapability> {
        let mut capabilities = Vec::with_capacity(176);
        let mut add = |methods: &[&str], options: Options| {
            let phases = if options.phases.is_empty() { RUNTIME } else { options.phases };
            let contexts = if options.contexts.is_empty() { MAIN_AND_WORKER } else { options.contexts };
            for method in methods {
                capabilities.push(PluginHostControlCapability {
                    method: method.to_string(),
                    permissions: veer_gocompat::json::GoSlice::appended(strings(options.permissions).into_vec()),
                    any_permissions: veer_gocompat::json::GoSlice::appended(strings(options.any_permissions).into_vec()),
                    conditional_permissions: veer_gocompat::json::GoSlice::appended(strings(options.conditional_permissions).into_vec()),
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
        add(&["process.start", "process.status", "process.stop", "process.restart", "process.list", "process.logs"], Options { permissions: &["exec"], contexts: MAIN_ONLY, ..o() });
        add(&["process.binaryInstall", "process.binaryStatus", "process.binarySelect", "process.binaryRemove"], Options { permissions: &["exec"], contexts: MAIN_ONLY, ..o() });
        add(
            &["plugin.capabilities", "plugin.resource", "plugin.action", "plugin.service", "plugin.virtualInterface", "plugin.pipelineNode", "plugin.handoff", "pipeline.node", "pipeline.handoff"],
            Options { permissions: &["plugin.register"], phases: REGISTRATION, ..o() },
        );
        add(&["pipeline.attach", "hooks.attach"], Options { permissions: &["hook.attach"], phases: REGISTRATION, ..o() });
        add(&["ebpf.loadObject"], Options { permissions: &["ebpf.load"], phases: REGISTRATION, ..o() });
        add(&["ui.register"], Options { permissions: &["ui"], phases: REGISTRATION, ..o() });
        add(&["events.subscribe"], Options { permissions: &["event", "worker"], phases: REGISTRATION, ..o() });
        add(&["ebpf.ringSubscribe"], Options { permissions: &["ebpf.load", "ebpf.map_read", "worker"], phases: REGISTRATION, ..o() });

        add(&["kv.get", "kv.set", "kv.delete", "kv.list"], Options { permissions: &["kv"], ..o() });
        add(&["resources.get", "resources.set", "resources.delete", "resources.list", "resources.transaction"], Options { permissions: &["resource"], ..o() });
        add(
            &[
                "operations.begin", "operations.get", "operations.getByKey", "operations.list", "operations.claim", "operations.checkpoint", "operations.complete",
                "operations.retry", "operations.fail", "operations.cancel", "operations.remove", "operations.stats",
            ],
            Options { permissions: &["operation"], contexts: MAIN_ONLY, ..o() },
        );
        add(
            &["plugins.resources.get", "plugins.resources.list", "plugins.resources.set", "plugins.resources.delete", "plugins.resources.transaction"],
            Options { permissions: &["plugin.resource"], ..o() },
        );
        add(&["plugins.actions.call"], Options { permissions: &["plugin.action"], ..o() });
        add(&["plugins.services.list", "plugins.services.resolve"], Options { any_permissions: &["plugin.action", "plugin.resource"], ..o() });
        add(&["plugins.services.call"], Options { permissions: &["plugin.action"], ..o() });
        add(&["ebpf.mapPut", "ebpf.mapTransaction", "ebpf.mapDelete", "ebpf.mapClear"], Options { permissions: &["ebpf.map_write"], phases: RUNTIME_AND_DATAPLANE_MIGRATION, ..o() });
        add(
            &["ebpf.mapGet", "ebpf.mapGetPerCPU", "ebpf.mapScan", "ebpf.ringRead", "ebpf.ringStats"],
            Options { permissions: &["ebpf.map_read"], phases: RUNTIME_AND_DATAPLANE_MIGRATION, ..o() },
        );
        add(&["ebpf.monotonicMs"], Options { phases: RUNTIME_AND_DATAPLANE_MIGRATION, ..o() });

        add(&["net.l2.send", "net.l2.recv", "net.l2.recvMany", "net.l2.exchange", "net.l2.exchangeMany"], Options { permissions: &["net.l2"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() });
        add(&["net.udp.send", "net.udp.recv", "net.udp.exchange"], Options { permissions: &["net.udp"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() });
        add(
            &["net.socket.open", "net.socket.listen", "net.socket.accept", "net.socket.read", "net.socket.write", "net.socket.close", "net.socket.status", "net.socket.list"],
            Options { any_permissions: &["net.tcp", "net.udp"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() },
        );
        add(
            &["net.socket.watch", "net.socket.unwatch", "net.socket.watchList"],
            Options { permissions: &["worker"], any_permissions: &["net.tcp", "net.udp"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() },
        );
        add(&["net.http.request"], Options { permissions: &["net.http"], conditional_permissions: &["net.dns", "net.namespace"], ..o() });
        add(&["net.dns.lookup"], Options { permissions: &["net.dns"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() });
        add(&["net.prefix.subnet"], Options { phases: &["registration", "runtime", "migration"], ..o() });
        add(&["net.lease.list", "net.lease.restore"], Options { permissions: &["net.admin"], ..o() });
        add(
            &["net.namespace.get", "net.namespace.list", "net.namespace.ensure", "net.namespace.delete", "net.namespace.release", "net.namespace.owned"],
            Options { permissions: &["net.namespace"], ..o() },
        );
        add(
            &["net.tuntap.ensure", "net.tuntap.close", "net.tuntap.read", "net.tuntap.write", "net.tuntap.list", "net.tuntap.owned"],
            Options { permissions: &["net.tuntap"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() },
        );
        add(
            &[
                "net.link.get", "net.link.list", "net.link.ensureBridge", "net.link.ensureVeth", "net.link.ensureDummy", "net.link.ensureHelperWAN",
                "net.link.ensureMacvlan", "net.link.ensureVLAN", "net.link.ensureVRF", "net.link.delete", "net.link.release", "net.link.owned",
                "net.link.setMaster", "net.link.clearMaster", "net.link.setUp", "net.link.setMTU", "net.link.setARP", "net.link.setPromiscuous",
                "net.link.getOffloads", "net.link.setOffloads", "net.link.setGSO", "net.addr.replace", "net.addr.delete", "net.route.replace",
                "net.route.delete", "net.route.transaction", "net.rule.replace", "net.rule.delete", "net.rule.transaction", "net.neigh.list",
                "net.neigh.replace", "net.neigh.delete", "net.neigh.transaction", "net.bridge.fdb.list",
            ],
            Options { permissions: &["net.admin"], conditional_permissions: NAMESPACE_CONDITIONAL, ..o() },
        );

        add(&["timer.setTimeout", "timer.setInterval", "timer.clear", "timer.list"], Options { permissions: &["timer"], ..o() });
        add(&["worker.call", "worker.dispatch"], Options { permissions: &["worker"], contexts: MAIN_ONLY, ..o() });
        add(&["worker.list", "worker.stats"], Options { permissions: &["worker"], ..o() });
        add(&["events.publish", "events.deadLetters", "events.retry", "events.discard"], Options { permissions: &["event"], ..o() });
        add(&["events.stats"], Options { permissions: &["event"], phases: REGISTRATION_AND_RUNTIME, ..o() });
        add(&["metrics.counter", "metrics.gauge", "metrics.delete", "metrics.clear", "metrics.list"], Options { permissions: &["metrics"], ..o() });
        add(&["crypto.md5", "crypto.randomBytes"], Options { permissions: &["crypto"], ..o() });
        add(&["crypto.sha256File"], Options { permissions: &["crypto"], phases: REGISTRATION_AND_RUNTIME, ..o() });
        add(&["secret.get", "secret.set", "secret.delete"], Options { permissions: &["secret"], ..o() });
        add(
            &["blob.begin", "blob.write", "blob.commit", "blob.abort", "blob.put", "blob.read", "blob.stat", "blob.list", "blob.delete", "blob.verify"],
            Options { permissions: &["blob"], ..o() },
        );
        add(&["log.info", "log.error", "log.warn", "log.debug"], Options { phases: ALL_PHASES, ..o() });
        capabilities.sort_by(|a, b| a.method.cmp(&b.method));
        capabilities
    }

    /// RIIR-NEEDS(3c-4): plugin_host_protocol.go `pluginHostControlMethods`
    /// (faithful: the sorted capability methods, which Go checks equal the
    /// installed bindings).
    pub fn plugin_host_control_methods() -> Vec<String> {
        plugin_host_control_capabilities().into_iter().map(|capability| capability.method).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The repository files, built into the test so it runs anywhere.
    const API_CONTRACT: &[u8] = include_bytes!("../../../sdk/plugin/api-contract.json");
    const CONTROL_ABI_1: &[u8] = include_bytes!("../../../sdk/plugin/fixtures/control-api-abi-1.json");
    const TC_PIPELINE_ABI_2: &[u8] = include_bytes!("../../../sdk/plugin/fixtures/tc-pipeline-abi-2.json");
    const PACKET_METADATA_ABI_1: &[u8] = include_bytes!("../../../sdk/plugin/fixtures/packet-metadata-abi-1.json");

    /// The checked-in contract is the indented form of the runtime one,
    /// byte for byte (Go TestPluginSDKContractMatchesGojaHost and
    /// TestPluginSDKContractAPIRequiresAuthAndMatchesRuntime's payload).
    #[test]
    fn checked_in_contract_matches_runtime() {
        let file = API_CONTRACT.to_vec();
        let (encoded, digest) = encode_plugin_sdk_api_contract(&current_plugin_sdk_api_contract(), true).unwrap();
        assert_eq!(String::from_utf8_lossy(&encoded), String::from_utf8_lossy(&file));
        let decoded = decode_plugin_sdk_api_contract(&file).unwrap();
        let (compact, again) = encode_plugin_sdk_api_contract(&decoded, false).unwrap();
        assert_eq!(digest, again);
        assert_eq!(*compact.last().unwrap(), b'\n');
        assert_eq!(decoded.version, PLUGIN_SDK_CONTRACT_VERSION);
        assert_eq!(decoded.control.capabilities.len(), 176);
        let methods: Vec<&str> = decoded.control.capabilities.iter().map(|c| c.method.as_str()).collect();
        assert_eq!(methods, decoded.control_methods.iter().map(String::as_str).collect::<Vec<_>>());
    }

    #[test]
    fn decode_rejects_trailing_values_and_unknown_fields() {
        let (encoded, _) = encode_plugin_sdk_api_contract(&current_plugin_sdk_api_contract(), false).unwrap();
        let mut trailing = encoded.clone();
        trailing.extend_from_slice(b"{}");
        assert_eq!(format!("{:#}", decode_plugin_sdk_api_contract(&trailing).unwrap_err()), "plugin SDK contract contains trailing JSON values");
        assert_eq!(format!("{:#}", decode_plugin_sdk_api_contract(b"").unwrap_err()), "plugin SDK contract size is invalid");
        assert_eq!(format!("{:#}", decode_plugin_sdk_api_contract(br#"{"bogus":1}"#).unwrap_err()), "json: unknown field \"bogus\"");
    }

    /// Go TestPluginSDKHistoricalABIFixtures: control ABI 1's method list
    /// digest and the TC ABI 2 / packet metadata ABI 1 numbers.
    #[test]
    fn historical_abi_fixtures() {
        let control: json::GoValue = json::from_slice(CONTROL_ABI_1).unwrap();
        let additions: Vec<String> = control
            .get("allowed_additions")
            .and_then(|v| v.as_array())
            .map(|items| items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let baseline: Vec<String> = pending::plugin_host_control_methods().into_iter().filter(|m| !additions.contains(m)).collect();
        let bytes = format!("{}\n", baseline.join("\n"));
        let digest: String = Sha256::digest(bytes.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(Some(baseline.len() as f64), control.get("method_count").and_then(|v| v.as_f64()));
        assert_eq!(Some(digest.as_str()), control.get("sorted_method_list_sha256").and_then(|v| v.as_str()));

        let tc: json::GoValue = json::from_slice(TC_PIPELINE_ABI_2).unwrap();
        let contract = current_plugin_sdk_api_contract();
        assert_eq!(tc.get("program_array_entries").and_then(|v| v.as_f64()), Some(contract.tc_pipeline.program_array_entries as f64));
        assert_eq!(tc.get("stage_hook_limit").and_then(|v| v.as_f64()), Some(contract.tc_pipeline.stage_hook_limit as f64));
        let metadata: json::GoValue = json::from_slice(PACKET_METADATA_ABI_1).unwrap();
        assert_eq!(metadata.get("binding_limit").and_then(|v| v.as_f64()), Some(contract.packet_metadata.binding_limit as f64));
        assert_eq!(metadata.get("payload_max_bytes").and_then(|v| v.as_f64()), Some(contract.packet_metadata.payload_max_bytes as f64));
    }
}
