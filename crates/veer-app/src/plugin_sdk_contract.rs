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
/// 20: worker_methods. 21: dataplane policy (egress targets, flow
/// eviction, accounting groups) and the WebUI navigate allowlist and
/// dashboard widgets. 22: read-only mode (`ctx.request` of actions, the
/// action `read_only` field, `VeerPluginHost.readOnly` and
/// `onReadOnlyChange`). 23: zip archives for process binaries
/// (`control.process_binaries.zip.v1`) and the `{config.json}` process
/// argument (`control.process.config_json.v1`). 24: `net.qdisc.list`,
/// `net.qdisc.replace`, `net.qdisc.delete` and the `net_access`
/// operations `qdisc.read` and `qdisc.write`. 25: the hook field
/// `flow_cache` (`"new_flows"`: a TC pre_forward hook that needs only the
/// packets the flow cache does not serve keeps the cache on). 26:
/// `devices.list` and the `devices.read` permission. 27: worker timers
/// (`timer.local.*`, `onLocalTimer`) and `ebpf.mapOpen`, with
/// `ebpf.mapGet`/`ebpf.mapGetPerCPU` served by the worker in onLocalTimer
/// (`control.worker_timers.v1`). 28: `net.icmp.ping`, the `net.icmp`
/// permission and the `net_access` operation `icmp`
/// (`control.net_icmp.v1`). 29: `net.http.request` bodies up to 8 MiB
/// and `response_body` (`control.http_large_response.v1`). 30: persistent
/// work directories of managed processes (`work_dir`, `{work_dir}`) and
/// `process.clearWorkDir` (`control.process.work_dir.v1`). 31:
/// `process.logs(id, {since})` cursors (`control.process.logs_cursor.v1`).
/// 32: `plugin.host().read_only` and the `readonly.changed` event
/// (`control.read_only_events.v1`). 33: the `ipv6` field of
/// `egress_target_plans` records (`{"mode": "route"}`) and the `ipv6`
/// status of `dataplane.egressTargets.list()`
/// (`dataplane.egress_targets.ipv6_route.v1`). 34: mode "nptv6" of that
/// field, stateless prefix translation (RFC 6296) on the exit
/// (`dataplane.egress_targets.ipv6_nptv6.v1`). 35: plugin file areas
/// (`control.files`, `files.*`, raw streaming `/api/plugins/{id}/files`;
/// `process.binaryInstall` and `process.start` take files of them;
/// `control.files.v1`) and `process.binaryInstall` downloads through an
/// `interface` (`control.process_binaries.interface.v1`). 36: the
/// `resolvers` list of `net.http.request` and `net.dns.lookup` (DNS
/// servers asked in order, the next one on SERVFAIL, timeout or a network
/// error), their `resolver_failures` result field, and DNS errors that
/// name every failed server with its RCODE and extended DNS errors
/// (`control.dns_resolvers.v1`). 37: `process.exec` with `work_dir` runs
/// in a new private directory, removed when the command ends, holding the
/// request's `files` of the plugin's file areas; `{work_dir}` in args
/// names it (`control.exec.work_dir.v1`). 38: the cake option `veer_nat`
/// of `net.qdisc.replace` and `net.qdisc.list`
/// (`control.net_qdisc.veer_nat.v1`). 39: `ebpf.mapShare` and the
/// `plugin` option of `ebpf.mapOpen`: a plugin's worker reads and writes a
/// map another plugin shares with it (`ebpf.map_share.v1`); replies of
/// `ebpf.mapOpen` name the map's kernel `id`. 40: the `idle_maps` field of
/// `hook_bindings` records: the maps of the hook's object nothing uses yet,
/// which then take no memory (`dataplane.idle_maps.v1`). 41: `proxy`,
/// `proxy_username` and `proxy_password` of `net.http.request`: an HTTP or
/// SOCKS5 proxy (`control.http_proxy.v1`). 42: `reuse_connection` of
/// `net.http.request`: the connection is kept for a moment for the plugin's
/// next request to the same place (`control.http_keep_alive.v1`); the same
/// proxy fields in `process.binaryInstall`
/// (`control.process_binaries.proxy.v1`). 43: `output_interface` of
/// `hook_bindings` records: where the hook sends the frames it takes
/// (`dataplane.hook_output.v1`). 44: the kind `fq` of `net.qdisc`, which
/// holds the packets of a paced device limit, and `leaf` in
/// `net.qdisc.list` (`control.net_qdisc.fq.v1`). 45: `tcp_listener_port` of
/// `egress_target_plans` records, a listener on this host that takes the
/// target's TCP (`dataplane.egress_targets.tcp_listener.v1`). 46:
/// `dataplane.latency.read`, how long TCP handshakes take on each exit
/// (`dataplane.tcp_latency.v1`). 47: a list for `in_ifindex` of
/// `dataplane.flows.evict`, so that one walk over the flows covers many
/// interfaces (`dataplane.flow_evict.interfaces.v1`).
pub const PLUGIN_SDK_CONTRACT_VERSION: i64 = 47;

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// Go `currentPluginSDKAPIContract`.
pub fn current_plugin_sdk_api_contract() -> PluginSDKAPIContract {
    PluginSDKAPIContract {
        version: PLUGIN_SDK_CONTRACT_VERSION,
        web_ui: PluginSDKWebUIContract {
            version: 1,
            host_methods: strings(&["notify", "notifyError", "headerActions", "navigate", "onReadOnlyChange"]),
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
                PLUGIN_EVENT_TOPIC_READ_ONLY_CHANGED,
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
    pub use crate::plugin_runtime::{
        plugin_netfilter_pipeline_capabilities, plugin_packet_metadata_capabilities, plugin_tc_pipeline_capabilities, plugin_xdp_pipeline_capabilities,
    };

    pub use crate::plugin_native_worker::PLUGIN_NATIVE_WORKER_METHODS;

    /// The host capability table (plugin_host_capabilities.go, 3c-2).
    pub use crate::plugin_host_capabilities::plugin_host_control_capabilities;

    /// Go `pluginHostControlMethods` (plugin_host_protocol.go, 3c-2): the
    /// sorted methods the bindings install, equal to the capability table.
    pub fn plugin_host_control_methods() -> Vec<String> {
        crate::plugin_host_protocol::plugin_host_control_methods().to_vec()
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
        assert_eq!(decoded.control.capabilities.len(), 197);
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
