//! The Rust half of the live differential test of the plugin dataplane
//! (tests/gocompat/kernel_plugin_live_test.go.txt is the Go half; run both
//! with tests/fixtures/kernel_plugin_live/run.sh on the test box). Each
//! phase writes the same JSON report as Go's: snapshots as the API encodes
//! them, the dispatcher's and the TC pipeline's maps, what the kernel runs
//! on each test interface, the pins, and the traffic verdicts and counters.

use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use nix::sys::socket::{LinkAddr, MsgFlags, SockaddrLike};
use rustix::event::{PollFd, PollFlags, Timespec};
use serde_json::{json, Value};
use veer_ebpf::link as bpflink;
use veer_ebpf::netlink::{self as tcnl, HANDLE_MIN_EGRESS, HANDLE_MIN_INGRESS};
use veer_ebpf::{AttachType, Map, Program};

use super::*;
use crate::kernel_plugin_netfilter_linux::{new_kernel_netfilter_plugin_pipeline_runtime, KernelNetfilterPluginPipelineRuntime};
use crate::kernel_plugin_pipeline_linux::{KERNEL_TC_PLUGIN_CONFIG_ENTRIES, KernelTCPluginInterfaceKeyV4, KernelTCPluginInterfaceValueV4};
use crate::kernel_runtime_hotrestart_linux::{kernel_hot_restart_metadata_path, kernel_runtime_metadata_path, parse_kernel_hot_restart_metadata};
use crate::kernel_runtime_linux::{lookup_kernel_collection_pieces, new_tc_kernel_rule_runtime, LinuxKernelRuleRuntime};
use crate::model::{PluginHook, PluginManifest, PluginObject, PluginObjectProgram};
use crate::plugin_runtime::{builtin_veer_plugin, PLUGIN_ENGINE_NETFILTER, PLUGIN_OBJECT_MAP_PRESERVE, PLUGIN_OBJECT_STATUS_VERIFIED, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_STABLE};

const ETH_P_ALL: u16 = 0x0003;
const TEST_INTERFACES: [&str; 4] = ["rva", "rvb", "rvc", "rvd"];

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn live_config() -> Arc<Config> {
    Arc::new(Config { plugins_enabled_setting: Some(Box::new(true)), plugins_dataplane_setting: Some(Box::new(true)), ..Default::default() })
}

fn copy_object(root: &std::path::Path, source: &str, name: &str) -> (String, String) {
    let data = std::fs::read(source).unwrap_or_else(|err| panic!("read {source}: {err}"));
    std::fs::write(root.join(name), &data).unwrap();
    (name.to_string(), crate::plugin_object::sha256_hex(&data))
}

fn plugin(id: &str, name: &str, stability: &str, root: &std::path::Path, objects: Vec<PluginObject>, hooks: Vec<PluginHook>) -> LoadedPlugin {
    let mut plugin = LoadedPlugin {
        objects: objects.into(),
        hooks: hooks.into(),
        status: crate::plugin_runtime::PLUGIN_STATUS_ACTIVE.into(),
        root_dir: root.to_string_lossy().into_owned(),
        ..Default::default()
    };
    plugin.set_manifest(PluginManifest {
        id: id.into(),
        name: name.into(),
        version: "1.0.0".into(),
        kind: "pipeline".into(),
        stability: stability.into(),
        ..Default::default()
    });
    plugin
}

fn program(id: &str, section: &str, kind: &str) -> PluginObjectProgram {
    PluginObjectProgram { id: id.into(), section: section.into(), r#type: kind.into(), ..Default::default() }
}

fn object(id: &str, path_sum: (String, String), programs: Vec<PluginObjectProgram>, state_map: &str) -> PluginObject {
    PluginObject {
        id: id.into(),
        path: path_sum.0,
        resolved_sha256: path_sum.1,
        status: PLUGIN_OBJECT_STATUS_VERIFIED.into(),
        programs: programs.into(),
        state_maps: vec![PluginObjectStateMap { name: state_map.into(), policy: PLUGIN_OBJECT_MAP_PRESERVE.into(), schema_version: 1, ..Default::default() }].into(),
        ..Default::default()
    }
}

fn subdir(root: &std::path::Path, name: &str) -> std::path::PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Go `riirLiveXDPPlugins`.
fn xdp_plugins(root: &std::path::Path, firewall_interfaces: &[&str]) -> Vec<LoadedPlugin> {
    let fw_dir = subdir(root, "firewall");
    let fb_dir = subdir(root, "fallback");
    let fw = copy_object(&fw_dir, &env("RIIR_LIVE_FIREWALL"), "firewall.o");
    let fb = copy_object(&fb_dir, &env("RIIR_LIVE_FB_OBJECT"), "xdp_fallback.o");
    let firewall = plugin(
        "firewall",
        "Firewall",
        PLUGIN_STABILITY_STABLE,
        &fw_dir,
        vec![object(
            "firewall",
            fw,
            vec![
                program("filter", "xdp/veer/firewall", KERNEL_ENGINE_XDP),
                program("filter_tc", "tc/veer/firewall", crate::kernel_runtime::KERNEL_ENGINE_TC),
                program("track", "tc/veer/firewall_egress", crate::kernel_runtime::KERNEL_ENGINE_TC),
            ],
            "fw_stats",
        )],
        vec![PluginHook {
            id: "wan-filter".into(),
            engine: KERNEL_ENGINE_XDP.into(),
            attach: "ingress".into(),
            stage: "pre_forward".into(),
            priority: 10,
            program: "firewall:filter".into(),
            tc_fallback: "firewall:filter_tc".into(),
            tc_egress: "firewall:track".into(),
            mode: "drop".into(),
            interfaces: firewall_interfaces.iter().map(|name| name.to_string()).collect(),
            ..Default::default()
        }],
    );
    let fallback = plugin(
        "xdp_fb",
        "XDP Fallback",
        PLUGIN_STABILITY_LAB,
        &fb_dir,
        vec![object(
            "fb",
            fb,
            vec![program("xdp_fw", "xdp/fw", KERNEL_ENGINE_XDP), program("xdp_plain", "xdp/plain", KERNEL_ENGINE_XDP), program("tc_fw", "tc/fw", crate::kernel_runtime::KERNEL_ENGINE_TC)],
            "counters",
        )],
        vec![PluginHook {
            id: "fw".into(),
            engine: KERNEL_ENGINE_XDP.into(),
            attach: "ingress".into(),
            stage: "pre_forward".into(),
            priority: 10,
            program: "fb:xdp_fw".into(),
            tc_fallback: "fb:tc_fw".into(),
            mode: "drop".into(),
            interfaces: vec!["rvd".to_string()].into(),
            ..Default::default()
        }],
    );
    vec![firewall, fallback]
}

/// Go `riirLiveTCPlugin`.
fn tc_plugin(root: &std::path::Path) -> LoadedPlugin {
    let dir = subdir(root, "tcchain");
    let chain = copy_object(&dir, &env("RIIR_LIVE_TC_OBJECT"), "tc_chain.o");
    plugin(
        "tc_chain",
        "TC Chain",
        PLUGIN_STABILITY_LAB,
        &dir,
        vec![object("chain", chain, vec![program("tc_first", "tc/first", crate::kernel_runtime::KERNEL_ENGINE_TC)], "tc_counters")],
        vec![PluginHook {
            id: "first".into(),
            engine: crate::kernel_runtime::KERNEL_ENGINE_TC.into(),
            attach: "ingress".into(),
            stage: "pre_forward".into(),
            priority: 20,
            program: "chain:tc_first".into(),
            mode: "observe".into(),
            interfaces: vec!["rvc".to_string()].into(),
            ..Default::default()
        }],
    )
}

/// Go `riirLiveTCPluginV2`: the upgrade that counts by two and keeps the
/// preserved counter map.
fn tc_plugin_v2(root: &std::path::Path) -> LoadedPlugin {
    let mut plugin = tc_plugin(root);
    let (path, sum) = copy_object(std::path::Path::new(&plugin.root_dir), &env("RIIR_LIVE_TC_OBJECT_V2"), "tc_chain_v2.o");
    let mut manifest = plugin.manifest();
    manifest.version = "1.1.0".into();
    plugin.set_manifest(manifest);
    plugin.objects[0].path = path;
    plugin.objects[0].resolved_sha256 = sum;
    plugin
}

/// Go `riirLiveTCFrames`: the chain's counter, one frame through rvc, the
/// counter.
fn tc_frames(tc: &LinuxKernelRuleRuntime) -> Value {
    let read = || {
        let st = tc.state.lock();
        counter(ref_map(&st.plugin_pipeline_loaded, "tc_chain", "tc_counters"), 0)
    };
    let before = read();
    let passed = frame("rvcp", "rvc", 1);
    std::thread::sleep(Duration::from_millis(50));
    json!([before, passed, read()])
}

/// Go `riirLiveDirectPlugin`: the TC chain object behind an observe hook
/// the plugin dataplane runtime attaches directly (on rvcp, both ways).
fn direct_plugin(root: &std::path::Path) -> LoadedPlugin {
    let dir = subdir(root, "tcdirect");
    let chain = copy_object(&dir, &env("RIIR_LIVE_TC_OBJECT"), "tc_chain.o");
    let mut object = object("chain", chain, vec![program("tc_first", "tc/first", crate::kernel_runtime::KERNEL_ENGINE_TC)], "");
    object.state_maps = Default::default();
    plugin(
        "tc_direct",
        "TC Direct",
        PLUGIN_STABILITY_LAB,
        &dir,
        vec![object],
        vec![PluginHook {
            id: "observe".into(),
            engine: crate::kernel_runtime::KERNEL_ENGINE_TC.into(),
            attach: "both".into(),
            stage: "pre_forward".into(),
            priority: 5,
            program: "chain:tc_first".into(),
            mode: "observe".into(),
            interfaces: vec!["rvcp".to_string()].into(),
            ..Default::default()
        }],
    )
}

/// Go `riirLiveFilters`: the cls_bpf filters of an interface, both ways.
fn filters(name: &str) -> Value {
    let index = veer_sys::netlink::link_by_name(name).expect("link").attrs().index;
    let mut out = Vec::new();
    for parent in [HANDLE_MIN_INGRESS, HANDLE_MIN_EGRESS] {
        for filter in tcnl::filter_list(index, parent).unwrap_or_default() {
            let name = filter.bpf.as_ref().map(|bpf| bpf.name.clone()).unwrap_or_default();
            out.push(format!("{parent:x}/{}/{:x}/{name}", filter.priority, filter.handle));
        }
    }
    out.sort();
    json!(out)
}

/// Go `riirLiveNetfilterPlugin`.
fn netfilter_plugin(root: &std::path::Path) -> LoadedPlugin {
    let dir = subdir(root, "nfchain");
    let chain = copy_object(&dir, &env("RIIR_LIVE_NF_OBJECT"), "netfilter_chain.o");
    let hook = |id: &str, family: &str, nf_hook: &str, phase: &str, namespace: &str, program: &str, priority: i64| PluginHook {
        id: id.into(),
        engine: PLUGIN_ENGINE_NETFILTER.into(),
        attach: "none".into(),
        family: family.into(),
        netfilter_hook: nf_hook.into(),
        phase: phase.into(),
        namespace: namespace.into(),
        program: program.into(),
        mode: "observe".into(),
        priority,
        ..Default::default()
    };
    plugin(
        "nf_chain",
        "Netfilter Chain",
        PLUGIN_STABILITY_LAB,
        &dir,
        vec![object(
            "chain",
            chain,
            vec![program("nf_observe", "netfilter/observe", PLUGIN_ENGINE_NETFILTER), program("nf_count", "netfilter/count", PLUGIN_ENGINE_NETFILTER)],
            "visit_count",
        )],
        vec![
            hook("host-out", "inet", "output", "filter", "host", "chain:nf_count", 0),
            hook("ns-in", "ipv4", "input", "mangle", "rvns", "chain:nf_observe", 5),
        ],
    )
}

fn catalog(plugins: Vec<LoadedPlugin>) -> PluginCatalog {
    let mut all = vec![builtin_veer_plugin()];
    all.extend(plugins);
    PluginCatalog { plugins: all.into(), ..Default::default() }
}

fn snapshot_json(snapshot: &PluginRuntimeSnapshot) -> Value {
    Value::String(veer_gocompat::json::marshal_string(&snapshot.plugins).unwrap())
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn array_hex(m: &Map, keys: u32) -> Vec<String> {
    (0..keys)
        .map(|key| match m.lookup_bytes(&key.to_ne_bytes()) {
            Ok(Some(value)) => hex(&value),
            Ok(None) => "error: key does not exist".to_string(),
            Err(err) => format!("error: {err}"),
        })
        .collect()
}

fn prog_array_slots(m: &Map) -> Vec<u32> {
    (0..m.max_entries()).filter(|slot| matches!(m.lookup_bytes(&slot.to_ne_bytes()), Ok(Some(value)) if value.iter().any(|b| *b != 0))).collect()
}

fn link_name(ifindex: i64) -> String {
    veer_sys::netlink::link_by_index(ifindex as i32).map(|link| link.attrs().name.clone()).unwrap_or_else(|_| ifindex.to_string())
}

fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, root, out);
        } else {
            out.push(path.strip_prefix(root).unwrap_or(&path).to_string_lossy().into_owned());
        }
    }
}

/// Go `riirLivePins`.
fn pins() -> Vec<String> {
    let root = std::path::PathBuf::from(env("VEER_BPF_STATE_DIR"));
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out.sort();
    out
}

fn program_name(id: u32) -> Option<String> {
    Program::from_id(id).ok().and_then(|prog| prog.info().ok()).map(|info| info.name)
}

/// Go `riirLiveAttach`.
fn attach() -> Value {
    let mut out = serde_json::Map::new();
    for name in TEST_INTERFACES {
        let Ok(link) = veer_sys::netlink::link_by_name(name) else {
            out.insert(name.into(), json!("missing"));
            continue;
        };
        let mut entry = serde_json::Map::new();
        if let Some(xdp) = link.attrs().xdp.as_ref().filter(|xdp| xdp.attached) {
            entry.insert("xdp_mode".into(), json!(xdp.attach_mode));
            if let Some(name) = program_name(xdp.prog_id) {
                entry.insert("xdp_prog".into(), json!(name));
            }
        }
        let index = link.attrs().index;
        let mut filters = Vec::new();
        for parent in [HANDLE_MIN_INGRESS, HANDLE_MIN_EGRESS] {
            for filter in tcnl::filter_list(index, parent).unwrap_or_default() {
                let name = filter.bpf.as_ref().map(|bpf| bpf.name.clone()).unwrap_or_default();
                filters.push(format!("{parent:x}/{}/{:x}/{name}", filter.priority, filter.handle));
            }
        }
        filters.sort();
        entry.insert("filters".into(), json!(filters));
        for (attach, label) in [(AttachType::TCX_INGRESS, "tcx_ingress"), (AttachType::TCX_EGRESS, "tcx_egress")] {
            if let Ok(result) = bpflink::query_programs(index, attach) {
                let names: Vec<String> = result.programs.iter().filter_map(|prog| program_name(prog.id)).collect();
                entry.insert(label.into(), json!(names));
            }
        }
        out.insert(name.into(), Value::Object(entry));
    }
    Value::Object(out)
}

/// Go `riirLiveXDPMaps`.
fn xdp_maps(rt: &KernelXDPPluginPipelineRuntime) -> Value {
    let st = rt.state.lock();
    let mut out = serde_json::Map::new();
    let Some(dispatcher) = st.dispatcher.clone() else { return Value::Object(out) };
    let pieces = match kernel_xdp_plugin_collection_pieces(Some(&dispatcher)) {
        Ok(pieces) => pieces,
        Err(err) => {
            out.insert("error".into(), json!(format!("{err:#}")));
            return Value::Object(out);
        }
    };
    out.insert("config".into(), json!(array_hex(pieces.config, KERNEL_XDP_PLUGIN_CONFIG_ENTRIES)));
    let mut interfaces = Vec::new();
    let mut iterator = pieces.interfaces.iterate();
    while let Some((key, value)) = iterator.next::<KernelXDPPluginInterfaceKey, KernelXDPPluginInterfaceValue>() {
        interfaces.push(format!("{}/bank{}={:x}", link_name(key.if_index as i64), key.bank, value.mask));
    }
    interfaces.sort();
    out.insert("interfaces".into(), json!(interfaces));
    out.insert("hooks".into(), json!(prog_array_slots(pieces.hooks)));
    out.insert("chain".into(), json!(prog_array_slots(pieces.prog_chain)));
    let mut positions: Vec<String> = st
        .tc_fallbacks
        .iter()
        .map(|p| {
            format!("{}/{:x}/{}/{:x}/{}/{}/{}/{}", link_name(p.key.link_index), p.key.parent, p.key.priority, p.key.handle, p.key.tcx, p.name, p.plugin_id, p.hook_id)
        })
        .collect();
    positions.sort();
    out.insert("tc_positions".into(), json!(positions));
    let mut attachments: Vec<String> = st.attachments.iter().map(|att| format!("{}/{}", link_name(att.ifindex), att.flags)).collect();
    attachments.sort();
    out.insert("attachments".into(), json!(attachments));
    out.insert("active_bank".into(), json!(st.active_bank));
    Value::Object(out)
}

/// Go `riirLiveTCMaps`.
fn tc_maps(rt: &LinuxKernelRuleRuntime) -> Value {
    let st = rt.state.lock();
    let mut out = serde_json::Map::new();
    let Some(coll) = st.coll.clone() else { return Value::Object(out) };
    let pieces = match lookup_kernel_collection_pieces(Some(&coll)) {
        Ok(pieces) => pieces,
        Err(err) => {
            out.insert("error".into(), json!(format!("{err:#}")));
            return Value::Object(out);
        }
    };
    if let Some(config) = pieces.plugin_config_v4 {
        out.insert("config".into(), json!(array_hex(config, KERNEL_TC_PLUGIN_CONFIG_ENTRIES)));
    }
    if let Some(interfaces) = pieces.plugin_interfaces_v4 {
        let mut entries = Vec::new();
        let mut iterator = interfaces.iterate();
        while let Some((key, v)) = iterator.next::<KernelTCPluginInterfaceKeyV4, KernelTCPluginInterfaceValueV4>() {
            entries.push(format!(
                "{}/bank{}/attach{}={},{},{},{},{},{}",
                link_name(key.if_index as i64),
                key.bank,
                key.attach,
                v.pre_forward_mask,
                v.post_lookup_mask,
                v.pre_reply_mask,
                v.post_reply_mask,
                v.post_apply_mask,
                v.reply_apply_mask
            ));
        }
        entries.sort();
        out.insert("interfaces".into(), json!(entries));
    }
    if let Some(hooks) = pieces.plugin_hooks_v4 {
        out.insert("hooks".into(), json!(prog_array_slots(hooks)));
    }
    if let Some(chain) = pieces.prog_chain_v4 {
        out.insert("chain".into(), json!(prog_array_slots(chain)));
    }
    out.insert("attachment_mode".into(), json!(st.attachment_mode.as_str()));
    out.insert("attachments".into(), json!(st.attachments.len()));
    Value::Object(out)
}

/// Go `riirLiveNetfilterLinks`.
fn netfilter_links(rt: &KernelNetfilterPluginPipelineRuntime) -> Value {
    let st = rt.state.lock();
    let mut out: Vec<String> = st
        .attachments
        .iter()
        .map(|attached| match attached.link.as_ref().map(|link| link.info()) {
            Some(Ok(info)) => {
                let nf = info.netfilter().unwrap_or(bpflink::NetfilterInfo { protocol_family: 0, hook: 0, priority: 0, flags: 0 });
                format!(
                    "{}/{}/{}/{}/{}/{}/staging={}",
                    attached.plan.group.namespace, attached.plan.plugin_id, attached.plan.hook_id, nf.protocol_family, nf.hook, nf.priority, attached.staging
                )
            }
            Some(Err(err)) => format!("error: {err}"),
            None => "error: closed".to_string(),
        })
        .collect();
    out.sort();
    json!(out)
}

/// Go `riirLiveMetadata`.
fn metadata() -> Value {
    let mut out = serde_json::Map::new();
    for (label, path) in [
        ("runtime", kernel_runtime_metadata_path(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE)),
        ("hot_restart", kernel_hot_restart_metadata_path(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE)),
    ] {
        let Ok(data) = std::fs::read(&path) else { continue };
        let Ok(mut meta) = parse_kernel_hot_restart_metadata(&data) else { continue };
        meta.owner_pid = 0;
        meta.owner_start_ticks = 0;
        for item in meta.xdp_attachments.iter_mut() {
            item.program_id = 0;
        }
        out.insert(label.into(), json!(veer_gocompat::json::marshal_string(&meta).unwrap()));
    }
    Value::Object(out)
}

/// Go `riirLivePause`.
fn pause(step: &str) {
    let Ok(dir) = std::env::var("RIIR_LIVE_PAUSE") else { return };
    let dir = std::path::PathBuf::from(dir);
    std::fs::write(dir.join(format!("ready-{step}")), b"").unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !dir.join(format!("go-{step}")).exists() {
        assert!(Instant::now() < deadline, "no go-{step} from the script");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn link_layer_address(index: i32) -> LinkAddr {
    nix::ifaddrs::getifaddrs()
        .expect("getifaddrs")
        .filter_map(|entry| entry.address.and_then(|address| address.as_link_addr().copied()))
        .find(|address| address.ifindex() == index as usize)
        .expect("link-layer address")
}

fn packet_socket(index: i32) -> OwnedFd {
    let protocol = std::num::NonZeroU32::new(ETH_P_ALL.to_be() as u32).map(rustix::net::Protocol::from_raw);
    let fd = rustix::net::socket_with(rustix::net::AddressFamily::PACKET, rustix::net::SocketType::RAW, rustix::net::SocketFlags::CLOEXEC, protocol)
        .expect("packet socket");
    nix::sys::socket::bind(fd.as_raw_fd(), &link_layer_address(index) as &dyn SockaddrLike).expect("bind packet socket");
    fd
}

/// Go `kernelXDPPluginTestFrame` + `sendAndReceiveKernelXDPPluginTestFrame`:
/// a 64-byte frame from `send_if` to `recv_if` with `marker` at byte 14;
/// true when it arrives (packet taps run before TC ingress, so a frame
/// that TC drops still arrives; one XDP drops does not).
pub(crate) fn frame(send_if: &str, recv_if: &str, marker: u8) -> bool {
    let send = veer_sys::netlink::link_by_name(send_if).expect("send link");
    let recv = veer_sys::netlink::link_by_name(recv_if).expect("recv link");
    let mut frame = vec![0u8; 64];
    frame[0..6].copy_from_slice(recv.attrs().hardware_addr.as_deref().unwrap_or(&[0; 6]));
    frame[6..12].copy_from_slice(send.attrs().hardware_addr.as_deref().unwrap_or(&[0; 6]));
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = marker;
    let receive = packet_socket(recv.attrs().index);
    let sender = packet_socket(send.attrs().index);
    if nix::sys::socket::send(sender.as_raw_fd(), &frame, MsgFlags::empty()).is_err() {
        return false;
    }
    let until = Instant::now() + Duration::from_secs(2);
    let mut buf = vec![0u8; 2048];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let timeout = Timespec { tv_sec: left.as_secs() as _, tv_nsec: left.subsec_nanos() as _ };
        let ready = {
            let mut fds = [PollFd::new(&receive, PollFlags::IN)];
            rustix::event::poll(&mut fds, Some(&timeout)).unwrap_or(0)
        };
        if ready == 0 {
            continue;
        }
        let Ok(n) = nix::sys::socket::recv(receive.as_raw_fd(), &mut buf, MsgFlags::empty()) else { continue };
        if n >= frame.len() && buf[14] == marker {
            return true;
        }
    }
}

fn counter(m: Option<&Map>, key: u32) -> u64 {
    m.and_then(|m| m.lookup::<u32, u64>(&key).ok()).unwrap_or(0)
}

fn ref_map<'a>(refs: &'a [LoadedPluginObjectRef], plugin_id: &str, name: &str) -> Option<&'a Map> {
    refs.iter().filter(|item| item.plugin_id == plugin_id).find_map(|item| item.map(name))
}

fn step(name: &str, xdp: Option<&KernelXDPPluginPipelineRuntime>, tc: Option<&LinuxKernelRuleRuntime>, nf: Option<&KernelNetfilterPluginPipelineRuntime>) -> Value {
    let mut snapshots = serde_json::Map::new();
    let mut maps = serde_json::Map::new();
    if let Some(xdp) = xdp {
        snapshots.insert("xdp".into(), snapshot_json(&xdp.snapshot()));
        maps.insert("xdp".into(), xdp_maps(xdp));
    }
    if let Some(tc) = tc {
        snapshots.insert("tc".into(), snapshot_json(&tc.plugin_snapshot()));
        maps.insert("tc".into(), tc_maps(tc));
    }
    if let Some(nf) = nf {
        snapshots.insert("netfilter".into(), snapshot_json(&nf.snapshot()));
        maps.insert("netfilter".into(), netfilter_links(nf));
    }
    json!({"name": name, "snapshots": snapshots, "maps": maps, "attach": attach(), "pins": pins()})
}

fn bare_step(name: &str, extra: Option<BTreeMap<String, String>>) -> Value {
    let mut value = json!({"name": name, "snapshots": {}, "maps": {}, "attach": attach(), "pins": pins()});
    if let Some(extra) = extra.filter(|extra| !extra.is_empty()) {
        value["extra"] = json!(extra);
    }
    value
}

fn tc_position_key(position: &crate::kernel_plugin_xdp_tc_fallback_linux::KernelXDPPluginTCFallback) -> String {
    format!("{}/{:x}/{}", link_name(position.key.link_index), position.key.parent, position.key.priority)
}

// The Rust half of TestRIIRKernelPluginLive.
#[test]
#[ignore = "needs root, the live topology and RIIR_LIVE_PHASE (tests/fixtures/kernel_plugin_live/run.sh)"]
fn root_kernel_plugin_live() {
    let Ok(phase) = std::env::var("RIIR_LIVE_PHASE") else { return };
    let tmp = crate::db::test_support::TempDir::new();
    let root = tmp.0.clone();
    let cfg = live_config();
    let mut report = serde_json::Map::new();
    report.insert("phase".into(), json!(phase));
    let mut steps = Vec::new();
    match phase.as_str() {
        "state" => {
            let xdp = new_kernel_xdp_plugin_pipeline_runtime(Some(cfg.clone()));
            let tc = new_tc_kernel_rule_runtime(Some(&cfg));
            let nf = new_kernel_netfilter_plugin_pipeline_runtime(Some(cfg.clone()));
            xdp.reconcile(&catalog(xdp_plugins(&root, &["rva", "rvb"])));
            tc.reconcile_plugins(&catalog(vec![tc_plugin(&root)]));
            nf.reconcile(&catalog(vec![netfilter_plugin(&root)]));
            steps.push(step("attached", Some(&xdp), Some(&tc), Some(&nf)));
            report.insert("metadata".into(), metadata());
            pause("attached");

            let mut traffic = serde_json::Map::new();
            traffic.insert("rva".into(), json!([frame("rvap", "rva", 1), frame("rvap", "rva", 2), frame("rvap", "rva", 3)]));
            traffic.insert("rvb".into(), json!([frame("rvbp", "rvb", 1), frame("rvbp", "rvb", 2)]));
            traffic.insert("rvd".into(), json!([frame("rvdp", "rvd", 1), frame("rvdp", "rvd", 0xdd), frame("rvdp", "rvd", 2)]));
            traffic.insert("rvc".into(), json!([frame("rvcp", "rvc", 1), frame("rvcp", "rvc", 2)]));
            let _ = std::process::Command::new("ping").args(["-c", "2", "-W", "1", "127.0.0.1"]).output();
            std::thread::sleep(Duration::from_millis(200));
            {
                let st = xdp.state.lock();
                if let Some(fb) = ref_map(&st.loaded, "xdp_fb", "counters") {
                    traffic.insert("fb_counters".into(), json!([counter(Some(fb), 0), counter(Some(fb), 1), counter(Some(fb), 2)]));
                }
            }
            {
                let st = tc.state.lock();
                if let Some(counters) = ref_map(&st.plugin_pipeline_loaded, "tc_chain", "tc_counters") {
                    traffic.insert("tc_counters".into(), json!([counter(Some(counters), 0)]));
                }
            }
            {
                let st = nf.state.lock();
                if let Some(visits) = ref_map(&st.loaded, "nf_chain", "visit_count") {
                    traffic.insert("nf_visits_nonzero".into(), json!(counter(Some(visits), 0) > 0));
                }
            }
            steps.push(step("traffic", Some(&xdp), Some(&tc), Some(&nf)));

            // The TC pipeline: a hot update that scopes the hook to two
            // interfaces (a bank switch), an update whose object fails its
            // digest (the previous chain stays), an object upgrade that
            // keeps the preserved counter map, and the plugin removed.
            let mut tc_traffic = serde_json::Map::new();
            let mut scoped = tc_plugin(&root);
            scoped.hooks[0].interfaces = vec!["rva".to_string(), "rvc".to_string()].into();
            tc.reconcile_plugins(&catalog(vec![scoped]));
            steps.push(step("tc_scoped", None, Some(&tc), None));
            let mut broken = tc_plugin(&root);
            broken.objects[0].resolved_sha256 = "0".repeat(64);
            tc.reconcile_plugins(&catalog(vec![broken]));
            steps.push(step("tc_broken", None, Some(&tc), None));
            tc_traffic.insert("after_broken".into(), tc_frames(&tc));
            tc.reconcile_plugins(&catalog(vec![tc_plugin_v2(&root)]));
            steps.push(step("tc_upgraded", None, Some(&tc), None));
            tc_traffic.insert("after_upgrade".into(), tc_frames(&tc));
            tc.reconcile_plugins(&catalog(vec![]));
            steps.push(step("tc_removed", None, Some(&tc), None));
            traffic.insert("tc".into(), Value::Object(tc_traffic));
            report.insert("traffic".into(), Value::Object(traffic));

            // The plugin dataplane runtime: a TC observe hook attached
            // directly as cls_bpf filters (rvcp, both directions), then closed.
            let direct = crate::plugin_dataplane::new_plugin_dataplane_runtime(Some(cfg.clone()));
            let direct_snapshot = direct.reconcile(&catalog(vec![direct_plugin(&root)]));
            let mut direct_step = bare_step("direct", None);
            direct_step["snapshots"] = json!({"direct": snapshot_json(&direct_snapshot)});
            direct_step["maps"] = json!({"direct": filters("rvcp")});
            steps.push(direct_step);
            let close = direct.close().err().map(|err| format!("{err:#}")).unwrap_or_default();
            let mut closed_step = bare_step("direct_closed", Some(BTreeMap::from([("close".to_string(), close)])));
            closed_step["maps"] = json!({"direct": filters("rvcp")});
            steps.push(closed_step);

            xdp.reconcile(&catalog(xdp_plugins(&root, &["rva"])));
            steps.push(step("updated", Some(&xdp), None, None));
            pause("updated");

            let mut close_errs = BTreeMap::new();
            if let Err(err) = xdp.close() {
                close_errs.insert("xdp".to_string(), format!("{err:#}"));
            }
            if let Err(err) = crate::kernel_runtime::KernelRuleRuntime::close(&tc) {
                close_errs.insert("tc".to_string(), format!("{err:#}"));
            }
            if let Err(err) = nf.close() {
                close_errs.insert("netfilter".to_string(), format!("{err:#}"));
            }
            steps.push(bare_step("closed", Some(close_errs)));
            pause("closed");
        }
        "pin" => {
            let xdp = new_kernel_xdp_plugin_pipeline_runtime(Some(cfg.clone()));
            xdp.reconcile(&catalog(xdp_plugins(&root, &["rva", "rvb"])));
            steps.push(step("attached", Some(&xdp), None, None));
            let mut handoff = serde_json::Map::new();
            {
                let st = xdp.state.lock();
                handoff.insert("program_id".into(), json!(st.program_id));
                let links: serde_json::Map<String, Value> = st.tc_fallbacks.iter().map(|position| (tc_position_key(position), json!(position.link_id()))).collect();
                handoff.insert("tc_links".into(), Value::Object(links));
            }
            // The plugin state maps go with the hot restart: a marker in the
            // fallback plugin's preserved counters, then the pins.
            crate::plugin_ebpf_maps::PluginEBPFMapController::put_plugin_map_value(&xdp, "xdp_fb", "fb", "counters", &2u32.to_le_bytes(), &0x1234u64.to_le_bytes())
                .expect("put the handoff marker");
            crate::plugin_map_handoff_linux::hand_off_plugin_state_maps(&xdp.plugin_object_refs()).expect("hand off the plugin state maps");
            xdp.close().expect("close for the hot restart");
            handoff.insert("handed_off".into(), json!(xdp.state.lock().handed_off));
            report.insert("handoff".into(), Value::Object(handoff));
            report.insert("metadata".into(), metadata());
            steps.push(bare_step("pinned", None));
            // The handed-off dispatcher and positions stay with the process
            // until it exits, as Go's do.
            std::mem::forget(xdp);
        }
        "adopt" => {
            let previous: Value = std::fs::read(env("RIIR_LIVE_PREDECESSOR")).ok().and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or(Value::Null);
            let predecessor = previous.get("handoff").cloned().unwrap_or(Value::Null);
            steps.push(bare_step("inherited", None));
            let xdp = new_kernel_xdp_plugin_pipeline_runtime(Some(cfg.clone()));
            xdp.reconcile(&catalog(xdp_plugins(&root, &["rva", "rvb"])));
            steps.push(step("adopted", Some(&xdp), None, None));
            let mut handoff = serde_json::Map::new();
            let marker = crate::plugin_ebpf_maps::PluginEBPFMapController::get_plugin_map_value(&xdp, "xdp_fb", "fb", "counters", &2u32.to_le_bytes());
            handoff.insert("plugin_map_kept".into(), json!(marker.is_ok_and(|value| value == 0x1234u64.to_le_bytes())));
            crate::plugin_map_handoff_linux::release_plugin_map_handoff();
            {
                let st = xdp.state.lock();
                let predecessor_id = predecessor.get("program_id").and_then(Value::as_u64).unwrap_or(0) as u32;
                handoff.insert("new_dispatcher".into(), json!(st.program_id != 0 && st.program_id != predecessor_id));
                let mut kept = serde_json::Map::new();
                for position in &st.tc_fallbacks {
                    let key = tc_position_key(position);
                    let previous_id = predecessor.get("tc_links").and_then(|links| links.get(&key)).and_then(Value::as_u64).unwrap_or(0) as u32;
                    kept.insert(key, json!(position.link_id() != 0 && position.link_id() == previous_id));
                }
                handoff.insert("tc_links_kept".into(), Value::Object(kept));
                handoff.insert("handoff_cleared".into(), json!(st.handoff.is_none()));
            }
            handoff.insert("frames".into(), json!([frame("rvap", "rva", 1), frame("rvbp", "rvb", 1), frame("rvdp", "rvd", 1), frame("rvdp", "rvd", 0xdd)]));
            report.insert("handoff".into(), Value::Object(handoff));
            report.insert("metadata".into(), metadata());
            xdp.close().expect("close");
            steps.push(bare_step("closed", None));
        }
        "crash" => {
            // TestKernelXDPPluginPipelineRecoversOrphanAfterSIGKILL's
            // helper: attach, report, and wait for the script's SIGKILL.
            let xdp = new_kernel_xdp_plugin_pipeline_runtime(Some(cfg.clone()));
            xdp.reconcile(&catalog(xdp_plugins(&root, &["rva", "rvb"])));
            steps.push(step("attached", Some(&xdp), None, None));
            let program_id = xdp.state.lock().program_id;
            report.insert("handoff".into(), json!({"program_id": program_id}));
            report.insert("metadata".into(), metadata());
            report.insert("steps".into(), Value::Array(steps));
            let data = serde_json::to_vec_pretty(&Value::Object(report)).unwrap();
            std::fs::write(env("RIIR_LIVE_OUT"), [data, b"\n".to_vec()].concat()).unwrap();
            std::fs::write(std::path::Path::new(&env("RIIR_LIVE_PAUSE")).join("pid"), std::process::id().to_string()).unwrap();
            pause("crashed");
            panic!("the crash phase was not killed");
        }
        "recover" => {
            let previous: Value = std::fs::read(env("RIIR_LIVE_PREDECESSOR")).ok().and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or(Value::Null);
            let predecessor = previous.get("handoff").cloned().unwrap_or(Value::Null);
            steps.push(bare_step("orphaned", None));
            let xdp = new_kernel_xdp_plugin_pipeline_runtime(Some(cfg.clone()));
            xdp.reconcile(&catalog(xdp_plugins(&root, &["rva", "rvb"])));
            steps.push(step("recovered", Some(&xdp), None, None));
            let mut handoff = serde_json::Map::new();
            {
                let st = xdp.state.lock();
                let predecessor_id = predecessor.get("program_id").and_then(Value::as_u64).unwrap_or(0) as u32;
                handoff.insert("new_dispatcher".into(), json!(st.program_id != 0 && st.program_id != predecessor_id));
                let mut attached = serde_json::Map::new();
                for name in ["rva", "rvb"] {
                    let on = veer_sys::netlink::link_by_name(name)
                        .ok()
                        .and_then(|link| link.attrs().xdp.clone())
                        .is_some_and(|xdp| xdp.attached && xdp.prog_id == st.program_id);
                    attached.insert(name.into(), json!(on));
                }
                handoff.insert("dispatcher_attached".into(), Value::Object(attached));
            }
            handoff.insert("frames".into(), json!([frame("rvap", "rva", 1), frame("rvbp", "rvb", 1), frame("rvdp", "rvd", 1), frame("rvdp", "rvd", 0xdd)]));
            report.insert("handoff".into(), Value::Object(handoff));
            report.insert("metadata".into(), metadata());
            xdp.close().expect("close");
            steps.push(bare_step("closed", None));
        }
        other => panic!("unknown phase {other:?}"),
    }
    report.insert("steps".into(), Value::Array(steps));
    let data = serde_json::to_vec_pretty(&Value::Object(report)).unwrap();
    std::fs::write(env("RIIR_LIVE_OUT"), [data, b"\n".to_vec()].concat()).unwrap();
}
