//! Ports of plugin_control_net_info_linux_test.go,
//! plugin_control_net_retry_linux_test.go,
//! plugin_control_net_mac_linux_test.go and
//! plugin_control_net_offloads_linux_test.go, and the live comparison with
//! the Go admin (see [`root_live_admin_sequence_matches_go`]).
//!
//! Tests named `root_*` change links: they need root and are `#[ignore]`d.
//! Each runs on a thread of its own in a network namespace it creates
//! (`unshare(CLONE_NEWNET)` affects only that thread), so the host's
//! network never changes; run them on the test box with `--ignored root_`.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::plugin_control_net::plugin_control_net_link_info_map;

/// Runs `f` on a new thread inside a new network namespace with `lo` up.
fn in_new_netns<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                // CLONE_NEWNET only (rustix deprecates unshare for
                // CLONE_FILES, which can strand descriptors).
                #[allow(deprecated)]
                rustix::thread::unshare(rustix::thread::UnshareFlags::NEWNET).expect("unshare a network namespace (root?)");
                let lo = netlink::link_by_name("lo").expect("lo");
                netlink::link_set_up(&lo).expect("lo up");
                f()
            })
            .join()
            .expect("netns thread")
    })
}

fn integration_link_name(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let suffix = format!("{:x}{}", std::process::id() % 0xfff, NEXT.fetch_add(1, Ordering::SeqCst));
    let mut name = format!("{prefix}{suffix}");
    name.truncate(crate::plugin_control_net::LINUX_INTERFACE_NAME_MAX_BYTES);
    name
}

// ---- plugin_control_net_info_linux_test.go ----

/// Go TestPluginControlNetLinkInfoTUNMetadata: address lookup is read-only;
/// the real loopback index with each decoded TUN attribute combination.
/// A request for a default route has no destination; the kernel dumps one
/// with a zero destination. The slot must hold it, or the snapshot never
/// finds the default route a plugin installed.
#[test]
fn a_default_route_occupies_its_slot() {
    let zero4 = IpNet::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);
    let zero6 = IpNet::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0);
    let net = IpNet::new("198.51.100.0".parse().unwrap(), 24);
    assert!(plugin_control_net_route_dst_equal(Some(&zero4), None));
    assert!(plugin_control_net_route_dst_equal(Some(&zero6), None));
    assert!(plugin_control_net_route_dst_equal(None, None));
    assert!(!plugin_control_net_route_dst_equal(Some(&net), None));
    assert!(!plugin_control_net_route_dst_equal(None, Some(&net)));
    assert!(plugin_control_net_route_dst_equal(Some(&net), Some(&net.clone())));

    let req = PluginControlNetRouteRequest { dst: "0.0.0.0/0".into(), dev: "lo".into(), table: 100, ..Default::default() };
    let desired = plugin_control_net_route(&req).unwrap();
    let dumped = Route { dst: Some(zero4), ..desired.clone() };
    assert!(plugin_control_net_route_occupies_slot(&dumped, &desired, &req));
}

/// The kernel keeps an IPv6 route asked for with metric 0 at 1024 and at
/// universe scope whatever scope it was asked for: the request asks for that.
#[test]
fn an_ipv6_route_asks_for_what_the_kernel_keeps() {
    let req = PluginControlNetRouteRequest { dst: "2001:db8:5::/64".into(), dev: "lo".into(), table: 100, scope: 253, ..Default::default() };
    let route = plugin_control_net_route(&req).unwrap();
    assert_eq!((route.priority, route.scope), (IP6_RT_PRIO_USER, 0));
    let dumped = Route { scope: 0, priority: 1024, ..route.clone() };
    assert!(plugin_control_net_route_occupies_slot(&dumped, &route, &req));
    let route = plugin_control_net_route(&PluginControlNetRouteRequest { metric: 300, ..req.clone() }).unwrap();
    assert_eq!(route.priority, 300);
    let v4 = plugin_control_net_route(&PluginControlNetRouteRequest { dst: "198.51.100.0/24".into(), dev: "lo".into(), scope: 253, ..Default::default() }).unwrap();
    assert_eq!((v4.priority, v4.scope), (0, 253));
}

#[test]
fn link_info_tun_metadata() {
    let lo = netlink::link_by_name("lo").expect("lo");
    for (name, mode, vnet) in [("tun", netlink::link::TUNTAP_MODE_TUN, true), ("tun", netlink::link::TUNTAP_MODE_TUN, false), ("tap", netlink::link::TUNTAP_MODE_TAP, true)] {
        let mut attrs = LinkAttrs { name: "testtun".into(), index: lo.attrs.index, alias: "veer:vpn_core:test".into(), ..Default::default() };
        attrs.alias = "veer:vpn_core:test".into();
        let tuntap = netlink::Tuntap { mode, flags: if vnet { netlink::link::TUNTAP_VNET_HDR } else { 0 }, ..Default::default() };
        let link = Link::new(attrs, LinkKind::Tuntap(tuntap));
        let info = plugin_control_net_link_info_from_link(&link).unwrap();
        assert!(info.kind == "tuntap" && info.tun_mode == name && info.tun_vnet_header == vnet && info.alias == "veer:vpn_core:test", "TUN metadata lost: {info:?}");
    }
}

// ---- plugin_control_net_retry_linux_test.go ----

/// Go TestPluginControlNetRetryLinkLookupRetriesInterruptedDump.
#[test]
fn retry_link_lookup_retries_interrupted_dump() {
    let mut attempts = 0;
    let link = plugin_control_net_retry_link_lookup(|| {
        attempts += 1;
        if attempts < 3 {
            return Err(anyhow::Error::new(netlink::DumpInterrupted));
        }
        Ok(Link::new(LinkAttrs { name: "retry0".into(), ..Default::default() }, LinkKind::Dummy))
    })
    .unwrap();
    assert!(link.attrs.name == "retry0" && attempts == 3, "retry lookup attempts={attempts}");
}

/// Go TestPluginControlNetRetryLinkLookupRejectsPermanentError.
#[test]
fn retry_link_lookup_rejects_permanent_error() {
    let mut attempts = 0;
    let err = plugin_control_net_retry_link_lookup(|| {
        attempts += 1;
        Err(anyhow!("permanent"))
    })
    .unwrap_err();
    assert!(format!("{err:#}") == "permanent" && attempts == 1, "permanent lookup attempts={attempts} err={err:#}");
}

// ---- name lookup errors (Go's texts) ----

#[test]
fn link_by_name_errors_read_like_go() {
    assert_eq!(format!("{:#}", plugin_control_net_link_by_name("nosuchlink0").unwrap_err()), "link not found: nosuchlink0");
    assert_eq!(format!("{:#}", plugin_control_net_link_by_name("sixteen-bytes-xx").unwrap_err()), r#"resolve link "sixteen-bytes-xx": invalid argument"#);
    let (info, present) = LinuxPluginControlNetAdmin::default().link_lookup("nosuchlink0").unwrap();
    assert!(!present && info == PluginControlNetLinkInfo::default());
    let lo = LinuxPluginControlNetAdmin::default().link_get("lo").unwrap();
    assert!(lo.kind == "device" && lo.if_index > 0 && lo.addresses.iter().any(|addr| addr == "127.0.0.1/8"), "{lo:?}");
}

// ---- plugin_control_net_offloads_linux_test.go ----

fn ethtool_installed() -> bool {
    veer_sys::cmdexec::look_path("ethtool").is_some()
}

fn ethtool_offloads(name: &str) -> std::result::Result<BTreeMap<String, bool>, String> {
    let out = Command::new("ethtool").args(["-k", name]).output().map_err(|err| err.to_string())?;
    if !out.status.success() {
        return Err(format!("ethtool -k {name}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
    }
    Ok(crate::plugin_control_net::tests::parse_plugin_control_offload_features(&String::from_utf8_lossy(&out.stdout)))
}

fn ioctl_offloads(name: &str) -> Result<BTreeMap<String, bool>> {
    open_plugin_offload_device(name)?.read()
}

/// Go TestPluginOffloadReadMatchesEthtool: every link the namespace has
/// reads the same through the ioctls as through `ethtool -k`.
#[test]
fn offload_read_matches_ethtool() {
    if !ethtool_installed() {
        eprintln!("ethtool not installed");
        return;
    }
    let links = netlink::link_list().unwrap();
    let mut compared = 0;
    for link in links {
        let name = link.attrs.name.clone();
        let want = match ethtool_offloads(&name) {
            Ok(want) => want,
            Err(err) => {
                eprintln!("{name}: {err}");
                continue;
            }
        };
        let got = ioctl_offloads(&name).unwrap_or_else(|err| panic!("{name} ({}): ioctl read: {err:#}", link.link_type()));
        assert_eq!(got, want, "{name} ({}): ioctl vs ethtool", link.link_type());
        compared += 1;
    }
    if compared == 0 {
        eprintln!("no link ethtool could read");
    }
}

/// Go TestPluginOffloadSetMatchesEthtool: setting through the ioctls ends in
/// the same device state, and fails in the same cases, as `ethtool -K`
/// given the same requests.
#[test]
#[ignore = "needs root: creates links in a network namespace of its own"]
fn root_offload_set_matches_ethtool() {
    if !ethtool_installed() {
        eprintln!("ethtool not installed");
        return;
    }
    in_new_netns(|| {
        for (host, peer) in [("offa0", "offa1"), ("offb0", "offb1")] {
            let veth = netlink::Veth { peer_name: peer.into(), ..Default::default() };
            netlink::link_add(&mut Link::new(LinkAttrs { name: host.into(), ..LinkAttrs::new() }, LinkKind::Veth(veth))).unwrap();
        }
        for name in ["offd0", "offd1"] {
            netlink::link_add(&mut Link::new(LinkAttrs { name: name.into(), ..LinkAttrs::new() }, LinkKind::Dummy)).unwrap();
        }
        let requests: Vec<BTreeMap<String, bool>> = [
            vec![("gro", false)],
            vec![("gro", true)],
            vec![("tso", false), ("gso", false)],
            vec![("tx", false)],
            vec![("tx", true), ("sg", true), ("tso", true), ("gso", true)],
            vec![("rx", false)],
            vec![("rx", true)],
            vec![("lro", true)],
            vec![("ufo", true)],
            vec![("ufo", false)],
            vec![("tx", false), ("tso", false), ("gso", false), ("gro", false), ("sg", false)],
            vec![("tx", true), ("sg", true), ("tso", true), ("gso", true), ("gro", true)],
        ]
        .into_iter()
        .map(|req| req.into_iter().map(|(name, on)| (name.to_string(), on)).collect())
        .collect();
        for (ioctl_dev, ethtool_dev) in [("offa0", "offb0"), ("offd0", "offd1")] {
            for (i, req) in requests.iter().enumerate() {
                let ioctl_err = LinuxPluginControlNetAdmin::default()
                    .link_set_offloads(&PluginControlNetOffloadRequest { interface: ioctl_dev.into(), features: req.clone(), ..Default::default() })
                    .err();
                let mut args = vec!["-K".to_string(), ethtool_dev.to_string()];
                for (name, on) in req {
                    args.push(name.clone());
                    args.push(if *on { "on" } else { "off" }.to_string());
                }
                let out = Command::new("ethtool").args(&args).output().unwrap();
                let got = ioctl_offloads(ioctl_dev).unwrap();
                let want = ethtool_offloads(ethtool_dev).unwrap();
                assert_eq!(got, want, "request {i} {req:?} on {ioctl_dev}: ioctl state vs ethtool state");
                if req.len() == 1 && req.get("ufo") == Some(&false) && !got.contains_key("ufo") {
                    // No UFO in this kernel: off already holds. ethtool -K
                    // reports that it could not change anything.
                    assert!(ioctl_err.is_none(), "request {i} {req:?} on {ioctl_dev}: {ioctl_err:?}; want success, UFO is absent");
                    continue;
                }
                assert_eq!(
                    ioctl_err.is_some(),
                    !out.status.success(),
                    "request {i} {req:?} on {ioctl_dev}: ioctl error {ioctl_err:?}, ethtool {} ({})",
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    });
}

// ---- plugin_control_net_mac_linux_test.go ----

/// Go `assertPluginOwnedLinkMACStable`.
fn assert_plugin_owned_link_mac_stable(admin: &LinuxPluginControlNetAdmin, initial: &PluginControlNetLinkInfo) {
    let mac = goip::parse_mac(&initial.mac).unwrap_or_default();
    assert!(mac.len() == 6 && mac[0] & 3 == 2, "{} MAC = {:?}, want a local unicast address", initial.name, initial.mac);
    // The test's links live in a namespace of its own, which the mounted
    // sysfs does not show: read the attribute through a sysfs mounted in a
    // private mount namespace of a child (forked from this thread, so in
    // this network namespace). Go's test ran in the host namespace and also
    // let udev re-add the device; udev does not see this namespace.
    let script = format!("mount -t sysfs sysfs /sys && cat /sys/class/net/{}/addr_assign_type", initial.name);
    let out = Command::new("unshare").args(["--mount", "sh", "-c", &script]).output().unwrap();
    let assigned = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(assigned.trim(), "3", "{} addr_assign_type, want NET_ADDR_SET ({})", initial.name, String::from_utf8_lossy(&out.stderr));
    let current = admin.link_get(&initial.name).unwrap();
    assert!(current.if_index == initial.if_index && current.mac == initial.mac, "owned link changed after udev/bridge attachment: initial={initial:?} current={current:?}");
}

/// Go TestPluginControlNetOwnedLinkMACLinuxIntegration: the links the host
/// creates carry the address it chose from RTM_NEWLINK on.
#[test]
#[ignore = "needs root: creates links in a network namespace of its own"]
fn root_owned_link_mac_is_stable() {
    in_new_netns(|| {
        let admin = LinuxPluginControlNetAdmin::default();
        let (host, peer) = (integration_link_name("fwm"), integration_link_name("fwp"));
        let pair = admin.link_ensure_veth(&PluginControlNetVethRequest { host: host.clone(), peer, mtu: 1492, up: true, ..Default::default() }).unwrap();
        assert_plugin_owned_link_mac_stable(&admin, &pair.host);
        assert_plugin_owned_link_mac_stable(&admin, &pair.peer);
        let mut kinds = vec!["dummy", "bridge"];
        // veerwan links need the veer_kfuncs module loaded. Go's test
        // assumed the operator had loaded it; the root suite loads and
        // unloads it in root_kfuncs_build_load_and_probe, so check.
        if std::env::var("VEER_RUN_KFUNCS_TESTS").as_deref() == Ok("1") {
            if std::path::Path::new("/sys/module/veer_kfuncs").exists() {
                kinds.push("veerwan");
            } else {
                eprintln!("skip veerwan: the veer_kfuncs module is not loaded");
            }
        }
        for kind in kinds {
            let name = integration_link_name("fwm");
            let info = match kind {
                "bridge" => admin.link_ensure_bridge(&PluginControlNetBridgeRequest { name: name.clone(), mtu: 1492, up: true, ..Default::default() }).unwrap(),
                _ => admin.link_ensure_single(&PluginControlNetDummyRequest { name: name.clone(), mtu: 1492, up: true, ..Default::default() }, kind).unwrap().link,
            };
            assert_plugin_owned_link_mac_stable(&admin, &info);
            if kind == "bridge" {
                admin.link_set_master(&PluginControlNetMasterRequest { link: host.clone(), master: name.clone(), up: true, ..Default::default() }).unwrap();
                assert_plugin_owned_link_mac_stable(&admin, &info);
                admin.link_clear_master(&host).unwrap();
            }
            admin.link_delete(&name).unwrap();
        }
    });
}

// ---- the live comparison with the Go admin ----

/// The scripted sequence both admins run (Go's side:
/// tests/gocompat/plugin_control_net_live_test.go.txt).
const LIVE_SEQUENCE: &str = include_str!("../../tests/fixtures/plugin_control_net/live_sequence.json");

fn s(value: &serde_json::Value, key: &str) -> String {
    value.get(key).and_then(|v| v.as_str()).unwrap_or_default().to_string()
}

fn n(value: &serde_json::Value, key: &str) -> i64 {
    value.get(key).and_then(|v| v.as_i64()).unwrap_or_default()
}

fn b(value: &serde_json::Value, key: &str) -> bool {
    value.get(key).and_then(|v| v.as_bool()).unwrap_or_default()
}

fn go_json<T: veer_gocompat::json::Unmarshal + Default>(value: &serde_json::Value) -> T {
    veer_gocompat::json::from_slice(value.to_string().as_bytes()).expect("decode request")
}

fn marshal(value: &impl veer_gocompat::json::Marshal) -> serde_json::Value {
    serde_json::from_slice(&veer_gocompat::json::marshal(value).unwrap()).unwrap()
}

fn link_json(info: &PluginControlNetLinkInfo) -> serde_json::Value {
    marshal(&plugin_control_net_link_info_map(info))
}

/// One step of the sequence: the admin call (or a command or sysctl) and
/// its result as the comparison sees it.
fn run_live_step(admin: &LinuxPluginControlNetAdmin, step: &serde_json::Value, saved: &mut BTreeMap<String, serde_json::Value>) -> serde_json::Value {
    let op = s(step, "op");
    let req = step.get("req").cloned().unwrap_or(serde_json::Value::Null);
    let result: Result<serde_json::Value> = (|| {
        Ok(match op.as_str() {
            "sysctl" => {
                std::fs::write(s(&req, "path"), s(&req, "value"))?;
                serde_json::Value::Null
            }
            "exec" => {
                let args: Vec<String> = req["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
                let out = Command::new(&args[0]).args(&args[1..]).output()?;
                serde_json::json!({"ok": out.status.success()})
            }
            "linkGet" => link_json(&admin.link_get(&s(&req, "name"))?),
            "linkLookup" => {
                let (info, present) = admin.link_lookup(&s(&req, "name"))?;
                serde_json::json!({"link": link_json(&info), "present": present})
            }
            "linkList" => serde_json::Value::Array(admin.link_list()?.iter().map(link_json).collect()),
            "ensureBridge" => link_json(&admin.link_ensure_bridge(&PluginControlNetBridgeRequest { name: s(&req, "name"), mtu: n(&req, "mtu"), up: b(&req, "up"), ..Default::default() })?),
            "ensureVeth" => {
                let result = admin.link_ensure_veth(&PluginControlNetVethRequest { host: s(&req, "host"), peer: s(&req, "peer"), mtu: n(&req, "mtu"), up: b(&req, "up"), ..Default::default() })?;
                serde_json::json!({"host": link_json(&result.host), "peer": link_json(&result.peer), "created": result.created})
            }
            "ensureDummy" | "ensureHelperWAN" => {
                let req = PluginControlNetDummyRequest { name: s(&req, "name"), mtu: n(&req, "mtu"), up: b(&req, "up"), ..Default::default() };
                let result = if op == "ensureDummy" { admin.link_ensure_dummy(&req)? } else { admin.link_ensure_helper_wan(&req)? };
                serde_json::json!({"link": link_json(&result.link), "created": result.created})
            }
            "ensureMacvlan" => {
                let result = admin.link_ensure_macvlan(&PluginControlNetMacvlanRequest {
                    name: s(&req, "name"),
                    parent: s(&req, "parent"),
                    mode: s(&req, "mode"),
                    mac: s(&req, "mac"),
                    mtu: n(&req, "mtu"),
                    up: b(&req, "up"),
                    ..Default::default()
                })?;
                serde_json::json!({"link": link_json(&result.link), "created": result.created})
            }
            "ensureVLAN" => {
                let result = admin.link_ensure_vlan(&PluginControlNetVLANRequest {
                    name: s(&req, "name"),
                    parent: s(&req, "parent"),
                    vlan_id: n(&req, "vlan_id"),
                    protocol: s(&req, "protocol"),
                    mtu: n(&req, "mtu"),
                    up: b(&req, "up"),
                    ..Default::default()
                })?;
                serde_json::json!({"link": link_json(&result.link), "created": result.created})
            }
            "ensureVRF" => {
                let result = admin.link_ensure_vrf(&PluginControlNetVRFRequest { name: s(&req, "name"), table: n(&req, "table") as u32, up: b(&req, "up"), ..Default::default() })?;
                serde_json::json!({"link": link_json(&result.link), "created": result.created})
            }
            "linkDelete" => {
                admin.link_delete(&s(&req, "name"))?;
                serde_json::Value::Null
            }
            "setMaster" => link_json(&admin.link_set_master(&PluginControlNetMasterRequest { link: s(&req, "link"), master: s(&req, "master"), up: b(&req, "up"), ..Default::default() })?),
            "clearMaster" => link_json(&admin.link_clear_master(&s(&req, "name"))?),
            "setUp" => {
                admin.link_set_up(&s(&req, "name"), b(&req, "up"))?;
                serde_json::Value::Null
            }
            "setMTU" => {
                admin.link_set_mtu(&s(&req, "name"), n(&req, "mtu"))?;
                serde_json::Value::Null
            }
            "setARP" => link_json(&admin.link_set_arp(&s(&req, "name"), b(&req, "enabled"))?),
            "setPromiscuous" => link_json(&admin.link_set_promiscuous(&s(&req, "name"), b(&req, "enabled"))?),
            "getOffloads" => serde_json::to_value(admin.link_get_offloads(&s(&req, "name"))?)?,
            "setOffloads" => {
                let features: BTreeMap<String, bool> = serde_json::from_value(req["features"].clone())?;
                admin.link_set_offloads(&PluginControlNetOffloadRequest { interface: s(&req, "name"), features, ..Default::default() })?;
                serde_json::Value::Null
            }
            "setGSO" => link_json(&admin.link_set_gso(&PluginControlNetGSORequest { interface: s(&req, "name"), max_size: n(&req, "max_size"), max_segs: n(&req, "max_segs"), ..Default::default() })?),
            "addrReplace" => {
                admin.addr_replace(&go_json(&req))?;
                serde_json::Value::Null
            }
            "addrDelete" => {
                admin.addr_delete(&go_json(&req))?;
                serde_json::Value::Null
            }
            "routeSnapshot" => {
                let states = admin.route_snapshot(&go_json(&req))?;
                if let Some(save) = step.get("save").and_then(|v| v.as_str()) {
                    saved.insert(save.to_string(), marshal(&veer_gocompat::json::GoSlice::from_vec(states.clone())));
                }
                marshal(&veer_gocompat::json::GoSlice::from_vec(states))
            }
            "routeRestore" => {
                let states: veer_gocompat::json::GoSlice<PluginControlNetRouteState> = go_json(&saved[&s(step, "from")]);
                admin.route_restore(&states)?;
                serde_json::Value::Null
            }
            "routeReplace" => {
                admin.route_replace(&go_json(&req))?;
                serde_json::Value::Null
            }
            "routeDelete" => {
                admin.route_delete(&go_json(&req))?;
                serde_json::Value::Null
            }
            "ruleSnapshot" => {
                let states = admin.rule_snapshot(&go_json(&req))?;
                if let Some(save) = step.get("save").and_then(|v| v.as_str()) {
                    saved.insert(save.to_string(), marshal(&veer_gocompat::json::GoSlice::from_vec(states.clone())));
                }
                marshal(&veer_gocompat::json::GoSlice::from_vec(states))
            }
            "ruleRestore" => {
                let states: veer_gocompat::json::GoSlice<PluginControlNetRuleState> = go_json(&saved[&s(step, "from")]);
                admin.rule_restore(&states)?;
                serde_json::Value::Null
            }
            "ruleReplace" => {
                admin.rule_replace(&go_json(&req))?;
                serde_json::Value::Null
            }
            "ruleDelete" => {
                admin.rule_delete(&go_json(&req))?;
                serde_json::Value::Null
            }
            "neighSnapshot" => {
                let states = admin.neigh_snapshot(&go_json(&req))?;
                if let Some(save) = step.get("save").and_then(|v| v.as_str()) {
                    saved.insert(save.to_string(), marshal(&veer_gocompat::json::GoSlice::from_vec(states.clone())));
                }
                marshal(&veer_gocompat::json::GoSlice::from_vec(states))
            }
            "neighRestore" => {
                let states: veer_gocompat::json::GoSlice<PluginControlNetNeighState> = go_json(&saved[&s(step, "from")]);
                admin.neigh_restore(&states)?;
                serde_json::Value::Null
            }
            "neighReplace" => {
                admin.neigh_replace(&go_json(&req))?;
                serde_json::Value::Null
            }
            "neighDelete" => {
                admin.neigh_delete(&go_json(&req))?;
                serde_json::Value::Null
            }
            "neighList" => {
                let items = admin.neigh_list(&PluginControlNetReadRequest { interface: s(&req, "interface"), family: s(&req, "family"), ..Default::default() })?;
                serde_json::Value::Array(items.iter().map(|item| marshal(&crate::plugin_control_net::plugin_control_net_neighbor_info_map(item))).collect())
            }
            "fdbList" => {
                let items = admin.bridge_fdb_list(&PluginControlNetReadRequest { interface: s(&req, "interface"), ..Default::default() })?;
                serde_json::Value::Array(items.iter().map(|item| marshal(&crate::plugin_control_net::plugin_control_net_fdb_info_map(item))).collect())
            }
            "dump" => {
                let args: Vec<String> = req["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect();
                let out = Command::new(&args[0]).args(&args[1..]).output()?;
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if text.is_empty() {
                    serde_json::Value::Null
                } else {
                    serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text))
                }
            }
            other => return Err(anyhow!("unknown op {other}")),
        })
    })();
    match result {
        Ok(value) => serde_json::json!({"op": op, "result": value}),
        Err(err) => serde_json::json!({"op": op, "error": format!("{err:#}")}),
    }
}

/// What differs between two runs of the same sequence: interface indexes,
/// the random addresses links are created with (and what derives from
/// them), counters and timers.
fn mask_live(value: &mut serde_json::Value, keep_macs: &[String]) {
    const INDEX_KEYS: &[&str] = &["ifindex", "peer_ifindex", "master_ifindex", "link_ifindex", "dev_ifindex", "link_index", "link_netnsid"];
    // The operational state follows carrier through the kernel's linkwatch
    // work, which runs asynchronously: it is not part of the comparison.
    const DROP_KEYS: &[&str] =
        &["statistics", "stats", "stats64", "root_id", "bridge_id", "designated_root", "designated_bridge", "used", "updated", "confirmed", "probes", "oper_state", "operstate"];
    match value {
        serde_json::Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                if INDEX_KEYS.contains(&key.as_str()) && item.is_number() {
                    *item = serde_json::Value::String("<index>".into());
                } else if DROP_KEYS.contains(&key.as_str()) || key.ends_with("_timer") {
                    *item = serde_json::Value::String("<masked>".into());
                } else {
                    mask_live(item, keep_macs);
                }
            }
        }
        serde_json::Value::Array(items) => {
            // Multicast neighbours (ff02::16 once MLD reports go out,
            // 224.0.0.22 for IGMPv3, in the admin's lists and in `ip neigh`)
            // are the kernel's own, appearing when its timers fire: no step
            // makes them.
            fn multicast(text: &str) -> bool {
                let text = text.split('/').next().unwrap_or_default();
                if text.contains(':') {
                    return text.get(..2).is_some_and(|prefix| prefix.eq_ignore_ascii_case("ff"));
                }
                text.contains('.') && text.split('.').next().and_then(|octet| octet.parse::<u8>().ok()).is_some_and(|octet| (224..=239).contains(&octet))
            }
            items.retain(|item| {
                let is_neighbour = item.get("lladdr").is_some() || item.get("mac").is_some();
                let address = item.get("ip").or_else(|| item.get("dst")).and_then(|value| value.as_str());
                !(is_neighbour && address.is_some_and(multicast))
            });
            // Carrier, like the operational state, follows asynchronously
            // (a bridge loses it some time after its last port leaves): the
            // link flag and the route flag it sets are not compared.
            items.retain(|item| !matches!(item.as_str(), Some("NO-CARRIER" | "linkdown")));
            items.iter_mut().for_each(|item| mask_live(item, keep_macs))
        }
        serde_json::Value::String(text) => {
            let is_mac = text.len() == 17 && text.split(':').count() == 6 && text.split(':').all(|part| part.len() == 2 && u8::from_str_radix(part, 16).is_ok());
            if is_mac && !keep_macs.iter().any(|keep| keep.eq_ignore_ascii_case(text)) && text != "ff:ff:ff:ff:ff:ff" && text != "00:00:00:00:00:00" {
                *text = "<mac>".into();
            } else if text.starts_with("fe80::") {
                *text = "<link-local>".into();
            }
        }
        _ => {}
    }
}

/// Runs the scripted sequence in a fresh namespace through this admin and
/// compares every step's result, and the kernel state the dumps read, with
/// what the Go admin made of the same sequence (`RIIR_NET_LIVE_GO`, the
/// output of tests/gocompat/plugin_control_net_live_test.go.txt), after
/// masking what differs between runs. `RIIR_NET_LIVE_OUT` keeps this run's
/// lines. Without `RIIR_NET_LIVE_GO` it only runs the sequence.
#[test]
#[ignore = "needs root: builds a topology in a network namespace of its own"]
fn root_live_admin_sequence_matches_go() {
    let sequence: serde_json::Value = serde_json::from_str(LIVE_SEQUENCE).unwrap();
    let keep_macs: Vec<String> = sequence["keep_macs"].as_array().unwrap().iter().map(|mac| mac.as_str().unwrap().to_string()).collect();
    let steps = sequence["steps"].as_array().unwrap().clone();
    let lines: Vec<String> = in_new_netns(|| {
        let admin = LinuxPluginControlNetAdmin::default();
        let mut saved = BTreeMap::new();
        steps.iter().map(|step| run_live_step(&admin, step, &mut saved).to_string()).collect()
    });
    if let Ok(path) = std::env::var("RIIR_NET_LIVE_OUT") {
        std::fs::write(path, lines.join("\n") + "\n").unwrap();
    }
    let Ok(go_path) = std::env::var("RIIR_NET_LIVE_GO") else {
        eprintln!("RIIR_NET_LIVE_GO is not set: ran {} steps without comparing", lines.len());
        return;
    };
    let go = std::fs::read_to_string(go_path).unwrap();
    let go_lines: Vec<&str> = go.lines().collect();
    assert_eq!(go_lines.len(), lines.len(), "Go and Rust ran different step counts");
    let mut mismatches = Vec::new();
    for (index, (want, got)) in go_lines.iter().zip(lines.iter()).enumerate() {
        let mut want: serde_json::Value = serde_json::from_str(want).unwrap();
        let mut got: serde_json::Value = serde_json::from_str(got).unwrap();
        mask_live(&mut want, &keep_macs);
        mask_live(&mut got, &keep_macs);
        // Kernel dumps compare as sets too: the kernel lists equal routes
        // (the per-device ff00::/8 ones) in the order IPv6 came up on each
        // device, which runs asynchronously.
        if steps[index].get("unordered").and_then(|v| v.as_bool()).unwrap_or(false) || steps[index].get("op").and_then(|v| v.as_str()) == Some("dump") {
            // Entries sorted by a masked (random) address: compare as sets.
            for value in [&mut want, &mut got] {
                if let Some(serde_json::Value::Array(items)) = value.get_mut("result") {
                    items.sort_by_key(|item| item.to_string());
                }
            }
        }
        if want != got {
            mismatches.push(format!("step {index} {}:\n  go:   {want}\n  rust: {got}", steps[index]["op"]));
        }
    }
    assert!(mismatches.is_empty(), "{} of {} steps differ:\n{}", mismatches.len(), lines.len(), mismatches.join("\n"));
    eprintln!("{} live steps match Go", lines.len());
}

// ---- plugin_integration_linux_test.go: the net admin against the kernel ----
//
// Go ran these in the host's network namespace behind
// FORWARD_RUN_PLUGIN_INTEGRATION_TEST=1; each runs here on a thread in a
// network namespace of its own (the admin works in the calling thread's).

use crate::model::{PluginControlNetRouteNexthop, PluginControlNetRouteRequest};
use crate::plugin_integration_test_support as itest;
use crate::plugin_resource_ownership::plugin_control_route_request_matches_state;

/// Go TestPluginNetPolicyProviderLinuxIntegration: a VLAN on a dummy
/// parent, a VRF with a stable owned address, the VLAN enslaved to it, a
/// policy rule with a mark mask and a static neighbour.
#[test]
#[ignore = "root: creates links, a rule and a neighbour in a network namespace of its own"]
fn root_plugin_net_policy_provider_linux_integration() {
    itest::in_new_netns(|| {
        let admin = LinuxPluginControlNetAdmin::default();
        let parent = itest::integration_link_name("fwp");
        let vlan_name = itest::integration_link_name("fwv");
        let vrf_name = itest::integration_link_name("fwr");
        let mut cleanup = itest::LinkCleanup::default();
        cleanup.add(&vrf_name);
        cleanup.add(&vlan_name);
        cleanup.add(&parent);

        itest::add_dummy(&parent, 1500);
        admin.link_set_up(&parent, true).unwrap();
        let vlan = admin
            .link_ensure_vlan(&PluginControlNetVLANRequest {
                name: vlan_name.clone(),
                parent: parent.clone(),
                vlan_id: 120,
                protocol: "802.1q".into(),
                mtu: 1500,
                up: true,
                ..Default::default()
            })
            .unwrap_or_else(|err| panic!("ensure vlan: {err:#}"));
        assert!(vlan.created && vlan.link.vlan_id == 120 && vlan.link.parent == parent, "vlan result = {vlan:?}");
        let vrf = admin
            .link_ensure_vrf(&PluginControlNetVRFRequest { name: vrf_name.clone(), table: 12001, up: true, ..Default::default() })
            .unwrap_or_else(|err| panic!("ensure vrf: {err:#}"));
        assert!(vrf.created && vrf.link.vrf_table == 12001, "vrf result = {vrf:?}");
        assert_plugin_owned_link_mac_stable(&admin, &vrf.link);
        admin
            .link_set_master(&PluginControlNetMasterRequest { link: vlan_name.clone(), master: vrf_name.clone(), up: true, ..Default::default() })
            .unwrap_or_else(|err| panic!("attach vlan to vrf: {err:#}"));

        let priority = 12000 + (std::process::id() % 1000) as i64;
        let rule =
            PluginControlNetRuleRequest { family: "ipv4".into(), priority, table: 12001, iif: parent.clone(), mark: 17, mask: 255, has_mask: true, ..Default::default() };
        admin.rule_replace(&rule).unwrap_or_else(|err| panic!("replace policy rule: {err:#}"));
        let rules = admin.rule_snapshot(&rule);
        assert!(rules.as_ref().is_ok_and(|rules| rules.len() == 1), "policy rule snapshot = {rules:?}");

        let neighbor =
            PluginControlNetNeighRequest { interface: parent.clone(), ip: "192.0.2.1".into(), mac: "02:00:00:00:70:01".into(), state: "permanent".into(), ..Default::default() };
        admin.neigh_replace(&neighbor).unwrap_or_else(|err| panic!("replace static neighbor: {err:#}"));
        let neighbors = admin.neigh_snapshot(&neighbor);
        assert!(
            neighbors.as_ref().is_ok_and(|neighbors| neighbors.len() == 1 && neighbors[0].request.mac == neighbor.mac),
            "neighbor snapshot = {neighbors:?}"
        );
        let _ = admin.neigh_delete(&neighbor);
        let _ = admin.rule_delete(&rule);
    });
}

fn multipath_hop(dev: &str, gateway: &str, weight: i64, onlink: bool) -> PluginControlNetRouteNexthop {
    PluginControlNetRouteNexthop { dev: dev.into(), gateway: gateway.into(), weight, onlink }
}

/// Go TestPluginMultipathRouteLinuxIntegration: a weighted multipath route
/// with an onlink hop, snapshotted with its interface identities, replaced,
/// deleted and restored from the snapshot.
#[test]
#[ignore = "root: creates links and routes in a network namespace of its own"]
fn root_plugin_multipath_route_linux_integration() {
    itest::in_new_netns(|| {
        let left = itest::integration_link_name("fwml");
        let right = itest::integration_link_name("fwmr");
        let mut cleanup = itest::LinkCleanup::default();
        cleanup.add(&left);
        cleanup.add(&right);
        for (name, cidr) in [(&left, "192.0.2.1/24"), (&right, "192.0.3.1/24")] {
            itest::add_dummy(name, 1500);
            let link = itest::must_link(name);
            netlink::link_set_up(&link).unwrap_or_else(|err| panic!("set multipath link {name} up: {err:#}"));
            let mut addr = netlink::parse_addr(cidr).unwrap_or_else(|err| panic!("configure multipath link {name} address: {err:#}"));
            netlink::addr_replace(Some(&link), &mut addr).unwrap_or_else(|err| panic!("configure multipath link {name} address: {err:#}"));
        }

        let admin = LinuxPluginControlNetAdmin::default();
        let table = 15000 + (std::process::id() % 1000) as i64;
        let original = PluginControlNetRouteRequest {
            dst: "198.51.100.0/24".into(),
            table,
            metric: 10,
            nexthops: vec![multipath_hop(&left, "192.0.2.2", 1, false), multipath_hop(&right, "192.0.3.2", 2, true)].into(),
            ..Default::default()
        };
        let mut updated = original.clone();
        updated.nexthops = vec![multipath_hop(&left, "192.0.2.2", 3, false), multipath_hop(&right, "192.0.3.2", 1, false)].into();

        admin.route_replace(&original).unwrap_or_else(|err| panic!("replace multipath route: {err:#}"));
        let states = admin.route_snapshot(&original).unwrap_or_else(|err| panic!("multipath snapshot: {err:#}"));
        assert!(states.len() == 1 && states[0].nexthops.len() == 2, "multipath snapshot = {states:?}");
        assert!(plugin_control_route_request_matches_state(&original, &states[0]), "multipath state does not match request: request={original:?} state={:?}", states[0]);
        assert!(
            states[0].nexthops[0].dev_if_index >= 1 && states[0].nexthops[1].dev_if_index >= 1,
            "multipath snapshot is missing interface identity: {:?}",
            states[0].nexthops
        );

        admin.route_replace(&updated).unwrap_or_else(|err| panic!("update multipath route: {err:#}"));
        admin.route_delete(&updated).unwrap_or_else(|err| panic!("delete updated multipath route: {err:#}"));
        admin.route_restore(&states).unwrap_or_else(|err| panic!("restore multipath route: {err:#}"));
        let restored = admin.route_snapshot(&original);
        assert!(
            restored.as_ref().is_ok_and(|restored| restored.len() == 1 && plugin_control_route_request_matches_state(&original, &restored[0])),
            "restored multipath route = {restored:?}"
        );
        let _ = admin.route_delete(&original);
        let _ = admin.route_delete(&updated);
    });
}

/// Go TestPluginControlNetEnsureVethRejectsMismatchedExistingPeersLinuxIntegration:
/// LinkGet reports a veth's real peer, and ensuring a "pair" of two links
/// that belong to other pairs fails without touching either pair.
#[test]
#[ignore = "root: creates veth pairs in a network namespace of its own"]
fn root_plugin_control_net_ensure_veth_rejects_mismatched_existing_peers() {
    itest::in_new_netns(|| {
        let host = itest::integration_link_name("fva");
        let peer = itest::integration_link_name("fvb");
        let host_peer = itest::integration_link_name("fvc");
        let peer_peer = itest::integration_link_name("fvd");
        let mut cleanup = itest::LinkCleanup::default();
        for name in [&peer_peer, &host_peer, &peer, &host] {
            cleanup.add(name);
        }
        itest::create_veth(&host, &host_peer);
        itest::create_veth(&peer, &peer_peer);

        let admin = LinuxPluginControlNetAdmin::default();
        let left = admin.link_get(&host).unwrap();
        let right = admin.link_get(&host_peer).unwrap();
        assert!(
            left.peer_if_index == right.if_index && right.peer_if_index == left.if_index && left.peer_name == host_peer && right.peer_name == host,
            "LinkGet must report actual veth peers: left={left:?} right={right:?}"
        );
        let result = admin.link_ensure_veth(&PluginControlNetVethRequest { host: host.clone(), peer: peer.clone(), mtu: 1400, up: true, ..Default::default() });
        assert!(
            result.as_ref().is_err_and(|err| format!("{err:#}").contains("are not a pair")),
            "LinkEnsureVeth({host},{peer}) = {:?}, want not-a-pair rejection",
            result.map(|r| r.created).map_err(|err| format!("{err:#}"))
        );
        itest::assert_veth_pair(&host, &host_peer, 0);
        itest::assert_veth_pair(&peer, &peer_peer, 0);
    });
}

/// Go TestPluginControlNetEnsureMacvlanLinuxIntegration: a bridge-mode
/// macvlan with a fixed address is created once, reused, and a request
/// with another address is refused.
#[test]
#[ignore = "root: creates a veth pair and a macvlan in a network namespace of its own"]
fn root_plugin_control_net_ensure_macvlan() {
    itest::in_new_netns(|| {
        let parent = itest::integration_link_name("fmp");
        let peer = itest::integration_link_name("fmq");
        let child = itest::integration_link_name("fmm");
        let mut cleanup = itest::LinkCleanup::default();
        cleanup.add(&peer);
        cleanup.add(&parent);
        cleanup.add(&child);
        itest::create_veth(&parent, &peer);

        let admin = LinuxPluginControlNetAdmin::default();
        let req = PluginControlNetMacvlanRequest {
            name: child.clone(),
            parent: parent.clone(),
            mode: "bridge".into(),
            mac: "02:11:22:33:44:55".into(),
            mtu: 1400,
            up: true,
            ..Default::default()
        };
        let first = admin.link_ensure_macvlan(&req).unwrap_or_else(|err| panic!("LinkEnsureMacvlan(first) error = {err:#}"));
        assert!(
            first.created && first.link.kind == "macvlan" && first.link.parent == parent && first.link.mac == req.mac && first.link.mtu == req.mtu && first.link.up,
            "LinkEnsureMacvlan(first) = {first:?}, want created bridge macvlan on {parent}"
        );
        let second = admin.link_ensure_macvlan(&req).unwrap_or_else(|err| panic!("LinkEnsureMacvlan(second) error = {err:#}"));
        assert!(!second.created, "LinkEnsureMacvlan(second) Created = true, want reuse");
        let bad = PluginControlNetMacvlanRequest { mac: "02:11:22:33:44:66".into(), ..req.clone() };
        let result = admin.link_ensure_macvlan(&bad);
        assert!(
            result.as_ref().is_err_and(|err| format!("{err:#}").contains("mac is")),
            "LinkEnsureMacvlan(mismatched MAC) = {:?}, want mismatch rejection",
            result.map(|r| r.created).map_err(|err| format!("{err:#}"))
        );
    });
}

/// Go TestPluginControlNetSetGSOLinuxIntegration.
#[test]
#[ignore = "root: creates a dummy link in a network namespace of its own"]
fn root_plugin_control_net_set_gso() {
    itest::in_new_netns(|| {
        let name = itest::integration_link_name("fgs");
        let mut cleanup = itest::LinkCleanup::default();
        cleanup.add(&name);
        let admin = LinuxPluginControlNetAdmin::default();
        admin
            .link_ensure_dummy(&PluginControlNetDummyRequest { name: name.clone(), mtu: 1492, up: true, ..Default::default() })
            .unwrap_or_else(|err| panic!("LinkEnsureDummy({name}) error = {err:#}"));
        let info = admin
            .link_set_gso(&PluginControlNetGSORequest { interface: name.clone(), max_size: 1492, max_segs: 1, ..Default::default() })
            .unwrap_or_else(|err| panic!("LinkSetGSO({name}) error = {err:#}"));
        assert!(info.gso_max_size == 1492 && info.gso_max_segs == 1, "LinkSetGSO({name}) info = {info:?}, want max_size=1492 max_segs=1");
    });
}

/// Go TestPluginControlNetAddrReplaceIdempotentLinuxIntegration: replacing
/// an address the link already has sends no netlink address update.
#[test]
#[ignore = "root: creates a dummy link in a network namespace of its own"]
fn root_plugin_control_net_addr_replace_idempotent() {
    itest::in_new_netns(|| {
        let name = itest::integration_link_name("fwai");
        let mut cleanup = itest::LinkCleanup::default();
        cleanup.add(&name);
        itest::add_dummy(&name, 1500);
        let admin = LinuxPluginControlNetAdmin::default();
        admin.link_set_up(&name, true).unwrap_or_else(|err| panic!("set address idempotency link up: {err:#}"));
        let request = PluginControlNetAddrRequest { interface: name.clone(), cidr: "192.0.2.31/24".into(), ..Default::default() };
        admin.addr_replace(&request).unwrap_or_else(|err| panic!("initial AddrReplace() error = {err:#}"));
        let link = itest::must_link(&name);

        let (tx, mut updates) = tokio::sync::mpsc::channel(16);
        let subscription = netlink::subscribe::addr_subscribe_with_options(tx, netlink::subscribe::SubscribeOptions::default())
            .unwrap_or_else(|err| panic!("subscribe address updates: {err:#}"));
        admin.addr_replace(&request).unwrap_or_else(|err| panic!("unchanged AddrReplace() error = {err:#}"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
        while std::time::Instant::now() < deadline {
            match updates.try_recv() {
                Ok(update) => assert!(
                    !(update.link_index == link.attrs.index && update.link_address.to_string() == request.cidr),
                    "unchanged AddrReplace emitted netlink update: {update:?}"
                ),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
            }
        }
        subscription.close();
    });
}
