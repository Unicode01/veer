use super::*;

#[test]
fn mirrors_match_the_c_layouts() {
    assert_eq!((std::mem::size_of::<KernelDropKey>(), std::mem::size_of::<KernelDropValue>()), (24, 56));
}

#[test]
fn the_program_gets_its_settings() {
    if EMBEDDED_DROP_WATCH_OBJECT.is_empty() {
        eprintln!("no embedded drop watch object: skipped");
        return;
    }
    let layout = KernelLayout { offsets: vec![("drop_watch_skb_dev", 16), ("drop_watch_net_inum", 144)], reasons: HashMap::new() };
    let spec = drop_watch_spec(Some(&layout), 0xf000_0000, true).unwrap();
    let value = |spec: &CollectionSpec, name: &str| u32::from_ne_bytes(spec.variable_value(name).unwrap().try_into().unwrap());
    assert_eq!((value(&spec, REASON_SETTING), value(&spec, "drop_watch_fields"), value(&spec, "drop_watch_netns")), (1, 1, 0xf000_0000));
    assert_eq!((value(&spec, "drop_watch_skb_dev"), value(&spec, "drop_watch_net_inum")), (16, 144));
    let spec = drop_watch_spec(None, 1, false).unwrap();
    assert_eq!((value(&spec, REASON_SETTING), value(&spec, "drop_watch_fields"), value(&spec, "drop_watch_netns")), (0, 0, 0));
    for (map, key, value) in [(COUNTS_MAP, 24, 56), (TOTALS_MAP, 4, 8)] {
        let map = spec.map(map).unwrap();
        assert_eq!((map.key_size, map.value_size), (key, value));
    }
    assert!(spec.program(PROGRAM).is_some());
}

/// Sends `count` UDP datagrams of 100 bytes to `target`, where nobody
/// listens.
fn send_udp(netns: &str, target: &str, count: usize) {
    let target: std::net::SocketAddr = target.parse().unwrap();
    crate::dataplane_perf_test_support::in_named_netns(netns, move || {
        let any: std::net::SocketAddr = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap();
        let socket = std::net::UdpSocket::bind(any).unwrap();
        for _ in 0..count {
            // Not connected, so refusals of earlier ones do not stop it.
            socket.send_to(&[0x5a; 100], target).unwrap();
        }
    });
    std::thread::sleep(std::time::Duration::from_millis(200));
}

/// `mov r1, 0; mov r2, 0; call bpf_redirect; exit`: how a plugin ends a
/// packet the module took over (veer_tc_consumed).
fn redirect_to_nowhere() -> veer_ebpf::Program {
    use veer_ebpf::asm::Instruction;
    let instructions = vec![Instruction::mov64_imm(1, 0), Instruction::mov64_imm(2, 0), Instruction::call(23), Instruction::exit()];
    let spec = veer_ebpf::ProgramSpec::new("to_nowhere", veer_ebpf::ProgramType::SCHED_CLS, veer_ebpf::AttachType::NONE, instructions, "GPL");
    veer_ebpf::Program::new(&spec).unwrap()
}

/// Packets dropped at different places are counted where, why and on which
/// interface they were dropped; those of another namespace only as a number.
#[test]
#[ignore = "root: watches the kernel's drops with the namespaces of the wrapper"]
fn root_drop_watch_says_why_packets_are_dropped() {
    use crate::dataplane_perf_test_support::{must_run_dataplane_perf_cmd as run, setup_dataplane_perf_topology, DATAPLANE_PERF_CLIENT_ADDR, DATAPLANE_PERF_FRONT_ADDR};
    use serde_json::Value;

    let t = setup_dataplane_perf_topology();
    let lan = t.client_host_if.as_str();
    run(&["ip", "addr", "add", "2001:db8:77::1/64", "dev", lan, "nodad"]);
    run(&["ip", "netns", "exec", &t.client_ns, "ip", "addr", "add", "2001:db8:77::2/64", "dev", &t.client_ns_if, "nodad"]);
    run(&["tc", "qdisc", "add", "dev", lan, "clsact"]);
    run(&["tc", "filter", "add", "dev", lan, "ingress", "protocol", "ip", "flower", "ip_proto", "udp", "dst_port", "7002", "action", "drop"]);

    let watch = crate::drop_watch::DropWatch::default();
    let started = std::time::Instant::now();
    let view = watch.start(60).unwrap();
    eprintln!("the watch began in {:?}", started.elapsed());
    assert_eq!((view["state"].as_str(), view["has_packets"].as_bool()), (Some("running"), Some(true)), "{view}");
    let has_reasons = view["has_reasons"].as_bool().unwrap();

    send_udp(&t.client_ns, &format!("{DATAPLANE_PERF_FRONT_ADDR}:7001"), 5);
    send_udp(&t.client_ns, "[2001:db8:77::1]:7001", 6);
    send_udp(&t.client_ns, &format!("{DATAPLANE_PERF_FRONT_ADDR}:7002"), 7);
    send_udp(&t.client_ns, "127.0.0.1:7001", 8);
    let program = redirect_to_nowhere();
    let ifindex = veer_sys::netlink::link_by_name(lan).unwrap().attrs.index;
    let options = veer_ebpf::link::TcxOptions { interface: ifindex, program: &program, attach: veer_ebpf::AttachType::TCX_INGRESS, anchor: None, expected_revision: 0 };
    let taken = match veer_ebpf::link::attach_tcx(&options) {
        Ok(_link) => {
            send_udp(&t.client_ns, &format!("{DATAPLANE_PERF_FRONT_ADDR}:7003"), 9);
            9
        }
        Err(err) => {
            eprintln!("no tcx here ({err}): the packets a program takes are not tried");
            0
        }
    };

    let started = std::time::Instant::now();
    let view = watch.stop();
    eprintln!("the report took {:?}: {view:#}", started.elapsed());
    assert_eq!((view["state"].as_str(), view.get("error")), (Some("finished"), None));
    let entries = view["entries"].as_array().unwrap();
    let to_port = |port: u64, protocol: &str| -> Value {
        let found: Vec<&Value> = entries.iter().filter(|e| e["example"]["destination_port"] == port && e["protocol"] == protocol && e["interface"] == lan).collect();
        assert_eq!(found.len(), 1, "{protocol} port {port}: {view:#}");
        found[0].clone()
    };
    // What a program takes this way went to the kernel module where that is
    // loaded, and nowhere without it.
    let module = std::path::Path::new("/sys/module/veer_kfuncs").exists();
    let handed_over = view["handed_over"].as_u64().unwrap();
    assert!(if module { handed_over >= taken } else { handed_over == 0 }, "the module is loaded: {module}; {view:#}");
    assert!(!module || entries.iter().all(|e| e["example"]["destination_port"] != 7003), "{view:#}");
    for (port, protocol, packets, function, reason, length) in [
        (7001, "IPv4", 5, "udp4", "NO_SOCKET", 0),
        (7001, "IPv6", 6, "udp6", "NO_SOCKET", 0),
        (7002, "IPv4", 7, "", "TC_INGRESS", 128),
        (7003, "IPv4", taken, "skb_do_redirect", "NOT_SPECIFIED", 0),
    ] {
        if packets == 0 || (port == 7003 && module) {
            continue;
        }
        let entry = to_port(port, protocol);
        assert_eq!((entry["packets"].as_u64(), entry["transport"].as_str()), (Some(packets), Some("UDP")), "{entry:#}");
        assert!(entry["function"].as_str().is_some_and(|name| !name.is_empty() && name.contains(function)), "{entry:#}");
        if has_reasons {
            assert_eq!(entry["reason"], reason, "{entry:#}");
        }
        if length != 0 {
            assert_eq!((entry["example"]["length"].as_u64(), entry["bytes"].as_u64()), (Some(length), Some(length * packets)), "{entry:#}");
        }
        let source = if protocol == "IPv4" { DATAPLANE_PERF_CLIENT_ADDR } else { "2001:db8:77::2" };
        assert_eq!(entry["example"]["source"], source, "{entry:#}");
    }
    assert!(view["other_namespaces"].as_u64().unwrap() >= 8, "{view:#}");
    // Nothing is left behind: a new watch begins at zero.
    let view = watch.start(1).unwrap();
    assert!(view["packets"].as_u64().unwrap() < 5, "{view:#}");
    watch.stop();
}
