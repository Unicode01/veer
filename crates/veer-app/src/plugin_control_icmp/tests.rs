use std::sync::{Arc, Mutex};
use std::time::Duration;

use veer_icmp::{Probe, SocketKind};

use super::*;
use crate::model::{Config, LoadedPlugin, PluginControl, PluginNetAccess};
use crate::plugin_control_runtime::test_support::{plugins_enabled_test_config, runtime_test_host};
use crate::plugin_control_runtime::{new_plugin_control_manager, PluginControlControllers, PluginControlManager};
use crate::plugin_control_script::test_engine::run_test_js;

struct Closer(Arc<PluginControlManager>);

impl Drop for Closer {
    fn drop(&mut self) {
        let _ = self.0.close_runtime();
    }
}

/// Records the requests and answers every probe after 250 us, except
/// those of sequence 2.
#[derive(Default)]
struct FakeTransport {
    calls: Mutex<Vec<(String, Request)>>,
}

impl PluginControlICMPTransport for FakeTransport {
    fn ping(&self, namespace: &str, req: &Request) -> Result<Outcome> {
        self.calls.lock().unwrap().push((namespace.to_string(), req.clone()));
        let probes = (1..=req.count)
            .map(|seq| if seq == 2 { Probe { seq, ..Probe::default() } } else { Probe { seq, rtt: Some(Duration::from_micros(250)), bytes: 8 + req.size, error: None } })
            .collect();
        Ok(Outcome { socket: SocketKind::Raw, local: req.local, probes, error: None })
    }
}

fn plugin(permissions: &[&str], access: Vec<PluginNetAccess>) -> LoadedPlugin {
    LoadedPlugin {
        plugin_manifest_id: "icmp_probe".to_string(),
        plugin_manifest__control: Some(Box::new(PluginControl {
            main: "control.js".to_string(),
            permissions: permissions.iter().map(|value| value.to_string()).collect(),
            net_access: access.into(),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn icmp_access(interfaces: &[&str], cidrs: &[&str]) -> PluginNetAccess {
    PluginNetAccess {
        interfaces: interfaces.iter().map(|value| value.to_string()).collect(),
        operations: vec!["icmp".to_string()].into(),
        remote_cidrs: cidrs.iter().map(|value| value.to_string()).collect(),
        ..Default::default()
    }
}

fn runtime(transport: Arc<FakeTransport>) -> Arc<PluginControlManager> {
    let rt = new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), PluginControlControllers::default()).unwrap();
    *rt.ext.icmp_transport.lock() = Some(transport);
    rt
}

#[test]
fn ping_needs_the_permission_and_net_access() {
    let transport = Arc::new(FakeTransport::default());
    let rt = runtime(transport.clone());
    let _closer = Closer(rt.clone());
    let call = r#"net.icmp.ping({interface: "wan0", remote_ip: "198.51.100.1"})"#;
    let host = runtime_test_host(&rt, &plugin(&["net.udp"], vec![icmp_access(&["wan*"], &[])]), false);
    let err = run_test_js(&host, call).unwrap_err();
    assert!(err.contains("permission net.icmp is required"), "{err}");
    let host = runtime_test_host(&rt, &plugin(&["net.icmp"], vec![icmp_access(&["lan*"], &[])]), false);
    let err = run_test_js(&host, call).unwrap_err();
    assert!(err.contains("net.icmp.ping: net_access operation icmp on interface wan0 is not declared"), "{err}");
    let host = runtime_test_host(&rt, &plugin(&["net.icmp"], vec![icmp_access(&["wan*"], &["203.0.113.0/24"])]), false);
    let err = run_test_js(&host, call).unwrap_err();
    assert!(err.contains("net.icmp.ping: network endpoint access icmp on interface wan0 for 198.51.100.1 is outside remote_cidrs"), "{err}");
    let err = run_test_js(&host, r#"net.icmp.ping({interface: "wan0", remote_ip: "203.0.113.9", netns: "other"})"#).unwrap_err();
    assert!(err.contains("net.icmp.ping") && err.contains("namespace"), "{err}");
    assert!(transport.calls.lock().unwrap().is_empty());
}

#[test]
fn ping_checks_the_request() {
    let transport = Arc::new(FakeTransport::default());
    let rt = runtime(transport.clone());
    let _closer = Closer(rt.clone());
    let host = runtime_test_host(&rt, &plugin(&["net.icmp"], vec![icmp_access(&["wan*"], &[])]), false);
    let cases = [
        (r#"{remote_ip: "198.51.100.1"}"#, "interface is required"),
        (r#"{interface: "wan0"}"#, "remote_ip is required"),
        (r#"{interface: "wan0", remote_ip: "nope"}"#, "remote_ip must be a valid IP address"),
        (r#"{interface: "wan0", remote_ip: "198.51.100.1", count: 0}"#, "net.icmp.ping count must be between 1 and 10"),
        (r#"{interface: "wan0", remote_ip: "198.51.100.1", size: 4000}"#, "net.icmp.ping size must be between 8 and 1400"),
        (r#"{interface: "wan0", remote_ip: "ff02::2"}"#, "net.icmp.ping remote_ip must be a unicast address"),
        (r#"{interface: "wan0", remote_ip: "198.51.100.1", count: 10, interval_ms: 4000}"#, "net.icmp.ping: (count - 1) * interval_ms + timeout_ms is 37000 ms, more than 30000"),
    ];
    for (request, want) in cases {
        let err = run_test_js(&host, &format!("net.icmp.ping({request})")).unwrap_err();
        assert!(err.contains(want), "{request}: {err}");
    }
    assert!(transport.calls.lock().unwrap().is_empty());
}

#[test]
fn ping_answers_every_probe() {
    let transport = Arc::new(FakeTransport::default());
    let rt = runtime(transport.clone());
    let _closer = Closer(rt.clone());
    let host = runtime_test_host(&rt, &plugin(&["net.icmp"], vec![icmp_access(&["wan*"], &["2001:db8::/32"])]), false);
    let got = run_test_js(&host, r#"net.icmp.ping({interface: "wan1", remote_ip: "2001:db8::1", local_ip: "2001:db8::2", count: 3, interval_ms: 20, timeout_ms: 300, size: 24, ttl: 3})"#)
        .unwrap()
        .json
        .expect("a JSON result");
    let text = String::from_utf8(veer_gocompat::json::marshal(&got).unwrap()).unwrap();
    assert_eq!(
        text,
        concat!(
            r#"{"count":3,"family":"ipv6","interface":"wan1","local_ip":"2001:db8::2","lost":1,"namespace":"host","probes":["#,
            r#"{"bytes":32,"received":true,"rtt_us":250,"seq":1},{"received":false,"seq":2},{"bytes":32,"received":true,"rtt_us":250,"seq":3}],"#,
            r#""received":2,"remote_ip":"2001:db8::1","rtt_avg_us":250,"rtt_max_us":250,"rtt_min_us":250,"sent":3,"socket":"raw"}"#
        )
    );
    let calls = transport.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    let (namespace, req) = &calls[0];
    assert_eq!(namespace, "host");
    assert_eq!((req.count, req.interval, req.timeout, req.size, req.ttl), (3, Duration::from_millis(20), Duration::from_millis(300), 24, Some(3)));
}

#[test]
fn the_worker_serves_ping_only_with_the_system_transport() {
    let rt = runtime(Arc::new(FakeTransport::default()));
    let _closer = Closer(rt.clone());
    assert!(!rt.native_worker_local_methods().iter().any(|method| method == "net.icmp.ping"));
    *rt.ext.icmp_transport.lock() = Some(new_plugin_control_icmp_transport());
    let served = rt.native_worker_local_methods().iter().any(|method| method == "net.icmp.ping");
    assert_eq!(served, cfg!(target_os = "linux"));
}

/// Probes through the system transport in named namespaces joined by a
/// veth pair: IPv4, IPv6, link-local IPv6, a silent address, a source
/// address, the raw socket fallback, and two raw sockets probing at once
/// (each counts only its own replies).
#[cfg(target_os = "linux")]
#[test]
#[ignore = "root: named network namespaces (run in the test box's namespace wrapper with a private /run/netns)"]
fn root_icmp_ping_in_named_namespaces() {
    use std::process::Command;
    let ip = |args: &[&str]| {
        let out = Command::new("ip").args(args).output().expect("run ip");
        assert!(out.status.success(), "ip {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let suffix = format!("{:x}", std::process::id());
    let (a, b) = (format!("vicmpa{suffix}"), format!("vicmpb{suffix}"));
    struct Cleanup(Vec<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for namespace in &self.0 {
                let _ = std::process::Command::new("ip").args(["netns", "del", namespace]).status();
            }
        }
    }
    ip(&["netns", "add", &a]);
    ip(&["netns", "add", &b]);
    let _cleanup = Cleanup(vec![a.clone(), b.clone()]);
    ip(&["-n", &a, "link", "add", "va", "type", "veth", "peer", "name", "vb", "netns", &b]);
    for (namespace, link, v4, v6) in [(&a, "va", "192.0.2.1/24", "2001:db8:1::1/64"), (&b, "vb", "192.0.2.2/24", "2001:db8:1::2/64")] {
        ip(&["-n", namespace, "link", "set", "lo", "up"]);
        ip(&["-n", namespace, "addr", "add", v4, "dev", link]);
        ip(&["-n", namespace, "addr", "add", v6, "dev", link, "nodad"]);
        ip(&["-n", namespace, "link", "set", link, "up"]);
    }
    // vb's link-local address, once the kernel assigned it.
    let mut link_local = String::new();
    for _ in 0..50 {
        let out = ip(&["-n", &b, "-6", "-o", "addr", "show", "dev", "vb", "scope", "link"]);
        if let Some(addr) = out.split_whitespace().skip_while(|word| *word != "inet6").nth(1) {
            if !out.contains("tentative") {
                link_local = addr.split('/').next().unwrap().to_string();
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!link_local.is_empty(), "vb has no usable link-local address");
    let sysctl = |namespace: &str, value: &str| {
        let status = Command::new("ip").args(["netns", "exec", namespace, "sysctl", "-q", "-w", &format!("net.ipv4.ping_group_range={value}")]).status().unwrap();
        assert!(status.success());
    };
    let transport = SystemPluginControlICMPTransport;
    let request = |remote: &str, extra: Params| Request::new(&Params { remote: Some(remote.parse().unwrap()), interface: "va".into(), ..extra }).unwrap();
    let quick = || Params { count: Some(3), interval_ms: Some(10), timeout_ms: Some(1000), ..Params::default() };

    sysctl(&a, "0 2147483647");
    for remote in ["192.0.2.2", "2001:db8:1::2", link_local.as_str()] {
        let outcome = transport.ping(&a, &request(remote, quick())).unwrap();
        assert_eq!((outcome.socket, outcome.sent(), outcome.received()), (SocketKind::Datagram, 3, 3), "{remote}: {outcome:?}");
        assert!(outcome.probes.iter().all(|probe| probe.bytes == 64 && probe.rtt.is_some_and(|rtt| rtt < Duration::from_millis(500))), "{remote}: {outcome:?}");
    }
    let bound = transport.ping(&a, &request("192.0.2.2", Params { local: Some("192.0.2.1".parse().unwrap()), size: Some(200), ttl: Some(1), ..quick() })).unwrap();
    assert_eq!((bound.received(), bound.local), (3, Some("192.0.2.1".parse().unwrap())), "{bound:?}");
    assert!(bound.probes.iter().all(|probe| probe.bytes == 208), "{bound:?}");
    let silent = transport.ping(&a, &request("192.0.2.99", Params { count: Some(2), interval_ms: Some(10), timeout_ms: Some(300), ..Params::default() })).unwrap();
    assert_eq!((silent.sent(), silent.received()), (2, 0), "{silent:?}");
    // Not the plugin's interface: no route out of it.
    let elsewhere = Request::new(&Params { remote: Some("192.0.2.2".parse().unwrap()), interface: "lo".into(), timeout_ms: Some(300), ..Params::default() }).unwrap();
    let outcome = transport.ping(&a, &elsewhere).unwrap();
    assert_eq!(outcome.received(), 0, "{outcome:?}");
    assert!(format!("{:#}", transport.ping("vicmp-nosuch", &request("192.0.2.2", quick())).unwrap_err()).contains("vicmp-nosuch"));

    // ping_group_range leaves root out: the raw socket answers the same.
    sysctl(&a, "1 0");
    for remote in ["192.0.2.2", "2001:db8:1::2"] {
        let outcome = transport.ping(&a, &request(remote, quick())).unwrap();
        assert_eq!((outcome.socket, outcome.received()), (SocketKind::Raw, 3), "{remote}: {outcome:?}");
    }
    // Two raw sockets at once see each other's replies; each counts its own.
    let runs: Vec<Outcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| scope.spawn(|| transport.ping(&a, &request("192.0.2.2", Params { count: Some(8), interval_ms: Some(10), timeout_ms: Some(1000), ..Params::default() })).unwrap()))
            .collect();
        handles.into_iter().map(|handle| handle.join().unwrap()).collect()
    });
    for outcome in &runs {
        assert_eq!((outcome.socket, outcome.received()), (SocketKind::Raw, 8), "{outcome:?}");
        let seqs: Vec<u16> = outcome.probes.iter().filter(|probe| probe.rtt.is_some()).map(|probe| probe.seq).collect();
        assert_eq!(seqs, (1..=8).collect::<Vec<u16>>(), "{outcome:?}");
    }
    // The forced datagram socket is refused now.
    let err = veer_icmp_in(&a, || veer_icmp::ping_with(&request("192.0.2.2", quick()), veer_icmp::SocketChoice::Only(SocketKind::Datagram)));
    assert!(err.unwrap_err().contains("permission denied"));
}

#[cfg(target_os = "linux")]
fn veer_icmp_in<T: Send>(namespace: &str, f: impl Fn() -> std::result::Result<T, String> + Send + Sync) -> std::result::Result<T, String> {
    let mut out = None;
    crate::plugin_control_netns_linux::linux_plugin_run_in_namespace(namespace, &mut || {
        out = Some(f());
        Ok(())
    })
    .unwrap();
    out.unwrap()
}
