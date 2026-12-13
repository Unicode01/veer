//! Port of the parts of dataplane_perf_linux_test.go the kernel plugin
//! pipeline tests (group 4d) use: the forwarding topology
//! (`setupDataplanePerfTopology`, `seedDataplanePerfNeighbors`, the MAC
//! readers, `runDataplanePerfPing`, `setDataplanePerfIPv4ForwardingForTest`),
//! the echo backend and the steady TCP client of its helper process
//! (`startDataplanePerfBackend`, `runDataplanePerfClientBenchmarkRaw`), and
//! the probes those tests borrow from kernel_xdp_fullnat_integration_linux_test.go
//! (`runXDPFullNATIntegrationProbe`, TCP, with egress_nat_integration_linux_test.go's
//! backend and client helpers), kernel_tc_ipv6_integration_linux_test.go
//! (`seedTCIPv6IntegrationNeighbors`, `runTCIPv6IntegrationProbePorts`)
//! and plugin_runtime_test.go (`compileBPFObjectFromSource`), and the TC
//! runtime wrapper and packet_observer helpers of
//! kernel_runtime_plugin_pipeline_linux_test.go that group 4e's flow cache
//! tests use too (`Tc`, `copyPacketObserverPluginForPipelineTest`,
//! `setPipelineAttachInterfacesForTest`).
//!
//! The topology is Go's: two named network namespaces (client and
//! backend), each joined to the test's namespace by a veth pair, the host
//! routing between them with IPv4 forwarding on. Go ran its socket helpers
//! as processes under `ip netns exec`; here they run on a thread that
//! entered the named namespace (`setns`), which is where their sockets
//! live. The tests are root tests: they run inside the test-box wrapper
//! (docs/riir/CONVENTIONS.md section 6), whose private /run/netns holds the
//! named namespaces.
//!
//! Dropped against Go: the tcpdump captures Go's full-NAT probe printed on
//! failure (diagnostics only, no check reads them).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Go `dataplanePerfFrontAddr` and the other topology addresses.
pub const DATAPLANE_PERF_FRONT_ADDR: &str = "198.18.0.1";
pub const DATAPLANE_PERF_CLIENT_ADDR: &str = "198.18.0.2";
pub const DATAPLANE_PERF_BACKEND_HOST: &str = "198.19.0.1";
pub const DATAPLANE_PERF_BACKEND_ADDR: &str = "198.19.0.2";
pub const DATAPLANE_PERF_FRONT_PORT: i64 = 10000;
pub const DATAPLANE_PERF_BACKEND_PORT: i64 = 20000;

/// Go `tcIPv6IntegrationFrontAddr` and the other IPv6 addresses.
pub const TC_IPV6_INTEGRATION_FRONT_ADDR: &str = "2001:db8:1::1";
pub const TC_IPV6_INTEGRATION_CLIENT_ADDR: &str = "2001:db8:1::2";
pub const TC_IPV6_INTEGRATION_BACKEND_HOST: &str = "2001:db8:2::1";
pub const TC_IPV6_INTEGRATION_BACKEND_ADDR: &str = "2001:db8:2::2";
pub const TC_IPV6_INTEGRATION_FRONT_PORT: i64 = 16000;
pub const TC_IPV6_INTEGRATION_BACKEND_PORT: i64 = 26000;

/// Go `egressNATProbePayload` and `tcIPv6IntegrationPayload`.
const EGRESS_NAT_PROBE_PAYLOAD: &[u8] = b"egress-nat-probe";
const TC_IPV6_INTEGRATION_PAYLOAD: &[u8] = b"forward-tc-ipv6";

/// Go `dataplanePerfTXQLenEnv`, `dataplanePerfOffloadsEnv` and
/// `dataplanePerfDefaultTXQLen`.
const DATAPLANE_PERF_TXQLEN_ENV: &str = "FORWARD_PERF_TXQLEN";
const DATAPLANE_PERF_OFFLOADS_ENV: &str = "FORWARD_PERF_DISABLE_OFFLOADS";
const DATAPLANE_PERF_DEFAULT_TXQLEN: i64 = 10000;

/// Go `runDataplanePerfCmd`: runs a command, ignoring how it ends.
pub fn run_dataplane_perf_cmd(args: &[&str]) {
    let _ = Command::new(args[0]).args(&args[1..]).output();
}

/// Go `mustRunDataplanePerfCmd`.
pub fn must_run_dataplane_perf_cmd(args: &[&str]) {
    let output = Command::new(args[0]).args(&args[1..]).output().unwrap_or_else(|err| panic!("{}: {err}", args.join(" ")));
    assert!(
        output.status.success(),
        "{}: {}\n{}{}",
        args.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Go `truncateIfName`.
pub fn truncate_if_name(name: String) -> String {
    let mut name = name;
    name.truncate(15);
    name
}

fn read_proc_file(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|err| panic!("read {path}: {err}"))
}

/// Go `dataplanePerfTopology`; dropping it does Go's cleanups: IPv4
/// forwarding back to what it was, then the links and namespaces deleted.
#[derive(Debug)]
pub struct DataplanePerfTopology {
    pub client_ns: String,
    pub backend_ns: String,
    pub client_host_if: String,
    pub client_ns_if: String,
    pub backend_host_if: String,
    pub backend_ns_if: String,
    original_ip_forward: String,
}

impl DataplanePerfTopology {
    fn cleanup(&self) {
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.client_host_if]);
        run_dataplane_perf_cmd(&["ip", "link", "del", &self.backend_host_if]);
        run_dataplane_perf_cmd(&["ip", "netns", "del", &self.client_ns]);
        run_dataplane_perf_cmd(&["ip", "netns", "del", &self.backend_ns]);
    }
}

impl Drop for DataplanePerfTopology {
    fn drop(&mut self) {
        if !self.original_ip_forward.is_empty() {
            let setting = format!("net.ipv4.ip_forward={}", self.original_ip_forward);
            match Command::new("sysctl").args(["-w", &setting]).output() {
                Ok(output) if output.status.success() => {}
                other => eprintln!("dataplane perf: restore {setting} failed: {other:?}"),
            }
        }
        self.cleanup();
    }
}

/// Go `setupDataplanePerfTopology`.
pub fn setup_dataplane_perf_topology() -> DataplanePerfTopology {
    let suffix = (std::process::id() % 100000).to_string();
    let mut topology = DataplanePerfTopology {
        client_ns: format!("fwpc{suffix}"),
        backend_ns: format!("fwpb{suffix}"),
        client_host_if: truncate_if_name(format!("fwch{suffix}")),
        client_ns_if: truncate_if_name(format!("fwcn{suffix}")),
        backend_host_if: truncate_if_name(format!("fwbh{suffix}")),
        backend_ns_if: truncate_if_name(format!("fwbn{suffix}")),
        original_ip_forward: String::new(),
    };
    topology.cleanup();

    // The host routes between the namespaces, as a router does. Without
    // IPv4 forwarding the TC core's FIB lookups fail and every packet takes
    // the bpf_redirect_neigh fallback, which a router never runs on.
    topology.original_ip_forward = read_proc_file("/proc/sys/net/ipv4/ip_forward").trim().to_string();
    must_run_dataplane_perf_cmd(&["sysctl", "-w", "net.ipv4.ip_forward=1"]);

    let t = &topology;
    must_run_dataplane_perf_cmd(&["ip", "netns", "add", &t.client_ns]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "add", &t.backend_ns]);
    must_run_dataplane_perf_cmd(&["ip", "link", "add", &t.client_host_if, "type", "veth", "peer", "name", &t.client_ns_if]);
    must_run_dataplane_perf_cmd(&["ip", "link", "add", &t.backend_host_if, "type", "veth", "peer", "name", &t.backend_ns_if]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.client_ns_if, "netns", &t.client_ns]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.backend_ns_if, "netns", &t.backend_ns]);
    apply_dataplane_perf_topology_txqlen(t);

    must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{DATAPLANE_PERF_FRONT_ADDR}/24"), "dev", &t.client_host_if]);
    must_run_dataplane_perf_cmd(&["ip", "addr", "add", &format!("{DATAPLANE_PERF_BACKEND_HOST}/24"), "dev", &t.backend_host_if]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.client_host_if, "up"]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", &t.backend_host_if, "up"]);

    for (ns, nsif, addr, gateway) in [
        (&t.client_ns, &t.client_ns_if, DATAPLANE_PERF_CLIENT_ADDR, DATAPLANE_PERF_FRONT_ADDR),
        (&t.backend_ns, &t.backend_ns_if, DATAPLANE_PERF_BACKEND_ADDR, DATAPLANE_PERF_BACKEND_HOST),
    ] {
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "addr", "add", &format!("{addr}/24"), "dev", nsif]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "link", "set", nsif, "up"]);
        must_run_dataplane_perf_cmd(&["ip", "netns", "exec", ns, "ip", "route", "replace", "default", "via", gateway, "dev", nsif]);
    }
    if dataplane_perf_disable_offloads() {
        best_effort_disable_dataplane_perf_offloads(t);
        restore_dataplane_perf_topology_gro(t);
    } else {
        eprintln!("dataplane perf: keeping veth offloads enabled");
    }
    topology
}

/// Go `applyDataplanePerfTopologyTXQLen`.
fn apply_dataplane_perf_topology_txqlen(t: &DataplanePerfTopology) {
    let txqlen = std::env::var(DATAPLANE_PERF_TXQLEN_ENV).ok().and_then(|raw| raw.trim().parse::<i64>().ok()).unwrap_or(DATAPLANE_PERF_DEFAULT_TXQLEN);
    if txqlen <= 0 {
        return;
    }
    let value = txqlen.to_string();
    must_run_dataplane_perf_cmd(&["ip", "link", "set", "dev", &t.client_host_if, "txqueuelen", &value]);
    must_run_dataplane_perf_cmd(&["ip", "link", "set", "dev", &t.backend_host_if, "txqueuelen", &value]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ip", "link", "set", "dev", &t.client_ns_if, "txqueuelen", &value]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ip", "link", "set", "dev", &t.backend_ns_if, "txqueuelen", &value]);
}

/// Go `dataplanePerfDisableOffloads`.
pub fn dataplane_perf_disable_offloads() -> bool {
    matches!(std::env::var(DATAPLANE_PERF_OFFLOADS_ENV).unwrap_or_default().trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

/// Go `bestEffortDisableDataplanePerfOffloads`.
fn best_effort_disable_dataplane_perf_offloads(t: &DataplanePerfTopology) {
    best_effort_disable_dataplane_perf_offloads_on(&t.client_host_if, &t.backend_host_if, (&t.client_ns, &t.client_ns_if), (&t.backend_ns, &t.backend_ns_if));
}

/// Go `bestEffortDisableDataplanePerfOffloads` on the links of another
/// topology (Go passed a `dataplanePerfTopology` made of its names): the
/// two host-side links and the two (namespace, link) peers.
pub fn best_effort_disable_dataplane_perf_offloads_on(client_host_if: &str, backend_host_if: &str, client: (&str, &str), backend: (&str, &str)) {
    let disable = |prefix: &[&str], ifname: &str| {
        for feature in ["rx", "tx", "sg", "tso", "ufo", "gso", "gro", "lro"] {
            let mut args: Vec<&str> = prefix.to_vec();
            args.extend(["-K", ifname, feature, "off"]);
            run_dataplane_perf_cmd(&args);
        }
    };
    disable(&["ethtool"], client_host_if);
    disable(&["ethtool"], backend_host_if);
    disable(&["ip", "netns", "exec", client.0, "ethtool"], client.1);
    disable(&["ip", "netns", "exec", backend.0, "ethtool"], backend.1);
}

/// Go `restoreDataplanePerfTopologyGRO`: veth XDP redirect needs GRO on the
/// namespace-side peers.
fn restore_dataplane_perf_topology_gro(t: &DataplanePerfTopology) {
    run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ethtool", "-K", &t.client_ns_if, "gro", "on"]);
    run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ethtool", "-K", &t.backend_ns_if, "gro", "on"]);
}

/// Go `mustReadDataplanePerfNetnsMAC`.
pub fn must_read_dataplane_perf_netns_mac(netns: &str, ifname: &str) -> String {
    let output = Command::new("ip")
        .args(["netns", "exec", netns, "cat", &format!("/sys/class/net/{ifname}/address")])
        .output()
        .unwrap_or_else(|err| panic!("read MAC for {netns}/{ifname}: {err}"));
    assert!(output.status.success(), "read MAC for {netns}/{ifname}: {}", String::from_utf8_lossy(&output.stderr));
    let mac = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert!(!mac.is_empty(), "read MAC for {netns}/{ifname}: empty address");
    mac
}

/// Go `mustReadHostInterfaceMAC`.
pub fn must_read_host_interface_mac(ifname: &str) -> String {
    let mac = read_proc_file(&format!("/sys/class/net/{ifname}/address")).trim().to_string();
    assert!(!mac.is_empty(), "read host MAC for {ifname}: empty address");
    mac
}

/// Go `seedDataplanePerfNeighbors`.
pub fn seed_dataplane_perf_neighbors(t: &DataplanePerfTopology) {
    must_run_dataplane_perf_cmd(&["ip", "route", "replace", &format!("{DATAPLANE_PERF_BACKEND_ADDR}/32"), "dev", &t.backend_host_if, "src", DATAPLANE_PERF_BACKEND_HOST]);
    must_run_dataplane_perf_cmd(&["ip", "route", "replace", &format!("{DATAPLANE_PERF_CLIENT_ADDR}/32"), "dev", &t.client_host_if, "src", DATAPLANE_PERF_FRONT_ADDR]);
    run_dataplane_perf_cmd(&["ip", "neigh", "del", DATAPLANE_PERF_BACKEND_ADDR, "dev", &t.backend_host_if]);
    run_dataplane_perf_cmd(&["ip", "neigh", "del", DATAPLANE_PERF_CLIENT_ADDR, "dev", &t.client_host_if]);
    let backend_mac = must_read_dataplane_perf_netns_mac(&t.backend_ns, &t.backend_ns_if);
    let client_mac = must_read_dataplane_perf_netns_mac(&t.client_ns, &t.client_ns_if);
    must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", DATAPLANE_PERF_BACKEND_ADDR, "lladdr", &backend_mac, "dev", &t.backend_host_if, "nud", "permanent"]);
    must_run_dataplane_perf_cmd(&["ip", "neigh", "replace", DATAPLANE_PERF_CLIENT_ADDR, "lladdr", &client_mac, "dev", &t.client_host_if, "nud", "permanent"]);
}

/// Go `seedTCIPv6IntegrationNeighbors`.
pub fn seed_tc_ipv6_integration_neighbors(t: &DataplanePerfTopology) {
    let cidr = |addr: &str, bits: u8| format!("{addr}/{bits}");
    must_run_dataplane_perf_cmd(&["ip", "-6", "addr", "replace", &cidr(TC_IPV6_INTEGRATION_FRONT_ADDR, 64), "dev", &t.client_host_if, "nodad"]);
    must_run_dataplane_perf_cmd(&["ip", "-6", "addr", "replace", &cidr(TC_IPV6_INTEGRATION_BACKEND_HOST, 64), "dev", &t.backend_host_if, "nodad"]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ip", "-6", "addr", "replace", &cidr(TC_IPV6_INTEGRATION_CLIENT_ADDR, 64), "dev", &t.client_ns_if, "nodad"]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ip", "-6", "addr", "replace", &cidr(TC_IPV6_INTEGRATION_BACKEND_ADDR, 64), "dev", &t.backend_ns_if, "nodad"]);

    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ip", "-6", "route", "replace", "default", "via", TC_IPV6_INTEGRATION_FRONT_ADDR, "dev", &t.client_ns_if]);
    must_run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ip", "-6", "route", "replace", "default", "via", TC_IPV6_INTEGRATION_BACKEND_HOST, "dev", &t.backend_ns_if]);
    must_run_dataplane_perf_cmd(&["ip", "-6", "route", "replace", &cidr(TC_IPV6_INTEGRATION_BACKEND_ADDR, 128), "dev", &t.backend_host_if]);
    must_run_dataplane_perf_cmd(&["ip", "-6", "route", "replace", &cidr(TC_IPV6_INTEGRATION_CLIENT_ADDR, 128), "dev", &t.client_host_if]);

    run_dataplane_perf_cmd(&["ip", "-6", "neigh", "del", TC_IPV6_INTEGRATION_BACKEND_ADDR, "dev", &t.backend_host_if]);
    run_dataplane_perf_cmd(&["ip", "-6", "neigh", "del", TC_IPV6_INTEGRATION_CLIENT_ADDR, "dev", &t.client_host_if]);
    run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.client_ns, "ip", "-6", "neigh", "del", TC_IPV6_INTEGRATION_FRONT_ADDR, "dev", &t.client_ns_if]);
    run_dataplane_perf_cmd(&["ip", "netns", "exec", &t.backend_ns, "ip", "-6", "neigh", "del", TC_IPV6_INTEGRATION_BACKEND_HOST, "dev", &t.backend_ns_if]);

    let backend_mac = must_read_dataplane_perf_netns_mac(&t.backend_ns, &t.backend_ns_if);
    let client_mac = must_read_dataplane_perf_netns_mac(&t.client_ns, &t.client_ns_if);
    let client_host_mac = must_read_host_interface_mac(&t.client_host_if);
    let backend_host_mac = must_read_host_interface_mac(&t.backend_host_if);
    must_run_dataplane_perf_cmd(&["ip", "-6", "neigh", "replace", TC_IPV6_INTEGRATION_BACKEND_ADDR, "lladdr", &backend_mac, "dev", &t.backend_host_if, "nud", "permanent"]);
    must_run_dataplane_perf_cmd(&["ip", "-6", "neigh", "replace", TC_IPV6_INTEGRATION_CLIENT_ADDR, "lladdr", &client_mac, "dev", &t.client_host_if, "nud", "permanent"]);
    must_run_dataplane_perf_cmd(&[
        "ip", "netns", "exec", &t.client_ns, "ip", "-6", "neigh", "replace", TC_IPV6_INTEGRATION_FRONT_ADDR, "lladdr", &client_host_mac, "dev", &t.client_ns_if, "nud", "permanent",
    ]);
    must_run_dataplane_perf_cmd(&[
        "ip", "netns", "exec", &t.backend_ns, "ip", "-6", "neigh", "replace", TC_IPV6_INTEGRATION_BACKEND_HOST, "lladdr", &backend_host_mac, "dev", &t.backend_ns_if, "nud", "permanent",
    ]);
}

/// Go `runDataplanePerfPing`: one ping from `netns`; Err carries the output.
pub fn run_dataplane_perf_ping(netns: &str, target: &str) -> Result<String, String> {
    match Command::new("ip").args(["netns", "exec", netns, "ping", "-c", "1", "-W", "2", target]).output() {
        Ok(output) => {
            let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            if output.status.success() {
                Ok(text)
            } else {
                Err(format!("{}: {text}", output.status))
            }
        }
        Err(err) => Err(err.to_string()),
    }
}

/// Go `setDataplanePerfProcFilesForTest`'s restore: writes the files' old
/// contents back, the last first, when dropped.
pub struct ProcFilesRestore(Vec<(String, Vec<u8>)>);

impl Drop for ProcFilesRestore {
    fn drop(&mut self) {
        for (path, data) in self.0.iter().rev() {
            if let Err(err) = std::fs::write(path, data) {
                eprintln!("restore {path} failed: {err}");
            }
        }
    }
}

/// Go `setDataplanePerfProcFilesForTest`.
pub fn set_dataplane_perf_proc_files_for_test(paths: &[String], value: &str) -> ProcFilesRestore {
    let mut originals = Vec::new();
    for path in paths {
        let path = path.trim();
        if path.is_empty() {
            continue;
        }
        let original = match std::fs::read(path) {
            Ok(data) => data,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => panic!("read {path}: {err}"),
        };
        std::fs::write(path, format!("{value}\n")).unwrap_or_else(|err| panic!("write {path}: {err}"));
        originals.push((path.to_string(), original));
    }
    ProcFilesRestore(originals)
}

/// Go `setDataplanePerfIPv4ForwardingForTest`.
pub fn set_dataplane_perf_ipv4_forwarding_for_test(t: &DataplanePerfTopology, value: &str) -> ProcFilesRestore {
    let mut paths: Vec<String> =
        ["/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv4/conf/all/forwarding", "/proc/sys/net/ipv4/conf/default/forwarding"].iter().map(|path| path.to_string()).collect();
    for ifname in [&t.client_host_if, &t.backend_host_if] {
        if !ifname.trim().is_empty() {
            paths.push(format!("/proc/sys/net/ipv4/conf/{ifname}/forwarding"));
        }
    }
    set_dataplane_perf_proc_files_for_test(&paths, value)
}

/// Runs `f` on a new thread inside the named network namespace `name`
/// (/run/netns/<name>); the sockets it creates live there.
pub fn in_named_netns<T: Send>(name: &str, f: impl FnOnce() -> T + Send) -> T {
    let ns = veer_sys::netlink::netns::get_from_name(name).unwrap_or_else(|err| panic!("open netns {name}: {err:#}"));
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                veer_sys::netlink::netns::set(&ns).unwrap_or_else(|err| panic!("enter netns: {err:#}"));
                f()
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Like [`in_named_netns`], on a thread that outlives the call.
pub fn spawn_in_named_netns<T: Send + 'static>(name: &str, f: impl FnOnce() -> T + Send + 'static) -> JoinHandle<T> {
    let ns = veer_sys::netlink::netns::get_from_name(name).unwrap_or_else(|err| panic!("open netns {name}: {err:#}"));
    std::thread::spawn(move || {
        veer_sys::netlink::netns::set(&ns).unwrap_or_else(|err| panic!("enter netns: {err:#}"));
        f()
    })
}

/// Accepts one connection before `deadline`, giving up early once `stop`
/// is set.
fn accept_until(ln: &TcpListener, deadline: Instant, stop: &AtomicBool) -> Result<(TcpStream, SocketAddr), String> {
    ln.set_nonblocking(true).map_err(|err| err.to_string())?;
    loop {
        match ln.accept() {
            Ok((conn, peer)) => {
                conn.set_nonblocking(false).map_err(|err| err.to_string())?;
                return Ok((conn, peer));
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::SeqCst) {
                    return Err("stopped before a connection arrived".into());
                }
                if Instant::now() >= deadline {
                    return Err("accept: i/o timeout".into());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(format!("accept: {err}")),
        }
    }
}

fn set_conn_deadline(conn: &TcpStream, timeout: Duration) {
    let _ = conn.set_read_timeout(Some(timeout));
    let _ = conn.set_write_timeout(Some(timeout));
}

/// A one-shot backend helper: listens in a namespace, reports ready, serves
/// one connection; `join` returns what it observed.
struct OneShotBackend<T> {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Result<T, String>>>,
}

impl<T: Send + 'static> OneShotBackend<T> {
    fn start(netns: &str, listen: String, serve: impl FnOnce(TcpStream, SocketAddr) -> Result<T, String> + Send + 'static) -> OneShotBackend<T> {
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let thread_stop = stop.clone();
        let handle = spawn_in_named_netns(netns, move || {
            let ln = match TcpListener::bind(&listen) {
                Ok(ln) => ln,
                Err(err) => {
                    let message = format!("listen {listen}: {err}");
                    let _ = ready_tx.send(Err(message.clone()));
                    return Err(message);
                }
            };
            let _ = ready_tx.send(Ok(()));
            let (conn, peer) = accept_until(&ln, Instant::now() + Duration::from_secs(10), &thread_stop)?;
            drop(ln);
            set_conn_deadline(&conn, Duration::from_secs(10));
            serve(conn, peer)
        });
        match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => {}
            Ok(Err(err)) => panic!("backend helper ready: {err}"),
            Err(_) => panic!("backend helper ready timeout"),
        }
        OneShotBackend { stop, handle: Some(handle) }
    }

    /// Go `waitForEgressNATHelperExit`: the helper's result.
    fn join(mut self) -> Result<T, String> {
        let handle = self.handle.take().unwrap();
        handle.join().unwrap_or_else(|_| Err("backend helper panicked".into()))
    }
}

impl<T> Drop for OneShotBackend<T> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Go `runXDPFullNATIntegrationProbe` (TCP): a TCP exchange from the client
/// namespace to front:`front_port` that the rule forwards to the backend's
/// `backend_port`; returns the source address the backend saw (Go's
/// observed-peer file, "host" format).
pub fn run_xdp_fullnat_integration_probe(t: &DataplanePerfTopology, proto: &str, front_port: i64, backend_port: i64) -> String {
    assert_eq!(proto, "tcp", "the Rust port of runXDPFullNATIntegrationProbe drives TCP only");
    let backend_target = format!("{DATAPLANE_PERF_BACKEND_ADDR}:{backend_port}");
    let client_target: SocketAddr = format!("{DATAPLANE_PERF_FRONT_ADDR}:{front_port}").parse().unwrap();
    // Go runEgressNATBackendHelper (tcp4): the peer's host, then one read
    // echoed back.
    let backend = OneShotBackend::start(&t.backend_ns, backend_target, |mut conn, peer| {
        let observed = peer.ip().to_string();
        let mut buf = [0u8; 128];
        let n = conn.read(&mut buf).map_err(|err| format!("read: {err}"))?;
        conn.write_all(&buf[..n]).map_err(|err| format!("write: {err}"))?;
        Ok(observed)
    });
    // Go runEgressNATClientHelper (tcp4).
    let client = in_named_netns(&t.client_ns, move || -> Result<(), String> {
        let mut conn = TcpStream::connect_timeout(&client_target, Duration::from_secs(10)).map_err(|err| format!("dial {client_target}: {err}"))?;
        set_conn_deadline(&conn, Duration::from_secs(10));
        conn.write_all(EGRESS_NAT_PROBE_PAYLOAD).map_err(|err| format!("write: {err}"))?;
        let mut buf = vec![0u8; EGRESS_NAT_PROBE_PAYLOAD.len()];
        conn.read_exact(&mut buf).map_err(|err| format!("read: {err}"))?;
        if buf != EGRESS_NAT_PROBE_PAYLOAD {
            return Err(format!("tcp echo mismatch: got {:?} want {:?}", String::from_utf8_lossy(&buf), String::from_utf8_lossy(EGRESS_NAT_PROBE_PAYLOAD)));
        }
        Ok(())
    });
    if let Err(err) = client {
        drop(backend);
        panic!("{proto} XDP full-NAT client helper failed: {err}");
    }
    match backend.join() {
        Ok(observed) => observed.trim().to_string(),
        Err(err) => panic!("{proto} backend helper failed: {err}"),
    }
}

/// Go `runTCIPv6IntegrationProbePorts` (TCP): the payload echoed through
/// the rule from the client namespace to the backend.
pub fn run_tc_ipv6_integration_probe_ports(t: &DataplanePerfTopology, proto: &str, front_port: i64, backend_port: i64) -> Result<(), String> {
    assert_eq!(proto, "tcp", "the Rust port of runTCIPv6IntegrationProbePorts drives TCP only");
    let listen = format!("[{TC_IPV6_INTEGRATION_BACKEND_ADDR}]:{backend_port}");
    let target: SocketAddr = format!("[{TC_IPV6_INTEGRATION_FRONT_ADDR}]:{front_port}").parse().unwrap();
    // Go runTCIPv6IntegrationBackendHelper (tcp6).
    let backend = OneShotBackend::start(&t.backend_ns, listen, |mut conn, _| {
        let mut buf = vec![0u8; TC_IPV6_INTEGRATION_PAYLOAD.len()];
        conn.read_exact(&mut buf).map_err(|err| format!("read: {err}"))?;
        if buf != TC_IPV6_INTEGRATION_PAYLOAD {
            return Err(format!("tcp backend payload mismatch: got {:?}", String::from_utf8_lossy(&buf)));
        }
        conn.write_all(&buf).map_err(|err| format!("write: {err}"))
    });
    // Go runTCIPv6IntegrationClientHelper (tcp6).
    let client = in_named_netns(&t.client_ns, move || -> Result<(), String> {
        let mut conn = TcpStream::connect_timeout(&target, Duration::from_secs(5)).map_err(|err| format!("dial {target}: {err}"))?;
        set_conn_deadline(&conn, Duration::from_secs(10));
        conn.write_all(TC_IPV6_INTEGRATION_PAYLOAD).map_err(|err| format!("write: {err}"))?;
        let mut buf = vec![0u8; TC_IPV6_INTEGRATION_PAYLOAD.len()];
        conn.read_exact(&mut buf).map_err(|err| format!("read: {err}"))?;
        if buf != TC_IPV6_INTEGRATION_PAYLOAD {
            return Err(format!("tcp client payload mismatch: got {:?}", String::from_utf8_lossy(&buf)));
        }
        Ok(())
    });
    // Go stops the backend helper with SIGTERM whatever it did.
    match client {
        Ok(()) => {
            let backend_result = backend.join();
            if let Err(err) = backend_result {
                eprintln!("IPv6 backend helper: {err}");
            }
            Ok(())
        }
        Err(err) => {
            drop(backend);
            Err(format!("{proto} client helper failed: {err}"))
        }
    }
}

/// Go `startDataplanePerfBackend` (TCP echo mode): an echo server at the
/// backend address in the backend namespace; stopped when dropped (Go's
/// `stopDataplanePerfHelper`). `logs` holds what Go's helper wrote to
/// stderr.
pub struct DataplanePerfBackend {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    pub logs: Arc<Mutex<String>>,
}

impl DataplanePerfBackend {
    pub fn logs(&self) -> String {
        self.logs.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }
}

impl Drop for DataplanePerfBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub fn start_dataplane_perf_backend(t: &DataplanePerfTopology) -> DataplanePerfBackend {
    start_tcp_echo_backend(&t.backend_ns, &format!("{DATAPLANE_PERF_BACKEND_ADDR}:{DATAPLANE_PERF_BACKEND_PORT}"))
}

/// The echo server of [`start_dataplane_perf_backend`] at `listen` in
/// `namespace`.
pub fn start_tcp_echo_backend(namespace: &str, listen: &str) -> DataplanePerfBackend {
    let stop = Arc::new(AtomicBool::new(false));
    let logs = Arc::new(Mutex::new(String::new()));
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let (thread_stop, thread_logs) = (stop.clone(), logs.clone());
    let listen = listen.to_string();
    let handle = spawn_in_named_netns(namespace, move || {
        let ln = match TcpListener::bind(&listen).and_then(|ln| ln.set_nonblocking(true).map(|_| ln)) {
            Ok(ln) => ln,
            Err(err) => {
                let _ = ready_tx.send(Err(format!("listen {listen}: {err}")));
                return;
            }
        };
        let _ = ready_tx.send(Ok(()));
        while !thread_stop.load(Ordering::SeqCst) {
            match ln.accept() {
                Ok((conn, peer)) => {
                    let logs = thread_logs.clone();
                    let stop = thread_stop.clone();
                    std::thread::spawn(move || {
                        // Go runDataplanePerfBackendTCPEcho.
                        let _ = conn.set_nonblocking(false);
                        let _ = conn.set_nodelay(true);
                        let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut conn = conn;
                        let mut buf = vec![0u8; 4 << 10];
                        loop {
                            match conn.read(&mut buf) {
                                Ok(0) => return,
                                Ok(n) => {
                                    if let Err(err) = conn.write_all(&buf[..n]) {
                                        logs.lock().unwrap().push_str(&format!("backend tcp echo {peer}: {err}\n"));
                                        return;
                                    }
                                }
                                Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                                    if stop.load(Ordering::SeqCst) {
                                        return;
                                    }
                                }
                                Err(err) => {
                                    logs.lock().unwrap().push_str(&format!("backend tcp echo {peer}: {err}\n"));
                                    return;
                                }
                            }
                        }
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                Err(err) => {
                    thread_logs.lock().unwrap().push_str(&format!("accept: {err}\n"));
                    return;
                }
            }
        }
    });
    match ready_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(())) => {}
        Ok(Err(err)) => panic!("backend helper ready: {err}"),
        Err(_) => panic!("backend helper ready timeout"),
    }
    DataplanePerfBackend { stop, handle: Some(handle), logs }
}

/// Go `dataplanePerfClientResult` (the tests read the payload; the rest
/// shows in failure messages).
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct DataplanePerfClientResult {
    pub connections: i64,
    pub payload_bytes: i64,
    pub elapsed: Duration,
}

/// Go `runDataplanePerfClientBenchmarkRaw` with `steadySeconds` > 0 (TCP
/// echo, Go's `runDataplanePerfSteadyClient`): `connections` connections to
/// the front address from the client namespace, `concurrency` of them
/// echoing `bytes_per_conn` in `io_chunk_bytes` pieces (at most 4 KiB)
/// until `steady_seconds` have passed.
pub fn run_dataplane_perf_client_benchmark_raw(
    client_ns: &str,
    connections: i64,
    concurrency: i64,
    bytes_per_conn: i64,
    io_chunk_bytes: i64,
    steady_seconds: i64,
) -> Result<DataplanePerfClientResult, String> {
    assert!(steady_seconds > 0, "the Rust port of runDataplanePerfClientBenchmarkRaw runs the steady client only");
    if connections <= 0 {
        return Err("steady connections must be greater than 0".into());
    }
    if bytes_per_conn <= 0 {
        return Err("steady chunk bytes must be greater than 0".into());
    }
    let active = concurrency.clamp(1, connections) as usize;
    let io_chunk = if io_chunk_bytes <= 0 { 16 << 10 } else { io_chunk_bytes };
    let (deadline, idle) = (Duration::from_secs(120), Duration::from_secs(10));
    let duration = Duration::from_secs(steady_seconds as u64);
    let target: SocketAddr = format!("{DATAPLANE_PERF_FRONT_ADDR}:{DATAPLANE_PERF_FRONT_PORT}").parse().unwrap();
    in_named_netns(client_ns, move || {
        let payload_len = io_chunk.min(bytes_per_conn).min(4 << 10) as usize;
        let payload: Vec<u8> = b"forward-perf-".iter().copied().cycle().take(payload_len).collect();
        let mut conns = Vec::new();
        for _ in 0..connections {
            let conn = TcpStream::connect_timeout(&target, Duration::from_secs(5)).map_err(|err| format!("dial {target}: {err}"))?;
            let _ = conn.set_nodelay(true);
            conns.push(conn);
        }
        let start = Instant::now();
        let stop_at = start + duration;
        let total = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let workers: Vec<JoinHandle<Result<(), String>>> = conns[..active]
            .iter()
            .map(|conn| {
                let mut conn = conn.try_clone().expect("clone connection");
                let (payload, total) = (payload.clone(), total.clone());
                std::thread::spawn(move || {
                    let mut read_buf = vec![0u8; payload.len()];
                    loop {
                        let now = Instant::now();
                        if now >= stop_at {
                            return Ok(());
                        }
                        let step_deadline = idle.min(stop_at - now).max(Duration::from_secs(1)).min(deadline);
                        set_conn_deadline(&conn, step_deadline);
                        let mut remaining = bytes_per_conn;
                        while remaining > 0 {
                            let step = io_chunk.min(remaining).min(payload.len() as i64) as usize;
                            conn.write_all(&payload[..step]).map_err(|err| format!("write: {err}"))?;
                            conn.read_exact(&mut read_buf[..step]).map_err(|err| format!("read: {err}"))?;
                            if read_buf[..step] != payload[..step] {
                                return Err("steady echo payload mismatch".into());
                            }
                            remaining -= step as i64;
                        }
                        total.fetch_add(bytes_per_conn, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        let mut first_err = None;
        for worker in workers {
            if let Err(err) = worker.join().unwrap_or_else(|_| Err("steady client worker panicked".into())) {
                first_err.get_or_insert(err);
            }
        }
        drop(conns);
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(DataplanePerfClientResult { connections, payload_bytes: total.load(Ordering::SeqCst), elapsed: start.elapsed() })
    })
}

/// Go `compileBPFObjectFromSource`: `clang -O2 -target bpf` and, when
/// llvm-strip is there, `llvm-strip -g`. Go skips the test without clang or
/// when the compile fails; this returns false then (the caller returns),
/// and panics instead when `VEER_TEST_REQUIRE_CLANG=1` so a run on a host
/// that has clang cannot pass by skipping.
pub fn compile_bpf_object_from_source(source_path: &std::path::Path, object_path: &std::path::Path) -> bool {
    compile_bpf_object_with_flags(source_path, object_path, &["-O2", "-target", "bpf", &format!("-D__TARGET_ARCH_{}", test_bpf_target_arch())])
}

/// `clang <flags> -c <source> -o <object>` and `llvm-strip -g`, skipping
/// like [`compile_bpf_object_from_source`] (group 4f compiles the firewall
/// plugin with its build.sh flags).
pub fn compile_bpf_object_with_flags(source_path: &std::path::Path, object_path: &std::path::Path, flags: &[&str]) -> bool {
    let skip = |message: String| {
        if std::env::var("VEER_TEST_REQUIRE_CLANG").as_deref() == Ok("1") {
            panic!("{message}");
        }
        eprintln!("skipped: {message}");
        false
    };
    let output = Command::new("clang")
        .args(flags)
        .arg("-c")
        .arg(source_path)
        .arg("-o")
        .arg(object_path)
        .output();
    match output {
        Ok(output) if output.status.success() => {}
        Ok(output) => return skip(format!("compile test bpf object: {}: {}", output.status, String::from_utf8_lossy(&output.stderr).trim())),
        Err(err) => return skip(format!("clang unavailable: {err}")),
    }
    if let Ok(output) = Command::new("llvm-strip").arg("-g").arg(object_path).output() {
        if !output.status.success() {
            eprintln!("strip test bpf object skipped: {}", String::from_utf8_lossy(&output.stderr).trim());
        }
    }
    true
}

/// Go `testBPFTargetArch`.
pub fn test_bpf_target_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "arm" => "arm",
        "riscv64" => "riscv",
        "s390x" => "s390",
        "powerpc64" => "powerpc",
        _ => "x86",
    }
}

// ---- the TC runtime and packet_observer helpers of
// kernel_runtime_plugin_pipeline_linux_test.go, shared with group 4e's
// flow cache tests ----

/// Go `dataplanePerfPluginSourceEnv`.
pub const DATAPLANE_PERF_PLUGIN_SOURCE_ENV: &str = "FORWARD_PERF_PLUGIN_SOURCE_DIR";

/// A TC runtime closed when dropped (Go's `defer rt.Close()`).
pub struct Tc(pub crate::kernel_runtime_linux::LinuxKernelRuleRuntime);

impl Tc {
    /// Go `newTCKernelRuleRuntime(cfg)`.
    pub fn new(cfg: &crate::model::Config) -> Tc {
        Tc(crate::kernel_runtime_linux::new_tc_kernel_rule_runtime(Some(cfg)))
    }

    /// Go `rt.coll`.
    pub fn coll(&self) -> Arc<veer_ebpf::Collection> {
        self.0.state.lock().coll.clone().expect("rt.coll = nil")
    }

    /// Go `rt.attachmentMode`.
    pub fn mode(&self) -> crate::kernel_runtime_linux::KernelTCAttachmentProgramMode {
        self.0.state.lock().attachment_mode
    }

    /// Go `rt.pluginPipelineLoaded`.
    pub fn loaded(&self) -> Vec<crate::plugin_dataplane_linux::LoadedPluginObjectRef> {
        self.0.state.lock().plugin_pipeline_loaded.clone()
    }

    pub fn attachment_count(&self) -> usize {
        self.0.state.lock().attachments.len()
    }

    /// Go `rt.attachments` (copies).
    pub fn attachments(&self) -> Vec<crate::kernel_runtime_linux::KernelAttachment> {
        self.0.state.lock().attachments.clone()
    }

    /// Go `rt.PluginSnapshot().stateFor(id)`.
    pub fn state_for(&self, id: &str) -> Option<crate::model::PluginRuntimeState> {
        self.0.plugin_snapshot().state_for(id)
    }
}

impl std::ops::Deref for Tc {
    type Target = crate::kernel_runtime_linux::LinuxKernelRuleRuntime;
    fn deref(&self) -> &crate::kernel_runtime_linux::LinuxKernelRuleRuntime {
        &self.0
    }
}

impl Drop for Tc {
    fn drop(&mut self) {
        if let Err(err) = crate::kernel_runtime::KernelRuleRuntime::close(&self.0) {
            eprintln!("close tc runtime: {err:#}");
        }
    }
}

/// Go `pluginsEnabledTestConfig(&Config{PluginsEnabledSetting: &enabled,
/// PluginsDataplaneSetting: &enabled, PluginsDir: root})`.
pub fn pipeline_cfg(plugins_root: &std::path::Path) -> crate::model::Config {
    crate::plugin_control_runtime::test_support::plugins_enabled_test_config(crate::model::Config {
        plugins_enabled_setting: Some(Box::new(true)),
        plugins_dataplane_setting: Some(Box::new(true)),
        plugins_dir: plugins_root.to_string_lossy().into_owned(),
        ..Default::default()
    })
}

/// Go `packetObserverPluginSourceDirForPipelineTest`.
pub fn packet_observer_source_dir() -> std::path::PathBuf {
    match std::env::var(DATAPLANE_PERF_PLUGIN_SOURCE_ENV) {
        Ok(dir) if !dir.trim().is_empty() => std::path::PathBuf::from(dir.trim()),
        _ => crate::plugin_integration_test_support::bundled_plugins_source_dir().join("packet_observer"),
    }
}

/// Go `copyPacketObserverPluginForPipelineTest`.
pub fn copy_packet_observer_plugin(plugins_root: &std::path::Path) -> std::path::PathBuf {
    use crate::plugin_integration_test_support::copy_dir_for_test;
    let source = packet_observer_source_dir();
    let include = source.parent().map(|parent| parent.join("include")).unwrap_or_default();
    if include.is_dir() {
        copy_dir_for_test(&include, &plugins_root.join("include"));
    }
    let dir = plugins_root.join("packet_observer");
    copy_dir_for_test(&source, &dir);
    dir
}

/// Go `editPipelineAttachForTest`: rewrites control.register.pipeline_attach
/// in a plugin's manifest.
pub fn edit_pipeline_attach(plugin_dir: &std::path::Path, edit: impl FnOnce(&mut Vec<serde_json::Value>) -> bool) {
    let path = plugin_dir.join("plugin.json");
    let data = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("ReadFile({}) error = {err}", path.display()));
    let mut manifest: serde_json::Value = serde_json::from_str(&data).unwrap_or_else(|err| panic!("decode {}: {err}", path.display()));
    let entries = manifest.pointer_mut("/control/register/pipeline_attach").and_then(|value| value.as_array_mut());
    let mut empty = Vec::new();
    let entries = entries.unwrap_or(&mut empty);
    assert!(edit(entries), "{} declares no pipeline attachment to edit", path.display());
    let encoded = serde_json::to_string_pretty(&manifest).unwrap();
    std::fs::write(&path, format!("{encoded}\n")).unwrap_or_else(|err| panic!("WriteFile({}) error = {err}", path.display()));
}

/// Go `setPipelineAttachInterfacesForTest`.
pub fn set_pipeline_attach_interfaces(plugin_dir: &std::path::Path, names: &[&str]) {
    edit_pipeline_attach(plugin_dir, |entries| match entries.first_mut().and_then(|entry| entry.as_object_mut()) {
        Some(entry) => {
            entry.insert("interfaces".into(), serde_json::json!(names));
            true
        }
        None => false,
    });
}

/// Sets (or, with `None`, removes) `flow_cache` on the first
/// pipeline_attach entry. Not in Go.
pub fn set_pipeline_attach_flow_cache(plugin_dir: &std::path::Path, flow_cache: Option<&str>) {
    edit_pipeline_attach(plugin_dir, |entries| match entries.first_mut().and_then(|entry| entry.as_object_mut()) {
        Some(entry) => {
            match flow_cache {
                Some(value) => entry.insert("flow_cache".into(), serde_json::json!(value)),
                None => entry.remove("flow_cache"),
            };
            true
        }
        None => false,
    });
}
