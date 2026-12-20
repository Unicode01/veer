//! Managed networks of a Proxmox VE host whose guests have `firewall=1`
//! (not in the Go tests). The links are made in the order and with the
//! settings of PVE::Network::tap_plug: IPv6 is off on every link but the
//! bridge, and the guest's own port is attached last.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags};

use super::*;
use crate::host_network::load_interface_infos;
use crate::managed_network_runtime::compile_managed_network_runtime;
use crate::managed_network_support::{managed_network_test_hook_guard, repair_managed_network_host_state, set_managed_network_test_hooks, ManagedNetworkTestHooks};
use crate::model::{IPv6Assignment, ManagedNetwork};

const IFF_TAP: u16 = 0x0002;
const IFF_NO_PI: u16 = 0x1000;

fn disable_ipv6(name: &str) {
    std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1").unwrap_or_else(|err| panic!("disable IPv6 on {name}: {err}"));
}

/// The guest's side of its port: frames the host sends to the guest.
struct GuestPort {
    frames: std::fs::File,
}

impl GuestPort {
    /// A KVM guest's tap, as QEMU holds it.
    fn tap(name: &str) -> GuestPort {
        let fd = rustix::fs::open("/dev/net/tun", OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()).expect("open /dev/net/tun");
        netlink::tun_set_iff_fd(fd.as_fd(), name, IFF_TAP | IFF_NO_PI).unwrap_or_else(|err| panic!("create {name}: {err}"));
        Self::created(name, fd)
    }

    /// A container's veth; its other end stands for the container's eth0.
    fn veth(name: &str) -> GuestPort {
        let peer = format!("{name}p");
        run(&["ip", "link", "add", name, "type", "veth", "peer", "name", &peer]);
        disable_ipv6(&peer);
        run(&["ip", "link", "set", &peer, "up"]);
        let (_, fd) = veer_netservice::open_packet_listener_socket(&peer, Duration::from_millis(50), &[]).expect("listen on the container's end");
        Self::created(name, fd)
    }

    fn created(name: &str, fd: OwnedFd) -> GuestPort {
        disable_ipv6(name);
        run(&["ip", "link", "set", name, "up", "promisc", "on"]);
        GuestPort { frames: fd.into() }
    }

    /// The source MAC and address of the next router advertisement.
    fn router(&mut self) -> (Vec<u8>, Ipv6Addr) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut frame = [0u8; 2048];
        while Instant::now() < deadline {
            match self.frames.read(&mut frame) {
                // Ethernet, IPv6, ICMPv6 router advertisement.
                Ok(n) if n > 54 && frame[12..14] == [0x86, 0xdd] && frame[20] == 58 && frame[54] == 134 => {
                    let address: [u8; 16] = frame[22..38].try_into().unwrap();
                    return (frame[6..12].to_vec(), address.into());
                }
                Ok(_) => {}
                Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => std::thread::sleep(Duration::from_millis(10)),
                Err(err) => panic!("read the guest's port: {err}"),
            }
        }
        panic!("the guest got no router advertisement");
    }

    /// Who answers the guest's ARP request for address, within a moment.
    fn who_has(&mut self, address: Ipv4Addr) -> BTreeSet<Vec<u8>> {
        const GUEST: [u8; 6] = [0xbc, 0x24, 0x11, 0x31, 0x53, 0xdb];
        let mut request = [&[0xff; 6][..], &GUEST, &[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1], &GUEST, &[10, 0, 0, 100], &[0; 6], &address.octets()].concat();
        request.resize(60, 0);
        self.frames.write_all(&request).expect("send the ARP request");
        self.arp(2, address)
    }

    /// The MACs that claim address in ARP packets of one kind.
    fn arp(&mut self, operation: u8, address: Ipv4Addr) -> BTreeSet<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_millis(400);
        let (mut frame, mut seen) = ([0u8; 2048], BTreeSet::new());
        while Instant::now() < deadline {
            match self.frames.read(&mut frame) {
                Ok(n) if n >= 42 && frame[12..14] == [0x08, 0x06] && frame[21] == operation && frame[28..32] == address.octets() => {
                    seen.insert(frame[22..28].to_vec());
                }
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        seen
    }
}

/// Makes the chain and calls between after each step of Proxmox VE: a link
/// event can make the daemon act at any of them.
fn plug_firewall_chain(port: &str, vmid: &str, bridge: &str, mut between: impl FnMut(&str)) {
    let (fwbr, fwln, fwpr) = (format!("fwbr{vmid}i0"), format!("fwln{vmid}i0"), format!("fwpr{vmid}p0"));
    between("the guest's port alone");
    run(&["ip", "link", "add", &fwbr, "type", "bridge"]);
    disable_ipv6(&fwbr);
    run(&["ip", "link", "set", &fwbr, "up"]);
    between("its firewall bridge");
    run(&["ip", "link", "add", &fwln, "type", "veth", "peer", "name", &fwpr]);
    disable_ipv6(&fwln);
    disable_ipv6(&fwpr);
    run(&["ip", "link", "set", &fwln, "up"]);
    run(&["ip", "link", "set", &fwpr, "up"]);
    between("the veth pair");
    run(&["ip", "link", "set", &fwpr, "master", bridge]);
    between("the bridge's port");
    run(&["ip", "link", "set", &fwln, "master", &fwbr]);
    run(&["ip", "link", "set", port, "master", &fwbr]);
    between("complete");
}

fn unplug_firewall_chain(vmid: &str) {
    remove_link(&format!("fwpr{vmid}p0"));
    remove_link(&format!("fwbr{vmid}i0"));
}

fn master_of(name: &str) -> String {
    let link = netlink::link_by_name(name).unwrap();
    if link.attrs.master_index <= 0 {
        return String::new();
    }
    netlink::link_by_index(link.attrs.master_index).unwrap().attrs.name
}

fn network() -> ManagedNetwork {
    ManagedNetwork {
        id: 1,
        name: "guests".into(),
        bridge_mode: "existing".into(),
        bridge: "vmbr0".into(),
        i_pv6_enabled: true,
        i_pv6_parent_interface: "vmbr0".into(),
        i_pv6_parent_prefix: "fd50:cafe::/48".into(),
        i_pv6_assignment_mode: "prefix_64".into(),
        enabled: true,
        ..Default::default()
    }
}

/// What the daemon plans for the links there are now: the assignment of each
/// guest by its port.
fn plan() -> BTreeMap<String, IPv6Assignment> {
    let compiled = compile_managed_network_runtime(&[network()], &[], &[], &load_interface_infos().unwrap());
    assert!(compiled.warnings.is_empty(), "{:?}", compiled.warnings);
    compiled.ipv6_assignments.into_iter().map(|item| (item.target_interface.clone(), item)).collect()
}

fn make_vmbr0() -> Link {
    let bridge = add_bridge("vmbr0");
    run(&["ip", "link", "set", "vmbr0", "address", "02:00:00:00:00:01"]);
    run(&["ip", "-6", "addr", "replace", "fe80::1/64", "dev", "vmbr0", "nodad"]);
    run(&["ip", "-6", "addr", "replace", "fd50:cafe::1/48", "dev", "vmbr0", "nodad"]);
    bridge
}

/// A container and a VM behind the firewall: their /64 routes go to vmbr0,
/// and the router they hear is vmbr0, not a link without IPv6. A VM that
/// restarts gets both back, also when the daemon looks while Proxmox VE is
/// still plugging it in.
#[test]
#[ignore = "root: links, routes and router advertisements in a network namespace of its own"]
fn root_pve_firewall_guests_get_routes_and_router_advertisements() {
    if crate::plugin_integration_test_support::run_in_isolated_netns(module_path!(), "root_pve_firewall_guests_get_routes_and_router_advertisements") {
        return;
    }
    plan_link_up("lo");
    let vmbr0 = make_vmbr0();
    let mac = netlink::link_by_name("vmbr0").unwrap().attrs.hardware_addr.unwrap().to_vec();
    let router = (mac, "fe80::1".parse::<Ipv6Addr>().unwrap());
    let mut container = GuestPort::veth("veth201i0");
    plug_firewall_chain("veth201i0", "201", "vmbr0", |_| {});
    let mut vm = GuestPort::tap("tap202i0");
    plug_firewall_chain("tap202i0", "202", "vmbr0", |_| {});

    let ops = Arc::new(new_linux_ipv6_assignment_net_ops());
    let rt = new_managed_ipv6_assignment_runtime(ops.clone());
    let apply = |when: &str| {
        let plan = plan();
        rt.reconcile(&plan.values().cloned().collect::<Vec<_>>()).unwrap_or_else(|err| panic!("reconcile, {when}: {err:#}"));
        plan
    };
    let both = apply("both guests running");
    assert_eq!(both.keys().collect::<Vec<_>>(), ["tap202i0", "veth201i0"]);
    for (port, item) in &both {
        assert!(routes_on(&vmbr0).contains_key(&item.assigned_prefix), "{port}: {} is not on vmbr0: {:?}", item.assigned_prefix, routes_on(&vmbr0));
    }
    assert_eq!(container.router(), router, "the container's router");
    assert_eq!(vm.router(), router, "the VM's router");
    for item in both.values() {
        // The advertisement is heard before the thread that sent it notes it.
        let status = || rt.snapshot_stats().get(&item.id).cloned().unwrap_or_default();
        let deadline = Instant::now() + Duration::from_secs(5);
        while status().runtime_status != "running" && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(status().runtime_status, "running", "{}: {}", item.target_interface, status().runtime_detail);
    }

    // The VM stops: its tap goes first, then the chain.
    drop(vm);
    let stopped = apply("the VM's tap is gone");
    assert!(stopped.contains_key("veth201i0") && !stopped.contains_key("tap202i0"));
    unplug_firewall_chain("202");
    apply("the VM is gone");
    assert!(!routes_on(&vmbr0).contains_key(&both["tap202i0"].assigned_prefix), "the stopped VM's route stayed");
    assert!(routes_on(&vmbr0).contains_key(&both["veth201i0"].assigned_prefix), "the container's route went with it");

    // It starts again, with a reload after every step.
    let mut vm = GuestPort::tap("tap202i0");
    plug_firewall_chain("tap202i0", "202", "vmbr0", |step| {
        apply(step);
    });
    let again = apply("the VM is back");
    let prefixes = |plan: &BTreeMap<String, IPv6Assignment>| plan.iter().map(|(port, item)| (port.clone(), item.assigned_prefix.clone())).collect::<Vec<_>>();
    assert_eq!(prefixes(&again), prefixes(&both));
    assert!(routes_on(&vmbr0).contains_key(&both["tap202i0"].assigned_prefix));
    assert_eq!(vm.router(), router, "the restarted VM's router");

    rt.reconcile(&[]).unwrap();
    for item in both.values() {
        assert!(!routes_on(&vmbr0).contains_key(&item.assigned_prefix), "{} stayed on vmbr0", item.assigned_prefix);
    }
    rt.close().unwrap();
}

/// A VLAN tag on a bridge that is not VLAN aware: the guests' bridge is
/// vmbr0v20, behind the firewall and without it.
#[test]
#[ignore = "root: links and routes in a network namespace of its own"]
fn root_pve_port_bridge_is_found_behind_the_firewall() {
    if crate::plugin_integration_test_support::run_in_isolated_netns(module_path!(), "root_pve_port_bridge_is_found_behind_the_firewall") {
        return;
    }
    let behind = |name: &str| {
        bridge_behind_port(&netlink::link_by_name(name).unwrap()).map(|bridge| bridge.map(|link| link.attrs.name).unwrap_or_default()).map_err(|err| format!("{err:#}"))
    };
    make_vmbr0();
    add_bridge("vmbr0v20");
    let _direct = GuestPort::tap("tap200i0");
    assert_eq!(behind("tap200i0").unwrap(), "", "a port without a bridge");
    run(&["ip", "link", "set", "tap200i0", "master", "vmbr0"]);
    assert_eq!(behind("tap200i0").unwrap(), "vmbr0");
    assert_eq!(behind("vmbr0").unwrap(), "");

    let _tagged = GuestPort::tap("tap203i0");
    plug_firewall_chain("tap203i0", "203", "vmbr0v20", |step| match step {
        "the guest's port alone" | "its firewall bridge" => assert_eq!(behind("tap203i0").unwrap(), "", "{step}"),
        "the veth pair" => assert!(behind("tap203i0").unwrap_err().contains("not connected to a bridge yet"), "{step}"),
        _ => assert_eq!(behind("tap203i0").unwrap(), "vmbr0v20", "{step}"),
    });
    assert_eq!(behind("fwpr203p0").unwrap(), "vmbr0v20");
    // Cut off from the host, nothing may be installed on the firewall bridge.
    run(&["ip", "link", "set", "fwpr203p0", "nomaster"]);
    assert!(behind("tap203i0").is_err());
    remove_link("fwpr203p0");
    assert!(behind("tap203i0").is_err());
}

/// Linux answers for the gateway on vmbr0 from the guest's firewall bridge
/// too, and a guest that believes it sends its IPv4 past Veer. Only vmbr0
/// answers once Veer is the gateway, for a guest that runs already (and is
/// told) and for one being plugged in.
#[test]
#[ignore = "root: links and addresses in a network namespace of its own"]
fn root_pve_firewall_bridges_do_not_answer_for_the_gateway() {
    if crate::plugin_integration_test_support::run_in_isolated_netns(module_path!(), "root_pve_firewall_bridges_do_not_answer_for_the_gateway") {
        return;
    }
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    // As on Debian. With a reverse path filter Linux does not answer on a
    // bridge without an address.
    run(&["sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"]);
    make_vmbr0();
    run(&["ip", "addr", "add", "10.0.0.1/24", "dev", "vmbr0"]);
    let mac = |name: &str| netlink::link_by_name(name).unwrap().attrs.hardware_addr.unwrap().to_vec();
    let only_vmbr0 = BTreeSet::from([mac("vmbr0")]);

    let mut running = GuestPort::tap("tap202i0");
    plug_firewall_chain("tap202i0", "202", "vmbr0", |_| {});
    assert!(running.who_has(GATEWAY).contains(&mac("fwbr202i0")), "what this is about");
    veer_netservice::set_guest_gateways(&BTreeMap::from([("vmbr0".to_string(), GATEWAY)])).unwrap();
    assert_eq!(running.arp(1, GATEWAY), only_vmbr0, "the announcement");
    assert_eq!(running.who_has(GATEWAY), only_vmbr0);

    let mut starting = GuestPort::tap("tap203i0");
    plug_firewall_chain("tap203i0", "203", "vmbr0", |step| {
        if step == "the bridge's port" {
            veer_netservice::note_guest_port("fwpr203p0", "vmbr0").unwrap();
        }
    });
    assert_eq!(starting.who_has(GATEWAY), only_vmbr0);

    // Bridges that are not Veer's stay as they are.
    veer_netservice::set_guest_gateways(&BTreeMap::new()).unwrap();
    let _other = GuestPort::tap("tap204i0");
    plug_firewall_chain("tap204i0", "204", "vmbr0", |step| {
        if step == "the bridge's port" {
            veer_netservice::note_guest_port("fwpr204p0", "vmbr0").unwrap();
        }
    });
    assert_eq!(std::fs::read_to_string("/proc/sys/net/ipv4/conf/fwbr204i0/arp_ignore").unwrap().trim(), "0");
}

/// The repair before every link change reload, while Proxmox VE plugs a
/// guest in: it leaves the guest's port alone, and puts the chain's end
/// back on the bridge when it lost it.
#[test]
#[ignore = "root: links in a network namespace of its own"]
fn root_pve_repair_leaves_a_starting_guest_to_proxmox() {
    if crate::plugin_integration_test_support::run_in_isolated_netns(module_path!(), "root_pve_repair_leaves_a_starting_guest_to_proxmox") {
        return;
    }
    let _guard = managed_network_test_hook_guard();
    let firewall = Arc::new(AtomicBool::new(true));
    let on = firewall.clone();
    set_managed_network_test_hooks(Some(ManagedNetworkTestHooks {
        load_managed_network_pve_configs: Some(Arc::new(move || {
            let firewall = if on.load(Ordering::SeqCst) { ",firewall=1" } else { "" };
            Ok(HashMap::from([("202".to_string(), format!("name: vm\nnet0: virtio=BC:24:11:31:53:DB,bridge=vmbr0{firewall}\n\n[before]\nnet0: virtio=BC:24:11:31:53:DB,bridge=vmbr0\n"))]))
        })),
        ..Default::default()
    }));
    let repair = || {
        let (result, err) = repair_managed_network_host_state(&[network()]);
        err.expect("repair");
        result.guest_links
    };
    make_vmbr0();
    let vm = GuestPort::tap("tap202i0");
    plug_firewall_chain("tap202i0", "202", "vmbr0", |step| {
        // Attaching the chain's end early only does what comes next.
        let want: &[&str] = if step == "the veth pair" { &["fwpr202p0->vmbr0"] } else { &[] };
        assert_eq!(repair(), want, "{step}");
        assert_ne!(master_of("tap202i0"), "vmbr0", "{step}");
    });
    assert_eq!((master_of("tap202i0").as_str(), master_of("fwpr202p0").as_str()), ("fwbr202i0", "vmbr0"));

    run(&["ip", "link", "set", "fwpr202p0", "nomaster"]);
    assert_eq!(repair(), ["fwpr202p0->vmbr0"]);
    assert_eq!((master_of("tap202i0").as_str(), master_of("fwpr202p0").as_str()), ("fwbr202i0", "vmbr0"));

    // The firewall turned off in the config: the running guest keeps its
    // chain, and the next start has none.
    firewall.store(false, Ordering::SeqCst);
    assert!(repair().is_empty());
    drop(vm);
    unplug_firewall_chain("202");
    let _vm = GuestPort::tap("tap202i0");
    assert_eq!(repair(), ["tap202i0->vmbr0"]);
}
