use super::*;
use crate::db::test_support::TempDir;

fn link(name: &str, ifindex: i32, kind: SteerKind) -> SteerLink {
    SteerLink { name: name.into(), ifindex, kind, ..Default::default() }
}

fn names(ports: &BTreeMap<String, bool>) -> Vec<(&str, bool)> {
    ports.iter().map(|(name, session)| (name.as_str(), *session)).collect()
}

fn output(interface: &str, output: &str) -> HookOutput {
    HookOutput { interface: interface.into(), output: output.into(), egress: true }
}

#[test]
fn ports_are_the_cards_under_the_interfaces() {
    let links = [
        link("br-lan", 1, SteerKind::Bridge),
        SteerLink { master: 1, ..link("lan1", 2, SteerKind::Card) },
        SteerLink { master: 1, ..link("lan2", 3, SteerKind::Card) },
        // A container on the bridge sends from its own CPU.
        SteerLink { master: 1, peer: 2, ..link("vethct", 4, SteerKind::Veth) },
        link("wan0", 5, SteerKind::Card),
        SteerLink { lower: 5, ..link("wan0.35", 6, SteerKind::Other) },
        SteerLink { peer: 8, ..link("vwan", 7, SteerKind::Veth) },
        SteerLink { peer: 7, ..link("vwanp", 8, SteerKind::Veth) },
        SteerLink { peer: 2, ..link("eth0", 9, SteerKind::Veth) },
        link("bond0", 10, SteerKind::Bond),
        SteerLink { master: 10, ..link("bp1", 11, SteerKind::Card) },
        link("tun0", 12, SteerKind::Other),
    ];
    let of = |interfaces: &[&str], outputs: &[HookOutput]| steered_ports(&links, &interfaces.iter().map(|name| name.to_string()).collect::<Vec<_>>(), outputs);
    assert_eq!(names(&of(&["br-lan", "wan0"], &[])), [("lan1", false), ("lan2", false), ("wan0", false)]);
    // The port under a session, through its VLAN; the boundary itself has
    // both ends here and is no uplink.
    assert_eq!(names(&of(&["br-lan", "vwan"], &[output("vwan", "wan0.35")])), [("lan1", false), ("lan2", false), ("wan0", true)]);
    assert_eq!(names(&of(&["wan0"], &[output("vwan", "wan0")])), [("wan0", true)]);
    assert_eq!(names(&of(&["eth0", "bond0", "tun0", "gone"], &[])), [("bp1", false), ("eth0", false)]);
}

#[test]
fn masks_follow_the_kernels_format() {
    let cpus = |text: &str| parse_cpu_list(text);
    assert_eq!(cpu_mask(&cpus("0-3\n")), "f");
    assert_eq!(cpu_mask(&cpus("0,2-3,33")), "2,0000000d");
    assert_eq!(cpu_mask(&cpus("")), "0");
    assert_eq!(plain_mask("00000000,0000000f\n"), "f");
    assert_eq!(plain_mask("00000002,0000000d"), plain_mask(&cpu_mask(&cpus("0,2-3,33"))));
    assert_eq!(plain_mask("0\n"), "");
}

/// A sysfs with cards of `queues` receive queues.
struct Sysfs {
    dir: TempDir,
}

impl Sysfs {
    fn new(online: &str, cards: &[(&str, usize)]) -> Sysfs {
        let sysfs = Sysfs { dir: TempDir::new() };
        let cpu = sysfs.dir.0.join("devices/system/cpu");
        std::fs::create_dir_all(&cpu).unwrap();
        std::fs::write(cpu.join("online"), online).unwrap();
        for (card, queues) in cards {
            for queue in 0..*queues {
                let path = sysfs.dir.0.join(format!("class/net/{card}/queues/rx-{queue}"));
                std::fs::create_dir_all(&path).unwrap();
                std::fs::write(path.join("rps_cpus"), "00000000\n").unwrap();
            }
        }
        sysfs
    }

    fn mask(&self, card: &str, queue: usize) -> PathBuf {
        self.dir.0.join(format!("class/net/{card}/queues/rx-{queue}/rps_cpus"))
    }

    fn read(&self, card: &str, queue: usize) -> String {
        plain_mask(&std::fs::read_to_string(self.mask(card, queue)).unwrap())
    }

    fn steering(&self, enabled: bool) -> ReceiveSteering {
        ReceiveSteering::new(enabled, &self.dir.0, self.dir.0.join("state/steering.json"))
    }
}

fn ports(items: &[(&str, bool)]) -> BTreeMap<String, bool> {
    items.iter().map(|(name, session)| (name.to_string(), *session)).collect()
}

fn states(steering: &ReceiveSteering) -> Vec<(String, String)> {
    steering.report().into_iter().map(|port| (port.interface, port.state)).collect()
}

#[test]
fn spreads_what_the_queues_cannot() {
    let sysfs = Sysfs::new("0-3\n", &[("one", 1), ("four", 4), ("pppoe", 4), ("two", 2), ("theirs", 1)]);
    std::fs::write(sysfs.mask("theirs", 0), "00000002\n").unwrap();
    let steering = sysfs.steering(true);
    steering.apply(&ports(&[("one", false), ("four", false), ("pppoe", true), ("two", false), ("theirs", false), ("gone", false)]));
    assert_eq!(
        states(&steering),
        [("four", STEERING_QUEUES), ("one", STEERING_ON), ("pppoe", STEERING_ON), ("theirs", STEERING_KEPT), ("two", STEERING_ON)].map(|(a, b)| (a.to_string(), b.to_string()))
    );
    assert_eq!((sysfs.read("one", 0), sysfs.read("two", 1), sysfs.read("pppoe", 3)), ("f".to_string(), "f".to_string(), "f".to_string()));
    assert_eq!((sysfs.read("four", 0), sysfs.read("theirs", 0)), (String::new(), "2".to_string()));
    // A port no longer used goes back, the others stay; the mask somebody
    // sets later is theirs.
    std::fs::write(sysfs.mask("two", 0), "1\n").unwrap();
    steering.apply(&ports(&[("one", false), ("two", false)]));
    assert_eq!((sysfs.read("pppoe", 0), sysfs.read("one", 0), sysfs.read("two", 0)), (String::new(), "f".to_string(), "1".to_string()));
    assert_eq!(steering.report()[1].state, STEERING_KEPT);
    steering.release();
    assert_eq!((sysfs.read("one", 0), sysfs.read("two", 0), sysfs.read("theirs", 0)), (String::new(), "1".to_string(), "2".to_string()));
    assert!(!sysfs.dir.0.join("state/steering.json").exists());
}

#[test]
fn the_next_start_knows_the_ports() {
    let sysfs = Sysfs::new("0-1", &[("wan0", 1)]);
    sysfs.steering(true).apply(&ports(&[("wan0", false)]));
    assert_eq!(sysfs.read("wan0", 0), "3");
    // More CPUs came online while it was down: the mask is still Veer's.
    std::fs::write(sysfs.dir.0.join("devices/system/cpu/online"), "0-7").unwrap();
    let next = sysfs.steering(true);
    next.apply(&ports(&[("wan0", false)]));
    assert_eq!((sysfs.read("wan0", 0), next.report()[0].state.as_str()), ("ff".to_string(), STEERING_ON));
    // Turned off: put back at the start.
    let off = sysfs.steering(false);
    assert_eq!(sysfs.read("wan0", 0), "");
    off.apply(&ports(&[("wan0", false)]));
    assert_eq!(sysfs.read("wan0", 0), "");
}

#[test]
fn one_cpu_or_the_cards_own_node() {
    let sysfs = Sysfs::new("0", &[("wan0", 1)]);
    let steering = sysfs.steering(true);
    steering.apply(&ports(&[("wan0", true)]));
    assert_eq!(sysfs.read("wan0", 0), "");
    let sysfs = Sysfs::new("0-7", &[("wan0", 1)]);
    let device = sysfs.dir.0.join("class/net/wan0/device");
    std::fs::create_dir_all(&device).unwrap();
    std::fs::write(device.join("local_cpulist"), "4-7\n").unwrap();
    sysfs.steering(true).apply(&ports(&[("wan0", false)]));
    assert_eq!(sysfs.read("wan0", 0), "f0");
}

#[test]
fn link_events_that_change_nothing_are_not_looked_at() {
    let sysfs = Sysfs::new("0-1", &[]);
    let steering = sysfs.steering(true);
    steering.saw_links(&[SteerLink { master: 1, ..link("lan1", 2, SteerKind::Card) }]);
    assert!(!steering.link_changed(2, 1, false));
    assert!(steering.link_changed(2, 0, false));
    assert!(!steering.link_changed(2, 0, false));
    assert!(steering.link_changed(9, 0, false));
    assert!(!steering.link_changed(9, 0, true));
    assert!(steering.link_changed(9, 0, false));
}
