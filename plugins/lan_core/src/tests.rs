use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use veer_plugin::testing::{interrupt_everywhere, FakeHost, Harness};
use veer_plugin::{json, Value};

use super::*;

#[derive(Default)]
struct Net {
    links: BTreeMap<String, Value>,
    next: u64,
    gro: BTreeMap<String, bool>,
    /// Links whose delete fails.
    undeletable: std::collections::BTreeSet<String>,
    /// Links the plugin created and did not release: it may delete no other.
    owned: std::collections::BTreeSet<String>,
    /// Links the host's books give to another plugin.
    disputed: std::collections::BTreeSet<String>,
}

fn link_get(fake: &FakeHost, net: &Arc<Mutex<Net>>) {
    let m = net.clone();
    fake.adapter("net.link.get", move |args| m.lock().unwrap().links.get(args[0].as_str().unwrap()).cloned().ok_or_else(|| "net.link.get: link not found".to_string()));
}

fn fixture(wan_status: Option<Value>) -> (Arc<Mutex<Net>>, Harness<LanCore>) {
    let fake = FakeHost::new();
    let net = Arc::new(Mutex::new(Net { next: 30, ..Net::default() }));
    for port in ["lanp0", "lanp1"] {
        let mut n = net.lock().unwrap();
        let index = n.next;
        n.next += 1;
        n.links.insert(port.to_string(), json!({"name": port, "ifindex": index, "kind": "veth", "up": false, "mtu": 1500}));
        n.gro.insert(port.to_string(), true);
    }
    link_get(&fake, &net);
    let m = net.clone();
    fake.adapter("net.link.list", move |_| Ok(Value::Array(m.lock().unwrap().links.values().cloned().collect())));
    let m = net.clone();
    fake.adapter("net.link.ensureBridge", move |args| {
        let mut n = m.lock().unwrap();
        let name = args[0]["name"].as_str().unwrap().to_string();
        let created = !n.links.contains_key(&name);
        if created {
            let index = n.next;
            n.next += 1;
            n.links.insert(name.clone(), json!({"name": name, "ifindex": index, "kind": "bridge", "up": true, "mtu": args[0]["mtu"]}));
            n.owned.insert(name.clone());
        }
        let mut link = n.links[&name].clone();
        link["created"] = json!(created);
        Ok(link)
    });
    let m = net.clone();
    fake.adapter("net.link.setMaster", move |args| {
        let mut n = m.lock().unwrap();
        let master = args[0]["master"].as_str().unwrap().to_string();
        let master_index = n.links.get(&master).map(|link| link["ifindex"].clone()).unwrap_or(json!(0));
        let link = n.links.get_mut(args[0]["link"].as_str().unwrap()).ok_or("link not found")?;
        if link.get("master_name").is_some_and(|held| *held != master) {
            return Err(format!("link {} is already enslaved to {}", link["name"], link["master_name"]));
        }
        link["master_name"] = json!(master);
        link["master_ifindex"] = master_index;
        link["up"] = json!(true);
        Ok(link.clone())
    });
    let m = net.clone();
    fake.adapter("net.link.clearMaster", move |args| {
        let mut n = m.lock().unwrap();
        let name = args[0].as_str().unwrap();
        let link = n.links.get_mut(name).ok_or_else(|| format!("net.link.clearMaster: inspect current state: link not found: {name}"))?;
        link.as_object_mut().unwrap().remove("master_name");
        link.as_object_mut().unwrap().remove("master_ifindex");
        Ok(Value::Null)
    });
    let m = net.clone();
    fake.adapter("net.link.delete", move |args| {
        let mut n = m.lock().unwrap();
        let name = args[0].as_str().unwrap();
        if n.undeletable.contains(name) {
            return Err(format!("delete {name}: device or resource busy"));
        }
        if n.disputed.contains(name) {
            return Err(format!("net.link.delete: link {name} is owned by plugin vpn_core"));
        }
        if !n.owned.remove(name) {
            return Err("net.link.delete: only links created and owned by this plugin may be deleted".to_string());
        }
        n.links.remove(name);
        Ok(Value::Null)
    });
    let m = net.clone();
    fake.adapter("net.link.release", move |args| Ok(json!(m.lock().unwrap().owned.remove(args[0].as_str().unwrap()))));
    let m = net.clone();
    fake.adapter("net.link.owned", move |_| Ok(json!(m.lock().unwrap().owned.iter().map(|name| json!({"name": name, "namespace": "host"})).collect::<Vec<_>>())));
    let m = net.clone();
    fake.adapter("net.link.getOffloads", move |args| {
        let (n, name) = (m.lock().unwrap(), args[0].as_str().unwrap());
        if !n.links.contains_key(name) {
            return Err(format!("net.link.getOffloads: link not found: {name}"));
        }
        Ok(json!({"gro": n.gro.get(name).copied().unwrap_or(true)}))
    });
    let m = net.clone();
    fake.adapter("net.link.setOffloads", move |args| {
        if let Some(gro) = args[1]["gro"].as_bool() {
            m.lock().unwrap().gro.insert(args[0].as_str().unwrap().to_string(), gro);
        }
        Ok(Value::Null)
    });
    fake.adapter("net.addr.replace", |_| Ok(Value::Null));
    let m = net.clone();
    fake.adapter("net.addr.delete", move |args| {
        let name = args[0]["interface"].as_str().unwrap();
        m.lock().unwrap().links.get(name).map(|_| Value::Null).ok_or_else(|| format!("net.addr.delete: inspect current state: link not found: {name}"))
    });
    fake.adapter("net.prefix.subnet", |args| Ok(json!(format!("{}#{}", args[0]["prefix"].as_str().unwrap(), args[0]["index"]))));
    fake.adapter("plugins.services.resolve", |_| Ok(json!({"service": {"id": "wan.adapter", "resources": ["profiles", "sessions", "status"]}})));
    fake.adapter("plugins.resources.get", move |_| Ok(wan_status.clone().unwrap_or(Value::Null)));
    let h = Harness::<LanCore>::load(concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json"), fake);
    (net, h)
}

#[test]
fn profiles_normalize_like_the_scripts() {
    let profile = normalize_profile("lan", &json!({"bridge": "br-lan", "ports": "lanp0, lanp1", "dns_mode": "manual", "dns_servers": "1.1.1.1 2606:4700::1111"})).unwrap();
    assert_eq!(profile["ports"], json!(["lanp0", "lanp1"]));
    assert_eq!(profile["addresses"], json!(["192.168.100.1/24"]));
    assert_eq!(profile["dhcpv4_cidr"], "192.168.100.1/24");
    assert_eq!(profile["protocol"], "tcp+udp+icmp");
    assert_eq!(profile["preserve_bridge"], false);
    assert_eq!(normalize_profile("lan", &json!({"bridge": "vmbr0"})).unwrap()["preserve_bridge"], true);
    assert!(normalize_profile("lan", &json!({"bridge": "br-lan", "ports": ["br-lan"]})).is_err());
    assert!(normalize_profile("lan", &json!({"dns_mode": "manual"})).unwrap_err().to_string().contains("at least one DNS server"));
}

#[test]
fn apply_network_builds_the_bridge_and_its_plans() {
    let wan = json!({"enabled": true, "data": {"phase": "applied", "egress_nat_parent_interface": "veerlocal0", "mtu": 1492,
        "segmentation_ready": true, "pd_prefix": "2001:db8:100::/56", "dns_servers": ["223.5.5.5", "2001:db8::53"], "ipv4": "198.51.100.2"}});
    let (net, mut h) = fixture(Some(wan));
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0", "lanp1"], "dhcpv4_enabled": true})).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!(status["phase"], "applied", "{status}");
    assert_eq!(status["managed_ports"], json!(["lanp0", "lanp1"]));
    assert_eq!(status["bridge_members"].as_array().unwrap().len(), 2);
    let egress = h.fake.data("egress_nat_plans", "default");
    assert_eq!(egress["enabled"], true);
    assert_eq!(egress["out_interface"], "veerlocal0");
    assert_eq!(egress["out_source_ip"], "198.51.100.2");
    let dhcp = h.fake.data("dhcpv4_plans", "default");
    assert_eq!(dhcp["enabled"], true);
    assert_eq!(dhcp["dns_servers"], json!(["223.5.5.5"]));
    let ipv6 = h.fake.data("ipv6_assignment_plans", "default");
    assert_eq!(ipv6["enabled"], true);
    assert_eq!(ipv6["dns_servers"], json!(["2001:db8::53"]));
    assert!(ipv6.get("parent_valid_until_ms").is_none(), "no lease times, no deadline: {ipv6}");
    // A segmented WAN provides its own segmentation boundary: GRO stays on.
    assert_eq!(status["member_gro"]["required"], false);
    assert!(net.lock().unwrap().gro.values().all(|gro| *gro));
    assert_eq!(h.fake.timer(REPAIR_TIMER).unwrap()["delay_ms"], json!(SAFETY_REPAIR_MS));
}

/// Router Wizard sends the addresses alone.
#[test]
fn dhcpv4_follows_the_address_it_was_derived_from() {
    let (_, mut h) = fixture(None);
    let mut apply = |payload: Value| {
        h.action("apply_network", js::merge(&json!({"lan_id": "default"}), &payload)).unwrap();
        let plan = h.fake.data("dhcpv4_plans", "default");
        ["ipv4_cidr", "gateway", "pool_start"].map(|field| js::text(&plan[field]))
    };
    let pool = json!({"addresses": ["192.168.100.1/24"], "dhcpv4_enabled": true, "dhcpv4_gateway": "192.168.100.1", "dhcpv4_pool_start": "192.168.100.100", "dhcpv4_pool_end": "192.168.100.200"});
    assert_eq!(apply(pool.clone()), ["192.168.100.1/24", "192.168.100.1", "192.168.100.100"]);
    // In the same network the pool still fits; also after it was written as
    // text. The gateway is the address before, and the host wants the new one.
    assert_eq!(apply(json!({"addresses": "192.168.100.1/24, fd00::1/64"})), ["192.168.100.1/24", "192.168.100.1", "192.168.100.100"]);
    assert_eq!(apply(json!({"addresses": ["192.168.100.2/23"]})), ["192.168.100.2/23", "", "192.168.100.100"]);
    // Not with the router's own address in it.
    assert_eq!(apply(pool), ["192.168.100.1/24", "192.168.100.1", "192.168.100.100"]);
    assert_eq!(apply(json!({"addresses": ["192.168.100.150/24"]})), ["192.168.100.150/24", "", ""]);
    assert_eq!(apply(json!({"addresses": ["10.0.0.1/24"]})), ["10.0.0.1/24", "", ""]);
    // One that was chosen apart from the addresses stays.
    assert_eq!(apply(json!({"addresses": ["10.0.0.1/24", "10.9.0.1/24"], "dhcpv4_cidr": "10.9.0.1/24"}))[0], "10.9.0.1/24");
    assert_eq!(apply(json!({"addresses": ["10.0.0.2/24", "10.9.0.1/24"]}))[0], "10.9.0.1/24");
    assert_eq!(apply(json!({"addresses": ["10.0.0.2/24"]}))[0], "10.0.0.2/24");

    // Versions up to 1.7.2 left it on the address the LAN had before.
    h.fake.edit_record("profiles", "default", |profile| {
        profile["dhcpv4_cidr"] = json!("192.168.100.1/24");
        profile["dhcpv4_pool_start"] = json!("192.168.100.100");
    });
    let mut apply = |payload: Value| {
        h.action("apply_network", js::merge(&json!({"lan_id": "default"}), &payload)).unwrap();
        let plan = h.fake.data("dhcpv4_plans", "default");
        ["ipv4_cidr", "pool_start"].map(|field| js::text(&plan[field]))
    };
    assert_eq!(apply(json!({"addresses": ["10.0.0.2/24"]})), ["10.0.0.2/24", ""]);
    // It may be all there is when something else gives the bridge its addresses.
    assert_eq!(apply(json!({"addresses": [], "dhcpv4_cidr": "10.7.0.1/24"}))[0], "10.7.0.1/24");
    assert_eq!(apply(json!({"addresses": []}))[0], "10.7.0.1/24");
}

/// A DHCPv4 network chosen for an address something else gave the bridge.
#[test]
fn dhcpv4_stays_on_an_address_that_is_not_lan_cores() {
    let (net, mut h) = fixture(None);
    let on_bridge = |addresses: Value| net.lock().unwrap().links.get_mut("brlan0").unwrap()["addresses"] = addresses;
    let cidr = |h: &Harness<LanCore>| h.fake.data("dhcpv4_plans", "default")["ipv4_cidr"].clone();
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "addresses": ["10.0.0.1/24"], "dhcpv4_enabled": true, "dhcpv4_cidr": "192.168.1.1/24"})).unwrap();
    on_bridge(json!(["10.0.0.1/24", "192.168.1.1/24"]));
    let dns = json!({"lan_id": "default", "dns_mode": "manual", "dns_servers": ["9.9.9.9"]});
    h.action("apply_network", dns.clone()).unwrap();
    assert_eq!(cidr(&h), "192.168.1.1/24");
    // Its own leave with the apply that gives them up.
    h.action("apply_network", json!({"lan_id": "default", "addresses": ["10.0.0.1/24", "192.168.1.1/24"]})).unwrap();
    h.action("apply_network", json!({"lan_id": "default", "addresses": ["10.0.0.1/24"]})).unwrap();
    assert_eq!(cidr(&h), "10.0.0.1/24");
    h.fake.edit_record("profiles", "default", |profile| profile["dhcpv4_cidr"] = json!("192.168.1.1/24"));
    on_bridge(json!(["10.0.0.1/24"]));
    h.action("apply_network", dns.clone()).unwrap();
    assert_eq!(cidr(&h), "10.0.0.1/24");
    // A profile from the API may name the bridge otherwise.
    h.fake.edit_record("profiles", "default", |profile| {
        *profile = json!({"bridge_interface": "brlan0", "addresses": ["10.0.0.1/24"], "dhcpv4_enabled": true, "dhcpv4_cidr": "192.168.1.1/24"});
    });
    on_bridge(json!(["10.0.0.1/24", "192.168.1.1/24"]));
    h.action("apply_network", dns).unwrap();
    assert_eq!(cidr(&h), "192.168.1.1/24");
}

/// Go by what the host refuses (veer-managednet, reservation_ipv4.rs).
#[test]
fn a_dhcpv4_range_fits_when_the_host_takes_it() {
    for (cidr, start, end, fits) in [
        ("192.168.1.1/24", "192.168.1.100", "192.168.1.200", true),
        ("192.168.1.1/24", "", "", true),
        ("192.168.1.2/24", "192.168.1.100", "", true),
        ("192.168.1.254/24", "", "192.168.1.200", true),
        ("192.168.1.254/24", "192.168.1.2", "192.168.1.254", false),
        ("192.168.1.150/24", "192.168.1.100", "192.168.1.200", false),
        ("192.168.1.150/24", "192.168.1.100", "", false),
        ("192.168.1.100/24", "", "192.168.1.50", false),
        // One end of a /23's range is left in the /24, on the wrong side.
        ("10.0.1.100/24", "10.0.0.50", "10.0.1.50", false),
        ("192.168.1.1/24", "192.168.1.200", "192.168.1.255", false),
        ("192.168.1.1/24", "192.168.1.200", "192.168.1.100", false),
        ("192.168.1.1/30", "", "", true),
        ("192.168.1.1/31", "", "", false),
        ("192.168.1.1/24", "x", "", false),
        ("", "", "", false),
    ] {
        assert_eq!(reservations::pool_fits(cidr, start, end), fits, "{cidr} {start}-{end}");
    }
}

/// A port that was unplugged, or a bridge somebody deleted, is nothing left
/// to take away: a teardown would never get done with it.
#[test]
fn a_teardown_gets_done_without_the_links_that_are_gone() {
    let wan = json!({"enabled": true, "data": {"phase": "applied", "egress_nat_parent_interface": "veerlocal0", "mtu": 1492, "ipv4": "198.51.100.2"}});
    let (net, mut h) = fixture(Some(wan));
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0", "lanp1"]})).unwrap();
    assert_eq!(h.fake.data("status", "default")["member_gro"]["members"].as_array().unwrap().len(), 2, "GRO to put back");
    net.lock().unwrap().links.remove("lanp1");
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!((status["phase"].clone(), status["failed_ports"].clone(), status["cleanup_errors"].clone()), (json!("deleted"), json!([]), json!([])));

    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"]})).unwrap();
    net.lock().unwrap().links.remove("brlan0");
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!((status["phase"].clone(), status["cleanup_errors"].clone()), (json!("deleted"), json!([])), "{status}");
}

/// A bridge that was preserved once is not LAN Core's to delete, and one a
/// partial teardown deleted is not there to delete again: a repeat gets done.
#[test]
fn a_teardown_can_be_repeated_until_it_is_done() {
    let (net, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "preserve_bridge": true})).unwrap();
    h.action("apply_network", json!({"lan_id": "default", "preserve_bridge": false})).unwrap();
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!((status["phase"].clone(), status["last_error"].clone()), (json!("deleted"), Value::Null), "{status}");
    assert!(net.lock().unwrap().links.contains_key("brlan0"), "it is somebody else's now");

    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan1", "ports": ["lanp0", "lanp1"]})).unwrap();
    let fake = h.fake.clone();
    let stuck = Arc::new(Mutex::new(true));
    let flag = stuck.clone();
    h.fake.adapter("net.link.clearMaster", move |args| {
        if *flag.lock().unwrap() { Err("net.link.clearMaster: device or resource busy".to_string()) } else { fake.call_builtin("net.link.clearMaster", args) }
    });
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!((status["phase"].clone(), status["bridge_created"].clone()), (json!("delete_partial"), json!(false)), "{status}");
    assert!(!net.lock().unwrap().links.contains_key("brlan1"));
    *stuck.lock().unwrap() = false;
    let m = net.clone();
    h.fake.adapter("net.link.clearMaster", move |args| {
        m.lock().unwrap().links.get_mut(args[0].as_str().unwrap()).unwrap().as_object_mut().unwrap().remove("master_name");
        Ok(Value::Null)
    });
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!((status["phase"].clone(), status["last_error"].clone()), (json!("deleted"), Value::Null), "{status}");

    // One that is still there and was not released is tried again, also when
    // the host's books name another owner or the host cannot look.
    for case in ["busy", "disputed", "unreadable"] {
        h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan2"})).unwrap();
        if case == "disputed" {
            net.lock().unwrap().disputed.insert("brlan2".into());
        } else {
            net.lock().unwrap().undeletable.insert("brlan2".into());
        }
        if case == "unreadable" {
            h.fake.adapter("net.link.get", |_| Err("net.link.get: resolve link: too many open files".to_string()));
        }
        for _ in 0..2 {
            h.action("teardown", json!({"lan_id": "default"})).unwrap();
            let status = h.fake.data("status", "default");
            assert_eq!((status["phase"].clone(), status["bridge_created"].clone()), (json!("delete_partial"), json!(true)), "{case}: {status}");
        }
        if case == "unreadable" {
            link_get(&h.fake, &net);
        }
        net.lock().unwrap().undeletable.clear();
        net.lock().unwrap().disputed.clear();
        h.action("teardown", json!({"lan_id": "default"})).unwrap();
        assert_eq!(h.fake.data("status", "default")["phase"], "deleted", "{case}");
        assert!(!net.lock().unwrap().links.contains_key("brlan2"), "{case}");
    }
}

/// The page sends the range with every apply, as it is in the form.
#[test]
fn a_dhcpv4_range_the_host_would_not_serve_is_refused_before_the_apply() {
    let (_, mut h) = fixture(None);
    let page = |address: &str, start: &str| json!({"lan_id": "default", "addresses": [address], "dhcpv4_enabled": true, "dhcpv4_pool_start": start, "dhcpv4_pool_end": if start.is_empty() { "" } else { "192.168.1.200" }});
    h.action("apply_network", page("192.168.1.1/24", "192.168.1.100")).unwrap();
    for address in ["192.168.1.150/24", "10.0.0.1/24"] {
        let err = h.action("check_network", page(address, "192.168.1.100")).unwrap_err().to_string();
        assert!(err.contains("the DHCPv4 range has to lie in the network of") && err.contains(address), "{err}");
        h.query("check_network", page(address, ""));
        h.query("check_network", js::merge(&page(address, "192.168.1.100"), &json!({"dhcpv4_enabled": false})));
    }
    h.query("check_network", page("192.168.1.2/24", "192.168.1.100"));
    // No address, no DHCPv4: the page shows a note about it.
    h.query("check_network", js::merge(&page("192.168.1.1/24", "192.168.1.100"), &json!({"addresses": [], "dhcpv4_cidr": ""})));
    // A stored one goes on being repaired and torn down.
    h.fake.edit_record("profiles", "default", |profile| profile["dhcpv4_pool_start"] = json!("10.0.0.5"));
    h.reconcile().unwrap();
    assert_eq!(h.fake.data("status", "default")["phase"], "applied");
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    assert_eq!(h.fake.data("status", "default")["phase"], "deleted");
}

#[test]
fn check_network_says_what_an_apply_would_take_away() {
    let (_, mut h) = fixture(None);
    let guest = |addresses: Value| json!({"lan_id": " Guest", "bridge": "brguest", "addresses": addresses});
    assert_eq!(h.query("check_network", guest(json!(["10.1.0.1/24"]))), json!({"lan_id": "guest", "leaving_addresses": [], "stored": false}));
    assert!(h.fake.record("profiles", "guest").is_none() && h.fake.record("status", "guest").is_none(), "nothing is applied");
    h.action("apply_network", guest(json!(["10.1.0.1/24", "fd00::1/64"]))).unwrap();
    assert_eq!(h.query("check_network", guest(json!(["10.1.0.1/24", "fd00::1/64"])))["stored"], true);
    // Another prefix length or spelling takes none away.
    assert_eq!(h.query("check_network", guest(json!(["10.1.0.1/23", "FD00:0::1/64"])))["leaving_addresses"], json!([]));
    assert_eq!(h.query("check_network", guest(json!(["10.1.0.2/24"])))["leaving_addresses"], json!(["10.1.0.1", "fd00::1"]));
    let err = h.action("check_network", json!({"lan_id": "guest", "dns_mode": "manual"})).unwrap_err();
    assert!(err.to_string().contains("manual DNS mode requires at least one DNS server"), "{err}");
    h.action("teardown", json!({"lan_id": "guest"})).unwrap();
    assert_eq!(h.query("check_network", guest(json!(["10.1.0.2/24"])))["leaving_addresses"], json!([]));
}

#[test]
fn a_port_list_with_a_trailing_comma_or_blank_entries_is_accepted() {
    for ports in [json!("lanp0, lanp1,"), json!(" lanp0 ,, lanp1 "), json!(["lanp0", "", "  ", "lanp1"])] {
        let profile = normalize_profile("lan", &json!({"bridge": "br-lan", "ports": ports})).unwrap();
        assert_eq!(profile["ports"], json!(["lanp0", "lanp1"]), "ports {ports}");
    }
    assert_eq!(normalize_profile("lan", &json!({"ports": ","})).unwrap()["ports"], json!([]));
    assert!(normalize_profile("lan", &json!({"ports": "lan p0"})).is_err(), "a name with a space is still invalid");
}

#[test]
fn renaming_the_bridge_deletes_the_one_the_plugin_created() {
    let (net, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"]})).unwrap();
    assert_eq!(h.fake.data("status", "default")["bridge_created"], true);

    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan1", "ports": ["lanp0"]})).unwrap();
    {
        let n = net.lock().unwrap();
        assert!(!n.links.contains_key("brlan0"), "the old plugin-created bridge is left behind");
        assert_eq!(n.links["lanp0"]["master_name"], "brlan1");
    }
    let status = h.fake.data("status", "default");
    assert_eq!(status["bridge"], "brlan1");
    assert_eq!(status["retired_bridges"], json!([]));

    // A pre-existing bridge is never deleted, renamed away from or not.
    net.lock().unwrap().links.insert("vmbr9".into(), json!({"name": "vmbr9", "ifindex": 90, "kind": "bridge", "up": true}));
    h.action("apply_network", json!({"lan_id": "default", "bridge": "vmbr9", "ports": ["lanp0"]})).unwrap();
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan2", "ports": ["lanp0"]})).unwrap();
    assert!(net.lock().unwrap().links.contains_key("vmbr9"));
    assert!(!net.lock().unwrap().links.contains_key("brlan1"), "brlan1 was deleted when the profile moved to vmbr9");
}

#[test]
fn a_retired_bridge_whose_delete_failed_is_deleted_later() {
    let (net, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"]})).unwrap();
    net.lock().unwrap().undeletable.insert("brlan0".into());
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan1", "ports": ["lanp0"]})).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!(status["retired_bridges"], json!(["brlan0"]));
    assert!(js::text(&status["cleanup_errors"]).contains("retired bridge brlan0"), "{status}");

    net.lock().unwrap().undeletable.clear();
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan1", "ports": ["lanp0"]})).unwrap();
    assert!(!net.lock().unwrap().links.contains_key("brlan0"));
    assert_eq!(h.fake.data("status", "default")["retired_bridges"], json!([]));

    // A teardown deletes retired bridges too.
    net.lock().unwrap().undeletable.insert("brlan1".into());
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan2", "ports": ["lanp0"]})).unwrap();
    net.lock().unwrap().undeletable.clear();
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    let n = net.lock().unwrap();
    assert!(!n.links.contains_key("brlan1") && !n.links.contains_key("brlan2"), "links left: {:?}", n.links.keys());
}

#[test]
fn a_retired_bridge_another_profile_now_uses_is_left_alone() {
    let (net, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"]})).unwrap();
    h.fake.put_record("profiles", "guest", json!({"bridge": "brlan0", "ports": []}), true);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan1", "ports": ["lanp0"]})).unwrap();
    assert!(net.lock().unwrap().links.contains_key("brlan0"));
    assert_eq!(h.fake.data("status", "default")["retired_bridges"], json!([]));
}

#[test]
fn the_ipv6_plan_keeps_within_the_delegated_prefix_lease() {
    let wan = json!({"enabled": true, "data": {"phase": "applied", "egress_nat_parent_interface": "veerlocal0", "segmentation_ready": true,
        "pd_prefix": "2001:db8:100::/56", "pd_prefixes": [
            {"prefix": "2001:db8:200::/56", "preferred_until_ms": 1.0, "valid_until_ms": 2.0},
            {"prefix": "2001:db8:100::/56", "preferred_until_ms": 1800000000000.0, "valid_until_ms": 1800003600000.0}]}});
    let (_net, mut h) = fixture(Some(wan));
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"]})).unwrap();
    let ipv6 = h.fake.data("ipv6_assignment_plans", "default");
    assert_eq!(ipv6["enabled"], true, "{ipv6}");
    assert_eq!(ipv6["parent_preferred_until_ms"], json!(1800000000000i64));
    assert_eq!(ipv6["parent_valid_until_ms"], json!(1800003600000i64));
}

#[test]
fn a_lower_mtu_wan_without_segmentation_turns_member_gro_off_and_teardown_restores_it() {
    let wan = json!({"enabled": true, "data": {"phase": "applied", "egress_nat_parent_interface": "veerlocal0", "mtu": 1400}});
    let (net, mut h) = fixture(Some(wan));
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "mtu": 1500})).unwrap();
    assert_eq!(h.fake.data("status", "default")["member_gro"]["required"], true);
    assert!(!net.lock().unwrap().gro["lanp0"]);
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    assert!(net.lock().unwrap().gro["lanp0"]);
    let status = h.fake.data("status", "default");
    assert_eq!(status["phase"], "deleted");
    assert!(!net.lock().unwrap().links.contains_key("brlan0"), "a bridge this plugin created is deleted");
    assert!(h.fake.timers().is_empty());
}

#[test]
fn plans_stay_disabled_without_a_wan_egress() {
    let (_, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": []})).unwrap();
    let egress = h.fake.data("egress_nat_plans", "default");
    assert_eq!(egress["enabled"], false);
    assert!(egress["note"].as_str().unwrap().contains("WAN egress interface is not set yet"), "{egress}");
    assert_eq!(h.fake.record("egress_nat_plans", "default").unwrap()["enabled"], false);
}

#[test]
fn a_wan_status_change_arms_one_repair_and_own_records_do_not() {
    let (_, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0"})).unwrap();
    h.emit("resource.changed", json!({"plugin_id": "lan_core", "resource_id": "status", "operation": "update", "key": "default"})).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_none(), "its own status is not news");
    h.emit("resource.changed", json!({"plugin_id": "wan_core", "resource_id": "status", "operation": "update", "key": "default"})).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_some());
    h.fire_timer(EVENT_TIMER).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_none());
}

#[test]
fn only_events_that_can_move_the_bridge_arm_a_repair() {
    let (_, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0"})).unwrap();
    // The LAN's clients come and go on the bridge; routes are not ours.
    for (topic, payload) in [
        ("net.neigh", json!({"operation": "update", "interface": "brlan0", "address": "192.0.2.20", "state": 2})),
        ("net.neigh", json!({"operation": "delete", "interface": "brlan0", "address": "192.0.2.20"})),
        ("net.route", json!({"operation": "update", "interface": "brlan0", "dst": "192.0.2.0/24"})),
    ] {
        assert_eq!(h.emit(topic, payload).unwrap(), 1, "{topic} is delivered");
        assert!(h.fake.timer(EVENT_TIMER).is_none(), "{topic} arms nothing");
    }
    for (topic, payload) in [
        ("net.link", json!({"operation": "update", "interface": "brlan0"})),
        ("net.addr", json!({"operation": "delete", "interface": "brlan0", "address": "192.0.2.1/24"})),
        ("net.offload", json!({"operation": "update", "interface": "brlan0"})),
        ("net.neigh", json!({"operation": "resync", "reason": "overrun"})),
    ] {
        h.emit(topic, payload).unwrap();
        assert!(h.fake.timer(EVENT_TIMER).is_some(), "{topic} arms a repair");
        h.fire_timer(EVENT_TIMER).unwrap();
        assert!(h.fake.timer(EVENT_TIMER).is_none());
    }
}

/// Makes the host refuse an enabled DHCPv4 plan while `fail` is set, as it
/// does when the plan cannot be served (port 67 taken, a bad pool).
fn fail_dhcpv4_plans(h: &Harness<LanCore>) -> Arc<Mutex<bool>> {
    let fail = Arc::new(Mutex::new(true));
    let flag = fail.clone();
    let fake = h.fake.clone();
    h.fake.adapter("resources.set", move |args| {
        if *flag.lock().unwrap() && args[0] == "dhcpv4_plans" && args[2]["enabled"] == true {
            return Err("resources.set: apply dhcpv4_plans: port 67 is in use".to_string());
        }
        fake.call_builtin("resources.set", args)
    });
    fail
}

#[test]
fn a_failed_first_apply_still_owns_the_bridge_ports_and_gro_it_changed() {
    let wan = json!({"enabled": true, "data": {"phase": "applied", "egress_nat_parent_interface": "veerlocal0", "mtu": 1400}});
    let (net, mut h) = fixture(Some(wan));
    let fail = fail_dhcpv4_plans(&h);
    h.fake.put_record("profiles", "default", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "dhcpv4_enabled": true}), true);
    h.reconcile().unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!(status["phase"], "error", "{status}");
    assert_eq!(status["bridge_created"], true, "{status}");
    assert_eq!(status["managed_ports"], json!(["lanp0"]), "{status}");
    assert!(net.lock().unwrap().gro["lanp0"], "GRO this attempt turned off is restored");

    *fail.lock().unwrap() = false;
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    let n = net.lock().unwrap();
    assert!(!n.links.contains_key("brlan0"), "the bridge the failed apply created is deleted");
    assert!(n.links["lanp0"].get("master_name").is_none(), "the port it attached is detached");
}

#[test]
fn an_error_after_a_good_apply_keeps_ownership_for_the_next_apply_and_teardown() {
    let (net, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0", "lanp1"], "dhcpv4_enabled": true})).unwrap();
    assert_eq!(h.fake.data("status", "default")["bridge_created"], true);
    let fail = Arc::new(Mutex::new(true));
    let flag = fail.clone();
    h.fake.adapter("net.addr.replace", move |_| if *flag.lock().unwrap() { Err("net.addr.replace: file exists".to_string()) } else { Ok(Value::Null) });
    h.fire_timer(REPAIR_TIMER).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!(status["phase"], "error", "{status}");
    assert_eq!(status["bridge_created"], true, "{status}");
    assert_eq!(status["managed_ports"], json!(["lanp0", "lanp1"]), "{status}");

    // The next good apply still knows the bridge and ports are its own.
    *fail.lock().unwrap() = false;
    h.fire_timer(REPAIR_TIMER).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!(status["phase"], "applied", "{status}");
    assert_eq!(status["bridge_created"], true, "{status}");
    assert_eq!(status["managed_ports"], json!(["lanp0", "lanp1"]), "{status}");

    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    let n = net.lock().unwrap();
    assert!(!n.links.contains_key("brlan0"));
    assert!(n.links["lanp0"].get("master_name").is_none());
    assert!(n.links["lanp1"].get("master_name").is_none());
}

#[test]
fn disabling_a_profile_keeps_ownership_for_a_later_teardown() {
    let (net, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"]})).unwrap();
    let profile = h.fake.data("profiles", "default");
    h.fake.put_record("profiles", "default", profile, false);
    h.fire_timer(REPAIR_TIMER).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!(status["phase"], "disabled", "{status}");
    assert_eq!(status["bridge_created"], true, "{status}");
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    let n = net.lock().unwrap();
    assert!(!n.links.contains_key("brlan0"));
    assert!(n.links["lanp0"].get("master_name").is_none());
}

#[test]
fn traffic_stats_reads_bridge_and_member_counters() {
    let (net, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"]})).unwrap();
    net.lock().unwrap().links.get_mut("brlan0").unwrap()["statistics"] = json!({"rx_packets": 5, "tx_bytes": -1});
    let stats = h.query("traffic_stats", json!({"lan_id": "default"}));
    assert_eq!(stats["available"], true);
    assert_eq!(stats["bridge"]["statistics"]["rx_packets"], 5);
    assert_eq!(stats["bridge"]["statistics"]["tx_bytes"], 0);
    assert_eq!(stats["ports"][0]["name"], "lanp0");
}

/// The bridge counts only what its own stack handled: the kernel dataplane
/// moves packets between the ports and the uplink without it. The LAN's total
/// is what the member ports counted.
#[test]
fn traffic_stats_total_adds_up_the_member_ports() {
    let (net, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0", "lanp1"]})).unwrap();
    {
        let mut n = net.lock().unwrap();
        n.links.get_mut("brlan0").unwrap()["statistics"] = json!({"rx_packets": 5, "rx_bytes": 500, "tx_bytes": 7});
        n.links.get_mut("lanp0").unwrap()["statistics"] = json!({"rx_packets": 10, "tx_packets": 20, "rx_bytes": 1000, "tx_bytes": 30000});
        n.links.get_mut("lanp1").unwrap()["statistics"] = json!({"rx_packets": 1, "tx_packets": 2, "rx_bytes": 100, "tx_bytes": 3000, "tx_dropped": 4});
    }
    let stats = h.query("traffic_stats", json!({"lan_id": "default"}));
    assert_eq!(stats["available"], true);
    assert_eq!(stats["bridge"]["statistics"]["tx_bytes"], 7, "the bridge's own counters are still reported");
    assert_eq!(stats["total"]["scope"], "member_ports");
    assert_eq!(stats["total"]["ports"], json!(["lanp0", "lanp1"]));
    assert_eq!(
        stats["total"]["statistics"],
        json!({"rx_packets": 11, "tx_packets": 22, "rx_bytes": 1100, "tx_bytes": 33000, "rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 4})
    );

    // A port that cannot be read is left out of the total and of its list.
    net.lock().unwrap().links.remove("lanp1");
    let stats = h.query("traffic_stats", json!({"lan_id": "default"}));
    assert_eq!(stats["total"]["ports"], json!(["lanp0"]));
    assert_eq!(stats["total"]["statistics"]["tx_bytes"], 30000);
}

#[test]
fn traffic_stats_total_is_the_bridge_when_no_port_can_be_read() {
    let (net, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"]})).unwrap();
    {
        let mut n = net.lock().unwrap();
        n.links.get_mut("brlan0").unwrap()["statistics"] = json!({"rx_packets": 5, "rx_bytes": 500, "tx_bytes": 7});
        n.links.remove("lanp0");
    }
    let stats = h.query("traffic_stats", json!({"lan_id": "default"}));
    assert_eq!(stats["available"], true);
    assert_eq!(stats["total"]["scope"], "bridge");
    assert_eq!(stats["total"]["ports"], json!([]));
    assert_eq!(stats["total"]["statistics"], stats["bridge"]["statistics"]);
    assert_eq!(stats["total"]["statistics"]["rx_bytes"], 500);
}

// dns_mode "local": the LAN's DNS server is this router when DNS Core serves
// the bridge (docs/plugins/dns_core/DESIGN.md section 11).

/// What the fake host knows of DNS Core: whether it provides `dns.resolver`
/// and the data of its status record.
#[derive(Default)]
struct DnsCoreFake {
    installed: bool,
    status: Option<Value>,
}

type Dns = Arc<Mutex<DnsCoreFake>>;

const WAN_DNS4: &str = "10.0.0.53";
const WAN_DNS6: &str = "2001:db8:53::53";

fn wan_with_dns() -> Value {
    json!({"enabled": true, "data": {"phase": "applied", "egress_nat_parent_interface": "wan0", "segmentation_ready": true,
        "pd_prefix": "2001:db8:60::/56", "dns_servers": [WAN_DNS4, WAN_DNS6], "ipv4": "198.51.100.2"}})
}

/// The fixture with a WAN that publishes DNS servers and a delegated prefix
/// whose /64 for the LAN is 2001:db8:60::/64, and DNS Core as `dns` says.
fn local_fixture() -> (Arc<Mutex<Net>>, Harness<LanCore>, Dns) {
    let wan = wan_with_dns();
    let (net, h) = fixture(Some(wan.clone()));
    let dns: Dns = Arc::new(Mutex::new(DnsCoreFake::default()));
    let d = dns.clone();
    h.fake.adapter("plugins.services.resolve", move |args| {
        if args[0]["service"] != "dns.resolver" {
            return Ok(json!({"service": {"id": "wan.adapter", "resources": ["profiles", "sessions", "status"]}}));
        }
        if !d.lock().unwrap().installed {
            return Err("plugins.services.resolve: no authorized provider satisfies service dns.resolver ^1.0.0".to_string());
        }
        Ok(json!({"plugin_id": "dns_core", "service": {"id": "dns.resolver", "version": "1.0.0", "resources": ["status"]}}))
    });
    let d = dns.clone();
    h.fake.adapter("plugins.resources.get", move |args| {
        if args[0] == "dns_core" {
            let status = d.lock().unwrap().status.clone();
            return Ok(status.map(|data| json!({"key": "default", "data": data, "enabled": true})).unwrap_or(Value::Null));
        }
        Ok(wan.clone())
    });
    h.fake.adapter("net.prefix.subnet", |_| Ok(json!("2001:db8:60::/64")));
    (net, h, dns)
}

fn listener(address: &str, listening: bool, error: &str) -> Value {
    json!({"interface": "br-t", "address": address, "port": 53, "listening": listening, "error": error})
}

/// DNS Core serving br-t on port 53 with these listeners.
fn serve(dns: &Dns, listeners: Value) {
    let mut d = dns.lock().unwrap();
    d.installed = true;
    d.status = Some(json!({"state": "running", "interfaces": ["br-t"], "port": 53, "listeners": listeners}));
}

fn listening_everywhere() -> Value {
    json!([listener("192.168.60.1", true, ""), listener("fe80::1", true, ""), listener("2001:db8:99::1", true, ""), listener("2001:db8:60::1", true, "")])
}

fn lan_profile(mode: &str) -> Value {
    json!({"lan_id": "default", "bridge": "br-t", "ports": ["lanp0"], "addresses": ["192.168.60.1/24"], "dhcpv4_enabled": true, "dns_mode": mode})
}

/// The DNS servers of the DHCPv4 and the IPv6 plan.
fn handed_out(h: &Harness<LanCore>) -> (Value, Value) {
    (h.fake.data("dhcpv4_plans", "default")["dns_servers"].clone(), h.fake.data("ipv6_assignment_plans", "default")["dns_servers"].clone())
}

fn local_status(h: &Harness<LanCore>) -> Value {
    h.fake.data("status", "default")["dns"]["local"].clone()
}

fn shift_clock(ms: u64) {
    CLOCK_SHIFT.with(|shift| shift.set(shift.get() + ms));
}

fn dns_core_calls(h: &Harness<LanCore>) -> usize {
    let resolves = h.fake.calls_to("plugins.services.resolve").iter().filter(|args| args[0]["service"] == "dns.resolver").count();
    let reads = h.fake.calls_to("plugins.resources.get").iter().filter(|args| args[0] == "dns_core").count();
    resolves + reads
}

#[test]
fn local_mode_is_a_profile_dns_mode_and_backup_defaults_off() {
    let profile = normalize_profile("lan", &json!({"dns_mode": "LOCAL"})).unwrap();
    assert_eq!(profile["dns_mode"], "local");
    assert_eq!(profile["dns_local_backup"], false);
    assert_eq!(normalize_profile("lan", &json!({"dns_mode": "local", "dns_local_backup": true})).unwrap()["dns_local_backup"], true);
    // The other modes' records stay as they were.
    assert!(normalize_profile("lan", &json!({"dns_mode": "auto"})).unwrap().get("dns_local_backup").is_none());
    assert!(normalize_profile("lan", &json!({"dns_mode": "nope"})).unwrap_err().to_string().contains("local"));
}

#[test]
fn local_mode_hands_out_the_gateway_and_the_address_inside_the_lan_prefix_when_dns_core_listens() {
    let (_, mut h, dns) = local_fixture();
    serve(&dns, listening_everywhere());
    h.action("apply_network", lan_profile("local")).unwrap();
    assert_eq!(handed_out(&h), (json!(["192.168.60.1"]), json!(["2001:db8:60::1"])));
    let status = h.fake.data("status", "default");
    assert_eq!(status["dns"]["mode"], "local");
    assert_eq!(status["dns"]["source"], "dns_core");
    assert_eq!(
        status["dns"]["local"],
        json!({"state": "active", "code": "", "reason": "", "ipv4": ["192.168.60.1"], "ipv6": ["2001:db8:60::1"], "backup": false, "pending_since_ms": null})
    );
    assert_eq!(h.fake.data("dhcpv4_plans", "default")["dns_mode"], "local");
    assert_eq!(h.fake.data("ipv6_assignment_plans", "default")["dns_mode"], "local");
    assert!(h.fake.timer(dns_local::GRACE_TIMER).is_none());
}

#[test]
fn the_ipv6_address_is_never_link_local_and_none_means_no_ipv6_dns_without_backup() {
    let (_, mut h, dns) = local_fixture();
    // Outside the /64 when nothing inside listens; one that does not listen
    // is not handed out.
    serve(&dns, json!([listener("192.168.60.1", true, ""), listener("fe80::1", true, ""), listener("2001:db8:60::1", false, "bind: cannot assign requested address"), listener("fd00::1", true, "")]));
    h.action("apply_network", lan_profile("local")).unwrap();
    assert_eq!(handed_out(&h), (json!(["192.168.60.1"]), json!(["fd00::1"])));

    // Only link-local: no IPv6 DNS at all, not the WAN's either.
    serve(&dns, json!([listener("192.168.60.1", true, ""), listener("fe80::1", true, "")]));
    h.fire_timer(REPAIR_TIMER).unwrap();
    assert_eq!(handed_out(&h), (json!(["192.168.60.1"]), json!([])));
    assert_eq!(local_status(&h)["ipv6"], json!([]));

    // With backup the WAN's IPv6 servers are the ones.
    let mut profile = lan_profile("local");
    profile["dns_local_backup"] = json!(true);
    h.action("apply_network", profile).unwrap();
    assert_eq!(handed_out(&h), (json!(["192.168.60.1", WAN_DNS4]), json!([WAN_DNS6])));
}

#[test]
fn backup_puts_the_wan_servers_after_the_routers_own_in_both_families() {
    let (_, mut h, dns) = local_fixture();
    serve(&dns, listening_everywhere());
    let mut profile = lan_profile("local");
    profile["dns_local_backup"] = json!(true);
    h.action("apply_network", profile).unwrap();
    assert_eq!(handed_out(&h), (json!(["192.168.60.1", WAN_DNS4]), json!(["2001:db8:60::1", WAN_DNS6])));
    assert_eq!(local_status(&h)["backup"], true);
    assert_eq!(h.fake.data("status", "default")["dns"]["servers"], json!(["192.168.60.1", WAN_DNS4, "2001:db8:60::1", WAN_DNS6]));
}

#[test]
fn a_lan_dns_core_does_not_serve_gets_the_wan_servers_as_auto_does_and_says_why() {
    let (_, mut h, dns) = local_fixture();
    h.action("apply_network", lan_profile("auto")).unwrap();
    let auto = handed_out(&h);
    let auto_source = h.fake.data("status", "default")["dns"]["source"].clone();
    assert_eq!(auto, (json!([WAN_DNS4]), json!([WAN_DNS6])));

    let running = |interfaces: Value, port: u64| json!({"state": "running", "interfaces": interfaces, "port": port, "listeners": [listener("192.168.60.1", true, "")]});
    let cases = [
        ("not_installed", false, None),
        ("not_installed", true, None),
        ("disabled", true, Some(json!({"state": "disabled", "interfaces": ["br-t"], "port": 53, "listeners": []}))),
        ("not_listed", true, Some(running(json!(["br-lan"]), 53))),
        ("port", true, Some(running(json!(["br-t"]), 5353))),
    ];
    for (code, installed, status) in cases {
        *dns.lock().unwrap() = DnsCoreFake { installed, status };
        h.action("apply_network", lan_profile("local")).unwrap();
        assert_eq!(handed_out(&h), auto, "{code}");
        let state = h.fake.data("status", "default")["dns"].clone();
        assert_eq!(state["source"], auto_source, "{code}");
        assert_eq!(state["local"]["state"], "fallback", "{code}");
        assert_eq!(state["local"]["code"], code, "{state}");
        assert!(!js::text(&state["local"]["reason"]).is_empty(), "{state}");
        assert_eq!(state["local"]["pending_since_ms"], Value::Null);
        assert!(h.fake.timer(dns_local::GRACE_TIMER).is_none(), "{code}: nothing to wait for");
    }
}

#[test]
fn an_unbound_gateway_keeps_the_local_address_for_thirty_seconds_then_falls_back() {
    let (_, mut h, dns) = local_fixture();
    serve(&dns, json!([listener("192.168.60.1", false, "bind: address already in use")]));
    h.action("apply_network", lan_profile("local")).unwrap();
    assert_eq!(handed_out(&h), (json!(["192.168.60.1"]), json!([])));
    let local = local_status(&h);
    assert_eq!(local["state"], "pending", "{local}");
    let since = local["pending_since_ms"].as_u64().expect("the wait is remembered");
    let timer = h.fake.timer(dns_local::GRACE_TIMER).expect("the grace timer is armed");
    assert!((30_000..=30_050).contains(&timer["delay_ms"].as_u64().unwrap()), "{timer}");
    assert_eq!(timer["kind"], "timeout");

    // Before the end, a repair keeps waiting from the same moment.
    shift_clock(20_000);
    h.fire_timer(REPAIR_TIMER).unwrap();
    assert_eq!(local_status(&h)["state"], "pending");
    assert_eq!(local_status(&h)["pending_since_ms"], since);
    assert!(h.fake.timer(dns_local::GRACE_TIMER).unwrap()["delay_ms"].as_u64().unwrap() <= 10_050);

    shift_clock(10_100);
    h.fire_timer(dns_local::GRACE_TIMER).unwrap();
    let local = local_status(&h);
    assert_eq!(local["state"], "fallback", "{local}");
    assert_eq!(local["code"], "not_bound");
    assert!(js::text(&local["reason"]).contains("address already in use"), "{local}");
    assert_eq!(handed_out(&h), (json!([WAN_DNS4]), json!([WAN_DNS6])));
    assert!(h.fake.timer(dns_local::GRACE_TIMER).is_none());

    // The wait does not start over on the next repair.
    h.fire_timer(REPAIR_TIMER).unwrap();
    assert_eq!(local_status(&h)["state"], "fallback");
    assert_eq!(local_status(&h)["pending_since_ms"], since);

    // Once DNS Core binds, its status change brings the router back.
    serve(&dns, json!([listener("192.168.60.1", true, "")]));
    h.emit("resource.changed", json!({"plugin_id": "dns_core", "resource_id": "status", "operation": "set", "key": "default"})).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    assert_eq!(local_status(&h)["state"], "active");
    assert_eq!(local_status(&h)["pending_since_ms"], Value::Null);
    assert_eq!(handed_out(&h).0, json!(["192.168.60.1"]));
}

#[test]
fn a_bridge_dns_core_has_no_listener_on_yet_waits_too() {
    let (_, mut h, dns) = local_fixture();
    // Booting: the bridge is listed, its address not bound yet.
    serve(&dns, json!([]));
    h.action("apply_network", lan_profile("local")).unwrap();
    assert_eq!(local_status(&h)["state"], "pending");
    assert_eq!(handed_out(&h).0, json!(["192.168.60.1"]));
    shift_clock(30_100);
    h.fire_timer(dns_local::GRACE_TIMER).unwrap();
    let local = local_status(&h);
    assert_eq!((local["state"].clone(), local["code"].clone()), (json!("fallback"), json!("not_bound")));
    assert!(js::text(&local["reason"]).contains("no listener"), "{local}");
}

#[test]
fn without_a_dhcpv4_gateway_any_listener_on_the_bridge_decides() {
    let (_, mut h, dns) = local_fixture();
    let mut profile = lan_profile("local");
    profile["dhcpv4_enabled"] = json!(false);
    serve(&dns, json!([listener("192.168.60.1", true, ""), listener("2001:db8:60::1", true, "")]));
    h.action("apply_network", profile.clone()).unwrap();
    let local = local_status(&h);
    assert_eq!(local["state"], "active", "{local}");
    assert_eq!(local["ipv4"], json!(["192.168.60.1"]));
    assert_eq!(h.fake.data("ipv6_assignment_plans", "default")["dns_servers"], json!(["2001:db8:60::1"]));

    serve(&dns, json!([listener("192.168.60.1", false, "bind: address already in use")]));
    h.action("apply_network", profile).unwrap();
    assert_eq!(local_status(&h)["state"], "pending");
    assert_eq!(local_status(&h)["ipv4"], json!(["192.168.60.1"]));
}

#[test]
fn the_other_modes_make_no_dns_core_call_and_hand_out_what_they_did() {
    for (mode, extra) in [("auto", json!({})), ("manual", json!({"dns_servers": ["9.9.9.9", "2620:fe::fe"]})), ("disabled", json!({}))] {
        let mut profile = lan_profile(mode);
        for (key, value) in extra.as_object().unwrap() {
            profile[key] = value.clone();
        }
        // The same steps without DNS Core and with DNS Core serving.
        let steps = |h: &mut Harness<LanCore>| {
            h.action("apply_network", profile.clone()).unwrap();
            h.reconcile().unwrap();
            h.fire_timer(REPAIR_TIMER).unwrap();
            // DNS Core's status is not news to a LAN in one of these modes.
            h.emit("resource.changed", json!({"plugin_id": "dns_core", "resource_id": "status", "operation": "set", "key": "default"})).unwrap();
            assert!(h.fake.timer(EVENT_TIMER).is_none());
        };
        let (_, mut old, _) = local_fixture();
        steps(&mut old);
        let (_, mut h, dns) = local_fixture();
        serve(&dns, listening_everywhere());
        steps(&mut h);
        assert_eq!(dns_core_calls(&h), 0, "{mode}: {:?}", h.fake.call_names());
        assert_eq!(h.fake.call_names(), old.fake.call_names(), "{mode}: the same host calls");
        assert!(!h.fake.calls().iter().any(|(_, args)| args[0] == dns_local::GRACE_TIMER), "{mode} touches the grace timer");
        for resource in ["dhcpv4_plans", "ipv6_assignment_plans", "status", "profiles"] {
            assert_eq!(h.fake.data(resource, "default"), old.fake.data(resource, "default"), "{mode} {resource}");
        }
        let status = h.fake.data("status", "default");
        assert!(status["dns"].get("local").is_none(), "{mode}: {status}");
        assert!(h.fake.data("profiles", "default").get("dns_local_backup").is_none());
    }
    // Manual still hands out its own servers.
    let (_, mut h, _) = local_fixture();
    let mut profile = lan_profile("manual");
    profile["dns_servers"] = json!(["9.9.9.9", "2620:fe::fe"]);
    h.action("apply_network", profile).unwrap();
    assert_eq!(handed_out(&h), (json!(["9.9.9.9"]), json!(["2620:fe::fe"])));
}

/// lan_core is in the stable bundle, dns_core is not: lan_core must load and
/// work with no dns_core at all. The host reads `resource_access` and
/// optional dependencies only as grants and hints, never as requirements.
#[test]
fn lan_core_works_without_dns_core_installed() {
    let manifest: Value = include_str!("../plugin.json").parse().unwrap();
    let dependencies = js::array(&manifest["dependencies"]);
    assert!(!dependencies.iter().any(|dependency| dependency["id"] == "dns_core" && dependency["optional"] != true), "{dependencies:?}");
    let access = js::array(&manifest["control"]["resource_access"]);
    assert!(access.contains(&json!({"plugin": "dns_core", "resource": "status", "methods": ["get"]})), "{access:?}");

    let (_, mut h, _) = local_fixture();
    h.action("apply_network", lan_profile("local")).unwrap();
    assert_eq!(h.fake.data("status", "default")["phase"], "applied");
    assert_eq!(local_status(&h)["code"], "not_installed");
    assert_eq!(handed_out(&h), (json!([WAN_DNS4]), json!([WAN_DNS6])));
    let answer = h.query("dns_local_status", json!({"bridge": "br-t"}));
    assert_eq!(answer["provider"], false);
    assert_eq!(answer["state"], "not_installed");
    assert_eq!(answer["bridges"]["br-t"]["available"], false);
}

#[test]
fn dns_local_status_says_per_bridge_whether_the_router_can_be_the_dns_server() {
    let (_, mut h, dns) = local_fixture();
    serve(&dns, json!([listener("192.168.60.1", true, ""), listener("fe80::1", true, ""), listener("2001:db8:60::1", true, ""), listener("2001:db8:61::1", false, "busy")]));
    let answer = h.query("dns_local_status", json!({"bridges": ["br-t", "br-guest"]}));
    assert_eq!(answer["provider"], true);
    assert_eq!(answer["state"], "running");
    assert_eq!(
        answer["bridges"]["br-t"],
        json!({"available": true, "managed": true, "bound": true, "code": "", "reason": "", "ipv4": ["192.168.60.1"], "ipv6": ["2001:db8:60::1"]})
    );
    let guest = &answer["bridges"]["br-guest"];
    assert_eq!((guest["available"].clone(), guest["managed"].clone(), guest["code"].clone()), (json!(false), json!(false), json!("not_listed")));
    assert!(js::text(&guest["reason"]).contains("br-guest"));

    // Listed but nothing bound: managed, not available.
    serve(&dns, json!([listener("192.168.60.1", false, "bind: address already in use")]));
    let tee = h.query("dns_local_status", json!({"bridge": "br-t"}))["bridges"]["br-t"].clone();
    assert_eq!((tee["available"].clone(), tee["managed"].clone(), tee["bound"].clone()), (json!(false), json!(true), json!(false)));
    assert_eq!(tee["code"], "not_bound");
    assert!(js::text(&tee["reason"]).contains("address already in use"), "{tee}");

    dns.lock().unwrap().status = Some(json!({"state": "disabled", "interfaces": ["br-t"], "port": 53, "listeners": []}));
    let answer = h.query("dns_local_status", json!({"bridge": "br-t"}));
    assert_eq!(answer["state"], "disabled");
    assert_eq!(answer["bridges"]["br-t"]["code"], "disabled");

    // Names are checked like every other interface name here.
    assert!(h.action("dns_local_status", json!({})).is_err());
    assert!(h.action("dns_local_status", json!({"bridge": "br t"})).is_err());
    assert!(h.action("dns_local_status", json!({"bridges": "br-t"})).is_err());
    let many: Vec<String> = (0..33).map(|i| format!("br{i}")).collect();
    assert!(h.action("dns_local_status", json!({"bridges": many})).is_err());
    // It reads, it writes nothing.
    h.fake.clear_calls();
    h.query("dns_local_status", json!({"bridge": "br-t"}));
    assert!(h.fake.calls_to("resources.set").is_empty());
}

#[test]
fn a_dns_core_status_change_arms_one_repair() {
    let (_, mut h, dns) = local_fixture();
    serve(&dns, listening_everywhere());
    h.action("apply_network", lan_profile("local")).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_none());
    assert_eq!(h.emit("resource.changed", json!({"plugin_id": "dns_core", "resource_id": "status", "operation": "set", "key": "default"})).unwrap(), 1);
    assert!(h.fake.timer(EVENT_TIMER).is_some());
}

#[test]
fn a_dns_core_status_change_is_not_news_while_no_profile_is_in_local_mode() {
    let (_, mut h, dns) = local_fixture();
    serve(&dns, listening_everywhere());
    h.action("apply_network", lan_profile("auto")).unwrap();
    h.emit("resource.changed", json!({"plugin_id": "dns_core", "resource_id": "status", "operation": "set", "key": "default"})).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_none(), "an auto LAN does not read DNS Core, so its status does not re-apply it");
    // WAN Core's status still does.
    h.emit("resource.changed", json!({"plugin_id": "wan_core", "resource_id": "status", "operation": "set", "key": "t"})).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_some());
}

#[test]
fn turning_dns_core_off_moves_a_local_lan_to_the_wan_servers_on_its_status_change() {
    let (_, mut h, dns) = local_fixture();
    serve(&dns, listening_everywhere());
    h.action("apply_network", lan_profile("local")).unwrap();
    assert_eq!(handed_out(&h).0, json!(["192.168.60.1"]));
    dns.lock().unwrap().status = Some(json!({"state": "disabled", "interfaces": ["br-t"], "port": 53, "listeners": []}));
    h.emit("resource.changed", json!({"plugin_id": "dns_core", "resource_id": "status", "operation": "set", "key": "default"})).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    assert_eq!(handed_out(&h), (json!([WAN_DNS4]), json!([WAN_DNS6])));
    assert_eq!(local_status(&h)["code"], "disabled");
}

#[test]
fn the_grace_timer_goes_when_no_profile_waits_and_on_deactivate() {
    let (_, mut h, dns) = local_fixture();
    serve(&dns, json!([listener("192.168.60.1", false, "")]));
    h.action("apply_network", lan_profile("local")).unwrap();
    assert!(h.fake.timer(dns_local::GRACE_TIMER).is_some());
    // Switching the profile to auto clears the timer this instance armed.
    h.action("apply_network", lan_profile("auto")).unwrap();
    assert!(h.fake.timer(dns_local::GRACE_TIMER).is_none());

    h.action("apply_network", lan_profile("local")).unwrap();
    assert!(h.fake.timer(dns_local::GRACE_TIMER).is_some());
    h.deactivate().unwrap();
    assert!(h.fake.timer(dns_local::GRACE_TIMER).is_none());
}

#[test]
fn hardening_validation_read_only_dns_local_and_disabled_error_isolation() {
    // Profile validation rejects invalid CIDRs, DNS IPs, nat_type, wan_egress collisions, bad ifaces.
    for bad in [
        json!({"bridge": "br-lan", "addresses": ["not-a-cidr"]}),
        json!({"bridge": "br-lan", "dns_mode": "manual", "dns_servers": ["1.1.1.1:53"]}),
        json!({"bridge": "br-lan", "nat_type": "cone"}),
        json!({"bridge": "br-lan", "wan_egress_interface": "br-lan"}),
        json!({"bridge": "br-lan", "ports": ["eth1"], "wan_egress_interface": "eth1"}),
        json!({"bridge": "br-lan", "wan_egress_source_ip": "not-an-ip"}),
        json!({"bridge": "br:bad"}),
    ] {
        assert!(normalize_profile("default", &bad).is_err(), "{bad}");
    }
    // Resetting ipv6_subnet_id to 0 overrides legacy pd_subnet_id.
    let reset = normalize_profile("default", &json!({"bridge": "br-lan", "ipv6_subnet_id": 0, "pd_subnet_id": 5})).unwrap();
    assert_eq!(reset["ipv6_subnet_id"], 0);

    // Unrelated plugin status events must not arm LAN repair.
    let (_, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0"})).unwrap();
    h.emit("resource.changed", json!({"plugin_id": "firewall", "resource_id": "status", "operation": "update", "key": "default"})).unwrap();
    assert!(h.fake.timer(EVENT_TIMER).is_none());

    // Read-only mode blocks apply_network & teardown while allowing traffic_stats & dns_local_status.
    let run_ro = |h: &mut Harness<LanCore>, id: &str, payload: Value| {
        let ctx = json!({"kind": "action", "action": {"id": id}, "payload": payload, "request": {"source": "api", "read_only": true}});
        h.run(veer_plugin::MsgKind::Action, "onAction", ctx)
    };
    assert!(run_ro(&mut h, "apply_network", json!({"lan_id": "default"})).unwrap_err().to_string().contains("read-only"));
    assert!(run_ro(&mut h, "teardown", json!({"lan_id": "default"})).unwrap_err().to_string().contains("read-only"));
    assert!(run_ro(&mut h, "traffic_stats", json!({"lan_id": "default"})).is_ok());

    // Link-local-only DNS listener must NOT falsely mark local DNS as available/bound.
    let (_, mut lh, dns) = local_fixture();
    serve(&dns, json!([listener("fe80::1", true, "")]));
    let st = lh.query("dns_local_status", json!({"bridges": ["br-t"]}));
    assert_eq!(st["bridges"]["br-t"]["available"], false);
    assert_eq!(st["bridges"]["br-t"]["bound"], false);

    // Teardown clears GRACE_TIMER for a pending local profile.
    serve(&dns, json!([listener("192.168.60.1", false, "")]));
    lh.action("apply_network", lan_profile("local")).unwrap();
    assert!(lh.fake.timer(dns_local::GRACE_TIMER).is_some());
    lh.action("teardown", json!({"lan_id": "default"})).unwrap();
    assert!(lh.fake.timer(dns_local::GRACE_TIMER).is_none());
}

fn reservation_lan(h: &mut Harness<LanCore>) {
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "addresses": ["192.168.60.1/24"], "dhcpv4_enabled": true})).unwrap();
}

/// What the stored DHCPv4 plan reserves, as "mac address remark".
fn planned(h: &Harness<LanCore>) -> Vec<String> {
    let entry = |item: &Value| format!("{} {} {}", js::text(&item["mac_address"]), js::text(&item["ipv4_address"]), js::text(&item["remark"]));
    js::array(&h.fake.data("dhcpv4_plans", "default")["reservations"]).iter().map(entry).collect()
}

#[test]
fn a_reservation_reaches_the_dhcpv4_plan_and_nothing_else_is_applied() {
    let (_, mut h) = fixture(None);
    reservation_lan(&mut h);
    let before = h.fake.data("dhcpv4_plans", "default");
    assert!(before.get("reservations").is_none(), "{before}");
    h.fake.clear_calls();
    h.action("set_reservation", json!({"lan_id": "default", "mac_address": "02-00-00-00-00-AA", "ipv4_address": "192.168.60.50", "remark": " printer "})).unwrap();
    assert_eq!(planned(&h), ["02:00:00:00:00:aa 192.168.60.50 printer"]);
    assert!(!h.fake.call_names().iter().any(|name| name.starts_with("net.")), "no link work: {:?}", h.fake.call_names());
    // The plan is otherwise as it was.
    let mut after = h.fake.data("dhcpv4_plans", "default");
    reservations::set_in_plan(&mut after, Vec::new());
    assert_eq!(after, before);

    // A second device, then the first one moves; kept by address.
    h.action("set_reservation", json!({"lan_id": "default", "mac_address": "0200.0000.00bb", "ipv4_address": "192.168.60.9"})).unwrap();
    h.action("set_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:aa", "ipv4_address": "192.168.60.200", "remark": "printer"})).unwrap();
    let want = ["02:00:00:00:00:bb 192.168.60.9 ", "02:00:00:00:00:aa 192.168.60.200 printer"];
    assert_eq!(planned(&h), want);
    // A full apply, the repair timer and saving the profile keep them.
    reservation_lan(&mut h);
    h.fire_timer(REPAIR_TIMER).unwrap();
    assert_eq!(planned(&h), want);
    assert!(h.fake.data("profiles", "default").get("reservations").is_none());
    assert!(h.fake.data("status", "default")["dhcpv4_plan"].get("reservations").is_none(), "the status record stays small");

    // Deleting one, and one that is not there.
    h.action("delete_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:BB"})).unwrap();
    assert_eq!(planned(&h), want[1..]);
    h.fake.clear_calls();
    h.action("delete_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:bb"})).unwrap();
    assert!(!h.fake.call_names().iter().any(|name| name == "resources.set"));
    h.action("delete_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:aa"})).unwrap();
    assert_eq!(h.fake.data("dhcpv4_plans", "default"), before);
}

#[test]
fn a_reservation_must_fit_the_lan() {
    let (_, mut h) = fixture(None);
    reservation_lan(&mut h);
    h.action("set_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:01", "ipv4_address": "192.168.60.50"})).unwrap();
    let mut refused = |mut payload: Value, want: &str| {
        payload["lan_id"] = js::or(g(&payload, "lan_id"), &json!("default")).clone();
        let err = h.action("set_reservation", payload.clone()).unwrap_err().to_string();
        assert!(err.contains(want), "{payload}: {err}");
    };
    let mac = "02:00:00:00:00:02";
    refused(json!({"mac_address": mac, "ipv4_address": "192.168.61.5"}), "outside the LAN's subnet 192.168.60.0/24");
    refused(json!({"mac_address": mac, "ipv4_address": "192.168.60.1"}), "router's own address");
    refused(json!({"mac_address": mac, "ipv4_address": "192.168.60.0"}), "not a host address");
    refused(json!({"mac_address": mac, "ipv4_address": "192.168.60.255"}), "not a host address");
    refused(json!({"mac_address": mac, "ipv4_address": "192.168.60.50"}), "already reserved for 02:00:00:00:00:01");
    refused(json!({"mac_address": mac, "ipv4_address": "2001:db8::1"}), "must be an IPv4 address");
    refused(json!({"mac_address": mac, "ipv4_address": ""}), "must be an IPv4 address");
    for bad in ["", "02:00:00:00:00", "02:00:00:00:00:0g", "01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"] {
        refused(json!({"mac_address": bad, "ipv4_address": "192.168.60.51"}), "MAC address");
    }
    refused(json!({"mac_address": mac, "ipv4_address": "192.168.60.51", "remark": "x".repeat(65)}), "remark");
    refused(json!({"mac_address": mac, "ipv4_address": "192.168.60.51", "remark": "a\nb"}), "remark");
    refused(json!({"lan_id": "guest", "mac_address": mac, "ipv4_address": "192.168.60.51"}), "no LAN guest");
    assert!(h.action("set_reservation", json!({"mac_address": mac, "ipv4_address": "192.168.60.51"})).unwrap_err().to_string().contains("lan_id is required"));
    assert_eq!(planned(&h), ["02:00:00:00:00:01 192.168.60.50 "]);
}

/// The host refuses a whole plan for one reservation outside its subnet.
#[test]
fn reservations_of_another_subnet_wait_outside_the_plan() {
    let (_, mut h) = fixture(None);
    reservation_lan(&mut h);
    h.action("set_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:01", "ipv4_address": "192.168.60.50"})).unwrap();
    h.action("set_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:02", "ipv4_address": "192.168.60.51"})).unwrap();
    let moved = |h: &mut Harness<LanCore>, address: &str| {
        h.action("apply_network", json!({"lan_id": "default", "addresses": [address], "dhcpv4_cidr": address, "dhcpv4_enabled": true})).unwrap();
    };
    moved(&mut h, "192.168.70.1/24");
    assert!(planned(&h).is_empty());
    assert_eq!(h.fake.data("dhcpv4_plans", "default")["enabled"], true);
    // The router itself takes one of the addresses.
    moved(&mut h, "192.168.60.50/24");
    assert_eq!(planned(&h), ["02:00:00:00:00:02 192.168.60.51 "]);
    moved(&mut h, "192.168.60.1/24");
    assert_eq!(planned(&h).len(), 2);
}

#[test]
fn a_lan_without_dhcpv4_keeps_reservations_until_it_serves() {
    let (_, mut h) = fixture(None);
    let mut profile = json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "addresses": ["192.168.60.1/24"], "dhcpv4_enabled": false});
    h.action("apply_network", profile.clone()).unwrap();
    h.action("set_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:01", "ipv4_address": "192.168.60.50"})).unwrap();
    assert!(planned(&h).is_empty());
    profile["dhcpv4_enabled"] = json!(true);
    h.action("apply_network", profile).unwrap();
    assert_eq!(planned(&h).len(), 1);
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    assert!(planned(&h).is_empty(), "a plan that serves nothing carries none");
}

#[test]
fn a_refused_plan_puts_the_stored_reservations_back() {
    let (_, mut h) = fixture(None);
    reservation_lan(&mut h);
    h.action("set_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:01", "ipv4_address": "192.168.60.50"})).unwrap();
    let stored = h.fake.data("reservations", "default");
    let fake = h.fake.clone();
    h.fake.adapter("resources.set", move |args| {
        if args[0] == "dhcpv4_plans" && args[2]["reservations"].as_array().is_some_and(|items| items.len() > 1) {
            return Err("resources.set: apply dhcpv4_plans: refused".to_string());
        }
        fake.call_builtin("resources.set", args)
    });
    let err = h.action("set_reservation", json!({"lan_id": "default", "mac_address": "02:00:00:00:00:02", "ipv4_address": "192.168.60.51"})).unwrap_err().to_string();
    assert!(err.contains("refused") && !err.contains("restore"), "{err}");
    assert_eq!(h.fake.data("reservations", "default"), stored);
    assert_eq!(planned(&h).len(), 1);
}

#[test]
fn the_reservation_limit_fits_the_records() {
    let (_, mut h) = fixture(None);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "addresses": ["10.0.0.1/16"], "dhcpv4_enabled": true})).unwrap();
    // The longest remark in UTF-8: four bytes a character.
    let remark = "\u{1F5A8}".repeat(64);
    let set = |h: &mut Harness<LanCore>, i: usize| {
        h.action("set_reservation", json!({"lan_id": "default", "mac_address": format!("02:00:00:00:{:02x}:{:02x}", i >> 8, i & 255), "ipv4_address": format!("10.0.{}.{}", 100 + i / 200, 10 + i % 200), "remark": remark}))
    };
    for i in 0..reservations::MAX_RESERVATIONS {
        set(&mut h, i).unwrap();
    }
    assert!(set(&mut h, 999).unwrap_err().to_string().contains("at most 200"));
    set(&mut h, 7).unwrap();
    let manifest: Value = include_str!("../plugin.json").parse().unwrap();
    for id in ["reservations", "dhcpv4_plans"] {
        let resource = js::array(&manifest["control"]["register"]["resources"]).into_iter().find(|resource| resource["id"] == id).unwrap();
        let size = h.fake.data(id, "default").to_string().len() as u64;
        assert!(size < resource["max_record_bytes"].as_u64().unwrap(), "{id}: {size} bytes");
    }
}

/// A LAN of this router on a WAN with a lower MTU, over links that keep their
/// addresses, with a bridge `vmbr9` that was there before.
fn interruptible_lan() -> (Arc<Mutex<Net>>, Harness<LanCore>) {
    let wan = json!({"enabled": true, "data": {"phase": "applied", "egress_nat_parent_interface": "veerlocal0", "mtu": 1492, "pd_prefix": "2001:db8:100::/56", "ipv4": "198.51.100.2"}});
    let (net, h) = fixture(Some(wan));
    net.lock().unwrap().links.insert("vmbr9".into(), json!({"name": "vmbr9", "ifindex": 90, "kind": "bridge", "up": true, "addresses": ["10.9.9.1/24"]}));
    for (method, add) in [("net.addr.replace", true), ("net.addr.delete", false)] {
        let m = net.clone();
        h.fake.adapter(method, move |args| {
            let (name, cidr) = (args[0]["interface"].as_str().unwrap(), &args[0]["cidr"]);
            let mut n = m.lock().unwrap();
            let link = n.links.get_mut(name).ok_or_else(|| format!("inspect current state: link not found: {name}"))?;
            let mut addresses = js::array(&link["addresses"]);
            addresses.retain(|held| held != cidr);
            if add {
                addresses.push(cidr.clone());
            }
            link["addresses"] = json!(addresses);
            Ok(Value::Null)
        });
    }
    let m = net.clone();
    h.fake.adapter("net.link.delete", move |args| {
        let mut n = m.lock().unwrap();
        let name = args[0].as_str().unwrap();
        if !n.owned.remove(name) {
            return Err("net.link.delete: only links created and owned by this plugin may be deleted".to_string());
        }
        n.links.remove(name);
        for link in n.links.values_mut().filter(|link| link["master_name"] == name) {
            link.as_object_mut().unwrap().remove("master_name");
        }
        Ok(Value::Null)
    });
    (net, h)
}

/// What the kernel holds of it, and what the host serves on it.
fn lan_holds(net: &Arc<Mutex<Net>>, h: &Harness<LanCore>) -> Value {
    let n = net.lock().unwrap();
    let links: Vec<Value> = n.links.values().map(|link| json!([link["name"], link.get("master_name"), js::array(&link["addresses"]), n.gro.get(link["name"].as_str().unwrap())])).collect();
    let plans = ["egress_nat_plans", "dhcpv4_plans", "ipv6_assignment_plans"].map(|plans| {
        let record = h.fake.record(plans, "default").unwrap_or(Value::Null);
        if record["enabled"] == true { record["data"].clone() } else { Value::Null }
    });
    json!([links, plans])
}

type Step<'a> = &'a dyn Fn(&mut Harness<LanCore>) -> Result<()>;

fn applied(payload: Value) -> impl Fn(&mut Harness<LanCore>) -> Result<()> {
    move |h| h.action("apply_network", js::merge(&json!({"lan_id": "default", "dhcpv4_enabled": true}), &payload)).map(|_| ())
}

/// `step` interrupted at every host call: with the same change or another one
/// after it the LAN is what that one makes of it, and after a teardown it is
/// as before the first apply.
fn interrupted_anywhere(steps: &[Step], step: Step, bridge: &str) {
    let last = applied(json!({"bridge": bridge, "preserve_bridge": false, "ports": ["lanp1"], "addresses": ["10.0.2.1/24"]}));
    let teardown = |h: &mut Harness<LanCore>| h.action("teardown", json!({"lan_id": "default"})).map(|_| ());
    let before = {
        let (net, h) = interruptible_lan();
        lan_holds(&net, &h)
    };
    let start = || {
        let (net, mut h) = interruptible_lan();
        for step in steps {
            step(&mut h).unwrap();
        }
        (net, h)
    };
    for (then, next) in [("again", Some(step)), ("another", Some(&last as Step)), ("teardown", None)] {
        let expected = next.map(|next| {
            let (net, mut h) = start();
            step(&mut h).unwrap();
            next(&mut h).unwrap();
            lan_holds(&net, &h)
        });
        interrupt_everywhere(start, |h| drop(step(h)), |net, h, at| {
            let at = format!("then {then}, {at}");
            if let Some(next) = next {
                next(h).unwrap_or_else(|err| panic!("{at}: {err}"));
                if h.fake.timer(REPAIR_TIMER).is_some() {
                    h.fire_timer(REPAIR_TIMER).unwrap();
                }
                assert_eq!(Some(lan_holds(net, h)), expected, "{at}: {}", h.fake.data("status", "default"));
            }
            for _ in 0..2 {
                teardown(h).unwrap_or_else(|err| panic!("{at}: teardown: {err}"));
            }
            assert_eq!(lan_holds(net, h), before, "{at}: {}", h.fake.data("status", "default"));
        });
    }
}

fn own_bridge() -> impl Fn(&mut Harness<LanCore>) -> Result<()> {
    applied(json!({"bridge": "brlan0", "ports": ["lanp0"], "addresses": ["10.0.0.1/24"]}))
}

/// One that was there before.
fn shared_bridge() -> impl Fn(&mut Harness<LanCore>) -> Result<()> {
    applied(json!({"bridge": "vmbr9", "ports": ["lanp0"], "addresses": ["10.0.0.1/24"], "preserve_bridge": false}))
}

#[test]
fn a_first_apply_interrupted_anywhere_is_caught_up_with() {
    interrupted_anywhere(&[], &own_bridge(), "brlan0");
}

#[test]
fn a_first_apply_on_a_bridge_that_was_there_interrupted_anywhere_is_caught_up_with() {
    interrupted_anywhere(&[], &shared_bridge(), "vmbr9");
}

#[test]
fn other_ports_and_addresses_interrupted_anywhere_are_caught_up_with() {
    let other = applied(json!({"ports": ["lanp0", "lanp1"], "addresses": ["10.0.1.1/24", "fd00::1/64"]}));
    interrupted_anywhere(&[&own_bridge()], &other, "brlan0");
    interrupted_anywhere(&[&shared_bridge()], &other, "vmbr9");
}

#[test]
fn a_move_off_the_own_bridge_interrupted_anywhere_is_caught_up_with() {
    interrupted_anywhere(&[&own_bridge()], &shared_bridge(), "vmbr9");
}

#[test]
fn a_move_to_an_own_bridge_interrupted_anywhere_is_caught_up_with() {
    interrupted_anywhere(&[&shared_bridge()], &own_bridge(), "brlan0");
}

#[test]
fn a_teardown_interrupted_anywhere_is_caught_up_with() {
    let teardown = |h: &mut Harness<LanCore>| h.action("teardown", json!({"lan_id": "default"})).map(|_| ());
    interrupted_anywhere(&[&own_bridge()], &teardown, "brlan0");
    interrupted_anywhere(&[&shared_bridge()], &teardown, "vmbr9");
}

/// A second LAN with everything a LAN has.
fn guest(h: &mut Harness<LanCore>) {
    h.action("apply_network", json!({"lan_id": "guest", "bridge": "brguest", "ports": ["lanp1"], "addresses": ["10.1.0.1/24"], "dhcpv4_enabled": true})).unwrap();
}

/// The API takes a profile away and no handler runs for it.
#[test]
fn a_lan_whose_profile_was_deleted_is_taken_down() {
    let plans = |h: &Harness<LanCore>, key: &str| ["egress_nat_plans", "dhcpv4_plans", "ipv6_assignment_plans"].map(|plans| h.fake.record(plans, key).unwrap()["enabled"] == true);
    let deleted = json!({"plugin_id": "lan_core", "resource_id": "profiles", "operation": "delete", "key": "guest"});
    for (name, another) in [("next to another LAN", true), ("the only LAN", false)] {
        let (net, mut h) = interruptible_lan();
        if another {
            h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "addresses": ["10.0.0.1/24"], "dhcpv4_enabled": true})).unwrap();
        }
        guest(&mut h);
        assert_eq!(plans(&h, "guest"), [true; 3], "{name}");
        h.fake.host().resources_delete("profiles", "guest").unwrap();
        h.emit("resource.changed", deleted.clone()).unwrap();
        h.fire_timer(EVENT_TIMER).unwrap();
        assert_eq!(plans(&h, "guest"), [false; 3], "{name}");
        assert_eq!(h.fake.data("status", "guest")["phase"], "deleted", "{name}");
        assert!(h.fake.record("profiles", "guest").is_none(), "{name}: the profile stays deleted");
        let n = net.lock().unwrap();
        assert!(!n.links.contains_key("brguest") && n.links["lanp1"].get("master_name").is_none(), "{name}: {:?}", n.links);
        assert_eq!(n.links.contains_key("brlan0"), another);
        drop(n);
        if another {
            assert_eq!(plans(&h, "default"), [true; 3]);
        }
        assert_eq!(h.fake.timer(REPAIR_TIMER).is_some(), another, "{name}: nothing is left to repair");
    }
}

/// What could not be taken down is tried again, and a restart or switching
/// the plugin off finds such a LAN as well.
#[test]
fn a_lan_without_a_profile_is_found_later() {
    for way in ["repair", "restart", "deactivate"] {
        let (net, mut h) = interruptible_lan();
        guest(&mut h);
        h.fake.host().resources_delete("profiles", "guest").unwrap();
        let fake = h.fake.clone();
        h.fake.adapter("net.link.clearMaster", |_| Err("net.link.clearMaster: device or resource busy".to_string()));
        h.fire_timer(REPAIR_TIMER).unwrap();
        assert_eq!(h.fake.data("status", "guest")["phase"], "delete_partial", "{way}");
        assert!(h.fake.timer(REPAIR_TIMER).is_some(), "{way}: there is something left to do");
        let m = net.clone();
        fake.adapter("net.link.clearMaster", move |args| {
            m.lock().unwrap().links.get_mut(args[0].as_str().unwrap()).unwrap().as_object_mut().unwrap().remove("master_name");
            Ok(Value::Null)
        });
        match way {
            "repair" => h.fire_timer(REPAIR_TIMER).unwrap(),
            "restart" => {
                h.restart().unwrap();
                h.reconcile().unwrap()
            }
            _ => h.deactivate().unwrap(),
        };
        assert_eq!(h.fake.data("status", "guest")["phase"], "deleted", "{way}");
        assert!(h.fake.timers().is_empty(), "{way}");
    }
}

/// While the host brings all plugins up to date it refuses writes to the
/// records this plugin wrote in that pass. The LAN is fine: its plans stay.
#[test]
fn a_repair_whose_records_are_held_back_leaves_the_plans_alone() {
    let (net, mut h) = interruptible_lan();
    let plans = |h: &Harness<LanCore>| ["egress_nat_plans", "dhcpv4_plans", "ipv6_assignment_plans"].map(|plans| h.fake.record(plans, "default").unwrap()["enabled"] == true);
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "addresses": ["10.0.0.1/24"], "dhcpv4_enabled": true})).unwrap();
    for held in ["status", "dhcpv4_plans"] {
        let fake = h.fake.clone();
        h.fake.adapter("resources.set", move |args| {
            if args[0] == held { Err(format!("plugin resource migration is pending: lan_core/{held}")) } else { fake.call_builtin("resources.set", args) }
        });
        {
            let mut n = net.lock().unwrap();
            let state = json!(format!("changed while {held} is held back"));
            n.links.get_mut("lanp0").unwrap()["oper_state"] = state;
        }
        h.fake.edit_record("dhcpv4_plans", "default", |plan| plan["note"] = json!("an older one"));
        h.emit("net.link", json!({"operation": "resync"})).unwrap();
        h.fire_timer(EVENT_TIMER).unwrap();
        assert_eq!(plans(&h), [true; 3], "{held}");
        assert_eq!(h.fake.timer(EVENT_TIMER).expect("another try")["delay_ms"], json!(HELD_BACK_DELAY_MS), "{held}");
        let fake = h.fake.clone();
        h.fake.adapter("resources.set", move |args| fake.call_builtin("resources.set", args));
        h.fire_timer(EVENT_TIMER).unwrap();
        assert_eq!(plans(&h), [true; 3], "{held}");
        assert_eq!(h.fake.data("status", "default")["bridge_members"][0]["oper_state"], format!("changed while {held} is held back"));
        assert!(h.fake.timer(EVENT_TIMER).is_none(), "{held}");
    }
}

#[test]
fn an_apply_of_something_in_place_writes_no_record() {
    let (_, mut h) = interruptible_lan();
    for payload in [json!({"bridge": "brlan0", "ports": ["lanp0", "lanp1"], "addresses": ["10.0.0.1/24", "fd00::1/64"]}), json!({"bridge": "vmbr9", "ports": ["lanp1"]})] {
        h.action("apply_network", js::merge(&json!({"lan_id": "default", "dhcpv4_enabled": true}), &payload)).unwrap();
        h.fire_timer(REPAIR_TIMER).unwrap();
        h.fake.clear_calls();
        h.fire_timer(REPAIR_TIMER).unwrap();
        assert!(h.fake.calls_to("resources.set").is_empty(), "{payload}: {:?}", h.fake.call_names());
    }

    // Nor one that fails the same way each time.
    let (net, mut h) = interruptible_lan();
    h.fake.adapter("net.link.setMaster", |_| Err("net.link.setMaster: device or resource busy".to_string()));
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"]})).unwrap();
    h.fire_timer(REPAIR_TIMER).unwrap();
    assert_eq!(h.fake.data("status", "default")["phase"], "partial");
    h.fake.clear_calls();
    h.fire_timer(REPAIR_TIMER).unwrap();
    assert!(h.fake.calls_to("resources.set").is_empty(), "{:?}", h.fake.call_names());

    // The port was never LAN Core's: whoever took it meanwhile keeps it.
    net.lock().unwrap().links.get_mut("lanp0").unwrap()["master_name"] = json!("vmbr9");
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    assert_eq!(net.lock().unwrap().links["lanp0"]["master_name"], "vmbr9");
    assert_eq!(h.fake.data("status", "default")["phase"], "deleted");
}

/// A port that left the bridge by somebody else's hand is theirs.
#[test]
fn a_port_somebody_put_elsewhere_stays_there() {
    for (what, next) in [("dropped from the profile", json!({"ports": ["lanp1"]})), ("the bridge renamed", json!({"bridge": "brlan1", "ports": ["lanp1"]}))] {
        let (net, mut h) = interruptible_lan();
        h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0", "lanp1"]})).unwrap();
        net.lock().unwrap().links.get_mut("lanp0").unwrap()["master_name"] = json!("vmbr9");
        h.action("apply_network", js::merge(&json!({"lan_id": "default"}), &next)).unwrap();
        assert_eq!(net.lock().unwrap().links["lanp0"]["master_name"], "vmbr9", "{what}");
        assert_eq!(h.fake.data("status", "default")["managed_ports"], json!(["lanp1"]), "{what}");
    }
}

/// Two LANs on one bridge, one of LAN Core's or one that was there before:
/// whichever goes first, and wherever that is cut off, takes only what the
/// other does not have, and the last one takes the rest.
#[test]
fn a_lan_leaves_what_another_one_on_its_bridge_has() {
    let apply = |lan: &'static str, payload: Value| move |h: &mut Harness<LanCore>| h.action("apply_network", js::merge(&json!({"lan_id": lan, "preserve_bridge": false}), &payload)).map(|_| ());
    let teardown = |lan: &'static str| move |h: &mut Harness<LanCore>| h.action("teardown", json!({"lan_id": lan})).map(|_| ());
    let without_profile = |lan: &'static str| move |h: &mut Harness<LanCore>| {
        h.fake.delete_record("profiles", lan);
        h.reconcile().map(|_| ())
    };
    let before = {
        let (net, h) = interruptible_lan();
        lan_holds(&net, &h)
    };
    for bridge in ["brlan0", "vmbr9"] {
        let first = apply("default", json!({"bridge": bridge, "ports": ["lanp0", "lanp1"], "addresses": ["10.0.0.1/24", "10.0.9.1/24"]}));
        let second = apply("guest", json!({"bridge": bridge, "ports": ["lanp1"], "addresses": ["10.0.0.1/24", "10.1.0.1/24"]}));
        let moved = apply("default", json!({"bridge": "brlan7", "ports": ["lanp0"], "addresses": ["10.0.9.1/24"]}));
        // What is on the shared bridge once the first LAN is gone.
        let shared = |net: &Arc<Mutex<Net>>| {
            let n = net.lock().unwrap();
            let mut addresses: Vec<String> = js::array(&n.links.get(bridge).unwrap_or(&Value::Null)["addresses"]).iter().map(js::text).filter(|cidr| cidr != "10.9.9.1/24").collect();
            addresses.sort();
            let ports: Vec<String> = n.links.values().filter(|link| link["master_name"] == bridge).map(|link| js::text(&link["name"])).collect();
            json!([addresses, ports])
        };
        let start = || {
            let (net, mut h) = interruptible_lan();
            first(&mut h).unwrap();
            second(&mut h).unwrap();
            (net, h)
        };
        let (down, gone) = (teardown("default"), without_profile("default"));
        let steps: [(&str, Step); 3] = [("taken down", &down), ("profile deleted", &gone), ("moved to another bridge", &moved)];
        for (what, step) in steps {
            interrupt_everywhere(start, |h| drop(step(h)), |net, h, at| {
                let at = format!("{bridge}, {what}, {at}");
                step(h).unwrap_or_else(|err| panic!("{at}: {err}"));
                assert_eq!(shared(net), json!([["10.0.0.1/24", "10.1.0.1/24"], ["lanp1"]]), "{at}: {}", h.fake.data("status", "default"));
                teardown("guest")(h).unwrap();
                assert_eq!(shared(net), json!([[], []]), "{at}: {}", h.fake.data("status", "guest"));
                teardown("default")(h).unwrap();
                assert_eq!(lan_holds(net, h), before, "{at}: {}", h.fake.data("status", "guest"));
            });
        }
        // The other one first.
        interrupt_everywhere(start, |h| drop(teardown("guest")(h)), |net, h, at| {
            teardown("guest")(h).unwrap();
            assert_eq!(shared(net), json!([["10.0.0.1/24", "10.0.9.1/24"], ["lanp0", "lanp1"]]), "{bridge}, {at}: {}", h.fake.data("status", "guest"));
            teardown("default")(h).unwrap();
            assert_eq!(lan_holds(net, h), before, "{bridge}, {at}");
        });
    }
}

/// A LAN that was taken down keeps its profile, and nothing by it.
#[test]
fn a_lan_that_is_down_holds_no_bridge() {
    let (net, mut h) = interruptible_lan();
    let before = lan_holds(&net, &h);
    for lan in ["default", "guest"] {
        h.action("apply_network", json!({"lan_id": lan, "bridge": "brlan0", "ports": ["lanp0"], "addresses": ["10.0.0.1/24"]})).unwrap();
    }
    for lan in ["guest", "default"] {
        h.action("teardown", json!({"lan_id": lan})).unwrap();
    }
    assert_eq!(lan_holds(&net, &h), before);
    assert_eq!(h.fake.data("status", "guest")["bridge_delete_skip_reason"], "another LAN uses this bridge");

    // One that never was up neither, while one that only got disabled does,
    // on the bridge it was up on.
    for (guest_was_up, guest_bridge, left) in [(false, "brlan0", false), (true, "brlan0", true), (true, "brguest", false)] {
        let (net, mut h) = interruptible_lan();
        let guest = json!({"lan_id": "guest", "bridge": guest_bridge, "ports": ["lanp1"], "addresses": ["10.0.1.1/24"]});
        h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "addresses": ["10.0.0.1/24"]})).unwrap();
        if guest_was_up {
            h.action("apply_network", guest.clone()).unwrap();
        }
        let mut profile = h.fake.record("profiles", "guest").map_or(guest, |record| record["data"].clone());
        profile["bridge"] = json!("brlan0");
        h.fake.put_record("profiles", "guest", profile, false);
        h.reconcile().unwrap();
        assert_eq!(h.fake.data("status", "guest")["phase"], "disabled");
        h.action("teardown", json!({"lan_id": "default"})).unwrap();
        let on = |bridge: &str| net.lock().unwrap().links.contains_key(bridge);
        assert_eq!(on("brlan0"), left, "guest was up: {guest_was_up} on {guest_bridge}, {}", h.fake.data("status", "default"));
        assert_eq!(on("brguest"), guest_bridge == "brguest", "it is still the guest's");
    }
}

/// A bridge that is to stay is nobody's to delete, the host's included, when
/// the plugin goes: also when its first apply was cut off or failed.
#[test]
fn a_preserved_bridge_is_given_up_however_the_first_apply_ended() {
    let keep = applied(json!({"bridge": "brkeep", "ports": ["lanp0"], "addresses": ["10.0.0.1/24"], "preserve_bridge": true}));
    let check = |net: &Arc<Mutex<Net>>, h: &mut Harness<LanCore>, at: &str| {
        keep(h).unwrap();
        assert!(net.lock().unwrap().owned.is_empty(), "{at}: {}", h.fake.data("status", "default"));
        h.action("teardown", json!({"lan_id": "default"})).unwrap();
        assert!(net.lock().unwrap().links.contains_key("brkeep"), "{at}");
    };
    interrupt_everywhere(interruptible_lan, |h| drop(keep(h)), |net, h, at| check(net, h, at));

    let (net, mut h) = interruptible_lan();
    let release = h.fake.clone();
    release.adapter("net.link.release", |_| Err("net.link.release: database is locked".to_string()));
    assert!(keep(&mut h).is_err());
    let m = net.clone();
    release.adapter("net.link.release", move |args| Ok(json!(m.lock().unwrap().owned.remove(args[0].as_str().unwrap()))));
    check(&net, &mut h, "after a failed apply");

    // The teardown does it too, when no apply comes any more.
    let release = |net: &Arc<Mutex<Net>>, h: &Harness<LanCore>, works: bool| {
        let m = net.clone();
        h.fake.adapter("net.link.release", move |args| match works {
            true => Ok(json!(m.lock().unwrap().owned.remove(args[0].as_str().unwrap()))),
            false => Err("net.link.release: database is locked".to_string()),
        });
    };
    let created = applied(json!({"bridge": "brkeep", "ports": ["lanp0"], "addresses": ["10.0.0.1/24"], "preserve_bridge": false}));
    for (what, apply) in [("a first apply that failed", &keep as Step), ("a teardown that says so first", &created as Step)] {
        let (net, mut h) = interruptible_lan();
        release(&net, &h, false);
        drop(apply(&mut h));
        assert!(!net.lock().unwrap().owned.is_empty(), "{what}");
        for (works, phase) in [(false, "delete_partial"), (true, "deleted")] {
            release(&net, &h, works);
            h.action("teardown", json!({"lan_id": "default", "preserve_bridge": true})).unwrap();
            assert_eq!(h.fake.data("status", "default")["phase"], phase, "{what}");
        }
        let n = net.lock().unwrap();
        assert!(n.owned.is_empty() && n.links.contains_key("brkeep"), "{what}");
    }
}

/// An address or a port the kernel would not let go of when the profile
/// moved on is tried again, not forgotten.
#[test]
fn what_could_not_be_removed_is_tried_again() {
    let (net, mut h) = interruptible_lan();
    let before = lan_holds(&net, &h);
    let fake = h.fake.clone();
    h.action("apply_network", json!({"lan_id": "default", "bridge": "vmbr9", "ports": ["lanp0", "lanp1"], "addresses": ["10.0.0.1/24"], "preserve_bridge": false})).unwrap();
    for method in ["net.addr.delete", "net.link.clearMaster"] {
        h.fake.adapter(method, move |_| Err(format!("{method}: device or resource busy")));
    }
    h.action("apply_network", json!({"lan_id": "default", "bridge": "brlan0", "ports": ["lanp0"], "addresses": ["10.0.0.1/24"]})).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!(status["phase"], "partial", "{status}");
    let m = net.clone();
    fake.adapter("net.addr.delete", move |args| {
        let mut n = m.lock().unwrap();
        let link = n.links.get_mut(args[0]["interface"].as_str().unwrap()).unwrap();
        let mut addresses = js::array(&link["addresses"]);
        addresses.retain(|held| *held != args[0]["cidr"]);
        link["addresses"] = json!(addresses);
        Ok(Value::Null)
    });
    let m = net.clone();
    fake.adapter("net.link.clearMaster", move |args| {
        m.lock().unwrap().links.get_mut(args[0].as_str().unwrap()).unwrap().as_object_mut().unwrap().remove("master_name");
        Ok(Value::Null)
    });
    h.fire_timer(REPAIR_TIMER).unwrap();
    let status = h.fake.data("status", "default");
    assert_eq!((status["phase"].clone(), status.get("pending"), status.get("left_bridges")), (json!("applied"), None, None), "{status}");
    {
        let n = net.lock().unwrap();
        assert_eq!((n.links["lanp0"]["master_name"].clone(), n.links["lanp1"].get("master_name")), (json!("brlan0"), None));
        assert_eq!(n.links["vmbr9"]["addresses"], json!(["10.9.9.1/24"]));
    }
    h.action("teardown", json!({"lan_id": "default"})).unwrap();
    assert_eq!(lan_holds(&net, &h), before);
}
