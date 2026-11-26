//! Port of internal/app/panel_relay.go.
//!
//! A forward of this host whose backend is the panel's own listener relays
//! remote clients to it from this host, without saying so, and the panel
//! would take them for local clients and serve them plain HTTP (see
//! api_listener.go). Each reconcile records the first such forward, and the
//! panel's plain HTTP guard treats every local request as relayed while
//! there is one.

use veer_gocompat::log;

use crate::config::{go_trim_space, normalize_web_bind};
use crate::dataplane::{forward_backend_is_local, load_host_interface_addrs, HostInterfaceAddrs};
use crate::ip_family::parse_ip_literal;
use crate::model::{Config, PortRange, Rule};
use crate::procmgr::ProcessManager;

pub use pending::*;

/// Go `findPanelRelayForward`: an enabled TCP rule or port range that
/// forwards to the panel's listener at an address of this host, or "".
/// Only web_tls makes it matter: without it the panel serves everyone
/// plain HTTP. `host_addrs` is called at most once, and only when some
/// forward targets the panel port.
pub fn find_panel_relay_forward(cfg: Option<&Config>, rules: &[Rule], ranges: &[PortRange], host_addrs: Option<&dyn Fn() -> HostInterfaceAddrs>) -> String {
    let Some(cfg) = cfg else { return String::new() };
    if !cfg.web_tls_enabled() || cfg.web_port <= 0 {
        return String::new();
    }
    let port = cfg.web_port;
    let bind = parse_ip_literal(&normalize_web_bind(&cfg.web_bind));
    let tcp = rule_protocol_mask("tcp");
    let mut addrs: Option<HostInterfaceAddrs> = None;
    let mut reaches_panel = |backend: &str| -> bool {
        let Some(ip) = parse_ip_literal(go_trim_space(backend)) else {
            return false;
        };
        // A panel bound to one address is reached only there.
        if let Some(bind) = &bind {
            if !veer_sys::goip::is_unspecified(bind) && !veer_sys::goip::ip_equal(bind, &ip) {
                return false;
            }
        }
        let addrs = addrs.get_or_insert_with(|| host_addrs.map(|load| load()).unwrap_or_default());
        forward_backend_is_local(backend, addrs)
    };
    for rule in rules {
        if rule.enabled && rule_protocol_mask(&rule.protocol) & tcp != 0 && rule.out_port == port && reaches_panel(&rule.out_ip) {
            return format!("rule #{}", rule.id);
        }
    }
    for pr in ranges {
        if !pr.enabled || rule_protocol_mask(&pr.protocol) & tcp == 0 || pr.end_port < pr.start_port {
            continue;
        }
        let last = pr.out_start_port + (pr.end_port - pr.start_port);
        if pr.out_start_port <= port && port <= last && reaches_panel(&pr.out_ip) {
            return format!("port range #{}", pr.id);
        }
    }
    String::new()
}

/// Go `loadHostInterfaceAddrsOrNone`: the host's addresses, or none when
/// they cannot be read; loopback backends are recognised either way.
pub fn load_host_interface_addrs_or_none() -> HostInterfaceAddrs {
    load_host_interface_addrs().unwrap_or_default()
}

impl ProcessManager {
    /// Go `notePanelRelayForward`: records the forward that relays clients
    /// to the panel for the panel's plain HTTP guard, and logs when that
    /// changes. It may read the host's addresses (netlink).
    pub fn note_panel_relay_forward(&self, rules: &[Rule], ranges: &[PortRange]) {
        let relay = find_panel_relay_forward(self.cfg.as_deref(), rules, ranges, Some(&load_host_interface_addrs_or_none));
        let previous = std::mem::replace(&mut *self.panel_relay.lock(), relay.clone());
        if !relay.is_empty() && relay != previous {
            log::printf!(
                "web TLS: {relay} forwards to the panel port from this host, so plain HTTP from this host is refused except /healthz and /readyz; local clients use https"
            );
        } else if relay.is_empty() && !previous.is_empty() {
            log::printf!("web TLS: no forward relays clients to the panel port any more; plain HTTP from this host is served again");
        }
    }

    /// Go `panelRelayForward`: the forward notePanelRelayForward recorded
    /// last, or "".
    pub fn panel_relay_forward(&self) -> String {
        self.panel_relay.lock().clone()
    }
}

/// Items of other groups' files this module uses.
pub mod pending {
    /// RIIR-NEEDS(3d-2): api.go `ruleProtocolMask` over egress_nat.go
    /// `protocolMaskFromString` (3b-7) (faithful): tcp 1, udp 2, icmp 4,
    /// joined by `+ , / |` or whitespace; 0 for anything else.
    pub fn rule_protocol_mask(protocol: &str) -> i64 {
        let text = crate::config::go_trim_space(protocol).to_lowercase();
        if text.is_empty() {
            return 0;
        }
        let fields: Vec<&str> = text.split(|c: char| matches!(c, '+' | ',' | '/' | '|' | ' ' | '\t' | '\n' | '\r')).filter(|f| !f.is_empty()).collect();
        if fields.is_empty() {
            return 0;
        }
        let mut mask = 0;
        for field in fields {
            mask |= match crate::config::go_trim_space(field) {
                "tcp" => 1,
                "udp" => 2,
                "icmp" => 4,
                _ => return 0,
            };
        }
        mask
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    // api_tls_test.go TestFindPanelRelayForward: a forward relays clients to
    // the panel when it is an enabled TCP rule or range to the panel port at
    // an address of this host the panel listens on.
    #[test]
    fn find_panel_relay_forward_matches_go() {
        let tls = |bind: &str, on: bool| Config {
            web_tls_setting: if on { Some(Box::new(true)) } else { None },
            web_bind: bind.into(),
            web_port: 8080,
            ..Default::default()
        };
        let cfg = tls("0.0.0.0", true);
        let calls = Cell::new(0);
        let addrs = || {
            calls.set(calls.get() + 1);
            HostInterfaceAddrs::from([("eth0".to_string(), ["10.0.0.5".to_string()].into())])
        };
        let rule = |id: i64, ip: &str, port: i64, protocol: &str, on: bool| Rule {
            id,
            out_ip: ip.into(),
            out_port: port,
            protocol: protocol.into(),
            enabled: on,
            ..Default::default()
        };
        let range = |id: i64, end: i64| PortRange {
            id,
            start_port: 9000,
            end_port: end,
            out_ip: "127.0.0.1".into(),
            out_start_port: 8000,
            protocol: "tcp".into(),
            enabled: true,
            ..Default::default()
        };
        let cases: Vec<(&str, Config, Vec<Rule>, Vec<PortRange>, &str)> = vec![
            ("loopback backend", cfg.clone(), vec![rule(1, "127.0.0.1", 8080, "tcp", true)], vec![], "rule #1"),
            ("host address backend", cfg.clone(), vec![rule(2, "10.0.0.5", 8080, "tcp+udp", true)], vec![], "rule #2"),
            ("disabled", cfg.clone(), vec![rule(3, "127.0.0.1", 8080, "tcp", false)], vec![], ""),
            ("udp only", cfg.clone(), vec![rule(4, "127.0.0.1", 8080, "udp", true)], vec![], ""),
            ("other port", cfg.clone(), vec![rule(5, "127.0.0.1", 8081, "tcp", true)], vec![], ""),
            ("remote backend", cfg.clone(), vec![rule(6, "10.0.0.9", 8080, "tcp", true)], vec![], ""),
            ("panel bound elsewhere", tls("10.0.0.5", true), vec![rule(7, "127.0.0.1", 8080, "tcp", true)], vec![], ""),
            ("web_tls off", tls("0.0.0.0", false), vec![rule(8, "127.0.0.1", 8080, "tcp", true)], vec![], ""),
            ("range covering the port", cfg.clone(), vec![], vec![range(9, 9100)], "port range #9"),
            ("range short of the port", cfg.clone(), vec![], vec![range(10, 9010)], ""),
        ];
        for (name, cfg, rules, ranges, want) in cases {
            calls.set(0);
            let got = find_panel_relay_forward(Some(&cfg), &rules, &ranges, Some(&addrs));
            assert_eq!(got, want, "{name}");
            assert!(calls.get() <= 1, "{name}: host addresses read {} times", calls.get());
        }
        assert_eq!(find_panel_relay_forward(None, &[rule(1, "127.0.0.1", 8080, "tcp", true)], &[], None), "");
    }

    #[test]
    fn rule_protocol_mask_reads_lists() {
        assert_eq!(rule_protocol_mask("tcp"), 1);
        assert_eq!(rule_protocol_mask(" TCP+udp "), 3);
        assert_eq!(rule_protocol_mask("tcp, icmp"), 5);
        assert_eq!(rule_protocol_mask("tcp+sctp"), 0);
        assert_eq!(rule_protocol_mask(""), 0);
        assert_eq!(rule_protocol_mask("+"), 0);
    }

    #[test]
    fn note_panel_relay_forward_records_the_relay() {
        let pm = ProcessManager {
            cfg: Some(std::sync::Arc::new(Config { web_tls_setting: Some(Box::new(true)), web_port: 8080, ..Default::default() })),
            ..ProcessManager::bare()
        };
        let rules = vec![Rule { id: 4, out_ip: "127.0.0.1".into(), out_port: 8080, protocol: "tcp".into(), enabled: true, ..Default::default() }];
        pm.note_panel_relay_forward(&rules, &[]);
        assert_eq!(pm.panel_relay_forward(), "rule #4");
        pm.note_panel_relay_forward(&[], &[]);
        assert_eq!(pm.panel_relay_forward(), "");
    }
}
