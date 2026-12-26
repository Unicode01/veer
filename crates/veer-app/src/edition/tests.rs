//! What a build without some of its parts answers. Each half runs in the
//! builds it is about: CI tests the workspace with every part and the
//! embedded edition without userspace forwarding and without the sites
//! (scripts/verify-plugin-release.sh).

use super::*;

#[test]
fn the_summary_names_a_build_without_the_network_api() {
    assert_eq!(summary().contains("no network API"), !NET_API, "{}", summary());
    // The panel is served by the network API (Cargo: webui = ["net-api"]).
    assert!(NET_API || !WEB_UI);
}

#[test]
fn the_summary_and_the_panel_name_the_same_missing_parts() {
    let (summary, missing) = (summary(), missing_panel_parts());
    for (built, part, words) in [
        (USERSPACE_FORWARD, "userspace-forward", "no userspace forwarding"),
        (SITES, "sites", "no sites"),
        (MANAGED_NET, "managed-networks", "no managed networks"),
        (MANAGED_NET, "ipv6-assignments", "no managed networks"),
    ] {
        assert_eq!(summary.contains(words), !built, "{summary}");
        assert_eq!(missing.iter().any(|name| name == part), !built, "{missing:?}");
    }
}

#[test]
fn the_summary_names_a_build_without_xdp() {
    assert_eq!(summary().contains("no XDP"), !XDP, "{}", summary());
    // A linked plugin that needs a part turns it on (Cargo.toml).
    assert!(XDP || !veer_builtin_plugins::PLUGINS.iter().any(|plugin| plugin.id == "firewall"));
    assert!(MANAGED_NET || !veer_builtin_plugins::PLUGINS.iter().any(|plugin| plugin.id == "lan_core"));
}

// A process an older daemon or a script asks for: a clean error, not a
// daemon, and not a process that waits for a socket.
#[test]
fn a_missing_worker_mode_says_so_and_exits() {
    use crate::run::tests::run_main_helper;
    for (mode, built, missing) in [("worker", USERSPACE_FORWARD, NO_USERSPACE_FORWARD), ("range-worker", USERSPACE_FORWARD, NO_USERSPACE_FORWARD), ("shared-proxy", SITES, NO_SITES)] {
        let dir = crate::db::test_support::TempDir::new();
        // Without a socket every build refuses; the reason differs.
        let (code, _, stderr) = run_main_helper(&dir.0, &[("VEER_TEST_MAIN_ARGS", format!("--{mode}"))]);
        let want = if built { format!("{mode} mode requires --sock") } else { format!("--{mode} is not supported: {missing}") };
        assert!(code == 1 && stderr.contains(&want), "--{mode}: code={code} stderr={stderr}");
        if !built {
            let (code, _, stderr) = run_main_helper(&dir.0, &[("VEER_TEST_MAIN_ARGS", format!("--{mode} --id 0 --sock none.sock"))]);
            assert!(code == 1 && stderr.contains(&want), "--{mode} with a socket: code={code} stderr={stderr}");
        }
    }
}

#[cfg(not(feature = "userspace-forward"))]
mod kernel_only {
    use std::collections::{BTreeMap, BTreeSet};

    use crate::api_validation::{normalize_and_validate_range, normalize_and_validate_rule, prepare_range_toggle, prepare_rule_batch};
    use crate::dataplane::{HostInterfaceAddrs, RuleDataplanePlan, RULE_ENGINE_FALLBACK, RULE_ENGINE_KERNEL, RULE_ENGINE_NONE};
    use crate::db::test_support::open_test_db;
    use crate::db::{db_add_range, db_add_rule};
    use crate::model::{PortRange, Rule, RuleBatchRequest, RuleSetEnabledRequest};
    use crate::procmgr::ProcessManager;
    use crate::procmgr_assign::build_userspace_assignments;

    fn host() -> (BTreeSet<String>, HostInterfaceAddrs) {
        let addrs = [("wan0", "203.0.113.1"), ("lan0", "198.18.0.1")];
        (addrs.iter().map(|(name, _)| name.to_string()).collect(), addrs.iter().map(|(name, ip)| (name.to_string(), [ip.to_string()].into())).collect())
    }

    fn rule() -> Rule {
        Rule {
            in_interface: "wan0".into(),
            in_ip: "203.0.113.1".into(),
            in_port: 8080,
            out_interface: "lan0".into(),
            out_ip: "198.18.0.9".into(),
            out_port: 80,
            protocol: "tcp".into(),
            enabled: true,
            ..Default::default()
        }
    }

    fn range() -> PortRange {
        PortRange {
            in_interface: "wan0".into(),
            in_ip: "203.0.113.1".into(),
            start_port: 9000,
            end_port: 9010,
            out_interface: "lan0".into(),
            out_ip: "198.18.0.9".into(),
            out_start_port: 9000,
            protocol: "tcp".into(),
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn rules_the_kernel_can_never_carry_are_refused() {
        let (known, addrs) = host();
        let check = |rule: Rule| -> Vec<(String, String)> {
            let (_, issues) = normalize_and_validate_rule(rule, "create", 1, false, &known, &addrs);
            issues.iter().map(|issue| (issue.field.clone(), issue.message.clone())).collect()
        };
        assert_eq!(check(rule()), [], "a rule between two interfaces");
        assert_eq!(check(Rule { engine_preference: "kernel".into(), ..rule() }), []);
        assert_eq!(check(Rule { in_ip: "2001:db8::1".into(), out_ip: "2001:db8:1::9".into(), ..rule() }), [], "a rule within IPv6");
        for (name, rule, fields) in [
            ("the userspace engine", Rule { engine_preference: "userspace".into(), ..rule() }, &["engine_preference"][..]),
            ("no interfaces", Rule { in_interface: String::new(), out_interface: String::new(), ..rule() }, &["in_interface", "out_interface"]),
            ("two address families", Rule { out_ip: "2001:db8::9".into(), ..rule() }, &["out_ip"]),
            ("loopback", Rule { out_ip: "127.0.0.1".into(), ..rule() }, &["out_ip"]),
            ("an address of this host", Rule { out_ip: "198.18.0.1".into(), ..rule() }, &["out_ip"]),
        ] {
            let issues = check(rule);
            assert_eq!(issues.iter().map(|(field, _)| field.as_str()).collect::<Vec<_>>(), fields, "{name}: {issues:?}");
            assert!(issues.iter().all(|(_, message)| message.contains("this build of veer")), "{name}: {issues:?}");
        }
        // What is wrong in any build is said first, alone.
        let issues = check(Rule { in_port: 0, out_interface: String::new(), ..rule() });
        assert!(!issues.is_empty() && issues.iter().all(|(_, message)| !message.contains("this build of veer")), "{issues:?}");
    }

    #[test]
    fn ranges_the_kernel_can_never_carry_are_refused() {
        let (known, addrs) = host();
        let check = |range: PortRange| normalize_and_validate_range(range, false, &known, &addrs).1;
        assert_eq!(check(range()), "");
        assert_eq!(check(PortRange { out_interface: String::new(), ..range() }), "out_interface is required: this build of veer forwards in the kernel only");
        assert_eq!(
            check(PortRange { out_ip: "198.18.0.1".into(), ..range() }),
            "out_ip must not be an address of this host: this build of veer forwards in the kernel only"
        );
    }

    // Rules stored by a build with userspace forwarding: they can be turned
    // off and deleted, not turned on.
    #[test]
    fn stored_rules_the_kernel_cannot_carry_do_not_turn_on() {
        let db = open_test_db();
        let off = |id: &i64| RuleBatchRequest { delete_ids: vec![*id].into(), ..Default::default() };
        let enable = |id: i64, enabled: bool| RuleBatchRequest { set_enabled: vec![RuleSetEnabledRequest { id, enabled }].into(), ..Default::default() };
        let id = db_add_rule(&db.db, &Rule { in_interface: String::new(), out_interface: String::new(), ..rule() }).unwrap();
        let (_, issues) = prepare_rule_batch(&db.db, &enable(id, true)).unwrap();
        assert_eq!(issues.iter().map(|issue| (issue.scope.as_str(), issue.id, issue.field.as_str())).collect::<Vec<_>>(), [("set_enabled", id, "in_interface"), ("set_enabled", id, "out_interface")]);
        assert!(prepare_rule_batch(&db.db, &enable(id, false)).unwrap().1.is_empty());
        assert!(prepare_rule_batch(&db.db, &off(&id)).unwrap().1.is_empty());

        let id = db_add_range(&db.db, &PortRange { in_interface: String::new(), enabled: false, ..range() }).unwrap();
        let (_, issues) = prepare_range_toggle(&db.db, id).unwrap();
        assert!(issues.len() == 1 && issues[0].message.starts_with("in_interface is required"), "{issues:?}");
        let id = db_add_range(&db.db, &PortRange { in_interface: String::new(), start_port: 9100, end_port: 9110, ..range() }).unwrap();
        let (target, issues) = prepare_range_toggle(&db.db, id).unwrap();
        assert!(issues.is_empty() && !target.enabled, "{issues:?}");
    }

    fn plan(engine: &str, reason: &str) -> RuleDataplanePlan {
        RuleDataplanePlan { effective_engine: engine.into(), fallback_reason: reason.into(), ..Default::default() }
    }

    #[test]
    fn what_the_kernel_does_not_carry_is_an_error_and_starts_nothing() {
        assert_eq!(RULE_ENGINE_FALLBACK, RULE_ENGINE_NONE);
        let pm = ProcessManager::bare();
        let rules: Vec<Rule> = (1..=3).map(|id| Rule { id, ..rule() }).collect();
        let ranges = [PortRange { id: 4, ..range() }];
        let rule_plans = BTreeMap::from([(1, plan(RULE_ENGINE_KERNEL, "")), (2, plan(RULE_ENGINE_NONE, "the table is full"))]);
        let range_plans = BTreeMap::from([(4, plan(RULE_ENGINE_NONE, "no route"))]);
        let (for_rules, for_ranges, rule_slots, range_slots) = build_userspace_assignments(&rules, &ranges, &rule_plans, &range_plans, 4);
        assert!(for_rules.is_empty() && for_ranges.is_empty() && rule_slots.is_empty() && range_slots.is_empty());
        pm.apply_rule_assignments(vec![rules.clone()]);
        pm.apply_range_assignments(vec![ranges.to_vec()]);
        {
            let mut st = pm.state.lock();
            assert!(st.workers.rule_workers.is_empty() && st.workers.range_workers.is_empty(), "a slot without a program");
            st.plans.rule_plans = rule_plans;
            st.plans.range_plans = range_plans;
        }
        let status = |id: i64, running: &str| {
            let status = pm.build_rule_status(&rules[id as usize - 1], running);
            (status.status, status.effective_engine, status.runtime_error)
        };
        let is = |status: &str, engine: &str, error: &str| (status.to_string(), engine.to_string(), error.to_string());
        assert_eq!(status(1, "running"), is("running", "kernel", ""));
        assert_eq!(status(2, "stopped"), is("error", "none", "not forwarded: the table is full (this build of veer has no userspace forwarding)"));
        assert_eq!(status(3, "stopped"), is("stopped", "none", ""), "no plan yet");
        let disabled = pm.build_rule_status(&Rule { enabled: false, ..rules[1].clone() }, "stopped");
        assert_eq!((disabled.status.as_str(), disabled.runtime_error.as_str()), ("stopped", ""));
        let range = pm.build_range_status(&ranges[0], "stopped");
        assert_eq!((range.status.as_str(), range.runtime_error.as_str()), ("error", "not forwarded: no route (this build of veer has no userspace forwarding)"));
    }

    // A full build moves rules to the workers before the kernel's tables are
    // full; here that would cut them off.
    #[test]
    fn pressure_takes_no_rule_out_of_the_kernel() {
        use crate::kernel_runtime_pressure::{kernel_runtime_needs_redistribute_snapshot, KernelRuntimePressureLevel, KernelRuntimePressureSnapshot};
        use crate::procmgr::KernelCandidateOwner;
        use crate::procmgr_kernel_plan::{apply_kernel_pressure_policy, KernelCandidateRule};
        let candidates: Vec<KernelCandidateRule> = (1..=4)
            .map(|id| KernelCandidateRule { owner: KernelCandidateOwner { kind: "rule".into(), id }, rule: Rule { id: 100 + id, ..rule() } })
            .collect();
        for level in [KernelRuntimePressureLevel::Hold, KernelRuntimePressureLevel::Shed, KernelRuntimePressureLevel::Full] {
            let mut plans: BTreeMap<i64, RuleDataplanePlan> = (1..=4).map(|id| (id, plan(RULE_ENGINE_KERNEL, ""))).collect();
            let pressure = KernelRuntimePressureSnapshot { level, active: true, reason: "pressure".into(), assigned_entries: 4, ..Default::default() };
            assert!(!kernel_runtime_needs_redistribute_snapshot(&pressure).0, "{level:?}: redistributes again and again");
            apply_kernel_pressure_policy(&pressure, &candidates, &BTreeMap::from([(1, true)]), &BTreeMap::new(), &mut plans, &mut BTreeMap::new());
            assert!(plans.values().all(|plan| plan.effective_engine == RULE_ENGINE_KERNEL), "{level:?}: {plans:?}");
        }
    }
}

#[cfg(not(feature = "sites"))]
mod no_sites {
    use std::sync::Arc;

    use crate::api::build_api_handler;
    use crate::db::test_support::open_test_db;
    use crate::db::{db_add_site, db_count_enabled_sites, db_count_stored_enabled_sites, db_get_enabled_sites, db_get_sites};
    use crate::gohttp::{Request, ResponseWriter};
    use crate::model::{Config, Rule, RuleBatchRequest, Site};
    use crate::procmgr::ProcessManager;

    fn site() -> Site {
        Site { domain: "example.com".into(), listen_ip: "0.0.0.0".into(), backend_ip: "192.0.2.10".into(), backend_http: 8080, enabled: true, ..Default::default() }
    }

    #[test]
    fn the_site_routes_answer_501_and_the_rest_of_the_api_works() {
        let db = open_test_db();
        db_add_site(&db.db, &site()).unwrap();
        let cfg = Arc::new(Config { api_key: "test-token".into(), ..Default::default() });
        let handler = build_api_handler(cfg, Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())));
        let call = |method: &str, path: &str, token: &str| {
            let mut req = Request::new(method, path, Vec::new());
            req.header.set("Authorization", &format!("Bearer {token}"));
            let mut rec = ResponseWriter::for_request(&req);
            handler.serve_http(&mut rec, &mut req);
            (rec.code(), rec.body_string())
        };
        for (method, path) in [
            ("GET", "/api/sites"),
            ("POST", "/api/sites"),
            ("PUT", "/api/sites"),
            ("DELETE", "/api/sites?id=1"),
            ("POST", "/api/sites/toggle?id=1"),
            ("POST", "/api/sites/enabled?id=1&enabled=true"),
            ("GET", "/api/sites/stats"),
        ] {
            assert_eq!(call(method, path, "test-token"), (501, format!("{{\"error\":\"{}\"}}\n", super::NO_SITES)), "{method} {path}");
            assert_eq!(call(method, path, "wrong").0, 401, "{method} {path}");
        }
        for path in ["/api/rules", "/api/ranges", "/api/workers", "/api/stats/current-conns", "/api/rules/stats"] {
            let (code, body) = call("GET", path, "test-token");
            assert_eq!(code, 200, "{path}: {body}");
        }
        let (code, body) = call("GET", "/api/auth/session", "test-token");
        assert!(code == 200 && body.contains("\"missing_parts\":[") && body.contains("\"sites\""), "{body}");
        let (_, body) = call("GET", "/api/auth/session", "wrong");
        assert!(!body.contains("missing_parts"), "{body}");
    }

    // The sites a full build stored stay in the database and hold nothing.
    #[test]
    fn stored_sites_take_no_port_and_start_no_proxy() {
        let db = open_test_db();
        db_add_site(&db.db, &site()).unwrap();
        assert!(db_get_sites(&db.db).unwrap().is_empty() && db_get_enabled_sites(&db.db).unwrap().is_empty());
        assert_eq!((db_count_enabled_sites(&db.db).unwrap(), db_count_stored_enabled_sites(&db.db).unwrap()), (0, 1));
        let on_80 = Rule { in_ip: "0.0.0.0".into(), in_port: 80, out_ip: "192.0.2.20".into(), out_port: 80, protocol: "tcp".into(), ..Default::default() };
        let (_, issues) = crate::api_validation::prepare_rule_batch(&db.db, &RuleBatchRequest { create: vec![on_80].into(), ..Default::default() }).unwrap();
        assert!(issues.iter().all(|issue| !issue.message.contains("conflicts with")), "{issues:?}");
        let pm = ProcessManager::bare();
        pm.update_shared_proxy(vec![site()], 0);
        assert!(pm.state.lock().workers.shared_proxy.is_none());
    }
}

// Settings a full build left behind.
#[test]
fn settings_of_a_full_build_are_adapted() {
    let db = crate::db::test_support::open_test_db();
    let mut cfg = crate::model::Config { default_engine: "userspace".into(), ..Default::default() };
    crate::run::adapt_to_edition(&mut cfg, &db.db);
    assert_eq!(cfg.default_engine, if USERSPACE_FORWARD { "userspace" } else { "auto" });
    let mut cfg = crate::model::Config { default_engine: "kernel".into(), ..Default::default() };
    crate::run::adapt_to_edition(&mut cfg, &db.db);
    assert_eq!(cfg.default_engine, "kernel");
}

// Without the network API the daemon listens on no TCP port and serves its
// routes on the local socket; the panel's certificate and `veer tls` say
// why they are not there. (The sign-in routes are refused too, outside
// tests: api.rs SIGN_IN.)
#[cfg(all(target_os = "linux", not(feature = "net-api")))]
mod local_only {
    use std::sync::Arc;

    use crate::api_cli::{ApiTransport, UnixSocketTransport};
    use crate::api_local::local_api_socket_path;
    use crate::db::test_support::{open_test_db, TempDir};
    use crate::host_settings::ApiHost;
    use crate::model::Config;
    use crate::procmgr::ProcessManager;

    #[test]
    fn the_api_is_served_on_the_local_socket_only() {
        let dir = TempDir::new();
        let base = dir.0.to_string_lossy().into_owned();
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let _enter = runtime.enter();
        let db = open_test_db();
        // A port that is taken: a build that listened would fail to start.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port() as i64;
        let cfg = Arc::new(Config { web_bind: "127.0.0.1".into(), web_port: port, web_tls_setting: Some(Box::new(true)), api_key: "local-only-token-0123456789".into(), ..Default::default() });
        let host = ApiHost { base_dir: base.clone(), config_path: "config.json".into(), ..Default::default() };
        let server = crate::api::start_api(cfg, Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())), host).unwrap();
        assert!(server.serves_local());
        assert_eq!(server.open_connections(), 0);
        // No certificate and no session key were made.
        for made in ["tls", "auth"] {
            assert!(!dir.0.join(made).exists(), "{made}/ in {base}");
        }

        let socket = UnixSocketTransport { path: local_api_socket_path(&base) };
        assert_eq!(socket.call("GET", "/api/rules", None).unwrap().status, 200);
        for (method, path) in [("GET", "/api/settings/certificate"), ("POST", "/api/settings/certificate/self-signed"), ("POST", "/api/settings/certificate/check"), ("GET", "/api/settings/read-only-keys"), ("POST", "/api/settings/read-only-keys")] {
            let reply = socket.call(method, path, Some(b"{}")).unwrap();
            let body = String::from_utf8_lossy(&reply.body).into_owned();
            assert!(reply.status == 501 && body.contains(super::NO_NET_API), "{method} {path}: {} {body}", reply.status);
        }

        runtime.block_on(server.shutdown(std::time::Duration::from_secs(5))).unwrap();
        assert!(socket.call("GET", "/api/rules", None).is_err());
        drop(taken);
    }

    #[test]
    fn veer_tls_says_why_not() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (handled, result) = crate::tls_cli::run_tls_cli(&["tls".to_string(), "fingerprint".to_string()], &mut out, &mut err);
        assert!(handled);
        assert_eq!(format!("{:#}", result.unwrap_err()), super::NO_NET_API);
    }
}
