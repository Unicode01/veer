use super::*;

const KEY: &str = "0123456789abcdef0123456789abcdef";

fn minimal() -> String {
    format!("{{\n  \"api_key\": \"{KEY}\"\n}}\n")
}

fn plan(data: &str, changes: &[(&str, GoValue)]) -> Result<(String, Config)> {
    let changes: Vec<(String, GoValue)> = changes.iter().map(|(key, value)| (key.to_string(), value.clone())).collect();
    plan_changes("config.json", data.as_bytes(), &changes).map(|(data, cfg)| (String::from_utf8(data).unwrap(), cfg))
}

fn refused(result: Result<(String, Config)>) -> (u16, &'static str, String) {
    let err = result.err().expect("refused");
    let refusal = err.downcast_ref::<ChangeRefusal>().unwrap_or_else(|| panic!("{err:#}"));
    (refusal.status, refusal.code, refusal.field.clone())
}

fn words(items: &[&str]) -> GoValue {
    GoValue::Array(items.iter().map(|item| GoValue::from(*item)).collect())
}

#[test]
fn every_default_is_what_the_daemon_uses_without_the_setting() {
    let cfg = load_config_data(minimal().as_bytes()).unwrap();
    let mut keys = std::collections::BTreeSet::new();
    for field in fields() {
        assert!(keys.insert(field.key.clone()), "{} twice", field.key);
        let default = match field.kind {
            Kind::Bool(default) => GoValue::Bool(default),
            Kind::Int { default, .. } => GoValue::Int(default),
            Kind::Choice(_, default) | Kind::Address(default) => GoValue::from(default),
            Kind::Words(default) | Kind::Subset(_, default) => words(default),
            Kind::Networks => words(&[]),
        };
        assert_eq!(effective(&cfg, &field.key), default, "{}", field.key);
        assert!(!is_set(minimal().as_bytes(), &field.key), "{}", field.key);
    }
    assert!(is_set(minimal().as_bytes(), "api_key"));
}

/// The bounds the page shows are the ones the loader keeps a value in.
#[test]
fn the_resource_limit_bounds_are_the_loaders() {
    let limits = |value: &dyn Fn(i64, i64, i64) -> i64| {
        let members: Vec<String> = PLUGIN_RESOURCE_LIMIT_BOUNDS.iter().map(|(name, default, min, max)| format!("\"{name}\": {}", value(*default, *min, *max))).collect();
        let cfg = load_config_data(format!("{{\"api_key\": \"{KEY}\", \"plugins_resource_limits\": {{{}}}}}", members.join(", ")).as_bytes()).unwrap();
        PLUGIN_RESOURCE_LIMIT_BOUNDS.iter().map(|(name, ..)| number(&effective(&cfg, &format!("plugins_resource_limits.{name}"))).unwrap()).collect::<Vec<_>>()
    };
    let column = |pick: fn(&(&str, i64, i64, i64)) -> i64| PLUGIN_RESOURCE_LIMIT_BOUNDS.iter().map(pick).collect::<Vec<_>>();
    assert_eq!(limits(&|default, _, _| default), column(|row| row.1));
    assert_eq!(limits(&|_, _, max| max + 1), column(|row| row.3));
    assert_eq!(limits(&|_, _, _| -1), column(|row| row.2));
    // Every limit the config has (all set once loaded) is in the table.
    let cfg = load_config_data(minimal().as_bytes()).unwrap();
    let mut written: Vec<String> = members(&cfg.plugins_resource_limits).into_keys().collect();
    let mut named: Vec<String> = PLUGIN_RESOURCE_LIMIT_BOUNDS.iter().map(|row| row.0.to_string()).collect();
    written.sort();
    named.sort();
    assert_eq!(written, named);
}

#[test]
fn a_change_rewrites_only_its_member() {
    let data = "{\n  \"web_port\": 8080,\n  \"api_key\": \"0123456789abcdef0123456789abcdef\",\n  \"mine\": {\"kept\": [1, 2]}\n}\n";
    let (out, cfg) = plan(data, &[("web_port", GoValue::Int(8443)), ("tags", words(&["edge", " lab ", "edge", ""]))]).unwrap();
    assert_eq!(out, "{\n  \"web_port\": 8443,\n  \"api_key\": \"0123456789abcdef0123456789abcdef\",\n  \"mine\": {\"kept\": [1, 2]},\n  \"tags\": [\"edge\",\"lab\"]\n}\n");
    assert_eq!((cfg.web_port, cfg.tags.to_vec()), (8443, vec!["edge".to_string(), "lab".to_string()]));
    // Back to the default: the member goes.
    let (out, cfg) = plan(&out, &[("web_port", GoValue::Nil), ("tags", GoValue::Nil)]).unwrap();
    assert_eq!(out, "{\n  \"api_key\": \"0123456789abcdef0123456789abcdef\",\n  \"mine\": {\"kept\": [1, 2]}\n}\n");
    assert_eq!(cfg.web_port, 8080);
}

#[test]
fn nested_settings_keep_their_siblings() {
    let data = format!("{{\n  \"api_key\": \"{KEY}\",\n  \"plugins_resource_limits\": {{\n    \"control_pids\": 80\n  }},\n  \"experimental_features\": {{\"Kernel-TC-Diag\": true, \"bridge_xdp\": false}}\n}}\n");
    let (out, cfg) = plan(&data, &[("plugins_resource_limits.control_cpu_percent", GoValue::Int(150)), ("experimental_features.kernel_tc_diag", GoValue::Bool(false))]).unwrap();
    assert!(out.contains("\"plugins_resource_limits\": {\n    \"control_pids\": 80,\n    \"control_cpu_percent\": 150\n  }"), "{out}");
    assert!(out.contains("\"experimental_features\": {\"bridge_xdp\": false, \"kernel_tc_diag\": false}"), "{out}");
    assert_eq!((cfg.plugins_resource_limits.control_pids, cfg.plugins_resource_limits.control_cpu_percent), (80, 150));
    assert!(!cfg.experimental_feature_enabled("kernel_tc_diag"));
    assert!(is_set(out.as_bytes(), "experimental_features.kernel_tc_diag") && !is_set(out.as_bytes(), "experimental_features.kernel_traffic_stats"));
    // A parent that is not there yet is made.
    let (out, cfg) = plan(&minimal(), &[("experimental_features.bridge_xdp", GoValue::Bool(true))]).unwrap();
    assert!(out.contains("\"experimental_features\": {\"bridge_xdp\":true}"), "{out}");
    assert!(cfg.experimental_feature_enabled("bridge_xdp"));
    let (out, _) = plan(&minimal(), &[("plugins_resource_limits.control_pids", GoValue::Nil)]).unwrap();
    assert_eq!(out, minimal());
}

#[test]
fn values_are_checked_before_anything_is_written() {
    let m = minimal();
    assert_eq!(refused(plan(&m, &[("api_key", GoValue::from("x"))])), (400, "unknown_field", "api_key".into()));
    assert_eq!(refused(plan(&m, &[("web_ui_enabled", GoValue::Bool(false))])), (403, "locked", "web_ui_enabled".into()));
    assert_eq!(refused(plan(&m, &[("web_port", GoValue::Int(0))])).1, "invalid_value");
    assert_eq!(refused(plan(&m, &[("web_port", GoValue::Float(8080.5))])).1, "invalid_value");
    assert_eq!(refused(plan(&m, &[("web_bind", GoValue::from("panel.example"))])).1, "invalid_value");
    assert_eq!(refused(plan(&m, &[("web_auth_realms", words(&[]))])).1, "invalid_value");
    assert_eq!(refused(plan(&m, &[("web_auth_realms", words(&["pam"]))])).1, "invalid_value");
    assert_eq!(refused(plan(&m, &[("web_trusted_proxies", words(&["10.0.0.0/33"]))])).1, "invalid_value");
    assert_eq!(refused(plan(&m, &[("tags", words(&["two words"]))])).1, "invalid_value");
    // The network does not change how plugins are installed or sandboxed.
    for key in [
        "plugins_min_sandbox_level",
        "plugins_require_signed_packages",
        "plugins_remote_install_enabled",
        "plugins_max_installed",
        "plugins_max_staged",
        "plugins_storage_limit_mb",
        "plugins_repository_refresh_minutes",
    ] {
        assert_eq!(refused(plan(&m, &[(key, GoValue::Bool(false))])), (400, "unknown_field", key.into()), "{key}");
    }
    assert_eq!(refused(plan(&m, &[("device_table", GoValue::from("yes"))])).1, "invalid_value");
    // Automatic is 0; other values keep to the range.
    assert_eq!(plan(&m, &[("kernel_flows_map_limit", GoValue::Int(0))]).unwrap().1.kernel_flows_map_limit, 0);
    assert_eq!(refused(plan(&m, &[("kernel_flows_map_limit", GoValue::Int(-1))])).1, "invalid_value");
    // What only the loader knows: the range of NAT ports.
    let (status, code, _) = refused(plan(&m, &[("kernel_nat_port_min", GoValue::Int(40000)), ("kernel_nat_port_max", GoValue::Int(30000))]));
    assert_eq!((status, code), (422, "invalid_config"));
    assert_eq!(refused(plan(&m, &[])).1, "no_change");
    let (_, cfg) = plan(&m, &[("web_bind", GoValue::from("[::]")), ("default_engine", GoValue::from(" Kernel "))]).unwrap();
    assert_eq!((cfg.web_bind.as_str(), cfg.default_engine.as_str()), ("::", "kernel"));
    // A build without XDP has no engine order to choose.
    let order = plan(&m, &[("kernel_engine_order", words(&["XDP", "tc"]))]);
    if crate::edition::XDP {
        assert_eq!(order.unwrap().1.kernel_engine_order.to_vec(), vec!["xdp".to_string(), "tc".to_string()]);
    } else {
        assert_eq!(refused(order), (409, "unavailable", "kernel_engine_order".into()));
    }
}

#[test]
fn live_settings_follow_a_new_config() {
    let live = LiveConfig::new(&load_config_data(minimal().as_bytes()).unwrap());
    assert_eq!((live.session_idle_timeout().as_secs(), live.session_lifetime().as_secs(), live.managed_network_auto_repair()), (1800, 43200, true));
    // managed_network_auto_repair is not offered without managed networks.
    let mut changes = vec![("web_session_idle_minutes", GoValue::Int(5)), ("tags", words(&["a"]))];
    if crate::edition::MANAGED_NET {
        changes.push(("managed_network_auto_repair", GoValue::Bool(false)));
    }
    let (_, cfg) = plan(&minimal(), &changes).unwrap();
    live.apply(&cfg);
    assert_eq!((live.session_idle_timeout().as_secs(), live.managed_network_auto_repair(), live.tags()), (300, !crate::edition::MANAGED_NET, vec!["a".to_string()]));
}

#[test]
fn the_revision_follows_the_bytes() {
    assert_eq!(revision(b"{}").len(), 16);
    assert_ne!(revision(b"{}"), revision(b"{ }"));
}
