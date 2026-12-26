//! Config loading against the Go daemon: tests/fixtures/config/cases.json
//! holds config files, results.jsonl what Go's loadConfig and the Config
//! methods make of each (see tests/gocompat/config_fixture_test.go.txt).
//! Every line must match byte for byte. Intentional changes since (the API
//! key in place of web_token and plugin_admin_token) are edited into
//! results.jsonl; RIIR_CONFIG_RUST_RESULTS=<file> writes what Rust makes of
//! every case, for review.

use std::path::Path;

use veer_app::api::{api_bind_exposes_remote_clients, api_listen_addr};
use veer_app::config::{kernel_tcp_established_idle_timeout_mode, load_config, remote_management_token_warnings};
use veer_app::model::Config;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoSlice};

go_json_struct! {
    #[derive(Debug, Default)]
    struct Derived ["app.riirConfigDerived"] {
        warnings: GoSlice<String> => "warnings",
        realms: GoSlice<String> => "web_auth_realms",
        admin_groups: GoSlice<String> => "web_admin_groups",
        root_login: bool => "web_root_login",
        idle_seconds: i64 => "idle_seconds",
        lifetime_seconds: i64 => "lifetime_seconds",
        flow_cache: bool => "flow_cache",
        web_tls: bool => "web_tls",
        xdp_generic: bool => "xdp_generic",
        auto_repair: bool => "auto_repair",
        web_ui: bool => "web_ui",
        plugins: bool => "plugins",
        dataplane: bool => "dataplane",
        sandbox: String => "sandbox",
        signed: bool => "signed",
        remote_install: bool => "remote_install",
        exec: bool => "exec",
        enabled_experimental: GoSlice<String> => "enabled_experimental",
        listen_addr: String => "listen_addr",
        exposes_remote: bool => "exposes_remote",
        tc_diag: bool => "tc_diag",
        idle_timeout_mode: String => "idle_timeout_mode",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirConfigResult"] {
        name: String => "name",
        error: String => "error" [omitempty],
        config: Option<Box<Config>> => "config" [omitempty],
        derived: Option<Box<Derived>> => "derived" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["struct"] {
        name: String => "name",
        config: String => "config",
    }
}

fn derived(cfg: &Config) -> Derived {
    Derived {
        warnings: remote_management_token_warnings(Some(cfg)),
        realms: GoSlice::from_vec(cfg.web_auth_realms()),
        admin_groups: cfg.web_admin_groups(),
        root_login: cfg.web_root_login_allowed(),
        idle_seconds: cfg.web_session_idle_timeout().as_secs() as i64,
        lifetime_seconds: cfg.web_session_lifetime().as_secs() as i64,
        flow_cache: cfg.kernel_tc_flow_cache_enabled(),
        web_tls: cfg.web_tls_enabled(),
        xdp_generic: cfg.xdp_generic_enabled(),
        auto_repair: cfg.managed_network_auto_repair_enabled(),
        web_ui: cfg.web_ui_enabled(),
        plugins: cfg.plugins_enabled(),
        dataplane: cfg.plugins_dataplane_enabled(),
        sandbox: cfg.plugin_minimum_sandbox_level(),
        signed: cfg.plugins_require_signed_packages(),
        // Go's policy switch is gone: the network never installs, local
        // plugins may run programs.
        remote_install: false,
        exec: true,
        enabled_experimental: cfg.enabled_experimental_features(),
        listen_addr: api_listen_addr(Some(cfg)),
        exposes_remote: api_bind_exposes_remote_clients(Some(cfg)),
        tc_diag: cfg.experimental_feature_enabled("Kernel TC-Diag"),
        idle_timeout_mode: kernel_tcp_established_idle_timeout_mode(cfg.kernel_tcp_established_idle_timeout_seconds).to_string(),
    }
}

// Linked plugins are on by default in a build without a plugin host.
#[cfg_attr(not(feature = "plugin-host"), ignore = "the defaults of plugins_* are others")]
#[test]
fn load_config_matches_go() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config");
    let mut cases: GoSlice<Case> = GoSlice::nil();
    json::unmarshal(&std::fs::read(dir.join("cases.json")).unwrap(), &mut cases).unwrap();
    let want = std::fs::read_to_string(dir.join("results.jsonl")).unwrap();
    let want: Vec<&str> = want.lines().collect();
    assert_eq!(want.len(), cases.len());

    let tmp = std::env::temp_dir().join(format!("veer-config-fixtures-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let path = tmp.join("config.json");
    let mut failures = Vec::new();
    let mut lines = Vec::new();
    for (case, want) in cases.iter().zip(want) {
        std::fs::write(&path, &case.config).unwrap();
        let mut result = CaseResult { name: case.name.clone(), ..Default::default() };
        match load_config(path.to_str().unwrap()) {
            Ok(cfg) => {
                result.derived = Some(Box::new(derived(&cfg)));
                result.config = Some(Box::new(cfg));
            }
            Err(err) => result.error = format!("{err:#}"),
        }
        let got = json::marshal_string(&result).unwrap();
        lines.push(format!("{got}\n"));
        if got != want {
            failures.push(format!("{}\n  go:   {want}\n  rust: {got}", case.name));
        }
    }
    std::fs::remove_dir_all(&tmp).ok();
    if let Ok(out) = std::env::var("RIIR_CONFIG_RUST_RESULTS") {
        std::fs::write(out, lines.concat()).unwrap();
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// A build without a plugin host runs the plugins it was built with unless
/// the configuration says no, and installs none.
#[cfg(all(feature = "linked-plugins", not(feature = "plugin-host")))]
#[test]
fn linked_plugins_are_on_by_default() {
    let path = std::env::temp_dir().join(format!("veer-config-linked-{}.json", std::process::id()));
    let load = |extra: &str| {
        std::fs::write(&path, format!(r#"{{"web_port":8080,"web_token":"0123456789abcdef0123456789abcdef"{extra}}}"#)).unwrap();
        let cfg = load_config(path.to_str().unwrap()).unwrap();
        (cfg.plugins_enabled(), cfg.plugins_dataplane_enabled())
    };
    assert_eq!(load(""), (true, true));
    assert_eq!(load(r#","plugins_enabled":false"#), (false, true));
    assert_eq!(load(r#","plugins_dataplane_enabled":false,"plugins_remote_install_enabled":true"#), (true, false));
    std::fs::remove_file(&path).ok();
}
