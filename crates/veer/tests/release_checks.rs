//! The checks release.sh runs before it builds the release binaries, ported
//! from the two Go tests it ran with `go test ./internal/app -run`:
//!
//! - `embedded_kernel_map_abis`: Go TestEmbeddedKernelMapABIs
//!   (internal/app/kernel_map_abi_linux_test.go), the map key and value
//!   sizes of the eBPF objects just compiled against the Rust mirror types,
//!   for the tc and xdp objects with traffic stats off and on (and the tc
//!   object with the terminal table and the bridge path kfunc on);
//! - `bundled_stable_plugin_catalog_is_valid`: Go
//!   TestBundledStablePluginCatalogIsValid (plugin_runtime_test.go), every
//!   stable bundled plugin loads into the catalog as active.
//!
//! They need what release.sh builds first (the eBPF objects, the plugin
//! objects and native libraries), so they are ignored in ordinary test runs
//! and release.sh runs them with `--ignored`. Unlike the veer-app unit
//! tests, a missing embedded object fails here instead of skipping. They
//! depend on veer-app as a library only, so the build shares its artifacts
//! with `cargo build -p veer` (scripts/verify-plugin-manifests.sh) instead
//! of compiling veer-app's own test suite. Linux only, like the Go tests.

#[cfg(target_os = "linux")]
mod linux {
    use std::path::PathBuf;

    use veer_app::kernel_map_abi_linux::{tc_kernel_map_abi_contracts, validate_kernel_map_abi_contracts, xdp_kernel_map_abi_contracts};
    use veer_app::kernel_load_settings_linux::KernelLoadSettings;
    use veer_app::kernel_runtime_linux::{load_embedded_kernel_collection_spec, load_embedded_kernel_collection_spec_with_settings, EMBEDDED_FORWARD_TC_OBJECT};
    use veer_app::kernel_runtime_xdp_linux::{load_embedded_xdp_collection_spec, EMBEDDED_FORWARD_XDP_OBJECT};
    use veer_app::model::Config;
    use veer_app::plugin_dataplane::load_plugin_catalog_with_control_registration;

    #[test]
    #[ignore = "release.sh runs it after compiling the eBPF objects"]
    fn embedded_kernel_map_abis() {
        assert!(!EMBEDDED_FORWARD_TC_OBJECT.is_empty(), "forward-tc-bpf.o was not embedded; build internal/app/ebpf first");
        assert!(!EMBEDDED_FORWARD_XDP_OBJECT.is_empty(), "forward-xdp-bpf.o was not embedded; build internal/app/ebpf first");
        for enable_traffic_stats in [false, true] {
            let name = if enable_traffic_stats { "stats" } else { "plain" };
            let spec = load_embedded_kernel_collection_spec(enable_traffic_stats).unwrap_or_else(|err| panic!("tc-{name}: load embedded object: {err:#}"));
            if let Err(err) = validate_kernel_map_abi_contracts(Some(&spec), "tc", &tc_kernel_map_abi_contracts()) {
                panic!("tc-{name}: {err:#}");
            }
            let spec = load_embedded_xdp_collection_spec(enable_traffic_stats).unwrap_or_else(|err| panic!("xdp-{name}: load embedded object: {err:#}"));
            if let Err(err) = validate_kernel_map_abi_contracts(Some(&spec), "xdp", &xdp_kernel_map_abi_contracts()) {
                panic!("xdp-{name}: {err:#}");
            }
            // The tc object with the terminal table (device_table) and the
            // bridge path kfunc as well.
            let settings = KernelLoadSettings { traffic_stats: enable_traffic_stats, terminals: true, bridge_kfunc: true };
            let spec = load_embedded_kernel_collection_spec_with_settings(settings)
                .unwrap_or_else(|err| panic!("tc-{name}-devices: load embedded object: {err:#}"));
            if let Err(err) = validate_kernel_map_abi_contracts(Some(&spec), "tc", &tc_kernel_map_abi_contracts()) {
                panic!("tc-{name}-devices: {err:#}");
            }
        }
    }

    /// The bundled plugins: the checkout's plugins/, or
    /// VEER_RELEASE_CHECK_PLUGINS_DIR (a test binary run elsewhere).
    fn bundled_plugins_dir() -> PathBuf {
        match std::env::var_os("VEER_RELEASE_CHECK_PLUGINS_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("plugins"),
        }
    }

    #[test]
    #[ignore = "release.sh runs it after building the bundled plugins"]
    fn bundled_stable_plugin_catalog_is_valid() {
        let plugins_dir = std::path::absolute(bundled_plugins_dir()).expect("resolve bundled plugins directory");
        // Go pluginsEnabledTestConfig.
        let cfg = Config {
            plugins_dir: plugins_dir.to_string_lossy().into_owned(),
            plugins_enabled_setting: Some(Box::new(true)),
            plugins_min_sandbox_level: "none".to_string(),
            plugins_require_signed: Some(Box::new(false)),
            plugin_admin_token: "test-plugin-admin".to_string(),
            ..Default::default()
        };
        let catalog = load_plugin_catalog_with_control_registration(Some(&cfg));

        let mut entries: Vec<_> = std::fs::read_dir(&plugins_dir)
            .unwrap_or_else(|err| panic!("read bundled plugins directory {}: {err}", plugins_dir.display()))
            .map(|entry| entry.expect("read bundled plugins directory").path())
            .filter(|path| path.is_dir())
            .collect();
        entries.sort();
        let mut problems = Vec::new();
        let mut checked = 0;
        for dir in entries {
            let manifest_path = dir.join("plugin.json");
            let raw = match std::fs::read(&manifest_path) {
                Ok(raw) => raw,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => panic!("read {}: {err}", manifest_path.display()),
            };
            let manifest: serde_json::Value = serde_json::from_slice(&raw).unwrap_or_else(|err| panic!("parse {}: {err}", manifest_path.display()));
            let stability = manifest.get("stability").and_then(|v| v.as_str()).unwrap_or_default();
            if !stability.trim().eq_ignore_ascii_case("stable") {
                continue;
            }
            // A plugin limited to other operating systems is rightly unloadable here.
            if let Some(os) = manifest.pointer("/compatibility/os").and_then(|v| v.as_array()) {
                if !os.is_empty() && !os.iter().any(|v| v.as_str() == Some("linux")) {
                    continue;
                }
            }
            let id = manifest.get("id").and_then(|v| v.as_str()).unwrap_or_default();
            checked += 1;
            let Some(plugin) = catalog.plugins.iter().find(|plugin| plugin.id() == id) else {
                problems.push(format!("stable bundled plugin {id:?} is missing from catalog"));
                continue;
            };
            if plugin.status != "active" || !plugin.error.is_empty() || plugin.runtime.mode == "invalid" || plugin.runtime.mode == "error" {
                problems.push(format!(
                    "stable bundled plugin {id:?} is not loadable: status={} mode={} error={:?} reason={:?}",
                    plugin.status, plugin.runtime.mode, plugin.error, plugin.runtime.reason
                ));
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        assert!(checked > 0, "no stable bundled plugin under {}", plugins_dir.display());
        eprintln!("checked {checked} stable bundled plugins under {}", plugins_dir.display());
    }
}
