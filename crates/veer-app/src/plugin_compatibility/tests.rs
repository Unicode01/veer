//! Ports of plugin_compatibility_test.go (the cases on manifest
//! normalization, compatibility, relationships and order;
//! TestApplyPluginStates*, the control-runtime and host-preflight tests are
//! 3c-3's, 3c-2's and 3c-4's).

use super::*;
use crate::model::PluginManifest;
use crate::plugin_manifest::{normalize_plugin_manifest, unmarshal_plugin_manifest};

fn relationship_test_environment() -> PluginHostEnvironment {
    PluginHostEnvironment {
        runtime_version: PLUGIN_RUNTIME_VERSION.into(),
        tc_pipeline_abi: PLUGIN_TC_PIPELINE_ABI,
        os: "linux".into(),
        arch: "amd64".into(),
        kernel_release: "6.8.0".into(),
        features: PLUGIN_RUNTIME_FEATURES.iter().map(|f| f.to_string()).collect(),
        ..Default::default()
    }
}

fn relationship_test_plugin(id: &str, version: &str) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::from_manifest(PluginManifest {
        api_version: PLUGIN_API_VERSION_V1.into(),
        id: id.into(),
        name: id.into(),
        version: version.into(),
        kind: "control".into(),
        stability: PLUGIN_STABILITY_STABLE.into(),
        ..Default::default()
    });
    plugin.enabled = true;
    plugin.status = PLUGIN_STATUS_ACTIVE.into();
    plugin.runtime = external_plugin_runtime_state();
    plugin
}

/// Go `disableLoadedPlugin` as far as relationships see it.
fn disabled_relationship_test_plugin(id: &str, version: &str) -> LoadedPlugin {
    let mut plugin = relationship_test_plugin(id, version);
    plugin.enabled = false;
    plugin.status = PLUGIN_STATUS_DISABLED.into();
    plugin
}

fn with_dependencies(mut plugin: LoadedPlugin, dependencies: &[(&str, &str, bool)]) -> LoadedPlugin {
    plugin.plugin_manifest__dependencies =
        dependencies.iter().map(|(id, version, optional)| PluginDependency { id: id.to_string(), version: version.to_string(), optional: *optional }).collect();
    plugin
}

fn with_conflicts(mut plugin: LoadedPlugin, conflicts: &[(&str, &str)]) -> LoadedPlugin {
    plugin.plugin_manifest__conflicts = conflicts.iter().map(|(id, version)| PluginConflict { id: id.to_string(), version: version.to_string() }).collect();
    plugin
}

fn by_id<'a>(catalog: &'a PluginCatalog, id: &str) -> &'a LoadedPlugin {
    catalog.plugins.iter().find(|plugin| plugin.plugin_manifest_id == id).unwrap_or_else(|| panic!("plugin {id} not found"))
}

#[test]
fn normalize_plugin_manifest_compatibility_and_relationships() {
    let mut manifest = unmarshal_plugin_manifest(
        br#"{
  "api_version": "v1",
  "id": "edge_plugin",
  "name": "Edge Plugin",
  "version": "1.2.3-beta.1+build.7",
  "kind": "pipeline",
  "compatibility": {
    "runtime": ">=1.0.0 <2.0.0",
    "tc_pipeline_abi": 2,
    "os": ["linux"],
    "architectures": ["arm64", "amd64"],
    "kernel": ">=5.10.0",
    "features": ["dataplane.tc_pipeline.v2"]
  },
  "dependencies": [
    {"id": "wan_core", "version": ">=1.2.0 <2.0.0"},
    {"id": "optional_helper", "version": "^2.0.0", "optional": true}
  ],
  "conflicts": [
    {"id": "legacy_edge", "version": "<1.0.0"}
  ]
}"#,
    )
    .unwrap();
    normalize_plugin_manifest(&mut manifest).unwrap();
    assert_eq!(manifest.version, "1.2.3-beta.1+build.7");
    let compatibility = manifest.compatibility.as_ref().unwrap();
    assert_eq!((compatibility.runtime.as_str(), compatibility.tc_pipeline_abi), (">=1.0.0 <2.0.0", 2));
    assert_eq!(compatibility.architectures.join(","), "amd64,arm64");
    assert_eq!(manifest.dependencies.len(), 2);
    assert!(manifest.dependencies[0].id == "optional_helper" && manifest.dependencies[0].optional);
    assert_eq!(manifest.conflicts[0].id, "legacy_edge");
}

#[test]
fn normalize_plugin_manifest_rejects_invalid_static_contracts() {
    let cases = [
        (r#""typo":true"#, "unknown manifest field \"typo\""),
        (r#""compatibility":{"runtime_api":"1"}"#, "unknown field \"runtime_api\""),
        (r#""version":"latest""#, "must be a semantic version"),
        (r#""compatibility":{"runtime":"not-a-range"}"#, "invalid semantic version constraint"),
        (r#""compatibility":{"tc_pipeline_abi":-1}"#, "cannot be negative"),
        (r#""dependencies":[{"id":"contract_plugin"}]"#, "cannot reference the plugin itself"),
        (r#""dependencies":[{"id":"helper"}],"conflicts":[{"id":"helper"}]"#, "both a dependency and a conflict"),
    ];
    for (body, want) in cases {
        let version = if body.contains("\"version\"") { "" } else { r#""version":"1.0.0","# };
        let data = format!(r#"{{"api_version":"v1","id":"contract_plugin","name":"Contract",{version}"kind":"control",{body}}}"#);
        let err = unmarshal_plugin_manifest(data.as_bytes()).and_then(|mut manifest| normalize_plugin_manifest(&mut manifest)).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{body}: {err:#}, want {want:?}");
    }
}

#[test]
fn check_plugin_compatibility_rules() {
    let env = PluginHostEnvironment {
        runtime_version: "1.4.0".into(),
        tc_pipeline_abi: 2,
        os: "linux".into(),
        arch: "arm64".into(),
        kernel_release: "6.8.12".into(),
        features: ["control.native.v1", "dataplane.tc_pipeline.v2"].iter().map(|f| f.to_string()).collect(),
        ..Default::default()
    };
    let mut compatible = relationship_test_plugin("compatible", "1.0.0");
    let base = PluginCompatibility {
        runtime: ">=1.2.0 <2.0.0".into(),
        tc_pipeline_abi: 2,
        os: vec!["linux".to_string()].into(),
        architectures: vec!["amd64".to_string(), "arm64".to_string()].into(),
        kernel: ">=6.6.0".into(),
        features: vec!["control.native.v1".to_string()].into(),
        ..Default::default()
    };
    compatible.plugin_manifest__compatibility = Some(Box::new(base.clone()));
    check_plugin_compatibility(&compatible, &env).unwrap();
    let mutations: [(&str, fn(&mut PluginCompatibility), &str); 6] = [
        ("runtime", |c| c.runtime = ">=2.0.0".into(), "runtime"),
        ("pipeline ABI", |c| c.tc_pipeline_abi = 3, "pipeline ABI"),
        ("os", |c| c.os = vec!["freebsd".to_string()].into(), "operating system"),
        ("arch", |c| c.architectures = vec!["riscv64".to_string()].into(), "architecture"),
        ("kernel", |c| c.kernel = ">=7.0.0".into(), "kernel"),
        ("feature", |c| c.features = vec!["missing.feature".to_string()].into(), "missing required features"),
    ];
    for (name, mutate, want) in mutations {
        let mut plugin = compatible.clone();
        let mut compatibility = base.clone();
        mutate(&mut compatibility);
        plugin.plugin_manifest__compatibility = Some(Box::new(compatibility));
        let err = check_plugin_compatibility(&plugin, &env).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{name}: {err:#}");
    }
}

#[test]
fn check_plugin_compatibility_kernel_release_suffixes() {
    let mut plugin = relationship_test_plugin("kernel", "1.0.0");
    plugin.plugin_manifest__compatibility = Some(Box::new(PluginCompatibility { kernel: ">=5.10.0".into(), ..Default::default() }));
    for (release, want) in [
        ("6.8.0-1070-azure", true),
        ("7.0.14-8-pve", true),
        ("5.15.0-25-generic", true),
        ("6.12.117+deb12-cloud-amd64", true),
        ("5.10.0-32-cloud-amd64", true),
        ("6.1", true),
        ("4.18.0-553.el8_10.x86_64", false),
        ("5.4.0-216-generic", false),
    ] {
        let err = check_plugin_compatibility(&plugin, &PluginHostEnvironment { kernel_release: release.into(), ..Default::default() });
        assert_eq!(err.is_ok(), want, "kernel {release}: {err:?}");
        if let Err(err) = err {
            assert!(format!("{err:#}").contains(release), "{err:#}");
        }
    }
    for (release, want) in [("6.8.0-1070-azure", "6.8.0"), ("6.1", "6.1.0"), ("7.0.14-8-pve", "7.0.14"), ("unknown", "unknown"), ("6.8.", "6.8.0"), (" 5.4 ", "5.4.0")] {
        assert_eq!(plugin_kernel_version(release), want, "{release}");
    }
}

#[test]
fn resolve_plugin_catalog_relationships_and_order() {
    let base = relationship_test_plugin("base", "1.3.0");
    let middle = with_dependencies(relationship_test_plugin("middle", "2.0.0"), &[("base", ">=1.2.0 <2.0.0", false)]);
    let application = with_dependencies(relationship_test_plugin("application", "3.0.0"), &[("middle", "^2.0.0", false)]);
    let optional = with_dependencies(relationship_test_plugin("optional", "1.0.0"), &[("not_installed", "*", true)]);
    let catalog = PluginCatalog { plugins: vec![application, optional, middle, base].into(), ..Default::default() };
    let catalog = resolve_plugin_catalog_relationships(catalog, &relationship_test_environment());
    for plugin in catalog.plugins.iter() {
        assert_eq!(plugin.status, PLUGIN_STATUS_ACTIVE, "{} {}", plugin.plugin_manifest_id, plugin.error);
    }
    let ids: Vec<&str> = plugin_catalog_execution_indexes(&catalog).into_iter().map(|i| catalog.plugins[i].plugin_manifest_id.as_str()).collect();
    assert_eq!(ids.join(","), "base,middle,application,optional");
}

#[test]
fn resolve_plugin_catalog_rejects_dependency_failures() {
    let cases: Vec<(&str, Vec<LoadedPlugin>, Vec<&str>, &str)> = vec![
        ("missing", vec![with_dependencies(relationship_test_plugin("app", "1.0.0"), &[("missing", ">=1.0.0", false)])], vec!["app"], "not installed"),
        (
            "version",
            vec![with_dependencies(relationship_test_plugin("app", "1.0.0"), &[("base", ">=2.0.0", false)]), relationship_test_plugin("base", "1.9.0")],
            vec!["app"],
            "does not satisfy",
        ),
        (
            "disabled",
            vec![with_dependencies(relationship_test_plugin("app", "1.0.0"), &[("base", "*", false)]), disabled_relationship_test_plugin("base", "1.0.0")],
            vec!["app"],
            "is disabled",
        ),
        (
            "conflict",
            vec![with_conflicts(relationship_test_plugin("first", "1.0.0"), &[("second", ">=1.0.0")]), relationship_test_plugin("second", "1.0.0")],
            vec!["first", "second"],
            "conflicts with",
        ),
        (
            "cycle and dependent",
            vec![
                with_dependencies(relationship_test_plugin("a", "1.0.0"), &[("b", "*", false)]),
                with_dependencies(relationship_test_plugin("b", "1.0.0"), &[("a", "*", false)]),
                with_dependencies(relationship_test_plugin("consumer", "1.0.0"), &[("a", "*", false)]),
            ],
            vec!["a", "b", "consumer"],
            "dependency",
        ),
    ];
    for (name, plugins, failed, want) in cases {
        let catalog = resolve_plugin_catalog_relationships(PluginCatalog { plugins: plugins.into(), ..Default::default() }, &relationship_test_environment());
        for id in failed {
            let plugin = by_id(&catalog, id);
            assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains(want), "{name}: {id} status={} error={:?}", plugin.status, plugin.error);
        }
    }
    let catalog = resolve_plugin_catalog_relationships(
        PluginCatalog {
            plugins: vec![
                with_dependencies(relationship_test_plugin("a", "1.0.0"), &[("b", "*", false)]),
                with_dependencies(relationship_test_plugin("b", "1.0.0"), &[("a", "*", false)]),
            ]
            .into(),
            ..Default::default()
        },
        &relationship_test_environment(),
    );
    assert_eq!(by_id(&catalog, "a").error, "required dependency cycle: a -> b -> a");
    // A resolution error clears again when the catalog is resolved anew.
    let mut recovered = catalog.clone();
    recovered.plugins[1].plugin_manifest__dependencies = Default::default();
    let recovered = resolve_plugin_catalog_relationships(recovered, &relationship_test_environment());
    assert!(recovered.plugins.iter().all(|plugin| plugin.status == PLUGIN_STATUS_ACTIVE), "{:?}", recovered.plugins.iter().map(|p| &p.error).collect::<Vec<_>>());
}

#[test]
fn plugin_map_execution_order_reverses() {
    let mut plugins = BTreeMap::new();
    plugins.insert("b".to_string(), with_dependencies(relationship_test_plugin("b", "1.0.0"), &[("a", "*", false)]));
    plugins.insert("a".to_string(), relationship_test_plugin("a", "1.0.0"));
    let ids = |list: Vec<LoadedPlugin>| list.into_iter().map(|p| p.plugin_manifest_id).collect::<Vec<_>>().join(",");
    assert_eq!(ids(plugin_map_execution_order(&plugins, false)), "a,b");
    assert_eq!(ids(plugin_map_execution_order(&plugins, true)), "b,a");
    let mut failures = BTreeMap::new();
    failures.insert("a".to_string(), " boom ".to_string());
    assert_eq!(plugin_required_dependency_failure(&plugins["b"], &failures), "required dependency a failed: boom");
}
