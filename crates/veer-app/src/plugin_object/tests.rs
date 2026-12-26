//! Ports of the object tests: plugin_hook_tc_fallback_test.go and
//! plugin_hook_tc_egress_test.go (hook program references),
//! plugin_developer_cli_test.go (TestValidatePluginObjectArtifactsChecksEveryStableVariant,
//! the spec half of TestPluginObjectStateMapContracts) and
//! plugin_runtime_test.go (TestLoadVerifiedPluginObjectCollectionSpecRejectsChangedFile).
//! TestLocalizePluginObjectContextFunctions is veer-ebpf's
//! (CollectionSpec::localize_context_functions). Real objects are checked
//! against Go in tests/plugin_object_fixtures.rs.

use super::*;
use crate::db::test_support::TempDir;
use crate::model::{PluginManifest, PluginObjectStateMap, PluginObjectVariant};
use crate::plugin_manifest::normalize_plugin_object;
use crate::plugin_object_summary::{PluginObjectMapSummary, PluginObjectSpecSummary};

fn program(id: &str, section: &str, kind: &str) -> PluginObjectProgram {
    PluginObjectProgram { id: id.into(), section: section.into(), r#type: kind.into(), ..Default::default() }
}

fn verified(id: &str, path: &str, programs: Vec<PluginObjectProgram>) -> PluginObject {
    PluginObject { id: id.into(), path: path.into(), status: PLUGIN_OBJECT_STATUS_VERIFIED.into(), programs: programs.into(), ..Default::default() }
}

fn hooked(objects: Vec<PluginObject>, hook: PluginHook) -> LoadedPlugin {
    LoadedPlugin { objects: objects.into(), hooks: vec![hook].into(), ..Default::default() }
}

fn xdp_hook(fallback: &str, egress: &str) -> PluginHook {
    PluginHook {
        id: "filter".into(),
        engine: KERNEL_ENGINE_XDP.into(),
        stage: "pre_forward".into(),
        program: "fw:filter".into(),
        tc_fallback: fallback.into(),
        tc_egress: egress.into(),
        ..Default::default()
    }
}

#[test]
fn validate_plugin_hook_tc_fallback_program_refs() {
    let plugin = |fallback: &str| {
        hooked(
            vec![
                verified("fw", "fw.o", vec![program("filter", "xdp/fw", "xdp"), program("filter_tc", "tc/fw", "tc"), program("other_xdp", "xdp/other", "xdp")]),
                verified("other", "other.o", vec![program("filter_tc", "tc/fw", "tc")]),
            ],
            xdp_hook(fallback, ""),
        )
    };
    for ok in ["", "fw:filter_tc", "fw.o:tc/fw"] {
        validate_plugin_hook_program_refs(&plugin(ok)).unwrap_or_else(|err| panic!("tc_fallback {ok:?}: {err:#}"));
    }
    for (fallback, want) in [("other:filter_tc", "the object of the xdp program"), ("fw:missing", "not found"), ("fw:other_xdp", "want tc")] {
        let err = validate_plugin_hook_program_refs(&plugin(fallback)).unwrap_err();
        assert!(format!("{err:#}").contains(want), "tc_fallback {fallback:?}: {err:#}");
    }
}

#[test]
fn validate_plugin_hook_tc_egress_program_refs() {
    let plugin = |egress: &str| {
        hooked(
            vec![
                verified(
                    "fw",
                    "fw.o",
                    vec![program("filter", "xdp/fw", "xdp"), program("filter_tc", "tc/fw", "tc"), program("egress", "tc/fw_egress", "tc"), program("other_xdp", "xdp/other", "xdp")],
                ),
                verified("other", "other.o", vec![program("egress", "tc/fw_egress", "tc")]),
            ],
            xdp_hook("fw:filter_tc", egress),
        )
    };
    for ok in ["", "fw:egress", "fw.o:tc/fw_egress"] {
        validate_plugin_hook_program_refs(&plugin(ok)).unwrap_or_else(|err| panic!("tc_egress {ok:?}: {err:#}"));
    }
    for (egress, want) in [("other:egress", "the object of the xdp program"), ("fw:missing", "not found"), ("fw:other_xdp", "want tc")] {
        let err = validate_plugin_hook_program_refs(&plugin(egress)).unwrap_err();
        assert!(format!("{err:#}").contains(want), "tc_egress {egress:?}: {err:#}");
    }
}

#[test]
fn validate_plugin_hook_program_refs_keeps_mixed_object_tc_for_fallbacks() {
    let plugin = hooked(
        vec![verified("fw", "fw.o", vec![program("filter", "xdp/fw", "xdp"), program("filter_tc", "tc/fw", "tc")])],
        PluginHook { id: "tc".into(), engine: KERNEL_ENGINE_TC.into(), stage: "pre_forward".into(), program: "fw:filter_tc".into(), ..Default::default() },
    );
    let err = validate_plugin_hook_program_refs(&plugin).unwrap_err();
    assert!(format!("{err:#}").contains("only serve as an xdp hook's tc_fallback"), "{err:#}");
}

#[test]
fn validate_plugin_hook_program_refs_rules() {
    let objects = vec![verified("dp", "dp.o", vec![program("fwd", "tc/fwd", "tc"), program("nf", "nf/x", "tc")])];
    let tc = |id: &str, program: &str| PluginHook { id: id.into(), engine: "tc".into(), stage: "forward".into(), program: program.into(), ..Default::default() };
    let mut plugin = hooked(objects.clone(), tc("a", "dp"));
    assert_eq!(format!("{:#}", validate_plugin_hook_program_refs(&plugin).unwrap_err()), "hooks[0]: program must use object:program when objects are declared");
    plugin.hooks[0].program = "gone:fwd".into();
    assert_eq!(format!("{:#}", validate_plugin_hook_program_refs(&plugin).unwrap_err()), "hooks[0]: object \"gone\" not found");
    plugin.hooks[0].program = "dp:x".into();
    assert_eq!(format!("{:#}", validate_plugin_hook_program_refs(&plugin).unwrap_err()), "hooks[0]: program \"x\" not found in object \"dp\"");
    plugin.hooks[0].engine = "xdp".into();
    plugin.hooks[0].program = "dp:fwd".into();
    assert_eq!(
        format!("{:#}", validate_plugin_hook_program_refs(&plugin).unwrap_err()),
        "hooks[0]: program \"fwd\" type = \"tc\", want hook engine \"xdp\""
    );
    plugin.hooks = vec![tc("a", "dp:fwd"), tc("b", "builtin:veer-tc"), PluginHook { id: "c".into(), engine: "control".into(), ..Default::default() }].into();
    validate_plugin_hook_program_refs(&plugin).unwrap();
    let mut unverified = plugin.clone();
    unverified.objects[0].status = String::new();
    assert_eq!(format!("{:#}", validate_plugin_hook_program_refs(&unverified).unwrap_err()), "hooks[0]: object \"dp\" not found");
}

#[test]
fn parse_program_refs_and_section_ids() {
    assert_eq!(parse_plugin_program_ref(" fw.o : tc/fw "), Some(("fw.o".into(), "tc/fw".into())));
    assert_eq!(parse_plugin_program_ref("a:b:c"), Some(("a:b".into(), "c".into())));
    for bad in ["", ":p", "o:", "o", "o: "] {
        assert_eq!(parse_plugin_program_ref(bad), None, "{bad:?}");
    }
    assert_eq!(plugin_program_id_from_section("xdp/veer/firewall"), "xdp_veer_firewall");
    assert_eq!(plugin_program_id_from_section("/TC--Ingress./"), "tc_ingress");
    assert_eq!(plugin_program_id_from_section("..."), "program");
}

#[test]
fn validate_plugin_object_artifacts_checks_every_stable_variant() {
    let dir = TempDir::new();
    std::fs::write(dir.0.join("amd64.o"), b"amd64 object").unwrap();
    std::fs::write(dir.0.join("arm64.o"), b"arm64 object").unwrap();
    let mut plugin = LoadedPlugin::from_manifest(PluginManifest { id: "variants".into(), stability: PLUGIN_STABILITY_STABLE.into(), ..Default::default() });
    plugin.root_dir = dir.0.to_string_lossy().into_owned();
    let variant = |arch: &str, path: &str, sha: &str| PluginObjectVariant { architecture: arch.into(), path: path.into(), sha256: sha.into() };

    let mut missing_hash =
        PluginObject { id: "dataplane".into(), variants: vec![variant("amd64", "amd64.o", ""), variant("arm64", "arm64.o", &"a".repeat(64))].into(), ..Default::default() };
    normalize_plugin_object(&mut missing_hash).unwrap();
    let err = validate_plugin_object_artifacts(&plugin, &missing_hash).unwrap_err();
    assert!(format!("{err:#}").contains("variant amd64 sha256 is required"), "{err:#}");

    let mut mismatch = PluginObject {
        id: "dataplane".into(),
        variants: vec![variant("arm64", "arm64.o", &"b".repeat(64)), variant("amd64", "amd64.o", &"a".repeat(64))].into(),
        ..Default::default()
    };
    normalize_plugin_object(&mut mismatch).unwrap();
    let err = validate_plugin_object_artifacts(&plugin, &mismatch).unwrap_err();
    assert!(format!("{err:#}").contains("variant arm64 sha256 mismatch"), "{err:#}");

    let mut absent = PluginObject { id: "dataplane".into(), path: "absent.o".into(), ..Default::default() };
    normalize_plugin_object(&mut absent).unwrap();
    plugin.plugin_manifest__stability = "lab".into();
    assert_eq!(format!("{:#}", validate_plugin_object_artifacts(&plugin, &absent).unwrap_err()), "fallback path escapes plugin root");
}

#[test]
fn load_verified_object_rejects_changed_file() {
    let dir = TempDir::new();
    let path = dir.join("plugin.o");
    std::fs::write(&path, b"changed object").unwrap();
    let err = load_verified_plugin_object_collection_spec(&path, &sha256_hex(b"catalog object")).unwrap_err();
    assert!(format!("{err:#}").contains("sha256 changed after catalog verification"), "{err:#}");
    let err = load_verified_plugin_object_collection_spec(&path, " ").unwrap_err();
    assert_eq!(format!("{err:#}"), "verified sha256 is required");
    let err = crate::plugin_object_summary::load_verified_plugin_object_spec_summary(&path, &sha256_hex(b"changed object")).unwrap_err();
    assert!(!format!("{err:#}").is_empty());
}

#[test]
fn summary_state_map_checks() {
    let summary = PluginObjectSpecSummary {
        maps: vec![
            PluginObjectMapSummary { name: "events".into(), present: true, map_type: MapType::RING_BUF, ..Default::default() },
            PluginObjectMapSummary { name: "z_sessions".into(), present: true, map_type: MapType::LRU_HASH, ..Default::default() },
        ],
        ..Default::default()
    };
    let contract = |name: &str, policy: &str| PluginObjectStateMap { name: name.into(), policy: policy.into(), schema_version: 1, ..Default::default() };
    summary.validate_state_maps(&[contract("z_sessions", "preserve"), contract("gone", "reset")]).unwrap();
    assert_eq!(
        format!("{:#}", summary.validate_state_maps(&[contract("missing", "preserve")]).unwrap_err()),
        "state map \"missing\" with policy preserve is not present in the object"
    );
    assert_eq!(
        format!("{:#}", summary.validate_state_maps(&[contract("events", "migrate")]).unwrap_err()),
        "state map \"events\" with policy migrate uses unsupported map type RingBuf"
    );
    let usage = PluginObjectSpecSummary {
        program_count: 1,
        map_count: 1,
        instructions: vec![("prog".into(), 10)],
        maps: vec![PluginObjectMapSummary { name: "m".into(), present: true, bytes: 5000, ..Default::default() }],
        ..Default::default()
    };
    let limits = crate::plugin_resource_limits::plugin_resource_limits_from_config(None);
    let got = usage.resource_usage(&limits).unwrap();
    assert_eq!((got.programs, got.maps, got.instructions, got.estimated_map_memory_bytes), (1, 1, 10, 5000));
    let mut small = limits.clone();
    small.instructions_per_program = 5;
    assert_eq!(format!("{:#}", usage.resource_usage(&small).unwrap_err()), "program \"prog\" instructions = 10 exceeds per-program limit 5");
}

#[cfg(unix)]
#[test]
fn real_paths_stay_inside_the_root() {
    let dir = TempDir::new();
    std::fs::create_dir_all(dir.0.join("root/sub")).unwrap();
    std::fs::write(dir.0.join("root/sub/a.o"), b"x").unwrap();
    std::fs::write(dir.0.join("outside.o"), b"y").unwrap();
    std::os::unix::fs::symlink("sub/a.o", dir.0.join("root/link.o")).unwrap();
    std::os::unix::fs::symlink("../outside.o", dir.0.join("root/escape.o")).unwrap();
    let root = dir.join("root");
    let plugin = LoadedPlugin { root_dir: root.clone(), ..Default::default() };
    let object = |path: &str| PluginObject { path: path.into(), ..Default::default() };
    assert_eq!(resolve_plugin_object_real_path(&plugin, &object("link.o")).unwrap(), format!("{root}/sub/a.o"));
    assert_eq!(format!("{:#}", resolve_plugin_object_real_path(&plugin, &object("escape.o")).unwrap_err()), "path escapes plugin root");
    assert_eq!(
        format!("{:#}", resolve_plugin_object_real_path(&plugin, &object("missing.o")).unwrap_err()),
        format!("lstat {root}/missing.o: no such file or directory")
    );
    assert_eq!(eval_symlinks(&format!("{root}/sub/../link.o")).unwrap(), format!("{root}/sub/a.o"));
    assert_eq!(eval_symlinks(&format!("{root}/sub/a.o/x")).unwrap_err(), "not a directory");
    assert_eq!(sha256_file(&format!("{root}/sub/a.o")).unwrap(), sha256_hex(b"x"));
}
