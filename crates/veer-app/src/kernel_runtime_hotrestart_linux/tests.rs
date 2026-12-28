//! kernel_runtime_hotrestart_linux_test.go, and the metadata cases of the Go
//! differential fixture (tests/fixtures/hotrestart/meta_*; generator:
//! tests/gocompat/hotrestart_fixture_test.go.txt).
//!
//! Tests named `root_*` create BPF maps and pin them: they need root and are
//! `#[ignore]`d; run them on the test box with `--ignored root_` and
//! VEER_TEST_BPFFS naming a private bpffs (the pins go there, never to
//! /sys/fs/bpf). Tests that set the hot-restart environment hold
//! [`ENV_LOCK`].

use std::collections::BTreeMap;

use veer_ebpf::spec::MapSection;
use veer_ebpf::{MapSpec, MapType, PinType};
use veer_gocompat::json::{self, GoSlice};

use super::*;
use crate::gosync::Mutex;
use crate::kernel_dualstack_maps_linux::{TcFlowKeyV6, TcFlowValueV6, TcNATPortKeyV6, KERNEL_FLOWS_MAP_NAME_V6};
use crate::kernel_runtime_linux::{
    configure_tc_flow_migration_state, tc_effective_old_flow_migration_flags_from_runtime_map_refs,
    tc_old_flow_migration_flags_from_runtime_map_refs, KernelCollectionPieces, TcFlowKeyV4, TcFlowValueV4, TcNATPortKeyV4, TcNATPortValue,
    KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME,
    TC_FLOW_MIGRATION_FLAG_V4_OLD, TC_FLOW_MIGRATION_FLAG_V6_OLD,
};
use crate::kernel_runtime_stats_linux::KernelStatsValueV4;
use crate::kernel_runtime_view_linux::{
    apply_kernel_runtime_map_breakdown, kernel_runtime_flow_map_capacity, kernel_runtime_nat_map_capacity, KernelRuntimeMapCountSnapshot,
    KernelRuntimeMapEngine, KernelRuntimeMapRefs,
};
use crate::kernel_runtime_xdp_linux::{
    configure_xdp_flow_migration_state, xdp_effective_old_flow_migration_flags_from_runtime_map_refs, xdp_old_flow_migration_flags_from_collection,
    xdp_old_flow_migration_flags_from_runtime_map_refs, XdpCollectionPieces, XdpFlowValueV4, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4,
    KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6, KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME, XDP_FLOW_MIGRATION_FLAG_V4_OLD, XDP_FLOW_MIGRATION_FLAG_V6_OLD,
};
use crate::model::KernelEngineRuntimeView;

/// Serializes the tests that set the hot-restart environment variables.
pub(crate) static ENV_LOCK: Mutex<()> = Mutex::new(());

fn assert_incompatible(err: &anyhow::Error) {
    assert!(is_kernel_hot_restart_incompatible(err), "expected hot restart incompatibility error, got {err:#}");
}

fn size<T>() -> u32 {
    std::mem::size_of::<T>() as u32
}

fn new_test_map(name: &str, map_type: MapType, key_size: u32, value_size: u32, max_entries: u32) -> Map {
    let _ = veer_ebpf::features::remove_memlock();
    Map::new(&MapSpec {
        name: name.into(),
        map_type,
        key_size,
        value_size,
        max_entries,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: MapSection::Maps,
    })
    .expect("create map")
}

/// The private bpffs root of a root test (VEER_TEST_BPFFS), with a fresh
/// directory per test; None skips the test like Go's t.Skip.
pub(crate) fn test_bpf_state_root(test: &str) -> Option<String> {
    let bpffs = std::env::var("VEER_TEST_BPFFS").ok()?;
    let root = format!("{bpffs}/veer-hot-restart-{test}-{}", std::process::id());
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).ok()?;
    Some(root)
}

/// A temp dir for metadata files (Go t.TempDir).
pub(crate) fn temp_dir(test: &str) -> String {
    let base = std::env::var("TMPDIR").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned());
    let dir = format!("{base}/veer-hot-restart-meta-{test}-{}", std::process::id());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Points the hot-restart roots at a test's directories (Go t.Setenv of
/// the FORWARD_ names) and puts the environment back afterwards.
pub(crate) struct HotRestartTestEnv {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    dirs: Vec<String>,
}

impl HotRestartTestEnv {
    pub(crate) fn new(bpf_root: &str, runtime_root: &str) -> HotRestartTestEnv {
        let names = [
            VEER_BPF_STATE_DIR_ENV,
            VEER_RUNTIME_STATE_DIR_ENV,
            VEER_HOT_RESTART_MARKER_ENV,
            FORWARD_BPF_STATE_DIR_ENV,
            FORWARD_RUNTIME_STATE_DIR_ENV,
            FORWARD_HOT_RESTART_MARKER_ENV,
        ];
        let saved = names.iter().map(|name| (*name, std::env::var_os(name))).collect();
        for name in names {
            std::env::remove_var(name);
        }
        std::env::set_var(FORWARD_BPF_STATE_DIR_ENV, bpf_root);
        std::env::set_var(FORWARD_RUNTIME_STATE_DIR_ENV, runtime_root);
        HotRestartTestEnv { saved, dirs: vec![bpf_root.to_string(), runtime_root.to_string()] }
    }
}

impl Drop for HotRestartTestEnv {
    fn drop(&mut self) {
        for (name, value) in &self.saved {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        for dir in &self.dirs {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// A spec without maps or programs, like Go's `&ebpf.CollectionSpec{}`
/// (CollectionSpec has no public constructor: the embedded TC object,
/// emptied). None when the object was not embedded.
pub(crate) fn empty_spec() -> Option<CollectionSpec> {
    if EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
        eprintln!("skipped: forward-tc-bpf.o was not embedded");
        return None;
    }
    let mut spec = CollectionSpec::from_bytes(&EMBEDDED_FORWARD_TC_OBJECT.get()).expect("parse the embedded tc object");
    spec.maps.clear();
    spec.programs.clear();
    Some(spec)
}

fn pin(engine: &str, maps: &mut [(&str, &mut Map)]) {
    hotrestart::pin_maps(engine, maps).expect("pinKernelHotRestartMaps()");
}

// TestKernelAttachmentsFromHotRestartMetadata.
#[test]
fn kernel_attachments_from_hot_restart_metadata_keeps_valid_filters() {
    let items = [
        KernelHotRestartTCAttachment { link_index: 12, parent: tcnl::HANDLE_MIN_INGRESS, priority: 10, handle: 20, tcx: false },
        KernelHotRestartTCAttachment { link_index: 0, parent: tcnl::HANDLE_MIN_INGRESS, priority: 10, handle: 20, tcx: false },
    ];
    let attachments = kernel_attachments_from_hot_restart_metadata(&items);
    assert_eq!(attachments.len(), 1);
    let filter = attachments[0].filter.as_ref().expect("a filter");
    assert_eq!((filter.link_index, filter.parent, filter.priority, filter.handle, filter.protocol), (12, tcnl::HANDLE_MIN_INGRESS, 10, 20, tcnl::ETH_P_ALL));
}

// TestKernelHotRestartSkipStatsRequested.
#[test]
fn kernel_hot_restart_skip_stats_requested_follows_the_marker() {
    let _lock = ENV_LOCK.lock();
    let dir = temp_dir("skip-stats");
    let _env = HotRestartTestEnv::new(&dir, &dir);
    let marker = format!("{dir}/.hot-restart-kernel");
    std::env::set_var(FORWARD_HOT_RESTART_MARKER_ENV, &marker);
    let skip_marker = format!("{marker}.skip-stats");
    assert_eq!(kernel_hot_restart_skip_stats_marker_path(), skip_marker);
    assert!(!kernel_hot_restart_skip_stats_requested(), "true without marker file");
    std::fs::write(&skip_marker, b"1").unwrap();
    assert!(kernel_hot_restart_skip_stats_requested(), "false with marker file");
    assert!(!kernel_hot_restart_requested(), "the hot restart marker itself is missing");
    std::fs::write(&marker, b"").unwrap();
    assert!(kernel_hot_restart_requested());
    // The VEER_ name wins even when it is empty.
    std::env::set_var(VEER_HOT_RESTART_MARKER_ENV, "");
    assert!(!kernel_hot_restart_requested() && kernel_hot_restart_skip_stats_marker_path().is_empty());
}

fn descriptor(value_size: u32, max_entries: u32) -> MapDescriptor {
    MapDescriptor { map_type: MapType::HASH, key_size: 16, value_size, max_entries, flags: 0 }
}

// TestValidateKernelHotRestartMapCompatibility and
// TestValidateKernelHotRestartMapCompatibilityClassifiesIncompatibility.
#[test]
fn validate_kernel_hot_restart_map_compatibility_follows_go() {
    let base = MapDescriptor { map_type: MapType::HASH, key_size: 16, value_size: 32, max_entries: 1024, flags: 0 };
    assert!(validate_kernel_hot_restart_map_compatibility("flows", &base, &base, false).is_ok());
    let smaller = MapDescriptor { max_entries: 512, ..base };
    assert!(validate_kernel_hot_restart_map_compatibility("flows", &smaller, &base, true).is_ok());
    assert!(validate_kernel_hot_restart_map_compatibility("stats", &smaller, &base, false).is_err());
    let wider = MapDescriptor { value_size: 40, ..base };
    assert!(validate_kernel_hot_restart_map_compatibility("flows_v6", &wider, &base, true).is_err());

    let err = validate_kernel_hot_restart_map_compatibility("flows", &descriptor(32, 64), &descriptor(48, 64), true).unwrap_err();
    assert_incompatible(&err);
    assert_eq!(format!("{err:#}"), "value_size=32 but current object expects 48");
}

// TestValidateKernelHotRestartMetadata.
#[test]
fn validate_kernel_hot_restart_metadata_follows_go() {
    let base = KernelHotRestartMetadata {
        format_version: KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION,
        engine: KERNEL_ENGINE_TC.into(),
        object_hash: "abc123".into(),
        ..Default::default()
    };
    validate_kernel_hot_restart_metadata(&base, KERNEL_ENGINE_TC, "abc123").unwrap();

    let meta = KernelHotRestartMetadata { format_version: 0, ..base.clone() };
    assert_incompatible(&validate_kernel_hot_restart_metadata(&meta, KERNEL_ENGINE_TC, "abc123").unwrap_err());
    let meta = KernelHotRestartMetadata { object_hash: String::new(), ..base.clone() };
    assert_incompatible(&validate_kernel_hot_restart_metadata(&meta, KERNEL_ENGINE_TC, "abc123").unwrap_err());
    let meta = KernelHotRestartMetadata { object_hash: "def456".into(), ..base.clone() };
    assert_incompatible(&validate_kernel_hot_restart_metadata(&meta, KERNEL_ENGINE_TC, "abc123").unwrap_err());

    let abi = KernelHotRestartMetadata {
        format_version: KERNEL_HOT_RESTART_METADATA_FORMAT_VERSION_ABI,
        compat_mode: KERNEL_HOT_RESTART_COMPAT_MODE_ABI.into(),
        compat_token: kernel_tc_hot_restart_compat_token(false).into(),
        object_hash: "old-object".into(),
        ..base.clone()
    };
    validate_kernel_hot_restart_metadata_with_options(&abi, &kernel_tc_hot_restart_validation_options("abc123", false)).unwrap();
    let other = KernelHotRestartMetadata { compat_token: "tc:base:v999".into(), ..abi };
    let err = validate_kernel_hot_restart_metadata_with_options(&other, &kernel_tc_hot_restart_validation_options("abc123", false)).unwrap_err();
    assert_incompatible(&err);
    assert_eq!(format!("{err:#}"), "metadata compat token=tc:base:v999 but current runtime expects tc:base:v1");
}

// TestKernelHotRestartIncompatibilityReason and
// TestIsKernelHotRestartIncompatibleUsesErrorChain.
#[test]
fn kernel_hot_restart_incompatibility_reason_reads_the_chain() {
    let err = new_kernel_hot_restart_incompatible_error("metadata object hash=old but current runtime expects new")
        .context("validate tc hot restart metadata");
    assert_incompatible(&err);
    assert_eq!(kernel_hot_restart_incompatibility_reason(&err), "metadata object hash=old but current runtime expects new");
    assert_eq!(format!("{err:#}"), "validate tc hot restart metadata: metadata object hash=old but current runtime expects new");

    let err = new_kernel_hot_restart_incompatible_error("metadata format mismatch").context("outer wrapper");
    assert_incompatible(&err);
    let other = anyhow!("load failed");
    assert!(!is_kernel_hot_restart_incompatible(&other));
    assert_eq!(kernel_hot_restart_incompatibility_reason(&other), "load failed");
}

// TestValidateKernelHotRestartMapReplacementsClassifiesIncompatibility (the
// map-free half: a preserved map the object lacks).
#[test]
fn compare_replacements_classifies_a_missing_map() {
    let Some(spec) = empty_spec() else { return };
    let preserved: BTreeMap<String, MapDescriptor> = [("flows".to_string(), descriptor(32, 64))].into();
    let comparison = hotrestart::compare_replacements(&spec, &preserved, &[], |_| None).remove(0);
    let err = anyhow::Error::from(comparison.error.unwrap());
    assert_incompatible(&err);
    assert_eq!(kernel_hot_restart_incompatibility_reason(&err), "map \"flows\" is preserved but missing from current object");
}

#[test]
fn compat_tokens_and_options_follow_go() {
    assert_eq!(kernel_tc_hot_restart_compat_token(false), "tc:base:v1");
    assert_eq!(kernel_tc_hot_restart_compat_token(true), "tc:traffic_stats:v1");
    assert_eq!(kernel_xdp_hot_restart_compat_token(false), "xdp:base:v5");
    assert_eq!(kernel_xdp_hot_restart_compat_token(true), "xdp:traffic_stats:v5");
    let opts = kernel_xdp_hot_restart_validation_options(" hash ", true);
    assert_eq!((opts.engine.as_str(), opts.object_hash.as_str(), opts.compat_token.as_str()), ("xdp", "hash", "xdp:traffic_stats:v5"));
    assert_eq!(
        kernel_hot_restart_object_hash(b"obj", "x", "forward_load_traffic_stats=0").unwrap(),
        // sha256("obj\x00forward_load_traffic_stats=0")
        {
            let mut h = Sha256::new();
            h.update(b"obj\x00forward_load_traffic_stats=0");
            h.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
        }
    );
    assert_eq!(format!("{:#}", kernel_hot_restart_object_hash(b"", " x.o ", "").unwrap_err()), "embedded eBPF object x.o is empty");
}

#[test]
fn process_start_ticks_parse_like_go() {
    let stat = "123 (a) b) c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 424242 20\n";
    assert_eq!(parse_kernel_process_start_ticks(123, stat).unwrap(), 424242);
    assert_eq!(format!("{:#}", parse_kernel_process_start_ticks(1, "1 (x").unwrap_err()), "parse /proc/1/stat: malformed comm field");
    assert_eq!(format!("{:#}", parse_kernel_process_start_ticks(1, "1 (x)").unwrap_err()), "parse /proc/1/stat: malformed comm field");
    assert_eq!(format!("{:#}", parse_kernel_process_start_ticks(1, "1 (x) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18").unwrap_err()), "parse /proc/1/stat: missing start time field");
    let bad = "1 (x) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 -5";
    assert_eq!(
        format!("{:#}", parse_kernel_process_start_ticks(1, bad).unwrap_err()),
        "parse /proc/1/stat start time: strconv.ParseUint: parsing \"-5\": invalid syntax"
    );
    assert!(format!("{:#}", kernel_process_start_ticks(0).unwrap_err()).contains("invalid pid 0"));
    // This process.
    let me = std::process::id() as i64;
    let ticks = kernel_process_start_ticks(me).unwrap();
    let meta = KernelHotRestartMetadata { owner_pid: me, owner_start_ticks: ticks, ..Default::default() };
    assert!(kernel_metadata_owner_alive(&meta));
    assert!(kernel_metadata_owner_alive(&KernelHotRestartMetadata { owner_pid: me, ..Default::default() }));
    assert!(!kernel_metadata_owner_alive(&KernelHotRestartMetadata { owner_pid: me, owner_start_ticks: ticks + 1, ..Default::default() }));
    assert!(!kernel_metadata_owner_alive(&KernelHotRestartMetadata::default()));
}

// A process without an XDP engine lets go of what one left: a predecessor's
// handoff (attached to an interface that is gone here) and the runtime
// metadata of an owner that is gone.
#[test]
fn xdp_engine_leftovers_are_released_without_an_xdp_engine() {
    let _lock = ENV_LOCK.lock();
    let bpf = temp_dir("leftovers-bpf");
    let state = temp_dir("leftovers-state");
    let _env = HotRestartTestEnv::new(&bpf, &state);
    let meta = kernel_hot_restart_xdp_metadata(&[XdpAttachment { ifindex: 999_999, flags: 2 }], "hash");
    let pins = kernel_hot_restart_engine_dir(KERNEL_ENGINE_XDP);
    std::fs::create_dir_all(&pins).unwrap();
    std::fs::write(pins.join("xdp_flows"), b"").unwrap();
    write_kernel_hot_restart_metadata(KERNEL_ENGINE_XDP, &meta).unwrap();
    let dead = KernelHotRestartMetadata { owner_pid: 0x3fff_fff0, owner_start_ticks: 1, ..meta };
    let path = kernel_runtime_metadata_path(KERNEL_ENGINE_XDP);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, json::marshal(&dead).unwrap()).unwrap();
    assert!(kernel_hot_restart_state_exists(KERNEL_ENGINE_XDP));

    release_xdp_engine_leftovers();
    assert!(!kernel_hot_restart_state_exists(KERNEL_ENGINE_XDP));
    assert!(kernel_metadata_not_exist(&read_kernel_hot_restart_metadata(KERNEL_ENGINE_XDP).unwrap_err()));
    assert!(kernel_metadata_not_exist(&read_kernel_runtime_metadata(KERNEL_ENGINE_XDP).unwrap_err()));
    // Nothing left: nothing to do.
    release_xdp_engine_leftovers();
}

// The metadata files: written like Go's (0644, owner filled in), read back,
// and the not-exist case the cleanups test.
#[test]
fn metadata_files_round_trip() {
    let _lock = ENV_LOCK.lock();
    let bpf = temp_dir("files-bpf");
    let state = temp_dir("files-state");
    let _env = HotRestartTestEnv::new(&bpf, &state);

    assert_eq!(kernel_hot_restart_metadata_path("TC"), Path::new(&state).join("hot-restart/tc/meta.json"));
    assert_eq!(kernel_runtime_metadata_path("xdp"), Path::new(&state).join("runtime/xdp/meta.json"));
    assert_eq!(kernel_hot_restart_engine_dir("tc"), Path::new(&bpf).join("hot-restart/tc"));

    let err = read_kernel_runtime_metadata(KERNEL_ENGINE_TC).unwrap_err();
    assert!(kernel_metadata_not_exist(&err), "{err:#}");
    assert!(format!("{err:#}").ends_with("runtime/tc/meta.json: no such file or directory"), "{err:#}");
    cleanup_orphan_tc_kernel_runtime_state().unwrap();
    cleanup_stale_xdp_kernel_hot_restart_state().unwrap();

    let meta = kernel_hot_restart_tc_metadata_for_hot_restart(&[], "hash", false);
    write_kernel_hot_restart_metadata(KERNEL_ENGINE_TC, &meta).unwrap();
    let read = read_kernel_hot_restart_metadata(KERNEL_ENGINE_TC).unwrap();
    assert_eq!(read.owner_pid, std::process::id() as i64);
    assert!(read.owner_start_ticks > 0);
    assert_eq!((read.format_version, read.compat_token.as_str(), read.object_hash.as_str()), (2, "tc:base:v1", "hash"));
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(kernel_hot_restart_metadata_path(KERNEL_ENGINE_TC)).unwrap().permissions().mode();
    assert_eq!(mode & 0o777 & !0o022, 0o644 & !0o022);

    // The owner is alive: the orphan cleanup keeps the runtime metadata.
    write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &meta).unwrap();
    // The same metadata again leaves the file alone; other metadata
    // replaces it.
    let runtime_path = kernel_runtime_metadata_path(KERNEL_ENGINE_TC);
    let planted = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    std::fs::File::options().write(true).open(&runtime_path).unwrap().set_modified(planted).unwrap();
    write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &meta).unwrap();
    assert_eq!(std::fs::metadata(&runtime_path).unwrap().modified().unwrap(), planted, "identical metadata was written again");
    let changed = kernel_hot_restart_tc_metadata_for_hot_restart(&[], "other-hash", false);
    write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &changed).unwrap();
    assert_ne!(std::fs::metadata(&runtime_path).unwrap().modified().unwrap(), planted);
    assert_eq!(read_kernel_runtime_metadata(KERNEL_ENGINE_TC).unwrap().object_hash, "other-hash");
    write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &meta).unwrap();
    cleanup_orphan_tc_kernel_runtime_state().unwrap();
    assert!(read_kernel_runtime_metadata(KERNEL_ENGINE_TC).is_ok());
    clear_kernel_runtime_metadata(KERNEL_ENGINE_TC);
    assert!(kernel_metadata_not_exist(&read_kernel_runtime_metadata(KERNEL_ENGINE_TC).unwrap_err()));

    // A broken file is an error, not a missing one.
    std::fs::write(kernel_hot_restart_metadata_path(KERNEL_ENGINE_TC), b"{").unwrap();
    let err = read_kernel_hot_restart_metadata(KERNEL_ENGINE_TC).unwrap_err();
    assert!(!kernel_metadata_not_exist(&err));
    assert!(format!("{:#}", cleanup_stale_tc_kernel_hot_restart_state().unwrap_err()).starts_with("read tc hot restart metadata: "));
    clear_kernel_hot_restart_state(KERNEL_ENGINE_TC);
    assert!(!kernel_hot_restart_metadata_path(KERNEL_ENGINE_TC).exists());
}

// TestKernelRuntimeMetadataRecordsCompatToken (hot_restart_check_linux_test.go).
#[test]
fn kernel_runtime_metadata_records_compat_token() {
    let tc = crate::kernel_runtime_linux::new_tc_kernel_rule_runtime(None);
    let mut st = tc.state.lock();
    let mut conf = (*st.conf).clone();
    conf.enable_traffic_stats = true;
    st.conf = std::sync::Arc::new(conf);
    let meta = st.runtime_metadata();
    assert_eq!((meta.engine.as_str(), meta.compat_token.as_str()), (KERNEL_ENGINE_TC, kernel_tc_hot_restart_compat_token(true)));
    validate_kernel_hot_restart_metadata_with_options(&meta, &kernel_tc_hot_restart_validation_options("any", true)).unwrap();
    assert_incompatible(&validate_kernel_hot_restart_metadata_with_options(&meta, &kernel_tc_hot_restart_validation_options("any", false)).unwrap_err());

    let xdp = crate::kernel_runtime_xdp_linux::new_xdp_kernel_rule_runtime(None);
    let meta = xdp.state.lock().runtime_metadata();
    assert_eq!((meta.engine.as_str(), meta.compat_token.as_str()), (KERNEL_ENGINE_XDP, kernel_xdp_hot_restart_compat_token(false)));
}

mod fixture {
    //! The metadata cases of the Go fixture: what a runtime writes for a
    //! handoff and what a successor reads back from Go's bytes.
    use super::*;

    veer_gocompat::go_json_struct! {
        #[derive(Debug, Clone, Default)]
        pub struct TcAttachmentCase ["struct riirHotRestartTCAttachment"] {
            pub link_index: i64 => "link_index",
            pub parent: u32 => "parent",
            pub priority: u16 => "priority",
            pub handle: u32 => "handle",
            pub tcx: bool => "tcx",
        }
    }

    veer_gocompat::go_json_struct! {
        #[derive(Debug, Clone, Default)]
        pub struct XdpAttachmentCase ["struct riirHotRestartXDPAttachment"] {
            pub ifindex: i64 => "ifindex",
            pub flags: i64 => "flags",
        }
    }

    veer_gocompat::go_json_struct! {
        #[derive(Debug, Clone, Default, PartialEq, Eq)]
        pub struct RuleCase ["struct riirHotRestartRule"] {
            pub id: i64 => "id",
            pub in_interface: String => "in_interface",
            pub in_ip: String => "in_ip",
            pub in_port: i64 => "in_port",
            pub out_interface: String => "out_interface",
            pub out_ip: String => "out_ip",
            pub out_source_ip: String => "out_source_ip",
            pub out_port: i64 => "out_port",
            pub protocol: String => "protocol",
            pub transparent: bool => "transparent",
            pub kernel_log_kind: String => "kernel_log_kind",
            pub kernel_log_owner_id: i64 => "kernel_log_owner_id",
            pub kernel_owner_key: String => "kernel_owner_key",
            pub kernel_mode: String => "kernel_mode",
            pub kernel_nat_type: String => "kernel_nat_type",
            pub kernel_redirect_mode: String => "kernel_redirect_mode",
        }
    }

    veer_gocompat::go_json_struct! {
        #[derive(Debug, Clone, Default)]
        pub struct MetaCase ["struct riirHotRestartMetaCase"] {
            pub engine: String => "engine",
            pub runtime: bool => "runtime",
            pub object_hash: String => "object_hash",
            pub traffic_stats: bool => "traffic_stats",
            pub tc_attachments: Vec<TcAttachmentCase> => "tc_attachments",
            pub xdp_attachments: Vec<XdpAttachmentCase> => "xdp_attachments",
            pub with_rule_state: bool => "with_rule_state",
            pub rules: Vec<RuleCase> => "rules",
            pub pending: Vec<[u64; 3]> => "pending",
            pub owner_pid: i64 => "owner_pid",
            pub owner_start_ticks: u64 => "owner_start_ticks",
        }
    }

    veer_gocompat::go_json_struct! {
        #[derive(Debug, Clone, Default)]
        pub struct MetaResult ["struct riirHotRestartMetaResult"] {
            pub meta: String => "meta",
            pub candidates: Vec<RuleCase> => "candidates",
            pub targets: Vec<[u64; 3]> => "targets",
        }
    }

    impl RuleCase {
        fn rule(&self) -> Rule {
            Rule {
                id: self.id,
                in_interface: self.in_interface.clone(),
                in_ip: self.in_ip.clone(),
                in_port: self.in_port,
                out_interface: self.out_interface.clone(),
                out_ip: self.out_ip.clone(),
                out_source_ip: self.out_source_ip.clone(),
                out_port: self.out_port,
                protocol: self.protocol.clone(),
                transparent: self.transparent,
                kernel_log_kind: self.kernel_log_kind.clone(),
                kernel_log_owner_id: self.kernel_log_owner_id,
                kernel_owner_key: self.kernel_owner_key.clone(),
                kernel_mode: self.kernel_mode.clone(),
                kernel_nat_type: self.kernel_nat_type.clone(),
                kernel_redirect_mode: self.kernel_redirect_mode.clone(),
                ..Default::default()
            }
        }

        fn of(rule: &Rule) -> RuleCase {
            RuleCase {
                id: rule.id,
                in_interface: rule.in_interface.clone(),
                in_ip: rule.in_ip.clone(),
                in_port: rule.in_port,
                out_interface: rule.out_interface.clone(),
                out_ip: rule.out_ip.clone(),
                out_source_ip: rule.out_source_ip.clone(),
                out_port: rule.out_port,
                protocol: rule.protocol.clone(),
                transparent: rule.transparent,
                kernel_log_kind: rule.kernel_log_kind.clone(),
                kernel_log_owner_id: rule.kernel_log_owner_id,
                kernel_owner_key: rule.kernel_owner_key.clone(),
                kernel_mode: rule.kernel_mode.clone(),
                kernel_nat_type: rule.kernel_nat_type.clone(),
                kernel_redirect_mode: rule.kernel_redirect_mode.clone(),
            }
        }
    }

    const CASES: &str = include_str!("../../tests/fixtures/hotrestart/meta_cases.json");
    const RESULTS: &str = include_str!("../../tests/fixtures/hotrestart/meta_results.jsonl");

    /// What Go's riirHotRestartMeta builds, through the Rust functions.
    fn build(case: &MetaCase) -> KernelHotRestartMetadata {
        let mut meta = if case.engine == KERNEL_ENGINE_XDP {
            let attachments: Vec<XdpAttachment> =
                case.xdp_attachments.iter().map(|att| XdpAttachment { ifindex: att.ifindex, flags: att.flags as u32 }).collect();
            if case.runtime {
                let rt = crate::kernel_runtime_xdp_linux::new_xdp_kernel_rule_runtime(None);
                let mut st = rt.state.lock();
                let mut conf = (*st.conf).clone();
                conf.prepare_options.enable_traffic_stats = case.traffic_stats;
                st.conf = std::sync::Arc::new(conf);
                st.attachments = attachments;
                st.runtime_metadata()
            } else {
                kernel_hot_restart_xdp_metadata_for_hot_restart(&attachments, &case.object_hash, case.traffic_stats)
            }
        } else {
            let mut attachments: Vec<KernelAttachment> = case
                .tc_attachments
                .iter()
                .map(|att| {
                    let item = KernelHotRestartTCAttachment {
                        link_index: att.link_index,
                        parent: att.parent,
                        priority: att.priority,
                        handle: att.handle,
                        tcx: att.tcx,
                    };
                    if att.tcx {
                        let key = crate::kernel_runtime_linux::KernelAttachmentKey {
                            link_index: att.link_index,
                            parent: att.parent,
                            priority: att.priority,
                            handle: att.handle,
                            tcx: true,
                        };
                        KernelAttachment {
                            filter: None,
                            tcx: Some(std::sync::Arc::new(crate::kernel_tc_tcx_linux::KernelTCXAttachment {
                                key,
                                name: String::new(),
                                prog: None,
                                slot: Default::default(),
                            })),
                        }
                    } else {
                        KernelAttachment { filter: Some(kernel_hot_restart_filter(&item)), tcx: None }
                    }
                })
                .collect();
            // A position without a key is skipped.
            attachments.push(KernelAttachment::default());
            if case.runtime {
                let rt = crate::kernel_runtime_linux::new_tc_kernel_rule_runtime(None);
                let mut st = rt.state.lock();
                let mut conf = (*st.conf).clone();
                conf.enable_traffic_stats = case.traffic_stats;
                st.conf = std::sync::Arc::new(conf);
                st.attachments = attachments;
                st.runtime_metadata()
            } else {
                kernel_hot_restart_tc_metadata_for_hot_restart(&attachments, &case.object_hash, case.traffic_stats)
            }
        };
        if case.with_rule_state {
            let rules: Vec<Rule> = case.rules.iter().map(RuleCase::rule).collect();
            let pending: BTreeSet<KernelFlowPurgeTarget> = case
                .pending
                .iter()
                .map(|t| KernelFlowPurgeTarget { rule_id: t[0] as u32, rule_revision: t[1], if_index: t[2] as u32 })
                .collect();
            meta = kernel_hot_restart_metadata_with_rule_state(meta, &rules, &pending);
        }
        meta.owner_pid = case.owner_pid;
        meta.owner_start_ticks = case.owner_start_ticks;
        meta
    }

    #[test]
    fn hot_restart_metadata_matches_go() {
        let mut cases: Vec<MetaCase> = Vec::new();
        json::unmarshal(CASES.as_bytes(), &mut cases).unwrap();
        let lines: Vec<&str> = RESULTS.lines().collect();
        assert_eq!(cases.len(), lines.len(), "one result per case");
        for (i, (case, line)) in cases.iter().zip(lines).enumerate() {
            let mut want = MetaResult::default();
            json::unmarshal(line.as_bytes(), &mut want).unwrap();

            // The bytes a Rust predecessor writes are Go's.
            let written = json::marshal(&build(case)).unwrap();
            assert_eq!(String::from_utf8(written).unwrap(), want.meta, "case {i}: meta.json bytes");

            // A Rust successor reads Go's bytes, writes them back unchanged,
            // and finds the same candidates and purge targets.
            let read = parse_kernel_hot_restart_metadata(want.meta.as_bytes()).unwrap();
            assert_eq!(String::from_utf8(json::marshal(&read).unwrap()).unwrap(), want.meta, "case {i}: round trip");
            let candidates: Vec<RuleCase> = kernel_candidate_rules_from_hot_restart_metadata(&read).iter().map(RuleCase::of).collect();
            assert_eq!(candidates, want.candidates, "case {i}: candidates");
            let targets: Vec<[u64; 3]> = kernel_flow_purge_targets_from_hot_restart_metadata(&read)
                .iter()
                .map(|t| [t.rule_id as u64, t.rule_revision, t.if_index as u64])
                .collect();
            assert_eq!(targets, want.targets, "case {i}: targets");
        }
    }

    #[test]
    fn older_metadata_reads_like_go() {
        // Go ignores unknown fields and leaves missing ones zero; a format 1
        // file of an older release still validates in strict mode.
        let meta = parse_kernel_hot_restart_metadata(
            br#"{"format_version":1,"engine":"xdp","object_hash":"h","xdp_attachments":[{"ifindex":3,"flags":2,"extra":true}],"future":[1]}"#,
        )
        .unwrap();
        assert_eq!(meta.xdp_attachments.len(), 1);
        validate_kernel_hot_restart_metadata(&meta, KERNEL_ENGINE_XDP, "h").unwrap();
        assert!(meta.candidate_rules.is_nil() && kernel_candidate_rules_from_hot_restart_metadata(&meta).is_empty());
        assert!(parse_kernel_hot_restart_metadata(b"{\"engine\":1}").is_err());
        let _ = GoSlice::<String>::new();
    }
}

// TestLoadTCKernelHotRestartStatePromotesActiveMapsToOldBank.
#[test]
#[ignore = "needs root"]
fn root_load_tc_kernel_hot_restart_state_promotes_active_maps_to_old_bank() {
    let _lock = ENV_LOCK.lock();
    let Some(bpf) = test_bpf_state_root("tc-promote") else { return };
    let _env = HotRestartTestEnv::new(&bpf, &temp_dir("tc-promote"));
    let mut flows = new_test_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 64);
    let mut nat = new_test_map(KERNEL_NAT_PORTS_MAP_NAME, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 64);
    let mut stats = new_test_map(KERNEL_STATS_MAP_NAME, MapType::PER_CPU_HASH, 4, size::<KernelStatsValueV4>(), 128);
    pin(KERNEL_ENGINE_TC, &mut [(KERNEL_FLOWS_MAP_NAME, &mut flows), (KERNEL_NAT_PORTS_MAP_NAME, &mut nat), (KERNEL_STATS_MAP_NAME, &mut stats)]);
    let meta = kernel_hot_restart_metadata_with_abi(kernel_hot_restart_tc_metadata(&[], "old-object"), kernel_tc_hot_restart_compat_token(false));
    write_kernel_hot_restart_metadata(KERNEL_ENGINE_TC, &meta).unwrap();

    let desired = KernelMapCapacities { rules: 128, flows: 128, nat_ports: 128, ipv6: true };
    let mut state = load_tc_kernel_hot_restart_state(&desired, &kernel_tc_hot_restart_validation_options("new-object", false), &|_, _| false)
        .unwrap()
        .expect("promoted old-bank state");
    assert_eq!(state.tc_flow_migration_flags, TC_FLOW_MIGRATION_FLAG_V4_OLD);
    let names = state.replacement_map_names();
    assert!(names.contains(&KERNEL_TC_FLOWS_OLD_MAP_NAME_V4.to_string()) && names.contains(&KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4.to_string()), "{names:?}");
    assert!(!names.contains(&KERNEL_FLOWS_MAP_NAME.to_string()) && !names.contains(&KERNEL_NAT_PORTS_MAP_NAME.to_string()), "{names:?}");
    assert!(names.contains(&KERNEL_STATS_MAP_NAME.to_string()), "{names:?}");
    assert_eq!(state.actual_capacities, desired);
    state.close();
}

// TestLoadTCKernelHotRestartStateKeepsExistingTCBanks.
#[test]
#[ignore = "needs root"]
fn root_load_tc_kernel_hot_restart_state_keeps_existing_tc_banks() {
    let _lock = ENV_LOCK.lock();
    let Some(bpf) = test_bpf_state_root("tc-keep") else { return };
    let _env = HotRestartTestEnv::new(&bpf, &temp_dir("tc-keep"));
    let mut flows = new_test_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 64);
    let mut nat = new_test_map(KERNEL_NAT_PORTS_MAP_NAME, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 64);
    let mut flows_old = new_test_map(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 32);
    let mut nat_old = new_test_map(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 32);
    let mut stats = new_test_map(KERNEL_STATS_MAP_NAME, MapType::PER_CPU_HASH, 4, size::<KernelStatsValueV4>(), 256);
    pin(
        KERNEL_ENGINE_TC,
        &mut [
            (KERNEL_FLOWS_MAP_NAME, &mut flows),
            (KERNEL_NAT_PORTS_MAP_NAME, &mut nat),
            (KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, &mut flows_old),
            (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, &mut nat_old),
            (KERNEL_STATS_MAP_NAME, &mut stats),
        ],
    );
    let meta = kernel_hot_restart_metadata_with_abi(kernel_hot_restart_tc_metadata(&[], "old-object"), kernel_tc_hot_restart_compat_token(false));
    write_kernel_hot_restart_metadata(KERNEL_ENGINE_TC, &meta).unwrap();

    let desired = KernelMapCapacities { rules: 128, flows: 128, nat_ports: 128, ipv6: true };
    let mut state = load_tc_kernel_hot_restart_state(&desired, &kernel_tc_hot_restart_validation_options("new-object", false), &|_, _| false)
        .unwrap()
        .expect("preserved dual-bank state");
    assert_eq!(state.tc_flow_migration_flags, TC_FLOW_MIGRATION_FLAG_V4_OLD);
    for name in [KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, KERNEL_STATS_MAP_NAME] {
        assert!(state.replacements.contains_key(name), "{:?} lacks {name}", state.replacement_map_names());
    }
    assert_eq!((state.actual_capacities.flows, state.actual_capacities.nat_ports), (64, 64));
    state.close();

    // A successor of another traffic-stats setting is cold.
    let err = load_tc_kernel_hot_restart_state(&desired, &kernel_tc_hot_restart_validation_options("new-object", true), &|_, _| false).unwrap_err();
    assert_incompatible(&err);
    assert!(format!("{err:#}").starts_with("validate tc hot restart metadata: metadata compat token=tc:base:v1"));
}

// A successor sizes its maps as if it held its predecessor's connections
// when the predecessor's maps grew for them (not in Go).
#[test]
#[ignore = "needs root"]
fn root_a_successor_wants_the_size_its_predecessor_grew_to() {
    let _lock = ENV_LOCK.lock();
    let Some(bpf) = test_bpf_state_root("tc-grown") else { return };
    let _env = HotRestartTestEnv::new(&bpf, &temp_dir("tc-grown"));
    let sized = |flows, nat_ports| KernelMapCapacities { rules: 128, flows, nat_ports, ipv6: false };
    let wanted = |desired, for_counts: &dyn Fn(&KernelRuntimeMapCountSnapshot) -> KernelMapCapacities| {
        kernel_hot_restart_map_capacities(KERNEL_ENGINE_TC, desired, &|_, _| true, for_counts)
    };
    let not_asked = |_: &KernelRuntimeMapCountSnapshot| -> KernelMapCapacities { panic!("nothing to count") };
    assert_eq!(wanted(sized(64, 64), &not_asked), sized(64, 64), "no predecessor");

    let mut flows = new_test_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 256);
    let mut nat = new_test_map(KERNEL_NAT_PORTS_MAP_NAME, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 128);
    for port in 0..100 {
        flows.put(&TcFlowKeyV4 { src_port: port, ..Default::default() }, &TcFlowValueV4::default()).unwrap();
    }
    for port in 0..50 {
        nat.put(&TcNATPortKeyV4 { nat_port: port, ..Default::default() }, &TcNATPortValue::default()).unwrap();
    }
    let mut peers = new_test_map(KERNEL_NAT_PEERS_MAP_NAME_V4, MapType::HASH, 20, 16, 128);
    pin(KERNEL_ENGINE_TC, &mut [(KERNEL_FLOWS_MAP_NAME, &mut flows), (KERNEL_NAT_PORTS_MAP_NAME, &mut nat), (KERNEL_NAT_PEERS_MAP_NAME_V4, &mut peers)]);
    let for_counts = |counts: &KernelRuntimeMapCountSnapshot| {
        assert_eq!((counts.flows_entries, counts.nat_entries), (100, 50));
        sized(256, 128)
    };
    assert_eq!(wanted(sized(64, 64), &for_counts), sized(256, 128), "both maps grew");
    assert_eq!(wanted(sized(64, 128), &for_counts), sized(256, 128), "the flow map grew");
    assert_eq!(wanted(sized(256, 128), &not_asked), sized(256, 128), "wanted anyway");
    assert_eq!(wanted(sized(512, 512), &not_asked), sized(512, 512), "larger ones wanted");
    // The connections need less than the maps have by now, or more.
    for grown in [sized(128, 128), sized(256, 64), sized(512, 128)] {
        assert_eq!(wanted(sized(64, 64), &|_| grown), sized(64, 64), "maps of another size than {grown:?}");
    }
    // Maps that will not stay are no reason for a second set of their size.
    let other_layout = kernel_hot_restart_map_capacities(KERNEL_ENGINE_TC, sized(64, 64), &|name, _| name != KERNEL_FLOWS_MAP_NAME, &for_counts);
    assert_eq!(other_layout, sized(64, 64), "a flow map of another layout");
    for port in 100..193 {
        flows.put(&TcFlowKeyV4 { src_port: port, ..Default::default() }, &TcFlowValueV4::default()).unwrap();
    }
    assert_eq!(wanted(sized(64, 64), &|_| sized(256, 128)), sized(64, 64), "a flow map more than three quarters full");
    clear_kernel_hot_restart_state(KERNEL_ENGINE_TC);
}

// The successor's IPv6 maps follow what it wants (not in Go): a successor
// without IPv6 rules takes its own placeholders instead of a predecessor's
// empty IPv6 maps; one with IPv6 rules moves a predecessor's placeholders to
// the old IPv6 bank, also while the IPv4 banks drain, and keeps them only
// while the old IPv6 bank is in use; IPv6 maps that hold flows are adopted
// as before.
#[test]
#[ignore = "needs root"]
fn root_load_tc_kernel_hot_restart_state_settles_the_ipv6_maps() {
    use crate::kernel_dualstack_maps_linux::KERNEL_NAT_PORTS_MAP_NAME_V6 as NAT_V6;
    use crate::kernel_runtime_linux::{
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V6 as FLOWS_OLD_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4 as NAT_OLD_V4,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6 as NAT_OLD_V6,
    };
    use veer_ebpf::UpdateFlags;
    const FLOWS_V6: &str = KERNEL_FLOWS_MAP_NAME_V6;
    const FLOWS_OLD_V4: &str = KERNEL_TC_FLOWS_OLD_MAP_NAME_V4;
    const BOTH: u32 = TC_FLOW_MIGRATION_FLAG_V4_OLD | TC_FLOW_MIGRATION_FLAG_V6_OLD;
    struct Case {
        name: &'static str,
        /// The predecessor's active IPv6 maps: capacity, and whether flows_v6 holds a flow.
        v6_capacity: u32,
        v6_flow: bool,
        /// The predecessor pinned its old IPv4 bank / old IPv6 bank (they hold flows).
        old_v4: bool,
        old_v6: bool,
        /// The successor wants sized IPv6 maps.
        ipv6: bool,
        want_flags: u32,
        want: &'static [&'static str],
        want_not: &'static [&'static str],
        want_actual_ipv6: bool,
    }
    let cases = [
        Case {
            name: "empty-sized-unwanted",
            v6_capacity: 64,
            v6_flow: false,
            old_v4: false,
            old_v6: false,
            ipv6: false,
            want_flags: TC_FLOW_MIGRATION_FLAG_V4_OLD,
            want: &[FLOWS_OLD_V4, NAT_OLD_V4],
            want_not: &[FLOWS_V6, NAT_V6, FLOWS_OLD_V6, NAT_OLD_V6, KERNEL_FLOWS_MAP_NAME],
            want_actual_ipv6: false,
        },
        Case {
            name: "flows-sized-unwanted",
            v6_capacity: 64,
            v6_flow: true,
            old_v4: false,
            old_v6: false,
            ipv6: false,
            want_flags: BOTH,
            want: &[FLOWS_OLD_V4, NAT_OLD_V4, FLOWS_OLD_V6, NAT_OLD_V6],
            want_not: &[FLOWS_V6, NAT_V6],
            want_actual_ipv6: false,
        },
        Case {
            name: "placeholders-wanted",
            v6_capacity: 1,
            v6_flow: false,
            old_v4: false,
            old_v6: false,
            ipv6: true,
            want_flags: BOTH,
            want: &[FLOWS_OLD_V4, NAT_OLD_V4, FLOWS_OLD_V6, NAT_OLD_V6],
            want_not: &[FLOWS_V6, NAT_V6],
            want_actual_ipv6: true,
        },
        Case {
            name: "placeholders-wanted-draining",
            v6_capacity: 1,
            v6_flow: false,
            old_v4: true,
            old_v6: false,
            ipv6: true,
            want_flags: BOTH,
            want: &[KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, FLOWS_OLD_V4, NAT_OLD_V4, FLOWS_OLD_V6, NAT_OLD_V6],
            want_not: &[FLOWS_V6, NAT_V6],
            want_actual_ipv6: true,
        },
        Case {
            name: "placeholders-unwanted-draining",
            v6_capacity: 1,
            v6_flow: false,
            old_v4: true,
            old_v6: false,
            ipv6: false,
            want_flags: TC_FLOW_MIGRATION_FLAG_V4_OLD,
            want: &[KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, FLOWS_OLD_V4, NAT_OLD_V4],
            want_not: &[FLOWS_V6, NAT_V6, FLOWS_OLD_V6, NAT_OLD_V6],
            want_actual_ipv6: false,
        },
        Case {
            name: "placeholders-wanted-old-ipv6-busy",
            v6_capacity: 1,
            v6_flow: false,
            old_v4: true,
            old_v6: true,
            ipv6: true,
            want_flags: BOTH,
            want: &[KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, FLOWS_OLD_V4, NAT_OLD_V4, FLOWS_V6, NAT_V6, FLOWS_OLD_V6, NAT_OLD_V6],
            want_not: &[],
            want_actual_ipv6: false,
        },
        Case {
            name: "sized-wanted-draining",
            v6_capacity: 64,
            v6_flow: true,
            old_v4: true,
            old_v6: false,
            ipv6: true,
            want_flags: TC_FLOW_MIGRATION_FLAG_V4_OLD,
            want: &[KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, FLOWS_OLD_V4, NAT_OLD_V4, FLOWS_V6, NAT_V6],
            want_not: &[FLOWS_OLD_V6, NAT_OLD_V6],
            want_actual_ipv6: true,
        },
    ];
    let _lock = ENV_LOCK.lock();
    for case in cases {
        let Some(bpf) = test_bpf_state_root(&format!("tc-v6-{}", case.name)) else { return };
        let _env = HotRestartTestEnv::new(&bpf, &temp_dir(&format!("tc-v6-{}", case.name)));
        let flow_v6 = |name: &str, capacity: u32| new_test_map(name, MapType::HASH, size::<TcFlowKeyV6>(), size::<TcFlowValueV6>(), capacity);
        let nat_v6 = |name: &str, capacity: u32| new_test_map(name, MapType::HASH, size::<TcNATPortKeyV6>(), size::<TcNATPortValue>(), capacity);
        let mut flows = new_test_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 64);
        let mut nat = new_test_map(KERNEL_NAT_PORTS_MAP_NAME, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 64);
        let mut flows_v6 = flow_v6(FLOWS_V6, case.v6_capacity);
        let mut nats_v6 = nat_v6(NAT_V6, case.v6_capacity);
        if case.v6_flow {
            let (key, value) = (vec![0u8; size::<TcFlowKeyV6>() as usize], vec![0u8; size::<TcFlowValueV6>() as usize]);
            flows_v6.update_raw(&key, &value, UpdateFlags::ANY).expect("put an IPv6 flow");
        }
        let mut flows_old = new_test_map(FLOWS_OLD_V4, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 64);
        let mut nat_old = new_test_map(NAT_OLD_V4, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 64);
        let mut flows_old_v6 = flow_v6(FLOWS_OLD_V6, 32);
        let mut nat_old_v6 = nat_v6(NAT_OLD_V6, 32);
        let mut stats = new_test_map(KERNEL_STATS_MAP_NAME, MapType::PER_CPU_HASH, 4, size::<KernelStatsValueV4>(), 128);
        let mut pins: Vec<(&str, &mut Map)> = vec![
            (KERNEL_FLOWS_MAP_NAME, &mut flows),
            (KERNEL_NAT_PORTS_MAP_NAME, &mut nat),
            (FLOWS_V6, &mut flows_v6),
            (NAT_V6, &mut nats_v6),
            (KERNEL_STATS_MAP_NAME, &mut stats),
        ];
        if case.old_v4 {
            pins.push((FLOWS_OLD_V4, &mut flows_old));
            pins.push((NAT_OLD_V4, &mut nat_old));
        }
        if case.old_v6 {
            pins.push((FLOWS_OLD_V6, &mut flows_old_v6));
            pins.push((NAT_OLD_V6, &mut nat_old_v6));
        }
        pin(KERNEL_ENGINE_TC, &mut pins);
        let meta = kernel_hot_restart_metadata_with_abi(kernel_hot_restart_tc_metadata(&[], "old-object"), kernel_tc_hot_restart_compat_token(false));
        write_kernel_hot_restart_metadata(KERNEL_ENGINE_TC, &meta).unwrap();

        let desired = KernelMapCapacities { rules: 128, flows: 64, nat_ports: 64, ipv6: case.ipv6 };
        let mut state = load_tc_kernel_hot_restart_state(&desired, &kernel_tc_hot_restart_validation_options("new-object", false), &|_, _| false)
            .unwrap_or_else(|err| panic!("{}: {err:#}", case.name))
            .unwrap_or_else(|| panic!("{}: no preserved state", case.name));
        let names = state.replacement_map_names();
        assert_eq!(state.tc_flow_migration_flags, case.want_flags, "{}: flags, maps {names:?}", case.name);
        for name in case.want {
            assert!(names.contains(&name.to_string()), "{}: {names:?} lacks {name}", case.name);
        }
        for name in case.want_not {
            assert!(!names.contains(&name.to_string()), "{}: {names:?} holds {name}", case.name);
        }
        assert_eq!(state.actual_capacities.ipv6, case.want_actual_ipv6, "{}: actual capacities {:?}", case.name, state.actual_capacities);
        assert_eq!((state.actual_capacities.flows, state.actual_capacities.nat_ports), (64, 64), "{}: placeholders are no smaller bank", case.name);
        // A placeholder that moved to the old IPv6 bank is the predecessor's map.
        if case.v6_capacity == 1 && case.ipv6 && !case.old_v6 {
            assert_eq!(state.replacements[FLOWS_OLD_V6].max_entries(), 1, "{}: the old IPv6 bank is the placeholder", case.name);
        }
        state.close();
    }
}

// TestKernelCollectionSpecWithReplacementMapCapacitiesUsesExactMapSizes and
// TestValidateKernelHotRestartMapReplacementsClassifiesIncompatibility (with
// a real map).
#[test]
#[ignore = "needs root"]
fn root_replacement_capacities_and_missing_maps() {
    let Some(mut spec) = empty_spec() else { return };
    for (name, max_entries) in [(KERNEL_FLOWS_MAP_NAME, 128), (KERNEL_STATS_MAP_NAME, 256)] {
        spec.maps.insert(
            name.into(),
            MapSpec {
                name: name.into(),
                map_type: MapType::HASH,
                key_size: 4,
                value_size: 8,
                max_entries,
                flags: 0,
                pinning: PinType::NONE,
                contents: None,
                section: MapSection::Maps,
            },
        );
    }
    let replacements: BTreeMap<String, Map> = [(KERNEL_FLOWS_MAP_NAME.to_string(), new_test_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, 4, 8, 64))].into();
    let load_spec = kernel_collection_spec_with_replacement_map_capacities(&spec, &replacements).unwrap();
    assert_eq!(spec.maps[KERNEL_FLOWS_MAP_NAME].max_entries, 128, "the original spec is unchanged");
    assert_eq!(load_spec.maps[KERNEL_FLOWS_MAP_NAME].max_entries, 64);
    assert_eq!(load_spec.maps[KERNEL_STATS_MAP_NAME].max_entries, 256);

    let missing: BTreeMap<String, Map> = [("flows".to_string(), new_test_map("flows", MapType::HASH, 4, 8, 4))].into();
    let err = validate_kernel_hot_restart_map_replacements(&spec, &missing, &[]).unwrap_err();
    assert_incompatible(&err);
    assert_eq!(kernel_hot_restart_incompatibility_reason(&err), "map \"flows\" is preserved but missing from current object");
}

// TestTCOldFlowMigrationFlagsFromRuntimeMapRefsTracksOldBankOccupancy,
// TestConfigureTCFlowMigrationStateWritesArrayValue and
// TestTCEffectiveOldFlowMigrationFlagsFromRuntimeMapRefsUsesMigrationState.
#[test]
#[ignore = "needs root"]
fn root_tc_old_flow_migration_flags_track_the_old_bank_and_the_state() {
    let flows_old = new_test_map(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 8);
    let refs = KernelRuntimeMapRefs { flows_old_v4: Some(&flows_old), ..Default::default() };
    assert_eq!(tc_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), 0);
    let key = TcFlowKeyV4 { if_index: 1, src_addr: 0x0a000001, dst_addr: 0x0a000002, src_port: 12345, dst_port: 80, proto: 6, pad: [0; 3] };
    let value = TcFlowValueV4 { rule_id: 7, nat_addr: 0x0a000003, nat_port: 20001, ..Default::default() };
    flows_old.put(&key, &value).unwrap();
    assert_eq!(tc_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), TC_FLOW_MIGRATION_FLAG_V4_OLD);

    let state = new_test_map(KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME, MapType::ARRAY, 4, 4, 1);
    let want = TC_FLOW_MIGRATION_FLAG_V4_OLD | TC_FLOW_MIGRATION_FLAG_V6_OLD;
    configure_tc_flow_migration_state(&KernelCollectionPieces { flow_migration_state: Some(&state), ..Default::default() }, want).unwrap();
    assert_eq!(state.lookup::<u32, u32>(&0).unwrap(), want);

    let empty_old = new_test_map(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 8);
    state.put(&0u32, &TC_FLOW_MIGRATION_FLAG_V4_OLD).unwrap();
    let refs = KernelRuntimeMapRefs { tc_flow_migration_state: Some(&state), flows_old_v4: Some(&empty_old), ..Default::default() };
    assert_eq!(tc_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), 0, "exact flags of an empty old bank");
    assert_eq!(tc_effective_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), TC_FLOW_MIGRATION_FLAG_V4_OLD);
}

// TestKernelRuntimeMapCapacityUsesTCMigrationState,
// TestKernelRuntimeMapCapacityUsesOnlySelectedMigrationEngine and
// TestKernelRuntimeFlowMapCapacityUsesXDPMigrationState.
#[test]
#[ignore = "needs root"]
fn root_kernel_runtime_map_capacity_follows_the_migration_state() {
    let flows = new_test_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 64);
    let flows_old = new_test_map(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcFlowKeyV4>(), size::<TcFlowValueV4>(), 32);
    let nat = new_test_map(KERNEL_NAT_PORTS_MAP_NAME, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 40);
    let nat_old = new_test_map(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 20);
    let tc_state = new_test_map(KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME, MapType::ARRAY, 4, 4, 1);
    let xdp_state = new_test_map(KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME, MapType::ARRAY, 4, 4, 1);

    let mut refs = KernelRuntimeMapRefs {
        flows_v4: Some(&flows),
        flows_old_v4: Some(&flows_old),
        nat_v4: Some(&nat),
        nat_old_v4: Some(&nat_old),
        tc_flow_migration_state: Some(&tc_state),
        ..Default::default()
    };
    assert_eq!(kernel_runtime_flow_map_capacity(&refs), 64, "inactive old bank");
    assert_eq!(kernel_runtime_nat_map_capacity(&refs), 40);
    let mut view = KernelEngineRuntimeView::default();
    apply_kernel_runtime_map_breakdown(&mut view, &refs, &KernelRuntimeMapCountSnapshot::default(), true);
    assert_eq!((view.flows_map_capacity_v4, view.flows_map_old_capacity_v4, view.nat_map_capacity_v4, view.nat_map_old_capacity_v4), (64, 0, 40, 0));

    tc_state.put(&0u32, &TC_FLOW_MIGRATION_FLAG_V4_OLD).unwrap();
    assert_eq!(kernel_runtime_flow_map_capacity(&refs), 96, "active old bank");
    assert_eq!(kernel_runtime_nat_map_capacity(&refs), 60);
    let mut view = KernelEngineRuntimeView::default();
    apply_kernel_runtime_map_breakdown(&mut view, &refs, &KernelRuntimeMapCountSnapshot::default(), true);
    assert_eq!((view.flows_map_capacity_v4, view.flows_map_old_capacity_v4, view.nat_map_capacity_v4, view.nat_map_old_capacity_v4), (64, 32, 40, 20));

    // Only the selected engine's migration state counts.
    tc_state.put(&0u32, &0u32).unwrap();
    xdp_state.put(&0u32, &XDP_FLOW_MIGRATION_FLAG_V4_OLD).unwrap();
    refs.engine = KernelRuntimeMapEngine::TC;
    refs.xdp_flow_migration_state = Some(&xdp_state);
    assert_eq!(kernel_runtime_flow_map_capacity(&refs), 64, "tc capacity with conflicting xdp state");
    refs.engine = KernelRuntimeMapEngine::XDP;
    assert_eq!(kernel_runtime_flow_map_capacity(&refs), 96, "xdp capacity with active xdp state");

    // An XDP runtime's refs: the XDP state alone.
    let refs = KernelRuntimeMapRefs {
        flows_v4: Some(&flows),
        flows_old_v4: Some(&flows_old),
        nat_v4: Some(&nat),
        nat_old_v4: Some(&nat_old),
        xdp_flow_migration_state: Some(&xdp_state),
        ..Default::default()
    };
    assert_eq!(kernel_runtime_flow_map_capacity(&refs), 96);
    assert_eq!(kernel_runtime_nat_map_capacity(&refs), 60);
}

// TestLoadXDPKernelHotRestartState* (four cases).
#[test]
#[ignore = "needs root"]
fn root_load_xdp_kernel_hot_restart_state_adopts_and_rejects_like_go() {
    let _lock = ENV_LOCK.lock();
    let Some(bpf) = test_bpf_state_root("xdp") else { return };
    let _env = HotRestartTestEnv::new(&bpf, &temp_dir("xdp"));
    let write_meta = || {
        let meta = kernel_hot_restart_metadata_with_abi(kernel_hot_restart_xdp_metadata(&[], "old-object"), kernel_xdp_hot_restart_compat_token(false));
        write_kernel_hot_restart_metadata(KERNEL_ENGINE_XDP, &meta).unwrap();
    };
    let options = kernel_xdp_hot_restart_validation_options("new-object", false);
    let flows_v4 = || new_test_map(KERNEL_FLOWS_MAP_NAME, MapType::HASH, size::<TcFlowKeyV4>(), size::<XdpFlowValueV4>(), 64);
    let stats = |n| new_test_map(KERNEL_STATS_MAP_NAME, MapType::PER_CPU_HASH, 4, size::<KernelStatsValueV4>(), n);

    // Active v4 bank promoted to the old bank.
    clear_kernel_hot_restart_state(KERNEL_ENGINE_XDP);
    let (mut flows, mut stats_map) = (flows_v4(), stats(128));
    pin(KERNEL_ENGINE_XDP, &mut [(KERNEL_FLOWS_MAP_NAME, &mut flows), (KERNEL_STATS_MAP_NAME, &mut stats_map)]);
    write_meta();
    let desired = KernelMapCapacities { rules: 128, flows: 128, nat_ports: 0, ipv6: true };
    let mut state = load_xdp_kernel_hot_restart_state(&desired, &options, &|_, _| false).unwrap().expect("promoted state");
    assert_eq!(state.xdp_flow_migration_flags, XDP_FLOW_MIGRATION_FLAG_V4_OLD);
    assert!(state.replacements.contains_key(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4) && !state.replacements.contains_key(KERNEL_FLOWS_MAP_NAME));
    assert!(state.replacements.contains_key(KERNEL_STATS_MAP_NAME));
    assert_eq!(state.actual_capacities, desired);
    state.close();

    // Active v6 flow and NAT banks promoted.
    clear_kernel_hot_restart_state(KERNEL_ENGINE_XDP);
    let mut flows6 = new_test_map(KERNEL_FLOWS_MAP_NAME_V6, MapType::HASH, size::<TcFlowKeyV6>(), size::<TcFlowValueV6>(), 64);
    let mut nat6 = new_test_map(crate::kernel_dualstack_maps_linux::KERNEL_NAT_PORTS_MAP_NAME_V6, MapType::HASH, size::<TcNATPortKeyV6>(), size::<TcNATPortValue>(), 32);
    let mut stats_map = stats(128);
    pin(
        KERNEL_ENGINE_XDP,
        &mut [(KERNEL_FLOWS_MAP_NAME_V6, &mut flows6), (crate::kernel_dualstack_maps_linux::KERNEL_NAT_PORTS_MAP_NAME_V6, &mut nat6), (KERNEL_STATS_MAP_NAME, &mut stats_map)],
    );
    write_meta();
    let desired = KernelMapCapacities { rules: 128, flows: 128, nat_ports: 128, ipv6: true };
    let mut state = load_xdp_kernel_hot_restart_state(&desired, &options, &|_, _| false).unwrap().expect("promoted IPv6 state");
    assert_eq!(state.xdp_flow_migration_flags, XDP_FLOW_MIGRATION_FLAG_V6_OLD);
    assert!(state.replacements.contains_key(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6) && state.replacements.contains_key(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6));
    assert!(!state.replacements.contains_key(KERNEL_FLOWS_MAP_NAME_V6));
    state.close();

    // Both banks kept.
    clear_kernel_hot_restart_state(KERNEL_ENGINE_XDP);
    let mut flows = flows_v4();
    let mut flows_old = new_test_map(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcFlowKeyV4>(), size::<XdpFlowValueV4>(), 32);
    let mut stats_map = stats(256);
    pin(KERNEL_ENGINE_XDP, &mut [(KERNEL_FLOWS_MAP_NAME, &mut flows), (KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, &mut flows_old), (KERNEL_STATS_MAP_NAME, &mut stats_map)]);
    write_meta();
    let desired = KernelMapCapacities { rules: 128, flows: 128, nat_ports: 0, ipv6: true };
    let mut state = load_xdp_kernel_hot_restart_state(&desired, &options, &|_, _| false).unwrap().expect("dual-bank state");
    assert_eq!(state.xdp_flow_migration_flags, XDP_FLOW_MIGRATION_FLAG_V4_OLD);
    for name in [KERNEL_FLOWS_MAP_NAME, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, KERNEL_STATS_MAP_NAME] {
        assert!(state.replacements.contains_key(name), "lacks {name}");
    }
    assert_eq!(state.actual_capacities.flows, 64);
    state.close();

    // An old NAT bank without its old flow bank.
    clear_kernel_hot_restart_state(KERNEL_ENGINE_XDP);
    let mut flows = flows_v4();
    let mut nat_old = new_test_map(KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcNATPortKeyV4>(), size::<TcNATPortValue>(), 32);
    pin(KERNEL_ENGINE_XDP, &mut [(KERNEL_FLOWS_MAP_NAME, &mut flows), (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, &mut nat_old)]);
    write_meta();
    assert_incompatible(&load_xdp_kernel_hot_restart_state(&desired, &options, &|_, _| false).unwrap_err());
    clear_kernel_hot_restart_state(KERNEL_ENGINE_XDP);
}

// TestXDPOldFlowMigrationFlagsFromRuntimeMapRefsTracksOldBankOccupancy,
// TestXDPOldFlowMigrationFlagsFromCollectionTracksOldBankOccupancy (the
// collection half is root_embedded_xdp_collection_loads_and_takes_its_maps),
// TestConfigureXDPFlowMigrationStateWritesArrayValue and
// TestXDPEffectiveOldFlowMigrationFlagsFromRuntimeMapRefsUsesMigrationState.
#[test]
#[ignore = "needs root"]
fn root_xdp_old_flow_migration_flags_track_the_old_bank_and_the_state() {
    let flows_old = new_test_map(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcFlowKeyV4>(), size::<XdpFlowValueV4>(), 8);
    let refs = KernelRuntimeMapRefs { flows_old_v4: Some(&flows_old), ..Default::default() };
    assert_eq!(xdp_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), 0);
    let key = TcFlowKeyV4 { if_index: 1, src_addr: 0x0a000001, dst_addr: 0x0a000002, src_port: 12345, dst_port: 80, proto: 6, pad: [0; 3] };
    let value = XdpFlowValueV4 { rule_id: 7, nat_addr: 0x0a000003, nat_port: 20001, ..Default::default() };
    flows_old.put(&key, &value).unwrap();
    assert_eq!(xdp_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), XDP_FLOW_MIGRATION_FLAG_V4_OLD);
    assert_eq!(xdp_old_flow_migration_flags_from_collection(None).unwrap(), 0);

    let state = new_test_map(KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME, MapType::ARRAY, 4, 4, 1);
    let want = XDP_FLOW_MIGRATION_FLAG_V4_OLD | XDP_FLOW_MIGRATION_FLAG_V6_OLD;
    configure_xdp_flow_migration_state(&XdpCollectionPieces { flow_migration_state: Some(&state), ..Default::default() }, want).unwrap();
    assert_eq!(state.lookup::<u32, u32>(&0).unwrap(), want);

    let empty_old = new_test_map(KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, MapType::HASH, size::<TcFlowKeyV4>(), size::<XdpFlowValueV4>(), 8);
    state.put(&0u32, &XDP_FLOW_MIGRATION_FLAG_V4_OLD).unwrap();
    let refs = KernelRuntimeMapRefs { xdp_flow_migration_state: Some(&state), flows_old_v4: Some(&empty_old), ..Default::default() };
    assert_eq!(xdp_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), 0);
    assert_eq!(xdp_effective_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), XDP_FLOW_MIGRATION_FLAG_V4_OLD);
}

// The handoff a TC predecessor pins, adopted: planLayoutCopies over a real
// map set (TestPlanLayoutCopiesMovesListedPrefixesOutOfReplacements is in
// hot_restart_check's tests) and the state's close.
#[test]
#[ignore = "needs root"]
fn root_hot_restart_map_state_closes_every_map() {
    let mut state = KernelHotRestartMapState::default();
    state.replacements.insert("a".into(), new_test_map("a", MapType::HASH, 4, 4, 4));
    state.old_stats_map = Some(new_test_map("s", MapType::HASH, 4, 4, 4));
    state.close();
    assert!(state.replacements.is_empty() && state.old_stats_map.is_none());
}

// TestKernelHotRestartMetadataRoundTripsCandidateIDsAndPendingPurges
// (kernel_flow_purge_retry_linux_test.go).
#[test]
fn kernel_hot_restart_metadata_round_trips_candidate_ids_and_pending_purges() {
    let _lock = ENV_LOCK.lock();
    let dir = temp_dir("round-trip");
    let _env = HotRestartTestEnv::new(&dir, &dir);
    let rule = Rule {
        id: 700,
        in_interface: "tap100i0".into(),
        in_ip: "0.0.0.0".into(),
        out_interface: "vmbr0".into(),
        out_source_ip: "198.51.100.20".into(),
        protocol: "tcp".into(),
        enabled: true,
        kernel_log_kind: "egress_nat".into(),
        kernel_log_owner_id: -3,
        // Go pluginForwardRuleOwnerKey("example", "record-a").
        kernel_owner_key: "plugin_forward_rule:example\x00record-a".into(),
        kernel_mode: "egress_nat".into(),
        kernel_nat_type: "full_cone".into(),
        kernel_redirect_mode: "prepared_l2".into(),
        ..Default::default()
    };
    let target = KernelFlowPurgeTarget { rule_id: 699, rule_revision: 0xabc, if_index: 66 };
    let meta = kernel_hot_restart_metadata_with_rule_state(kernel_hot_restart_tc_metadata(&[], "object"), &[rule.clone()], &[target].into());
    write_kernel_hot_restart_metadata(KERNEL_ENGINE_TC, &meta).unwrap();

    let rules = read_kernel_hot_restart_candidate_rules(KERNEL_ENGINE_TC);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, rule.id);
    assert_eq!(
        crate::kernel_rule_id::kernel_candidate_identity_for_rule(&rules[0]),
        crate::kernel_rule_id::kernel_candidate_identity_for_rule(&rule)
    );
    assert_eq!(read_kernel_hot_restart_flow_purge_targets(KERNEL_ENGINE_TC), [target].into());
    // Another engine's metadata is not read.
    assert!(read_kernel_hot_restart_candidate_rules(KERNEL_ENGINE_XDP).is_empty());
}

// TestKernelHotRestartMetadataReadsLegacyPendingFlowPurgeWithoutIfIndex.
#[test]
fn kernel_hot_restart_metadata_reads_legacy_pending_flow_purge_without_ifindex() {
    let meta = parse_kernel_hot_restart_metadata(br#"{"engine":"tc","pending_flow_purges":[{"rule_id":699,"rule_revision":2748}]}"#).unwrap();
    let want = KernelFlowPurgeTarget { rule_id: 699, rule_revision: 2748, if_index: 0 };
    assert_eq!(kernel_flow_purge_targets_from_hot_restart_metadata(&meta), [want].into());
}

// TestKernelHotRestartTCMetadataMarksTCXLinks (kernel_tc_tcx_linux_test.go).
#[test]
fn kernel_hot_restart_tc_metadata_marks_tcx_links() {
    let key = crate::kernel_runtime_linux::KernelAttachmentKey {
        link_index: 7,
        parent: tcnl::HANDLE_MIN_EGRESS,
        priority: crate::kernel_runtime_linux::KERNEL_FORWARD_FILTER_PRIO,
        handle: tcnl::make_handle(0, crate::kernel_runtime_linux::KERNEL_FORWARD_FILTER_HANDLE),
        tcx: true,
    };
    let att = KernelAttachment {
        filter: None,
        tcx: Some(std::sync::Arc::new(crate::kernel_tc_tcx_linux::KernelTCXAttachment { key, ..Default::default() })),
    };
    let meta = kernel_hot_restart_tc_metadata(std::slice::from_ref(&att), "hash");
    assert_eq!(meta.tc_attachments.len(), 1);
    let got = &meta.tc_attachments.as_slice()[0];
    assert_eq!(
        (got.link_index, got.parent, got.priority, got.handle, got.tcx),
        (7, tcnl::HANDLE_MIN_EGRESS, crate::kernel_runtime_linux::KERNEL_FORWARD_FILTER_PRIO, key.handle, true)
    );
    assert_eq!(crate::kernel_runtime_view_linux::tc_attachment_api(&[att]), "tcx");
}

mod handoff;
