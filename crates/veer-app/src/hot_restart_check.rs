//! Port of internal/app/hot_restart_check_linux.go and
//! hot_restart_check_other.go: `veer hot-restart check` tells, before a
//! restart, whether the next hot restart adopts the maps the running daemon
//! preserves.
//!
//! A daemon pins its maps only when it stops for a hot restart, so before a
//! restart the check reads the maps the running daemon would pin. A handoff
//! that is already pinned (the daemon stopped and nothing took over yet) is
//! read from its pins. Either way the map set goes through the successor's
//! own adoption rules: veer-ebpf's `build_tc_state`/`build_xdp_state`, then
//! the map-by-map comparison.

use anyhow::{anyhow, Result};

use crate::model::HotRestartCheckReport;

/// Go `hotRestartCheckOptions`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HotRestartCheckOptions {
    /// Holds the daemon's runtime state unless the environment names
    /// another directory, as deploy.sh does.
    pub install_dir: String,
    pub config_path: String,
    pub skip_stats: bool,
}

/// Go `inspectHotRestart` (hot_restart_check_other.go).
#[cfg(not(target_os = "linux"))]
pub fn inspect_hot_restart(_opts: &HotRestartCheckOptions) -> Result<HotRestartCheckReport> {
    Err(anyhow!("hot restart is Linux-only"))
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::rc::Rc;

    use veer_ebpf::hotrestart::{self, LayoutRule, MapSource};
    use veer_ebpf::{CollectionSpec, Map, MapDescriptor, MapSpec, ProgramType};
    use veer_gocompat::fmt::quote;
    use veer_gocompat::json::GoSlice;

    use super::*;
    use crate::config::{go_trim_space, EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC};
    use crate::hot_restart_cli::{
        hot_restart_overall_verdict, HOT_RESTART_SOURCE_NONE, HOT_RESTART_SOURCE_PINNED, HOT_RESTART_SOURCE_RUNNING, HOT_RESTART_VERDICT_COLD,
        HOT_RESTART_VERDICT_HOT, HOT_RESTART_VERDICT_NONE, HOT_RESTART_VERDICT_UNKNOWN,
    };
    use crate::kernel_capacity::KernelMapCapacities;
    use crate::kernel_load_settings_linux::KernelLoadSettings;
    use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
    use crate::kernel_runtime_hotrestart_linux::{
        build_tc_kernel_hot_restart_map_state, build_xdp_kernel_hot_restart_map_state, compare_kernel_hot_restart_map_replacements,
        is_kernel_hot_restart_incompatible, kernel_hot_restart_engine_dir, kernel_hot_restart_incompatibility_reason,
        kernel_hot_restart_state_exists, kernel_metadata_not_exist, kernel_metadata_owner_alive, kernel_tc_hot_restart_object_hash,
        kernel_tc_hot_restart_validation_options, kernel_xdp_hot_restart_object_hash, kernel_xdp_hot_restart_validation_options,
        new_kernel_hot_restart_incompatible_error, pinned_kernel_hot_restart_map_source, read_kernel_hot_restart_metadata,
        read_kernel_runtime_metadata, validate_kernel_hot_restart_metadata_with_options, KernelHotRestartMapState,
        KernelHotRestartValidationOptions, TrackedKernelHotRestartMapSource, FORWARD_RUNTIME_STATE_DIR_ENV, KERNEL_NAT_MAP_NAMES,
        VEER_RUNTIME_STATE_DIR_ENV,
    };
    use crate::kernel_runtime_linux::{
        load_embedded_kernel_collection_spec_with_settings, KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_STATS_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, TC_FLOW_MIGRATION_FLAG_V4_OLD, TC_FLOW_MIGRATION_FLAG_V6_OLD,
    };
    use crate::kernel_dualstack_maps_linux::{
        KERNEL_FLOWS_MAP_NAME_V4, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V4,
        KERNEL_NAT_PORTS_MAP_NAME_V6,
    };
    use crate::kernel_runtime_map_layout_copy_linux::kernel_tc_map_layout_rule;
    use crate::kernel_runtime_xdp_linux::{load_embedded_xdp_collection_spec, XDP_FLOW_MIGRATION_FLAG_V4_OLD, XDP_FLOW_MIGRATION_FLAG_V6_OLD};
    use crate::model::{Config, HotRestartEngineReport, HotRestartMapLayout, HotRestartMapReport, KernelHotRestartMetadata};

    /// Go `bpfObjNameMaxLen`: how many bytes of a map name the kernel
    /// keeps.
    pub const BPF_OBJ_NAME_MAX_LEN: usize = 15;

    /// Go `hotRestartCheckMapNames`: the maps a TC or XDP runtime can
    /// preserve.
    pub const HOT_RESTART_CHECK_MAP_NAMES: &[&str] = &[
        KERNEL_FLOWS_MAP_NAME,
        KERNEL_FLOWS_MAP_NAME_V6,
        KERNEL_NAT_PORTS_MAP_NAME,
        KERNEL_NAT_PORTS_MAP_NAME_V6,
        KERNEL_NAT_PEERS_MAP_NAME_V4,
        KERNEL_NAT_PEERS_MAP_NAME_V6,
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
        KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
        KERNEL_STATS_MAP_NAME,
    ];

    /// Go `inspectHotRestart`.
    pub fn inspect_hot_restart(opts: &HotRestartCheckOptions) -> Result<HotRestartCheckReport> {
        if !rustix::process::geteuid().is_root() {
            return Err(anyhow!("run as root: the check reads the daemon's BPF maps"));
        }
        // deploy.sh gives the service its runtime state directory, by
        // default in the install directory.
        let unset = |name: &str| std::env::var_os(name).map(|v| v.is_empty()).unwrap_or(true);
        if !opts.install_dir.is_empty() && unset(VEER_RUNTIME_STATE_DIR_ENV) && unset(FORWARD_RUNTIME_STATE_DIR_ENV) {
            std::env::set_var(VEER_RUNTIME_STATE_DIR_ENV, Path::new(&opts.install_dir).join(".kernel-state"));
        }
        let mut report = HotRestartCheckReport::default();
        let (settings, found) = hot_restart_check_settings(&opts.config_path)?;
        let traffic_stats = settings.traffic_stats;
        if found {
            report.config = opts.config_path.clone();
        } else {
            report.notes.push(format!("no config at {}; checking with the default settings", opts.config_path));
        }
        report.traffic_stats = traffic_stats;
        let checks = new_hot_restart_engine_checks(settings, opts.skip_stats)?;
        let mut daemons = HotRestartLiveDaemons::default();
        let mut engines = Vec::with_capacity(checks.len());
        for check in &checks {
            engines.push(check.run(&mut |pid| daemons.discover(pid)));
        }
        report.verdict = hot_restart_overall_verdict(&engines);
        report.engines = GoSlice::from_vec(engines);
        Ok(report)
    }

    /// Go `hotRestartCheckTrafficStats`: the setting the next daemon loads
    /// its objects with, and whether the config exists. It parses the file
    /// itself because `loadConfig` also tightens the file's permissions,
    /// and the check changes nothing.
    pub fn hot_restart_check_traffic_stats(path: &str) -> Result<(bool, bool)> {
        hot_restart_check_settings(path).map(|(settings, found)| (settings.traffic_stats, found))
    }

    /// Every load-time setting the next daemon loads the TC object with
    /// (traffic statistics, the terminal table and its pacing, the handshake
    /// times, the bridge path kfunc), and whether the config exists.
    pub fn hot_restart_check_settings(path: &str) -> Result<(KernelLoadSettings, bool)> {
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((KernelLoadSettings::default(), false)),
            Err(err) => return Err(anyhow!("read config: {}", crate::goerr::path_error("open", path, &err))),
        };
        let mut cfg = Config::default();
        veer_gocompat::json::unmarshal(&data, &mut cfg).map_err(|err| anyhow!("parse config {path}: {err}"))?;
        let settings = KernelLoadSettings {
            traffic_stats: cfg.experimental_feature_enabled(EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC),
            terminals: cfg.device_table,
            terminal_pacing: cfg.device_table && crate::kernel_runtime_linux::kernel_terminal_pacing_available(),
            tcp_latency: cfg.tcp_latency,
            // The module the running daemon loaded stays for the next one.
            bridge_kfunc: crate::kernel_runtime_linux::kernel_bridge_kfunc_available(),
        };
        Ok((settings, true))
    }

    /// Go `hotRestartEngineCheck`: what the successor would start one engine
    /// with.
    #[derive(Debug, Clone, Default)]
    pub struct HotRestartEngineCheck {
        pub engine: String,
        pub spec: Option<CollectionSpec>,
        pub opts: KernelHotRestartValidationOptions,
        pub skip_stats: bool,
    }

    /// Go `newHotRestartEngineChecks`: the TC and XDP objects of this
    /// binary with the config's settings (TC alone in a build without the
    /// `xdp` feature, which takes no XDP state over). The terminal table
    /// only changes the TC programs (and the object hash), never the compat
    /// token, so switching it leaves the verdict as it is.
    pub fn new_hot_restart_engine_checks(settings: KernelLoadSettings, skip_stats: bool) -> Result<Vec<HotRestartEngineCheck>> {
        let traffic_stats = settings.traffic_stats;
        let tc_spec = load_embedded_kernel_collection_spec_with_settings(settings)?;
        let tc_hash = kernel_tc_hot_restart_object_hash(settings)?;
        let mut checks = vec![HotRestartEngineCheck {
            engine: KERNEL_ENGINE_TC.to_string(),
            spec: Some(tc_spec),
            opts: kernel_tc_hot_restart_validation_options(&tc_hash, traffic_stats),
            skip_stats,
        }];
        if crate::edition::XDP {
            let xdp_spec = load_embedded_xdp_collection_spec(traffic_stats)?;
            let xdp_hash = kernel_xdp_hot_restart_object_hash(traffic_stats)?;
            checks.push(HotRestartEngineCheck {
                engine: KERNEL_ENGINE_XDP.to_string(),
                spec: Some(xdp_spec),
                opts: kernel_xdp_hot_restart_validation_options(&xdp_hash, traffic_stats),
                skip_stats,
            });
        }
        Ok(checks)
    }

    /// Finds the maps of a running daemon by pid (Go's `discover`).
    pub type HotRestartDiscover<'a> = dyn FnMut(i64) -> Result<Rc<HotRestartLiveMaps>> + 'a;

    fn set_unknown(report: &mut HotRestartEngineReport, err: &anyhow::Error) {
        report.verdict = HOT_RESTART_VERDICT_UNKNOWN.to_string();
        report.reason = format!("{err:#}");
    }

    impl HotRestartEngineCheck {
        /// Go `run`: the running daemon's maps, a pinned handoff, or
        /// nothing.
        pub fn run(&self, discover: &mut HotRestartDiscover<'_>) -> HotRestartEngineReport {
            let mut report =
                HotRestartEngineReport { engine: self.engine.clone(), source: HOT_RESTART_SOURCE_NONE.to_string(), ..Default::default() };
            let meta = read_kernel_runtime_metadata(&self.engine);
            if let Ok(meta) = &meta {
                if kernel_metadata_owner_alive(meta) {
                    report.source = HOT_RESTART_SOURCE_RUNNING.to_string();
                    report.pid = meta.owner_pid;
                    self.run_live(&mut report, meta, discover);
                    return report;
                }
            }
            if kernel_hot_restart_state_exists(&self.engine) {
                report.source = HOT_RESTART_SOURCE_PINNED.to_string();
                report.path = kernel_hot_restart_engine_dir(&self.engine).to_string_lossy().into_owned();
                self.run_pinned(&mut report);
                return report;
            }
            if let Err(err) = &meta {
                if !kernel_metadata_not_exist(err) {
                    report.notes.push(format!("read runtime metadata: {err:#}"));
                }
            }
            report.verdict = HOT_RESTART_VERDICT_NONE.to_string();
            report.reason = format!("no running {} dataplane and no pinned handoff", self.engine);
            report
        }

        /// Go `runLive`.
        fn run_live(&self, report: &mut HotRestartEngineReport, meta: &KernelHotRestartMetadata, discover: &mut HotRestartDiscover<'_>) {
            let attached = if self.engine == KERNEL_ENGINE_XDP { meta.xdp_attachments.len() } else { meta.tc_attachments.len() };
            if attached == 0 {
                report.verdict = HOT_RESTART_VERDICT_NONE.to_string();
                report.reason = format!("the running daemon has no {} attachments, so it preserves nothing", self.engine);
                return;
            }
            if kernel_hot_restart_state_exists(&self.engine) {
                report.notes.push(format!("an earlier handoff is still pinned in {}", kernel_hot_restart_engine_dir(&self.engine).display()));
            }
            let live = match discover(meta.owner_pid) {
                Ok(live) => live,
                Err(err) => {
                    set_unknown(report, &err.context("find the daemon's maps"));
                    return;
                }
            };
            let candidates = live.by_engine.get(&self.engine).map(Vec::as_slice).unwrap_or_default();
            let resolved = match resolve_hot_restart_live_maps(candidates) {
                Ok(resolved) => resolved,
                Err(err) => {
                    set_unknown(report, &err);
                    return;
                }
            };
            let maps: BTreeMap<String, &Map> = resolved.iter().filter_map(|(name, item)| item.m.as_ref().map(|m| (name.clone(), m))).collect();
            if !maps.contains_key(KERNEL_FLOWS_MAP_NAME) {
                set_unknown(
                    report,
                    &anyhow!("found no {KERNEL_FLOWS_MAP_NAME} map among the {} programs pid {} holds", self.engine, meta.owner_pid),
                );
                return;
            }
            let preserved = match self.live_preserved_map_names(&maps) {
                Ok(preserved) => preserved,
                Err(err) => {
                    set_unknown(report, &err);
                    return;
                }
            };
            let mut meta_err = None;
            if go_trim_space(&meta.compat_token).is_empty() {
                report.notes.push(
                    "the running daemon does not record its compat token (it predates this check); assuming its kernel_traffic_stats setting matches the config"
                        .to_string(),
                );
            } else {
                meta_err = validate_kernel_hot_restart_metadata_with_options(meta, &self.opts).err();
            }
            self.evaluate(report, meta_err, &LiveKernelHotRestartMapSource::new(&maps, &preserved), false);
        }

        /// Go `livePreservedMapNames`: the maps the daemon's shutdown would
        /// pin, as `prepareHotRestartLocked` picks them: old banks only
        /// while they hold flows, and for XDP the NAT maps only while any
        /// holds an entry.
        pub fn live_preserved_map_names(&self, maps: &BTreeMap<String, &Map>) -> Result<Vec<String>> {
            let present = |name: &str| maps.contains_key(name);
            let (old_v4, old_v6) = if self.engine == KERNEL_ENGINE_XDP {
                (XDP_FLOW_MIGRATION_FLAG_V4_OLD, XDP_FLOW_MIGRATION_FLAG_V6_OLD)
            } else {
                (TC_FLOW_MIGRATION_FLAG_V4_OLD, TC_FLOW_MIGRATION_FLAG_V6_OLD)
            };
            let mut flags = 0;
            for (name, flag) in [(KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, old_v4), (KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, old_v6)] {
                if kernel_map_has_entries(maps.get(name).copied()).map_err(|err| anyhow::Error::from(err).context(format!("read {name}")))? {
                    flags |= flag;
                }
            }
            if self.engine == KERNEL_ENGINE_TC {
                return Ok(hotrestart::tc_preserved_map_names(present, flags, self.skip_stats).into_iter().map(String::from).collect());
            }
            let mut keep_nat = false;
            for name in KERNEL_NAT_MAP_NAMES {
                let used = kernel_map_has_entries(maps.get(*name).copied()).map_err(|err| anyhow::Error::from(err).context(format!("read {name}")))?;
                keep_nat = keep_nat || used;
            }
            Ok(hotrestart::xdp_preserved_map_names(present, flags, keep_nat, self.skip_stats).into_iter().map(String::from).collect())
        }

        /// Go `runPinned`.
        fn run_pinned(&self, report: &mut HotRestartEngineReport) {
            let meta_err = match read_kernel_hot_restart_metadata(&self.engine) {
                Err(err) => Some(err.context(format!("read {} hot restart metadata", self.engine))),
                Ok(meta) => validate_kernel_hot_restart_metadata_with_options(&meta, &self.opts).err(),
            };
            self.evaluate(report, meta_err, &pinned_kernel_hot_restart_map_source(&self.engine), true);
        }

        /// Go `evaluate`: applies the successor's adoption rules to a
        /// preserved map set. The successor gives up a pinned handoff on
        /// any failure, so for one every failure means cold; for a running
        /// daemon a failure that is not an incompatibility leaves the
        /// verdict unknown.
        pub fn evaluate(&self, report: &mut HotRestartEngineReport, meta_err: Option<anyhow::Error>, source: &dyn MapSource, pinned: bool) {
            let mut cold_reasons = Vec::new();
            if let Some(err) = &meta_err {
                cold_reasons.push(kernel_hot_restart_incompatibility_reason(err));
            }
            let tracked = TrackedKernelHotRestartMapSource::new(source);
            // Capacity never decides the verdict: flow and NAT banks are
            // adopted at their preserved size, and a stats map smaller than
            // the new rule capacity is copied rather than adopted. Without a
            // desired capacity the stats map counts as adopted, so its
            // layout is checked as well.
            let state = self.build_state(&tracked);
            let state = match state {
                Err(err) if pinned || is_kernel_hot_restart_incompatible(&err) => {
                    cold_reasons.push(kernel_hot_restart_incompatibility_reason(&err));
                    None
                }
                Err(err) => {
                    set_unknown(report, &err);
                    return;
                }
                Ok(state) => state,
            };
            if let Some(state) = &state {
                match self.compare_maps(report, state, &tracked) {
                    Err(err) => {
                        set_unknown(report, &err);
                        return;
                    }
                    Ok(incompatible) => {
                        if !incompatible.is_empty() {
                            cold_reasons.push(format!("{} cannot be adopted", incompatible.join(", ")));
                        }
                    }
                }
            }
            if !cold_reasons.is_empty() {
                report.verdict = HOT_RESTART_VERDICT_COLD.to_string();
                report.reason = cold_reasons.join("; ");
            } else if state.is_none() {
                report.verdict = HOT_RESTART_VERDICT_NONE.to_string();
                report.reason = "no flow, NAT or stats map is preserved".to_string();
            } else {
                report.verdict = HOT_RESTART_VERDICT_HOT.to_string();
            }
        }

        /// Go `buildState`. The check adopts like a successor that sizes
        /// its IPv6 maps, so every preserved IPv6 map is checked and
        /// reported (a successor without IPv6 rules may take its own
        /// placeholders instead of empty ones, which never makes it cold).
        /// The capacities it will want depend on its config, its rules and
        /// the host, so an active bank that differs in its capacities alone
        /// is reported as kept; it may become the old bank instead, which is
        /// no colder.
        fn build_state(&self, source: &dyn MapSource) -> Result<Option<KernelHotRestartMapState>> {
            let desired = KernelMapCapacities { ipv6: true, ..Default::default() };
            let spec = self.spec.as_ref().ok_or_else(|| anyhow!("collection spec is missing"))?;
            let fits = hotrestart::spec_layout_fits(spec);
            if self.engine == KERNEL_ENGINE_XDP {
                return build_xdp_kernel_hot_restart_map_state(&desired, source, self.skip_stats, &fits);
            }
            build_tc_kernel_hot_restart_map_state(&desired, source, self.skip_stats, &fits)
        }

        /// Go `layoutRules`: TC copies grown flow values, XDP none.
        fn layout_rule(&self, name: &str) -> Option<LayoutRule> {
            if self.engine == KERNEL_ENGINE_TC {
                return kernel_tc_map_layout_rule(name);
            }
            None
        }

        /// Go `compareMaps`: reports every adopted or copied map and returns
        /// the ones the successor can neither adopt nor copy.
        fn compare_maps(
            &self,
            report: &mut HotRestartEngineReport,
            state: &KernelHotRestartMapState,
            tracked: &TrackedKernelHotRestartMapSource<'_>,
        ) -> Result<Vec<String>> {
            // The flexible maps of both engines have the same names.
            let mut allow_smaller: Vec<&str> = hotrestart::FLEXIBLE_CAPACITY_MAPS.to_vec();
            allow_smaller.push(KERNEL_STATS_MAP_NAME);
            let spec = self.spec.as_ref().ok_or_else(|| anyhow!("collection spec is missing"))?;
            let comparisons = compare_kernel_hot_restart_map_replacements(spec, &state.replacements, &allow_smaller, &|name| self.layout_rule(name));
            let mut incompatible = Vec::new();
            for comparison in comparisons {
                let m = &state.replacements[&comparison.name];
                let mut item = HotRestartMapReport {
                    name: comparison.name.clone(),
                    preserved: hot_restart_map_layout_of(comparison.actual.as_ref()),
                    current: hot_restart_map_layout_of(comparison.desired.as_ref()),
                    copied: comparison.copied,
                    ..Default::default()
                };
                let from = tracked.origin(m);
                if from != comparison.name {
                    item.from = from;
                }
                let mut err = comparison.error.map(anyhow::Error::from);
                // The collection load never sees a copied map; the
                // successor creates its own and fills it.
                if err.is_none() && !comparison.copied {
                    err = hot_restart_collection_load_compatible(spec.maps.get(&comparison.name), m).err();
                }
                item.compatible = err.is_none();
                if let Some(err) = &err {
                    item.reason = kernel_hot_restart_incompatibility_reason(err);
                    incompatible.push(comparison.name.clone());
                }
                report.maps.push(item);
            }
            Ok(incompatible)
        }
    }

    /// Go `hotRestartCollectionLoadCompatible`: repeats the check the
    /// collection load makes on a replacement map, with the spec sized like
    /// the preserved map, as the successor does it.
    pub fn hot_restart_collection_load_compatible(spec: Option<&MapSpec>, m: &Map) -> Result<()> {
        let Some(spec) = spec else { return Ok(()) };
        let mut sized = spec.clone();
        hotrestart::size_like_preserved(&mut sized, &m.descriptor());
        sized.compatible(&m.descriptor()).map_err(|err| new_kernel_hot_restart_incompatible_error(format!("the collection load would reject it: {err}")))
    }

    /// Go `hotRestartMapLayoutOf`.
    pub fn hot_restart_map_layout_of(descriptor: Option<&MapDescriptor>) -> Option<Box<HotRestartMapLayout>> {
        descriptor.map(|d| {
            Box::new(HotRestartMapLayout {
                r#type: d.map_type.to_string(),
                key_size: d.key_size,
                value_size: d.value_size,
                max_entries: d.max_entries,
                flags: d.flags,
            })
        })
    }

    /// Go `liveKernelHotRestartMapSource`: the maps of a running daemon
    /// that its shutdown would pin. Each load returns a second handle for
    /// the state to close.
    pub struct LiveKernelHotRestartMapSource<'a> {
        maps: &'a BTreeMap<String, &'a Map>,
        keep: BTreeSet<String>,
    }

    impl<'a> LiveKernelHotRestartMapSource<'a> {
        pub fn new(maps: &'a BTreeMap<String, &'a Map>, preserved: &[String]) -> Self {
            let keep = preserved.iter().filter(|name| maps.contains_key(name.as_str())).cloned().collect();
            LiveKernelHotRestartMapSource { maps, keep }
        }
    }

    impl MapSource for LiveKernelHotRestartMapSource<'_> {
        fn load(&self, name: &str) -> veer_ebpf::Result<Option<Map>> {
            if !self.keep.contains(name) {
                return Ok(None);
            }
            self.maps[name].try_clone().map(Some).map_err(|err| err.context(format!("open the daemon's {name} map")))
        }

        fn exists(&self, name: &str) -> veer_ebpf::Result<bool> {
            Ok(self.keep.contains(name))
        }
    }

    /// Go `kernelMapHasEntries`: reads one key, so it works whatever the
    /// map's value layout is.
    pub fn kernel_map_has_entries(m: Option<&Map>) -> veer_ebpf::Result<bool> {
        match m {
            None => Ok(false),
            Some(m) => Ok(m.next_key_bytes(None)?.is_some()),
        }
    }

    /// Go `hotRestartLiveDaemons`: what the check found per daemon process;
    /// both engines normally run in the same one.
    #[derive(Default)]
    pub struct HotRestartLiveDaemons {
        maps: BTreeMap<i64, Rc<HotRestartLiveMaps>>,
        errs: BTreeMap<i64, String>,
    }

    impl HotRestartLiveDaemons {
        /// Go `discover`.
        pub fn discover(&mut self, pid: i64) -> Result<Rc<HotRestartLiveMaps>> {
            if let Some(live) = self.maps.get(&pid) {
                return Ok(live.clone());
            }
            if let Some(err) = self.errs.get(&pid) {
                return Err(anyhow!("{err}"));
            }
            match discover_hot_restart_live_maps(pid) {
                Ok(live) => {
                    let live = Rc::new(live);
                    self.maps.insert(pid, live.clone());
                    Ok(live)
                }
                Err(err) => {
                    self.errs.insert(pid, format!("{err:#}"));
                    Err(err)
                }
            }
        }
    }

    /// Go `hotRestartLiveMaps`: the maps a daemon's programs use, by engine
    /// (TC programs are sched_cls, XDP programs xdp). Dropping it closes
    /// them.
    #[derive(Debug, Default)]
    pub struct HotRestartLiveMaps {
        pub by_engine: BTreeMap<String, Vec<HotRestartLiveMap>>,
    }

    /// Go `hotRestartLiveMap`.
    #[derive(Debug, Default)]
    pub struct HotRestartLiveMap {
        pub id: u32,
        /// What the kernel keeps of the map's name.
        pub name: String,
        pub key_size: u32,
        pub m: Option<Map>,
    }

    /// Go `bpfObjName`: the first 15 bytes of a name.
    pub fn bpf_obj_name(name: &str) -> &str {
        if name.len() > BPF_OBJ_NAME_MAX_LEN {
            return &name[..BPF_OBJ_NAME_MAX_LEN];
        }
        name
    }

    /// Go `discoverHotRestartLiveMaps`: the maps of the programs a process
    /// holds. Veer keeps every program of a loaded collection open, and the
    /// programs list the maps they use. Only maps whose name a hot restart
    /// can preserve are opened.
    pub fn discover_hot_restart_live_maps(pid: i64) -> Result<HotRestartLiveMaps> {
        let prog_ids = process_bpf_program_ids(pid)?;
        let mut engine_map_ids: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        for id in prog_ids {
            let (engine, map_ids) = hot_restart_program_maps(id)?;
            if engine.is_empty() {
                continue;
            }
            engine_map_ids.entry(engine).or_default().extend(map_ids);
        }
        let wanted: BTreeSet<&str> = HOT_RESTART_CHECK_MAP_NAMES.iter().map(|name| bpf_obj_name(name)).collect();
        let mut live = HotRestartLiveMaps::default();
        for (engine, ids) in engine_map_ids {
            for id in ids {
                let m = match Map::from_id(id) {
                    Ok(m) => m,
                    Err(err) if err.is_not_exist() => continue,
                    Err(err) => return Err(anyhow::Error::from(err).context(format!("open map {id}"))),
                };
                let info = m.info().map_err(|err| anyhow::Error::from(err).context(format!("read map {id} info")))?;
                if !wanted.contains(info.name.as_str()) {
                    continue;
                }
                live.by_engine.entry(engine.clone()).or_default().push(HotRestartLiveMap { id, name: info.name.clone(), key_size: info.key_size, m: Some(m) });
            }
        }
        Ok(live)
    }

    /// Go `hotRestartProgramMaps`: the engine of a program by type and the
    /// maps it uses ("" for other programs and programs gone meanwhile).
    pub fn hot_restart_program_maps(id: u32) -> Result<(String, Vec<u32>)> {
        let prog = match veer_ebpf::Program::from_id(id) {
            Ok(prog) => prog,
            Err(err) if err.is_not_exist() => return Ok((String::new(), Vec::new())),
            Err(err) => return Err(anyhow::Error::from(err).context(format!("open program {id}"))),
        };
        let info = prog.info().map_err(|err| anyhow::Error::from(err).context(format!("read program {id} info")))?;
        let engine = match info.program_type {
            ProgramType::SCHED_CLS => KERNEL_ENGINE_TC,
            ProgramType::XDP => KERNEL_ENGINE_XDP,
            _ => return Ok((String::new(), Vec::new())),
        };
        let Some(map_ids) = info.map_ids() else {
            return Err(anyhow!("the kernel does not list the maps of program {id}"));
        };
        Ok((engine.to_string(), map_ids.to_vec()))
    }

    /// Go `processBPFProgramIDs`: the programs a process holds, through
    /// program and link fds alike: both name their program in fdinfo.
    pub fn process_bpf_program_ids(pid: i64) -> Result<Vec<u32>> {
        let fd_dir = format!("/proc/{pid}/fd");
        let entries = std::fs::read_dir(&fd_dir).map_err(|err| anyhow!("{}", crate::goerr::path_error("open", &fd_dir, &err)))?;
        let mut ids = BTreeSet::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(target) = std::fs::read_link(entry.path()) else { continue };
            if !target.to_string_lossy().starts_with("anon_inode:bpf") {
                continue;
            }
            // The fd may close between the two reads.
            let Ok(data) = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{name}")) else { continue };
            if let Some(id) = parse_fd_info_program_id(&data) {
                ids.insert(id);
            }
        }
        Ok(ids.into_iter().collect())
    }

    /// Go `parseFDInfoProgramID`: the `prog_id` line of an fdinfo.
    pub fn parse_fd_info_program_id(text: &str) -> Option<u32> {
        for line in text.split('\n') {
            let Some((key, value)) = line.split_once(':') else { continue };
            if go_trim_space(key) != "prog_id" {
                continue;
            }
            return match veer_gocompat::strconv::parse_uint(go_trim_space(value), 10, 32) {
                Ok(id) if id != 0 => Some(id as u32),
                _ => None,
            };
        }
        None
    }

    /// Go `hotRestartLiveMapBanks`: each flow and NAT map with the old bank
    /// a migration drains.
    pub const HOT_RESTART_LIVE_MAP_BANKS: &[(&str, &str)] = &[
        (KERNEL_FLOWS_MAP_NAME_V4, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4),
        (KERNEL_FLOWS_MAP_NAME_V6, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6),
        (KERNEL_NAT_PORTS_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4),
        (KERNEL_NAT_PORTS_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6),
        (KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4),
        (KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6),
    ];

    /// Go `resolveHotRestartLiveMaps`: which of an engine's live maps plays
    /// which role. A map keeps the name it was created with, and a
    /// successor may adopt an active bank it inherits as its old bank, so
    /// after a hot restart both maps of a bank pair can carry the active
    /// name. The newer map, with the higher id, is then the active bank: an
    /// old bank is always a former active bank or a placeholder named as an
    /// old bank. Both old NAT port banks reach the kernel as
    /// "nat_ports_old_v", and both old NAT peer banks as "nat_peers_old_v";
    /// each belongs to the pair whose active map has its key size, since
    /// IPv4 and IPv6 keys differ in size.
    pub fn resolve_hot_restart_live_maps(candidates: &[HotRestartLiveMap]) -> Result<BTreeMap<String, &HotRestartLiveMap>> {
        let mut by_name: BTreeMap<&str, Vec<&HotRestartLiveMap>> = BTreeMap::new();
        for item in candidates {
            by_name.entry(item.name.as_str()).or_default().push(item);
        }
        let named = |name: &str| by_name.get(bpf_obj_name(name)).cloned().unwrap_or_default();
        let mut resolved: BTreeMap<String, &HotRestartLiveMap> = BTreeMap::new();
        let stats = named(KERNEL_STATS_MAP_NAME);
        match stats.len() {
            0 => {}
            1 => {
                resolved.insert(KERNEL_STATS_MAP_NAME.to_string(), stats[0]);
            }
            n => return Err(anyhow!("the daemon's programs use {n} maps named {}", quote(KERNEL_STATS_MAP_NAME))),
        }

        // Assign the maps named as old banks to their pairs.
        let mut old_named: Vec<Vec<&HotRestartLiveMap>> = vec![Vec::new(); HOT_RESTART_LIVE_MAP_BANKS.len()];
        let mut pairs_by_old_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, (_, old)) in HOT_RESTART_LIVE_MAP_BANKS.iter().enumerate() {
            pairs_by_old_name.entry(bpf_obj_name(old)).or_default().push(i);
        }
        for (name, pairs) in &pairs_by_old_name {
            for item in by_name.get(name).cloned().unwrap_or_default() {
                let mut owners = pairs.clone();
                if pairs.len() > 1 {
                    owners = pairs
                        .iter()
                        .copied()
                        .filter(|&i| named(HOT_RESTART_LIVE_MAP_BANKS[i].0).iter().any(|active| active.key_size == item.key_size))
                        .collect();
                }
                if owners.len() != 1 {
                    return Err(anyhow!(
                        "cannot tell which bank the {} map with {}-byte keys is: it matches {} active banks",
                        quote(name),
                        item.key_size,
                        owners.len()
                    ));
                }
                old_named[owners[0]].push(item);
            }
        }

        for (i, (active, old)) in HOT_RESTART_LIVE_MAP_BANKS.iter().enumerate() {
            let mut active_named = named(active);
            active_named.sort_by(|a, b| b.id.cmp(&a.id));
            let members = active_named.len() + old_named[i].len();
            if members > 2 || old_named[i].len() > 1 {
                return Err(anyhow!("the daemon's programs use {members} maps for the {active} bank pair"));
            }
            if let Some(newest) = active_named.first() {
                resolved.insert(active.to_string(), newest);
            }
            if old_named[i].len() == 1 {
                if active_named.len() > 1 {
                    return Err(anyhow!("the daemon's programs use {} active {active} maps", active_named.len()));
                }
                resolved.insert(old.to_string(), old_named[i][0]);
            } else if active_named.len() == 2 {
                resolved.insert(old.to_string(), active_named[1]);
            }
        }
        Ok(resolved)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
