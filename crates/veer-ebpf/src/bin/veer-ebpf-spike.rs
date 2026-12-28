//! Test and parity driver for crates/veer-ebpf (docs/riir/spike-ebpf.md).
//!
//!   veer-ebpf-spike inspect OBJ...
//!   veer-ebpf-spike load [--tc OBJ] [--xdp OBJ] [--dispatcher OBJ] [--probe OBJ]... [--object OBJ]...
//!                        [--drop-watch OBJ] [--stats 0|1|both] [--profile smoke|small|default]
//!   veer-ebpf-spike attach --tc OBJ --xdp OBJ --ifname DEV --mode clsbpf|tcx|xdp
//!                        [--set legacy|pipeline] [--exec CMD]
//!   veer-ebpf-spike takeover --tc OBJ [--stats 0|1] [--profile small] [--hold SECONDS] [--no-attach]
//!
//! `load` prints one PROG line per program for spike/cmp.sh. `takeover`
//! runs as the hot-restart successor of the daemon whose state is pinned
//! (adopting its maps under the successor names), swaps its own programs in
//! at the predecessor's tc positions, keeps traffic flowing for `--hold`
//! seconds, then pins its own state and metadata as a predecessor for the
//! next daemon. Lines start with a tag (CASE, PROG, ATTACH, ADOPT, ...).

use std::collections::BTreeMap;
use std::process::ExitCode;

use veer_ebpf::error::Result;
use veer_ebpf::spec::CollectionSpec;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Args {
    command: String,
    values: BTreeMap<String, Vec<String>>,
    positional: Vec<String>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Args {
    fn parse() -> Args {
        let mut iter = std::env::args().skip(1);
        let command = iter.next().unwrap_or_default();
        let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut positional = Vec::new();
        while let Some(arg) = iter.next() {
            if let Some(key) = arg.strip_prefix("--") {
                if key.starts_with("no-") {
                    values.entry(key.to_string()).or_default().push("1".into());
                    continue;
                }
                let value = iter.next().unwrap_or_default();
                values.entry(key.to_string()).or_default().push(value);
            } else {
                positional.push(arg);
            }
        }
        Args { command, values, positional }
    }

    fn one(&self, key: &str) -> Option<&str> {
        self.values.get(key).and_then(|v| v.last()).map(String::as_str)
    }

    fn all(&self, key: &str) -> Vec<String> {
        self.values.get(key).cloned().unwrap_or_default()
    }
}

/// Sections, maps, programs and kfunc calls of an object (any host).
fn inspect(path: &str) -> Result<()> {
    let data = std::fs::read(path).map_err(|e| veer_ebpf::err!("read {path}: {e}"))?;
    let spec = CollectionSpec::from_bytes(&data)?;
    println!("OBJECT {path} bytes={} programs={} maps={}", data.len(), spec.programs.len(), spec.maps.len());
    for (name, map) in &spec.maps {
        println!(
            "MAP {name} type={} key={} value={} max_entries={} flags={:#x} section={:?}",
            map.map_type, map.key_size, map.value_size, map.max_entries, map.flags, map.section
        );
    }
    for (name, prog) in &spec.programs {
        println!(
            "PROGRAM {name} section={} type={} attach={} insns={} count={} func_info={} line_info={} maps={}",
            prog.section_name,
            prog.program_type,
            prog.attach_type,
            prog.instructions.len(),
            prog.instruction_count(),
            prog.func_info.len(),
            prog.line_info.len(),
            prog.map_references().len()
        );
        for i in 0..prog.instructions.len() {
            if let Some(ext) = prog.kfunc(i) {
                println!("KFUNC {name} insn={i} {} weak={}", ext.name, ext.weak);
            }
        }
    }
    for (name, var) in &spec.variables {
        println!("VARIABLE {name} section={} offset={} size={}", var.section_name, var.offset, var.size);
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    let result = match args.command.as_str() {
        "inspect" => args.positional.iter().try_for_each(|p| inspect(p)),
        #[cfg(target_os = "linux")]
        "load" => linux::load(&args),
        #[cfg(target_os = "linux")]
        "attach" => linux::attach(&args),
        #[cfg(target_os = "linux")]
        "takeover" => linux::takeover(&args, true),
        #[cfg(target_os = "linux")]
        "adopt" => linux::takeover(&args, false),
        other => Err(veer_ebpf::err!("unknown command {other:?}; see the header of src/bin/veer-ebpf-spike.rs")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR {err}");
            if let Some(v) = err.verifier() {
                let tail: Vec<&String> = v.log.iter().rev().take(40).collect();
                for line in tail.into_iter().rev() {
                    eprintln!("VERIFIER {line}");
                }
            }
            println!("ERROR {}", err.to_string().lines().next().unwrap_or(""));
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::time::{Duration, Instant};

    use veer_ebpf::capacity::{self, MapCapacities};
    use veer_ebpf::collection::{Collection, CollectionOptions};
    use veer_ebpf::error::{Error, Result};
    use veer_ebpf::fold::{self, LoadSettings};
    use veer_ebpf::hotrestart::{self, names, LayoutRule, PinnedSource, TcPosition};
    use veer_ebpf::layout_copy::LayoutCopy;
    use veer_ebpf::link::{self, Anchor, Link, TcxOptions};
    use veer_ebpf::map::Map;
    use veer_ebpf::netlink::{self, BpfFilter};
    use veer_ebpf::program::{Program, ProgramInfo};
    use veer_ebpf::spec::CollectionSpec;
    use veer_ebpf::types::{log_level, AttachType};
    use veer_ebpf::{chains, err, features, sys};

    use super::Args;

    fn read(path: &str) -> Result<Vec<u8>> {
        std::fs::read(path).map_err(|e| Error::from(e).context(format!("read {path}")))
    }

    fn profile(args: &Args, default: &str) -> Result<MapCapacities> {
        let name = args.one("profile").unwrap_or(default);
        MapCapacities::named(name).ok_or_else(|| err!("unknown profile {name}"))
    }

    fn stats_values(args: &Args) -> Vec<bool> {
        match args.one("stats").unwrap_or("both") {
            "0" => vec![false],
            "1" => vec![true],
            _ => vec![false, true],
        }
    }

    /// `--set name=value` (repeatable): further load-time settings to set
    /// and fold in the TC object, after the traffic statistics one
    /// (forward_load_terminals goes through the loader's LoadSettings).
    fn extra_settings(args: &Args) -> Result<Vec<(String, u32)>> {
        args.all("set")
            .iter()
            .map(|pair| {
                let (name, value) = pair.split_once('=').ok_or_else(|| err!("--set wants name=value, got {pair}"))?;
                let value: u32 = value.parse().map_err(|_| err!("--set {name}: {value} is not a number"))?;
                Ok((name.to_string(), value))
            })
            .collect()
    }

    fn apply_settings(spec: &mut CollectionSpec, settings: &[(String, u32)]) -> Result<usize> {
        let mut folded = 0;
        for (name, value) in settings {
            spec.set_variable(name, &value.to_ne_bytes()).map_err(|e| e.context(format!("set eBPF setting {name}")))?;
            folded += spec.fold_variable(name, *value as i64)?;
        }
        Ok(folded)
    }

    fn kernel_release() -> String {
        std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string()
    }

    fn print_features() {
        let f = features::features();
        println!(
            "FEATURES kernel={} btf_func={} func_global={} datasec={} float={} decl_tag={} type_tag={} enum64={} mmapable={} ktime_coarse={} skb_set_tstamp={}",
            kernel_release(),
            f.btf_func,
            f.btf_func_global,
            f.btf_datasec,
            f.btf_float,
            f.btf_decl_tag,
            f.btf_type_tag,
            f.btf_enum64,
            f.mmapable_maps,
            f.ktime_get_coarse_ns,
            features::have_skb_set_tstamp().is_ok()
        );
    }

    /// loadEmbeddedKernelCollectionSpec / loadEmbeddedXDPCollectionSpec,
    /// sized like the smoke test or the daemon's profile.
    fn prepare(bytes: &[u8], settings: Option<LoadSettings>, coarse: bool, capacities: Option<MapCapacities>) -> Result<(CollectionSpec, usize, usize)> {
        let mut spec = CollectionSpec::from_bytes(bytes)?;
        let mut folded = 0;
        if let Some(settings) = settings {
            folded = spec.set_kernel_load_settings(settings)?;
            if capacities.is_some() {
                capacity::apply_terminal_capacities(&mut spec, settings.terminals)?;
                capacity::apply_tcp_latency_capacity(&mut spec, settings.tcp_latency)?;
                capacity::apply_reply_l2_cache_capacity(&mut spec, false)?;
            }
        }
        let mut switched = 0;
        if coarse && features::features().ktime_get_coarse_ns {
            switched = spec.use_coarse_clock();
        }
        if let Some(capacities) = capacities {
            capacity::apply_map_capacities(&mut spec, capacities, true, &capacity::MapNames::kernel())?;
        }
        Ok((spec, folded, switched))
    }

    fn stats_opts() -> CollectionOptions<'static> {
        let mut opts = CollectionOptions::kernel(HashMap::new());
        opts.programs.log_level = log_level::STATS;
        opts
    }

    fn report(case: &str, spec: &CollectionSpec, coll: &Collection, folded: usize, switched: usize, started: Instant) -> Result<()> {
        println!(
            "CASE {case} ok maps={} programs={} folded={folded} coarse_calls={switched} ms={}",
            coll.maps.len(),
            coll.programs.len(),
            started.elapsed().as_millis()
        );
        for (name, prog) in &coll.programs {
            let info = prog.info()?;
            println!(
                "PROG {case} {name} insns={} processed={} verified={} xlated={} maps={} tag={}",
                spec.programs[name].instructions.len(),
                sys::verifier_processed(&prog.verifier_log).map(|n| n.to_string()).unwrap_or_else(|| "?".into()),
                info.verified_instructions().unwrap_or(0),
                info.xlated_instructions(),
                info.map_ids().map(|m| m.len()).unwrap_or(0),
                info.tag
            );
        }
        Ok(())
    }

    fn run_case(case: &str, f: impl FnOnce() -> Result<()>) -> bool {
        match f() {
            Ok(()) => true,
            Err(e) => {
                println!("CASE {case} FAILED {}", e.to_string().lines().next().unwrap_or(""));
                eprintln!("{case}: {e}");
                if let Some(v) = e.verifier() {
                    for line in v.log.iter().rev().take(30).collect::<Vec<_>>().into_iter().rev() {
                        eprintln!("  {line}");
                    }
                }
                false
            }
        }
    }

    pub fn load(args: &Args) -> Result<()> {
        if let Err(e) = features::remove_memlock() {
            println!("NOTE memlock auto-raise unavailable: {e}");
        }
        print_features();
        let capacities = profile(args, "smoke")?;
        let mut settings = extra_settings(args)?;
        let suffix: String = settings.iter().map(|(name, value)| format!("-{}{value}", name.rsplit('_').next().unwrap_or(name))).collect();
        // The terminal table is one of the loader's own settings, which
        // also sizes its maps.
        let terminals = settings.iter().any(|(name, value)| name == fold::TERMINALS_VARIABLE && *value != 0);
        let terminal_pacing = settings.iter().any(|(name, value)| name == fold::TERMINAL_PACING_VARIABLE && *value != 0);
        let tcp_latency = settings.iter().any(|(name, value)| name == fold::TCP_LATENCY_VARIABLE && *value != 0);
        // So is the bridge path kfunc, whose call the loader poisons while
        // it is off.
        let bridge_kfunc = settings.iter().any(|(name, value)| name == fold::BRIDGE_KFUNC_VARIABLE && *value != 0);
        let own = [fold::TERMINALS_VARIABLE, fold::TERMINAL_PACING_VARIABLE, fold::TCP_LATENCY_VARIABLE, fold::BRIDGE_KFUNC_VARIABLE];
        settings.retain(|(name, _)| !own.contains(&name.as_str()));
        let mut ok = true;
        if let Some(path) = args.one("tc") {
            let bytes = read(path)?;
            for stats in stats_values(args) {
                let case = format!("tc-s{}{suffix}", stats as u8);
                ok &= run_case(&case, || {
                    let started = Instant::now();
                    let load_settings = LoadSettings { traffic_stats: stats, terminals, terminal_pacing, tcp_latency, bridge_kfunc };
                    let (mut spec, folded, switched) = prepare(&bytes, Some(load_settings), true, Some(capacities))?;
                    let folded = folded + apply_settings(&mut spec, &settings)?;
                    let coll = Collection::new_with_options(&spec, &stats_opts())?;
                    let installed = chains::configure_tc(&coll, true)?;
                    chains::set_flow_migration_state(&coll, names::TC_FLOW_MIGRATION_STATE, 0)?;
                    report(&case, &spec, &coll, folded, switched, started)?;
                    println!("CHAIN {case} tail_call_targets={installed}");
                    Ok(())
                });
            }
        }
        if let Some(path) = args.one("xdp") {
            let bytes = read(path)?;
            for stats in stats_values(args) {
                let case = format!("xdp-s{}", stats as u8);
                ok &= run_case(&case, || {
                    let started = Instant::now();
                    let (spec, folded, switched) = prepare(&bytes, Some(LoadSettings::traffic_stats(stats)), false, Some(capacities))?;
                    let coll = Collection::new_with_options(&spec, &stats_opts())?;
                    let installed = chains::configure_xdp(&coll)?;
                    report(&case, &spec, &coll, folded, switched, started)?;
                    println!("CHAIN {case} tail_call_targets={installed}");
                    Ok(())
                });
            }
        }
        if let Some(path) = args.one("dispatcher") {
            let bytes = read(path)?;
            ok &= run_case("xdp-plugin-dispatcher", || {
                let started = Instant::now();
                let (spec, _, _) = prepare(&bytes, None, false, None)?;
                let coll = Collection::new_with_options(&spec, &stats_opts())?;
                report("xdp-plugin-dispatcher", &spec, &coll, 0, 0, started)
            });
        }
        for path in args.all("probe") {
            let bytes = read(&path)?;
            let case = format!("kfunc-probe:{}", path.rsplit('/').next().unwrap_or(&path));
            ok &= run_case(&case, || {
                let started = Instant::now();
                let (spec, _, _) = prepare(&bytes, None, false, None)?;
                // probeKernelModuleHandoff: NewCollection, then Test on 64 bytes.
                let coll = Collection::new_with_options(&spec, &stats_opts())?;
                report(&case, &spec, &coll, 0, 0, started)?;
                let (result, _) = coll.require_program("veer_kfuncs_probe")?.test(&[0u8; 64])?;
                println!("KFUNC_PROBE {case} result={result}");
                Ok(())
            });
        }
        // drop-watch-bpf.c, as crate veer-app's drop_watch_linux loads it: a
        // kernel whose kfree_skb has no reason refuses to attach the first.
        if let Some(path) = args.one("drop-watch") {
            let bytes = read(path)?;
            for with_reason in [1u32, 0] {
                let case = format!("drop-watch/reason={with_reason}");
                ok &= run_case(&case, || {
                    let started = Instant::now();
                    let (mut spec, _, _) = prepare(&bytes, None, false, None)?;
                    spec.set_variable("drop_watch_reason", &with_reason.to_ne_bytes())?;
                    spec.set_variable("drop_watch_fields", &1u32.to_ne_bytes())?;
                    spec.fold_variable("drop_watch_reason", with_reason.into())?;
                    let coll = Collection::new_with_options(&spec, &stats_opts())?;
                    report(&case, &spec, &coll, 0, 0, started)?;
                    let attached = veer_ebpf::link::attach_raw_tracepoint("kfree_skb", coll.require_program("veer_drop_watch")?);
                    println!("ATTACH {case} {}", attached.as_ref().map_or_else(|err| err.to_string(), |_| "ok".into()));
                    match attached {
                        Err(err) if with_reason == 0 || err.raw_os_error() != Some(libc::EINVAL) => Err(err),
                        _ => Ok(()),
                    }
                });
            }
        }
        for path in args.all("object") {
            let bytes = read(&path)?;
            let case = format!("object:{}", path.rsplit('/').next().unwrap_or(&path));
            ok &= run_case(&case, || {
                let started = Instant::now();
                let (spec, _, _) = prepare(&bytes, None, false, None)?;
                let coll = Collection::new_with_options(&spec, &stats_opts())?;
                report(&case, &spec, &coll, 0, 0, started)?;
                for (name, prog) in &coll.programs {
                    if name.ends_with("_probe") {
                        let (result, _) = prog.test(&[0u8; 64])?;
                        println!("PROBE_RUN {case} {name} result={}", result as i32);
                    }
                }
                Ok(())
            });
        }
        if ok {
            Ok(())
        } else {
            Err(err!("at least one case failed"))
        }
    }

    /// A position the Go daemon attaches a TC program at.
    struct Position {
        program: &'static str,
        parent: u32,
        priority: u16,
        handle: u16,
    }

    fn positions(set: &str) -> Vec<Position> {
        let ingress = netlink::HANDLE_MIN_INGRESS;
        let egress = netlink::HANDLE_MIN_EGRESS;
        let p = |program, parent, priority, handle| Position { program, parent, priority, handle };
        match set {
            "pipeline" => vec![
                p("reply_ingress_pipeline", ingress, 10, 20),
                p("reply_ingress_v6_pipeline", ingress, 11, 21),
                p("forward_ingress_pipeline", ingress, 20, 10),
                p("forward_ingress_v6_pipeline", ingress, 21, 11),
                p("reply_egress_pipeline", egress, 10, 20),
                p("reply_egress_v6_pipeline", egress, 11, 21),
                p("forward_egress_pipeline", egress, 20, 10),
                p("forward_egress_v6_pipeline", egress, 21, 11),
            ],
            _ => vec![
                p("reply_ingress", ingress, 10, 20),
                p("reply_ingress_v6", ingress, 11, 21),
                p("forward_ingress", ingress, 20, 10),
                p("forward_ingress_v6", ingress, 21, 11),
            ],
        }
    }

    fn exec(command: Option<&str>) -> Result<bool> {
        let Some(command) = command else { return Ok(true) };
        let status = std::process::Command::new("sh").arg("-c").arg(command).status().map_err(|e| Error::from(e).context("run --exec"))?;
        println!("EXEC status={status}");
        Ok(status.success())
    }

    fn tcx_attach_type(parent: u32) -> AttachType {
        if parent == netlink::HANDLE_MIN_EGRESS {
            AttachType::TCX_EGRESS
        } else {
            AttachType::TCX_INGRESS
        }
    }

    fn run_cnt(coll: &Collection, name: &str) -> u64 {
        coll.program(name).and_then(|p| p.stats().ok()).map(|s| s.run_count).unwrap_or(0)
    }

    fn check(ok: bool, what: &str) -> Result<()> {
        println!("CHECK {what} {}", if ok { "ok" } else { "FAILED" });
        if ok {
            Ok(())
        } else {
            Err(err!("check failed: {what}"))
        }
    }

    pub fn attach(args: &Args) -> Result<()> {
        let _ = features::remove_memlock();
        print_features();
        let ifname = args.one("ifname").ok_or_else(|| err!("--ifname is required"))?;
        let ifindex = netlink::ifindex(ifname).map_err(|e| e.context(format!("resolve {ifname}")))?;
        let mode = args.one("mode").unwrap_or("clsbpf");
        let set = args.one("set").unwrap_or("legacy");
        let _stats = sys::enable_run_stats().map_err(|e| e.context("BPF_ENABLE_STATS"))?;
        if mode == "xdp" {
            let bytes = read(args.one("xdp").ok_or_else(|| err!("--xdp is required"))?)?;
            let (spec, _, _) = prepare(&bytes, Some(LoadSettings::default()), false, Some(MapCapacities::SMOKE))?;
            let coll = Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new()))?;
            chains::configure_xdp(&coll)?;
            let prog = coll.require_program("forward_xdp")?;
            // xdpAttachOrder: driver mode first, then generic.
            let mut flags = netlink::XDP_FLAGS_DRV_MODE;
            if let Err(e) = netlink::link_set_xdp_fd_with_flags(ifindex, prog.fd(), flags) {
                println!("ATTACH xdp drv failed: {e}; trying generic");
                flags = netlink::XDP_FLAGS_SKB_MODE;
                netlink::link_set_xdp_fd_with_flags(ifindex, prog.fd(), flags).map_err(|e| e.context("attach xdp generic"))?;
            }
            let prog_id = prog.id()?;
            let state = netlink::link_xdp(ifindex)?;
            println!("ATTACH xdp forward_xdp ifindex={ifindex} flags={flags} prog_id={prog_id} link_xdp={state:?}");
            check(state.attached && state.prog_id == prog_id, "link_xdp reports the program")?;
            let passed = exec(args.one("exec"))?;
            println!("RUNS forward_xdp run_cnt={}", run_cnt(&coll, "forward_xdp"));
            // replaceXDPProgram: a wrong expected program is refused, the
            // right one swaps; then a detach with the expected fd.
            let other = coll.require_program("forward_xdp_v4")?;
            let refused = netlink::xdp_replace(ifindex, prog.fd(), other.fd(), flags);
            check(refused.as_ref().err().and_then(|e| e.raw_os_error()) == Some(libc::EEXIST), "xdp replace with a wrong expected program is EEXIST")?;
            netlink::xdp_replace(ifindex, prog.fd(), prog.fd(), flags).map_err(|e| e.context("xdp replace in place"))?;
            netlink::xdp_replace(ifindex, -1, prog.fd(), flags).map_err(|e| e.context("xdp detach with expected fd"))?;
            check(!netlink::link_xdp(ifindex)?.attached, "xdp detached")?;
            println!("DETACH xdp ok");
            return if passed { Ok(()) } else { Err(err!("traffic check failed")) };
        }

        let bytes = read(args.one("tc").ok_or_else(|| err!("--tc is required"))?)?;
        let (spec, _, _) = prepare(&bytes, Some(LoadSettings::default()), true, Some(MapCapacities::SMOKE))?;
        let coll = Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new()))?;
        let pipeline = set == "pipeline";
        chains::configure_tc(&coll, pipeline)?;
        chains::set_flow_migration_state(&coll, names::TC_FLOW_MIGRATION_STATE, 0)?;
        let positions = positions(set);
        let mut links: Vec<(&'static str, Link, u32, AttachType)> = Vec::new();
        if mode == "tcx" {
            for pos in &positions {
                let prog = coll.require_program(pos.program)?;
                let attach = tcx_attach_type(pos.parent);
                // kernelTCXAnchor: after the attached link of the next lower
                // priority on the same hook (ours attach in rising order).
                let anchor = links.iter().filter(|(_, _, _, t)| *t == attach).last().map(|(_, _, id, _)| Anchor::AfterLinkById(*id));
                let link = link::attach_tcx(&TcxOptions { interface: ifindex, program: prog, attach, anchor, expected_revision: 0 })
                    .map_err(|e| e.context(format!("tcx attach {}", pos.program)))?;
                let id = link.id()?;
                println!("ATTACH tcx {} type={} link_id={id} prog_id={} anchor={anchor:?}", pos.program, attach, prog.id()?);
                links.push((pos.program, link, id, attach));
            }
            for attach in [AttachType::TCX_INGRESS, AttachType::TCX_EGRESS] {
                let result = link::query_programs(ifindex, attach)?;
                println!("QUERY tcx type={attach} revision={} programs={:?}", result.revision, result.programs);
                let ours: Vec<u32> = links.iter().filter(|(_, _, _, t)| *t == attach).map(|(_, _, id, _)| *id).collect();
                let listed: Vec<u32> = result.programs.iter().filter_map(|p| p.link_id()).collect();
                check(listed == ours, &format!("tcx {attach} order follows the anchors"))?;
            }
            // link.Update in place, pin, LoadPinnedLink and Update back.
            if let Some((name, link, id, _)) = links.first_mut() {
                // A program can be on a hook once: swap in one not attached.
                let other = coll.require_program("forward_ingress_dispatch")?;
                link.update(other)?;
                check(link.info()?.program == other.id()?, "tcx link update swaps the program")?;
                let dir = std::env::var("VEER_SPIKE_PIN_DIR").unwrap_or_else(|_| "/sys/fs/bpf".into());
                let path = format!("{dir}/riir-tcx-{}", std::process::id());
                link.pin(&path)?;
                let reloaded = Link::load_pinned(&path)?;
                check(reloaded.id()? == *id && reloaded.is_pinned(), "pinned tcx link reloads")?;
                reloaded.update(coll.require_program(name)?)?;
                check(link.info()?.program == coll.require_program(name)?.id()?, "update through the reloaded link")?;
                link.unpin()?;
                check(!std::path::Path::new(&path).exists(), "tcx link unpinned")?;
            }
        } else {
            netlink::qdisc_replace(&netlink::Qdisc::clsact(ifindex)).map_err(|e| e.context("clsact qdisc"))?;
            check(netlink::qdisc_list(ifindex)?.iter().any(|q| q.kind == "clsact"), "qdisc list shows clsact")?;
            for pos in &positions {
                let prog = coll.require_program(pos.program)?;
                netlink::filter_replace(&filter(ifindex, pos, prog.fd()))
                    .map_err(|e| e.context(format!("filter replace {}", pos.program)))?;
                println!("ATTACH clsbpf {} parent={:#x} prio={} handle={} prog_id={}", pos.program, pos.parent, pos.priority, pos.handle, prog.id()?);
            }
            for parent in [netlink::HANDLE_MIN_INGRESS, netlink::HANDLE_MIN_EGRESS] {
                for f in netlink::filter_list(ifindex, parent)? {
                    let bpf = f.bpf.as_ref();
                    println!(
                        "FILTER parent={parent:#x} prio={} handle={:#x} protocol={:#x} kind={} name={} id={} da={}",
                        f.priority,
                        f.handle,
                        f.protocol,
                        f.kind,
                        bpf.map(|b| b.name.as_str()).unwrap_or(""),
                        bpf.map(|b| b.id).unwrap_or(0),
                        bpf.map(|b| b.direct_action).unwrap_or(false)
                    );
                }
            }
            let _ = std::process::Command::new("tc").args(["filter", "show", "dev", ifname, "ingress"]).status();
        }
        let passed = exec(args.one("exec"))?;
        for pos in &positions {
            println!("RUNS {} run_cnt={}", pos.program, run_cnt(&coll, pos.program));
        }
        if mode == "tcx" {
            for (name, link, _, _) in links.drain(..) {
                link.detach().map_err(|e| e.context(format!("detach {name}")))?;
            }
            for attach in [AttachType::TCX_INGRESS, AttachType::TCX_EGRESS] {
                let result = link::query_programs(ifindex, attach)?;
                println!("DETACH tcx type={attach} remaining={:?}", result.programs);
                check(result.programs.is_empty(), "tcx detached")?;
            }
        } else {
            // FilterReplace at a taken position swaps the program in place.
            let first = &positions[0];
            let other = coll.require_program("forward_ingress_v6")?;
            netlink::filter_replace(&filter(ifindex, first, other.fd()))?;
            let listed = netlink::filter_list(ifindex, first.parent)?;
            let at = listed.iter().find(|f| f.priority == first.priority && f.handle == first.handle as u32).and_then(|f| f.bpf.clone());
            check(at.map(|b| b.id) == Some(other.id()?), "filter replace in place")?;
            for pos in &positions {
                netlink::filter_del(&filter(ifindex, pos, -1)).map_err(|e| e.context(format!("filter delete {}", pos.program)))?;
            }
            check(netlink::filter_list(ifindex, netlink::HANDLE_MIN_INGRESS)?.is_empty(), "filters deleted")?;
            netlink::qdisc_del(&netlink::Qdisc::clsact(ifindex))?;
            println!("DETACH clsbpf ok");
        }
        if passed {
            Ok(())
        } else {
            Err(err!("traffic check failed"))
        }
    }

    /// The BpfFilter attachProgramLocked builds.
    fn filter(ifindex: i32, pos: &Position, fd: i32) -> BpfFilter {
        BpfFilter {
            link_index: ifindex,
            handle: netlink::make_handle(0, pos.handle),
            parent: pos.parent,
            priority: pos.priority,
            protocol: netlink::ETH_P_ALL,
            fd,
            name: pos.program.to_string(),
            direct_action: true,
            ..BpfFilter::default()
        }
    }

    /// FNV-1a over sorted keys: a fingerprint of a map's key set.
    fn key_digest(keys: &[Vec<u8>]) -> u64 {
        let mut sorted: Vec<&Vec<u8>> = keys.iter().collect();
        sorted.sort();
        let mut joined = Vec::new();
        for key in sorted {
            joined.extend_from_slice(key);
        }
        veer_gocompat::hash::fnv64a(&joined)
    }

    /// Maps the Go runtime writes on every reconcile: a successor without a
    /// rule reconcile copies them from its predecessor's live collection.
    const CONFIG_MAPS: &[&str] = &[
        "rules_v4",
        "rules_v6",
        "hairpin_v4",
        "hairpin_addrs_v4",
        "local_nets_v4",
        "local_ipv4s_v4",
        "local_macs",
        "if_parent_v4",
        "tc_ifindex_hints",
        "nat_config_v4",
        "tc_flow_cache_state_v4",
        "tc_plugin_config_v4",
        "tc_plugin_interfaces_v4",
        "occupancy_v4",
    ];

    /// The dispatch/pipeline tail-call programs a TC predecessor pins.
    const PINNED_PROGRAMS: &[&str] = &[
        "forward_ingress_v4_transparent",
        "forward_ingress_v4_fullnat",
        "forward_ingress_v4_fullnat_existing",
        "forward_ingress_v4_fullnat_new",
        "forward_ingress_v4_egress_nat",
        "forward_ingress_v4_egress_nat_new",
        "reply_ingress_v4_transparent",
        "reply_ingress_v4_fullnat",
    ];
    const PINNED_PIPELINE_PROGRAMS: &[&str] =
        &["forward_ingress_v4_core", "forward_ingress_v4_plugin_continue", "forward_ingress_v4_plugin_post_lookup_continue"];

    /// The program a predecessor runs at a position: a tcx link (opened
    /// from its pin) or a cls_bpf filter.
    fn predecessor_program(position: &TcPosition) -> Result<(Option<Link>, u32)> {
        if position.tcx {
            let link = hotrestart::load_tcx_predecessor_link(position)?.ok_or_else(|| err!("no tcx link pin for {position:?}"))?;
            let id = link.info()?.program;
            return Ok((Some(link), id));
        }
        for f in netlink::filter_list(position.link_index, position.parent)? {
            if f.priority == position.priority && f.handle == position.handle {
                if let Some(bpf) = f.bpf {
                    return Ok((None, bpf.id));
                }
            }
        }
        Err(err!("no cls_bpf filter at {position:?}"))
    }

    /// /proc/self/stat field 22 (processStartTicks).
    fn start_ticks() -> u64 {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let rest = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or("");
        rest.split_whitespace().nth(19).and_then(|v| v.parse().ok()).unwrap_or(0)
    }

    pub fn takeover(args: &Args, attach_and_pin: bool) -> Result<()> {
        let _ = features::remove_memlock();
        print_features();
        let _run_stats = sys::enable_run_stats()?;
        let stats = args.one("stats").unwrap_or("0") == "1";
        let desired = profile(args, "small")?;
        let engine = hotrestart::ENGINE_TC;
        println!("ADOPT state_dir={} metadata={}", hotrestart::engine_dir(engine).display(), hotrestart::metadata_path(engine).display());
        if !hotrestart::state_exists(engine) {
            return Err(err!("no preserved tc state"));
        }
        let meta_raw = std::fs::read(hotrestart::metadata_path(engine))?;
        let meta = hotrestart::parse_metadata(&meta_raw)?;
        println!(
            "ADOPT metadata format={} engine={} compat_mode={} compat_token={} owner_pid={} tc_attachments={}",
            meta.format_version,
            meta.engine,
            meta.compat_mode,
            meta.compat_token,
            meta.owner_pid,
            meta.tc_attachments.len()
        );
        hotrestart::validate_metadata(&meta, engine, "", hotrestart::tc_compat_token(stats))?;
        let skip_stats = hotrestart::skip_stats_requested();
        let source = PinnedSource::new(engine);
        // Always through the old bank: what this measures.
        let mut state = hotrestart::build_tc_state(desired, &source, skip_stats, &|_, _| false)?.ok_or_else(|| err!("nothing preserved"))?;
        println!(
            "ADOPT plan migration_flags={:#x} actual_flows={} actual_nat={} old_stats_map={} replacements={:?}",
            state.tc_flow_migration_flags,
            state.actual.flows,
            state.actual.nat_ports,
            state.old_stats_map.is_some(),
            state.replacements.keys().collect::<Vec<_>>()
        );

        let bytes = read(args.one("tc").ok_or_else(|| err!("--tc is required"))?)?;
        let (spec, _, _) = prepare(&bytes, Some(LoadSettings::traffic_stats(stats)), true, Some(desired))?;
        let descriptors = state.descriptors();
        let comparisons = hotrestart::compare_replacements(&spec, &descriptors, hotrestart::FLEXIBLE_CAPACITY_MAPS, hotrestart::tc_layout_rule);
        let mut copies: Vec<LayoutCopy> = Vec::new();
        for c in &comparisons {
            println!(
                "COMPARE {} actual={:?} desired={:?} copied={} result={}",
                c.name,
                c.actual,
                c.desired,
                c.copied,
                c.error.as_ref().map(|e| e.to_string()).unwrap_or_else(|| "ok".into())
            );
            if let Some(e) = &c.error {
                return Err(err!("preserved tc maps are incompatible: {e}"));
            }
        }
        for c in comparisons.iter().filter(|c| c.copied) {
            let source = state.replacements.remove(&c.name).unwrap();
            let rule: LayoutRule = hotrestart::tc_layout_rule(&c.name).unwrap();
            copies.push(LayoutCopy::new(&c.name, source, rule, c.actual.unwrap(), c.desired.unwrap()));
        }
        let load_spec = hotrestart::spec_with_replacement_capacities(&spec, &descriptors)?;
        let mut before: BTreeMap<String, (usize, u64, u32)> = BTreeMap::new();
        for (name, map) in &state.replacements {
            let keys = map.keys()?;
            before.insert(name.clone(), (keys.len(), key_digest(&keys), map.id()?));
        }
        for (name, (count, digest, id)) in &before {
            println!("BEFORE {name} map_id={id} entries={count} key_digest={digest:016x}");
        }
        let started = Instant::now();
        let mut coll = Collection::new_with_options(&load_spec, &CollectionOptions::kernel(state.replacement_refs()))?;
        for copy in copies.iter_mut() {
            let result = copy.copy_into(&coll.maps)?;
            println!("LAYOUT_COPY {} first pass {result:?}", copy.name);
        }
        let pipeline = hotrestart::program_pin_path(engine, "forward_ingress_v4_core").exists();
        let dispatch = pipeline || hotrestart::program_pin_path(engine, "forward_ingress_v4_transparent").exists();
        let installed = chains::configure_tc(&coll, pipeline)?;
        chains::set_flow_migration_state(&coll, names::TC_FLOW_MIGRATION_STATE, state.tc_flow_migration_flags)?;
        println!(
            "ADOPT loaded maps={} programs={} tail_calls={installed} pipeline={pipeline} dispatch={dispatch} ms={}",
            coll.maps.len(),
            coll.programs.len(),
            started.elapsed().as_millis()
        );
        let mut ok = true;
        for (name, (count, digest, id)) in &before {
            let map = coll.require_map(name)?;
            let keys = map.keys()?;
            let map_id = map.id()?;
            let users = coll
                .programs
                .values()
                .filter(|p| p.info().ok().and_then(|i| i.map_ids().map(|m| m.contains(&map_id))).unwrap_or(false))
                .count();
            let same = map_id == *id;
            ok &= same && users > 0;
            println!(
                "AFTER {name} map_id={map_id} same_map={same} entries={} (before {count}) key_digest={:016x} (before {digest:016x}) programs_using={users}",
                keys.len(),
                key_digest(&keys)
            );
        }
        if !ok {
            return Err(err!("adopted maps are not referenced as expected"));
        }
        if !attach_and_pin {
            println!("ADOPT_RESULT ok");
            return Ok(());
        }

        // The predecessor's live programs: their config maps, by tag.
        let mut taken: Vec<(TcPosition, Option<Link>, u32)> = Vec::new();
        let mut predecessor_maps: BTreeSet<u32> = BTreeSet::new();
        for position in &meta.tc_attachments {
            let (link, prog_id) = predecessor_program(position)?;
            let info = Program::from_id(prog_id)?.info()?;
            predecessor_maps.extend(info.map_ids().unwrap_or(&[]).iter().copied());
            taken.push((*position, link, prog_id));
        }
        for name in PINNED_PROGRAMS.iter().chain(PINNED_PIPELINE_PROGRAMS) {
            let path = hotrestart::program_pin_path(engine, name);
            if path.exists() {
                let info = Program::load_pinned(&path.to_string_lossy())?.info()?;
                predecessor_maps.extend(info.map_ids().unwrap_or(&[]).iter().copied());
            }
        }
        let mut copied_maps = 0;
        for id in &predecessor_maps {
            let old = Map::from_id(*id)?;
            let old_name = kernel_name(old.info()?.name.as_str());
            let Some(name) = CONFIG_MAPS.iter().find(|n| veer_ebpf::elf::kernel_object_name(n) == old_name) else {
                continue;
            };
            let new = coll.require_map(name)?;
            if new.descriptor() != old.descriptor() {
                println!("CONFIG {name} skipped: {:?} vs {:?}", old.descriptor(), new.descriptor());
                continue;
            }
            let mut key = vec![0u8; old.key_size() as usize];
            let mut value = vec![0u8; old.full_value_size()];
            let mut iter = old.iterate();
            let mut n = 0;
            while iter.next_raw(&mut key, &mut value) {
                new.put_raw(&key, &value)?;
                n += 1;
            }
            if let Some(e) = iter.into_err() {
                return Err(e.context(format!("copy {name}")));
            }
            println!("CONFIG {name} entries={n}");
            copied_maps += 1;
        }
        println!("CONFIG copied_maps={copied_maps}");

        // Swap our programs in at the predecessor's positions, by tag.
        let mut by_tag: HashMap<String, (&String, &Program)> = HashMap::new();
        for (name, prog) in &coll.programs {
            by_tag.insert(prog.info()?.tag, (name, prog));
        }
        let mut links: Vec<(TcPosition, Link, String)> = Vec::new();
        for (position, link, go_id) in taken {
            let go_info: ProgramInfo = Program::from_id(go_id)?.info()?;
            let (name, prog) = *by_tag.get(&go_info.tag).ok_or_else(|| err!("no program of ours has tag {} ({})", go_info.tag, go_info.name))?;
            match link {
                Some(link) => {
                    link.update(prog)?;
                    links.push((position, link, name.clone()));
                }
                None => {
                    let filter = BpfFilter {
                        link_index: position.link_index,
                        handle: position.handle,
                        parent: position.parent,
                        priority: position.priority,
                        protocol: netlink::ETH_P_ALL,
                        fd: prog.fd(),
                        name: netlink::filter_list(position.link_index, position.parent)?
                            .into_iter()
                            .find(|f| f.priority == position.priority && f.handle == position.handle)
                            .and_then(|f| f.bpf.map(|b| b.name))
                            .unwrap_or_default(),
                        direct_action: true,
                        ..BpfFilter::default()
                    };
                    netlink::filter_replace(&filter)?;
                }
            }
            println!("TAKEOVER {position:?} {name} go_prog={go_id} ours={} tag={}", prog.id()?, go_info.tag);
        }
        for copy in &copies {
            let result = copy.catch_up(&coll.maps)?;
            println!("LAYOUT_COPY {} catch-up {result:?}", copy.name);
        }
        let hold: u64 = args.one("hold").and_then(|v| v.parse().ok()).unwrap_or(5);
        std::thread::sleep(Duration::from_secs(hold));
        let mut ran = 0;
        for (name, prog) in &coll.programs {
            let runs = prog.stats()?.run_count;
            if runs > 0 {
                println!("RUNS {name} run_cnt={runs}");
                ran += 1;
            }
        }
        if ran == 0 {
            return Err(err!("none of our programs ran during the hold"));
        }

        // As a predecessor: drop the adopted state, pin ours, write meta.json.
        hotrestart::clear_state(engine);
        let flags = state.tc_flow_migration_flags;
        let present: BTreeSet<String> = coll.maps.keys().cloned().collect();
        let names_to_pin = hotrestart::tc_preserved_map_names(|n| present.contains(n), flags, skip_stats);
        let mut maps: Vec<(String, Map)> = Vec::new();
        for name in &names_to_pin {
            maps.push((name.to_string(), coll.take_map(name).ok_or_else(|| err!("no map {name}"))?));
        }
        let mut refs: Vec<(&str, &mut Map)> = maps.iter_mut().map(|(n, m)| (n.as_str(), m)).collect();
        hotrestart::pin_maps(engine, &mut refs)?;
        for (name, map) in &maps {
            println!("PIN {name} id={}", map.id()?);
        }
        for name in names::TC_TAIL_CALL_MAPS {
            if let Some(map) = coll.maps.get_mut(*name) {
                hotrestart::pin_tail_calls(engine, name, map)?;
            }
        }
        if dispatch {
            let mut programs: Vec<(String, Program)> = Vec::new();
            for name in PINNED_PROGRAMS.iter().chain(if pipeline { PINNED_PIPELINE_PROGRAMS } else { &[] }) {
                if let Some(prog) = coll.take_program(name) {
                    programs.push((name.to_string(), prog));
                }
            }
            let mut refs: Vec<(&str, &mut Program)> = programs.iter_mut().map(|(n, p)| (n.as_str(), p)).collect();
            hotrestart::pin_programs(engine, &mut refs)?;
        }
        let mut link_refs: Vec<(TcPosition, &mut Link)> = links.iter_mut().map(|(p, l, _)| (*p, l)).collect();
        hotrestart::pin_tcx_links(&mut link_refs)?;
        let go_meta: serde_json::Value = serde_json::from_slice(&meta_raw).map_err(|e| err!("{e}"))?;
        let mut out = serde_json::Map::new();
        out.insert("format_version".into(), 2.into());
        out.insert("engine".into(), "tc".into());
        out.insert("compat_mode".into(), "abi".into());
        out.insert("compat_token".into(), hotrestart::tc_compat_token(stats).into());
        out.insert("owner_pid".into(), (std::process::id() as u64).into());
        out.insert("owner_start_ticks".into(), start_ticks().into());
        for key in ["tc_attachments", "candidate_rules", "pending_flow_purges"] {
            if let Some(v) = go_meta.get(key) {
                out.insert(key.into(), v.clone());
            }
        }
        let path = hotrestart::metadata_path(engine);
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, serde_json::to_vec(&serde_json::Value::Object(out)).map_err(|e| err!("{e}"))?)?;
        println!("PINNED maps={names_to_pin:?} links={} meta={}", links.len(), path.display());
        println!("TAKEOVER_RESULT ok");
        // Our references go; pins, links and filters keep the programs.
        drop(links);
        drop(maps);
        drop(coll);
        Ok(())
    }

    fn kernel_name(name: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        let bytes = name.as_bytes();
        out[..bytes.len().min(15)].copy_from_slice(&bytes[..bytes.len().min(15)]);
        out
    }
}
