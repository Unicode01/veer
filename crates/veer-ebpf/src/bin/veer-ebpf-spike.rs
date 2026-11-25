//! Spike driver for crates/veer-ebpf (docs/riir/spike-ebpf.md).
//!
//!   veer-ebpf-spike inspect OBJ...
//!   veer-ebpf-spike load [--tc OBJ] [--xdp OBJ] [--dispatcher OBJ] [--probe OBJ]...
//!                        [--stats 0|1|both] [--profile smoke|small|default]
//!   veer-ebpf-spike attach --tc OBJ --xdp OBJ --ifname DEV --mode clsbpf|tcx|xdp
//!                        [--set legacy|pipeline] [--exec CMD]
//!   veer-ebpf-spike adopt --tc OBJ [--stats 0|1] [--profile small]
//!
//! Lines start with a tag (CASE, PROG, ATTACH, ADOPT, ...) for scripts.

use std::collections::BTreeMap;
use std::process::ExitCode;

use veer_ebpf::elf;
use veer_ebpf::error::Result;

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
    let prepared = elf::prepare(&data)?;
    let obj = aya_obj::Object::parse(&prepared.bytes).map_err(|e| veer_ebpf::err!("aya-obj parse {path}: {e:?}"))?;
    println!("OBJECT {path} bytes={} core_relocations={}", data.len(), prepared.has_core_relocations);
    for (name, alias) in &prepared.aliases {
        println!("ALIAS {name} -> {alias}");
    }
    let mut maps: Vec<_> = obj.maps.iter().collect();
    maps.sort_by(|a, b| a.0.cmp(b.0));
    for (name, map) in maps {
        println!(
            "MAP {name} type={} key={} value={} max_entries={} flags={:#x} kind={:?} data={}",
            map.map_type(),
            map.key_size(),
            map.value_size(),
            map.max_entries(),
            map.map_flags(),
            map.section_kind(),
            map.data().len()
        );
    }
    let mut programs: Vec<_> = obj.programs.iter().collect();
    programs.sort_by(|a, b| a.0.cmp(b.0));
    for (name, program) in programs {
        let section = prepared.section_names.get(&program.section_index).cloned().unwrap_or_default();
        let function = &obj.functions[&program.function_key()];
        println!(
            "PROGRAM {name} section={section} kind={:?} insns={} func_info={} line_info={}",
            elf::program_kind(&section),
            function.instructions.len(),
            function.func_info.func_info.len(),
            function.line_info.line_info.len()
        );
    }
    let text: usize = obj.functions.values().filter(|f| !obj.programs.contains_key(&f.name)).count();
    println!("FUNCTIONS non_program={text}");
    for site in &prepared.kfunc_sites {
        println!("KFUNC {} section={} offset={} weak={}", site.name, site.section_index, site.offset, site.weak);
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
        "adopt" => linux::adopt(&args),
        other => Err(veer_ebpf::err!("unknown command {other:?}; see the header of src/bin/veer-ebpf-spike.rs")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR {err}");
            println!("ERROR {}", err.0.lines().next().unwrap_or(""));
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::os::fd::OwnedFd;
    use std::time::Instant;

    use veer_ebpf::capacity::MapCapacities;
    use veer_ebpf::collection::{self, Collection, LoadOptions, MapHandle, ObjectSpec};
    use veer_ebpf::error::{Context, Result};
    use veer_ebpf::{chains, err, hotrestart, netlink, sys};

    use super::Args;

    fn read(path: &str) -> Result<Vec<u8>> {
        std::fs::read(path).with_context(|| format!("read {path}"))
    }

    fn profile(args: &Args) -> Result<MapCapacities> {
        let name = args.one("profile").unwrap_or("smoke");
        MapCapacities::named(name).ok_or_else(|| err!("unknown profile {name}"))
    }

    fn stats_values(args: &Args) -> Vec<bool> {
        match args.one("stats").unwrap_or("both") {
            "0" => vec![false],
            "1" => vec![true],
            _ => vec![false, true],
        }
    }

    fn print_features() {
        let f = sys::features();
        println!(
            "FEATURES kernel={} btf_func={} func_global={} datasec={} float={} decl_tag={} type_tag={} enum64={} mmapable={} ktime_coarse={}",
            kernel_release(),
            f.btf_func,
            f.btf_func_global,
            f.btf_datasec,
            f.btf_float,
            f.btf_decl_tag,
            f.btf_type_tag,
            f.btf_enum64,
            f.mmapable_maps,
            f.ktime_get_coarse_ns
        );
    }

    fn kernel_release() -> String {
        std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string()
    }

    /// Prepares an object the way loadEmbeddedKernelCollectionSpec /
    /// loadEmbeddedXDPCollectionSpec do, sized with `capacities`.
    fn prepare(bytes: &[u8], traffic_stats: Option<bool>, capacities: Option<MapCapacities>) -> Result<ObjectSpec> {
        let mut spec = ObjectSpec::parse(bytes)?;
        if let Some(enabled) = traffic_stats {
            spec.set_traffic_stats(enabled)?;
        }
        if let Some(capacities) = capacities {
            spec.apply_capacities(capacities, true)?;
        }
        Ok(spec)
    }

    fn report(case: &str, coll: &Collection, started: Instant) {
        let adopted = coll.maps.values().filter(|m| m.adopted).count();
        println!(
            "CASE {case} ok maps={} adopted={adopted} programs={} folded={} coarse_calls={} ms={}",
            coll.maps.len(),
            coll.programs.len(),
            coll.folded,
            coll.coarse_calls,
            started.elapsed().as_millis()
        );
        for (name, prog) in &coll.programs {
            println!(
                "PROG {case} {name} insns={} processed={} verified={} xlated={} folded={} coarse={} maps={} tag={}",
                prog.insns,
                prog.processed.map(|n| n.to_string()).unwrap_or_else(|| "?".into()),
                prog.verified_insns,
                prog.xlated_insns,
                prog.folded,
                prog.coarse_calls,
                prog.map_ids.len(),
                prog.tag.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        }
    }

    fn stats_opts(coarse_clock: bool) -> LoadOptions {
        LoadOptions {
            coarse_clock,
            log_level: sys::BPF_LOG_STATS,
            fold_settings: std::env::var_os("VEER_SPIKE_NO_FOLD").is_none(),
            ..LoadOptions::default()
        }
    }

    fn run_case(case: &str, f: impl FnOnce() -> Result<()>) -> bool {
        match f() {
            Ok(()) => true,
            Err(e) => {
                println!("CASE {case} FAILED {}", e.0.lines().next().unwrap_or(""));
                eprintln!("{case}: {e}");
                false
            }
        }
    }

    pub fn load(args: &Args) -> Result<()> {
        if let Err(e) = sys::remove_memlock_limit() {
            println!("NOTE memlock auto-raise unavailable: {e}");
        }
        print_features();
        let capacities = profile(args)?;
        let mut ok = true;
        if let Some(path) = args.one("tc") {
            let bytes = read(path)?;
            for stats in stats_values(args) {
                let case = format!("tc-s{}", stats as u8);
                ok &= run_case(&case, || {
                    let started = Instant::now();
                    let spec = prepare(&bytes, Some(stats), Some(capacities))?;
                    let coll = collection::load(spec, &HashMap::new(), &stats_opts(true))?;
                    let installed = chains::configure_tc(&coll, true)?;
                    chains::set_flow_migration_state(&coll, "tc_flow_migration_state", 0)?;
                    report(&case, &coll, started);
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
                    let spec = prepare(&bytes, Some(stats), Some(capacities))?;
                    let coll = collection::load(spec, &HashMap::new(), &stats_opts(false))?;
                    let installed = chains::configure_xdp(&coll)?;
                    report(&case, &coll, started);
                    println!("CHAIN {case} tail_call_targets={installed}");
                    Ok(())
                });
            }
        }
        if let Some(path) = args.one("dispatcher") {
            let bytes = read(path)?;
            ok &= run_case("xdp-plugin-dispatcher", || {
                let started = Instant::now();
                let spec = prepare(&bytes, None, None)?;
                let coll = collection::load(spec, &HashMap::new(), &stats_opts(false))?;
                report("xdp-plugin-dispatcher", &coll, started);
                Ok(())
            });
        }
        for path in args.all("probe") {
            let bytes = read(&path)?;
            let case = format!("kfunc-probe:{}", path.rsplit('/').next().unwrap_or(&path));
            ok &= run_case(&case, || {
                let started = Instant::now();
                let spec = prepare(&bytes, None, None)?;
                let coll = collection::load(spec, &HashMap::new(), &stats_opts(false))?;
                report(&case, &coll, started);
                let prog = coll.program("veer_kfuncs_probe")?;
                let result = sys::prog_test_run(prog.raw(), &[0u8; 64]).context("test run veer_kfuncs_probe")?;
                println!("KFUNC_PROBE {case} result={result}");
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
        // kernelReplyFilterPrio 10/11 + handle 20/21, kernelForwardFilterPrio
        // 20/21 + handle 10/11.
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

    fn run_cnt(coll: &Collection, name: &str) -> u64 {
        coll.programs
            .get(name)
            .and_then(|p| sys::prog_info(p.raw()).ok())
            .map(|(info, _)| info.run_cnt)
            .unwrap_or(0)
    }

    fn exec(command: Option<&str>) -> Result<bool> {
        let Some(command) = command else { return Ok(true) };
        let status = std::process::Command::new("sh").arg("-c").arg(command).status().context("run --exec")?;
        println!("EXEC status={status}");
        Ok(status.success())
    }

    fn tcx_attach_type(parent: u32) -> u32 {
        if parent == netlink::HANDLE_MIN_EGRESS {
            sys::BPF_TCX_EGRESS
        } else {
            sys::BPF_TCX_INGRESS
        }
    }

    pub fn attach(args: &Args) -> Result<()> {
        let _ = sys::remove_memlock_limit();
        print_features();
        let ifname = args.one("ifname").ok_or_else(|| err!("--ifname is required"))?;
        let ifindex = netlink::ifindex(ifname).with_context(|| format!("resolve {ifname}"))?;
        let mode = args.one("mode").unwrap_or("clsbpf");
        let set = args.one("set").unwrap_or("legacy");
        let _stats = sys::enable_run_stats().context("BPF_ENABLE_STATS")?;
        if mode == "xdp" {
            let bytes = read(args.one("xdp").ok_or_else(|| err!("--xdp is required"))?)?;
            let spec = prepare(&bytes, Some(false), Some(MapCapacities::SMOKE))?;
            let coll = collection::load(spec, &HashMap::new(), &LoadOptions::default())?;
            chains::configure_xdp(&coll)?;
            let prog = coll.program("forward_xdp")?;
            // xdpAttachOrder: driver mode first, then generic.
            let mut flags = netlink::XDP_FLAGS_DRV_MODE;
            if let Err(e) = netlink::set_xdp(ifindex, prog.raw(), flags) {
                println!("ATTACH xdp drv failed: {e}; trying generic");
                flags = netlink::XDP_FLAGS_SKB_MODE;
                netlink::set_xdp(ifindex, prog.raw(), flags).context("attach xdp generic")?;
            }
            println!("ATTACH xdp forward_xdp ifindex={ifindex} flags={flags} prog_id={}", prog.id);
            let passed = exec(args.one("exec"))?;
            let runs = run_cnt(&coll, "forward_xdp");
            println!("RUNS forward_xdp run_cnt={runs}");
            netlink::set_xdp(ifindex, -1, flags).context("detach xdp")?;
            println!("DETACH xdp ok");
            return if passed { Ok(()) } else { Err(err!("traffic check failed")) };
        }

        let bytes = read(args.one("tc").ok_or_else(|| err!("--tc is required"))?)?;
        let spec = prepare(&bytes, Some(false), Some(MapCapacities::SMOKE))?;
        let coll = collection::load(spec, &HashMap::new(), &LoadOptions { coarse_clock: true, ..LoadOptions::default() })?;
        let pipeline = set == "pipeline";
        chains::configure_tc(&coll, pipeline)?;
        chains::set_flow_migration_state(&coll, "tc_flow_migration_state", 0)?;
        let positions = positions(set);
        let mut links: Vec<(String, OwnedFd, u32, u32)> = Vec::new();
        if mode == "tcx" {
            for pos in &positions {
                let prog = coll.program(pos.program)?;
                let attach_type = tcx_attach_type(pos.parent);
                // kernelTCXAnchor: after the attached link of the next lower
                // priority on the same hook (all ours attach in rising order).
                let anchor = links
                    .iter()
                    .filter(|(_, _, _, t)| *t == attach_type)
                    .last()
                    .map(|(_, _, id, _)| (*id, false));
                let link = sys::tcx_attach(prog.raw(), ifindex as u32, attach_type, anchor)
                    .with_context(|| format!("tcx attach {}", pos.program))?;
                let id = sys::link_id(std::os::fd::AsRawFd::as_raw_fd(&link)).context("link info")?;
                println!("ATTACH tcx {} type={attach_type} link_id={id} prog_id={} anchor={anchor:?}", pos.program, prog.id);
                links.push((pos.program.to_string(), link, id, attach_type));
            }
            for attach_type in [sys::BPF_TCX_INGRESS, sys::BPF_TCX_EGRESS] {
                let listed = sys::tcx_query(ifindex as u32, attach_type).context("query tcx")?;
                println!("QUERY tcx type={attach_type} (prog_id,link_id)={listed:?}");
            }
        } else {
            netlink::ensure_clsact(ifindex).context("clsact qdisc")?;
            for pos in &positions {
                let prog = coll.program(pos.program)?;
                netlink::filter_replace(ifindex, pos.parent, pos.priority, pos.handle, prog.raw(), pos.program)
                    .with_context(|| format!("filter replace {}", pos.program))?;
                println!(
                    "ATTACH clsbpf {} parent={:#x} prio={} handle={} prog_id={}",
                    pos.program, pos.parent, pos.priority, pos.handle, prog.id
                );
            }
            let _ = std::process::Command::new("tc").args(["filter", "show", "dev", ifname, "ingress"]).status();
        }
        let passed = exec(args.one("exec"))?;
        for pos in &positions {
            println!("RUNS {} run_cnt={}", pos.program, run_cnt(&coll, pos.program));
        }
        if mode == "tcx" {
            for (name, link, _, _) in links.drain(..) {
                sys::link_detach(std::os::fd::AsRawFd::as_raw_fd(&link)).with_context(|| format!("detach {name}"))?;
            }
            for attach_type in [sys::BPF_TCX_INGRESS, sys::BPF_TCX_EGRESS] {
                let listed = sys::tcx_query(ifindex as u32, attach_type).context("query tcx")?;
                println!("DETACH tcx type={attach_type} remaining={listed:?}");
            }
        } else {
            for pos in &positions {
                netlink::filter_delete(ifindex, pos.parent, pos.priority, pos.handle)
                    .with_context(|| format!("filter delete {}", pos.program))?;
            }
            println!("DETACH clsbpf ok");
            let _ = std::process::Command::new("tc").args(["filter", "show", "dev", ifname, "ingress"]).status();
        }
        if passed {
            Ok(())
        } else {
            Err(err!("traffic check failed"))
        }
    }

    /// FNV-1a over sorted keys: a fingerprint of a map's key set.
    fn key_digest(keys: &[Vec<u8>]) -> u64 {
        let mut sorted: Vec<&Vec<u8>> = keys.iter().collect();
        sorted.sort();
        let mut hash = 0xcbf29ce484222325u64;
        for key in sorted {
            for b in key.iter() {
                hash ^= *b as u64;
                hash = hash.wrapping_mul(0x100000001b3);
            }
        }
        hash
    }

    pub fn adopt(args: &Args) -> Result<()> {
        let _ = sys::remove_memlock_limit();
        print_features();
        let stats = args.one("stats").unwrap_or("0") == "1";
        let desired = MapCapacities::named(args.one("profile").unwrap_or("small")).ok_or_else(|| err!("unknown profile"))?;
        let engine = hotrestart::ENGINE_TC;
        println!(
            "ADOPT state_dir={} metadata={}",
            hotrestart::engine_dir(engine).display(),
            hotrestart::metadata_path(engine).display()
        );
        if !hotrestart::state_exists(engine) {
            return Err(err!("no preserved tc state"));
        }
        let meta = hotrestart::read_metadata(engine)?;
        println!(
            "ADOPT metadata format={} engine={} compat_mode={} compat_token={} owner_pid={} tc_attachments={}",
            meta.format_version,
            meta.engine,
            meta.compat_mode,
            meta.compat_token,
            meta.owner_pid,
            meta.tc_attachments.len()
        );
        for att in &meta.tc_attachments {
            println!(
                "ADOPT predecessor_attachment ifindex={} parent={:#x} prio={} handle={:#x} tcx={}",
                att.link_index, att.parent, att.priority, att.handle, att.tcx
            );
        }
        // The successor's object hash only matters in strict (format 1) mode.
        hotrestart::validate_metadata(&meta, engine, "", hotrestart::tc_compat_token(stats))?;
        println!("ADOPT metadata valid token={}", hotrestart::tc_compat_token(stats));

        let skip_stats = hotrestart::skip_stats_requested();
        let state = hotrestart::build_tc_state(desired, &hotrestart::engine_dir(engine), skip_stats)?
            .ok_or_else(|| err!("nothing preserved"))?;
        println!(
            "ADOPT plan migration_flags={:#x} actual_flows={} actual_nat={} old_stats_map={}",
            state.tc_flow_migration_flags,
            state.actual.flows,
            state.actual.nat_ports,
            state.old_stats_map.is_some()
        );

        let bytes = read(args.one("tc").ok_or_else(|| err!("--tc is required"))?)?;
        let mut spec = prepare(&bytes, Some(stats), Some(desired))?;
        let comparisons = hotrestart::compare_replacements(&spec.map_specs(), &state.replacements, hotrestart::TC_FLEXIBLE_CAPACITY_MAPS);
        let mut failed = false;
        let mut copies = BTreeSet::new();
        for c in &comparisons {
            println!(
                "COMPARE {} actual={:?} desired={:?} copied={} result={}",
                c.name,
                c.actual,
                c.desired,
                c.copied,
                c.error.as_deref().unwrap_or("ok")
            );
            failed |= c.error.is_some();
            if c.copied {
                copies.insert(c.name.clone());
            }
        }
        if failed {
            return Err(err!("preserved tc maps are incompatible"));
        }

        // Entries before the load, and the pinned maps' IDs.
        let mut replacements: HashMap<String, MapHandle> = HashMap::new();
        let mut before: BTreeMap<String, (usize, u64, u32, String)> = BTreeMap::new();
        for (name, map) in &state.replacements {
            if copies.contains(name) {
                println!("ADOPT {name}: value layout grew; Go copies it after load (not in the spike), skipped");
                continue;
            }
            let keys = map.keys().with_context(|| format!("iterate {name}"))?;
            let source = state.sources.get(name).map(|p| p.display().to_string()).unwrap_or_default();
            before.insert(name.clone(), (keys.len(), key_digest(&keys), map.id, source));
            // kernelCollectionSpecWithReplacementMapCapacities
            spec.set_max_entries(name, map.max_entries)?;
            replacements.insert(name.clone(), map.try_clone()?);
        }
        for (name, (count, digest, id, source)) in &before {
            println!("BEFORE {name} from={source} map_id={id} entries={count} key_digest={digest:016x}");
        }

        let started = Instant::now();
        let coll = collection::load(spec, &replacements, &LoadOptions { coarse_clock: true, ..LoadOptions::default() })?;
        chains::configure_tc(&coll, false)?;
        chains::set_flow_migration_state(&coll, "tc_flow_migration_state", state.tc_flow_migration_flags)?;
        println!(
            "ADOPT loaded maps={} adopted={} programs={} ms={}",
            coll.maps.len(),
            coll.maps.values().filter(|m| m.adopted).count(),
            coll.programs.len(),
            started.elapsed().as_millis()
        );

        let mut ok = true;
        for (name, (count, digest, id, _)) in &before {
            let map = coll.map(name)?;
            let keys = map.keys().with_context(|| format!("iterate {name}"))?;
            let users: Vec<&str> = coll
                .programs
                .values()
                .filter(|p| p.map_ids.contains(&map.id))
                .map(|p| p.name.as_str())
                .collect();
            let same = map.id == *id && map.adopted;
            ok &= same && !users.is_empty();
            println!(
                "AFTER {name} map_id={} same_map={same} entries={} (before {count}) key_digest={:016x} (before {digest:016x}) programs_using={} [{}]",
                map.id,
                keys.len(),
                key_digest(&keys),
                users.len(),
                users.join(",")
            );
        }
        // The fresh active banks are new maps.
        for name in ["flows_v4", "nat_ports_v4", "stats_v4"] {
            if let Ok(map) = coll.map(name) {
                println!("FRESH {name} map_id={} adopted={} max_entries={}", map.id, map.adopted, map.max_entries);
            }
        }
        if ok {
            println!("ADOPT_RESULT ok");
            Ok(())
        } else {
            Err(err!("adopted maps are not referenced as expected"))
        }
    }
}
