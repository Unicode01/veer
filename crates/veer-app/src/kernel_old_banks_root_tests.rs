//! Root tests of what a rebuild does with the flow and NAT maps, on both
//! engines and the forwarding topology of the plugin pipeline tests: a
//! rebuild that wants the same maps goes on with them, an open connection
//! included, and leaves no old bank; one that wants other flow maps turns
//! them into the old bank, which stays in use for as long as a connection
//! is in it, goes out of use after the last one, and is gone with the next
//! rebuild. NAT maps without an entry do not decide on the XDP engine, and
//! no connection is dropped for larger ones.
//!
//! `#[ignore]`d: run them on the test box inside the wrapper of
//! docs/riir/CONVENTIONS.md section 6, one at a time (`--test-threads=1`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_ebpf::hotrestart::{BankMaps, FamilyBanks, FAMILY_BANKS};
use veer_ebpf::spec::MapSection;
use veer_ebpf::{Collection, MapSpec, MapType, PinType};

use crate::core_dataplane_test_support::{start_tc_rule_mutation_steady_client_with_duration, TcRuleMutationSteadyClient};
use crate::dataplane_perf_test_support::*;
use crate::kernel_ipv6_maps_root_tests::{ipv4_probe, ipv4_rule, topology};
use crate::kernel_old_banks_linux::KernelOldBanks;
use crate::kernel_runtime::{KernelRuleRuntime, KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::kernel_runtime_hotrestart_linux::tests::empty_spec;
use crate::kernel_runtime_linux::{kernel_release, new_tc_kernel_rule_runtime, KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME};
use crate::kernel_runtime_xdp_linux::{new_xdp_kernel_rule_runtime, xdp_veth_nat_redirect_guard_reason_for_release, KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME};
use crate::model::{Config, KernelEngineRuntimeView, Rule};

const V4: FamilyBanks = FAMILY_BANKS[0];
const SMALL: i64 = 4096;
const LARGE: i64 = 16384;

/// An engine with flow and NAT maps of `SMALL` entries, closed when the
/// test ends.
struct Engine {
    name: &'static str,
    state_map: &'static str,
    rt: Arc<dyn KernelRuleRuntime>,
    coll: Box<dyn Fn() -> Arc<Collection>>,
    /// Doubles the configured rules map limit, which rebuilds a TC engine
    /// at the next reconcile, and sets the flow and the NAT limit.
    set_limits: Box<dyn Fn(i64, i64)>,
    maintain: Box<dyn Fn()>,
}

/// The engine of `$new`, whose runtimes have the same fields.
macro_rules! engine {
    ($name:expr, $state_map:expr, $new:expr) => {{
        let conf = Config { kernel_rules_map_limit: 1024, kernel_flows_map_limit: SMALL, kernel_nat_map_limit: SMALL, ..Default::default() };
        let rt = Arc::new($new(Some(&conf)));
        let (coll, limits, maintained) = (rt.clone(), rt.clone(), rt.clone());
        Engine {
            name: $name,
            state_map: $state_map,
            rt,
            coll: Box::new(move || coll.state.lock().coll.clone().expect("the engine has a collection")),
            set_limits: Box::new(move |flows, nat| {
                let mut st = limits.state.lock();
                let mut conf = (*st.conf).clone();
                conf.rules_map_limit *= 2;
                conf.flows_map_limit = flows;
                conf.nat_map_limit = nat;
                st.conf = Arc::new(conf);
            }),
            maintain: Box::new(move || {
                maintained.state.lock().maintenance_state.force_full = true;
                maintained.maintain_runtime().expect("maintenance");
            }),
        }
    }};
}

impl Engine {
    fn run(&self, rules: &[Rule], context: &str) {
        let results = self.rt.reconcile(rules).unwrap_or_else(|err| panic!("{}: {context}: {err:#}", self.name));
        for rule in rules {
            let result = results.get(&rule.id).cloned().unwrap_or_default();
            assert!(result.running && result.engine == self.name && result.error.is_empty(), "{}: {context}: rule {} = {result:?}", self.name, rule.id);
        }
    }

    fn rebuild(&self, rules: &[Rule], context: &str) {
        self.run(rules, context);
        assert_eq!(self.view().last_reconcile_mode, "rebuild", "{}: {context}", self.name);
    }

    fn view(&self) -> KernelEngineRuntimeView {
        self.rt.as_engine_view().expect("an engine renders its view").snapshot_runtime_view_with_force(true)
    }

    /// The kernel ids of a bank's maps.
    fn ids(&self, bank: &BankMaps) -> [u32; 3] {
        let coll = (self.coll)();
        [bank.flows, bank.nat_ports, bank.nat_peers].map(|name| coll.maps[name].id().unwrap_or_else(|err| panic!("{}: id of {name}: {err:#}", self.name)))
    }

    /// The old flow banks the programs look into.
    fn old_banks_in_use(&self) -> u32 {
        (self.coll)().maps[self.state_map].lookup(&0u32).expect("read the migration state")
    }

    fn old_bank_is_a_placeholder(&self) -> bool {
        let coll = (self.coll)();
        [V4.old.flows, V4.old.nat_ports, V4.old.nat_peers].iter().all(|name| coll.maps[*name].max_entries() == 1)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Err(err) = self.rt.close() {
            eprintln!("close the {} runtime: {err:#}", self.name);
        }
    }
}

/// The XDP engine; None where the kernel does not redirect translated
/// packets between veth links, which the topology is made of.
fn xdp() -> Option<Engine> {
    let reason = xdp_veth_nat_redirect_guard_reason_for_release(&kernel_release());
    if !reason.is_empty() {
        eprintln!("skipped on XDP: {reason}");
        return None;
    }
    Some(engine!(KERNEL_ENGINE_XDP, KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME, new_xdp_kernel_rule_runtime))
}

fn on_both_engines(check: fn(&DataplanePerfTopology, &Engine)) {
    let t = topology();
    check(&t, &engine!(KERNEL_ENGINE_TC, KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME, new_tc_kernel_rule_runtime));
    if let Some(engine) = xdp() {
        check(&t, &engine);
    }
}

/// The rule of the connections, and rules that change the entry set.
fn rules(t: &DataplanePerfTopology, count: i64) -> Vec<Rule> {
    (0..count).map(|i| Rule { id: i + 1, in_port: DATAPLANE_PERF_FRONT_PORT + i, ..ipv4_rule(t) }).collect()
}

/// Rule `i` as a transparent forward, whose connections have no NAT entry.
fn transparent(t: &DataplanePerfTopology, i: i64) -> Rule {
    Rule { transparent: true, out_source_ip: String::new(), ..rules(t, i + 1).remove(i as usize) }
}

fn open_connection(t: &DataplanePerfTopology) -> TcRuleMutationSteadyClient {
    let target = format!("{DATAPLANE_PERF_FRONT_ADDR}:{DATAPLANE_PERF_FRONT_PORT}");
    let client = start_tc_rule_mutation_steady_client_with_duration(&t.client_ns, &target, Duration::from_secs(120));
    client.wait_ready();
    client
}

#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_a_rebuild_that_wants_the_same_maps_goes_on_with_them() {
    on_both_engines(|t, engine| {
        let name = engine.name;
        engine.run(&rules(t, 1), "one rule");
        let backend = start_dataplane_perf_backend(t);
        let client = open_connection(t);
        let ids = engine.ids(&V4.active);

        for count in [2, 3] {
            (engine.set_limits)(SMALL, SMALL);
            engine.rebuild(&rules(t, count), "a larger rules map");
            assert_eq!(engine.ids(&V4.active), ids, "{name}: the maps of the connection stay the active ones");
            assert_eq!(engine.old_banks_in_use(), 0, "{name}: no lookup in an old bank");
            assert!(engine.old_bank_is_a_placeholder(), "{name}: no second set of maps");
            let view = engine.view();
            assert_eq!((view.flows_map_capacity_v4, view.flows_map_old_capacity_v4), (SMALL, 0), "{name}: view = {view:?}");
            std::thread::sleep(Duration::from_millis(500));
            assert!(client.is_running(), "{name}: the connection opened before the rebuild goes on");
        }
        let flows = (engine.coll)().maps[V4.active.flows].keys().expect("read the flows").len();
        assert_eq!(flows, 2, "{name}: the two entries of the connection");
        client.finish().unwrap_or_else(|err| panic!("{name}: the connection opened before the rebuilds: {err}\n{}", backend.logs()));
        // The probe listens where the backend did.
        drop(backend);
        ipv4_probe(t, name);
    });
}

/// An XDP engine of transparent forwards has NAT maps of one entry. A rule
/// that needs sized ones leaves the flow map, and with it the connection,
/// where they are.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_xdp_nat_maps_without_an_entry_move_no_flow() {
    let t = topology();
    let Some(engine) = xdp() else { return };
    let transparent = |i: i64| transparent(&t, i);
    engine.run(&[transparent(0)], "a transparent forward");
    let backend = start_dataplane_perf_backend(&t);
    let client = open_connection(&t);
    let [flows, nat_ports, _] = engine.ids(&V4.active);
    let nat_capacity = || (engine.coll)().maps[V4.active.nat_ports].max_entries() as i64;
    assert_eq!(nat_capacity(), 1, "no NAT maps without a rule for them");

    engine.rebuild(&[transparent(0), transparent(1)], "another transparent forward");
    assert_eq!(engine.ids(&V4.active)[0], flows, "the flow map stays");
    let full_nat = rules(&t, 3).remove(2);
    engine.rebuild(&[transparent(0), transparent(1), full_nat.clone()], "a full NAT forward");
    let ids = engine.ids(&V4.active);
    assert_eq!(ids[0], flows, "the flow map stays");
    assert!(ids[1] != nat_ports && nat_capacity() == SMALL, "NAT maps for the new rule");
    assert_eq!(engine.old_banks_in_use(), 0);
    std::thread::sleep(Duration::from_millis(500));
    assert!(client.is_running(), "the connection opened before the rebuilds goes on");
    client.finish().unwrap_or_else(|err| panic!("the connection opened before the rebuilds: {err}\n{}", backend.logs()));
    drop(backend);
    let observed = run_xdp_fullnat_integration_probe(&t, "tcp", full_nat.in_port, full_nat.out_port);
    assert_eq!(observed, DATAPLANE_PERF_BACKEND_HOST, "the source the backend sees");
}

/// The same on the TC engine, which has one set of maps for all: with larger
/// NAT maps the flow map becomes the old bank, connection included.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_tc_larger_nat_maps_drop_no_connection_without_nat() {
    let t = topology();
    let engine = engine!(KERNEL_ENGINE_TC, KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME, new_tc_kernel_rule_runtime);
    engine.run(&[transparent(&t, 0)], "a transparent forward");
    let backend = start_dataplane_perf_backend(&t);
    let client = open_connection(&t);
    let ids = engine.ids(&V4.active);
    assert!((engine.coll)().maps[V4.active.nat_ports].keys().expect("read the NAT entries").is_empty(), "the connection has no NAT entry");

    (engine.set_limits)(SMALL, LARGE);
    engine.rebuild(&[transparent(&t, 0), transparent(&t, 1)], "larger NAT maps");
    assert_eq!((engine.coll)().maps[V4.active.nat_ports].max_entries() as i64, LARGE);
    assert_eq!((engine.ids(&V4.old), engine.old_banks_in_use()), (ids, V4.old_flag), "the maps of the connection are the old bank");
    std::thread::sleep(Duration::from_millis(500));
    assert!(client.is_running(), "the connection opened before the rebuild goes on");
    client.finish().unwrap_or_else(|err| panic!("the connection opened before the rebuild: {err}\n{}", backend.logs()));
}

/// A pass that finds a flow starts the count of empty passes anew, and each
/// address family is on its own.
#[test]
#[ignore = "root: creates BPF maps"]
fn root_an_old_bank_leaves_use_after_two_empty_passes_in_a_row() {
    let _ = veer_ebpf::features::remove_memlock();
    let Some(mut spec) = empty_spec() else { return };
    let v6 = FAMILY_BANKS[1];
    let state = KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME;
    for (name, map_type) in [(V4.old.flows, MapType::HASH), (v6.old.flows, MapType::HASH), (state, MapType::ARRAY)] {
        let map = MapSpec {
            name: name.into(),
            map_type,
            key_size: 4,
            value_size: 4,
            max_entries: 1,
            flags: 0,
            pinning: PinType::NONE,
            contents: None,
            section: MapSection::Maps,
        };
        spec.maps.insert(name.into(), map);
    }
    let coll = Collection::new(&spec).expect("create the maps");
    let (both, flow) = (V4.old_flag | v6.old_flag, &coll.maps[V4.old.flows]);
    coll.maps[state].put(&0u32, &both).unwrap();
    let mut banks = KernelOldBanks::loaded(both);
    // A pass, with the flow there or not, and the flags after it.
    for (pass, (open, want)) in
        [(true, both), (true, V4.old_flag), (false, V4.old_flag), (true, V4.old_flag), (false, V4.old_flag), (false, 0), (false, 0)].into_iter().enumerate()
    {
        if open {
            flow.put(&7u32, &7u32).unwrap();
        } else {
            let _ = flow.delete(&7u32);
        }
        banks.settle(&coll, state, "test");
        assert_eq!(coll.maps[state].lookup::<u32, u32>(&0).unwrap(), want, "pass {pass}: what the programs see");
        assert_eq!((banks.in_use(V4.old_flag), banks.in_use(v6.old_flag)), (want & V4.old_flag != 0, want & v6.old_flag != 0), "pass {pass}");
    }
}

#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_an_old_bank_goes_out_of_use_after_its_last_connection() {
    on_both_engines(|t, engine| {
        let name = engine.name;
        engine.run(&rules(t, 1), "one rule");
        let backend = start_dataplane_perf_backend(t);
        let client = open_connection(t);
        let ids = engine.ids(&V4.active);

        (engine.set_limits)(LARGE, SMALL);
        engine.rebuild(&rules(t, 2), "larger flow maps");
        assert_eq!(engine.ids(&V4.old), ids, "{name}: the maps of the connection are the old bank");
        assert_eq!(engine.old_banks_in_use(), V4.old_flag, "{name}");
        for _ in 0..3 {
            (engine.maintain)();
        }
        assert_eq!(engine.old_banks_in_use(), V4.old_flag, "{name}: the bank stays in use with its connection");
        let view = engine.view();
        assert_eq!((view.flows_map_capacity_v4, view.flows_map_old_capacity_v4), (LARGE, SMALL), "{name}: view = {view:?}");
        assert!(client.is_running(), "{name}: the connection opened before the rebuild goes on");
        client.finish().unwrap_or_else(|err| panic!("{name}: the connection opened before the rebuild: {err}\n{}", backend.logs()));
        drop(backend);

        // The maintenance reclaims a closed connection some seconds later.
        let deadline = Instant::now() + Duration::from_secs(60);
        while engine.old_banks_in_use() != 0 {
            assert!(Instant::now() < deadline, "{name}: the old bank is still in use a minute after its connection");
            std::thread::sleep(Duration::from_millis(500));
            (engine.maintain)();
        }
        let view = engine.view();
        assert_eq!((view.flows_map_capacity_v4, view.flows_map_old_capacity_v4), (LARGE, 0), "{name}: view = {view:?}");
        ipv4_probe(t, name);

        // The next rebuild keeps the active maps and drops the drained ones.
        let active = engine.ids(&V4.active);
        (engine.set_limits)(LARGE, SMALL);
        engine.rebuild(&rules(t, 3), "after the last connection of the old bank");
        assert_eq!(engine.ids(&V4.active), active, "{name}: the active maps stay");
        assert_eq!(engine.old_banks_in_use(), 0, "{name}");
        assert!(engine.old_bank_is_a_placeholder(), "{name}: the drained maps are gone");
        ipv4_probe(t, name);
    });
}
