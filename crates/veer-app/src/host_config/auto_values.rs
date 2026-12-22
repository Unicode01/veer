//! What the settings left to Veer (`auto`, or 0) stand for on this host now,
//! which the Settings page shows beside "Auto" (not in Go). A loaded kernel
//! engine says what it uses: its maps follow the rules and the connections,
//! the TCP idle timeout how full they are. Without one, or while the daemon
//! still runs with a number the file no longer has, it is what a start
//! with the file begins with.

use veer_gocompat::json::GoValue;
use veer_sys::kernelcap::capacity::effective_rules_map_limit_for_profile;

use crate::config::KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_AUTO_SECONDS;
use crate::dataplane::{RULE_ENGINE_KERNEL, RULE_ENGINE_USERSPACE};
use crate::edition;
use crate::kernel_capacity::{current_kernel_adaptive_map_profile, effective_kernel_flows_map_limit, effective_kernel_nat_map_limit, kernel_map_is_placeholder};
use crate::model::{Config, KernelEngineRuntimeView, KernelRuntimeResponse};
use crate::procmgr_assign::userspace_worker_total;

pub struct AutoValues<'a> {
    /// The config the daemon started with, and the one of the file.
    started: &'a Config,
    file: &'a Config,
    kernel: Option<&'a KernelRuntimeResponse>,
}

impl<'a> AutoValues<'a> {
    /// `kernel`: the running daemon's kernel dataplane, None without a
    /// daemon.
    pub fn new(started: &'a Config, file: &'a Config, kernel: Option<&'a KernelRuntimeResponse>) -> AutoValues<'a> {
        AutoValues { started, file, kernel }
    }

    /// What automatic means for `key`; None for a setting without it, or
    /// when nothing would forward.
    pub fn of(&self, key: &str) -> Option<GoValue> {
        let number = match key {
            "default_engine" => return self.engine_name().map(GoValue::from),
            "max_workers" => userspace_worker_total(0),
            "kernel_rules_map_limit" => self.rules(),
            "kernel_flows_map_limit" => self.flows(),
            "kernel_nat_ports_map_limit" => self.nat(),
            "kernel_tcp_established_idle_timeout_seconds" => self.tcp_idle_timeout(),
            _ => return None,
        };
        Some(GoValue::Int(number))
    }

    /// Where a rule goes that the kernel can carry (RuleDataplanePlanner).
    fn engine_name(&self) -> Option<&'static str> {
        if self.kernel?.available {
            return Some(RULE_ENGINE_KERNEL);
        }
        edition::USERSPACE_FORWARD.then_some(RULE_ENGINE_USERSPACE)
    }

    /// The loaded engine that has rules, the first in order when both or
    /// neither do.
    fn engine(&self) -> Option<&'a KernelEngineRuntimeView> {
        let engines = self.kernel?.engines.as_slice();
        engines.iter().find(|engine| engine.loaded && engine.active_entries > 0).or_else(|| engines.iter().find(|engine| engine.loaded))
    }

    /// `read` from the loaded engine, when the daemon runs with automatic
    /// (`started` 0) for it too.
    fn running(&self, started: i64, read: impl Fn(&KernelEngineRuntimeView) -> i64) -> Option<i64> {
        if started != 0 {
            return None;
        }
        self.engine().map(read).filter(|value| *value > 0)
    }

    /// A map's size in the loaded engine: a limit is for each family, and
    /// the maps of a family or a NAT without rules are placeholders.
    fn map_size(&self, started: i64, read: impl Fn(&KernelEngineRuntimeView) -> (i64, i64)) -> Option<i64> {
        self.running(started, |engine| {
            let (v4, v6) = read(engine);
            v4.max(v6)
        })
        .filter(|size| !kernel_map_is_placeholder(*size as u32))
    }

    fn rules(&self) -> i64 {
        self.map_size(self.started.kernel_rules_map_limit, |engine| (engine.rules_map_capacity_v4, engine.rules_map_capacity_v6))
            .unwrap_or_else(|| effective_rules_map_limit_for_profile(0, 0, current_kernel_adaptive_map_profile()))
    }

    fn flows(&self) -> i64 {
        self.map_size(self.started.kernel_flows_map_limit, |engine| (engine.flows_map_capacity_v4, engine.flows_map_capacity_v6))
            .unwrap_or_else(|| effective_kernel_flows_map_limit(0, 0))
    }

    fn nat(&self) -> i64 {
        self.map_size(self.started.kernel_nat_map_limit, |engine| (engine.nat_map_capacity_v4, engine.nat_map_capacity_v6)).unwrap_or_else(|| {
            let flows = if self.file.kernel_flows_map_limit > 0 { self.file.kernel_flows_map_limit } else { self.flows() };
            effective_kernel_nat_map_limit(0, flows, 0)
        })
    }

    fn tcp_idle_timeout(&self) -> i64 {
        self.running(self.started.kernel_tcp_established_idle_timeout_seconds, |engine| engine.tcp_established_idle_timeout_seconds)
            .unwrap_or(KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_AUTO_SECONDS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_config::{fields, Kind};
    use crate::kernel_capacity::{kernel_adaptive_map_profile_for_total_memory, with_kernel_adaptive_map_profile_for_test, KernelAdaptiveMapProfile};

    fn engine(name: &str, active_entries: i64) -> KernelEngineRuntimeView {
        KernelEngineRuntimeView {
            name: name.into(),
            loaded: true,
            active_entries,
            // The sums of both families, which no limit is about.
            rules_map_capacity: 65537,
            flows_map_capacity: 524289,
            nat_map_capacity: 262145,
            rules_map_capacity_v4: 65536,
            rules_map_capacity_v6: 1,
            flows_map_capacity_v4: 524288,
            flows_map_capacity_v6: 1,
            nat_map_capacity_v4: 262144,
            nat_map_capacity_v6: 1,
            tcp_established_idle_timeout_seconds: 21600,
            ..Default::default()
        }
    }

    fn kernel(engines: Vec<KernelEngineRuntimeView>) -> KernelRuntimeResponse {
        KernelRuntimeResponse { available: true, engines: engines.into(), ..Default::default() }
    }

    const NUMBERS: [&str; 4] = ["kernel_rules_map_limit", "kernel_flows_map_limit", "kernel_nat_ports_map_limit", "kernel_tcp_established_idle_timeout_seconds"];

    fn numbers(values: &AutoValues) -> [i64; 4] {
        NUMBERS.map(|key| crate::host_config::number(&values.of(key).unwrap()).unwrap())
    }

    /// Runs `f` on a host with 4 GiB of memory.
    fn on_4_gib<R>(f: impl FnOnce() -> R) -> R {
        with_kernel_adaptive_map_profile_for_test(kernel_adaptive_map_profile_for_total_memory(4 << 30), f)
    }

    #[test]
    fn every_setting_with_an_automatic_choice_says_what_it_is_now() {
        let cfg = Config::default();
        let kernel = kernel(Vec::new());
        let values = AutoValues::new(&cfg, &cfg, Some(&kernel));
        let mut automatic = 0;
        for field in fields() {
            let auto = matches!(field.kind, Kind::Int { auto: true, .. } | Kind::Choice(_, "auto"));
            automatic += usize::from(auto);
            assert_eq!(values.of(&field.key).is_some(), auto, "{}", field.key);
        }
        assert_eq!(automatic, 6);
    }

    #[test]
    fn a_loaded_engine_says_what_it_uses() {
        let cfg = Config::default();
        // The engine that has the rules, not the first one.
        let idle = KernelEngineRuntimeView { flows_map_capacity_v4: 16384, ..engine("xdp", 0) };
        let state = kernel(vec![idle.clone(), engine("tc", 3)]);
        assert_eq!(numbers(&AutoValues::new(&cfg, &cfg, Some(&state))), [65536, 524288, 262144, 21600]);
        let state = kernel(vec![KernelEngineRuntimeView { loaded: false, ..engine("tc", 0) }, idle]);
        assert_eq!(numbers(&AutoValues::new(&cfg, &cfg, Some(&state)))[1], 16384);
        // IPv6 rules alone.
        let v6 = KernelEngineRuntimeView { rules_map_capacity_v4: 16384, rules_map_capacity_v6: 32768, ..engine("tc", 1) };
        assert_eq!(numbers(&AutoValues::new(&cfg, &cfg, Some(&kernel(vec![v6]))))[0], 32768);
    }

    #[test]
    fn without_an_engine_it_is_what_a_start_begins_with() {
        let cfg = Config::default();
        on_4_gib(|| {
            assert_eq!(numbers(&AutoValues::new(&cfg, &cfg, None)), [16384, 131072, 65536, 86400]);
            assert_eq!(numbers(&AutoValues::new(&cfg, &cfg, Some(&kernel(Vec::new())))), [16384, 131072, 65536, 86400]);
            // An engine that translates no addresses has a placeholder for a NAT map.
            let plain = KernelEngineRuntimeView { nat_map_capacity_v4: 1, ..engine("tc", 1) };
            assert_eq!(numbers(&AutoValues::new(&cfg, &cfg, Some(&kernel(vec![plain]))))[2], 131072, "at most what the flow map starts with");
        });
        // Maps that take memory per connection start at their largest size.
        let on_demand = KernelAdaptiveMapProfile { on_demand: true, ..kernel_adaptive_map_profile_for_total_memory(4 << 30) };
        with_kernel_adaptive_map_profile_for_test(on_demand, || {
            assert_eq!(numbers(&AutoValues::new(&cfg, &cfg, None)), [16384, 524288, 262144, 86400]);
        });
    }

    #[test]
    fn a_number_the_daemon_still_runs_with_is_not_the_automatic_one() {
        let fixed = Config {
            kernel_rules_map_limit: 1000,
            kernel_flows_map_limit: 2000,
            kernel_nat_map_limit: 3000,
            kernel_tcp_established_idle_timeout_seconds: 21600,
            ..Default::default()
        };
        let auto = Config::default();
        let running = KernelEngineRuntimeView { rules_map_capacity_v4: 1000, flows_map_capacity_v4: 2000, nat_map_capacity_v4: 3000, ..engine("tc", 1) };
        let state = kernel(vec![running]);
        on_4_gib(|| {
            assert_eq!(numbers(&AutoValues::new(&fixed, &auto, Some(&state))), [16384, 131072, 65536, 86400]);
            // The NAT ports follow the connection limit of the file.
            let flows = Config { kernel_flows_map_limit: 8192, ..Default::default() };
            assert_eq!(numbers(&AutoValues::new(&fixed, &flows, Some(&state)))[2], 4096);
        });
    }

    #[test]
    fn rules_go_to_the_kernel_when_it_can_take_them() {
        let cfg = Config::default();
        let of = |kernel: Option<&KernelRuntimeResponse>| AutoValues::new(&cfg, &cfg, kernel).of("default_engine");
        assert_eq!(of(Some(&kernel(Vec::new()))), Some(GoValue::from("kernel")));
        let off = KernelRuntimeResponse { available: false, ..Default::default() };
        assert_eq!(of(Some(&off)), edition::USERSPACE_FORWARD.then(|| GoValue::from("userspace")));
        assert_eq!(of(None), None);
    }
}
