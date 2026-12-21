//! Port of the dataplane reconcile of internal/app/procmgr.go:
//! `redistributeWorkers`, `runDataplaneReconcile`,
//! `redistributeWorkersGeneration` (the whole reconcile: rules, ranges,
//! sites and plugin forward rules from the store, the effective network
//! plan, the managed network and IPv6 runtimes, the kernel plan and its
//! reconcile with per-owner fallback, the planner log lines, the userspace
//! assignments and the shared proxy), the debounced requests
//! (`requestRedistributeWorkers`, `requestRedistributeRetry`) and their
//! loop (`redistributeLoop`), and `beginShutdown`/`isShuttingDown`.
//!
//! A reconcile is synchronous and blocks for long (store, netlink, bpf,
//! worker starts): run it on a blocking thread. The loop is a tokio task
//! that hands each reconcile to `spawn_blocking`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::controlplane_reconcile::{is_dataplane_reconcile_superseded, ErrDataplaneReconcileSuperseded};
use crate::dataplane::new_rule_dataplane_planner;
use crate::dataplane_policy::EgressTarget;
use crate::db::{db_get_ranges, db_get_rules, db_get_sites};
use crate::effective_network_plan::{load_effective_network_plan, EffectiveNetworkPlanLoadOptions};
use crate::egress_nat::{build_egress_nat_kernel_candidates_with_snapshot, collect_dynamic_egress_nat_parents_with_snapshot, enabled_egress_nat_ids, WORKER_KIND_EGRESS_NAT};
use crate::ipv6_assignment_runtime::collect_ipv6_assignment_interface_names;
use crate::kernel_capacity::{current_kernel_adaptive_map_profile, effective_kernel_rules_map_limit, kernel_adaptive_map_profile_log_fields, kernel_rules_map_capacity_mode};
use crate::kernel_rule_id::{snapshot_kernel_candidate_rules, stabilize_kernel_candidate_rule_ids};
use crate::kernel_runtime::empty_kernel_rule_stats_snapshot;
use crate::kernel_runtime_pressure::snapshot_kernel_runtime_pressure;
use crate::model::{PluginCatalog, Rule};
use crate::procmgr::{KernelCandidateOwner, ProcessManager, WORKER_KIND_RULE};
use crate::procmgr_assign::build_userspace_assignments;
use crate::procmgr_kernel_plan::{
    apply_kernel_owner_constraints, apply_kernel_owner_fallback_with_metadata, apply_kernel_pressure_policy, build_kernel_candidate_rules_with_reserved_entries,
    collect_kernel_owner_failures, collect_kernel_owner_fallback_metadata, count_active_kernel_candidates, count_enabled_egress_nats, count_enabled_ranges,
    count_enabled_rules, count_kernel_egress_nat_plans, count_kernel_range_plans, count_kernel_rule_plans, filter_active_kernel_candidates,
    format_kernel_planner_summary, log_plan_lines, merge_kernel_engine_name, KernelCandidateRule,
};
use crate::procmgr_kernel_retry_partial::{
    build_transient_egress_nat_retentions, filter_egress_nat_items_excluding_owners, filter_kernel_candidates_excluding_owners, reconcile_incremental_kernel_retry,
    restore_retained_egress_nat_plans, retained_kernel_assignments_from_candidate_groups, sync_kernel_netlink_owner_retry_cooldowns,
    sync_kernel_netlink_owner_retry_failures,
};
use crate::procmgr_managed_network_reload::{build_managed_network_runtime_reload_fingerprint, collect_managed_network_runtime_touched_interfaces, slice_to_managed_network_interface_set};
use crate::plugin_hot_reload::plugin_catalog_config_for_process;
use crate::userspace_listen_scope::{new_userspace_listen_scope, release_shared_site_listen_interfaces, release_userspace_listen_interfaces};

impl ProcessManager {
    /// Go `redistributeWorkers`: a reconcile of a new generation. Blocks.
    pub fn redistribute_workers(&self) {
        self.run_dataplane_reconcile(0);
    }

    /// Go `runDataplaneReconcile`: reconciles `generation` (0: a new one)
    /// unless it was superseded; records the attempt, a failure (with a
    /// retry) or the prepared generation. Blocks.
    pub fn run_dataplane_reconcile(&self, generation: u64) {
        let _serial = self.dataplane_reconcile_mu.lock();
        // Workers, fallbacks and the inventory it leaves may want the
        // monitor's 2 s pass, which an idle monitor would only find later.
        struct WakeMonitor<'a>(&'a ProcessManager);
        impl Drop for WakeMonitor<'_> {
            fn drop(&mut self) {
                self.0.wake_monitor();
            }
        }
        let _wake = WakeMonitor(self);
        let generation = if generation == 0 {
            self.begin_dataplane_reconcile()
        } else {
            let st = self.state.lock();
            if generation != st.reconcile.desired_generation || st.shutting_down {
                return;
            }
            generation
        };
        self.mark_dataplane_reconcile_attempt(generation);
        if let Err(err) = self.redistribute_workers_generation(generation) {
            if is_dataplane_reconcile_superseded(&err) {
                return;
            }
            log::printf!("dataplane reconcile generation {generation} failed: {err:#}");
            self.mark_dataplane_reconcile_failed(generation, Some(&err));
            return;
        }
        self.mark_dataplane_reconcile_prepared(generation);
    }

    /// Go `redistributeWorkersGeneration`. Blocks.
    pub fn redistribute_workers_generation(&self, generation: u64) -> Result<()> {
        let _serial = self.redistribute_mu.lock();
        {
            let st = self.state.lock();
            if generation != st.reconcile.desired_generation || st.shutting_down {
                return Err(ErrDataplaneReconcileSuperseded.into());
            }
        }
        let mut reconcile_errors: Vec<anyhow::Error> = Vec::new();
        let cfg = self.cfg.clone().unwrap_or_default();
        let plugin_cfg = plugin_catalog_config_for_process(Some(self), self.cfg.as_deref());
        let mut plugin_catalog_snapshot: Option<PluginCatalog> = None;
        if plugin_cfg.as_ref().is_some_and(|cfg| cfg.plugins_enabled()) {
            plugin_catalog_snapshot = Some(self.plugin_catalog_with_control_surface(self.cfg.as_deref()));
        }

        let db = self.db.as_ref().ok_or_else(|| anyhow!("load rules: database access is required"))?;
        let mut rules = db_get_rules(db).map_err(|err| anyhow!("load rules: {err:#}"))?;
        let ranges = db_get_ranges(db).map_err(|err| anyhow!("load ranges: {err:#}"))?;
        let sites = db_get_sites(db).map_err(|err| anyhow!("load sites: {err:#}"))?;
        let mut next_synthetic_rule_id = crate::plugin_forward_rule_plan::max_rule_id(&rules) + 1;
        let (plugin_forward_rules, warnings) = crate::plugin_forward_rule_plan::load_plugin_forward_rules_with_catalog(
            db,
            plugin_cfg.as_ref(),
            plugin_catalog_snapshot.as_ref(),
            &rules,
            &sites,
            &ranges,
            &mut next_synthetic_rule_id,
        )
        .map_err(|err| anyhow!("load plugin forward rule plans: {err:#}"))?;
        for warning in &warnings {
            log::printf!("plugin forward rule: {warning}");
        }
        rules.extend(plugin_forward_rules);

        let stabilize = |snapshot| self.stabilize_network_interface_snapshot(snapshot);
        let network_plan = load_effective_network_plan(
            Some(db),
            plugin_cfg.as_ref(),
            EffectiveNetworkPlanLoadOptions { plugin_catalog: plugin_catalog_snapshot.as_ref(), stabilize_interface_snapshot: Some(&stabilize), ..Default::default() },
        )
        .map_err(|err| anyhow!("load effective network plan: {err:#}"))?;
        for warning in &network_plan.warnings.dhc_pv4 {
            log::printf!("plugin dhcpv4: {warning}");
        }
        for warning in &network_plan.warnings.managed_network {
            log::printf!("managed network runtime: {warning}");
        }
        for warning in &network_plan.warnings.egress_nat {
            log::printf!("plugin egress nat: {warning}");
        }
        for warning in &network_plan.warnings.egress_target {
            log::printf!("plugin egress target: {warning}");
        }
        for warning in &network_plan.warnings.i_pv6_assignment {
            log::printf!("plugin ipv6 assignment: {warning}");
        }
        for warning in &network_plan.warnings.i_pv6_resolution {
            log::printf!("managed network runtime: {warning}");
        }
        if let Some(err) = &network_plan.ipv6_resolution_err {
            log::printf!("managed network runtime: {err:#}");
            reconcile_errors.push(anyhow!("resolve managed network IPv6 assignments: {err:#}"));
        }

        let runtime_managed_networks = &network_plan.runtime_managed_networks;
        let managed_network_reservations = &network_plan.reservations;
        let ipv6_assignments = &network_plan.ipv6_assignments;
        let egress_nats = &network_plan.egress_nats;
        let egress_nat_snapshot = &network_plan.interface_snapshot;
        let stable_egress_nat_snapshot = &network_plan.stable_interface_snapshot;
        let managed_network_compiled = &network_plan.managed_compilation;
        let ipv6_assignment_load_err = &network_plan.ipv6_load_err;
        if let Some(err) = ipv6_assignment_load_err {
            log::printf!("load ipv6 assignments: {err:#}");
            reconcile_errors.push(anyhow!("load IPv6 assignments: {err:#}"));
        }
        if network_plan.requires_interface_data {
            if let Some(err) = &egress_nat_snapshot.err {
                log::printf!("managed network runtime: interface inventory unavailable: {err:#}");
                reconcile_errors.push(anyhow!("load interface inventory: {err:#}"));
            }
        }

        let mut managed_runtime_reload_fingerprint = String::new();
        let mut managed_runtime_reconcile_ok = self.managed_network_runtime.is_none();
        if let Some(runtime) = &self.managed_network_runtime {
            match runtime.reconcile(runtime_managed_networks, managed_network_reservations) {
                Err(err) => {
                    log::printf!("managed network runtime reconcile: {err:#}");
                    reconcile_errors.push(anyhow!("managed network runtime reconcile: {err:#}"));
                }
                Ok(()) => managed_runtime_reconcile_ok = true,
            }
        }
        let dynamic_egress_nat_parents = collect_dynamic_egress_nat_parents_with_snapshot(egress_nats, egress_nat_snapshot);
        let ipv6_runtime_plan_ready = ipv6_assignment_load_err.is_none() && network_plan.ipv6_resolution_err.is_none();
        if ipv6_runtime_plan_ready {
            let mut ipv6_runtime_reconcile_ok = self.ipv6_runtime.is_none();
            if let Some(runtime) = &self.ipv6_runtime {
                match runtime.reconcile(ipv6_assignments) {
                    Err(err) => {
                        log::printf!("ipv6 assignment runtime reconcile: {err:#}");
                        reconcile_errors.push(anyhow!("IPv6 assignment runtime reconcile: {err:#}"));
                        ipv6_runtime_reconcile_ok = false;
                    }
                    Ok(()) => ipv6_runtime_reconcile_ok = true,
                }
                if let Some(sweeper) = runtime.as_stale_route_sweeper() {
                    if let Err(err) = sweeper.sweep_stale_routes(runtime_managed_networks, ipv6_assignments) {
                        log::printf!("ipv6 assignment runtime: sweep stale routes: {err:#}");
                    }
                }
            }
            let (mut ipv6_interfaces, ipv6_configured_count) = collect_ipv6_assignment_interface_names(ipv6_assignments);
            ipv6_interfaces.extend(managed_network_compiled.redistribute_ifaces.iter().cloned());
            {
                let mut st = self.state.lock();
                st.managed.ipv6_assignments_configured = ipv6_configured_count > 0 || !managed_network_compiled.redistribute_ifaces.is_empty();
                st.managed.ipv6_assignment_interfaces = ipv6_interfaces;
            }
            if managed_runtime_reconcile_ok && ipv6_runtime_reconcile_ok && egress_nat_snapshot.err.is_none() {
                managed_runtime_reload_fingerprint = build_managed_network_runtime_reload_fingerprint(
                    runtime_managed_networks,
                    managed_network_reservations,
                    ipv6_assignments,
                    egress_nats,
                    &stable_egress_nat_snapshot.infos,
                );
            }
        }

        // The kernel reconcile below applies them.
        if let Some(policy) = self.kernel_runtime.as_deref().and_then(|runtime| runtime.as_policy()) {
            policy.set_egress_targets(network_plan.egress_targets.clone());
        }

        let planner = new_rule_dataplane_planner(self.kernel_runtime.clone(), &cfg.default_engine);
        let configured_kernel_rules_map_limit = self.cfg.as_ref().map_or(0, |cfg| cfg.kernel_rules_map_limit);
        let kernel_runtime = self.kernel_runtime.as_deref();
        let kernel_pressure = snapshot_kernel_runtime_pressure(kernel_runtime);
        let (previous_kernel_rules, previous_kernel_ranges, previous_kernel_egress_nats, previous_egress_nat_plans) = {
            let st = self.state.lock();
            (st.kernel.kernel_rules.clone(), st.kernel.kernel_ranges.clone(), st.kernel.kernel_egress_nats.clone(), st.plans.egress_nat_plans.clone())
        };

        let mut retained_by_engine: BTreeMap<String, Vec<Rule>> = BTreeMap::new();
        let mut retained_kernel_candidates: Vec<KernelCandidateRule> = Vec::new();
        let mut retained_egress_nat_owners: BTreeSet<KernelCandidateOwner> = BTreeSet::new();
        if let Some(runtime) = kernel_runtime {
            if !previous_kernel_egress_nats.is_empty() {
                let current_kernel_assignments = runtime.snapshot_assignments();
                let (retained_groups, retained_owners) = build_transient_egress_nat_retentions(
                    egress_nats,
                    egress_nat_snapshot,
                    stable_egress_nat_snapshot,
                    &previous_kernel_egress_nats,
                    &previous_egress_nat_plans,
                    None,
                    Some(runtime),
                    &current_kernel_assignments,
                );
                if !retained_owners.is_empty() {
                    (retained_by_engine, retained_kernel_candidates) = retained_kernel_assignments_from_candidate_groups(&retained_groups, &current_kernel_assignments)
                        .map_err(|err| anyhow!("kernel dataplane planner: retain transient egress NAT assignments: {err:#}"))?;
                    log::printf!(
                        "kernel dataplane planner: deferring cleanup for {} egress nat owner(s) while interface inventory settles",
                        retained_owners.len()
                    );
                    retained_egress_nat_owners = retained_owners;
                }
            }
        }
        let retained_kernel_entry_count = retained_kernel_candidates.len() as i64;
        let (candidates, mut rule_plans, mut range_plans) =
            build_kernel_candidate_rules_with_reserved_entries(&rules, &ranges, &planner, configured_kernel_rules_map_limit, retained_kernel_entry_count);
        apply_kernel_owner_constraints(&candidates, &mut rule_plans, &mut range_plans);
        apply_kernel_pressure_policy(&kernel_pressure, &candidates, &previous_kernel_rules, &previous_kernel_ranges, &mut rule_plans, &mut range_plans);
        let candidates = self.prewarm_kernel_to_userspace_handoffs(&rules, &ranges, &sites, candidates, &mut rule_plans, &mut range_plans);

        let active_rule_range_kernel_candidate_count = count_active_kernel_candidates(&candidates, &rule_plans, &range_plans, None);
        let max_candidate_rule_id = rules.iter().map(|r| r.id).chain(candidates.iter().map(|c| c.rule.id)).fold(0, i64::max);
        let mut next_synthetic_id = max_candidate_rule_id + 1;
        let planned_egress_nats = filter_egress_nat_items_excluding_owners(egress_nats, &retained_egress_nat_owners);
        let (egress_nat_candidates, mut egress_nat_plans) = build_egress_nat_kernel_candidates_with_snapshot(
            &planned_egress_nats,
            &planner,
            configured_kernel_rules_map_limit,
            retained_kernel_entry_count + active_rule_range_kernel_candidate_count,
            &mut next_synthetic_id,
            egress_nat_snapshot,
        );
        restore_retained_egress_nat_plans(&mut egress_nat_plans, &previous_egress_nat_plans, &retained_egress_nat_owners);
        let mut all_kernel_candidates: Vec<KernelCandidateRule> = Vec::with_capacity(candidates.len() + egress_nat_candidates.len());
        all_kernel_candidates.extend(candidates);
        all_kernel_candidates.extend(egress_nat_candidates);
        let mut previous_kernel_candidates = snapshot_kernel_candidate_rules(kernel_runtime);
        previous_kernel_candidates.extend(retained_kernel_candidates.iter().map(|c| c.rule.clone()));
        stabilize_kernel_candidate_rule_ids(&mut all_kernel_candidates, &previous_kernel_candidates)
            .map_err(|err| anyhow!("kernel dataplane planner: stabilize candidate rule ids: {err:#}"))?;
        let mut active_kernel_candidates = filter_active_kernel_candidates(&all_kernel_candidates, &rule_plans, &range_plans, &egress_nat_plans);
        if let Some(runtime) = kernel_runtime {
            if runtime.as_with_plugin_catalog().is_some() && plugin_catalog_snapshot.is_none() {
                plugin_catalog_snapshot = Some(self.plugin_catalog_with_control_surface(self.cfg.as_deref()));
            }
            loop {
                let reconciled = reconcile_incremental_kernel_retry(runtime, &retained_by_engine, &active_kernel_candidates, plugin_catalog_snapshot.as_ref());
                let (results, reconcile_err) = match reconciled {
                    Ok(results) => (results, None),
                    Err(err) => (Default::default(), Some(err)),
                };
                if let Some(err) = &reconcile_err {
                    if !retained_by_engine.is_empty() {
                        return Err(anyhow!("kernel dataplane planner: retained egress NAT reconcile: {err:#}"));
                    }
                }
                if active_kernel_candidates.is_empty() {
                    break;
                }
                let owner_failures = collect_kernel_owner_failures(&active_kernel_candidates, &results, reconcile_err.as_ref());
                if owner_failures.is_empty() {
                    break;
                }
                let owner_metadata = collect_kernel_owner_fallback_metadata(&active_kernel_candidates, &owner_failures);
                for (owner, reason) in &owner_failures {
                    apply_kernel_owner_fallback_with_metadata(
                        owner,
                        reason,
                        owner_metadata.get(owner).cloned().unwrap_or_default(),
                        &mut rule_plans,
                        &mut range_plans,
                        &mut egress_nat_plans,
                    );
                }
                active_kernel_candidates = filter_active_kernel_candidates(&all_kernel_candidates, &rule_plans, &range_plans, &egress_nat_plans);
                active_kernel_candidates = filter_kernel_candidates_excluding_owners(&active_kernel_candidates, &retained_egress_nat_owners);
            }
        }
        if !retained_kernel_candidates.is_empty() {
            let mut combined = retained_kernel_candidates;
            combined.append(&mut active_kernel_candidates);
            active_kernel_candidates = combined;
        }

        let profile_fields = kernel_adaptive_map_profile_log_fields(&current_kernel_adaptive_map_profile());
        let summary = format_kernel_planner_summary(
            &cfg.default_engine,
            count_enabled_rules(&rules),
            count_enabled_ranges(&ranges),
            count_enabled_egress_nats(egress_nats),
            count_kernel_rule_plans(&rules, &rule_plans),
            count_kernel_range_plans(&ranges, &range_plans),
            count_kernel_egress_nat_plans(egress_nats, &egress_nat_plans),
            active_kernel_candidates.len() as i64,
            effective_kernel_rules_map_limit(configured_kernel_rules_map_limit, active_kernel_candidates.len() as i64),
            kernel_rules_map_capacity_mode(configured_kernel_rules_map_limit),
            &profile_fields,
        );
        let lines = {
            let mut st = self.state.lock();
            let mut lines = st.plans.take_rule_dataplane_plan_logs(&rules, &rule_plans, &cfg.default_engine);
            lines.extend(st.plans.take_range_dataplane_plan_logs(&ranges, &range_plans, &cfg.default_engine));
            lines.extend(st.plans.take_planner_summary(summary));
            lines
        };
        log_plan_lines(&lines);

        let kernel_assignments = kernel_runtime.map(|rt| rt.snapshot_assignments()).unwrap_or_default();
        let mut kernel_applied_rule_engines: BTreeMap<i64, String> = BTreeMap::new();
        let mut kernel_applied_range_engines: BTreeMap<i64, String> = BTreeMap::new();
        let mut kernel_applied_egress_nat_engines: BTreeMap<i64, String> = BTreeMap::new();
        let mut kernel_applied_rules = BTreeMap::new();
        let mut kernel_applied_ranges = BTreeMap::new();
        let mut kernel_applied_egress_nats = BTreeMap::new();
        let mut kernel_flow_owners = BTreeMap::new();
        for candidate in &active_kernel_candidates {
            if candidate.rule.id <= 0 || candidate.rule.id > u32::MAX as i64 {
                continue;
            }
            let engine = crate::config::go_trim_space(kernel_assignments.get(&candidate.rule.id).map(String::as_str).unwrap_or(""));
            if engine.is_empty() {
                continue;
            }
            kernel_flow_owners.insert(candidate.rule.id as u32, candidate.owner.clone());
            let id = candidate.owner.id;
            let (applied, engines) = if candidate.owner.kind == WORKER_KIND_RULE {
                (&mut kernel_applied_rules, &mut kernel_applied_rule_engines)
            } else if candidate.owner.kind == WORKER_KIND_EGRESS_NAT {
                (&mut kernel_applied_egress_nats, &mut kernel_applied_egress_nat_engines)
            } else {
                (&mut kernel_applied_ranges, &mut kernel_applied_range_engines)
            };
            applied.insert(id, true);
            let merged = merge_kernel_engine_name(engines.get(&id).map(String::as_str).unwrap_or(""), engine);
            engines.insert(id, merged);
        }

        // The egress targets as the dataplane took them, for their statistics.
        let egress_targets: Vec<EgressTarget> = kernel_runtime
            .and_then(|runtime| runtime.as_policy())
            .map(|policy| policy.egress_target_statuses().into_iter().map(|status| status.target).collect())
            .unwrap_or_default();

        // The LAN interfaces of the terminal table and the device inventory:
        // the parents of the egress NAT entries the kernel runtime took.
        let device_lan: Vec<String> = {
            let names: std::collections::BTreeSet<String> = egress_nats
                .iter()
                .filter(|item| kernel_applied_egress_nats.contains_key(&item.id))
                .map(|item| crate::config::go_trim_space(&item.parent_interface).to_string())
                .filter(|name| !name.is_empty())
                .collect();
            names.into_iter().collect()
        };
        // Where their uploads leave: the interfaces those entries and the
        // egress targets send to. An entry without one leaves by the route,
        // which no single interface stands for: its name stays empty and
        // no interface of that name paces.
        let device_wan: Vec<String> = {
            let names: std::collections::BTreeSet<String> = egress_nats
                .iter()
                .filter(|item| kernel_applied_egress_nats.contains_key(&item.id))
                .map(|item| crate::config::go_trim_space(&item.out_interface).to_string())
                .chain(egress_targets.iter().map(|target| crate::config::go_trim_space(&target.out_interface).to_string()))
                .collect();
            names.into_iter().collect()
        };
        {
            let mut st = self.state.lock();
            if generation != st.reconcile.desired_generation || st.shutting_down {
                return Err(ErrDataplaneReconcileSuperseded.into());
            }
            st.plans.rule_plans = rule_plans.clone();
            st.plans.range_plans = range_plans.clone();
            st.plans.egress_nat_plans = egress_nat_plans.clone();
            st.plans.enabled_egress_nats = enabled_egress_nat_ids(egress_nats);
            st.managed.managed_network_interfaces = slice_to_managed_network_interface_set(&collect_managed_network_runtime_touched_interfaces(
                runtime_managed_networks,
                ipv6_assignments,
                managed_network_compiled,
            ));
            st.plans.dynamic_egress_nat_parents = dynamic_egress_nat_parents;
            st.managed.managed_runtime_reload_applied_fingerprint = managed_runtime_reload_fingerprint;
            st.kernel.kernel_rules = kernel_applied_rules;
            st.kernel.kernel_ranges = kernel_applied_ranges;
            st.kernel.kernel_egress_nats = kernel_applied_egress_nats;
            st.kernel.kernel_rule_engines = kernel_applied_rule_engines;
            st.kernel.kernel_range_engines = kernel_applied_range_engines;
            st.kernel.kernel_egress_nat_engines = kernel_applied_egress_nat_engines;
            st.kernel.kernel_flow_owners = kernel_flow_owners;
            st.kernel.egress_targets = egress_targets;
            let (rule_stats, range_stats, egress_nat_stats) = st.build_empty_kernel_stats_locked();
            st.kernel_stats.kernel_rule_stats = rule_stats;
            st.kernel_stats.kernel_range_stats = range_stats;
            st.kernel_stats.kernel_egress_nat_stats = egress_nat_stats;
            st.kernel_stats.kernel_stats_snapshot = empty_kernel_rule_stats_snapshot();
            st.kernel_stats.kernel_stats_at = GoTime::default();
            st.kernel_stats.kernel_stats_snapshot_at = GoTime::default();
            st.kernel_stats.kernel_stats_last_duration = GoDuration(0);
            st.kernel_stats.kernel_stats_last_error.clear();
            st.kernel.kernel_maintenance_at = GoTime::now();
            let now = GoTime::now();
            let cooldowns = sync_kernel_netlink_owner_retry_cooldowns(&st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until, &now, &rule_plans, &range_plans, &egress_nat_plans);
            st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until = cooldowns;
            let failures = sync_kernel_netlink_owner_retry_failures(&st.kernel_netlink.kernel_netlink_owner_retry_failures, &rule_plans, &range_plans, &egress_nat_plans);
            st.kernel_netlink.kernel_netlink_owner_retry_failures = failures;
        }

        self.device_inventory.set_egress_lan(&device_lan);
        self.sync_device_table(&device_lan, &device_wan);
        self.sync_receive_steering();

        let (enabled_rules, enabled_ranges, mut rule_assignments, mut range_assignments) =
            build_userspace_assignments(&rules, &ranges, &rule_plans, &range_plans, cfg.max_workers);
        let listen_scope = new_userspace_listen_scope(&rules, &ranges, &sites);
        release_userspace_listen_interfaces(&mut rule_assignments, &mut range_assignments, &listen_scope);
        // Transparent proxy routing before the workers get their config, so
        // the rules are in place before any worker uses IP_TRANSPARENT.
        self.update_transparent_routing(&enabled_rules, &enabled_ranges);
        self.note_panel_relay_forward(&rules, &ranges);

        self.update_shared_proxy(release_shared_site_listen_interfaces(&sites, &listen_scope), generation);
        self.apply_rule_assignments_generation(rule_assignments, generation);
        self.apply_range_assignments_generation(range_assignments, generation);
        if self.kernel_runtime.is_some() {
            self.refresh_kernel_stats_cache_if_needed();
        }
        join_errors(reconcile_errors)
    }

    /// Go `requestRedistributeWorkers`: a full reconcile after `delay`
    /// (the earliest of the pending requests), woken through the loop.
    pub fn request_redistribute_workers(&self, delay: GoDuration) {
        let delay = if delay.0 < 0 { GoDuration(0) } else { delay };
        let due_at = GoTime::now().add(delay);
        {
            let mut st = self.state.lock();
            if st.shutting_down {
                return;
            }
            let r = &mut st.redistribute;
            if !r.redistribute_pending || due_at.before(&r.redistribute_due_at) {
                r.redistribute_due_at = due_at;
            }
            r.redistribute_pending = true;
            r.redistribute_generation = 0;
        }
        self.redistribute_wake.notify_one();
    }

    /// Go `requestRedistributeRetry`: a retry of `generation` after `delay`,
    /// unless a newer generation or a full request is pending.
    pub fn request_redistribute_retry(&self, generation: u64, delay: GoDuration) {
        if generation == 0 {
            return;
        }
        let delay = if delay.0 < 0 { GoDuration(0) } else { delay };
        let due_at = GoTime::now().add(delay);
        {
            let mut st = self.state.lock();
            if st.shutting_down || generation != st.reconcile.desired_generation {
                return;
            }
            let r = &mut st.redistribute;
            if r.redistribute_pending && r.redistribute_generation == 0 {
                return;
            }
            if !r.redistribute_pending || due_at.before(&r.redistribute_due_at) {
                r.redistribute_due_at = due_at;
            }
            r.redistribute_pending = true;
            r.redistribute_generation = generation;
        }
        self.redistribute_wake.notify_one();
    }

    /// Go `redistributeLoop`: runs the pending request once it is due,
    /// until shutdown (a tokio task; each reconcile runs on a blocking
    /// thread).
    pub async fn redistribute_loop(self: Arc<Self>) {
        let _done = CloseOnDrop(&self.redistribute_done);
        loop {
            let (pending, due_at, shutting_down) = {
                let st = self.state.lock();
                (st.redistribute.redistribute_pending, st.redistribute.redistribute_due_at.clone(), st.shutting_down)
            };
            if shutting_down {
                return;
            }
            if !pending {
                tokio::select! {
                    _ = self.shutdown.wait() => return,
                    _ = self.redistribute_wake.notified() => {}
                }
                continue;
            }
            let wait = GoTime::until(&due_at);
            if wait.0 > 0 {
                tokio::select! {
                    _ = self.shutdown.wait() => return,
                    _ = self.redistribute_wake.notified() => continue,
                    _ = tokio::time::sleep(wait.to_std()) => {}
                }
            }
            let generation = {
                let mut st = self.state.lock();
                if st.shutting_down {
                    return;
                }
                let r = &mut st.redistribute;
                if !r.redistribute_pending {
                    continue;
                }
                if !r.redistribute_due_at.is_zero() && GoTime::now().before(&r.redistribute_due_at) {
                    continue;
                }
                r.redistribute_pending = false;
                r.redistribute_due_at = GoTime::default();
                std::mem::take(&mut r.redistribute_generation)
            };
            if self.is_shutting_down() {
                return;
            }
            let pm = self.clone();
            let _ = tokio::task::spawn_blocking(move || pm.run_dataplane_reconcile(generation)).await;
        }
    }

    /// Go `isShuttingDown`.
    pub fn is_shutting_down(&self) -> bool {
        self.state.lock().shutting_down
    }

    /// Go `beginShutdown`: marks the shutdown and closes the shutdown
    /// latch (once).
    pub fn begin_shutdown(&self) {
        {
            let mut st = self.state.lock();
            if st.shutting_down {
                return;
            }
            st.shutting_down = true;
        }
        self.shutdown.close();
        self.wake_monitor();
    }
}

/// Go `errors.Join(errs...)`: nil for none, the messages joined by newlines.
pub fn join_errors(errors: Vec<anyhow::Error>) -> Result<()> {
    if errors.is_empty() {
        return Ok(());
    }
    let text: Vec<String> = errors.iter().map(|err| format!("{err:#}")).collect();
    Err(anyhow!("{}", text.join("\n")))
}

/// Closes a latch when dropped (Go's `defer close(ch)`).
pub(crate) struct CloseOnDrop<'a>(pub &'a crate::procmgr::Latch);

impl Drop for CloseOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[cfg(test)]
mod tests;
