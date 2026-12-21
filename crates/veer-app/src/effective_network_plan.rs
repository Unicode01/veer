//! Port of internal/app/effective_network_plan.go: everything the managed
//! network runtime applies, loaded in one pass: the stored managed
//! networks and reservations with the plugins' DHCPv4 plans, the explicit
//! and generated IPv6 assignments (resolved against the host's current
//! prefixes), and the explicit, managed and plugin egress NATs with their
//! protocol subsets.
//!
//! It blocks (store, netlink): call it on a blocking thread.
//!
//! A build without the `managed-net` feature plans no managed network,
//! reservation or IPv6 assignment: what the store holds of them stays there.

use anyhow::{anyhow, Result};

use crate::db::{db_get_egress_nats, db_get_ipv6_assignments, db_get_managed_network_reservations, db_get_managed_networks, SqlRuleStore};
use crate::egress_nat::{compile_egress_nat_subsets, load_egress_nat_interface_snapshot, normalize_egress_nat_items_with_snapshot, EgressNATInterfaceSnapshot};
use crate::host_network::build_host_network_interface_map;
use crate::ipv6_assignment::{load_ipv6_assignment_host_network_interfaces, resolve_ipv6_assignments_for_current_host};
use crate::managed_network_runtime::{compile_managed_network_runtime, ManagedNetworkRuntimeCompilation};
use crate::model::{Config, EgressNAT, IPv6Assignment, ManagedNetwork, ManagedNetworkReservation, PluginCatalog};

pub use pending::*;

/// Go `effectiveNetworkPlanWarnings`.
#[derive(Debug, Clone, Default)]
pub struct EffectiveNetworkPlanWarnings {
    pub dhc_pv4: Vec<String>,
    pub managed_network: Vec<String>,
    pub egress_nat: Vec<String>,
    pub egress_target: Vec<String>,
    pub i_pv6_assignment: Vec<String>,
    pub i_pv6_resolution: Vec<String>,
}

/// Go `effectiveNetworkPlan`. The load errors are shared so the plan stays
/// cloneable.
#[derive(Debug, Clone, Default)]
pub struct EffectiveNetworkPlan {
    pub managed_networks: Vec<ManagedNetwork>,
    pub reservations: Vec<ManagedNetworkReservation>,
    pub runtime_managed_networks: Vec<ManagedNetwork>,
    pub explicit_ipv6_assignments: Vec<IPv6Assignment>,
    pub ipv6_assignments: Vec<IPv6Assignment>,
    pub explicit_egress_nats: Vec<EgressNAT>,
    pub synthetic_egress_nats: Vec<EgressNAT>,
    pub egress_nats: Vec<EgressNAT>,
    /// The egress targets of plugins (crate::dataplane_policy).
    pub egress_targets: Vec<crate::dataplane_policy::EgressTarget>,
    pub managed_compilation: ManagedNetworkRuntimeCompilation,
    pub interface_snapshot: EgressNATInterfaceSnapshot,
    pub stable_interface_snapshot: EgressNATInterfaceSnapshot,
    pub warnings: EffectiveNetworkPlanWarnings,
    pub ipv6_load_err: Option<std::sync::Arc<anyhow::Error>>,
    pub ipv6_resolution_err: Option<std::sync::Arc<anyhow::Error>>,
    pub requires_interface_data: bool,
}

/// Go `effectiveNetworkPlanLoadOptions`.
#[derive(Default)]
pub struct EffectiveNetworkPlanLoadOptions<'a> {
    pub load_ipv6_assignments: Option<&'a dyn Fn(&dyn SqlRuleStore) -> Result<Vec<IPv6Assignment>>>,
    pub force_interface_snapshot: bool,
    pub plugin_catalog: Option<&'a PluginCatalog>,
    pub stabilize_interface_snapshot: Option<&'a dyn Fn(EgressNATInterfaceSnapshot) -> EgressNATInterfaceSnapshot>,
}

/// Go `loadEffectiveNetworkPlan`.
pub fn load_effective_network_plan(db: Option<&dyn SqlRuleStore>, cfg: Option<&Config>, options: EffectiveNetworkPlanLoadOptions<'_>) -> Result<EffectiveNetworkPlan> {
    let mut plan = EffectiveNetworkPlan::default();
    let Some(db) = db else {
        return Err(anyhow!("database access is required"));
    };
    let managed = crate::edition::MANAGED_NET;
    let managed_networks = if managed { db_get_managed_networks(db).map_err(|err| anyhow!("load managed networks: {err:#}"))? } else { Vec::new() };
    plan.managed_networks = managed_networks.clone();
    if managed {
        plan.reservations = db_get_managed_network_reservations(db).map_err(|err| anyhow!("load managed network reservations: {err:#}"))?;
    }

    let dhcpv4_records = if managed {
        load_active_plugin_dhcpv4_plan_records_with_catalog(db, cfg, options.plugin_catalog).map_err(|err| anyhow!("load plugin dhcpv4 plans: {err:#}"))?
    } else {
        Vec::new()
    };
    let (plugin_networks, plugin_reservations, warnings) = compile_plugin_dhcpv4_plans_and_reservations_with_warnings(&dhcpv4_records, &managed_networks);
    plan.warnings.dhc_pv4 = warnings;
    plan.runtime_managed_networks = managed_networks.iter().cloned().chain(plugin_networks).collect();
    plan.reservations.extend(plugin_reservations);

    let explicit_egress_nats = db_get_egress_nats(db).map_err(|err| anyhow!("load egress nats: {err:#}"))?;
    let egress_nat_records =
        load_active_plugin_egress_nat_plan_records_with_catalog(db, cfg, options.plugin_catalog).map_err(|err| anyhow!("load plugin egress nat plans: {err:#}"))?;
    let ipv6_records = if managed {
        load_active_plugin_ipv6_assignment_plan_records_with_catalog(db, cfg, options.plugin_catalog)
            .map_err(|err| anyhow!("load plugin ipv6 assignment plans: {err:#}"))?
    } else {
        Vec::new()
    };

    let loaded = match options.load_ipv6_assignments {
        _ if !managed => Ok(Vec::new()),
        Some(load) => load(db),
        None => db_get_ipv6_assignments(db),
    };
    match loaded {
        Ok(items) => plan.explicit_ipv6_assignments = items,
        Err(err) => plan.ipv6_load_err = Some(std::sync::Arc::new(err)),
    }

    let needs_interface_snapshot =
        options.force_interface_snapshot || !explicit_egress_nats.is_empty() || !managed_networks.is_empty() || !egress_nat_records.is_empty();
    plan.requires_interface_data = !managed_networks.is_empty() || !egress_nat_records.is_empty();
    if needs_interface_snapshot {
        plan.interface_snapshot = load_egress_nat_interface_snapshot();
        plan.stable_interface_snapshot = match options.stabilize_interface_snapshot {
            Some(stabilize) => stabilize(plan.interface_snapshot.clone()),
            None => plan.interface_snapshot.clone(),
        };
    }
    plan.explicit_egress_nats = normalize_egress_nat_items_with_snapshot(explicit_egress_nats, &plan.stable_interface_snapshot);
    if managed {
        plan.managed_compilation =
            compile_managed_network_runtime(&managed_networks, &plan.explicit_ipv6_assignments, &plan.explicit_egress_nats, &plan.stable_interface_snapshot.infos);
    }
    plan.warnings.managed_network = plan.managed_compilation.warnings.clone();

    plan.ipv6_assignments = plan.explicit_ipv6_assignments.iter().cloned().chain(plan.managed_compilation.ipv6_assignments.iter().cloned()).collect();
    if !ipv6_records.is_empty() {
        let (plugin_ipv6, plugin_warnings) = compile_plugin_ipv6_assignment_plans_with_warnings(&ipv6_records, &plan.ipv6_assignments);
        plan.warnings.i_pv6_assignment = plugin_warnings;
        plan.ipv6_assignments.extend(plugin_ipv6);
    }
    if !plan.ipv6_assignments.is_empty() {
        match load_ipv6_assignment_host_network_interfaces() {
            Err(err) => plan.ipv6_resolution_err = Some(std::sync::Arc::new(anyhow!("load host interfaces for ipv6 resolution: {err:#}"))),
            Ok(host_ifaces) => {
                let (resolved, warnings) = resolve_ipv6_assignments_for_current_host(&plan.ipv6_assignments, &build_host_network_interface_map(&host_ifaces));
                plan.ipv6_assignments = resolved;
                plan.warnings.i_pv6_resolution = warnings;
            }
        }
    }

    plan.synthetic_egress_nats = plan.managed_compilation.egress_nats.clone();
    if !egress_nat_records.is_empty() {
        let existing: Vec<EgressNAT> = plan.explicit_egress_nats.iter().chain(plan.synthetic_egress_nats.iter()).cloned().collect();
        let (plugin_egress_nats, plugin_warnings) = compile_plugin_egress_nat_plans_with_warnings(&egress_nat_records, &existing, &plan.stable_interface_snapshot);
        plan.warnings.egress_nat = plugin_warnings;
        plan.synthetic_egress_nats.extend(plugin_egress_nats);
    }
    let egress_nats: Vec<EgressNAT> = plan.explicit_egress_nats.iter().chain(plan.synthetic_egress_nats.iter()).cloned().collect();
    plan.egress_nats = compile_egress_nat_subsets(egress_nats, &plan.stable_interface_snapshot);
    let egress_target_records = crate::dataplane_policy::load_active_plugin_egress_target_plan_records_with_catalog(db, cfg, options.plugin_catalog)
        .map_err(|err| anyhow!("load plugin egress target plans: {err:#}"))?;
    (plan.egress_targets, plan.warnings.egress_target) = crate::dataplane_policy::compile_egress_target_plans(&egress_target_records);
    Ok(plan)
}

/// Items of other groups' files this module uses: the plugin plan loaders
/// and compilers (group 3c-10).
pub mod pending {
    pub use crate::plugin_dhcpv4_plan::{compile_plugin_dhcpv4_plans_and_reservations_with_warnings, load_active_plugin_dhcpv4_plan_records_with_catalog};
    pub use crate::plugin_egress_nat_plan::{compile_plugin_egress_nat_plans_with_warnings, load_active_plugin_egress_nat_plan_records_with_catalog};
    pub use crate::plugin_ipv6_assignment_plan::{compile_plugin_ipv6_assignment_plans_with_warnings, load_active_plugin_ipv6_assignment_plan_records_with_catalog};
}
