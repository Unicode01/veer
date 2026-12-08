//! Port of internal/app/plugin_hook_capacity.go: admitting whole plugins'
//! hooks within the per-interface tail-call budget and the host-wide stage
//! capacity.
//!
//! Hook limits come from two different places, and only one of them is a
//! real kernel constraint. A packet that walks a plugin chain spends two
//! tail calls per hook, and the kernel allows at most 33 per program run.
//! That bounds the hooks one packet can pass through on one attach point,
//! so it is enforced per interface and attach direction. Hooks bound to
//! different interfaces never stack. The host-wide capacity only reflects
//! how many program slots the dispatcher reserves per stage.

use std::collections::{BTreeMap, HashSet};

use veer_gocompat::fmt::quote;

use crate::config::go_trim_space;

/// Go `pluginHookCapacityLimits`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginHookCapacityLimits {
    pub engine: String,
    /// Hooks one stage can hold host-wide.
    pub stage_capacity: i64,
    /// Hooks of one stage a packet may run on one interface and attach.
    pub interface_stage: i64,
    /// The same bound summed over the stages of one direction.
    pub interface_group: i64,
}

/// Go `pluginHookCapacityHook`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginHookCapacityHook {
    pub hook_id: String,
    pub stage: String,
    /// The direction whose stages share one tail-call budget.
    pub group: String,
    pub attaches: Vec<String>,
    /// The interfaces the hook runs on; empty means every interface.
    pub interfaces: Vec<String>,
}

/// Go `pluginHookCapacityPlugin`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginHookCapacityPlugin {
    pub id: String,
    /// Running plugins are admitted first.
    pub running: bool,
    pub hooks: Vec<PluginHookCapacityHook>,
}

/// Go `pluginHookCapacityScope` (ordered by attach, then interface, the
/// order `violation` checks them in).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Scope {
    attach: String,
    interface: String,
}

#[derive(Debug, Clone, Default)]
struct Counts {
    stage: BTreeMap<String, i64>,
    group: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Default)]
struct State {
    total: BTreeMap<String, i64>,
    scopes: BTreeMap<Scope, Counts>,
}

impl State {
    fn add(&mut self, hook: &PluginHookCapacityHook) {
        *self.total.entry(hook.stage.clone()).or_default() += 1;
        for attach in &hook.attaches {
            let wildcard = [String::new()];
            let names: &[String] = if hook.interfaces.is_empty() { &wildcard } else { &hook.interfaces };
            for name in names {
                let counts = self.scopes.entry(Scope { attach: attach.clone(), interface: name.clone() }).or_default();
                *counts.stage.entry(hook.stage.clone()).or_default() += 1;
                *counts.group.entry(hook.group.clone()).or_default() += 1;
            }
        }
    }

    /// Go `violation`: the first limit the state exceeds. A packet on
    /// interface X runs the hooks bound to X plus every hook bound to all
    /// interfaces, so each named scope is checked with the wildcard scope
    /// of its attach.
    fn violation(&self, limits: &PluginHookCapacityLimits) -> String {
        for (stage, &count) in &self.total {
            if limits.stage_capacity > 0 && count > limits.stage_capacity {
                return format!("{} {stage} stage is full: {count} hooks host-wide, capacity {}", limits.engine, limits.stage_capacity);
            }
        }
        for (key, counts) in &self.scopes {
            let mut effective = counts.clone();
            if !key.interface.is_empty() {
                if let Some(wildcard) = self.scopes.get(&Scope { attach: key.attach.clone(), interface: String::new() }) {
                    for (stage, value) in &wildcard.stage {
                        *effective.stage.entry(stage.clone()).or_default() += value;
                    }
                    for (group, value) in &wildcard.group {
                        *effective.group.entry(group.clone()).or_default() += value;
                    }
                }
            }
            let label = if key.interface.is_empty() { "every interface".to_string() } else { format!("interface {}", quote(&key.interface)) };
            for (stage, &count) in &effective.stage {
                if limits.interface_stage > 0 && count > limits.interface_stage {
                    return format!(
                        "{} {label} {} would run {count} {stage} hooks per packet, limit {} per interface",
                        limits.engine, key.attach, limits.interface_stage
                    );
                }
            }
            for (group, &count) in &effective.group {
                if limits.interface_group > 0 && count > limits.interface_group {
                    return format!(
                        "{} {label} {} would run {count} {group} hooks per packet, limit {} per interface",
                        limits.engine, key.attach, limits.interface_group
                    );
                }
            }
        }
        String::new()
    }
}

/// Go `admitPluginHooksByCapacity`: admits whole plugins until a limit
/// would be exceeded and returns a rejection message for each plugin that
/// did not fit. Running plugins are considered first and the rest keep
/// their given order.
pub fn admit_plugin_hooks_by_capacity(plugins: &[PluginHookCapacityPlugin], limits: &PluginHookCapacityLimits) -> BTreeMap<String, String> {
    let mut ordered: Vec<&PluginHookCapacityPlugin> = plugins.iter().collect();
    // Go sort.SliceStable(running before not running).
    ordered.sort_by_key(|plugin| !plugin.running);
    let mut state = State::default();
    let mut rejected = BTreeMap::new();
    for plugin in ordered {
        let mut candidate = state.clone();
        for hook in &plugin.hooks {
            candidate.add(hook);
        }
        let reason = candidate.violation(limits);
        if !reason.is_empty() {
            rejected.insert(plugin.id.clone(), format!("{reason}; other plugins keep running"));
            continue;
        }
        state = candidate;
    }
    rejected
}

/// Go `normalizePluginHookCapacityInterfaces`.
pub fn normalize_plugin_hook_capacity_interfaces(names: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(names.len());
    let mut seen = HashSet::new();
    for name in names {
        let name = go_trim_space(name);
        if name.is_empty() || !seen.insert(name.to_string()) {
            continue;
        }
        out.push(name.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> PluginHookCapacityLimits {
        PluginHookCapacityLimits { engine: "tc".into(), stage_capacity: 32, interface_stage: 8, interface_group: 14 }
    }

    fn plugin(id: &str, running: bool, hooks: Vec<PluginHookCapacityHook>) -> PluginHookCapacityPlugin {
        PluginHookCapacityPlugin { id: id.into(), running, hooks }
    }

    fn hook(stage: &str, group: &str, interfaces: &[&str]) -> PluginHookCapacityHook {
        PluginHookCapacityHook {
            hook_id: stage.into(),
            stage: stage.into(),
            group: group.into(),
            attaches: vec!["ingress".into()],
            interfaces: interfaces.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn counts_per_interface() {
        let plugins: Vec<_> =
            (0..12).map(|i| plugin(&format!("p{i:02}"), false, vec![hook("pre_forward", "forward", &[&format!("eth{i}")])])).collect();
        let rejected = admit_plugin_hooks_by_capacity(&plugins, &limits());
        assert!(rejected.is_empty(), "hooks on separate interfaces were rejected: {rejected:?}");
    }

    #[test]
    fn rejects_only_the_plugin_that_does_not_fit() {
        let plugins: Vec<_> = (0..9).map(|i| plugin(&format!("p{i:02}"), false, vec![hook("pre_forward", "forward", &[])])).collect();
        let rejected = admit_plugin_hooks_by_capacity(&plugins, &limits());
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        let message = &rejected["p08"];
        assert!(message.contains("limit 8 per interface") && message.contains("other plugins keep running"), "{message}");
    }

    #[test]
    fn keeps_running_plugins() {
        let mut plugins = vec![plugin("newcomer", false, vec![hook("pre_forward", "forward", &["eth0"])])];
        for i in 0..8 {
            plugins.push(plugin(&format!("running{i}"), true, vec![hook("pre_forward", "forward", &["eth0"])]));
        }
        let rejected = admit_plugin_hooks_by_capacity(&plugins, &limits());
        assert_eq!(rejected.keys().collect::<Vec<_>>(), ["newcomer"]);
    }

    #[test]
    fn adds_wildcard_hooks_to_every_interface() {
        let mut plugins: Vec<_> = (0..7).map(|i| plugin(&format!("global{i}"), false, vec![hook("pre_forward", "forward", &[])])).collect();
        plugins.push(plugin("eth0-a", false, vec![hook("pre_forward", "forward", &["eth0"])]));
        plugins.push(plugin("eth0-b", false, vec![hook("pre_forward", "forward", &["eth0"])]));
        plugins.push(plugin("eth1-a", false, vec![hook("pre_forward", "forward", &["eth1"])]));
        let rejected = admit_plugin_hooks_by_capacity(&plugins, &limits());
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        assert!(rejected["eth0-b"].contains("interface \"eth0\""), "{rejected:?}");
    }

    #[test]
    fn bounds_hooks_per_direction() {
        let stages = ["pre_forward", "post_lookup", "post_apply"];
        let plugins: Vec<_> =
            (0..15).map(|i| plugin(&format!("p{i:02}"), false, vec![hook(stages[i % 3], "forward", &["eth0"])])).collect();
        let rejected = admit_plugin_hooks_by_capacity(&plugins, &limits());
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        assert!(rejected["p14"].contains("15 forward hooks"), "{rejected:?}");
        let mut fourteen = plugins[..14].to_vec();
        fourteen.push(plugin("reply", false, vec![hook("pre_reply", "reply", &["eth0"])]));
        let rejected = admit_plugin_hooks_by_capacity(&fourteen, &limits());
        assert!(rejected.is_empty(), "reply hooks share the forward budget: {rejected:?}");
    }

    #[test]
    fn enforces_host_stage_capacity() {
        let plugins: Vec<_> =
            (0..33).map(|i| plugin(&format!("p{i:02}"), false, vec![hook("pre_forward", "forward", &[&format!("eth{i}")])])).collect();
        let rejected = admit_plugin_hooks_by_capacity(&plugins, &limits());
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        assert!(rejected["p32"].contains("capacity 32"), "{rejected:?}");
    }

    #[test]
    fn admits_or_rejects_whole_plugins() {
        let mut plugins: Vec<_> = (0..7).map(|i| plugin(&format!("p{i:02}"), false, vec![hook("pre_forward", "forward", &["eth0"])])).collect();
        plugins.push(plugin("pair", false, vec![hook("pre_forward", "forward", &["eth0"]), hook("pre_forward", "forward", &["eth0"])]));
        let rejected = admit_plugin_hooks_by_capacity(&plugins, &limits());
        assert_eq!(rejected.keys().collect::<Vec<_>>(), ["pair"]);
    }

    #[test]
    fn counts_each_attach_separately() {
        let mut plugins = Vec::new();
        for i in 0..8 {
            plugins.push(plugin(&format!("in{i}"), false, vec![hook("pre_forward", "forward", &["eth0"])]));
            let mut egress = hook("pre_forward", "forward", &["eth0"]);
            egress.attaches = vec!["egress".into()];
            plugins.push(plugin(&format!("out{i}"), false, vec![egress]));
        }
        let rejected = admit_plugin_hooks_by_capacity(&plugins, &limits());
        assert!(rejected.is_empty(), "ingress and egress hooks share a budget: {rejected:?}");
    }
}
