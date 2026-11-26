//! Port of internal/app/plugin_hook_order.go: the `before`/`after`
//! references of hooks and the order they produce within each stage.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::GoSlice;

use crate::config::go_trim_space;
use crate::plugin_manifest::pending::{plugin_id_matches};
use crate::plugin_manifest::trim_lower;

pub const PLUGIN_HOOK_ORDER_REFERENCE_LIMIT: usize = 32;

/// Go `pluginHookOrderNode`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginHookOrderNode {
    pub plugin_id: String,
    pub hook_id: String,
    pub stage: String,
    pub priority: i64,
    pub before: Vec<String>,
    pub after: Vec<String>,
}

/// Go `pluginHookOrderKey`.
pub fn plugin_hook_order_key(plugin_id: &str, hook_id: &str) -> String {
    format!("{plugin_id}/{hook_id}")
}

/// Go `normalizePluginHookOrderReferences`.
pub fn normalize_plugin_hook_order_references(values: &[String], label: &str) -> Result<GoSlice<String>> {
    if values.is_empty() {
        return Ok(GoSlice::nil());
    }
    if values.len() > PLUGIN_HOOK_ORDER_REFERENCE_LIMIT {
        return Err(anyhow!("{label} exceeds the limit of {PLUGIN_HOOK_ORDER_REFERENCE_LIMIT}"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let value = trim_lower(value);
        let parts: Vec<&str> = value.split('/').map(go_trim_space).collect();
        if parts.len() != 2 || !plugin_id_matches(parts[0]) || !plugin_id_matches(parts[1]) {
            return Err(anyhow!("{label} reference {} must use plugin_id/hook_id", quote(&value)));
        }
        let key = plugin_hook_order_key(parts[0], parts[1]);
        if seen.insert(key.clone()) {
            out.push(key);
        }
    }
    out.sort();
    Ok(GoSlice::from_vec(out))
}

/// Go `validatePluginHookOrderReferenceSets`.
pub fn validate_plugin_hook_order_reference_sets(before: &[String], after: &[String]) -> Result<()> {
    let seen: HashSet<&String> = before.iter().collect();
    if let Some(value) = after.iter().find(|value| seen.contains(value)) {
        return Err(anyhow!("hook cannot declare {value} in both before and after"));
    }
    Ok(())
}

/// Go `resolvePluginHookOrder`: the position of every hook within its
/// stage (key `plugin/hook`), or the plugins whose ordering is invalid with
/// the reason. Both are `None` for no nodes, as Go's nil maps.
pub fn resolve_plugin_hook_order(nodes: &[PluginHookOrderNode]) -> (Option<BTreeMap<String, i64>>, Option<BTreeMap<String, String>>) {
    if nodes.is_empty() {
        return (None, None);
    }
    let mut indexes: BTreeMap<String, usize> = BTreeMap::new();
    let mut invalid: BTreeMap<String, String> = BTreeMap::new();
    for (index, node) in nodes.iter().enumerate() {
        let key = plugin_hook_order_key(&node.plugin_id, &node.hook_id);
        if let Some(&previous) = indexes.get(&key) {
            let message = format!("duplicate hook ordering identity {key} at indexes {previous} and {index}");
            invalid.insert(node.plugin_id.clone(), message.clone());
            invalid.insert(nodes[previous].plugin_id.clone(), message);
            continue;
        }
        indexes.insert(key, index);
    }
    if !invalid.is_empty() {
        return (None, Some(invalid));
    }

    // Go keeps each node's edges in a set (a map); the order they are
    // walked in does not change the result, since `ready` is sorted before
    // each pick.
    let mut edges: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); nodes.len()];
    let mut indegree = vec![0i64; nodes.len()];
    fn add_issue(invalid: &mut BTreeMap<String, String>, plugin_id: &str, message: String) {
        match invalid.get_mut(plugin_id) {
            Some(previous) if !previous.contains(&message) => *previous = format!("{previous}; {message}"),
            Some(_) => {}
            None => {
                invalid.insert(plugin_id.to_string(), message);
            }
        }
    }
    let resolve_target = |invalid: &mut BTreeMap<String, String>, source: usize, reference: &str, relation: &str| -> Option<usize> {
        let node = &nodes[source];
        let Some(&target) = indexes.get(reference) else {
            add_issue(
                invalid,
                &node.plugin_id,
                format!("hook {} {relation} target {reference} is unavailable", plugin_hook_order_key(&node.plugin_id, &node.hook_id)),
            );
            return None;
        };
        if target == source {
            add_issue(invalid, &node.plugin_id, format!("hook {reference} cannot order relative to itself"));
            return None;
        }
        if nodes[target].stage != node.stage {
            add_issue(
                invalid,
                &node.plugin_id,
                format!(
                    "hook {} {relation} target {reference} is in stage {}, want {}",
                    plugin_hook_order_key(&node.plugin_id, &node.hook_id),
                    nodes[target].stage,
                    node.stage
                ),
            );
            return None;
        }
        Some(target)
    };
    for (source, node) in nodes.iter().enumerate() {
        for reference in &node.before {
            if let Some(target) = resolve_target(&mut invalid, source, reference, "before") {
                if edges[source].insert(target) {
                    indegree[target] += 1;
                }
            }
        }
        for reference in &node.after {
            if let Some(target) = resolve_target(&mut invalid, source, reference, "after") {
                if edges[target].insert(source) {
                    indegree[source] += 1;
                }
            }
        }
    }
    if !invalid.is_empty() {
        return (None, Some(invalid));
    }

    let less_key = |index: usize| {
        let node = &nodes[index];
        (node.stage.clone(), node.priority, node.plugin_id.clone(), node.hook_id.clone())
    };
    let mut ready: Vec<usize> = (0..nodes.len()).filter(|&index| indegree[index] == 0).collect();
    let mut order: BTreeMap<String, i64> = BTreeMap::new();
    let mut stage_order: BTreeMap<String, i64> = BTreeMap::new();
    let mut processed = 0;
    while !ready.is_empty() {
        ready.sort_by_key(|&index| less_key(index));
        let current = ready.remove(0);
        let node = &nodes[current];
        let position = stage_order.entry(node.stage.clone()).or_insert(0);
        order.insert(plugin_hook_order_key(&node.plugin_id, &node.hook_id), *position);
        *position += 1;
        processed += 1;
        for &next in &edges[current] {
            indegree[next] -= 1;
            if indegree[next] == 0 {
                ready.push(next);
            }
        }
    }
    if processed == nodes.len() {
        return (Some(order), None);
    }
    let mut cycle: Vec<String> = indegree
        .iter()
        .enumerate()
        .filter(|(_, &remaining)| remaining > 0)
        .map(|(index, _)| plugin_hook_order_key(&nodes[index].plugin_id, &nodes[index].hook_id))
        .collect();
    cycle.sort();
    let message = format!("hook ordering cycle involves {}", cycle.join(", "));
    for (index, &remaining) in indegree.iter().enumerate() {
        if remaining > 0 {
            invalid.insert(nodes[index].plugin_id.clone(), message.clone());
        }
    }
    (None, Some(invalid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::PluginHook;
    use crate::plugin_manifest::normalize_plugin_hook;

    fn node(plugin: &str, hook: &str, stage: &str, priority: i64, before: &[&str], after: &[&str]) -> PluginHookOrderNode {
        PluginHookOrderNode {
            plugin_id: plugin.into(),
            hook_id: hook.into(),
            stage: stage.into(),
            priority,
            before: before.iter().map(|s| s.to_string()).collect(),
            after: after.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn resolve_plugin_hook_order_honors_explicit_edges_over_priority() {
        let nodes = vec![
            node("alpha", "first", "pre_forward", 10, &[], &["bravo/second"]),
            node("bravo", "second", "pre_forward", 20, &[], &[]),
            node("charlie", "third", "pre_forward", 15, &[], &[]),
        ];
        let (order, invalid) = resolve_plugin_hook_order(&nodes);
        assert!(invalid.as_ref().is_none_or(|m| m.is_empty()), "invalid = {invalid:?}");
        let order = order.unwrap();
        assert!(order["bravo/second"] < order["alpha/first"], "explicit after edge was not honored: {order:?}");
        assert!(order["charlie/third"] < order["bravo/second"], "unconstrained priority order was not preserved: {order:?}");
    }

    #[test]
    fn resolve_plugin_hook_order_rejects_missing_cross_stage_and_cycles() {
        let cases = [
            ("missing", vec![node("alpha", "first", "pre_forward", 0, &["missing/hook"], &[])]),
            (
                "cross_stage",
                vec![node("alpha", "first", "pre_forward", 0, &["bravo/second"], &[]), node("bravo", "second", "post_lookup", 0, &[], &[])],
            ),
            (
                "cycle",
                vec![node("alpha", "first", "pre_forward", 0, &[], &["bravo/second"]), node("bravo", "second", "pre_forward", 0, &[], &["alpha/first"])],
            ),
        ];
        for (name, nodes) in cases {
            let (_, invalid) = resolve_plugin_hook_order(&nodes);
            let invalid = invalid.unwrap_or_default();
            assert!(!invalid.is_empty(), "{name}: resolve accepted invalid ordering");
            let joined: String = invalid.values().cloned().collect();
            if name == "cycle" {
                assert!(joined.contains("ordering cycle"), "cycle error = {joined:?}");
            }
        }
    }

    #[test]
    fn normalize_plugin_hook_ordering_references() {
        let mut hook = PluginHook {
            id: "ordered".into(),
            engine: "tc".into(),
            stage: "pre_forward".into(),
            program: "object:program".into(),
            before: vec![" FIREWALL / CHECK ".to_string(), "firewall/check".to_string()].into(),
            after: vec!["pppoe/decap".to_string()].into(),
            ..Default::default()
        };
        normalize_plugin_hook(&mut hook).unwrap();
        assert_eq!(hook.before.as_slice(), ["firewall/check"]);
        assert_eq!(hook.after.as_slice(), ["pppoe/decap"]);
        hook.after = vec!["firewall/check".to_string()].into();
        let err = normalize_plugin_hook(&mut hook).unwrap_err();
        assert!(format!("{err:#}").contains("both before and after"), "conflicting ordering error = {err:#}");
    }
}
