//! Port of internal/store/db_rules.go.
//!
//! Go's list queries return a nil slice when there are no rows, except
//! `GetRulesByIDs`/`GetEnabledRulesByIDs` with no usable id (an empty,
//! non-nil slice).

use std::collections::BTreeMap;

use anyhow::Result;
use rusqlite::types::Value;

use crate::db::{
    append_exact_string_condition, append_int64_set_condition, append_lower_string_set_condition,
    append_string_set_condition, arg_refs, bool_to_int, db_int64_args, db_sql_placeholders,
    normalize_positive_int64_values, query_protocol_map_by_ids, DB_BY_ID_QUERY_CHUNK_SIZE,
};
use crate::sql::{query_row, query_rows, GoRow, RuleStore};
use crate::types::{Rule, RuleFilter};

const RULE_COLUMNS: &str = "id, in_interface, in_ip, in_port, out_interface, out_ip, out_source_ip, out_port, protocol, remark, tag, enabled, transparent, engine_preference";

fn scan_rule(row: &GoRow<'_>) -> Result<Rule> {
    Ok(Rule {
        id: row.int64(0)?,
        in_interface: row.string(1)?,
        in_ip: row.string(2)?,
        in_port: row.int(3)?,
        out_interface: row.string(4)?,
        out_ip: row.string(5)?,
        out_source_ip: row.string(6)?,
        out_port: row.int(7)?,
        protocol: row.string(8)?,
        remark: row.string(9)?,
        tag: row.string(10)?,
        enabled: row.int(11)? != 0,
        transparent: row.int(12)? != 0,
        engine_preference: row.string(13)?,
    })
}

/// Go `AddRule`; returns the new id.
pub fn add_rule(db: &dyn RuleStore, r: &Rule) -> Result<i64> {
    let res = db.exec(
        "INSERT INTO rules (in_interface, in_ip, in_port, out_interface, out_ip, out_source_ip, out_port, protocol, remark, tag, enabled, transparent, engine_preference)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            &r.in_interface,
            &r.in_ip,
            &r.in_port,
            &r.out_interface,
            &r.out_ip,
            &r.out_source_ip,
            &r.out_port,
            &r.protocol,
            &r.remark,
            &r.tag,
            &bool_to_int(r.enabled),
            &bool_to_int(r.transparent),
            &r.engine_preference,
        ],
    )?;
    Ok(res.last_insert_id)
}

/// Go `UpdateRule`.
pub fn update_rule(db: &dyn RuleStore, r: &Rule) -> Result<()> {
    db.exec(
        "UPDATE rules SET in_interface=?, in_ip=?, in_port=?, out_interface=?, out_ip=?, out_source_ip=?, out_port=?, protocol=?, remark=?, tag=?, enabled=?, transparent=?, engine_preference=? WHERE id=?",
        &[
            &r.in_interface,
            &r.in_ip,
            &r.in_port,
            &r.out_interface,
            &r.out_ip,
            &r.out_source_ip,
            &r.out_port,
            &r.protocol,
            &r.remark,
            &r.tag,
            &bool_to_int(r.enabled),
            &bool_to_int(r.transparent),
            &r.engine_preference,
            &r.id,
        ],
    )?;
    Ok(())
}

/// Go `DeleteRule`.
pub fn delete_rule(db: &dyn RuleStore, id: i64) -> Result<()> {
    db.exec("DELETE FROM rules WHERE id = ?", &[&id])?;
    Ok(())
}

/// Go `GetRules`.
pub fn get_rules(db: &dyn RuleStore) -> Result<Vec<Rule>> {
    query_rules(db, &format!("SELECT {RULE_COLUMNS} FROM rules"), &[])
}

/// Go `GetEnabledRules`.
pub fn get_enabled_rules(db: &dyn RuleStore) -> Result<Vec<Rule>> {
    query_rules(db, &format!("SELECT {RULE_COLUMNS} FROM rules WHERE enabled = 1"), &[])
}

/// Go `GetRulesByIDs` (one query, no chunking).
pub fn get_rules_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<Vec<Rule>> {
    let normalized = normalize_positive_int64_values(ids);
    if normalized.is_empty() {
        return Ok(Vec::new());
    }
    let query = format!(
        "SELECT {RULE_COLUMNS} FROM rules WHERE id IN ({})",
        db_sql_placeholders(normalized.len())
    );
    query_rules(db, &query, &db_int64_args(&normalized))
}

/// Go `GetRulesFiltered`.
pub fn get_rules_filtered(db: &dyn RuleStore, filters: &RuleFilter) -> Result<Vec<Rule>> {
    let mut query = format!("SELECT {RULE_COLUMNS} FROM rules");
    let mut where_: Vec<String> = Vec::new();
    let mut args: Vec<Value> = Vec::new();

    append_int64_set_condition(&mut where_, &mut args, "id", &filters.ids);
    append_string_set_condition(&mut where_, &mut args, "tag", &filters.tags);
    append_lower_string_set_condition(&mut where_, &mut args, "protocol", &filters.protocols);
    if let Some(enabled) = filters.enabled {
        where_.push("enabled = ?".to_string());
        args.push(Value::Integer(bool_to_int(enabled)));
    }
    if let Some(transparent) = filters.transparent {
        where_.push("transparent = ?".to_string());
        args.push(Value::Integer(bool_to_int(transparent)));
    }
    append_exact_string_condition(&mut where_, &mut args, "in_interface", &filters.in_interface);
    append_exact_string_condition(&mut where_, &mut args, "out_interface", &filters.out_interface);
    append_exact_string_condition(&mut where_, &mut args, "in_ip", &filters.in_ip);
    append_exact_string_condition(&mut where_, &mut args, "out_ip", &filters.out_ip);
    append_exact_string_condition(&mut where_, &mut args, "out_source_ip", &filters.out_source_ip);
    if filters.in_port > 0 {
        where_.push("in_port = ?".to_string());
        args.push(Value::Integer(filters.in_port));
    }
    if filters.out_port > 0 {
        where_.push("out_port = ?".to_string());
        args.push(Value::Integer(filters.out_port));
    }
    if !where_.is_empty() {
        query.push_str(" WHERE ");
        query.push_str(&where_.join(" AND "));
    }

    query_rules(db, &query, &args)
}

/// Go `GetEnabledRulesByIDs` (one query, no chunking).
pub fn get_enabled_rules_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<Vec<Rule>> {
    let normalized = normalize_positive_int64_values(ids);
    if normalized.is_empty() {
        return Ok(Vec::new());
    }
    let query = format!(
        "SELECT {RULE_COLUMNS} FROM rules WHERE enabled = 1 AND id IN ({})",
        db_sql_placeholders(normalized.len())
    );
    query_rules(db, &query, &db_int64_args(&normalized))
}

fn query_rules(db: &dyn RuleStore, query: &str, args: &[Value]) -> Result<Vec<Rule>> {
    query_rows(db, query, &arg_refs(args), scan_rule)
}

/// Go `GetRule`; a missing id is `ErrNoRows`.
pub fn get_rule(db: &dyn RuleStore, id: i64) -> Result<Rule> {
    query_row(db, &format!("SELECT {RULE_COLUMNS} FROM rules WHERE id = ?"), &[&id], scan_rule)
}

/// Go `GetRuleMetaByIDs`: id, protocol and remark only.
pub fn get_rule_meta_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<BTreeMap<i64, Rule>> {
    let normalized = normalize_positive_int64_values(ids);
    let mut result = BTreeMap::new();
    for chunk in normalized.chunks(DB_BY_ID_QUERY_CHUNK_SIZE) {
        let args = db_int64_args(chunk);
        db.query(
            &format!(
                "SELECT id, protocol, remark FROM rules WHERE id IN ({})",
                db_sql_placeholders(chunk.len())
            ),
            &arg_refs(&args),
            &mut |row| {
                let item = Rule {
                    id: row.int64(0)?,
                    protocol: row.string(1)?,
                    remark: row.string(2)?,
                    ..Rule::default()
                };
                result.insert(item.id, item);
                Ok(true)
            },
        )?;
    }
    Ok(result)
}

/// Go `GetRuleProtocolMapByIDs`.
pub fn get_rule_protocol_map_by_ids(db: &dyn RuleStore, ids: &[i64]) -> Result<BTreeMap<i64, String>> {
    query_protocol_map_by_ids(db, "SELECT id, protocol FROM rules WHERE id IN (%s)", ids, |p| p.to_string())
}

/// Go `SetRuleEnabled`.
pub fn set_rule_enabled(db: &dyn RuleStore, id: i64, enabled: bool) -> Result<()> {
    db.exec("UPDATE rules SET enabled=? WHERE id=?", &[&bool_to_int(enabled), &id])?;
    Ok(())
}
