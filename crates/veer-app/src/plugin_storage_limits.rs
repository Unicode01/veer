//! Port of internal/app/plugin_storage_limits.go: the plugin database
//! quotas (per plugin and global) checked before a record grows. The checks
//! query the store and block.

use anyhow::{anyhow, Result};
use veer_store::{self as store, RuleStore};

use crate::model::PluginResourceLimits;
use crate::plugin_resource_limits::plugin_resource_limits_from_config;
use crate::procmgr::ProcessManager;

/// Go `ensurePluginRecordStorageQuota`: whether replacing `previous` (none
/// for a new record) with `next` stays within the quotas.
pub fn ensure_plugin_record_storage_quota(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    previous: Option<&store::PluginRecord>,
    next: &store::PluginRecord,
    limits: &PluginResourceLimits,
) -> Result<()> {
    let mut delta = store::plugin_record_storage_bytes(next);
    if let Some(previous) = previous {
        delta -= store::plugin_record_storage_bytes(previous);
    }
    ensure_plugin_database_storage_quota(db, plugin_id, delta, limits)
}

/// Go `ensurePluginDatabaseStorageQuota`: whether `delta` more stored bytes
/// stay within the plugin's and the global database quota.
pub fn ensure_plugin_database_storage_quota(
    db: Option<&dyn RuleStore>,
    plugin_id: &str,
    delta: i64,
    limits: &PluginResourceLimits,
) -> Result<()> {
    let Some(db) = db else {
        return Err(anyhow!("plugin data store is unavailable"));
    };
    if delta <= 0 {
        return Ok(());
    }
    let plugin_usage = store::get_plugin_record_storage_usage(db, plugin_id)?;
    let global_usage = store::get_global_plugin_record_storage_usage(db)?;
    if delta > limits.plugin_database_bytes || plugin_usage.bytes > limits.plugin_database_bytes - delta {
        return Err(anyhow!(
            "plugin database quota exceeded: plugin={plugin_id} used={} delta={delta} limit={} bytes",
            plugin_usage.bytes,
            limits.plugin_database_bytes
        ));
    }
    if delta > limits.global_database_bytes || global_usage.bytes > limits.global_database_bytes - delta {
        return Err(anyhow!(
            "global plugin database quota exceeded: used={} delta={delta} limit={} bytes",
            global_usage.bytes,
            limits.global_database_bytes
        ));
    }
    Ok(())
}

/// Go `pluginResourceLimitsForRollback`: the default limits without
/// database quotas, so a rollback can always restore what it saved.
pub fn plugin_resource_limits_for_rollback() -> PluginResourceLimits {
    let mut limits = plugin_resource_limits_from_config(None);
    limits.plugin_database_bytes = i64::MAX;
    limits.global_database_bytes = i64::MAX;
    limits
}

pub fn plugin_resource_limits_for_process_manager(pm: Option<&ProcessManager>) -> PluginResourceLimits {
    plugin_resource_limits_from_config(pm.and_then(|pm| pm.cfg.as_deref()))
}

#[cfg(test)]
mod tests {
    //! Port of plugin_storage_limits_test.go.

    use super::*;
    use crate::db::test_support::open_test_db;

    fn record(plugin_id: &str, data_json: &str) -> store::PluginRecord {
        store::PluginRecord {
            plugin_id: plugin_id.into(),
            resource_id: "settings".into(),
            record_key: "default".into(),
            data_json: data_json.into(),
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn plugin_record_storage_quota_rejects_growing_update() {
        let db = open_test_db();
        let mut limits = plugin_resource_limits_from_config(None);
        let original = record("quota", r#"{"v":"ok"}"#);
        limits.plugin_database_bytes = store::plugin_record_storage_bytes(&original) + 8;
        limits.global_database_bytes = 1 << 20;
        let tx = db.begin().unwrap();
        ensure_plugin_record_storage_quota(Some(&tx), &original.plugin_id, None, &original, &limits).expect("initial quota check");
        store::add_plugin_record(&tx, &original).unwrap();
        let previous = store::get_plugin_record(&tx, &original.plugin_id, &original.resource_id, &original.record_key).unwrap();
        let mut next = original.clone();
        next.data_json = r#"{"v":"this update is larger than the remaining quota"}"#.into();
        let err = ensure_plugin_record_storage_quota(Some(&tx), &original.plugin_id, Some(&previous), &next, &limits)
            .expect_err("growing update must exceed the quota");
        assert!(err.to_string().contains("plugin database quota exceeded"), "{err:#}");
    }

    #[test]
    fn plugin_record_storage_quota_rejects_global_overflow() {
        let db = open_test_db();
        let first = record("first", "{}");
        let second = record("second", "{}");
        let mut limits = plugin_resource_limits_from_config(None);
        limits.plugin_database_bytes = 1 << 20;
        limits.global_database_bytes = store::plugin_record_storage_bytes(&first) + 8;
        let tx = db.begin().unwrap();
        ensure_plugin_record_storage_quota(Some(&tx), &first.plugin_id, None, &first, &limits).unwrap();
        store::add_plugin_record(&tx, &first).unwrap();
        let err = ensure_plugin_record_storage_quota(Some(&tx), &second.plugin_id, None, &second, &limits)
            .expect_err("second plugin must exceed the global quota");
        assert!(err.to_string().contains("global plugin database quota exceeded"), "{err:#}");
    }

    #[test]
    fn plugin_record_storage_usage_counts_stored_bytes() {
        let db = open_test_db();
        let item = record("usage", r#"{"value":"test"}"#);
        store::add_plugin_record(&*db, &item).unwrap();
        let usage = store::get_plugin_record_storage_usage(&*db, &item.plugin_id).unwrap();
        assert_eq!((usage.records, usage.bytes), (1, store::plugin_record_storage_bytes(&item)));
    }

    #[test]
    fn plugin_database_storage_usage_includes_durable_operations() {
        let db = open_test_db();
        let item = record("usage", r#"{"value":"test"}"#);
        store::add_plugin_record(&*db, &item).unwrap();
        let operation = store::PluginOperation {
            operation_id: "00000000000000000000000000000001".into(),
            plugin_id: item.plugin_id.clone(),
            operation_key: "apply".into(),
            kind: "router.apply".into(),
            status: "pending".into(),
            input_json: "{}".into(),
            state_json: "{}".into(),
            result_json: "null".into(),
            error_json: "null".into(),
            ..Default::default()
        };
        store::add_plugin_operation(&*db, &operation).unwrap();
        let want_bytes = store::plugin_record_storage_bytes(&item) + store::plugin_operation_stored_bytes(&operation);
        for (label, usage) in [
            ("plugin", store::get_plugin_record_storage_usage(&*db, &item.plugin_id).unwrap()),
            ("global", store::get_global_plugin_record_storage_usage(&*db).unwrap()),
        ] {
            assert_eq!((usage.records, usage.bytes), (2, want_bytes), "{label} storage usage");
        }
    }

    #[test]
    fn quota_without_a_store_or_growth() {
        let limits = plugin_resource_limits_from_config(None);
        assert_eq!(
            ensure_plugin_database_storage_quota(None, "p", 1, &limits).unwrap_err().to_string(),
            "plugin data store is unavailable"
        );
        let db = open_test_db();
        assert!(ensure_plugin_database_storage_quota(Some(&*db), "p", 0, &limits).is_ok());
        let rollback = plugin_resource_limits_for_rollback();
        assert_eq!((rollback.plugin_database_bytes, rollback.global_database_bytes), (i64::MAX, i64::MAX));
        assert_eq!(plugin_resource_limits_for_process_manager(None).plugin_database_bytes, limits.plugin_database_bytes);
    }
}
