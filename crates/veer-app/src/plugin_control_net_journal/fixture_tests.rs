//! The journal against the Go daemon: tests/fixtures/plugin_control_net_journal/cases.json
//! holds generated cases (journal and lease rows, the recording admin's
//! links and failure hooks, namespaces of the fake provider), results.jsonl
//! what Go makes of each, from
//! tests/gocompat/plugin_control_net_journal_fixture_test.go.txt (run on a
//! host without a boot identity). Each case runs one journal operation on
//! an emptied database (Go opens a fresh one per case): recovery (all
//! journals, or those of some slots or one plugin), decoding, the
//! pending-slot check, or writing a journal; the error, every admin and
//! provider call, and the rows left behind must match byte for byte.
//!
//! Go read the boot identity of the host; Linux hosts have one, so there
//! the comparison is skipped (the recovery planning does not change, only
//! which journals count as stale).

use std::sync::Arc;

use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoSlice};

use super::*;
use crate::plugin_control_net::test_support::PluginControlNetAdminTest;
use crate::plugin_control_net::PluginControlNetLinkInfo;
use crate::plugin_control_netns::test_support::PluginControlNetworkProviderTest;
use crate::plugin_control_runtime::test_support::open_test_db;

const CASES: &[u8] = include_bytes!("../../tests/fixtures/plugin_control_net_journal/cases.json");
const RESULTS: &str = include_str!("../../tests/fixtures/plugin_control_net_journal/results.jsonl");

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Row ["app.riirJournalRow"] {
        transaction_id: String => "transaction_id",
        plugin_id: String => "plugin_id",
        kind: String => "kind",
        state_json: String => "state_json",
        started_count: i64 => "started_count" as "int",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Lease ["app.riirJournalLease"] {
        plugin_id: String => "plugin_id",
        resource_type: String => "resource_type",
        resource_key: String => "resource_key",
        metadata_json: String => "metadata_json",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Link ["app.riirJournalLink"] {
        name: String => "name",
        if_index: i64 => "ifindex" as "int",
        kind: String => "kind" [omitempty],
        mac: String => "mac" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Namespace ["app.riirJournalNamespace"] {
        name: String => "name",
        device: u64 => "device" as "uint64",
        inode: u64 => "inode" as "uint64",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Ref ["app.riirJournalRef"] {
        resource_type: String => "resource_type",
        resource_key: String => "resource_key",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["app.riirJournalCase"] {
        name: String => "name",
        op: String => "op",
        rows: GoSlice<Row> => "rows" [omitempty],
        leases: GoSlice<Lease> => "leases" [omitempty],
        links: GoSlice<Link> => "links" [omitempty],
        namespaces: GoSlice<Namespace> => "namespaces" [omitempty],
        provider: bool => "provider" [omitempty],
        failed_route_dst: String => "failed_route_dst" [omitempty],
        route_restore_err: String => "route_restore_err" [omitempty],
        no_admin: bool => "no_admin" [omitempty],
        refs: GoSlice<Ref> => "refs" [omitempty],
        plugin_id: String => "plugin_id" [omitempty],
        kind: String => "kind" [omitempty],
        entries: GoSlice<PluginNetTransactionEntry> => "entries" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirJournalResult"] {
        name: String => "name",
        error: String => "error" [omitempty],
        calls: GoSlice<String> => "calls",
        provider_calls: GoSlice<String> => "provider_calls",
        decoded: GoSlice<String> => "decoded" [omitempty],
        state: String => "state" [omitempty],
        rows: GoSlice<Row> => "rows",
        leases: GoSlice<Lease> => "leases",
    }
}

/// Empties the two tables the cases use, so one database serves them all
/// (Go opens a fresh one per case; the rows carry no identity of their own).
fn clear(db: &Db) {
    for record in veer_store::get_plugin_net_transactions(db).unwrap() {
        veer_store::delete_plugin_net_transaction(db, &record.transaction_id).unwrap();
    }
    for item in veer_store::get_plugin_owned_resources(db, "").unwrap() {
        veer_store::delete_plugin_owned_resource(db, &item.plugin_id, &item.resource_type, &item.resource_key).unwrap();
    }
}

fn run_case(db: &Db, case: &Case) -> CaseResult {
    clear(db);
    for row in case.rows.iter() {
        veer_store::add_plugin_net_transaction(
            db,
            &PluginNetTransaction {
                transaction_id: row.transaction_id.clone(),
                plugin_id: row.plugin_id.clone(),
                kind: row.kind.clone(),
                state_json: row.state_json.clone(),
                started_count: row.started_count,
                ..Default::default()
            },
        )
        .unwrap();
    }
    for lease in case.leases.iter() {
        veer_store::add_plugin_owned_resource(
            db,
            &PluginOwnedResource {
                plugin_id: lease.plugin_id.clone(),
                resource_type: lease.resource_type.clone(),
                resource_key: lease.resource_key.clone(),
                metadata_json: lease.metadata_json.clone(),
                ..Default::default()
            },
        )
        .unwrap();
    }
    let links: Vec<PluginControlNetLinkInfo> = case
        .links
        .iter()
        .map(|link| PluginControlNetLinkInfo { name: link.name.clone(), if_index: link.if_index, kind: link.kind.clone(), mac: link.mac.clone(), ..Default::default() })
        .collect();
    let mut fake = PluginControlNetworkProviderTest::with_admin(PluginControlNetAdminTest::with_links(&links), case.provider);
    fake.route_restore_err = (!case.route_restore_err.is_empty()).then(|| case.route_restore_err.clone());
    *fake.failed_route_dst.lock().unwrap() = case.failed_route_dst.clone();
    for namespace in case.namespaces.iter() {
        fake.add_namespace(&namespace.name, namespace.device, namespace.inode);
    }
    let fake = Arc::new(fake);
    let admin: Arc<dyn PluginControlNetAdmin> = fake.clone();
    let admin = (!case.no_admin).then_some(admin);
    let refs: Vec<PluginOwnedResourceRef> = case.refs.iter().map(|item| PluginOwnedResourceRef::new(&item.resource_type, &item.resource_key)).collect();
    let mut result = CaseResult { name: case.name.clone(), ..Default::default() };
    let outcome = match case.op.as_str() {
        "recover" => recover_plugin_net_transactions_for_resources(Some(db), admin.as_ref(), &refs, &case.plugin_id),
        "check" => check_pending_plugin_net_resources(Some(db), &case.plugin_id, &refs),
        "decode" => {
            let mut decoded = Vec::new();
            for record in veer_store::get_plugin_net_transactions(db).unwrap() {
                match decode_plugin_net_transaction_state(&record) {
                    Ok(state) => decoded.push(marshal_text(&state).unwrap()),
                    Err(err) => decoded.push(format!("error: {err:#}")),
                }
            }
            result.decoded = GoSlice::appended(decoded);
            Ok(())
        }
        "begin" => match begin_plugin_net_transaction(Some(db), &case.plugin_id, &case.kind, case.entries.clone()) {
            Ok(record) => {
                result.state = record.state_json.clone();
                veer_store::delete_plugin_net_transaction(db, &record.transaction_id).unwrap();
                Ok(())
            }
            Err(err) => Err(err),
        },
        other => panic!("unknown op {other}"),
    };
    if let Err(err) = outcome {
        result.error = format!("{err:#}");
    }
    result.calls = GoSlice::from_vec(fake.admin_calls());
    result.provider_calls = GoSlice::from_vec(fake.calls());
    result.rows = veer_store::get_plugin_net_transactions(db)
        .unwrap()
        .into_iter()
        .map(|record| Row { transaction_id: record.transaction_id, plugin_id: record.plugin_id, kind: record.kind, state_json: record.state_json, started_count: record.started_count })
        .collect();
    let mut leases: Vec<Lease> = veer_store::get_plugin_owned_resources(db, "")
        .unwrap()
        .into_iter()
        .map(|item| Lease { plugin_id: item.plugin_id, resource_type: item.resource_type, resource_key: item.resource_key, metadata_json: item.metadata_json })
        .collect();
    leases.sort_by(|a, b| a.resource_type.cmp(&b.resource_type).then_with(|| a.resource_key.cmp(&b.resource_key)));
    result.leases = GoSlice::from_vec(leases);
    result
}

#[test]
fn plugin_control_net_journal_matches_go() {
    if !plugin_ownership_boot_id().is_empty() {
        eprintln!("skip: this host has a boot identity; the Go fixture was made without one");
        return;
    }
    let cases: Vec<Case> = json::from_slice::<GoSlice<Case>>(CASES).unwrap().into();
    let expected: Vec<&str> = RESULTS.lines().collect();
    let db = open_test_db();
    assert_eq!(cases.len(), expected.len(), "cases and results differ in length");
    let mut mismatches = Vec::new();
    for (case, want) in cases.iter().zip(expected.iter()) {
        let got = String::from_utf8(json::marshal(&run_case(&db, case)).unwrap()).unwrap();
        if got != *want {
            mismatches.push(format!("{}:\n  go:   {want}\n  rust: {got}", case.name));
        }
    }
    eprintln!("{} journal cases compared", cases.len());
    assert!(mismatches.is_empty(), "{} cases differ from Go:\n{}", mismatches.len(), mismatches.join("\n"));
}
