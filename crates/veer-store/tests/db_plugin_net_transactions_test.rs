//! Port of internal/store/db_plugin_net_transactions_test.go.

mod common;

use common::open_db;
use veer_store::*;

#[test]
fn plugin_net_transaction_crud() {
    let (_dir, db) = open_db("transactions.db");

    let record = PluginNetTransaction {
        transaction_id: "tx-1".into(),
        plugin_id: "plugin-a".into(),
        kind: "route".into(),
        state_json: r#"{"version":1}"#.into(),
        started_count: 0,
        ..PluginNetTransaction::default()
    };
    add_plugin_net_transaction(&db, &record).unwrap();
    assert!(add_plugin_net_transaction(&db, &record).is_err(), "duplicate transaction ID was accepted");
    update_plugin_net_transaction_started(&db, &record.transaction_id, 2).unwrap();
    let got = plugin_net_transaction_or_nil(&db, &record.transaction_id).unwrap().expect("transaction");
    assert!(got.started_count == 2 && got.plugin_id == record.plugin_id, "transaction = {got:?}");
    let items = get_plugin_net_transactions(&db).unwrap();
    assert!(items.len() == 1 && items[0].transaction_id == record.transaction_id, "transactions = {items:?}");
    delete_plugin_net_transaction(&db, &record.transaction_id).unwrap();
    assert_eq!(plugin_net_transaction_or_nil(&db, &record.transaction_id).unwrap(), None);
    for err in [
        update_plugin_net_transaction_started(&db, &record.transaction_id, 1).unwrap_err(),
        delete_plugin_net_transaction(&db, &record.transaction_id).unwrap_err(),
    ] {
        assert!(is_no_rows(&err), "missing transaction error = {err:#}, want sql.ErrNoRows");
    }
}
