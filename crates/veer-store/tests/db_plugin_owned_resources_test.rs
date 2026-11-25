//! Port of internal/store/db_plugin_owned_resources_test.go.

mod common;

use common::open_db;
use veer_store::*;

#[test]
fn get_plugin_owned_resources_by_plugin_ids_test() {
    let (_dir, db) = open_db("owned-resources.db");
    let items = [
        ("alpha", "link", "alpha0"),
        ("beta", "route", "beta0"),
        ("alpha", "address", "alpha1"),
        ("ignored", "link", "ignored0"),
    ];
    for (plugin_id, resource_type, resource_key) in items {
        add_plugin_owned_resource(
            &db,
            &PluginOwnedResource {
                plugin_id: plugin_id.into(),
                resource_type: resource_type.into(),
                resource_key: resource_key.into(),
                metadata_json: "{}".into(),
                ..PluginOwnedResource::default()
            },
        )
        .unwrap();
    }

    let ids: Vec<String> = [" beta ", "alpha", "missing", "alpha", ""].iter().map(|s| s.to_string()).collect();
    let resources = get_plugin_owned_resources_by_plugin_ids(&db, &ids).unwrap();
    assert_eq!(resources.len(), 3);
    let alpha = &resources["alpha"];
    assert!(
        alpha.len() == 2 && alpha[0].resource_key == "alpha0" && alpha[1].resource_key == "alpha1",
        "alpha resources = {alpha:?}"
    );
    let beta = &resources["beta"];
    assert!(beta.len() == 1 && beta[0].resource_key == "beta0", "beta resources = {beta:?}");
    assert!(resources["missing"].is_empty(), "missing resources = {:?}", resources["missing"]);
}
