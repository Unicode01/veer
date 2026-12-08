//! Port of internal/app/model_json_test.go (model.go has types only; they
//! are generated into veer_app::model).

use veer_app::model::{KernelEngineRuntimeView, KernelRuntimeResponse, ManagedNetworkRuntimeReloadStatus};
use veer_gocompat::json::{self, GoSlice};
use veer_gocompat::time::{GoTime, Location};

/// A timestamp that was never set must not reach the panel: it checks these
/// fields for presence, and "0001-01-01T00:00:00Z" showed up as a warning
/// such as "degraded since 08:05:43" on a healthy engine.
#[test]
fn runtime_views_leave_unset_timestamps_out() {
    let engine = KernelEngineRuntimeView { name: "tc".into(), ..Default::default() };
    let views: [(&str, Vec<u8>); 3] = [
        ("KernelEngineRuntimeView", json::marshal(&engine).unwrap()),
        (
            "KernelRuntimeResponse",
            json::marshal(&KernelRuntimeResponse { engines: GoSlice::from_vec(vec![engine.clone()]), ..Default::default() }).unwrap(),
        ),
        ("ManagedNetworkRuntimeReloadStatus", json::marshal(&ManagedNetworkRuntimeReloadStatus::default()).unwrap()),
    ];
    for (name, data) in views {
        let text = String::from_utf8(data).unwrap();
        assert!(!text.contains("0001-01-01"), "{name} carries a zero timestamp: {text}");
    }

    let since = GoTime::date(2026, 11, 24, 20, 23, 0, 0, Location::Utc);
    let data = json::marshal(&KernelEngineRuntimeView { name: "tc".into(), degraded: true, degraded_since: since, ..Default::default() }).unwrap();
    let text = String::from_utf8(data).unwrap();
    assert!(text.contains(r#""degraded_since":"2026-11-24T20:23:00Z""#), "a set timestamp is missing: {text}");
}
