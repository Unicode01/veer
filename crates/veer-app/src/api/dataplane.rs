//! `/api/egress-targets`, `/api/dataplane/accounting`,
//! `/api/dataplane/latency` and
//! `/api/dataplane/flows/evict` (crate::dataplane_policy).

use veer_gocompat::json::{self, GoValue};

use super::support::{write_error, Pm};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::dataplane_policy::{go_value_from_serde, parse_accounting_groups};
use crate::gohttp::{Request, ResponseWriter};

/// `GET /api/egress-targets`.
pub fn handle_list_egress_targets(w: &mut ResponseWriter, _r: &mut Request, pm: Pm<'_>) {
    let items = pm.map(|pm| pm.egress_target_status_values()).unwrap_or_default();
    write_json(w, 200, &go_value_from_serde(&serde_json::Value::Array(items)));
}

/// `GET /api/dataplane/accounting?groups=1,2`.
pub fn handle_dataplane_accounting(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    let raw = r.query().get("groups");
    let groups = if raw.trim().is_empty() {
        None
    } else {
        let mut items = Vec::new();
        for part in raw.split(',') {
            match part.trim().parse::<u64>() {
                Ok(group) => items.push(serde_json::Value::from(group)),
                Err(_) => return write_error(w, 400, "groups must be a comma-separated list of integers"),
            }
        }
        match parse_accounting_groups(Some(&serde_json::Value::Array(items))) {
            Ok(groups) => groups,
            Err(err) => return write_error(w, 400, &format!("{err:#}")),
        }
    };
    let Some(pm) = pm else {
        return write_json(w, 200, &GoValue::Array(Vec::new()));
    };
    match pm.read_dataplane_policy_accounting(groups.as_deref()) {
        Ok(items) => {
            let items: Vec<serde_json::Value> = items.iter().map(|item| item.to_json()).collect();
            write_json(w, 200, &go_value_from_serde(&serde_json::Value::Array(items)))
        }
        Err(err) => write_error(w, 500, &format!("read policy accounting: {err:#}")),
    }
}

/// `GET /api/dataplane/latency`: the handshake times of each exit
/// (crate::tcp_latency).
pub fn handle_dataplane_latency(w: &mut ResponseWriter, pm: Pm<'_>) {
    let view = match pm {
        Some(pm) => pm.tcp_latency_view(),
        None => Ok(crate::tcp_latency::disabled_view()),
    };
    match view {
        Ok(view) => write_json(w, 200, &go_value_from_serde(&view)),
        Err(err) => write_error(w, 500, &format!("read the handshake times: {err:#}")),
    }
}

/// `POST /api/dataplane/flows/evict`: `{flows}`.
pub fn handle_dataplane_flows_evict(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    let mut body = GoValue::Nil;
    if decode_json_request_body(w, r, &mut body, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_error(w, 400, "invalid request body");
    }
    let request: serde_json::Value = match json::marshal(&body).ok().and_then(|raw| serde_json::from_slice(&raw).ok()) {
        Some(request) => request,
        None => return write_error(w, 400, "invalid request body"),
    };
    let Some(pm) = pm else {
        return write_error(w, 503, "process manager is unavailable");
    };
    match pm.evict_dataplane_flows(&request) {
        Ok(result) => write_json(w, 200, &go_value_from_serde(&serde_json::json!({"flows": result.flows}))),
        Err(err) => write_error(w, 400, &format!("{err:#}")),
    }
}
