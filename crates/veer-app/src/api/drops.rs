//! `/api/diagnostics/drops` (crate::drop_watch).

use super::support::{write_error, Pm};
use super::{method_not_allowed, write_json};
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::dataplane_policy::go_value_from_serde;
use crate::drop_watch::{DropWatchError, DROP_WATCH_DEFAULT_SECONDS};
use crate::gohttp::{Request, ResponseWriter};

veer_gocompat::go_json_struct! {
    /// The body of `POST /api/diagnostics/drops`.
    #[derive(Debug, Clone, Default)]
    pub struct StartDropWatchRequest ["app.startDropWatchRequest"] {
        pub seconds: i64 => "seconds",
    }
}

/// `GET`: the running watch, or the last one. `POST {seconds}`: starts one.
/// `DELETE`: ends it early.
pub fn handle_drop_watch(w: &mut ResponseWriter, r: &mut Request, pm: Pm<'_>) {
    let Some(pm) = pm else { return write_error(w, 503, "process manager unavailable") };
    let watch = &pm.drop_watch;
    let view = match r.method.as_str() {
        "GET" => watch.view(),
        "DELETE" => watch.stop(),
        "POST" => {
            let mut req = StartDropWatchRequest::default();
            if decode_json_request_body(w, r, &mut req, API_JSON_BODY_MAX_BYTES).is_err() {
                return write_error(w, 400, "invalid request body");
            }
            let seconds = if req.seconds == 0 { DROP_WATCH_DEFAULT_SECONDS } else { u64::try_from(req.seconds).unwrap_or(0) };
            match watch.start(seconds) {
                Ok(view) => view,
                Err(err) => {
                    let status = match err.downcast_ref::<DropWatchError>() {
                        Some(DropWatchError::Running) => 409,
                        Some(DropWatchError::Seconds) => 400,
                        None => 500,
                    };
                    return write_error(w, status, &format!("{err:#}"));
                }
            }
        }
        _ => return method_not_allowed(w),
    };
    write_json(w, 200, &go_value_from_serde(&view));
}
