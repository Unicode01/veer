//! Port of internal/app/api_pprof.go: the `/debug/pprof/` routes behind
//! the management token.
//!
//! Go served its runtime profiles (net/http/pprof) here. A Rust process
//! has no Go profiles; the routes keep Go's paths and authentication and
//! answer an authorized request `501 Not Implemented` with a short text
//! saying the Rust daemon is profiled with perf (deviation).

use std::sync::Arc;

use crate::api::auth_middleware;
use crate::gohttp::mux::ServeMux;
use crate::gohttp::{self, BoxHandler, Request, ResponseWriter};
use crate::model::Config;

/// The body of every authorized `/debug/pprof/...` answer.
pub const PPROF_NOT_IMPLEMENTED: &str =
    "Go runtime profiles are not available: this is the Rust daemon; profile it with perf (for example perf record -g -p <pid>)";

fn pprof_not_implemented(w: &mut ResponseWriter, _r: &mut Request) {
    gohttp::error(w, PPROF_NOT_IMPLEMENTED, 501);
}

/// Go `registerPprofHandlers`.
pub fn register_pprof_handlers(mux: &mut ServeMux, cfg: &Arc<Config>) {
    for pattern in ["/debug/pprof/", "/debug/pprof/cmdline", "/debug/pprof/profile", "/debug/pprof/symbol", "/debug/pprof/trace"] {
        let handler: BoxHandler = Arc::new(pprof_not_implemented);
        mux.handle(pattern, auth_middleware(cfg, handler));
    }
}

#[cfg(test)]
mod tests {
    //! Port of api_pprof_test.go.

    use std::sync::Arc;

    use crate::api::build_api_handler;
    use crate::db::test_support::open_test_db;
    use crate::gohttp::{Request, ResponseWriter};
    use crate::model::Config;

    const PATHS: [&str; 7] = [
        "/debug/pprof/",
        "/debug/pprof/goroutine?debug=1",
        "/debug/pprof/heap",
        "/debug/pprof/cmdline",
        "/debug/pprof/profile?seconds=1",
        "/debug/pprof/symbol",
        "/debug/pprof/trace?seconds=1",
    ];

    // TestPprofRequiresAuth.
    #[test]
    fn pprof_requires_auth() {
        let db = open_test_db();
        let cfg = Arc::new(Config { web_token: "pprof-token".into(), ..Default::default() });
        let handler = build_api_handler(cfg, Some(db.db.clone()), None);
        for path in PATHS {
            let mut req = Request::new("GET", path, Vec::new());
            let mut rec = ResponseWriter::new();
            handler.serve_http(&mut rec, &mut req);
            assert_eq!(rec.code(), 401, "unauthenticated {path}");
            let mut req = Request::new("GET", path, Vec::new());
            req.header.set("Authorization", "Bearer wrong-token");
            let mut rec = ResponseWriter::new();
            handler.serve_http(&mut rec, &mut req);
            assert_eq!(rec.code(), 401, "wrong-token {path}");
        }
    }

    // TestPprofServesProfilesWithToken, adapted: the Rust daemon answers
    // every profile with 501 and a pointer to perf.
    #[test]
    fn pprof_answers_not_implemented_with_token() {
        let db = open_test_db();
        let cfg = Arc::new(Config { web_token: "pprof-token".into(), ..Default::default() });
        let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), None);
        for path in PATHS {
            let mut req = Request::new("GET", path, Vec::new());
            req.header.set("Authorization", &format!("Bearer {}", cfg.web_token));
            let mut rec = ResponseWriter::new();
            handler.serve_http(&mut rec, &mut req);
            assert_eq!(rec.code(), 501, "GET {path}: {}", rec.body_string());
            assert!(rec.result_header().get("Content-Type").starts_with("text/plain"), "{path}");
            assert!(rec.body_string().contains("perf"), "{path}: {}", rec.body_string());
            assert_eq!(rec.result_header().get("Cache-Control"), "no-store");
        }
        // /debug/pprof without the slash goes to the subtree.
        let mut req = Request::new("GET", "/debug/pprof", Vec::new());
        let mut rec = ResponseWriter::new();
        handler.serve_http(&mut rec, &mut req);
        assert_eq!((rec.code(), rec.result_header().get("Location")), (307, "/debug/pprof/"));
    }
}
