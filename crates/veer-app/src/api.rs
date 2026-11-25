//! Port of internal/app/api.go.
//!
//! RIIR (3a): only the listen-address helpers config loading needs are
//! ported so far; group 3d-2 ports the rest.

use crate::config::normalize_web_bind;
use crate::model::Config;

pub fn api_listen_addr(cfg: Option<&Config>) -> String {
    let mut bind = normalize_web_bind("");
    let mut port = 8080;
    if let Some(cfg) = cfg {
        bind = normalize_web_bind(&cfg.web_bind);
        if cfg.web_port > 0 {
            port = cfg.web_port;
        }
    }
    // Go net.JoinHostPort brackets hosts that contain a colon.
    if bind.contains(':') {
        format!("[{bind}]:{port}")
    } else {
        format!("{bind}:{port}")
    }
}

pub fn api_bind_exposes_remote_clients(cfg: Option<&Config>) -> bool {
    let bind = match cfg {
        Some(cfg) => normalize_web_bind(&cfg.web_bind),
        None => normalize_web_bind(""),
    };
    let bind = crate::config::go_trim_space(&bind).to_lowercase();
    if bind == "localhost" || bind == "localhost." {
        return false;
    }
    if let Some(ip) = veer_sys::goip::parse_ip(&bind) {
        return !veer_sys::goip::is_loopback(&ip);
    }
    true
}

/// Go `ruleFilter` (the rule list's query filters). It has the same fields
/// as internal/store's `RuleFilter`, which Go copies it into field by field
/// (db.go `dbGetRulesFiltered`); here it is that type.
pub type RuleFilter = veer_store::RuleFilter;
