//! `/api/settings/read-only-keys` (not in Go): the read-only API keys
//! (crate::read_only_keys) listed, made and revoked, from the Settings page
//! and by `veer token` over the local socket. A key is in the answer that
//! makes it and nowhere else.

use anyhow::Result;
use veer_gocompat::json::GoValue;
use veer_gocompat::time::GoTime;

use super::{read_body, reply};
use crate::api::ApiDeps;
use crate::gohttp::{Request, ResponseWriter};
use crate::host_settings::{object, refusal};
use crate::read_only_keys::{ReadOnlyKey, ReadOnlyKeys, READ_ONLY_KEYS_MAX};
use crate::web_auth::request_web_identity;

const KEYS_BODY_MAX: i64 = 4 << 10;

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    pub struct ReadOnlyKeyRequest ["app.readOnlyKeyRequest"] {
        pub name: String => "name",
    }
}

fn fields(key: &ReadOnlyKey) -> Vec<(&'static str, GoValue)> {
    vec![
        ("id", GoValue::from(key.id.as_str())),
        ("name", GoValue::from(key.name.as_str())),
        ("created_at", GoValue::from(GoTime::unix(key.created_at, 0).utc().format_rfc3339().as_str())),
    ]
}

fn list_value(keys: &ReadOnlyKeys) -> Result<GoValue> {
    let items = keys.list()?.iter().map(|key| object(fields(key))).collect();
    Ok(object(vec![("keys", GoValue::Array(items)), ("max", GoValue::Int(READ_ONLY_KEYS_MAX as i64))]))
}

fn log_change(r: &Request, what: &str, key: &ReadOnlyKey) {
    let who = request_web_identity(r).map(|identity| identity.name()).unwrap_or_default();
    veer_gocompat::log::printf!("settings: read-only key {} ({}) {what} by {who}", veer_gocompat::fmt::quote(&key.name), key.id);
}

/// The routes of this file; false when `parts` is none of them.
pub(super) fn route(w: &mut ResponseWriter, r: &mut Request, d: &ApiDeps, parts: &[&str]) -> bool {
    let keys = || {
        let keys = d.auth.as_ref().and_then(|auth| auth.read_only_keys.clone());
        keys.ok_or_else(|| refusal(501, "no_network_api", crate::edition::NO_NET_API))
    };
    match (parts, r.method.as_str()) {
        (["read-only-keys"], "GET") => reply(w, keys().and_then(|keys| list_value(&keys))),
        (["read-only-keys"], "POST") => {
            let Some(request) = read_body::<ReadOnlyKeyRequest>(w, r, KEYS_BODY_MAX) else { return true };
            let made = keys().and_then(|keys| keys.create(&request.name));
            reply(w, made.map(|(key, token)| {
                log_change(r, "made", &key);
                let mut entries = fields(&key);
                entries.push(("key", GoValue::from(token.as_str())));
                object(entries)
            }));
        }
        (["read-only-keys", id], "DELETE") => reply(w, keys().and_then(|keys| {
            log_change(r, "revoked", &keys.revoke(id)?);
            list_value(&keys)
        })),
        _ => return false,
    }
    true
}

pub(super) fn known(parts: &[&str]) -> bool {
    matches!(parts, ["read-only-keys"] | ["read-only-keys", _])
}
