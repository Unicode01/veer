//! `/api/settings/config` and `/api/settings/restart` (not in Go):
//! config.json from the Settings page (host_config.rs). The settings and
//! where they stand, a change checked without writing it, a change saved
//! (the live ones take effect at once) and a restart for the others. Keys
//! and other secrets are neither shown nor touched. A change that would
//! lock out whoever makes it is refused.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::Result;
use veer_gocompat::json::GoValue;
use veer_gocompat::time::GoTime;

use super::{read_body, reply};
use crate::api::{api_listen_addr, listen_address, listen_tcp, panel_reaches_remote_clients, ApiDeps};
use crate::api_listener::api_addr_ip;
use crate::api_tls::{load_x509_key_pair, resolve_panel_tls_path};
use crate::config_web_auth::{parse_trusted_proxy, WEB_AUTH_REALM_SYSTEM};
use crate::gohttp::{Request, ResponseWriter};
use crate::host_config::{self as hc, Apply, AutoValues, Field, Kind, LiveConfig};
use crate::host_restore::address_on_this_host;
use crate::host_settings::{object, refusal, HostSettings};
use crate::model::Config;
use crate::system_accounts::SystemLoginPolicy;
use crate::web_auth::request_web_identity;

const CONFIG_BODY_MAX: i64 = 64 << 10;
/// The answer to the request goes out before the daemon stops.
const RESTART_DELAY: Duration = Duration::from_millis(500);

fn texts(items: &[&str]) -> GoValue {
    GoValue::Array(items.iter().map(|item| GoValue::from(*item)).collect())
}

fn default_value(kind: &Kind) -> GoValue {
    match *kind {
        Kind::Bool(default) => GoValue::Bool(default),
        Kind::Int { default, .. } => GoValue::Int(default),
        Kind::Choice(_, default) | Kind::Address(default) => GoValue::from(default),
        Kind::Words(default) | Kind::Subset(_, default) => texts(default),
        Kind::Networks => GoValue::Array(Vec::new()),
    }
}

/// `auto`: what the setting stands for on this host now when it is left to
/// Veer.
fn field_value(field: &Field, value: GoValue, set: bool, pending: bool, auto: Option<GoValue>) -> GoValue {
    let kind = match field.kind {
        Kind::Bool(_) => "bool",
        Kind::Int { .. } => "int",
        Kind::Choice(..) => "choice",
        Kind::Address(_) => "address",
        Kind::Words(_) => "words",
        Kind::Networks => "networks",
        Kind::Subset(..) => "subset",
    };
    let mut entries = vec![
        ("key", GoValue::from(field.key.as_str())),
        ("section", GoValue::from(field.section)),
        ("type", GoValue::from(kind)),
        ("apply", GoValue::from(if field.apply == Apply::Live { "live" } else { "restart" })),
        ("value", value),
        ("default", default_value(&field.kind)),
        ("set", GoValue::Bool(set)),
        ("pending", GoValue::Bool(pending)),
    ];
    if field.locked {
        entries.push(("locked", GoValue::Bool(true)));
    }
    if !field.available {
        entries.push(("available", GoValue::Bool(false)));
    }
    match field.kind {
        Kind::Int { min, max, auto, .. } => {
            entries.extend([("min", GoValue::Int(min)), ("max", GoValue::Int(max))]);
            if auto {
                entries.push(("auto", GoValue::Bool(true)));
            }
        }
        Kind::Choice(choices, _) | Kind::Subset(choices, _) => entries.push(("choices", texts(choices))),
        _ => {}
    }
    if let Some(auto) = auto {
        entries.push(("auto_value", auto));
    }
    object(entries)
}

/// What the running daemon uses for `field`: the live settings as they
/// are now, the others as it started.
fn running(field: &Field, live: Option<&LiveConfig>, cfg: &Config) -> GoValue {
    let Some(live) = live.filter(|_| field.apply == Apply::Live) else {
        return hc::effective(cfg, &field.key);
    };
    match field.key.as_str() {
        "tags" => GoValue::Array(live.tags().into_iter().map(GoValue::from).collect()),
        "web_session_idle_minutes" => GoValue::Int(live.session_idle_timeout().as_secs() as i64 / 60),
        "web_session_max_hours" => GoValue::Int(live.session_lifetime().as_secs() as i64 / 3600),
        "managed_network_auto_repair" => GoValue::Bool(live.managed_network_auto_repair()),
        _ => hc::effective(cfg, &field.key),
    }
}

/// The settings as the file has them, and which of them wait for a
/// restart.
fn config_value(settings: &HostSettings, d: &ApiDeps) -> Result<GoValue> {
    let file = hc::read_config_file(&settings.paths.config_path).map_err(|err| refusal(500, "unreadable", format!("{err:#}")))?;
    let live = d.auth.as_ref().map(|auth| auth.live.as_ref());
    let kernel = d.pm.as_ref().map(|pm| pm.snapshot_kernel_runtime_shared(GoTime::default(), false));
    let auto = AutoValues::new(&d.cfg, &file.loaded, kernel.as_ref());
    let mut fields = Vec::new();
    let mut pending = Vec::new();
    for field in hc::fields() {
        let value = hc::effective(&file.loaded, &field.key);
        let waiting = value != running(&field, live, &d.cfg);
        if waiting {
            pending.push(GoValue::from(field.key.as_str()));
        }
        let auto = auto.of(&field.key).filter(|_| field.available);
        fields.push(field_value(&field, value, hc::is_set(&file.data, &field.key), waiting, auto));
    }
    Ok(object(vec![
        ("revision", GoValue::from(file.revision.as_str())),
        (
            "restart",
            object(vec![
                ("available", GoValue::Bool(crate::daemon_restart::service_manager().is_some())),
                ("hot", GoValue::Bool(crate::daemon_restart::hot_restart_available())),
                ("requested", GoValue::Bool(crate::daemon_restart::restart_requested())),
                ("restore_pending", GoValue::Bool(settings.restore_pending())),
            ]),
        ),
        ("pending_restart", GoValue::Array(pending)),
        ("fields", GoValue::Array(fields)),
    ]))
}

/// A change as the page sends it: `{"revision": "…", "changes": {key:
/// value or null}}`.
fn read_change(w: &mut ResponseWriter, r: &mut Request) -> Option<(String, Vec<(String, GoValue)>)> {
    let body = read_body::<GoValue>(w, r, CONFIG_BODY_MAX)?;
    let revision = body.get("revision").and_then(GoValue::as_str).unwrap_or_default().to_string();
    let Some(changes) = body.get("changes").and_then(GoValue::as_object) else {
        super::write_failure(w, &refusal(400, "no_change", "changes must be an object of settings"));
        return None;
    };
    Some((revision, changes.iter().map(|(key, value)| (key.clone(), value.clone())).collect()))
}

/// The file with the change made and the config the daemon would load
/// from it, after every check.
fn planned(settings: &HostSettings, d: &ApiDeps, r: &Request, revision: &str, changes: &[(String, GoValue)]) -> Result<(Vec<u8>, Config)> {
    let file = hc::read_config_file(&settings.paths.config_path).map_err(|err| refusal(500, "unreadable", format!("{err:#}")))?;
    if !revision.is_empty() && revision != file.revision {
        return Err(refusal(409, "changed", "config.json changed since the page read it: look at it again"));
    }
    let (data, next) = hc::plan_changes(&settings.paths.config_path, &file.data, changes)?;
    let changed = |name: &str| changes.iter().any(|(key, _)| key == name);
    if changed("web_bind") {
        host_address(&next.web_bind)?;
    }
    if crate::edition::NET_API {
        // Without either Veer ends each start before anyone can reach it,
        // and the service manager starts it again, without end.
        if changed("web_port") || changed("web_bind") {
            free_to_listen(&api_listen_addr(Some(&d.cfg)), &api_listen_addr(Some(&next)))?;
        }
        if changed("web_tls") && next.web_tls_enabled() {
            named_certificate(&settings.paths.base_dir, &next)?;
        }
    }
    // Only a way in the change takes away: one already closed (a session
    // that came in some other way) does not hold up other changes.
    if let Some((field, message)) = lockout(d, r, &next) {
        if lockout(d, r, &file.loaded).is_none_or(|(before, _)| before != field) {
            return Err(locked_out(field, &message));
        }
    }
    Ok((data, next))
}

/// Refuses the panel settings of a backup that would turn away whoever
/// restores it or take the panel away, or whose port something else has. An
/// address that is not on this host is none of these: the LAN the restore
/// brings back may make it before the panel listens.
pub(super) fn panel_settings_usable(d: &ApiDeps, r: &Request, next: &Config) -> Result<()> {
    if crate::edition::WEB_UI && d.cfg.web_ui_enabled() && !next.web_ui_enabled() {
        return Err(locked_out("web_ui_enabled", "the backup comes from a host whose panel is turned off"));
    }
    if crate::edition::NET_API && address_on_this_host(&next.web_bind) {
        free_to_listen(&api_listen_addr(Some(&d.cfg)), &api_listen_addr(Some(next)))?;
    }
    match lockout(d, r, next) {
        Some((field, message)) if lockout(d, r, &d.cfg).is_none_or(|(before, _)| before != field) => Err(locked_out(field, &message)),
        _ => Ok(()),
    }
}

/// A listen address this host has. `::` is none without IPv6.
fn host_address(bind: &str) -> Result<()> {
    if address_on_this_host(bind) {
        return Ok(());
    }
    Err(hc::refuse_change(422, "invalid_value", "web_bind", "is not an address of this host"))
}

/// Whether the panel, which listens on `now`, could listen on `next`.
fn free_to_listen(now: &str, next: &str) -> Result<()> {
    if now == next || listen_tcp(next).is_ok() {
        return Ok(());
    }
    let mut field = "web_port";
    if let (Ok(now), Ok(next)) = (listen_address(now), listen_address(next)) {
        if now.port() == next.port() {
            // The panel itself may be all that is in the way.
            let table = |file: &str| std::fs::read_to_string(file).unwrap_or_default();
            if !taken_by_another(&[table("/proc/net/tcp"), table("/proc/net/tcp6")], now, next.ip()) {
                return Ok(());
            }
            field = "web_bind";
        }
    }
    Err(hc::refuse_change(422, "port_in_use", field, "is in use on this host"))
}

/// Whether anything but the panel on `now` keeps `next` from being listened
/// on with the same port. A listener on `::` beside the panel's own takes
/// IPv6 only: with IPv4 as well the two could not both be there.
fn taken_by_another(tables: &[String], now: SocketAddr, next: IpAddr) -> bool {
    let listeners = tables.iter().flat_map(|table| table.lines()).filter_map(proc_net_listener);
    listeners.filter(|listener| listener.port() == now.port() && listener.ip() != now.ip()).any(|listener| {
        let ip = listener.ip();
        let same_family = ip.is_ipv4() == next.is_ipv4();
        (next.is_unspecified() && (same_family || next.is_ipv6())) || (same_family && (ip == next || ip.is_unspecified()))
    })
}

/// The listener of a line of /proc/net/tcp or tcp6: its address in hex, as
/// the kernel's 32-bit words in memory, a colon and the port; state 0A.
fn proc_net_listener(line: &str) -> Option<SocketAddr> {
    let mut fields = line.split_whitespace().skip(1);
    let (address, port) = fields.next()?.split_once(':')?;
    if fields.nth(1)? != "0A" {
        return None;
    }
    let word = |at: usize| u32::from_str_radix(address.get(at..at + 8)?, 16).ok().map(u32::to_ne_bytes);
    let ip = match address.len() {
        8 => IpAddr::from(word(0)?),
        32 => IpAddr::from(<[u8; 16]>::try_from([word(0)?, word(8)?, word(16)?, word(24)?].concat()).ok()?).to_canonical(),
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}

/// The certificate files config.json names, if it does: with those Veer
/// makes none of its own.
fn named_certificate(base_dir: &str, next: &Config) -> Result<()> {
    if next.web_tls_cert_file.is_empty() {
        return Ok(());
    }
    let path = |file: &str| resolve_panel_tls_path(base_dir, file);
    match load_x509_key_pair(&path(&next.web_tls_cert_file), &path(&next.web_tls_key_file)) {
        Ok(_) => Ok(()),
        Err(err) => Err(hc::refuse_change(422, "certificate_unreadable", "web_tls", &format!("{err:#}"))),
    }
}

fn locked_out(field: &str, message: &str) -> anyhow::Error {
    hc::refuse_change(409, "lockout", field, message)
}

/// Refuses a config that would turn away the request's own way in: its
/// realm, account, connection or the address it came to. The local
/// socket is root on this host, who can always repair config.json.
fn lockout(d: &ApiDeps, r: &Request, next: &Config) -> Option<(&'static str, String)> {
    let identity = request_web_identity(r)?;
    if identity.realm == crate::api_local::LOCAL_API_REALM {
        return None;
    }
    let system = identity.realm == WEB_AUTH_REALM_SYSTEM;
    if !next.web_auth_realm_enabled(&identity.realm) {
        let how = if system { "you are signed in with a system account" } else { "you are signed in with the API key" };
        return Some(("web_auth_realms", format!("{how}: keep that way of signing in, or sign in another way first")));
    }
    let peer = api_addr_ip(&r.remote_addr);
    let remote = !peer.is_some_and(|ip| veer_sys::goip::is_loopback(&ip));
    if remote && !panel_reaches_remote_clients(next) {
        return Some(("web_bind", "the panel would listen only on this host, and you are using it from another one".to_string()));
    }
    let auth = d.auth.as_ref()?;
    if !system {
        return None;
    }
    let policy = SystemLoginPolicy { admin_groups: next.web_admin_groups().to_vec(), root_login: next.web_root_login_allowed() };
    if !matches!(auth.accounts.account(&identity.user, &policy), Ok((Some(_), ""))) {
        let field = if identity.user == "root" && !policy.root_login { "web_root_login" } else { "web_admin_groups" };
        return Some((field, format!("{} could no longer sign in", identity.user)));
    }
    // A system session needs HTTPS, this host or a trusted proxy.
    let transport = auth.transport(r);
    if transport.via_proxy {
        let trusted = next.web_trusted_proxies.iter().filter_map(|value| parse_trusted_proxy(value.trim()).ok()).any(|net| peer.is_some_and(|ip| net.contains(&ip)));
        if !trusted {
            return Some(("web_trusted_proxies", "your connection comes through a proxy this list would no longer trust".to_string()));
        }
    } else if remote && r.tls.is_some() && !next.web_tls_enabled() {
        return Some(("web_tls", "a system account signs in from another host only over HTTPS".to_string()));
    }
    None
}

fn keys(changes: &[(String, GoValue)]) -> String {
    changes.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>().join(", ")
}

fn check(w: &mut ResponseWriter, r: &mut Request, settings: &HostSettings, d: &ApiDeps) {
    let Some((revision, changes)) = read_change(w, r) else { return };
    reply(w, planned(settings, d, r, &revision, &changes).map(|_| object(vec![("ok", GoValue::Bool(true))])));
}

fn save(w: &mut ResponseWriter, r: &mut Request, settings: &HostSettings, d: &ApiDeps) {
    let Some((revision, changes)) = read_change(w, r) else { return };
    let saved = {
        let _changing = settings.config_file.lock();
        planned(settings, d, r, &revision, &changes).and_then(|(data, next)| {
            crate::plugin_repository::write_plugin_package_file_atomic(&settings.paths.config_path, &data, true, 0o600)?;
            Ok(next)
        })
    };
    let saved = saved.and_then(|next| {
        if let Some(auth) = &d.auth {
            auth.live.apply(&next);
        }
        let who = request_web_identity(r).map(|identity| identity.name()).unwrap_or_default();
        veer_gocompat::log::printf!("settings: config.json: {} changed by {who}", keys(&changes));
        config_value(settings, d)
    });
    reply(w, saved);
}

fn restart(w: &mut ResponseWriter, r: &mut Request, settings: &HostSettings) {
    let Some(_) = read_body::<GoValue>(w, r, 1 << 10) else { return };
    // A staged restore is applied by a start that takes over nothing.
    let hot = !settings.restore_pending();
    let restarted = match crate::daemon_restart::request_settings_restart(RESTART_DELAY, hot) {
        None => Err(refusal(409, "no_service_manager", "Veer was not started by a service manager that would start it again: restart it on the host")),
        Some(kind) => {
            let who = request_web_identity(r).map(|identity| identity.name()).unwrap_or_default();
            veer_gocompat::log::printf!("settings: {kind} restart asked for by {who}");
            Ok(object(vec![("restarting", GoValue::Bool(true)), ("kind", GoValue::from(kind))]))
        }
    };
    reply(w, restarted);
}

/// The routes of this file; false when `parts` is none of them.
pub(super) fn route(w: &mut ResponseWriter, r: &mut Request, d: &ApiDeps, settings: &HostSettings, parts: &[&str]) -> bool {
    match (parts, r.method.as_str()) {
        (["config"], "GET") => reply(w, config_value(settings, d)),
        (["config"], "PUT") => save(w, r, settings, d),
        (["config", "check"], "POST") => check(w, r, settings, d),
        (["restart"], "POST") => restart(w, r, settings),
        _ => return false,
    }
    true
}

pub(super) fn known(parts: &[&str]) -> bool {
    matches!(parts, ["config"] | ["config", "check"] | ["restart"])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lines as Linux writes them on a little-endian host, where the panel
    /// listens on 127.0.0.1:8080.
    #[test]
    #[cfg(target_endian = "little")]
    fn another_listener_on_the_port_is_told_from_the_panel() {
        let line = |address: &str, state: &str| format!("   0: {address}:1F90 00000000:0000 {state} 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n");
        let head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n".to_string();
        let now: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let panel = head.clone() + &line("0100007F", "0A");
        let taken = |v4: &str, v6: &str, next: &str| taken_by_another(&[panel.clone() + v4, head.clone() + v6], now, next.parse().unwrap());
        for next in ["0.0.0.0", "::", "192.0.2.1", "::1"] {
            assert!(!taken("", "", next), "{next}: only the panel is there");
            // A connection on the port is no listener.
            assert!(!taken(&line("010200C0", "01"), "", next), "{next}");
        }
        // 192.0.2.1
        let lan = line("010200C0", "0A");
        assert_eq!(["0.0.0.0", "::", "192.0.2.1", "192.0.2.2", "::1"].map(|next| taken(&lan, "", next)), [true, true, true, false, false]);
        // ::, which cannot take IPv4 beside the panel, and ::1.
        let all = line(&"0".repeat(32), "0A");
        assert_eq!(["0.0.0.0", "::", "192.0.2.1", "::1"].map(|next| taken("", &all, next)), [false, true, false, true]);
        let local = line("00000000000000000000000001000000", "0A");
        assert_eq!(["0.0.0.0", "::", "2001:db8::1", "::1"].map(|next| taken("", &local, next)), [false, true, false, true]);
        assert_eq!(proc_net_listener(&line("0000000000000000FFFF0000010200C0", "0A")), Some("192.0.2.1:8080".parse().unwrap()));
        assert_eq!((proc_net_listener(&head), proc_net_listener("")), (None, None));
    }

    /// The same with real listeners.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_panel_moves_to_every_address_only_when_nothing_else_has_its_port() {
        let panel = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let now = panel.local_addr().unwrap();
        let every = format!("0.0.0.0:{}", now.port());
        free_to_listen(&now.to_string(), &every).unwrap();
        let other = std::net::TcpListener::bind(("127.0.0.2", now.port())).unwrap();
        for next in [every.clone(), format!("127.0.0.2:{}", now.port())] {
            let refused = free_to_listen(&now.to_string(), &next).unwrap_err();
            let refused = refused.downcast_ref::<hc::ChangeRefusal>().unwrap();
            assert_eq!((refused.code, refused.field.as_str()), ("port_in_use", "web_bind"), "{next}");
        }
        free_to_listen(&now.to_string(), &format!("127.0.0.3:{}", now.port())).unwrap();
        let named = format!("localhost:{}", now.port());
        assert!(free_to_listen(&named, &every).is_err());
        drop(other);
        free_to_listen(&now.to_string(), &every).unwrap();
        // The address by its name, the way config.json may have it.
        for (now, next) in [(&named, &every), (&now.to_string(), &named)] {
            free_to_listen(now, next).unwrap();
        }
    }
}
