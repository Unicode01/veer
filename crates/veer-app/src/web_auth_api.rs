//! Port of internal/app/web_auth_api.go: `GET /api/auth/session`,
//! `POST /api/auth/login`, `POST /api/auth/logout`.

use std::collections::BTreeMap;
use std::sync::Arc;

use veer_gocompat::json::{self, Decoder};
use veer_gocompat::time::{GoDuration, GoTime};

use crate::api::write_json;
use crate::config::go_trim_space;
use crate::config_web_auth::{WEB_AUTH_REALM_SYSTEM, WEB_AUTH_REALM_TOKEN};
use crate::gohttp::mux::ServeMux;
use crate::gohttp::{self, Request, ResponseWriter};
use crate::model::{WebAuthMethodsView, WebIdentityView, WebLoginRequest, WebRealmView, WebSessionInfoView, WebSessionView, WebTransportView};
use crate::system_accounts::{spend_system_login_decoy_hash, verify_system_password, SystemAccount};
use crate::read_only_keys::{is_read_only_key, READ_ONLY_KEY_ERROR_CODE};
use crate::web_auth::{request_web_identity, sanitize_log_user, short_session_id, web_auth_state_from_request, write_web_auth_error, WebAccess, WebAuth, WebIdentity, WEB_SYSTEM_LOGIN_SLOT_WAIT};

pub const WEB_AUTH_SESSION_PATH: &str = "/api/auth/session";
pub const WEB_AUTH_LOGIN_PATH: &str = "/api/auth/login";
pub const WEB_AUTH_LOGOUT_PATH: &str = "/api/auth/logout";
pub const WEB_LOGIN_BODY_MAX_BYTES: i64 = 16 << 10;

// Reasons the system realm is unavailable, for the login page.
pub const WEB_SYSTEM_REALM_DISABLED: &str = "disabled";
pub const WEB_SYSTEM_REALM_INSECURE: &str = "insecure_channel";
pub const WEB_SYSTEM_REALM_UNREADABLE: &str = "accounts_unreadable";

impl WebAuth {
    /// Go `register`.
    pub fn register(self: &Arc<Self>, mux: &mut ServeMux) {
        let a = Arc::clone(self);
        mux.handle_func(WEB_AUTH_SESSION_PATH, move |w, r| a.handle_session(w, r));
        let a = Arc::clone(self);
        mux.handle_func(WEB_AUTH_LOGIN_PATH, move |w, r| a.handle_login(w, r));
        let a = Arc::clone(self);
        mux.handle_func(WEB_AUTH_LOGOUT_PATH, move |w, r| a.handle_logout(w, r));
    }

    /// Go `methodsView`.
    pub fn methods_view(&self, r: &Request) -> WebAuthMethodsView {
        let mut view = WebAuthMethodsView { realms: self.cfg.web_auth_realms().into_iter().collect(), ..Default::default() };
        view.token = WebRealmView { enabled: self.cfg.web_auth_realm_enabled(WEB_AUTH_REALM_TOKEN), ..Default::default() };
        view.token.available = view.token.enabled;
        let mut system = WebRealmView { enabled: self.cfg.web_auth_realm_enabled(WEB_AUTH_REALM_SYSTEM), ..Default::default() };
        if self.cfg.web_root_login_allowed() {
            system.default_user = "root".into();
        }
        if !system.enabled {
            system.reason = WEB_SYSTEM_REALM_DISABLED.into();
        } else if !self.system_transport_allowed(r).0 {
            system.reason = WEB_SYSTEM_REALM_INSECURE.into();
        } else if self.accounts.readable().is_err() {
            system.reason = WEB_SYSTEM_REALM_UNREADABLE.into();
        } else {
            system.available = true;
        }
        view.system = system;
        view
    }

    /// Go `sessionView`.
    pub fn session_view(&self, r: &Request, identity: Option<&WebIdentity>) -> WebSessionView {
        let t = self.transport(r);
        let mut view = WebSessionView {
            methods: self.methods_view(r),
            transport: WebTransportView {
                secure: t.https,
                loopback: !t.via_proxy && !t.relayed && t.peer.map(|p| veer_sys::goip::is_loopback(&p)).unwrap_or(false),
            },
            ..Default::default()
        };
        if let Some(state) = web_auth_state_from_request(r) {
            view.refused = state.refused.clone();
        }
        let Some(identity) = identity else { return view };
        view.authenticated = true;
        view.read_only = identity.access != WebAccess::Full || crate::api_read_only::api_request_read_only(r);
        view.missing_parts = crate::edition::missing_panel_parts().into();
        view.refused = String::new();
        view.identity = Some(Box::new(WebIdentityView {
            realm: identity.realm.clone(),
            user: identity.user.clone(),
            name: identity.name(),
            via: identity.via.clone(),
        }));
        if let Some(ticket) = &identity.ticket {
            view.session = Some(Box::new(WebSessionInfoView {
                issued_at: GoTime::unix(ticket.issued_at, 0).utc(),
                expires_at: self.session_expiry(ticket).utc(),
                idle_timeout_seconds: GoDuration::from_std(self.live.session_idle_timeout()).nanoseconds() / 1_000_000_000,
            }));
        }
        view
    }

    /// Go `handleSession`.
    pub fn handle_session(&self, w: &mut ResponseWriter, r: &mut Request) {
        if r.method != "GET" {
            gohttp::error(w, "method not allowed", 405);
            return;
        }
        w.header().set("Cache-Control", "no-store");
        let identity = request_web_identity(r);
        let mut view = self.session_view(r, identity.as_ref());
        // Not to a request that has the cookie alone (see web_auth.rs).
        if let Some(ticket) = identity.and_then(|identity| identity.ticket).filter(|ticket| self.csrf_token_matches(r, ticket)) {
            view.csrf_token = self.csrf_token(&ticket);
        }
        write_json(w, 200, &view);
    }

    /// Go `handleLogin`.
    pub fn handle_login(&self, w: &mut ResponseWriter, r: &mut Request) {
        if r.method != "POST" {
            gohttp::error(w, "method not allowed", 405);
            return;
        }
        w.header().set("Cache-Control", "no-store");
        // A JSON body cannot come from a cross-site form without a CORS
        // preflight, which the panel never grants.
        match gohttp::mime::parse_media_type(r.header.get("Content-Type")) {
            Ok((media_type, _)) if media_type == "application/json" => {}
            _ => {
                write_web_auth_error(w, 415, "bad_request", "login requires a JSON body");
                return;
            }
        }
        if !self.same_origin_request(r) {
            write_web_auth_error(w, 403, "cross_origin", "request origin does not match this panel");
            return;
        }
        // Not even read: whoever holds it back would hold a place among the
        // uploads.
        if r.content_length > WEB_LOGIN_BODY_MAX_BYTES {
            write_web_auth_error(w, 400, "bad_request", "invalid login request");
            return;
        }
        let client = self.client_key(r);
        let mut req = WebLoginRequest::default();
        r.body.limit(WEB_LOGIN_BODY_MAX_BYTES);
        {
            let mut decoder = Decoder::new(&mut r.body);
            decoder.disallow_unknown_fields();
            if decoder.decode(&mut req).is_err() {
                write_web_auth_error(w, 400, "bad_request", "invalid login request");
                return;
            }
            let mut rest = json::EmptyStruct;
            match decoder.decode(&mut rest) {
                Err(e) if e.is_eof() => {}
                _ => {
                    write_web_auth_error(w, 400, "bad_request", "invalid login request");
                    return;
                }
            }
        }
        let realm = veer_gocompat::strings::to_lower(go_trim_space(&req.realm));
        if realm != WEB_AUTH_REALM_SYSTEM && realm != WEB_AUTH_REALM_TOKEN {
            write_web_auth_error(w, 400, "bad_request", "realm must be system or token");
            return;
        }
        if !self.cfg.web_auth_realm_enabled(&realm) {
            self.logf(&format!("auth: login refused client={client} realm={realm} user={} reason=realm_disabled", sanitize_log_user(&req.username)));
            write_web_auth_error(w, 403, "realm_disabled", "this login method is not enabled (web_auth_realms)");
            return;
        }
        // Every credential check is counted before it runs; a success
        // clears the count, a request that could not be checked gives its
        // attempt back.
        let reserve_attempt = |w: &mut ResponseWriter| -> bool {
            let (allowed, retry_after) = self.limiter.allow_failure(&client);
            if !allowed {
                crate::api::write_api_auth_rate_limit(w, retry_after);
            }
            allowed
        };
        let mut user = String::new();
        let fingerprint;
        if realm == WEB_AUTH_REALM_TOKEN {
            let token = go_trim_space(&req.token);
            let matches = self.bearer_matches(token);
            // Whether that key is valid is not said.
            if !matches && is_read_only_key(token) {
                write_web_auth_error(w, 403, READ_ONLY_KEY_ERROR_CODE, "a read-only key does not sign in to the panel: use the API key");
                return;
            }
            if !reserve_attempt(w) {
                return;
            }
            if !matches {
                self.login_failed(w, &client, &realm, "", "bad_token");
                return;
            }
            fingerprint = self.token_fingerprint();
            if !self.transport(r).https {
                self.logf(&format!("auth: token login over plain HTTP client={client}; enable web_tls so the token is not sent in clear text"));
            }
        } else {
            let (allowed, why) = self.system_transport_allowed(r);
            if !allowed {
                self.logf(&format!(
                    "auth: login refused client={client} realm=system user={} reason=insecure_channel ({why})",
                    sanitize_log_user(&req.username)
                ));
                write_web_auth_error(w, 403, WEB_SYSTEM_REALM_INSECURE, "system account login needs HTTPS (web_tls) or a connection from this host");
                return;
            }
            if !reserve_attempt(w) {
                return;
            }
            let (account, reason, status) = self.verify_system_login(r, &req.username, &req.password);
            if status != 0 {
                self.limiter.release(&client);
                write_web_auth_error(w, status, "unavailable", "system account login is unavailable; see the Veer log");
                return;
            }
            if !reason.is_empty() {
                self.login_failed(w, &client, &realm, &req.username, reason);
                return;
            }
            let account = account.expect("account");
            fingerprint = self.system_fingerprint(&account.name, &account.hash);
            user = account.name;
        }
        self.limiter.reset(&client);
        if let Some(previous) = request_web_identity(r) {
            if let Some(ticket) = &previous.ticket {
                let _ = self.revoke_session(ticket);
            }
        }
        let ticket = self.new_session(w, r, &realm, &user, &fingerprint);
        self.logf(&format!(
            "auth: login accepted client={client} realm={realm} user={} session={}",
            sanitize_log_user(&user),
            short_session_id(&ticket.id)
        ));
        let csrf_token = self.csrf_token(&ticket);
        let identity = WebIdentity { realm, user, via: "session".into(), ticket: Some(ticket), access: WebAccess::Full };
        let mut view = self.session_view(r, Some(&identity));
        view.csrf_token = csrf_token;
        write_json(w, 200, &view);
    }

    /// Go `verifySystemLogin`: the status is non-zero when the login could
    /// not be decided at all.
    pub fn verify_system_login(&self, r: &Request, username: &str, password: &str) -> (Option<SystemAccount>, &'static str, u16) {
        if let Err(timed_out) = self.hash_slots_acquire(&r.ctx) {
            if timed_out {
                self.logf(&format!("auth: system login busy client={}", self.client_key(r)));
            }
            return (None, "", 503);
        }
        struct Release<'a>(&'a WebAuth);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.hash_slots_release();
            }
        }
        let _release = Release(self);
        let (account, reason) = match self.accounts.account(username, &self.login_policy()) {
            Ok(found) => found,
            Err(err) => {
                self.logf(&format!("auth: system accounts unreadable: {err:#}"));
                return (None, "", 503);
            }
        };
        if !reason.is_empty() {
            spend_system_login_decoy_hash(password);
            return (None, reason, 0);
        }
        let account = account.expect("account");
        let reason = verify_system_password(&account, password);
        if !reason.is_empty() {
            return (None, reason, 0);
        }
        (Some(account), "", 0)
    }

    /// Go `loginFailed`.
    fn login_failed(&self, w: &mut ResponseWriter, client: &str, realm: &str, user: &str, reason: &str) {
        self.logf(&format!("auth: login failed client={client} realm={realm} user={} reason={reason}", sanitize_log_user(user)));
        write_web_auth_error(w, 401, "invalid_credentials", "invalid credentials");
    }

    /// Go `handleLogout`.
    pub fn handle_logout(&self, w: &mut ResponseWriter, r: &mut Request) {
        if r.method != "POST" {
            gohttp::error(w, "method not allowed", 405);
            return;
        }
        w.header().set("Cache-Control", "no-store");
        // The middleware checks this of a request with a session only. A form
        // on another site comes without the cookie, and would still delete it.
        if !self.same_origin_request(r) {
            write_web_auth_error(w, 403, "cross_origin", "request origin does not match this panel");
            return;
        }
        if let Some(identity) = request_web_identity(r) {
            if let Some(ticket) = &identity.ticket {
                if let Err(err) = self.revoke_session(ticket) {
                    self.logf(&format!("auth: record logout: {err:#}"));
                }
                self.logf(&format!(
                    "auth: logout client={} realm={} user={} session={}",
                    self.client_key(r),
                    identity.realm,
                    sanitize_log_user(&identity.user),
                    short_session_id(&ticket.id)
                ));
            }
        }
        self.clear_session_cookie(w, r);
        let body: BTreeMap<String, bool> = [("ok".to_string(), true)].into_iter().collect();
        write_json(w, 200, &body);
    }
}

/// The slot wait of `verifySystemLogin` (10 s, or the client went away).
impl WebAuth {
    fn hash_slots_acquire(&self, ctx: &gohttp::RequestContext) -> Result<(), bool> {
        self.hash_slots_ref().acquire(WEB_SYSTEM_LOGIN_SLOT_WAIT, ctx)
    }

    fn hash_slots_release(&self) {
        self.hash_slots_ref().release();
    }
}
