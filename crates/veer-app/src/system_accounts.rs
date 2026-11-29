//! Port of internal/app/system_accounts.go: system account login reads
//! /etc/passwd, /etc/shadow and /etc/group directly (local accounts only,
//! no NSS or PAM) and applies the shadow fields the way pam_unix does.
//! Password hashes are checked by veer-unixcrypt (internal/unixcrypt).
//!
//! Every function here reads files or burns a password hash: blocking.

use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::time::{GoDuration, GoTime};

use crate::gosync::Mutex;

/// Go `systemAccountFiles`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemAccountFiles {
    pub passwd: String,
    pub shadow: String,
    pub group: String,
}

impl SystemAccountFiles {
    pub fn is_empty(&self) -> bool {
        self.passwd.is_empty() && self.shadow.is_empty() && self.group.is_empty()
    }
}

/// Go `defaultSystemAccountFiles`.
pub fn default_system_account_files() -> SystemAccountFiles {
    SystemAccountFiles { passwd: "/etc/passwd".into(), shadow: "/etc/shadow".into(), group: "/etc/group".into() }
}

pub const SYSTEM_ACCOUNT_FILE_MAX_BYTES: usize = 16 << 20;
pub const SYSTEM_ACCOUNT_FILE_RELOAD_GAP: GoDuration = GoDuration(30_000_000_000);
pub const SYSTEM_ACCOUNT_NAME_MAX_BYTES: usize = 256;

// Reasons a system account cannot log in. They go to the log, never to the
// client, which always gets the same "invalid credentials" answer.
pub const SYSTEM_LOGIN_INVALID_USER: &str = "invalid_user";
pub const SYSTEM_LOGIN_UNKNOWN_USER: &str = "unknown_user";
pub const SYSTEM_LOGIN_ROOT_DISABLED: &str = "root_disabled";
pub const SYSTEM_LOGIN_NOT_ADMIN: &str = "not_admin";
pub const SYSTEM_LOGIN_LOCKED: &str = "locked";
pub const SYSTEM_LOGIN_NO_PASSWORD: &str = "no_password";
pub const SYSTEM_LOGIN_ACCOUNT_EXPIRED: &str = "account_expired";
pub const SYSTEM_LOGIN_ACCOUNT_INACTIVE: &str = "account_inactive";
pub const SYSTEM_LOGIN_PASSWORD_EXPIRED: &str = "password_expired";
pub const SYSTEM_LOGIN_UNSUPPORTED_HASH: &str = "unsupported_hash";
pub const SYSTEM_LOGIN_BAD_PASSWORD: &str = "bad_password";
pub const SYSTEM_LOGIN_EMPTY_PASSWORD: &str = "empty_password";

/// Go `systemPasswdEntry`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemPasswdEntry {
    pub uid: u64,
    pub gid: u64,
}

/// Go `systemShadowEntry`: day fields are days since 1970-01-01, -1 when
/// empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemShadowEntry {
    pub hash: String,
    pub last_change: i64,
    pub max_days: i64,
    pub inactive: i64,
    pub expire: i64,
}

/// Go `systemGroupEntry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemGroupEntry {
    pub name: String,
    pub gid: u64,
    pub members: Vec<String>,
}

/// Go `systemAccountSnapshot`.
#[derive(Debug, Clone, Default)]
pub struct SystemAccountSnapshot {
    pub passwd: HashMap<String, SystemPasswdEntry>,
    pub shadow: HashMap<String, SystemShadowEntry>,
    pub groups: Vec<SystemGroupEntry>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SystemAccountFileState {
    mod_time: i64,
    size: i64,
}

struct StoreState {
    snapshot: Option<Arc<SystemAccountSnapshot>>,
    states: [SystemAccountFileState; 3],
    loaded_at: GoTime,
}

/// Go `systemAccountStore`: the parsed account files, read again when one
/// changes on disk or at the latest every 30 seconds.
pub struct SystemAccountStore {
    pub files: SystemAccountFiles,
    now: Mutex<Arc<dyn Fn() -> GoTime + Send + Sync>>,
    state: Mutex<StoreState>,
}

/// Go `systemAccount`.
#[derive(Debug, Clone, Default)]
pub struct SystemAccount {
    pub name: String,
    pub uid: u64,
    pub hash: String,
    pub shadow: SystemShadowEntry,
    pub admin: bool,
}

/// Go `systemLoginPolicy`.
#[derive(Debug, Clone, Default)]
pub struct SystemLoginPolicy {
    pub admin_groups: Vec<String>,
    pub root_login: bool,
}

fn file_state(path: &str) -> Result<SystemAccountFileState> {
    let info = std::fs::metadata(path).map_err(|e| anyhow!(veer_gocompat::os::path_error("stat", path, &e)))?;
    let mod_time = info
        .modified()
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or_default();
    Ok(SystemAccountFileState { mod_time, size: info.len() as i64 })
}

/// Go `newSystemAccountStore`.
pub fn new_system_account_store(files: SystemAccountFiles) -> SystemAccountStore {
    SystemAccountStore {
        files,
        now: Mutex::new(Arc::new(GoTime::now)),
        state: Mutex::new(StoreState { snapshot: None, states: Default::default(), loaded_at: GoTime::default() }),
    }
}

impl SystemAccountStore {
    /// Replaces the clock (Go tests set `store.now`).
    pub fn set_now(&self, now: Arc<dyn Fn() -> GoTime + Send + Sync>) {
        *self.now.lock() = now;
    }

    fn now(&self) -> GoTime {
        let now = Arc::clone(&self.now.lock());
        now()
    }

    /// Go `load`.
    pub fn load(&self) -> Result<Arc<SystemAccountSnapshot>> {
        let states = [file_state(&self.files.passwd)?, file_state(&self.files.shadow)?, file_state(&self.files.group)?];
        let now = self.now();
        let mut st = self.state.lock();
        if let Some(snapshot) = &st.snapshot {
            let age = now.sub(&st.loaded_at);
            if states == st.states && age < SYSTEM_ACCOUNT_FILE_RELOAD_GAP && age >= GoDuration(0) {
                return Ok(Arc::clone(snapshot));
            }
        }
        let snapshot = Arc::new(read_system_account_snapshot(&self.files)?);
        st.snapshot = Some(Arc::clone(&snapshot));
        st.states = states;
        st.loaded_at = now;
        Ok(snapshot)
    }

    /// Go `invalidate`: the next lookup reads the files again.
    pub fn invalidate(&self) {
        self.state.lock().snapshot = None;
    }

    /// Go `readable`: why the account files cannot be used, if they cannot.
    pub fn readable(&self) -> Result<()> {
        self.load().map(|_| ())
    }

    /// Go `account`: looks `name` up and decides whether it may log in
    /// under `policy`; the reason is "" when it may.
    pub fn account(&self, name: &str, policy: &SystemLoginPolicy) -> Result<(Option<SystemAccount>, &'static str)> {
        if !valid_system_account_name(name) {
            return Ok((None, SYSTEM_LOGIN_INVALID_USER));
        }
        let snapshot = self.load()?;
        let Some(pw) = snapshot.passwd.get(name) else { return Ok((None, SYSTEM_LOGIN_UNKNOWN_USER)) };
        // Hashes kept in /etc/passwd itself predate shadow files and are
        // not supported.
        let Some(sh) = snapshot.shadow.get(name) else { return Ok((None, SYSTEM_LOGIN_UNKNOWN_USER)) };
        let mut account = SystemAccount { name: name.to_string(), uid: pw.uid, hash: sh.hash.clone(), shadow: sh.clone(), admin: false };
        for group in &snapshot.groups {
            if !contains_string(&policy.admin_groups, &group.name) {
                continue;
            }
            if group.gid == pw.gid || contains_string(&group.members, name) {
                account.admin = true;
                break;
            }
        }
        if account.uid == 0 {
            if !policy.root_login {
                return Ok((Some(account), SYSTEM_LOGIN_ROOT_DISABLED));
            }
        } else if !account.admin {
            return Ok((Some(account), SYSTEM_LOGIN_NOT_ADMIN));
        }
        let reason = system_shadow_refusal(sh, &self.now());
        Ok((Some(account), reason))
    }
}

/// Go `readSystemAccountSnapshot`.
pub fn read_system_account_snapshot(files: &SystemAccountFiles) -> Result<SystemAccountSnapshot> {
    let mut snapshot = SystemAccountSnapshot::default();
    read_system_account_file(&files.passwd, |fields| {
        if fields.len() < 7 {
            return;
        }
        let uid = veer_gocompat::strconv::parse_uint(fields[2], 10, 32);
        let gid = veer_gocompat::strconv::parse_uint(fields[3], 10, 32);
        let (Ok(uid), Ok(gid)) = (uid, gid) else { return };
        snapshot.passwd.entry(fields[0].to_string()).or_insert(SystemPasswdEntry { uid, gid });
    })?;
    read_system_account_file(&files.shadow, |fields| {
        if fields.len() < 8 || snapshot.shadow.contains_key(fields[0]) {
            return;
        }
        snapshot.shadow.insert(
            fields[0].to_string(),
            SystemShadowEntry {
                hash: fields[1].to_string(),
                last_change: parse_shadow_days(fields[2]),
                max_days: parse_shadow_days(fields[4]),
                inactive: parse_shadow_days(fields[6]),
                expire: parse_shadow_days(fields[7]),
            },
        );
    })?;
    read_system_account_file(&files.group, |fields| {
        if fields.len() < 4 {
            return;
        }
        let Ok(gid) = veer_gocompat::strconv::parse_uint(fields[2], 10, 32) else { return };
        let members = fields[3]
            .split(',')
            .map(|m| crate::config::go_trim_space(m).to_string())
            .filter(|m| !m.is_empty())
            .collect();
        snapshot.groups.push(SystemGroupEntry { name: fields[0].to_string(), gid, members });
    })?;
    Ok(snapshot)
}

/// Go `readSystemAccountFile`: calls `line` for each colon-separated
/// entry; NIS compat entries (+name, -name) are skipped.
pub fn read_system_account_file(path: &str, mut line: impl FnMut(&[&str])) -> Result<()> {
    let file = std::fs::File::open(path).map_err(|e| anyhow!(veer_gocompat::os::path_error("open", path, &e)))?;
    let mut data = Vec::new();
    file.take(SYSTEM_ACCOUNT_FILE_MAX_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| anyhow!(veer_gocompat::os::path_error("read", path, &e)))?;
    if data.len() > SYSTEM_ACCOUNT_FILE_MAX_BYTES {
        return Err(anyhow!("{path} is larger than {SYSTEM_ACCOUNT_FILE_MAX_BYTES} bytes"));
    }
    // Go bufio.Scanner (ScanLines): lines split at \n, a trailing \r
    // dropped, then this code trims any further trailing \r.
    let text = String::from_utf8_lossy(&data);
    let mut lines: Vec<&str> = text.split('\n').collect();
    if text.ends_with('\n') {
        lines.pop();
    }
    for raw in lines {
        let text = raw.trim_end_matches('\r');
        if text.is_empty() || text.starts_with('#') || text.starts_with('+') || text.starts_with('-') {
            continue;
        }
        let fields: Vec<&str> = text.split(':').collect();
        if fields[0].is_empty() {
            continue;
        }
        line(&fields);
    }
    Ok(())
}

/// Go `parseShadowDays`.
pub fn parse_shadow_days(field: &str) -> i64 {
    let field = crate::config::go_trim_space(field);
    if field.is_empty() {
        return -1;
    }
    match veer_gocompat::strconv::parse_int(field, 10, 64) {
        Ok(v) if v >= 0 => v,
        _ => -1,
    }
}

/// Go `validSystemAccountName`: rejects names that could not be an entry
/// in the account files, before they are looked up or logged.
pub fn valid_system_account_name(name: &str) -> bool {
    if name.is_empty() || name.len() > SYSTEM_ACCOUNT_NAME_MAX_BYTES {
        return false;
    }
    if name.chars().any(|r| r == ':' || r == ',' || r == '/' || r.is_whitespace() || r.is_control()) {
        return false;
    }
    !name.starts_with('+') && !name.starts_with('-')
}

/// Go `systemShadowRefusal`: the shadow fields the way pam_unix reads them.
pub fn system_shadow_refusal(entry: &SystemShadowEntry, now: &GoTime) -> &'static str {
    if entry.hash.is_empty() {
        return SYSTEM_LOGIN_NO_PASSWORD;
    }
    if entry.hash.starts_with('!') || entry.hash.starts_with('*') {
        return SYSTEM_LOGIN_LOCKED;
    }
    if veer_unixcrypt::scheme(&entry.hash).is_empty() {
        return SYSTEM_LOGIN_UNSUPPORTED_HASH;
    }
    let today = now.unix_sec() / 86400;
    if entry.expire >= 0 && today >= entry.expire {
        return SYSTEM_LOGIN_ACCOUNT_EXPIRED;
    }
    if entry.last_change == 0 {
        // passwd -e: the password must be changed before the next login.
        return SYSTEM_LOGIN_PASSWORD_EXPIRED;
    }
    if entry.last_change > 0 && entry.max_days >= 0 && today - entry.last_change > entry.max_days {
        if entry.inactive >= 0 && today - entry.last_change > entry.max_days + entry.inactive {
            return SYSTEM_LOGIN_ACCOUNT_INACTIVE;
        }
        return SYSTEM_LOGIN_PASSWORD_EXPIRED;
    }
    ""
}

/// Go `verifySystemPassword`.
pub fn verify_system_password(account: &SystemAccount, password: &str) -> &'static str {
    if password.is_empty() {
        return SYSTEM_LOGIN_EMPTY_PASSWORD;
    }
    match veer_unixcrypt::verify(&account.hash, password) {
        Ok(()) => "",
        Err(veer_unixcrypt::VerifyError::Mismatch) => SYSTEM_LOGIN_BAD_PASSWORD,
        Err(_) => SYSTEM_LOGIN_UNSUPPORTED_HASH,
    }
}

/// Go `systemLoginDecoyHash`: costs about what a default yescrypt hash
/// costs, so an unknown or refused account answers as slowly as a wrong
/// password.
pub const SYSTEM_LOGIN_DECOY_HASH: &str = "$y$j9T$LdJMENpBABJJ3hIHjB1Bi.$iofk68xbXBoXKsxTyMBCh2qkQuzQZ2Zik521F9TsTq6";

/// Go `spendSystemLoginDecoyHash`.
pub fn spend_system_login_decoy_hash(password: &str) {
    let _ = veer_unixcrypt::verify(SYSTEM_LOGIN_DECOY_HASH, &format!("{password}\x00"));
}

/// Go `containsString`.
pub fn contains_string(values: &[String], want: &str) -> bool {
    values.iter().any(|value| value == want)
}

#[cfg(test)]
pub(crate) mod tests;
