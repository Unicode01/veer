//! Port of system_accounts_test.go; the fixtures (`standard_test_accounts`,
//! the known hashes) are shared with the web_auth tests. The Linux
//! integration test (system_accounts_integration_linux_test.go) is in
//! [`integration`].

use std::sync::Arc;

#[cfg(target_os = "linux")]
mod integration;

use veer_gocompat::time::{GoTime, Location};

use super::*;
use crate::config_web_auth::DEFAULT_WEB_ADMIN_GROUPS;
use crate::db::test_support::TempDir;

// Known hashes of "Hello world!" (see internal/unixcrypt).
pub const TEST_HASH_MD5: &str = "$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1";
pub const TEST_HASH_SHA512: &str =
    "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";
pub const TEST_HASH_YES: &str = "$y$j75$saltsaltsaltsaltsalt..$yV5eLO3gNlU9v6pzxkwgPk44iniP5.vzmlDY/bGIA53";
pub const TEST_PASSWORD: &str = "Hello world!";

/// Go `testAccountsNow`: 2026-11-20 12:00:00 UTC.
pub fn test_accounts_now() -> GoTime {
    GoTime::date(2026, 11, 20, 12, 0, 0, 0, Location::Utc)
}

pub fn test_shadow_day(offset: i64) -> String {
    (test_accounts_now().unix_sec() / 86400 + offset).to_string()
}

pub fn write_test_account_files(dir: &TempDir, passwd: &str, shadow: &str, group: &str) -> SystemAccountFiles {
    write_test_account_files_in(&dir.0.to_string_lossy(), passwd, shadow, group)
}

pub fn write_test_account_files_in(dir: &str, passwd: &str, shadow: &str, group: &str) -> SystemAccountFiles {
    let join = |name: &str| std::path::Path::new(dir).join(name).to_string_lossy().into_owned();
    let files = SystemAccountFiles { passwd: join("passwd"), shadow: join("shadow"), group: join("group") };
    for (path, data) in [(&files.passwd, passwd), (&files.shadow, shadow), (&files.group, group)] {
        std::fs::write(path, data).unwrap();
    }
    files
}

/// Go `standardTestAccounts`.
pub fn standard_test_accounts(dir: &TempDir) -> SystemAccountFiles {
    standard_test_accounts_in(&dir.0.to_string_lossy())
}

/// Go `standardTestAccounts` in any directory.
pub fn standard_test_accounts_in(dir: &str) -> SystemAccountFiles {
    let day = test_shadow_day(-10);
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
        toor:x:0:0:second root:/root:/bin/sh\n\
        alice:x:1000:1000::/home/alice:/bin/bash\n\
        bob:x:1001:10::/home/bob:/bin/bash\n\
        carol:x:1002:1002::/home/carol:/bin/bash\n\
        dave:x:1003:1003::/home/dave:/bin/bash\n\
        locked:x:1004:1004::/:/bin/sh\n\
        nopass:x:1005:1005::/:/bin/sh\n\
        expired:x:1006:1006::/:/bin/sh\n\
        zero:x:1007:1007::/:/bin/sh\n\
        mustchange:x:1008:1008::/:/bin/sh\n\
        aged:x:1009:1009::/:/bin/sh\n\
        inactive:x:1010:1010::/:/bin/sh\n\
        des:x:1011:1011::/:/bin/sh\n\
        bang:x:1012:1012::/:/bin/sh\n\
        future:x:1013:1013::/:/bin/sh\n\
        noshadow:x:1014:1014::/:/bin/sh\n\
        +nisuser::::::\n";
    let shadow = format!(
        "root:{TEST_HASH_SHA512}:{day}:0:99999:7:::\n\
         toor:{TEST_HASH_MD5}:{day}:0:99999:7:::\n\
         alice:{TEST_HASH_YES}:{day}:0:99999:7:::\n\
         bob:{TEST_HASH_MD5}:{day}::::::\n\
         carol:{TEST_HASH_MD5}:{day}:0:99999:7:::\n\
         dave:{TEST_HASH_MD5}:{day}:0:99999:7:::\n\
         locked:!{TEST_HASH_MD5}:{day}:0:99999:7:::\n\
         nopass::{day}:0:99999:7:::\n\
         expired:{TEST_HASH_MD5}:{day}:0:99999:7::{}:\n\
         zero:{TEST_HASH_MD5}:{day}:0:99999:7::0:\n\
         mustchange:{TEST_HASH_MD5}:0:0:99999:7:::\n\
         aged:{TEST_HASH_MD5}:{}:0:30:7:::\n\
         inactive:{TEST_HASH_MD5}:{}:0:30:7:5::\n\
         des:abJnggxhB/yWI:{day}:0:99999:7:::\n\
         bang:*:{day}:0:99999:7:::\n\
         future:{TEST_HASH_MD5}:{day}:0:99999:7::{}:\n",
        test_shadow_day(-1),
        test_shadow_day(-100),
        test_shadow_day(-100),
        test_shadow_day(30)
    );
    let group = "root:x:0:\n\
        wheel:x:10:\n\
        sudo:x:27:alice,locked,nopass,expired,zero,mustchange,aged,inactive,des,bang,future\n\
        admins:x:500:dave\n\
        carol:x:1002:\n";
    write_test_account_files_in(dir, passwd, &shadow, group)
}

fn fixed_store(files: SystemAccountFiles) -> SystemAccountStore {
    let store = new_system_account_store(files);
    store.set_now(Arc::new(test_accounts_now));
    store
}

fn defaults() -> SystemLoginPolicy {
    SystemLoginPolicy { admin_groups: DEFAULT_WEB_ADMIN_GROUPS.iter().map(|s| s.to_string()).collect(), root_login: true }
}

// TestSystemAccountAdministratorPolicy.
#[test]
fn system_account_administrator_policy() {
    let dir = TempDir::new();
    let store = fixed_store(standard_test_accounts(&dir));
    let admins = SystemLoginPolicy { admin_groups: vec!["admins".into()], root_login: true };
    let no_root = SystemLoginPolicy { admin_groups: defaults().admin_groups, root_login: false };
    let no_groups = SystemLoginPolicy { admin_groups: Vec::new(), root_login: true };
    for (user, policy, want) in [
        ("root", defaults(), ""),
        ("toor", defaults(), ""),
        ("alice", defaults(), ""),
        ("bob", defaults(), ""),
        ("carol", defaults(), SYSTEM_LOGIN_NOT_ADMIN),
        ("dave", defaults(), SYSTEM_LOGIN_NOT_ADMIN),
        ("dave", admins.clone(), ""),
        ("root", no_root.clone(), SYSTEM_LOGIN_ROOT_DISABLED),
        ("toor", no_root.clone(), SYSTEM_LOGIN_ROOT_DISABLED),
        ("alice", no_root.clone(), ""),
        ("alice", no_groups.clone(), SYSTEM_LOGIN_NOT_ADMIN),
        ("root", no_groups.clone(), ""),
        ("nobody", defaults(), SYSTEM_LOGIN_UNKNOWN_USER),
        ("noshadow", defaults(), SYSTEM_LOGIN_UNKNOWN_USER),
        ("+nisuser", defaults(), SYSTEM_LOGIN_INVALID_USER),
        ("root:x", defaults(), SYSTEM_LOGIN_INVALID_USER),
        ("ro ot", defaults(), SYSTEM_LOGIN_INVALID_USER),
        ("", defaults(), SYSTEM_LOGIN_INVALID_USER),
    ] {
        let (_, reason) = store.account(user, &policy).unwrap_or_else(|e| panic!("account({user:?}): {e:#}"));
        assert_eq!(reason, want, "account({user:?}, {policy:?})");
    }
}

// TestSystemAccountShadowStates.
#[test]
fn system_account_shadow_states() {
    let dir = TempDir::new();
    let store = fixed_store(standard_test_accounts(&dir));
    for (user, want) in [
        ("locked", SYSTEM_LOGIN_LOCKED),
        ("bang", SYSTEM_LOGIN_LOCKED),
        ("nopass", SYSTEM_LOGIN_NO_PASSWORD),
        ("expired", SYSTEM_LOGIN_ACCOUNT_EXPIRED),
        ("zero", SYSTEM_LOGIN_ACCOUNT_EXPIRED),
        ("mustchange", SYSTEM_LOGIN_PASSWORD_EXPIRED),
        ("aged", SYSTEM_LOGIN_PASSWORD_EXPIRED),
        ("inactive", SYSTEM_LOGIN_ACCOUNT_INACTIVE),
        ("des", SYSTEM_LOGIN_UNSUPPORTED_HASH),
        ("future", ""),
    ] {
        let (_, reason) = store.account(user, &defaults()).unwrap();
        assert_eq!(reason, want, "account({user:?})");
    }
}

// TestSystemAccountPasswordVerification.
#[test]
fn system_account_password_verification() {
    let dir = TempDir::new();
    let store = fixed_store(standard_test_accounts(&dir));
    for user in ["root", "toor", "alice", "bob"] {
        let (account, reason) = store.account(user, &defaults()).unwrap();
        assert_eq!(reason, "", "account({user:?})");
        let account = account.unwrap();
        assert_eq!(verify_system_password(&account, TEST_PASSWORD), "", "{user}: correct password refused");
        assert_eq!(verify_system_password(&account, "hello world!"), SYSTEM_LOGIN_BAD_PASSWORD, "{user}");
        assert_eq!(verify_system_password(&account, ""), SYSTEM_LOGIN_EMPTY_PASSWORD, "{user}");
    }
}

// TestSystemAccountStoreRereadsChangedFiles.
#[test]
fn system_account_store_rereads_changed_files() {
    let dir = TempDir::new();
    let files = standard_test_accounts(&dir);
    let now = Arc::new(crate::gosync::Mutex::new(test_accounts_now()));
    let store = new_system_account_store(files.clone());
    let clock = Arc::clone(&now);
    store.set_now(Arc::new(move || clock.lock().clone()));
    assert_eq!(store.account("carol", &defaults()).unwrap().1, SYSTEM_LOGIN_NOT_ADMIN);
    std::fs::write(&files.group, "sudo:x:27:alice,carol\n").unwrap();
    // Same second, maybe same mtime: the size differs, so it is read again.
    assert_eq!(store.account("carol", &defaults()).unwrap().1, "");
    // A change that keeps size and mtime is picked up after the reload gap.
    let mtime = std::fs::metadata(&files.group).unwrap().modified().unwrap();
    std::fs::write(&files.group, "sudo:x:27:alice,carlo\n").unwrap();
    std::fs::File::options().write(true).open(&files.group).unwrap().set_modified(mtime).unwrap();
    assert_eq!(store.account("carol", &defaults()).unwrap().1, "", "within the reload gap: the cached answer");
    let later = now.lock().add(SYSTEM_ACCOUNT_FILE_RELOAD_GAP);
    *now.lock() = later;
    assert_eq!(store.account("carol", &defaults()).unwrap().1, SYSTEM_LOGIN_NOT_ADMIN);
}

// TestSystemAccountStoreReportsUnreadableFiles.
#[test]
fn system_account_store_reports_unreadable_files() {
    let dir = TempDir::new();
    let store = new_system_account_store(SystemAccountFiles {
        passwd: dir.join("missing-passwd"),
        shadow: dir.join("missing-shadow"),
        group: dir.join("missing-group"),
    });
    assert!(store.readable().is_err());
    assert!(store.account("root", &SystemLoginPolicy { admin_groups: Vec::new(), root_login: true }).is_err());
}

#[test]
fn account_files_follow_go_scanner_rules() {
    let dir = TempDir::new();
    let files = write_test_account_files(
        &dir,
        "# comment\r\nroot:x:0:0::/:/bin/sh\r\nroot:x:5:5::/:/bin/sh\n-x:x:1:1::/:/bin/sh\n:x:1:1::/:/bin/sh\nshort:x:1\n",
        &format!("root:{TEST_HASH_MD5}:1:0:99999:7:::"),
        "sudo:x:27: a , ,b",
    );
    let snapshot = read_system_account_snapshot(&files).unwrap();
    assert_eq!(snapshot.passwd.len(), 1);
    assert_eq!(snapshot.passwd["root"], SystemPasswdEntry { uid: 0, gid: 0 }, "first entry wins");
    assert_eq!(snapshot.shadow["root"].last_change, 1);
    assert_eq!(snapshot.shadow["root"].inactive, -1);
    assert_eq!(snapshot.groups[0].members, vec!["a".to_string(), "b".to_string()]);
    std::fs::write(&files.group, vec![b'x'; SYSTEM_ACCOUNT_FILE_MAX_BYTES + 1]).unwrap();
    let err = read_system_account_snapshot(&files).unwrap_err().to_string();
    assert!(err.ends_with(&format!("is larger than {SYSTEM_ACCOUNT_FILE_MAX_BYTES} bytes")), "{err}");
}
