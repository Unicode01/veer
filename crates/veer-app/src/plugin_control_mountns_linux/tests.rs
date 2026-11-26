//! Ports of plugin_control_mountns_linux_test.go. The service lifecycle
//! case (TestPluginHostMountNamespaceServiceLifecycle) drives 3c-7's
//! namespace provider inside a deployment unit; it is in
//! plugin_control_netns_linux/tests.rs.

use super::*;

/// The environment is process-wide: these tests take turns.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct EnvGuard(Option<String>);

impl EnvGuard {
    fn set(value: &str) -> EnvGuard {
        let previous = std::env::var(PLUGIN_HOST_MOUNT_NAMESPACE_ENV).ok();
        std::env::set_var(PLUGIN_HOST_MOUNT_NAMESPACE_ENV, value);
        EnvGuard(previous)
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.0.take() {
            Some(value) => std::env::set_var(PLUGIN_HOST_MOUNT_NAMESPACE_ENV, value),
            None => std::env::remove_var(PLUGIN_HOST_MOUNT_NAMESPACE_ENV),
        }
    }
}

/// Go TestPluginHostMountNamespaceOperation.
#[test]
fn plugin_host_mount_namespace_operation() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    for (name, path, want_error) in [("direct", "", false), ("missing", "/does-not-exist/veer-mount-namespace", true), ("wrong-type", "/proc/self/ns/net", true)] {
        let _env = EnvGuard::set(path);
        let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = called.clone();
        let result = run_linux_plugin_host_mount_operation(move || {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        });
        let called = called.load(std::sync::atomic::Ordering::SeqCst);
        assert!(result.is_err() == want_error && called != want_error, "{name}: called={called} error={result:?}");
        if name == "missing" {
            assert_eq!(format!("{:#}", result.unwrap_err()), "open host mount namespace: no such file or directory");
        } else if name == "wrong-type" {
            assert_eq!(format!("{:#}", result.unwrap_err()), "validate host mount namespace: not a mount namespace");
        }
    }
    let _env = EnvGuard::set("");
    let err = run_linux_plugin_host_mount_operation(|| Err(anyhow!("operation failed"))).unwrap_err();
    assert_eq!(format!("{err:#}"), "operation failed");
}

/// A regular file is not a namespace (Go's ioctl failed with ENOTTY).
#[test]
fn plugin_host_mount_namespace_rejects_regular_files() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let _env = EnvGuard::set("/proc/self/status");
    let err = open_linux_plugin_host_mount_namespace().unwrap_err();
    assert_eq!(format!("{err:#}"), "validate host mount namespace: inappropriate ioctl for device");
}

/// Entering the host's own mount namespace works (root only: setns needs
/// CAP_SYS_ADMIN); run inside the test wrapper's private mount namespace.
#[test]
#[ignore = "root: setns into a mount namespace"]
fn root_plugin_host_mount_namespace_enters_the_named_namespace() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let _env = EnvGuard::set("/proc/1/ns/mnt");
    let own = std::fs::read_link("/proc/thread-self/ns/mnt").unwrap();
    let target = std::fs::read_link("/proc/1/ns/mnt").unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    let slot = seen.clone();
    run_linux_plugin_host_mount_operation(move || {
        *slot.lock().unwrap() = Some(std::fs::read_link("/proc/thread-self/ns/mnt")?);
        Ok(())
    })
    .unwrap();
    assert_eq!(seen.lock().unwrap().clone().unwrap(), target);
    assert_eq!(std::fs::read_link("/proc/thread-self/ns/mnt").unwrap(), own, "the caller's namespace must not change");
}
