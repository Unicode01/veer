//! Linked plugins: their files in the daemon's copy of the plugins
//! directory, the library they resolve to, and (in a build with some) the
//! worker inside this process.

use super::*;

const ALPHA: BuiltinPlugin = BuiltinPlugin {
    id: "alpha",
    version: "1.0.0",
    files: &[("plugin.json", br#"{"id":"alpha","version":"1.0.0"}"#), ("ui/index.html", b"<p>alpha</p>"), ("alpha.o", b"object")],
};
const BETA: BuiltinPlugin = BuiltinPlugin { id: "beta", version: "2.0.0", files: &[("plugin.json", br#"{"id":"beta","version":"2.0.0"}"#)] };

struct Dir(String);

impl Dir {
    fn new() -> Dir {
        Dir(veer_gocompat::os::mkdir_temp("", "veer-linked-plugins-").expect("temporary directory"))
    }

    fn path(&self, rel: &str) -> String {
        join_native(&self.0, rel)
    }

    fn read(&self, rel: &str) -> Option<String> {
        std::fs::read(self.path(rel)).ok().map(|data| String::from_utf8_lossy(&data).into_owned())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn files_are_written_where_no_plugin_of_that_id_is_installed() {
    let dir = Dir::new();
    // An installed beta, in a directory of another name.
    write_file(&dir.path("my-beta/plugin.json"), br#"{"id":"Beta","version":"9.0.0"}"#).expect("write");
    write_linked_plugins_in(&[ALPHA, BETA], &dir.0).expect("write plugins");
    assert_eq!(dir.read("alpha/ui/index.html").as_deref(), Some("<p>alpha</p>"));
    assert_eq!(dir.read("alpha/alpha.o").as_deref(), Some("object"));
    assert_eq!(dir.read("beta/plugin.json"), None);
    // A directory of the plugin's name is left as it is, whatever is in it.
    let dir = Dir::new();
    write_file(&dir.path("alpha/plugin.json"), b"not a manifest").expect("write");
    write_linked_plugins_in(&[ALPHA, BETA], &dir.0).expect("write plugins");
    assert_eq!(dir.read("alpha/plugin.json").as_deref(), Some("not a manifest"));
    assert_eq!(dir.read("alpha/alpha.o"), None);
    assert!(dir.read("beta/plugin.json").is_some());
}

#[test]
fn the_linked_code_is_used_for_the_manifest_it_was_built_with() {
    let dir = Dir::new();
    write_linked_plugins_in(&[ALPHA], &dir.0).expect("write plugins");
    let (library, digest) = linked_library_in(&[ALPHA], "alpha", &dir.path("alpha")).expect("linked");
    assert_eq!(library, "builtin:alpha");
    assert_eq!(digest, sha256_hex(ALPHA.manifest()));
    assert_eq!(linked_library_plugin(&library), Some("alpha"));
    assert_eq!(linked_library_in(&[ALPHA], "beta", &dir.path("alpha")), None);
    write_file(&dir.path("alpha/plugin.json"), br#"{"id":"alpha","version":"1.0.1"}"#).expect("write");
    assert_eq!(linked_library_in(&[ALPHA], "alpha", &dir.path("alpha")), None);
}

#[test]
fn group_names() {
    use crate::plugin_native_instance::{plugin_native_exit_restarts_plugins, plugin_native_group_dedicated};
    assert!(linked_group("builtin/shared") && !linked_group("shared"));
    assert!(plugin_native_group_dedicated("builtin/dedicated:x") && plugin_native_group_dedicated("dedicated:x"));
    assert!(!plugin_native_group_dedicated("builtin/shared"));
    assert!(plugin_native_exit_restarts_plugins("builtin/dedicated:x", false));
    assert!(!plugin_native_exit_restarts_plugins("builtin/dedicated:x", true));
}

/// In a build with linked plugins: each goes through the daemon's own way,
/// from the copy of the (empty) plugins directory to an instance in this
/// process, and leaves no thread behind.
#[cfg(all(target_os = "linux", feature = "linked-plugins"))]
#[test]
fn linked_plugins_run_in_this_process() {
    use crate::model::Config;
    use crate::plugin_hot_reload::{remove_plugin_catalog_snapshot, snapshot_plugin_catalog_directory};
    use crate::plugin_native_worker::{new_plugin_native_worker_pool, PluginNativeInstanceHooks};
    use std::time::{Duration, Instant};

    let plugin_threads = || {
        std::fs::read_dir("/proc/self/task")
            .expect("threads")
            .flatten()
            .filter_map(|task| std::fs::read_to_string(task.path().join("comm")).ok())
            .filter(|name| name.starts_with("veer-plugin"))
            .count()
    };
    let empty = Dir::new();
    let cfg = Config { plugins_dir: empty.path("plugins"), plugins_enabled_setting: Some(Box::new(true)), ..Default::default() };
    let (dir, _, err) = snapshot_plugin_catalog_directory(Some(&cfg));
    assert!(err.is_none(), "{err:?}");
    let applied = Config { plugins_dir: dir.clone(), ..cfg.clone() };
    let catalog = crate::plugin_runtime::load_plugin_catalog(Some(&applied));
    let before = plugin_threads();
    let pool = new_plugin_native_worker_pool(None);
    let deadline = || Instant::now() + Duration::from_secs(10);
    for linked in PLUGINS {
        let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == linked.id).unwrap_or_else(|| panic!("{} is not in the catalog", linked.id));
        assert_eq!(plugin.native_library_path, format!("builtin:{}", linked.id), "{}", plugin.error);
        assert!(linked_group(&pool.group_for(plugin)));
        let instance = pool.load(plugin, PluginNativeInstanceHooks::default(), deadline()).unwrap_or_else(|err| panic!("{}: {err:#}", linked.id));
        assert_eq!(instance.worker.as_ref().map(|worker| worker.pid()), Some(std::process::id() as i64));
        // Every second one is unloaded, the rest end with their worker.
        if instance.id % 2 == 0 {
            instance.unload(deadline());
        }
    }
    let states = pool.snapshot();
    assert!(!states.is_empty() && states.iter().all(|state| state.rss_bytes == 0), "{states:?}");
    pool.close();
    let limit = deadline();
    while plugin_threads() > before && Instant::now() < limit {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(plugin_threads(), before, "a linked plugin left threads behind");
    remove_plugin_catalog_snapshot(&dir).expect("remove the copy");
}
