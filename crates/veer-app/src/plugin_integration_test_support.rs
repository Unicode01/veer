//! Helpers of the Linux plugin integration tests (group 4c): Go's helpers
//! in plugin_integration_linux_test.go (`pluginIntegrationLinkName`,
//! `runPluginIntegrationInIsolatedNetNS`, `loadPluginIntegrationControlRuntimeForTest`,
//! the link assertions) and plugin_runtime_test.go's
//! `requireNativePluginRuntimeForTest`, `copyDirForTest`,
//! `waitForPluginRecordContainingForTest`, `firePluginTimerForTest`,
//! `pluginResourceByIDForTest`.
//!
//! The tests that change the kernel's network are `#[ignore]`d `root_*`
//! tests. Those that only call the net admin run on a thread of their own
//! in a network namespace of its own ([`in_new_netns`]); those that run a
//! control runtime (threads, plugin worker processes) re-run the test
//! binary in a namespace of its own ([`run_in_isolated_netns`], Go's
//! `runPluginIntegrationInIsolatedNetNS`), because a network namespace is
//! a thread's and the runtime's threads and children are not all the
//! test's.
//!
//! The bundled plugins come from `VEER_TEST_PLUGINS_DIR` (a directory with
//! `<id>/plugin.json` and `<id>/lib/<triple>/lib<id>.so`, for example the
//! plugins/ of a release.sh clone), by default this checkout's plugins/.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::model::{LoadedPlugin, PluginResource};
use crate::plugin_control_runtime::test_support::{new_test_runtime, open_test_db, test_config, TempDir, TestDb};
use crate::plugin_control_runtime::PluginControlManager;

#[cfg(target_os = "linux")]
pub use linux::*;

/// The helpers that change or read the kernel's network.
#[cfg(target_os = "linux")]
mod linux {
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use veer_sys::goip;
use veer_sys::netlink::{self, Link, LinkAttrs, LinkKind};

/// Runs `f` on a new thread inside a new network namespace with `lo` up.
/// Everything the thread does through netlink, and every child it forks,
/// is in that namespace.
pub fn in_new_netns<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                // CLONE_NEWNET only (rustix deprecates unshare for
                // CLONE_FILES, which can strand descriptors).
                #[allow(deprecated)]
                rustix::thread::unshare(rustix::thread::UnshareFlags::NEWNET).expect("unshare a network namespace (root?)");
                let lo = netlink::link_by_name("lo").expect("lo");
                netlink::link_set_up(&lo).expect("lo up");
                f()
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Go `pluginIntegrationLinkName`: the prefix and the last 7 base-36 digits
/// of the clock, at most IFNAMSIZ-1 bytes. A counter makes two names taken
/// in the same nanosecond differ.
pub fn integration_link_name(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
    let mut value = nanos.wrapping_add(NEXT.fetch_add(1, Ordering::SeqCst) as u128 * 7919);
    let mut digits = Vec::new();
    while value > 0 {
        digits.push(char::from_digit((value % 36) as u32, 36).unwrap());
        value /= 36;
    }
    digits.reverse();
    let suffix: String = digits.into_iter().collect();
    let suffix = &suffix[suffix.len().saturating_sub(7)..];
    let mut name = format!("{prefix}{suffix}").to_lowercase();
    name.truncate(crate::plugin_control_net::LINUX_INTERFACE_NAME_MAX_BYTES);
    name
}

/// The environment variable a re-run test finds its own name in.
const ISOLATED_HELPER_ENV: &str = "VEER_PLUGIN_ISOLATED_NETNS_HELPER";

/// One isolated child at a time: each holds a control runtime and plugin
/// workers, and the test box has under 1 GB.
static ISOLATED_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Go `runPluginIntegrationInIsolatedNetNS`: false in the re-run child
/// (the test body runs there); in the parent, runs this test binary again
/// for `test` alone in a new network and mount namespace and returns true
/// once it passed. The child mounts sysfs again (so /sys/class/net shows
/// its own links; Go's child read the parent's), cgroup2 and a bpffs over
/// /sys/fs/bpf. `module` is `module_path!()` of the test.
pub fn run_in_isolated_netns(module: &str, test: &str) -> bool {
    let path = match module.split_once("::") {
        Some((_, rest)) => format!("{rest}::{test}"),
        None => test.to_string(),
    };
    if std::env::var(ISOLATED_HELPER_ENV).as_deref() == Ok(path.as_str()) {
        return false;
    }
    let _serial = ISOLATED_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let exe = std::env::current_exe().expect("test executable");
    let script = "mount --make-rprivate / && mount -t sysfs sysfs /sys && { mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null || true; } && \
                  mount -t bpf bpf /sys/fs/bpf && exec \"$0\" \"$@\"";
    let mut child = Command::new("unshare")
        .args(["--net", "--mount", "sh", "-c", script])
        .arg(&exe)
        .args(["--exact", &path, "--ignored", "--nocapture", "--test-threads=1"])
        .env(ISOLATED_HELPER_ENV, &path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the isolated test (unshare)");
    // Drain both pipes while waiting, or a chatty child blocks on a full pipe.
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let out_reader = std::thread::spawn(move || std::io::read_to_string(stdout).unwrap_or_default());
    let err_reader = std::thread::spawn(move || std::io::read_to_string(stderr).unwrap_or_default());
    let deadline = Instant::now() + Duration::from_secs(180);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for the isolated test") {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let output = format!("{}{}", out_reader.join().unwrap_or_default(), err_reader.join().unwrap_or_default());
    match status {
        Some(status) if status.success() && output.contains("test result: ok. 1 passed") => {
            eprintln!("isolated plugin integration passed:\n{}", output.trim());
            true
        }
        Some(status) => panic!("isolated plugin integration: {status}\n{}", output.trim()),
        None => panic!("isolated plugin integration timed out after 180 s\n{}", output.trim()),
    }
}

/// Deletes the named links (quietly, Go's `deletePluginIntegrationLinkQuietly`)
/// when dropped, the last added first, as Go's defers run.
#[derive(Default)]
pub struct LinkCleanup(pub Vec<String>);

impl LinkCleanup {
    pub fn add(&mut self, name: &str) {
        self.0.push(name.to_string());
    }
}

impl Drop for LinkCleanup {
    fn drop(&mut self) {
        for name in self.0.iter().rev() {
            if let Err(err) = delete_plugin_integration_link(name) {
                eprintln!("cleanup link {name}: {err:#}");
            }
        }
    }
}

/// Go `pluginIntegrationMustLink`.
pub fn must_link(name: &str) -> Link {
    netlink::link_by_name(name).unwrap_or_else(|err| panic!("LinkByName({name}) error = {err:#}"))
}

/// Go `deletePluginIntegrationLink`.
pub fn delete_plugin_integration_link(name: &str) -> anyhow::Result<()> {
    match netlink::link_by_name(name) {
        Ok(link) => netlink::link_del(&link),
        Err(err) if crate::plugin_control_net_linux::plugin_control_net_link_not_found(&err) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Go `netlink.LinkAdd(&netlink.Dummy{...})` with a name and MTU.
pub fn add_dummy(name: &str, mtu: i32) {
    let mut link = Link::new(LinkAttrs { name: name.into(), mtu, ..LinkAttrs::new() }, LinkKind::Dummy);
    netlink::link_add(&mut link).unwrap_or_else(|err| panic!("create dummy {name}: {err:#}"));
}

/// Go `createPluginIntegrationVeth`: a veth pair, both ends up.
pub fn create_veth(host: &str, peer: &str) {
    let veth = netlink::Veth { peer_name: peer.into(), ..Default::default() };
    netlink::link_add(&mut Link::new(LinkAttrs { name: host.into(), ..LinkAttrs::new() }, LinkKind::Veth(veth)))
        .unwrap_or_else(|err| panic!("create veth {host}<->{peer}: {err:#}"));
    netlink::link_set_up(&must_link(host)).unwrap_or_else(|err| panic!("set {host} up: {err:#}"));
    netlink::link_set_up(&must_link(peer)).unwrap_or_else(|err| panic!("set {peer} up: {err:#}"));
}

/// Go `assertPluginIntegrationVethPair`.
pub fn assert_veth_pair(host: &str, peer: &str, mtu: i32) {
    let (host_link, peer_link) = (must_link(host), must_link(peer));
    assert!(
        host_link.link_type() == "veth" && peer_link.link_type() == "veth",
        "link pair {host}/{peer} types = {}/{}, want veth/veth",
        host_link.link_type(),
        peer_link.link_type()
    );
    if mtu > 0 {
        assert!(host_link.attrs.mtu == mtu && peer_link.attrs.mtu == mtu, "link pair {host}/{peer} mtu = {}/{}, want {mtu}", host_link.attrs.mtu, peer_link.attrs.mtu);
    }
}

fn assert_kind(name: &str, kind: &str, mtu: i32) {
    let link = must_link(name);
    assert_eq!(link.link_type(), kind, "link {name} type = {}, want {kind}", link.link_type());
    if mtu > 0 {
        assert_eq!(link.attrs.mtu, mtu, "{kind} {name} mtu = {}, want {mtu}", link.attrs.mtu);
    }
}

/// Go `assertPluginIntegrationDummy`.
pub fn assert_dummy(name: &str, mtu: i32) {
    assert_kind(name, "dummy", mtu);
}

/// Go `assertPluginIntegrationBridge`.
pub fn assert_bridge(name: &str, mtu: i32) {
    assert_kind(name, "bridge", mtu);
}

/// Go `assertPluginIntegrationLinkMaster`.
pub fn assert_link_master(link_name: &str, master_name: &str) {
    let (link, master) = (must_link(link_name), must_link(master_name));
    assert_eq!(
        link.attrs.master_index, master.attrs.index,
        "link {link_name} master index = {}, want {master_name} index {}",
        link.attrs.master_index, master.attrs.index
    );
}

fn link_cidrs(name: &str) -> Vec<String> {
    let link = must_link(name);
    let addrs = netlink::addr_list(Some(&link), netlink::FAMILY_ALL).unwrap_or_else(|err| panic!("AddrList({name}) error = {err:#}"));
    addrs.iter().filter_map(|addr| addr.ipnet.as_ref().map(|ipnet| goip::ipnet_opt_string(Some(ipnet)))).collect()
}

/// Go `assertPluginIntegrationLinkHasCIDR`.
pub fn assert_link_has_cidr(name: &str, cidr: &str) {
    let cidrs = link_cidrs(name);
    assert!(cidrs.iter().any(|item| item == cidr), "link {name} addresses = {cidrs:?}, missing {cidr}");
}

/// Go `assertPluginIntegrationLinkLacksCIDR`.
pub fn assert_link_lacks_cidr(name: &str, cidr: &str) {
    let cidrs = link_cidrs(name);
    assert!(!cidrs.iter().any(|item| item == cidr), "link {name} still has stale address {cidr}");
}

/// Go `assertPluginIntegrationLinkAbsent`.
pub fn assert_link_absent(name: &str) {
    match netlink::link_by_name(name) {
        Err(err) if crate::plugin_control_net_linux::plugin_control_net_link_not_found(&err) => {}
        other => panic!("LinkByName({name}) = {:?}, want not found", other.map(|link| link.attrs.name)),
    }
}

}
/// The directory the bundled plugins are copied from.
pub fn bundled_plugins_source_dir() -> PathBuf {
    match std::env::var_os("VEER_TEST_PLUGINS_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins"),
    }
}

/// Go `copyDirForTest`.
pub fn copy_dir_for_test(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap_or_else(|err| panic!("create {}: {err}", dst.display()));
    for entry in std::fs::read_dir(src).unwrap_or_else(|err| panic!("read {}: {err}", src.display())) {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_dir_for_test(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap_or_else(|err| panic!("copy {}: {err}", entry.path().display()));
        }
    }
}

/// Copies the bundled plugin `id` into `plugins_root/<id>`.
pub fn copy_bundled_plugin(plugins_root: &Path, id: &str) -> PathBuf {
    let source = bundled_plugins_source_dir().join(id);
    assert!(source.join("plugin.json").exists(), "bundled plugin {id} not found in {} (set VEER_TEST_PLUGINS_DIR)", source.display());
    let target = plugins_root.join(id);
    copy_dir_for_test(&source, &target);
    target
}

/// Go `requireNativePluginRuntimeForTest`: false skips the test (it fails
/// instead with `VEER_REQUIRE_NATIVE_PLUGINS=1` on a host that runs native
/// plugins).
pub fn require_native_plugin_runtime_for_test(plugins: &[&str]) -> bool {
    let skip = |message: String| {
        let triple = crate::plugin_native_manifest::plugin_native_host_triple();
        if std::env::var("VEER_REQUIRE_NATIVE_PLUGINS").as_deref() == Ok("1") && !triple.is_empty() {
            panic!("{message}");
        }
        eprintln!("skip: {message}");
        false
    };
    let triple = crate::plugin_native_manifest::plugin_native_host_triple();
    if triple.is_empty() {
        return skip("native plugins run on Linux only".into());
    }
    if let Err(err) = crate::plugin_native_instance::plugin_native_worker_executable() {
        return skip(format!("native plugin worker unavailable (run scripts/build-native-plugins.sh): {err:#}"));
    }
    for id in plugins {
        let library = bundled_plugins_source_dir().join(id).join("lib").join(triple).join(format!("lib{id}.so"));
        if let Err(err) = std::fs::metadata(&library) {
            return skip(format!("{} is not built (run scripts/build-native-plugins.sh): {err}", library.display()));
        }
    }
    true
}

/// A control runtime over a copy of a bundled plugin (Go
/// `loadPluginIntegrationControlRuntimeForTest`).
pub struct BundledRuntime {
    pub plugin: LoadedPlugin,
    pub db: TestDb,
    pub rt: Arc<PluginControlManager>,
    pub _dir: TempDir,
}

impl Drop for BundledRuntime {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

/// Go `loadPluginIntegrationControlRuntimeForTest`: the bundled plugin
/// copied into a fresh plugins directory, loaded from there, a runtime
/// over a fresh database.
pub fn load_plugin_integration_control_runtime_for_test(id: &str) -> BundledRuntime {
    let dir = TempDir::new();
    let plugin_dir = copy_bundled_plugin(&dir.0, id);
    let plugin = crate::plugin_runtime::load_plugin_from_dir(&plugin_dir.to_string_lossy(), id).unwrap_or_else(|err| panic!("load {id} bundled plugin: {err:#}"));
    let db = open_test_db();
    let rt = new_test_runtime(&db, &test_config(&dir.0));
    BundledRuntime { plugin, db, rt, _dir: dir }
}

/// Go `pluginResourceByIDForTest`.
pub fn plugin_resource_by_id_for_test(plugin: &LoadedPlugin, id: &str) -> PluginResource {
    if let Some(resource) = plugin.resources.iter().find(|resource| resource.id == id) {
        return resource.clone();
    }
    let plugin = crate::plugin_control_runtime::test_support::plugin_with_runtime_surface_for_test(plugin);
    plugin.resources.iter().find(|resource| resource.id == id).cloned().unwrap_or_else(|| panic!("plugin {} resource {id} not found in {:?}", plugin.id(), plugin.resources))
}

/// Go `firePluginTimerForTest`.
pub fn fire_plugin_timer_for_test(rt: &PluginControlManager, plugin_id: &str, name: &str) {
    let key = crate::plugin_control_runtime::PluginControlTimerKey { plugin_id: plugin_id.into(), name: name.into() };
    let generation = rt.mu.lock().timers.get(&key).map(|state| state.generation).unwrap_or_else(|| panic!("plugin timer {plugin_id}/{name} not found"));
    rt.fire_plugin_timer(&key, generation);
}

/// Go `waitForPluginRecordContainingForTest`.
pub fn wait_for_plugin_record_containing_for_test(db: &veer_store::Db, plugin_id: &str, resource_id: &str, key: &str, timeout: Duration, wants: &[&str]) -> veer_store::PluginRecord {
    let deadline = Instant::now() + timeout;
    loop {
        let record = crate::plugin_control_runtime::test_support::wait_for_plugin_record_for_test(db, plugin_id, resource_id, key, timeout);
        let missing = wants.iter().find(|want| !record.data_json.contains(**want));
        match missing {
            None => return record,
            Some(missing) => assert!(Instant::now() < deadline, "plugin record {plugin_id}/{resource_id}/{key} data = {}, missing {missing}", record.data_json),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go `assertPluginIntegrationEnabledRecord`.
pub fn assert_enabled_record(db: &veer_store::Db, plugin_id: &str, resource_id: &str, key: &str) {
    let record = veer_store::get_plugin_record(db, plugin_id, resource_id, key).unwrap_or_else(|err| panic!("GetPluginRecord({plugin_id} {resource_id}/{key}) error = {err:#}"));
    assert!(record.enabled, "{plugin_id} {resource_id}/{key} enabled = false, want true");
}

/// The timers of a plugin as Go's `[]map[string]any` (name, kind).
pub fn plugin_timers(rt: &PluginControlManager, plugin_id: &str) -> Vec<(String, String)> {
    let list = rt.plugin_timer_list(plugin_id);
    let items = list.as_array().cloned().unwrap_or_default();
    items
        .iter()
        .map(|item| {
            let field = |name: &str| item.as_object().and_then(|map| map.get(name)).map(|value| value.sprint()).unwrap_or_default();
            (field("name"), field("kind"))
        })
        .collect()
}

/// Go `assertPluginIntegrationTimer`.
pub fn assert_timer(rt: &PluginControlManager, plugin_id: &str, timer_name: &str) {
    let timers = plugin_timers(rt, plugin_id);
    assert!(
        timers.len() == 1 && timers[0].0 == timer_name && timers[0].1 == crate::plugin_control_runtime::PLUGIN_CONTROL_TIMER_KIND_INTERVAL,
        "{plugin_id} timers = {timers:?}, want {timer_name} interval"
    );
}

/// Go `addPluginIntegrationRecord`: a record with its data canonicalised
/// as the API stores it.
pub fn add_plugin_integration_record(db: &veer_store::Db, plugin_id: &str, resource_id: &str, key: &str, data_json: &str, enabled: bool) {
    let data = crate::api::plugin_data::canonical_plugin_record_json(data_json.as_bytes()).unwrap_or_else(|err| panic!("canonicalPluginRecordJSON({data_json}) error = {err:#}"));
    let item = veer_store::PluginRecord { plugin_id: plugin_id.into(), resource_id: resource_id.into(), record_key: key.into(), data_json: data, enabled, ..Default::default() };
    veer_store::add_plugin_record(db, &item).unwrap_or_else(|err| panic!("AddPluginRecord({plugin_id}/{resource_id}/{key}) error = {err:#}"));
}

/// A `PluginResourceRecord` as Go's tests build them.
pub fn resource_record(key: &str, data: &str, enabled: bool) -> crate::model::PluginResourceRecord {
    crate::model::PluginResourceRecord { key: key.into(), data: data.into(), enabled, ..Default::default() }
}
