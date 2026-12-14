//! Port of internal/app/kernel_module_linux.go (Go build tag
//! `linux && veer_kfuncs`; here Linux with the `veer_kfuncs` feature): the
//! embedded ABI probes and module source, the handoff probe with its cached
//! feature status, and the module lease the daemon holds while it runs.
//! Use it through [`crate::kernel_module_status`].
//!
//! The lease (`/run/veer-kfuncs`: `init.lock`, `lock`, `owner.json`) and the
//! module path (`<dir(exe)>/kernel/<uname -r>/veer_kfuncs.ko`) are external
//! contracts shared with the Go daemon.

use std::ffi::CStr;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Result};
use rustix::fs::{FlockOperation, Mode, OFlags};
use veer_gocompat::os::PathError;
use veer_gocompat::{filepath, log};
use veer_sys::netlink::Errno;

use crate::kernel_module_install::{
    current_kernel_helper_install, error_has_errno, error_is_not_exist, kernel_helper_stale_detail,
    loaded_kernel_helper_module_build, read_kernel_helper_module_build, ErrnoContext, KernelHelperSource,
    KERNEL_HELPER_SYS_MODULE_DIR,
};
use crate::kernel_module_status::{KernelModuleRelease, OPTIONAL_KERNEL_MODULE_NAME};
use crate::model::PluginHostFeatureStatus;

static KERNEL_MODULE_PROBE_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/veer-kfuncs-probe-bpf.o"));
static KERNEL_MODULE_INGRESS_PROBE_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/veer-kfuncs-ingress-probe-bpf.o"));
static KERNEL_MODULE_WAN_PROBE_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/veer-kfuncs-wan-probe-bpf.o"));
static KERNEL_MODULE_BRIDGE_PROBE_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/veer-kfuncs-bridge-probe-bpf.o"));

/// kernel/source.go `HelperSource`: the files kbuild needs plus the shared
/// build script, rooted at the module directory.
static KERNEL_HELPER_SOURCE: KernelHelperSource = &[
    ("Kbuild", include_bytes!(concat!(env!("OUT_DIR"), "/veer_kfuncs/Kbuild")) as &[u8]),
    ("Makefile", include_bytes!(concat!(env!("OUT_DIR"), "/veer_kfuncs/Makefile")) as &[u8]),
    ("build.sh", include_bytes!(concat!(env!("OUT_DIR"), "/veer_kfuncs/build.sh")) as &[u8]),
    ("veer_kfuncs.c", include_bytes!(concat!(env!("OUT_DIR"), "/veer_kfuncs/veer_kfuncs.c")) as &[u8]),
];

/// Go `optionalKernelModuleCompiled`.
pub const OPTIONAL_KERNEL_MODULE_COMPILED: bool = true;

/// Go `kernelHelperEmbeddedSource`: lets `veer kfuncs build` rebuild the
/// module for a new kernel from the source matching this binary's ABI
/// probes.
pub fn kernel_helper_embedded_source() -> Option<KernelHelperSource> {
    Some(KERNEL_HELPER_SOURCE)
}

/// Go `probeOptionalKernelModule`.
pub fn probe_optional_kernel_module() -> Result<()> {
    probe_kernel_module_handoff(KERNEL_MODULE_PROBE_BYTES)
}

/// Go `probeKernelModuleHandoff`: loads the probe object and runs
/// `veer_kfuncs_probe` once on 64 bytes; it must return 1.
pub fn probe_kernel_module_handoff(object: &[u8]) -> Result<()> {
    let spec = veer_ebpf::CollectionSpec::from_bytes(object)?;
    let coll = veer_ebpf::Collection::new(&spec)?;
    let program = coll.program("veer_kfuncs_probe").ok_or_else(|| anyhow!("missing program veer_kfuncs_probe"))?;
    let (result, _) = program.test(&[0u8; 64])?;
    if result != 1 {
        return Err(anyhow!("unsupported veer_kfuncs ABI {result}"));
    }
    Ok(())
}

veer_gocompat::go_json_struct! {
    /// Go `kernelModuleIdentity`: the boot (raw boot_id, newline included)
    /// and the module's random per-load `instance` parameter. Written to
    /// owner.json by the daemon that loaded the module.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct KernelModuleIdentity ["app.kernelModuleIdentity"] {
        pub boot: String => "boot",
        pub instance: u64 => "instance" as "uint64",
    }
}

/// The probe results of one module incarnation (Go's
/// `optionalKernelModuleProbe` without its mutex).
struct ProbeCache {
    identity: KernelModuleIdentity,
    cached: bool,
    status: PluginHostFeatureStatus,
    ingress: PluginHostFeatureStatus,
    wan: PluginHostFeatureStatus,
    /// veer_bridge_path_v1 (module 1.3.0 and later).
    bridge: PluginHostFeatureStatus,
}

static OPTIONAL_KERNEL_MODULE_PROBE: Mutex<Option<ProbeCache>> = Mutex::new(None);

fn unavailable(prefix: &str, err: &anyhow::Error) -> PluginHostFeatureStatus {
    PluginHostFeatureStatus { available: false, reason: format!("{prefix}{err:#}") }
}

/// Go `optionalKernelModuleFeatureStatus`: probes each module incarnation
/// once (and the WAN, ingress and bridge path kfuncs with it).
pub fn optional_kernel_module_feature_status() -> PluginHostFeatureStatus {
    let mut guard = OPTIONAL_KERNEL_MODULE_PROBE.lock().unwrap_or_else(|e| e.into_inner());
    let identity = match real_kernel_module_identity() {
        Ok(identity) => identity,
        Err(err) => return unavailable("optional kernel module unavailable: ", &err),
    };
    let fresh = match guard.as_ref() {
        Some(cache) => !cache.cached || cache.identity != identity,
        None => true,
    };
    if fresh {
        let probed = probe_optional_kernel_module();
        let status = match &probed {
            Ok(()) => PluginHostFeatureStatus { available: true, reason: String::new() },
            Err(err) => unavailable("optional kernel module unavailable: ", err),
        };
        let mut cache = ProbeCache { identity, cached: true, ingress: status.clone(), wan: status.clone(), bridge: status.clone(), status };
        if probed.is_ok() {
            if let Err(err) = probe_kernel_module_handoff(KERNEL_MODULE_WAN_PROBE_BYTES) {
                cache.wan = unavailable("optional kernel WAN boundary unavailable: ", &err);
            }
            if let Err(err) = probe_kernel_module_handoff(KERNEL_MODULE_INGRESS_PROBE_BYTES) {
                cache.ingress = unavailable("optional kernel ingress handoff unavailable: ", &err);
            }
            if let Err(err) = probe_kernel_module_handoff(KERNEL_MODULE_BRIDGE_PROBE_BYTES) {
                cache.bridge = unavailable("optional kernel bridge path unavailable: ", &err);
            }
        }
        *guard = Some(cache);
    }
    guard.as_ref().map(|cache| cache.status.clone()).unwrap_or_default()
}

/// Go `optionalKernelModuleIngressFeatureStatus`.
pub fn optional_kernel_module_ingress_feature_status() -> PluginHostFeatureStatus {
    let status = optional_kernel_module_feature_status();
    if !status.available {
        return status;
    }
    let guard = OPTIONAL_KERNEL_MODULE_PROBE.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().map(|cache| cache.ingress.clone()).unwrap_or_default()
}

/// Go `optionalKernelModuleWANFeatureStatus`.
pub fn optional_kernel_module_wan_feature_status() -> PluginHostFeatureStatus {
    let status = optional_kernel_module_feature_status();
    if !status.available {
        return status;
    }
    let guard = OPTIONAL_KERNEL_MODULE_PROBE.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().map(|cache| cache.wan.clone()).unwrap_or_default()
}

/// The bridge path kfunc (veer_bridge_path_v1): the TC programs ask it for
/// the member port and VLAN tag of next hops behind VLAN filtering and
/// spanning tree bridges (docs/KERNEL.md).
pub fn optional_kernel_module_bridge_feature_status() -> PluginHostFeatureStatus {
    let status = optional_kernel_module_feature_status();
    if !status.available {
        return status;
    }
    let guard = OPTIONAL_KERNEL_MODULE_PROBE.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().map(|cache| cache.bridge.clone()).unwrap_or_default()
}

/// Go `kernelModuleSystem`: what the lease does to the kernel; tests
/// replace it.
#[derive(Clone)]
pub struct KernelModuleSystem {
    pub identity: Arc<dyn Fn() -> Result<KernelModuleIdentity> + Send + Sync>,
    pub load: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    pub unload: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    pub probe: Arc<dyn Fn() -> Result<()> + Send + Sync>,
}

fn read_os_file(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|err| anyhow::Error::new(PathError::new("open", path, err)))
}

/// Go `realKernelModuleIdentity`.
pub fn real_kernel_module_identity() -> Result<KernelModuleIdentity> {
    let instance = read_os_file(&format!("/sys/module/{OPTIONAL_KERNEL_MODULE_NAME}/parameters/instance"))?;
    let text = String::from_utf8_lossy(&instance);
    let nonce = veer_gocompat::strconv::parse_uint(crate::config::go_trim_space(&text), 10, 64).map_err(|err| anyhow!("{err}"))?;
    let boot = read_os_file("/proc/sys/kernel/random/boot_id")?;
    Ok(KernelModuleIdentity { boot: String::from_utf8_lossy(&boot).into_owned(), instance: nonce })
}

fn errno_error(err: rustix::io::Errno) -> anyhow::Error {
    anyhow::Error::new(Errno(err.raw_os_error()))
}

/// Go `loadOptionalKernelModule`: finit_module of
/// `<dir(exe)>/kernel/<uname -r>/veer_kfuncs.ko`, a root-owned regular file
/// without group/world write permission.
pub fn load_optional_kernel_module() -> Result<()> {
    let exe = crate::kernel_module_install::current_executable()?;
    let uname = rustix::system::uname();
    let release = uname.release().to_string_lossy().into_owned();
    let path = filepath::join(&[&filepath::dir(&exe), "kernel", &release, &format!("{OPTIONAL_KERNEL_MODULE_NAME}.ko")]);
    let fd = rustix::fs::open(path.as_str(), OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW, Mode::empty())
        .map_err(|err| anyhow::Error::new(ErrnoContext::new("open optional module", err.raw_os_error())))?;
    let stat = rustix::fs::fstat(&fd).map_err(errno_error)?;
    let mode = stat.st_mode as u32;
    if mode & 0o170000 != 0o100000 || stat.st_uid != 0 || mode & 0o022 != 0 {
        return Err(anyhow!("optional module must be a root-owned regular file without group/world write permission"));
    }
    let no_params = CStr::from_bytes_with_nul(b"\0").expect("empty C string");
    rustix::system::finit_module(&fd, no_params, 0)
        .map_err(|err| anyhow::Error::new(ErrnoContext::new("load optional module", err.raw_os_error())))?;
    Ok(())
}

/// Go `startOptionalKernelModule`: loads the module if none is loaded,
/// probes it and holds the lease until the release runs.
pub fn start_optional_kernel_module() -> (KernelModuleRelease, Result<()>) {
    let system = KernelModuleSystem {
        identity: Arc::new(real_kernel_module_identity),
        load: Arc::new(load_optional_kernel_module),
        unload: Arc::new(|| {
            let name = CStr::from_bytes_with_nul(b"veer_kfuncs\0").expect("module name");
            rustix::system::delete_module(name, rustix::fs::OFlags::NONBLOCK.bits() as i32).map_err(errno_error)
        }),
        probe: Arc::new(probe_optional_kernel_module),
    };
    let (release, result) = manage_optional_kernel_module("/run/veer-kfuncs", system, Arc::new(crate::kernel_runtime_hotrestart_linux::kernel_hot_restart_requested));
    if result.is_ok() {
        log_stale_optional_kernel_module();
    }
    (release, result)
}

/// Go `logStaleOptionalKernelModule`: warns when the module in use, kept by
/// a hot restart or loaded outside Veer, has other sources than the
/// installed file.
fn log_stale_optional_kernel_module() {
    let Some(loaded) = loaded_kernel_helper_module_build(KERNEL_HELPER_SYS_MODULE_DIR) else { return };
    let Some((_, install)) = current_kernel_helper_install() else { return };
    if !install.module_installed {
        return;
    }
    let Ok(installed) = read_kernel_helper_module_build(&install.module_path) else { return };
    let detail = kernel_helper_stale_detail(&loaded, &installed, &install.module_path);
    if !detail.is_empty() {
        log::printf!("optional kernel module: {detail}");
    }
}

fn open_lock_file(path: &str) -> Result<OwnedFd> {
    rustix::fs::open(path, OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW, Mode::from_raw_mode(0o600))
        .map_err(|err| anyhow::Error::new(PathError::new("open", path, std::io::Error::from_raw_os_error(err.raw_os_error()))))
}

/// Go `manageOptionalKernelModule`: each daemon holds a shared lease; only
/// the last daemon may unload a module Veer installed. A boot+random
/// module-load identity marker survives daemon crashes but never claims a
/// module installed independently. BPF references are the final
/// kernel-enforced lifetime protection; unload is never forced.
pub fn manage_optional_kernel_module(
    dir: &str,
    system: KernelModuleSystem,
    preserve: Arc<dyn Fn() -> bool + Send + Sync>,
) -> (KernelModuleRelease, Result<()>) {
    let noop = KernelModuleRelease::noop;
    {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        if let Err(err) = builder.create(dir) {
            return (noop(), Err(anyhow::Error::new(PathError::new("mkdir", dir, err))));
        }
    }
    let startup_lock = match lock_kernel_module_initialization(dir) {
        Ok(lock) => lock,
        Err(err) => return (noop(), Err(err)),
    };
    let lock = match open_lock_file(&filepath::join(&[dir, "lock"])) {
        Ok(fd) => fd,
        Err(err) => return (noop(), Err(err)),
    };
    if let Err(err) = rustix::fs::flock(&lock, FlockOperation::LockShared) {
        return (noop(), Err(errno_error(err)));
    }
    let marker = filepath::join(&[dir, "owner.json"]);
    let mut result = (system.identity)().map(|_| ());
    if let Err(err) = &result {
        if error_is_not_exist(err) {
            result = (system.load)().and_then(|()| {
                let id = (system.identity)()?;
                let data = veer_gocompat::json::marshal(&id).map_err(|err| anyhow!("{err}"))?;
                write_file_0600(&marker, &data)
            });
        }
    }
    if result.is_ok() {
        result = (system.probe)();
    }
    // Keep a lease even when the ABI probe fails. This prevents another Veer
    // daemon from unloading an inherited module during an upgrade decision.
    if let Err(err) = rustix::fs::flock(&lock, FlockOperation::LockShared) {
        return (noop(), Err(errno_error(err)));
    }
    drop(startup_lock);
    let dir = dir.to_string();
    let close = move || {
        let lock = lock;
        let Ok(_initialization_lock) = lock_kernel_module_initialization(&dir) else {
            return;
        };
        if preserve() {
            return;
        }
        // flock conversion is deliberately nonblocking: a successor may have
        // acquired a lease, in which case it owns the eventual cleanup.
        if rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive).is_err() {
            return;
        }
        let Ok(data) = std::fs::read(&marker) else { return };
        let mut owner = KernelModuleIdentity::default();
        if veer_gocompat::json::unmarshal(&data, &mut owner).is_err() {
            return;
        }
        match (system.identity)() {
            Ok(current) if current == owner => {}
            _ => return,
        }
        // Closing BPF FDs can release module references after an RCU grace
        // period. Retry a bounded interval without ever forcing detach.
        let busy = rustix::io::Errno::BUSY.raw_os_error();
        let again = rustix::io::Errno::AGAIN.raw_os_error();
        let mut unload = Ok(());
        for _ in 0..30 {
            unload = (system.unload)();
            match &unload {
                Ok(()) => break,
                Err(err) if error_has_errno(err, busy) || error_has_errno(err, again) => std::thread::sleep(Duration::from_millis(100)),
                Err(_) => break,
            }
        }
        match unload {
            Ok(()) => {
                let _ = std::fs::remove_file(&marker);
            }
            Err(err) => log::printf!("optional kernel module retained (live BPF/session references or unload denied): {err:#}"),
        }
    };
    if result.is_ok() {
        log::printf!("optional kernel module: handoff ABI v1 ready");
    }
    (KernelModuleRelease::new(close), result)
}

fn write_file_0600(path: &str, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(data))
        .map_err(|err| anyhow::Error::new(PathError::new("open", path, err)))
}

/// Go `lockKernelModuleInitialization`: startup and final cleanup
/// serialize briefly on a separate lock. The shared daemon lease must never
/// serve as the startup mutex: an unavailable module would otherwise block a
/// second daemon for the first daemon's whole lifetime.
fn lock_kernel_module_initialization(dir: &str) -> Result<OwnedFd> {
    let fd = open_lock_file(&filepath::join(&[dir, "init.lock"]))?;
    rustix::fs::flock(fd.as_fd(), FlockOperation::LockExclusive).map_err(errno_error)?;
    Ok(fd)
}

#[cfg(test)]
mod tests;
