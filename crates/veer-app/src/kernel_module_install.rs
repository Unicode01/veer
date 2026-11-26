//! Port of internal/app/kernel_module_install.go: where the optional
//! veer_kfuncs module is installed beside the binary
//! (`<dir>/kernel/<release>/veer_kfuncs.ko`, an external contract: the
//! daemon loads it from there and bootstrap.sh runs `veer kfuncs build`),
//! what the installed file and the loaded module were built from, and
//! `veer kfuncs build`: stage the embedded source in `$TMPDIR`, run its
//! `build.sh`, check the result and install it root-owned.
//!
//! Go's `debug/elf` reads the module's `.modinfo` and `.BTF` sections here
//! through the `object` crate. Paths follow Go's `path/filepath` on Unix
//! (the daemon only runs on Linux).

use std::fmt;
use std::io::{self, Read, Write};
use std::sync::mpsc;

use anyhow::{anyhow, Result};
use veer_gocompat::filepath;
use veer_gocompat::os::{self, PathError};

use crate::goerr::path_error;
use crate::kernel_module_status::OPTIONAL_KERNEL_MODULE_NAME;

/// Go `kernelHelperModuleFile`.
pub const KERNEL_HELPER_MODULE_FILE: &str = "veer_kfuncs.ko";
/// Go `kernelHelperModuleDirName`.
pub const KERNEL_HELPER_MODULE_DIR_NAME: &str = "kernel";
/// Go `kernelHelperSysModuleDir`.
pub const KERNEL_HELPER_SYS_MODULE_DIR: &str = "/sys/module/veer_kfuncs";
/// Go `kernelHelperNotInstalledReason`: a binary with helper support on a
/// host that never installed a module. Release binaries carry the support
/// for every host, so this is the normal base-dataplane state, not a fault.
pub const KERNEL_HELPER_NOT_INSTALLED_REASON: &str = "not installed";
/// Go `kernelHelperFullRestartHint`: Veer loads the file only when no
/// module is loaded, and a hot restart keeps the loaded module, so a newer
/// file waits for a full restart that unloads it.
pub const KERNEL_HELPER_FULL_RESTART_HINT: &str = "a hot restart keeps the loaded module; a full restart \
(systemctl restart veer, which drops kernel NAT and flow state and restarts plugin processes) \
or a reboot loads the installed one; if it stays loaded after a full restart, stop Veer and rmmod veer_kfuncs";

/// The module source a `veer_kfuncs` build embeds (Go `fs.FS` of
/// kernel/veer_kfuncs): file names and contents, in name order.
pub type KernelHelperSource = &'static [(&'static str, &'static [u8])];

/// Go `fmt.Errorf("<text>: %w", errno)`: the whole text, with the errno
/// kept for `errors.Is`.
#[derive(Debug)]
pub struct ErrnoContext {
    pub text: String,
    pub errno: i32,
}

impl ErrnoContext {
    /// `"<prefix>: <errno text>"`.
    pub fn new(prefix: &str, errno: i32) -> ErrnoContext {
        ErrnoContext { text: format!("{prefix}: {}", veer_sys::netlink::Errno(errno)), errno }
    }
}

impl fmt::Display for ErrnoContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for ErrnoContext {}

/// Whether an error is or wraps the errno (Go `errors.Is(err, unix.Exxx)`).
pub fn error_has_errno(err: &anyhow::Error, code: i32) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<veer_sys::netlink::Errno>().is_some_and(|e| e.0 == code)
            || cause.downcast_ref::<ErrnoContext>().is_some_and(|e| e.errno == code)
            || cause.downcast_ref::<PathError>().is_some_and(|e| e.err.raw_os_error() == Some(code))
    })
}

/// Go `errors.Is(err, fs.ErrNotExist)`: an `PathError`, `io::Error` or
/// ENOENT errno in the chain that says the file does not exist.
pub fn error_is_not_exist(err: &anyhow::Error) -> bool {
    const ENOENT: i32 = 2;
    err.chain().any(|cause| {
        if let Some(e) = cause.downcast_ref::<PathError>() {
            return e.err.kind() == io::ErrorKind::NotFound;
        }
        if let Some(e) = cause.downcast_ref::<io::Error>() {
            return e.kind() == io::ErrorKind::NotFound;
        }
        cause.downcast_ref::<veer_sys::netlink::Errno>().is_some_and(|e| e.0 == ENOENT)
            || cause.downcast_ref::<ErrnoContext>().is_some_and(|e| e.errno == ENOENT)
    })
}

/// Go `kernelHelperInstall`: the helper modules installed beside a Veer
/// binary. The daemon loads only `<dir>/kernel/<running release>/veer_kfuncs.ko`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelHelperInstall {
    pub kernel_release: String,
    pub module_path: String,
    pub module_installed: bool,
    /// Kernels that have a module but are not running, typically the
    /// kernel before an upgrade.
    pub other_releases: Vec<String>,
}

/// Go `validKernelRelease`: the build script's characters
/// (`[A-Za-z0-9._+-]`), at most 64, starting with a digit (which rejects
/// "." / ".." and the kernel/veer_kfuncs source directory).
pub fn valid_kernel_release(release: &str) -> bool {
    let b = release.as_bytes();
    if b.is_empty() || b.len() > 64 || !b[0].is_ascii_digit() {
        return false;
    }
    b.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

/// Go `runningKernelRelease`: /proc/sys/kernel/osrelease, checked.
pub fn running_kernel_release() -> Result<String> {
    const PATH: &str = "/proc/sys/kernel/osrelease";
    let data = std::fs::read(PATH).map_err(|err| anyhow::Error::new(PathError::new("open", PATH, err)))?;
    let release = crate::config::go_trim_space(&String::from_utf8_lossy(&data)).to_string();
    if !valid_kernel_release(&release) {
        return Err(anyhow!("unexpected kernel release {}", veer_gocompat::fmt::quote(&release)));
    }
    Ok(release)
}

/// Go `kernelHelperModulePath`.
pub fn kernel_helper_module_path(install_dir: &str, release: &str) -> String {
    filepath::join(&[install_dir, KERNEL_HELPER_MODULE_DIR_NAME, release, KERNEL_HELPER_MODULE_FILE])
}

/// Go `kernelHelperRegularFile`: a regular file, not a link.
pub fn kernel_helper_regular_file(name: &str) -> bool {
    std::fs::symlink_metadata(name).map(|info| info.file_type().is_file()).unwrap_or(false)
}

/// Go `inspectKernelHelperInstall`.
pub fn inspect_kernel_helper_install(install_dir: &str, release: &str) -> KernelHelperInstall {
    let mut state = KernelHelperInstall { kernel_release: release.to_string(), ..Default::default() };
    if valid_kernel_release(release) {
        state.module_path = kernel_helper_module_path(install_dir, release);
        state.module_installed = kernel_helper_regular_file(&state.module_path);
    }
    let Ok(entries) = std::fs::read_dir(filepath::join(&[install_dir, KERNEL_HELPER_MODULE_DIR_NAME])) else {
        return state;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if name == release || !is_dir || !valid_kernel_release(&name) {
            continue;
        }
        if kernel_helper_regular_file(&kernel_helper_module_path(install_dir, &name)) {
            state.other_releases.push(name);
        }
    }
    state.other_releases.sort();
    state
}

impl KernelHelperInstall {
    /// Go `missingReason`.
    pub fn missing_reason(&self) -> String {
        let mut reason = format!("no {KERNEL_HELPER_MODULE_FILE} for running kernel {}", self.kernel_release);
        if !self.other_releases.is_empty() {
            reason.push_str(&format!(" (installed for {})", self.other_releases.join(", ")));
        }
        reason
    }

    /// Go `optedIn`: a module was installed for some kernel, which is when
    /// a missing module for the running kernel deserves attention.
    pub fn opted_in(&self) -> bool {
        self.module_installed || !self.other_releases.is_empty()
    }
}

/// Go `kernelHelperBuildCommand`.
pub fn kernel_helper_build_command(executable: &str, install_dir: &str) -> String {
    let mut command = format!("{executable} kfuncs build");
    if !install_dir.is_empty() && install_dir != filepath::dir(executable) {
        command.push_str(" --install-dir ");
        command.push_str(install_dir);
    }
    command
}

/// The executable as Go's `os.Executable` reports it.
pub fn current_executable() -> Result<String> {
    std::env::current_exe()
        .map(|path| path.to_string_lossy().into_owned())
        .map_err(|err| anyhow!("{}", crate::goerr::errno_or_io_text(&err)))
}

/// Go `currentKernelHelperInstall`: the directory the daemon loads from;
/// `None` (Go's `ok == false`) when the executable or the kernel release
/// cannot be read.
pub fn current_kernel_helper_install() -> Option<(String, KernelHelperInstall)> {
    let executable = current_executable().ok()?;
    let release = running_kernel_release().ok()?;
    let install = inspect_kernel_helper_install(&filepath::dir(&executable), &release);
    Some((executable, install))
}

/// Go `optionalKernelModuleStartupDetail`: a missing module file becomes an
/// actionable log line; other failures keep their error.
pub fn optional_kernel_module_startup_detail(err: Option<&anyhow::Error>) -> String {
    match current_kernel_helper_install() {
        Some((executable, install)) => kernel_helper_startup_detail(err, &executable, &install, true),
        None => kernel_helper_startup_detail(err, "", &KernelHelperInstall::default(), false),
    }
}

/// Go `kernelHelperStartupDetail`.
pub fn kernel_helper_startup_detail(err: Option<&anyhow::Error>, executable: &str, install: &KernelHelperInstall, inspected: bool) -> String {
    let Some(err) = err else { return String::new() };
    if error_is_not_exist(err) && inspected && !install.module_installed {
        if !install.opted_in() {
            return KERNEL_HELPER_NOT_INSTALLED_REASON.to_string();
        }
        return format!("{}; build it with: {}", install.missing_reason(), kernel_helper_build_command(executable, ""));
    }
    format!("{err:#}")
}

/// Go `kernelModuleInfoField`: `key=value` among the NUL-separated
/// `.modinfo` entries.
pub fn kernel_module_info_field(data: &[u8], key: &str) -> String {
    let prefix = format!("{key}=");
    for entry in data.split(|&b| b == 0) {
        if let Some(value) = entry.strip_prefix(prefix.as_bytes()) {
            return String::from_utf8_lossy(value).into_owned();
        }
    }
    String::new()
}

/// Go `kernelHelperModuleBuild`: the sources a module was built from, its
/// MODULE_VERSION and the srcversion modpost hashes from its source files.
/// The kernel shows both under /sys/module/veer_kfuncs once it is loaded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelHelperModuleBuild {
    pub version: String,
    pub src_version: String,
}

impl KernelHelperModuleBuild {
    /// Go `describe`.
    pub fn describe(&self) -> String {
        let version = if self.version.is_empty() { "unknown" } else { &self.version };
        let src_version = if self.src_version.is_empty() { "unknown" } else { &self.src_version };
        format!("version {version}, srcversion {src_version}")
    }
}

/// An ELF file's sections by name (Go `elf.Open` and `Section`).
struct ElfSections {
    data: Vec<u8>,
}

impl ElfSections {
    /// Go `elf.Open`: the file must be an ELF object.
    fn open(name: &str) -> Result<ElfSections> {
        let mut data = Vec::new();
        std::fs::File::open(name)
            .and_then(|mut f| f.read_to_end(&mut data))
            .map_err(|err| anyhow::Error::new(PathError::new("open", name, err)))?;
        object::File::parse(&*data).map_err(|err| anyhow!("{err}"))?;
        Ok(ElfSections { data })
    }

    /// The contents of the section, `None` when there is none.
    fn section(&self, name: &str) -> Option<Result<Vec<u8>>> {
        use object::{Object, ObjectSection};
        let file = object::File::parse(&*self.data).ok()?;
        let section = file.section_by_name(name)?;
        Some(section.data().map(<[u8]>::to_vec).map_err(|err| anyhow!("{err}")))
    }
}

/// Go `readKernelHelperModuleBuild`: version and srcversion from the
/// file's `.modinfo`.
pub fn read_kernel_helper_module_build(name: &str) -> Result<KernelHelperModuleBuild> {
    let file = ElfSections::open(name)?;
    let data = match file.section(".modinfo") {
        None => return Err(anyhow!("no .modinfo section")),
        Some(data) => data?,
    };
    Ok(KernelHelperModuleBuild {
        version: kernel_module_info_field(&data, "version"),
        src_version: kernel_module_info_field(&data, "srcversion"),
    })
}

/// Go `loadedKernelHelperModuleBuild`: the loaded module from its sysfs
/// directory; `None` when the module is not loaded.
pub fn loaded_kernel_helper_module_build(dir: &str) -> Option<KernelHelperModuleBuild> {
    match std::fs::metadata(dir) {
        Ok(info) if info.is_dir() => {}
        _ => return None,
    }
    let read = |name: &str| -> String {
        let data = std::fs::read(filepath::join(&[dir, name])).unwrap_or_default();
        crate::config::go_trim_space(&String::from_utf8_lossy(&data)).to_string()
    };
    Some(KernelHelperModuleBuild { version: read("version"), src_version: read("srcversion") })
}

/// Go `kernelHelperLoadedMatches`: whether the loaded module was built from
/// the installed file's sources; `known` is false when either srcversion is
/// missing. Returns (matches, known).
pub fn kernel_helper_loaded_matches(loaded: &KernelHelperModuleBuild, installed: &KernelHelperModuleBuild) -> (bool, bool) {
    if loaded.src_version.is_empty() || installed.src_version.is_empty() {
        return (false, false);
    }
    (loaded.src_version == installed.src_version, true)
}

/// Go `kernelHelperStaleDetail`: a loaded module built from other sources
/// than the installed file at `path`, or "" when they match or cannot be
/// compared.
pub fn kernel_helper_stale_detail(loaded: &KernelHelperModuleBuild, installed: &KernelHelperModuleBuild, path: &str) -> String {
    let (matches, known) = kernel_helper_loaded_matches(loaded, installed);
    if matches || !known {
        return String::new();
    }
    format!(
        "the loaded {OPTIONAL_KERNEL_MODULE_NAME} ({}) is not {path} ({}); {KERNEL_HELPER_FULL_RESTART_HINT}",
        loaded.describe(),
        installed.describe()
    )
}

/// Go `validateKernelHelperModuleFile`: what finit_module and kfunc
/// registration need before the file replaces an installed module.
pub fn validate_kernel_helper_module_file(name: &str, release: &str) -> Result<()> {
    let file = ElfSections::open(name).map_err(|err| anyhow!("read built module: {err:#}"))?;
    let data = match file.section(".modinfo") {
        None => return Err(anyhow!("built module has no .modinfo section")),
        Some(data) => data.map_err(|err| anyhow!("read built module info: {err:#}"))?,
    };
    let got = kernel_module_info_field(&data, "name");
    if !got.is_empty() && got != OPTIONAL_KERNEL_MODULE_NAME {
        return Err(anyhow!(
            "built module is {}, want {}",
            veer_gocompat::fmt::quote(&got),
            veer_gocompat::fmt::quote(OPTIONAL_KERNEL_MODULE_NAME)
        ));
    }
    let vermagic_text = kernel_module_info_field(&data, "vermagic");
    let vermagic: Vec<&str> = vermagic_text.split_ascii_whitespace().collect();
    let Some(first) = vermagic.first() else {
        return Err(anyhow!("built module has no vermagic"));
    };
    if *first != release {
        return Err(anyhow!("built module is for kernel {first}, not {release}; check --kdir"));
    }
    if file.section(".BTF").is_none() {
        return Err(anyhow!("built module has no BTF, so its kfuncs cannot register"));
    }
    Ok(())
}

/// Go `os.Geteuid` (-1 off Unix, as Go returns on Windows).
pub fn geteuid() -> i64 {
    #[cfg(target_os = "linux")]
    {
        rustix::process::geteuid().as_raw() as i64
    }
    #[cfg(not(target_os = "linux"))]
    {
        -1
    }
}

/// Go `syncPluginBlobDirectory`: fsync of a directory (nothing off Unix).
// RIIR-NEEDS(3c-11): plugin_blob_replace_{other,windows}.go owns it; a
// private copy until it is ported.
fn sync_directory(path: &str) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Go `installKernelHelperModule`: atomically places a root-owned 0644
/// module where loadOptionalKernelModule expects it.
pub fn install_kernel_helper_module(source: &str, install_dir: &str, release: &str) -> Result<String> {
    let data = std::fs::read(source).map_err(|err| anyhow::Error::new(PathError::new("open", source, err)))?;
    let dest = kernel_helper_module_path(install_dir, release);
    let dir = filepath::dir(&dest);
    os::mkdir_all(&dir, 0o755)?;
    match std::fs::symlink_metadata(&dir) {
        Ok(info) if info.is_dir() => {}
        _ => return Err(anyhow!("{dir} must be a directory, not a link")),
    }
    let (mut temp, temp_name) = os::create_temp(&dir, &format!(".{KERNEL_HELPER_MODULE_FILE}.next-*"))?;
    // Each step fails with Go's *PathError (or *LinkError for the rename) text.
    let step = |op: &'static str, result: io::Result<()>| result.map_err(|err| path_error(op, &temp_name, &err));
    let mut result: std::result::Result<(), String> = step("write", temp.write_all(&data));
    #[cfg(unix)]
    if result.is_ok() {
        use std::os::unix::fs::PermissionsExt;
        result = step("chmod", temp.set_permissions(std::fs::Permissions::from_mode(0o644)));
    }
    #[cfg(unix)]
    if result.is_ok() && geteuid() == 0 {
        result = step("chown", std::os::unix::fs::fchown(&temp, Some(0), Some(0)));
    }
    if result.is_ok() {
        result = step("sync", temp.sync_all());
    }
    drop(temp);
    if result.is_ok() {
        result = std::fs::rename(&temp_name, &dest)
            .map_err(|err| format!("rename {temp_name} {dest}: {}", crate::goerr::errno_or_io_text(&err)));
    }
    if let Err(text) = result {
        let _ = std::fs::remove_file(&temp_name);
        return Err(anyhow!("{text}"));
    }
    let _ = sync_directory(&dir);
    Ok(dest)
}

/// Go `extractKernelHelperSource`: the source files written 0600 into
/// `dir`.
pub fn extract_kernel_helper_source(source: KernelHelperSource, dir: &str) -> Result<()> {
    let mut files: Vec<&(&str, &[u8])> = source.iter().collect();
    files.sort_by(|a, b| a.0.cmp(b.0));
    for (name, data) in files {
        let target = filepath::join(&[dir, name]);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&target)
            .and_then(|mut f| f.write_all(data))
            .map_err(|err| anyhow::Error::new(PathError::new("open", &target, err)))?;
    }
    Ok(())
}

/// Go `kernelHelperBuildEnv`: --kdir and --vmlinux-btf win over what the
/// caller's shell exports.
pub fn kernel_helper_build_env(base: &[String], kdir: &str, vmlinux_btf: &str) -> Vec<String> {
    let mut env: Vec<String> = base.iter().filter(|item| !item.starts_with("KDIR=") && !item.starts_with("VMLINUX_BTF=")).cloned().collect();
    env.push(format!("KDIR={kdir}"));
    if !vmlinux_btf.is_empty() {
        env.push(format!("VMLINUX_BTF={vmlinux_btf}"));
    }
    env
}

/// Go `kernelHelperBuildOptions`.
#[derive(Debug, Clone, Default)]
pub struct KernelHelperBuildOptions {
    pub release: String,
    pub kdir: String,
    pub vmlinux_btf: String,
    pub install_dir: String,
    pub force: bool,
}

/// What a build runs: (work dir, environment, stdout, stderr).
pub type KernelHelperBuildRun = Box<dyn Fn(&str, &[String], &mut dyn Write, &mut dyn Write) -> Result<()>>;

/// Go `kernelHelperBuildSystem`: the system calls a build makes, replaced
/// by tests.
pub struct KernelHelperBuildSystem {
    pub source: Box<dyn Fn() -> Option<KernelHelperSource>>,
    pub euid: Box<dyn Fn() -> i64>,
    pub running: Box<dyn Fn() -> Result<String>>,
    pub look_path: Box<dyn Fn(&str) -> Result<String>>,
    pub run: KernelHelperBuildRun,
    /// The loaded module; `None` when none is loaded.
    pub loaded: Option<Box<dyn Fn() -> Option<KernelHelperModuleBuild>>>,
}

/// Go `defaultKernelHelperBuildSystem`.
pub fn default_kernel_helper_build_system() -> KernelHelperBuildSystem {
    KernelHelperBuildSystem {
        source: Box::new(crate::kernel_module_status::kernel_helper_embedded_source),
        euid: Box::new(geteuid),
        running: Box::new(running_kernel_release),
        look_path: Box::new(|name| veer_sys::cmdexec::look_path(name).ok_or_else(|| anyhow!("exec: {}: executable file not found in $PATH", veer_gocompat::fmt::quote(name)))),
        run: Box::new(run_kernel_helper_build_script),
        loaded: Some(Box::new(|| loaded_kernel_helper_module_build(KERNEL_HELPER_SYS_MODULE_DIR))),
    }
}

/// Go's default `run`: `sh <dir>/build.sh` in `dir` with `env`, its output
/// copied to the writers as it comes.
fn run_kernel_helper_build_script(dir: &str, env: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut cmd = std::process::Command::new("sh");
    cmd.arg(filepath::join(&[dir, "build.sh"]))
        .current_dir(dir)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for item in env {
        match item.split_once('=') {
            Some((key, value)) if !key.is_empty() => {
                cmd.env(key, value);
            }
            _ => {}
        }
    }
    let mut child = cmd.spawn().map_err(|err| anyhow!("fork/exec sh: {}", veer_sys::cmdexec::io_text(&err)))?;
    let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
    let mut readers = Vec::new();
    for (is_err, pipe) in [(false, child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>)), (true, child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>))] {
        let Some(mut pipe) = pipe else { continue };
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => {
                        if tx.send((is_err, buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                }
            }
        }));
    }
    drop(tx);
    for (is_err, chunk) in rx {
        let _ = if is_err { stderr.write_all(&chunk) } else { stdout.write_all(&chunk) };
    }
    for reader in readers {
        let _ = reader.join();
    }
    let status = child.wait().map_err(|err| anyhow!("wait: {}", veer_sys::cmdexec::io_text(&err)))?;
    if !status.success() {
        return Err(anyhow!("{}", veer_sys::cmdexec::exit_status_text(&status)));
    }
    Ok(())
}

/// Go `kernelHelperLoadHint`: what the module file at `path` needs before
/// the running kernel uses it, given the module loaded now.
pub fn kernel_helper_load_hint(system: &KernelHelperBuildSystem, path: &str) -> String {
    let loaded = system.loaded.as_ref().and_then(|loaded| loaded());
    let Some(loaded) = loaded else {
        return "restart the Veer service to load it; PPPoE sessions move to the single-port boundary on their next redial".to_string();
    };
    let installed = match read_kernel_helper_module_build(path) {
        Ok(installed) => installed,
        Err(err) => {
            return format!(
                "a module is already loaded and {path} cannot be compared with it ({err:#}); {KERNEL_HELPER_FULL_RESTART_HINT}"
            )
        }
    };
    let (matches, known) = kernel_helper_loaded_matches(&loaded, &installed);
    if matches {
        return format!("the loaded module is built from the same sources (srcversion {}); no restart is needed", loaded.src_version);
    }
    if !known {
        return format!(
            "a module is already loaded and its sources cannot be compared (loaded {}, installed {}); {KERNEL_HELPER_FULL_RESTART_HINT}",
            loaded.describe(),
            installed.describe()
        );
    }
    format!("the loaded module ({}) is not this build ({}); {KERNEL_HELPER_FULL_RESTART_HINT}", loaded.describe(), installed.describe())
}

/// Removes the build directory when the build ends (Go's
/// `defer os.RemoveAll(work)`).
struct RemoveDirOnDrop(String);

impl Drop for RemoveDirOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The process environment as Go's `os.Environ()` lists it.
fn os_environ() -> Vec<String> {
    std::env::vars_os().map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy())).collect()
}

/// Go `buildKernelHelperModule`: `veer kfuncs build`.
pub fn build_kernel_helper_module(options: &KernelHelperBuildOptions, system: &KernelHelperBuildSystem, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let Some(source) = (system.source)() else {
        return Err(anyhow!("this binary was built without veer_kfuncs support; rebuild Veer with VEER_BUILD_KERNEL_MODULE=1"));
    };
    if (system.euid)() != 0 {
        return Err(anyhow!("must run as root: the module is installed root-owned for the daemon to load"));
    }
    let running = (system.running)().map_err(|err| anyhow!("read running kernel release: {err:#}"))?;
    let mut release = crate::config::go_trim_space(&options.release).to_string();
    if release.is_empty() {
        release = running.clone();
    }
    if !valid_kernel_release(&release) {
        return Err(anyhow!("invalid kernel release {}", veer_gocompat::fmt::quote(&release)));
    }
    let dest = kernel_helper_module_path(&options.install_dir, &release);
    if kernel_helper_regular_file(&dest) && !options.force {
        let _ = writeln!(stdout, "{dest} is already installed; pass --force to rebuild it");
        if release == running {
            let _ = writeln!(stdout, "{}", kernel_helper_load_hint(system, &dest));
        }
        return Ok(());
    }
    let mut kdir = options.kdir.clone();
    if kdir.is_empty() {
        kdir = filepath::clean(&format!("/lib/modules/{release}/build"));
    }
    let kdir = filepath::abs(&kdir)?;
    if std::fs::metadata(filepath::join(&[&kdir, "Makefile"])).is_err() {
        return Err(anyhow!(
            "kernel headers for {release} not found in {kdir}; install them (Debian/Ubuntu: linux-headers-{release}, Proxmox VE: proxmox-headers-{release}, RHEL/Fedora: kernel-devel-{release}) or pass --kdir"
        ));
    }
    let mut vmlinux_btf = options.vmlinux_btf.clone();
    if !vmlinux_btf.is_empty() {
        vmlinux_btf = filepath::abs(&vmlinux_btf)?;
        if let Err(err) = std::fs::metadata(&vmlinux_btf) {
            return Err(anyhow!("--vmlinux-btf: {}", path_error("stat", &vmlinux_btf, &err)));
        }
    }
    for tool in ["sh", "make", "modinfo", "readelf"] {
        if (system.look_path)(tool).is_err() {
            return Err(anyhow!("{tool} is required to build the module"));
        }
    }
    let work = os::mkdir_temp("", "veer-kfuncs-build-*")?;
    let _cleanup = RemoveDirOnDrop(work.clone());
    extract_kernel_helper_source(source, &work).map_err(|err| anyhow!("extract module source: {err:#}"))?;
    let _ = writeln!(stdout, "building {KERNEL_HELPER_MODULE_FILE} for kernel {release} with {kdir}");
    if let Err(err) = (system.run)(&work, &kernel_helper_build_env(&os_environ(), &kdir, &vmlinux_btf), stdout, stderr) {
        if release != running && vmlinux_btf.is_empty() {
            return Err(anyhow!(
                "build module: {err:#}; for a kernel that is not running, pass --vmlinux-btf with that kernel's vmlinux or BTF, or build after booting it"
            ));
        }
        return Err(anyhow!("build module: {err:#}"));
    }
    let built = filepath::join(&[&work, KERNEL_HELPER_MODULE_FILE]);
    validate_kernel_helper_module_file(&built, &release)?;
    let installed = install_kernel_helper_module(&built, &options.install_dir, &release).map_err(|err| anyhow!("install module: {err:#}"))?;
    let _ = writeln!(stdout, "installed {installed}");
    if release == running {
        let _ = writeln!(stdout, "{}", kernel_helper_load_hint(system, &installed));
    } else {
        let _ = writeln!(stdout, "Veer loads it after the host boots kernel {release}");
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
