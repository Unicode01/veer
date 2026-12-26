//! Port of internal/app/kernel_module_cli.go: `veer kfuncs status` and
//! `veer kfuncs build`. The subcommands, flags, the text and JSON output
//! and the exit codes are external contracts (docs/riir/config-cli.md
//! §2.6; bootstrap.sh runs `veer kfuncs build --install-dir <dir>`). The
//! flags are Go's `flag.FlagSet` (ContinueOnError, output to stderr),
//! veer-gocompat's `flag::FlagSet`. Not in Go: `veer kfuncs dkms`, `build
//! --dkms-output` and the DKMS and automatic build lines of `status`
//! (docs/KERNEL.md "Rebuilding automatically after a kernel upgrade").

use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::filepath;
use veer_gocompat::flag::FlagSet;
use veer_gocompat::fmt::quote;
use veer_gocompat::json::{Encoder, GoSlice};

use crate::hot_restart_cli::cli_flag_error;
use crate::kernel_module_install::{
    build_kernel_helper_module, current_executable, default_kernel_helper_build_system, inspect_kernel_helper_install,
    kernel_helper_build_command, kernel_helper_loaded_matches, loaded_kernel_helper_module_build, read_kernel_helper_module_build,
    running_kernel_release, KernelHelperBuildOptions, KernelHelperModuleBuild, KERNEL_HELPER_FULL_RESTART_HINT, KERNEL_HELPER_SYS_MODULE_DIR,
};
use crate::kernel_module_dkms::{
    default_kernel_helper_dkms_system, install_kernel_helper_dkms, remove_kernel_helper_dkms, KernelHelperDkmsOptions, KERNEL_HELPER_DKMS_PACKAGE,
};
use crate::kernel_module_status::kernel_helper_embedded_source;
use crate::model::KernelHelperCLIStatus;

/// Go `runKernelHelperCLI`: (handled, error). Not handled unless the first
/// argument is `kfuncs`.
pub fn run_kernel_helper_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    if args.first().map(String::as_str) != Some("kfuncs") {
        return (false, Ok(()));
    }
    if args.len() < 2 {
        write_kernel_helper_cli_usage(stderr);
        return (true, Err(anyhow!("kfuncs subcommand is required")));
    }
    match args[1].as_str() {
        "status" => (true, run_kernel_helper_status_cli(&args[2..], stdout, stderr)),
        "build" => (true, run_kernel_helper_build_cli(&args[2..], stdout, stderr)),
        "dkms" => (true, run_kernel_helper_dkms_cli(&args[2..], stdout, stderr)),
        "help" | "-h" | "--help" => {
            write_kernel_helper_cli_usage(stdout);
            (true, Ok(()))
        }
        other => {
            write_kernel_helper_cli_usage(stderr);
            (true, Err(anyhow!("unknown kfuncs subcommand {}", quote(other))))
        }
    }
}

/// Go `writeKernelHelperCLIUsage`, plus `dkms` and `--dkms-output`.
pub fn write_kernel_helper_cli_usage(w: &mut dyn Write) {
    let _ = w.write_all(KERNEL_HELPER_CLI_USAGE.as_bytes());
}

/// `veer kfuncs`'s usage.
pub const KERNEL_HELPER_CLI_USAGE: &str = "Usage:
  veer kfuncs status [--json] [--install-dir DIR]
  veer kfuncs build [--kernel RELEASE] [--kdir DIR] [--vmlinux-btf FILE] [--install-dir DIR] [--force] [--dkms-output FILE]
  veer kfuncs dkms install [--install-dir DIR] [--refresh]
  veer kfuncs dkms remove [--install-dir DIR]

status shows whether a veer_kfuncs module is installed for the running kernel,
and whether the loaded module was built from the installed file's sources
(srcversion). Veer loads the file only when no module is loaded, and a hot
restart keeps the loaded module, so a newer file needs a full restart.
build compiles the module source embedded in this binary and installs it as
<install-dir>/kernel/<release>/veer_kfuncs.ko. It runs as root and needs make,
the kernel's compiler and headers, plus pahole and resolve_btfids when the
headers cannot emit module BTF. The install directory defaults to the
directory of this binary, which is where the daemon loads modules from.
dkms install registers the module source with DKMS, so each kernel installed
from now on gets the module, and turns on the daemon's build after a kernel
upgrade: booted on a kernel without a module, Veer builds one in the
background and hot-restarts to load it. dkms remove undoes both; installed
modules stay.
";

/// Go `kernelHelperCLIInstallDir`: the executable and the install
/// directory, the executable's directory unless given (made absolute).
pub fn kernel_helper_cli_install_dir(value: &str) -> Result<(String, String)> {
    let executable = current_executable()?;
    if value.is_empty() {
        let dir = filepath::dir(&executable);
        return Ok((executable, dir));
    }
    // Off Linux, a drive path is absolute too (the Windows host tests;
    // gocompat's filepath has Unix rules). RIIR(coordinator).
    if cfg!(not(unix)) && std::path::Path::new(value).is_absolute() {
        return Ok((executable, value.to_string()));
    }
    let dir = filepath::abs(value)?;
    Ok((executable, dir))
}

/// Go `runKernelHelperStatusCLI`.
pub fn run_kernel_helper_status_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("kfuncs status");
    flags.bool("json", false, "print JSON");
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    if let Err(err) = flags.parse(args, stderr) {
        return cli_flag_error(err.into());
    }
    if let Some(arg) = flags.args().first() {
        return Err(anyhow!("unexpected argument {}", quote(arg)));
    }
    if !cfg!(target_os = "linux") {
        return Err(anyhow!("kernel helper modules are Linux-only"));
    }
    let (executable, dir) = kernel_helper_cli_install_dir(&flags.get_string("install-dir"))?;
    let release = running_kernel_release().map_err(|err| anyhow!("read running kernel release: {err:#}"))?;
    let binary_support = kernel_helper_embedded_source().is_some();
    let install = inspect_kernel_helper_install(&dir, &release);
    let mut status = KernelHelperCLIStatus {
        binary_support,
        kernel_release: release,
        install_dir: dir.clone(),
        module_path: install.module_path.clone(),
        module_installed: install.module_installed,
        other_module_releases: GoSlice::from_vec(install.other_releases.clone()),
        ..Default::default()
    };
    let mut installed = KernelHelperModuleBuild::default();
    if install.module_installed {
        match read_kernel_helper_module_build(&install.module_path) {
            Ok(build) => installed = build,
            Err(err) => {
                let _ = writeln!(stderr, "read {}: {err:#}", install.module_path);
            }
        }
    }
    status.dkms_version = install.dkms.as_ref().map(|reg| reg.version.clone()).unwrap_or_default();
    status.auto_build = install.auto_build.clone().map(Box::new);
    status.installed_version = installed.version.clone();
    status.installed_src_version = installed.src_version.clone();
    let loaded = loaded_kernel_helper_module_build(KERNEL_HELPER_SYS_MODULE_DIR);
    status.loaded = loaded.is_some();
    let loaded = loaded.unwrap_or_default();
    status.loaded_version = loaded.version.clone();
    status.loaded_src_version = loaded.src_version.clone();
    if status.loaded && install.module_installed {
        let (matches, known) = kernel_helper_loaded_matches(&loaded, &installed);
        if known {
            status.loaded_matches_installed = Some(Box::new(matches));
        }
    }
    if !binary_support {
        status.next_step = "this binary was built without veer_kfuncs support; rebuild Veer with VEER_BUILD_KERNEL_MODULE=1".to_string();
    } else if !install.module_installed {
        status.next_step = kernel_helper_build_command(&executable, &dir);
    } else if status.loaded_matches_installed.as_deref() == Some(&false) {
        status.next_step = format!("the loaded module is not the installed file; {KERNEL_HELPER_FULL_RESTART_HINT}");
    }
    if flags.get_bool("json") {
        let mut out = Vec::new();
        let mut encoder = Encoder::new(&mut out);
        encoder.set_indent("", "  ");
        encoder.encode(&status).map_err(|err| anyhow!("{err}"))?;
        return stdout.write_all(&out).map_err(anyhow::Error::from);
    }
    let yes_no = |value: bool| if value { "yes" } else { "no" };
    let others = if status.other_module_releases.is_empty() { "none".to_string() } else { status.other_module_releases.join(", ") };
    let with_build = |present: bool, build: &KernelHelperModuleBuild| if present { format!("yes ({})", build.describe()) } else { "no".to_string() };
    let mut text = String::new();
    text.push_str(&format!("binary support:   {}\n", yes_no(status.binary_support)));
    text.push_str(&format!("running kernel:   {}\n", status.kernel_release));
    text.push_str(&format!("module:           {}\n", status.module_path));
    text.push_str(&format!("installed:        {}\n", with_build(status.module_installed, &installed)));
    text.push_str(&format!("other kernels:    {others}\n"));
    text.push_str(&format!("loaded:           {}\n", with_build(status.loaded, &loaded)));
    if let Some(matches) = status.loaded_matches_installed.as_deref() {
        text.push_str(&format!("same sources:     {}\n", yes_no(*matches)));
    }
    let dkms = if status.dkms_version.is_empty() { "no".to_string() } else { format!("{KERNEL_HELPER_DKMS_PACKAGE}/{}", status.dkms_version) };
    text.push_str(&format!("dkms:             {dkms}\n"));
    if let Some(build) = status.auto_build.as_deref() {
        let mut line = format!("{} ({}", build.state, build.origin);
        if !build.finished_at.is_empty() {
            line.push_str(&format!(", {}", build.finished_at));
        }
        line.push(')');
        if !build.reason.is_empty() {
            line.push_str(&format!(": {}", build.reason));
        }
        text.push_str(&format!("automatic build:  {line}\n"));
    }
    if !status.next_step.is_empty() {
        text.push_str(&format!("next step:        {}\n", status.next_step));
    }
    stdout.write_all(text.as_bytes()).map_err(anyhow::Error::from)
}

/// Go `runKernelHelperBuildCLI`.
pub fn run_kernel_helper_build_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("kfuncs build");
    flags.string("kernel", "", "target kernel release (default: the running kernel)");
    flags.string("kdir", "", "kernel build tree (default: /lib/modules/<release>/build)");
    flags.string(
        "vmlinux-btf",
        "",
        "vmlinux or BTF of the target kernel; needed for a kernel that is not running when its headers cannot emit module BTF",
    );
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    flags.bool("force", false, "rebuild even when a module is installed for the kernel");
    flags.string(
        "dkms-output",
        "",
        "for DKMS: also write the built module to FILE; without the kernel's BTF the build only checks that the module compiles",
    );
    if let Err(err) = flags.parse(args, stderr) {
        return cli_flag_error(err.into());
    }
    if let Some(arg) = flags.args().first() {
        return Err(anyhow!("unexpected argument {}", quote(arg)));
    }
    if !cfg!(target_os = "linux") {
        return Err(anyhow!("kernel helper modules are Linux-only"));
    }
    let (_, dir) = kernel_helper_cli_install_dir(&flags.get_string("install-dir"))?;
    build_kernel_helper_module(
        &KernelHelperBuildOptions {
            release: flags.get_string("kernel"),
            kdir: flags.get_string("kdir"),
            vmlinux_btf: flags.get_string("vmlinux-btf"),
            install_dir: dir,
            force: flags.get_bool("force"),
            dkms_output: flags.get_string("dkms-output"),
        },
        &default_kernel_helper_build_system(),
        stdout,
        stderr,
    )
}

/// `veer kfuncs dkms install|remove`.
pub fn run_kernel_helper_dkms_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let Some(action) = args.first().map(String::as_str) else {
        write_kernel_helper_cli_usage(stderr);
        return Err(anyhow!("kfuncs dkms: install or remove is required"));
    };
    if matches!(action, "help" | "-h" | "--help") {
        write_kernel_helper_cli_usage(stdout);
        return Ok(());
    }
    if !matches!(action, "install" | "remove") {
        write_kernel_helper_cli_usage(stderr);
        return Err(anyhow!("unknown kfuncs dkms subcommand {}", quote(action)));
    }
    let mut flags = FlagSet::new(&format!("kfuncs dkms {action}"));
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    if action == "install" {
        flags.bool("refresh", false, "register again only when this binary's module source differs; build nothing");
    }
    if let Err(err) = flags.parse(&args[1..], stderr) {
        return cli_flag_error(err.into());
    }
    if let Some(arg) = flags.args().first() {
        return Err(anyhow!("unexpected argument {}", quote(arg)));
    }
    if !cfg!(target_os = "linux") {
        return Err(anyhow!("kernel helper modules are Linux-only"));
    }
    let (executable, dir) = kernel_helper_cli_install_dir(&flags.get_string("install-dir"))?;
    let options = KernelHelperDkmsOptions { executable, install_dir: dir, refresh: action == "install" && flags.get_bool("refresh") };
    let system = default_kernel_helper_dkms_system();
    if action == "install" {
        install_kernel_helper_dkms(&options, &system, &default_kernel_helper_build_system(), stdout, stderr)
    } else {
        remove_kernel_helper_dkms(&options, &system, stdout, stderr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    // The dispatch half of TestKernelHelperCLIDispatchAndStatus (the status
    // half needs Linux; see kernel_module_install::tests).
    #[test]
    fn kernel_helper_cli_dispatch() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (handled, _) = run_kernel_helper_cli(&args(&["plugin", "lint"]), &mut out, &mut err);
        assert!(!handled, "non-kfuncs commands must fall through");
        let (handled, result) = run_kernel_helper_cli(&args(&["kfuncs"]), &mut out, &mut err);
        assert!(handled);
        assert_eq!(format!("{:#}", result.unwrap_err()), "kfuncs subcommand is required");
        let (handled, result) = run_kernel_helper_cli(&args(&["kfuncs", "bogus"]), &mut out, &mut err);
        assert!(handled);
        assert_eq!(format!("{:#}", result.unwrap_err()), r#"unknown kfuncs subcommand "bogus""#);
        assert!(String::from_utf8_lossy(&err).starts_with("Usage:\n  veer kfuncs status"));
        let mut usage = Vec::new();
        let (_, result) = run_kernel_helper_cli(&args(&["kfuncs", "help"]), &mut usage, &mut err);
        assert!(result.is_ok());
        assert!(String::from_utf8_lossy(&usage).contains("veer kfuncs build"));
        for help in ["help", "-h", "--help"] {
            let (mut usage, mut err) = (Vec::new(), Vec::new());
            let (_, result) = run_kernel_helper_cli(&args(&["kfuncs", "dkms", help]), &mut usage, &mut err);
            assert!(result.is_ok() && err.is_empty(), "{help}");
            assert!(String::from_utf8_lossy(&usage).contains("veer kfuncs dkms install"), "{help}");
        }
        let (_, result) = run_kernel_helper_cli(&args(&["kfuncs", "dkms", "bogus"]), &mut usage, &mut err);
        assert_eq!(format!("{:#}", result.unwrap_err()), r#"unknown kfuncs dkms subcommand "bogus""#);
    }

    #[test]
    fn kernel_helper_cli_flags() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        // -h prints the defaults and succeeds.
        let (_, result) = run_kernel_helper_cli(&args(&["kfuncs", "status", "-h"]), &mut out, &mut err);
        assert!(result.is_ok());
        assert!(String::from_utf8_lossy(&err).contains("Usage of kfuncs status:"), "{}", String::from_utf8_lossy(&err));
        let (_, result) = run_kernel_helper_cli(&args(&["kfuncs", "status", "extra"]), &mut out, &mut err);
        assert_eq!(format!("{:#}", result.unwrap_err()), r#"unexpected argument "extra""#);
        let (_, result) = run_kernel_helper_cli(&args(&["kfuncs", "build", "--bogus"]), &mut out, &mut err);
        assert!(result.is_err());
        if !cfg!(target_os = "linux") {
            let (_, result) = run_kernel_helper_cli(&args(&["kfuncs", "build"]), &mut out, &mut err);
            assert_eq!(format!("{:#}", result.unwrap_err()), "kernel helper modules are Linux-only");
        }
    }

    #[test]
    fn kernel_helper_cli_install_dir_defaults_to_the_binary() {
        let (exe, dir) = kernel_helper_cli_install_dir("").unwrap();
        assert!(!exe.is_empty() && !dir.is_empty());
        let (_, dir) = kernel_helper_cli_install_dir("/opt/veer/../veer").unwrap();
        assert_eq!(dir, "/opt/veer");
    }
}
