//! `veer kfuncs dkms install|remove` (docs/KERNEL.md
//! "Rebuilding automatically after a kernel upgrade"):
//! registers the module source embedded in this binary with DKMS, so a
//! kernel install builds the module for the new kernel, and writes
//! `<install dir>/kernel/dkms.json`, which turns on the daemon's build after
//! a kernel upgrade.
//!
//! The package is `veer_kfuncs/<MODULE_VERSION>-<8 hex of the source's
//! SHA-256>` in `/usr/src/veer_kfuncs-<version>/`. Its `dkms-build.sh` runs
//! `veer kfuncs build --dkms-output` through this binary (the source that
//! matches its ABI probes); the module DKMS installs is never loaded by
//! Veer. A kernel install must not fail over an optional module, so when
//! the module does not build the script hands DKMS a placeholder that never
//! loads.

use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::filepath;

use crate::kernel_module_install::{
    build_kernel_helper_module, kernel_helper_dkms_path, kernel_helper_record_json, kernel_helper_source_module_version,
    kernel_helper_source_short_digest, read_kernel_helper_dkms, write_kernel_helper_file, KernelHelperBuildOptions, KernelHelperBuildSystem,
    KernelHelperSource,
};
use crate::model::KernelHelperDkmsRegistration;

/// The DKMS package name, the module's.
pub const KERNEL_HELPER_DKMS_PACKAGE: &str = "veer_kfuncs";
/// The file that marks a source directory as written by Veer: only those
/// are ever removed.
pub const KERNEL_HELPER_DKMS_SIGNATURE: &str = ".veer";
/// Where DKMS keeps package sources.
pub const KERNEL_HELPER_DKMS_SRC_ROOT: &str = "/usr/src";
/// DKMS's tree: `<tree>/<package>/<version>` exists while a version is added.
pub const KERNEL_HELPER_DKMS_TREE: &str = "/var/lib/dkms";

/// What `veer kfuncs dkms` does to the system; tests replace it.
pub struct KernelHelperDkmsSystem {
    pub source: Box<dyn Fn() -> Option<KernelHelperSource>>,
    pub euid: Box<dyn Fn() -> i64>,
    pub running: Box<dyn Fn() -> Result<String>>,
    pub look_path: Box<dyn Fn(&str) -> Result<String>>,
    /// Runs `dkms` with the arguments, its output to the writers.
    pub dkms: Box<dyn Fn(&[String], &mut dyn Write, &mut dyn Write) -> Result<()>>,
    /// `/usr/src`.
    pub src_root: String,
    /// `/var/lib/dkms`.
    pub dkms_tree: String,
}

/// `veer kfuncs dkms install|remove` options.
#[derive(Debug, Clone, Default)]
pub struct KernelHelperDkmsOptions {
    /// The Veer binary `dkms-build.sh` runs.
    pub executable: String,
    pub install_dir: String,
    /// `install --refresh`: register again only when this binary's module
    /// source differs from the registered one, and build nothing (deploy.sh
    /// runs it after an update).
    pub refresh: bool,
}

/// The DKMS package version for the source: `<MODULE_VERSION>-<8 hex>`.
pub fn kernel_helper_dkms_version(source: KernelHelperSource) -> String {
    let mut version = kernel_helper_source_module_version(source);
    if version.is_empty() {
        version = "0".to_string();
    }
    format!("{version}-{}", kernel_helper_source_short_digest(source))
}

/// A shell word for `value` (single quotes).
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// dkms.conf for the version.
pub fn kernel_helper_dkms_conf(version: &str) -> String {
    format!(
        r#"# Written by `veer kfuncs dkms install`; `veer kfuncs dkms remove` takes it away.
PACKAGE_NAME="{KERNEL_HELPER_DKMS_PACKAGE}"
PACKAGE_VERSION="{version}"
BUILT_MODULE_NAME[0]="veer_kfuncs"
DEST_MODULE_LOCATION[0]="/updates/dkms"
MAKE[0]="sh ./dkms-build.sh '${{kernelver}}' '${{kernel_source_dir}}'"
CLEAN="rm -f veer_kfuncs.ko placeholder/veer_kfuncs.ko"
AUTOINSTALL="yes"
"#
    )
}

/// dkms-build.sh, which DKMS runs in its copy of the source directory.
pub fn kernel_helper_dkms_build_script(executable: &str, install_dir: &str) -> String {
    format!(
        r#"#!/bin/sh
# Written by `veer kfuncs dkms install` (docs/KERNEL.md). DKMS runs it to
# build veer_kfuncs.ko for a kernel. The Veer binary builds the source that
# matches its ABI probes and keeps a copy with BTF in its own directory;
# Veer never loads the module DKMS installs. A kernel install must not fail
# over an optional module: when the module does not build, DKMS gets a
# placeholder that never loads.
set -u
kernel=$1
kdir=$2
veer={veer}
install_dir={dir}
out="$(pwd)/veer_kfuncs.ko"
rm -f "$out"
if [ -x "$veer" ]; then
	"$veer" kfuncs build --kernel "$kernel" --kdir "$kdir" --install-dir "$install_dir" --dkms-output "$out" && exit 0
else
	echo "veer_kfuncs: $veer is gone; building this package's source without BTF" >&2
	KDIR="$kdir" VEER_KFUNCS_SKIP_BTF=1 sh ./build.sh && exit 0
fi
echo "veer_kfuncs: no module for $kernel; installing a placeholder that never loads" >&2
rm -f placeholder/veer_kfuncs.ko
make -C "$kdir" M="$(pwd)/placeholder" modules && cp placeholder/veer_kfuncs.ko "$out"
"#,
        veer = shell_quote(executable),
        dir = shell_quote(install_dir),
    )
}

/// The placeholder module: it builds wherever kbuild works and never loads.
pub const KERNEL_HELPER_PLACEHOLDER_SOURCE: &str = r#"// SPDX-License-Identifier: GPL-2.0
/*
 * Installed by DKMS when veer_kfuncs did not build for this kernel, so the
 * kernel install goes on. It never loads; Veer runs its base dataplane and
 * says why (veer kfuncs status, the kernel runtime page).
 */
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/module.h>

static int __init veer_kfuncs_placeholder_init(void)
{
	return -EOPNOTSUPP;
}
module_init(veer_kfuncs_placeholder_init);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("veer_kfuncs placeholder: the module did not build for this kernel");
MODULE_VERSION("0");
"#;

/// The source directories Veer registered: (version, path), by version.
fn veer_dkms_source_dirs(src_root: &str) -> Vec<(String, String)> {
    let prefix = format!("{KERNEL_HELPER_DKMS_PACKAGE}-");
    let mut dirs = Vec::new();
    let Ok(entries) = std::fs::read_dir(src_root) else { return dirs };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(version) = name.strip_prefix(&prefix) else { continue };
        let path = filepath::join(&[src_root, &name]);
        let is_dir = std::fs::symlink_metadata(&path).map(|info| info.is_dir()).unwrap_or(false);
        if is_dir && crate::kernel_module_install::kernel_helper_regular_file(&filepath::join(&[&path, KERNEL_HELPER_DKMS_SIGNATURE])) {
            dirs.push((version.to_string(), path));
        }
    }
    dirs.sort();
    dirs
}

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

/// Unregisters and deletes every source directory Veer registered.
fn remove_veer_dkms_sources(system: &KernelHelperDkmsSystem, dkms_present: bool, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    for (version, path) in veer_dkms_source_dirs(&system.src_root) {
        // A version DKMS still has must leave its tree first: an added
        // version without its source would fail every later kernel install.
        // One that is not added (a half-done earlier run) just goes.
        if std::fs::symlink_metadata(filepath::join(&[&system.dkms_tree, KERNEL_HELPER_DKMS_PACKAGE, &version])).is_ok() {
            if !dkms_present {
                return Err(anyhow!("{KERNEL_HELPER_DKMS_PACKAGE}/{version} is in {} but dkms is not installed", system.dkms_tree));
            }
            if let Err(err) = (system.dkms)(&args(&["remove", "-m", KERNEL_HELPER_DKMS_PACKAGE, "-v", &version, "--all"]), stdout, stderr) {
                return Err(anyhow!("dkms remove {KERNEL_HELPER_DKMS_PACKAGE}/{version}: {err:#}"));
            }
        }
        std::fs::remove_dir_all(&path).map_err(|err| anyhow!("remove {path}: {err}"))?;
        let _ = writeln!(stdout, "removed {KERNEL_HELPER_DKMS_PACKAGE}/{version} ({path})");
        removed.push(version);
    }
    Ok(removed)
}

/// Writes the package's source directory through a temporary directory
/// beside it.
fn write_dkms_source(source: KernelHelperSource, dir: &str, version: &str, options: &KernelHelperDkmsOptions) -> Result<()> {
    let parent = filepath::dir(dir);
    let stage = veer_gocompat::os::mkdir_temp(&parent, &format!(".{KERNEL_HELPER_DKMS_PACKAGE}-{version}.next-*"))?;
    let result = (|| -> Result<()> {
        let write = |name: &str, data: &[u8], mode: u32| -> Result<()> {
            let path = filepath::join(&[&stage, name]);
            std::fs::create_dir_all(filepath::dir(&path))?;
            std::fs::write(&path, data).map_err(|err| anyhow!("write {path}: {err}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            }
            #[cfg(not(unix))]
            let _ = mode;
            Ok(())
        };
        for (name, data) in source.iter() {
            write(name, data, 0o644)?;
        }
        write("dkms.conf", kernel_helper_dkms_conf(version).as_bytes(), 0o644)?;
        write("dkms-build.sh", kernel_helper_dkms_build_script(&options.executable, &options.install_dir).as_bytes(), 0o755)?;
        write("placeholder/Kbuild", b"obj-m := veer_kfuncs.o\n", 0o644)?;
        write("placeholder/veer_kfuncs.c", KERNEL_HELPER_PLACEHOLDER_SOURCE.as_bytes(), 0o644)?;
        write(
            KERNEL_HELPER_DKMS_SIGNATURE,
            format!("written by veer kfuncs dkms install for {}\n", options.install_dir).as_bytes(),
            0o644,
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o755))?;
        }
        std::fs::rename(&stage, dir).map_err(|err| anyhow!("rename {stage} {dir}: {err}"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&stage);
    }
    result
}

/// `veer kfuncs dkms install`.
pub fn install_kernel_helper_dkms(
    options: &KernelHelperDkmsOptions,
    system: &KernelHelperDkmsSystem,
    build_system: &KernelHelperBuildSystem,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<()> {
    let Some(source) = (system.source)() else {
        return Err(anyhow!("this binary was built without veer_kfuncs support; rebuild Veer with VEER_BUILD_KERNEL_MODULE=1"));
    };
    if (system.euid)() != 0 {
        return Err(anyhow!("must run as root: DKMS sources and the module are root-owned"));
    }
    let version = kernel_helper_dkms_version(source);
    let current = read_kernel_helper_dkms(&options.install_dir);
    let dir = filepath::join(&[&system.src_root, &format!("{KERNEL_HELPER_DKMS_PACKAGE}-{version}")]);
    if options.refresh {
        let Some(current) = current else {
            let _ = writeln!(stdout, "DKMS is not set up for {}; nothing to refresh", options.install_dir);
            return Ok(());
        };
        if current.version == version && veer_dkms_source_dirs(&system.src_root).iter().any(|(v, _)| *v == version) {
            let _ = writeln!(stdout, "{KERNEL_HELPER_DKMS_PACKAGE}/{version} is registered already");
            return Ok(());
        }
    }
    if (system.look_path)("dkms").is_err() {
        return Err(anyhow!("dkms is not installed (Debian/Ubuntu/Proxmox VE: apt install dkms; RHEL/Fedora: dnf install dkms)"));
    }
    remove_veer_dkms_sources(system, true, stdout, stderr)?;
    if std::fs::symlink_metadata(&dir).is_ok() {
        return Err(anyhow!("{dir} exists and was not written by Veer; remove it first"));
    }
    write_dkms_source(source, &dir, &version, options)?;
    if let Err(err) = (system.dkms)(&args(&["add", "-m", KERNEL_HELPER_DKMS_PACKAGE, "-v", &version]), stdout, stderr) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(anyhow!("dkms add {KERNEL_HELPER_DKMS_PACKAGE}/{version}: {err:#}"));
    }
    let registration = KernelHelperDkmsRegistration { package: KERNEL_HELPER_DKMS_PACKAGE.to_string(), version: version.clone(), source_dir: dir.clone() };
    write_kernel_helper_file(&kernel_helper_dkms_path(&options.install_dir), &kernel_helper_record_json(&registration)?, 0o644)?;
    let _ = writeln!(stdout, "registered {KERNEL_HELPER_DKMS_PACKAGE}/{version} ({dir})");
    if options.refresh {
        return Ok(());
    }
    // Build for the running kernel through DKMS now: the whole chain is
    // checked here, and a running kernel without a module gets one.
    let running = (system.running)().map_err(|err| anyhow!("read running kernel release: {err:#}"))?;
    if let Err(err) = (system.dkms)(&args(&["install", "-m", KERNEL_HELPER_DKMS_PACKAGE, "-v", &version, "-k", &running]), stdout, stderr) {
        return Err(anyhow!(
            "registered {KERNEL_HELPER_DKMS_PACKAGE}/{version}, but building it for the running kernel {running} failed: {err:#}; kernels installed from now on still get it"
        ));
    }
    // DKMS skips a kernel it built before; make sure Veer has its copy.
    let dest = crate::kernel_module_install::kernel_helper_module_path(&options.install_dir, &running);
    if !crate::kernel_module_install::kernel_helper_regular_file(&dest) {
        build_kernel_helper_module(
            &KernelHelperBuildOptions { install_dir: options.install_dir.clone(), ..Default::default() },
            build_system,
            stdout,
            stderr,
        )?;
    }
    let _ = writeln!(
        stdout,
        "each kernel installed from now on gets the module; after booting one without it, Veer builds it in the background and hot-restarts to load it"
    );
    let _ = writeln!(stdout, "a service deployed before any module was installed may not load modules yet: run deploy.sh again to grant it");
    Ok(())
}

/// `veer kfuncs dkms remove`.
pub fn remove_kernel_helper_dkms(options: &KernelHelperDkmsOptions, system: &KernelHelperDkmsSystem, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    if (system.euid)() != 0 {
        return Err(anyhow!("must run as root: DKMS sources and the module are root-owned"));
    }
    let dkms_present = (system.look_path)("dkms").is_ok();
    let removed = remove_veer_dkms_sources(system, dkms_present, stdout, stderr)?;
    let marker = kernel_helper_dkms_path(&options.install_dir);
    let had_marker = std::fs::symlink_metadata(&marker).is_ok();
    if had_marker {
        std::fs::remove_file(&marker).map_err(|err| anyhow!("remove {marker}: {err}"))?;
        let _ = writeln!(stdout, "removed {marker}: Veer no longer builds the module after a kernel upgrade");
    }
    if removed.is_empty() && !had_marker {
        let _ = writeln!(stdout, "DKMS is not set up for {}", options.install_dir);
    } else {
        let _ = writeln!(stdout, "modules installed under {}/kernel stay", options.install_dir);
    }
    Ok(())
}

/// The real system: `dkms` on PATH, /usr/src.
pub fn default_kernel_helper_dkms_system() -> KernelHelperDkmsSystem {
    KernelHelperDkmsSystem {
        source: Box::new(crate::kernel_module_status::kernel_helper_embedded_source),
        euid: Box::new(crate::kernel_module_install::geteuid),
        running: Box::new(crate::kernel_module_install::running_kernel_release),
        look_path: Box::new(|name| {
            veer_sys::cmdexec::look_path(name).ok_or_else(|| anyhow!("exec: {}: executable file not found in $PATH", veer_gocompat::fmt::quote(name)))
        }),
        dkms: Box::new(run_dkms),
        src_root: KERNEL_HELPER_DKMS_SRC_ROOT.to_string(),
        dkms_tree: KERNEL_HELPER_DKMS_TREE.to_string(),
    }
}

/// Runs `dkms <args>`, its output copied to the writers once it exits.
fn run_dkms(arguments: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let output = std::process::Command::new("dkms")
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| anyhow!("fork/exec dkms: {}", veer_sys::cmdexec::io_text(&err)))?;
    let _ = stdout.write_all(&output.stdout);
    let _ = stderr.write_all(&output.stderr);
    if !output.status.success() {
        return Err(anyhow!("{}", veer_sys::cmdexec::exit_status_text(&output.status)));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
