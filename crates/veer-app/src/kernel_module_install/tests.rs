//! Port of kernel_module_install_test.go (Linux, like Go). The status
//! half of TestKernelHelperStatusOffersRebuildOnlyAfterOptIn and the
//! portable CLI dispatch are in kernel_module_status.rs and
//! kernel_module_cli.rs.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::db::test_support::TempDir;
use crate::kernel_module_cli::run_kernel_helper_cli;
use crate::kernel_module_status::OPTIONAL_KERNEL_MODULE_COMPILED;
use crate::model::KernelHelperCLIStatus;

/// Go `kernelHelperTestELF`: a minimal ELF64 relocatable with the given
/// sections.
fn kernel_helper_test_elf(sections: &[(&str, &[u8])]) -> Vec<u8> {
    let mut names = vec![0u8];
    let mut name_offsets = Vec::new();
    for (name, _) in sections {
        name_offsets.push(names.len() as u32);
        names.extend_from_slice(name.as_bytes());
        names.push(0);
    }
    let shstrtab_name = names.len() as u32;
    names.extend_from_slice(b".shstrtab\0");

    let mut body = vec![0u8; 64];
    let mut offsets = Vec::new();
    for (_, data) in sections {
        offsets.push(body.len() as u64);
        body.extend_from_slice(data);
    }
    let names_offset = body.len() as u64;
    body.extend_from_slice(&names);
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let section_headers = body.len() as u64;
    let mut write_header = |name: u32, kind: u32, offset: u64, size: usize| {
        body.extend_from_slice(&name.to_le_bytes());
        body.extend_from_slice(&kind.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes()); // flags
        body.extend_from_slice(&0u64.to_le_bytes()); // addr
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&(size as u64).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // link
        body.extend_from_slice(&0u32.to_le_bytes()); // info
        body.extend_from_slice(&1u64.to_le_bytes()); // addralign
        body.extend_from_slice(&0u64.to_le_bytes()); // entsize
    };
    write_header(0, 0, 0, 0); // SHT_NULL
    for (i, (_, data)) in sections.iter().enumerate() {
        write_header(name_offsets[i], 1, offsets[i], data.len()); // SHT_PROGBITS
    }
    write_header(shstrtab_name, 3, names_offset, names.len()); // SHT_STRTAB

    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    header.extend_from_slice(&1u16.to_le_bytes()); // ET_REL
    header.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    header.extend_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    header.extend_from_slice(&0u64.to_le_bytes()); // entry
    header.extend_from_slice(&0u64.to_le_bytes()); // phoff
    header.extend_from_slice(&section_headers.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes()); // flags
    header.extend_from_slice(&64u16.to_le_bytes()); // ehsize
    header.extend_from_slice(&0u16.to_le_bytes()); // phentsize
    header.extend_from_slice(&0u16.to_le_bytes()); // phnum
    header.extend_from_slice(&64u16.to_le_bytes()); // shentsize
    header.extend_from_slice(&((sections.len() + 2) as u16).to_le_bytes());
    header.extend_from_slice(&((sections.len() + 1) as u16).to_le_bytes());
    body[..64].copy_from_slice(&header);
    body
}

const BTF: &[u8] = &[0x9f, 0xeb, 1, 0];

/// Go `kernelHelperTestModule`.
fn kernel_helper_test_module(name: &str, release: &str, with_btf: bool) -> Vec<u8> {
    let modinfo = format!("license=GPL\0name={name}\0vermagic={release} SMP preempt mod_unload \0");
    let mut sections: Vec<(&str, &[u8])> = vec![(".modinfo", modinfo.as_bytes())];
    if with_btf {
        sections.push((".BTF", BTF));
    }
    kernel_helper_test_elf(&sections)
}

/// Go `kernelHelperTestModuleFrom`: a valid module built from sources
/// hashing to `srcversion`.
fn kernel_helper_test_module_from(release: &str, srcversion: &str) -> Vec<u8> {
    let modinfo = format!("version=1.2.0\0license=GPL\0srcversion={srcversion}\0name=veer_kfuncs\0vermagic={release} SMP preempt mod_unload \0");
    kernel_helper_test_elf(&[(".modinfo", modinfo.as_bytes()), (".BTF", BTF)])
}

fn write(path: &str, data: &[u8]) {
    std::fs::create_dir_all(filepath::dir(path)).unwrap();
    std::fs::write(path, data).unwrap();
}

#[test]
fn valid_kernel_release_matches_go() {
    for release in ["6.12.74+deb12-cloud-amd64", "7.0.14-8-pve", "5.14.0-427.el9.x86_64", "6.6.0"] {
        assert!(valid_kernel_release(release), "{release}");
    }
    let long = "6".repeat(65);
    for release in ["", ".", "..", "../6.1", "6.1/x", "6.1 x", "_6.1", "-6.1", "veer_kfuncs", long.as_str()] {
        assert!(!valid_kernel_release(release), "{release}");
    }
}

#[test]
fn inspect_kernel_helper_install_reports_upgrade_gap() {
    let tmp = TempDir::new();
    let dir = tmp.join("");
    let dir = dir.trim_end_matches('/');
    write(&kernel_helper_module_path(dir, "6.12.73+deb12-amd64"), b"module");
    write(&kernel_helper_module_path(dir, "6.12.72+deb12-amd64"), b"module");
    // The source checkout directory and links never count as installs.
    write(&kernel_helper_module_path(dir, "veer_kfuncs"), b"module");
    std::fs::create_dir_all(format!("{dir}/kernel/6.12.70")).unwrap();
    std::os::unix::fs::symlink(kernel_helper_module_path(dir, "6.12.73+deb12-amd64"), kernel_helper_module_path(dir, "6.12.70")).unwrap();

    let state = inspect_kernel_helper_install(dir, "6.12.74+deb12-amd64");
    assert!(!state.module_installed, "{state:?}");
    assert_eq!(state.other_releases.join(","), "6.12.72+deb12-amd64,6.12.73+deb12-amd64");
    let reason = state.missing_reason();
    assert!(reason.contains("running kernel 6.12.74+deb12-amd64") && reason.contains("installed for 6.12.72+deb12-amd64, 6.12.73+deb12-amd64"), "{reason}");

    write(&kernel_helper_module_path(dir, "6.12.74+deb12-amd64"), b"module");
    let state = inspect_kernel_helper_install(dir, "6.12.74+deb12-amd64");
    assert!(state.module_installed && state.other_releases.len() == 2, "{state:?}");
    assert!(!inspect_kernel_helper_install(dir, "6.12.70").module_installed, "a symlinked module must not count as installed");
}

#[test]
fn validate_kernel_helper_module_file_checks_name_release_and_btf() {
    let tmp = TempDir::new();
    let path = tmp.join("module.ko");
    let check = |data: &[u8]| {
        std::fs::write(&path, data).unwrap();
        validate_kernel_helper_module_file(&path, "6.12.74")
    };
    check(&kernel_helper_test_module("veer_kfuncs", "6.12.74", true)).expect("valid module rejected");
    for (name, data, want) in [
        ("release", kernel_helper_test_module("veer_kfuncs", "6.12.73", true), "for kernel 6.12.73, not 6.12.74"),
        ("btf", kernel_helper_test_module("veer_kfuncs", "6.12.74", false), "no BTF"),
        ("name", kernel_helper_test_module("other", "6.12.74", true), r#""other""#),
        ("elf", b"not an elf".to_vec(), "read built module"),
    ] {
        let err = check(&data).expect_err(name);
        assert!(format!("{err:#}").contains(want), "{name}: {err:#}, want {want:?}");
    }
}

#[test]
fn kernel_helper_module_build_compares_loaded_with_installed() {
    let tmp = TempDir::new();
    let path = tmp.join("veer_kfuncs.ko");
    std::fs::write(&path, kernel_helper_test_module_from("6.12.74", "BCDDF444E260D9124A2007C")).unwrap();
    let installed = read_kernel_helper_module_build(&path).unwrap();
    assert_eq!(installed, KernelHelperModuleBuild { version: "1.2.0".into(), src_version: "BCDDF444E260D9124A2007C".into() });
    assert!(read_kernel_helper_module_build(&tmp.join("missing.ko")).is_err(), "a missing file must fail");

    let sys = tmp.join("sys/veer_kfuncs");
    assert!(loaded_kernel_helper_module_build(&sys).is_none(), "no sysfs directory means not loaded");
    write(&format!("{sys}/version"), b"1.2.0\n");
    write(&format!("{sys}/srcversion"), b"0123456789ABCDEF0123456\n");
    let loaded = loaded_kernel_helper_module_build(&sys).expect("loaded");
    assert_eq!(loaded, KernelHelperModuleBuild { version: "1.2.0".into(), src_version: "0123456789ABCDEF0123456".into() });

    assert_eq!(kernel_helper_loaded_matches(&loaded, &installed), (false, true));
    let detail = kernel_helper_stale_detail(&loaded, &installed, &path);
    for want in ["srcversion 0123456789ABCDEF0123456", "srcversion BCDDF444E260D9124A2007C", path.as_str(), "hot restart keeps", "systemctl restart veer"] {
        assert!(detail.contains(want), "stale detail {detail:?} lacks {want:?}");
    }
    assert_eq!(kernel_helper_loaded_matches(&installed, &installed), (true, true));
    assert_eq!(kernel_helper_stale_detail(&installed, &installed, &path), "");
    // A module without srcversion cannot be compared and is not stale.
    let unknown = KernelHelperModuleBuild { version: "1.2.0".into(), src_version: String::new() };
    assert_eq!(kernel_helper_loaded_matches(&unknown, &installed).1, false);
    assert_eq!(kernel_helper_stale_detail(&unknown, &installed, &path), "");
    assert_eq!(unknown.describe(), "version 1.2.0, srcversion unknown");
}

/// Go `kernelHelperFakeBuild`.
#[derive(Default)]
struct FakeBuild {
    calls: i64,
    module: Vec<u8>,
    env: Vec<String>,
    err: Option<String>,
    /// The module in the kernel; `None` means none is loaded.
    loaded: Option<KernelHelperModuleBuild>,
}

static FAKE_SOURCE: KernelHelperSource = &[
    ("build.sh", b"#!/bin/sh\n"),
    ("Kbuild", b"obj-m += veer_kfuncs.o\n"),
    ("Makefile", b"all:\n"),
    ("veer_kfuncs.c", b"/* fixture */\n"),
];

/// Go `kernelHelperFakeSystem`.
fn kernel_helper_fake_system(build: &Rc<RefCell<FakeBuild>>) -> KernelHelperBuildSystem {
    let run_build = build.clone();
    let loaded_build = build.clone();
    KernelHelperBuildSystem {
        source: Box::new(|| Some(FAKE_SOURCE)),
        euid: Box::new(|| 0),
        running: Box::new(|| Ok("6.12.74".to_string())),
        look_path: Box::new(|name| Ok(format!("/usr/bin/{name}"))),
        run: Box::new(move |dir, env, _stdout, _stderr| {
            let mut build = run_build.borrow_mut();
            build.calls += 1;
            build.env = env.to_vec();
            for name in ["build.sh", "Kbuild", "Makefile", "veer_kfuncs.c"] {
                std::fs::metadata(filepath::join(&[dir, name])).map_err(|err| anyhow!("source not extracted: {err}"))?;
            }
            if let Some(err) = &build.err {
                return Err(anyhow!("{err}"));
            }
            std::fs::write(filepath::join(&[dir, KERNEL_HELPER_MODULE_FILE]), &build.module)?;
            Ok(())
        }),
        loaded: Some(Box::new(move || loaded_build.borrow().loaded.clone())),
        vmlinux_candidates: Box::new(|_| Vec::new()),
    }
}

fn kernel_helper_test_kdir(tmp: &TempDir) -> String {
    let kdir = tmp.join("kdir");
    write(&format!("{kdir}/Makefile"), b"all:\n");
    kdir
}

fn fake(module: Vec<u8>, loaded: Option<KernelHelperModuleBuild>) -> Rc<RefCell<FakeBuild>> {
    Rc::new(RefCell::new(FakeBuild { module, loaded, ..Default::default() }))
}

// TestBuildKernelHelperModuleComparesTheLoadedModule: after installing for
// the running kernel, the build says whether the loaded module already has
// these sources or needs a full restart to be replaced.
#[test]
fn build_kernel_helper_module_compares_the_loaded_module() {
    let tmp = TempDir::new();
    let kdir = kernel_helper_test_kdir(&tmp);
    let run = |build: &Rc<RefCell<FakeBuild>>, install_dir: &str| -> String {
        let mut stdout = Vec::new();
        let options = KernelHelperBuildOptions { kdir: kdir.clone(), install_dir: install_dir.into(), ..Default::default() };
        build_kernel_helper_module(&options, &kernel_helper_fake_system(build), &mut stdout, &mut Vec::new()).unwrap();
        String::from_utf8(stdout).unwrap()
    };
    let same = fake(
        kernel_helper_test_module_from("6.12.74", "BCDDF444E260D9124A2007C"),
        Some(KernelHelperModuleBuild { version: "1.2.0".into(), src_version: "BCDDF444E260D9124A2007C".into() }),
    );
    let out = run(&same, &tmp.join("same"));
    assert!(out.contains("same sources") && out.contains("no restart is needed"), "{out}");

    let install_dir = tmp.join("older");
    let older = fake(
        kernel_helper_test_module_from("6.12.74", "BCDDF444E260D9124A2007C"),
        Some(KernelHelperModuleBuild { version: "1.1.0".into(), src_version: "0123456789ABCDEF0123456".into() }),
    );
    let out = run(&older, &install_dir);
    for want in ["is not this build", "version 1.1.0, srcversion 0123456789ABCDEF0123456", "hot restart keeps", "systemctl restart veer", "rmmod veer_kfuncs"] {
        assert!(out.contains(want), "output lacks {want:?}:\n{out}");
    }
    // Running build again without --force still says the file is not in use.
    let out = run(&older, &install_dir);
    assert!(out.contains("--force") && out.contains("is not this build") && older.borrow().calls == 1, "calls={}\n{out}", older.borrow().calls);
}

// TestBuildKernelHelperModuleInstallsValidatedModule.
#[test]
fn build_kernel_helper_module_installs_validated_module() {
    std::env::set_var("KDIR", "/inherited/must/not/win");
    std::env::set_var("VMLINUX_BTF", "/inherited/btf");
    let tmp = TempDir::new();
    let install_dir = tmp.join("install");
    let kdir = kernel_helper_test_kdir(&tmp);
    let build = fake(kernel_helper_test_module("veer_kfuncs", "6.12.74", true), None);
    let mut options = KernelHelperBuildOptions { kdir: kdir.clone(), install_dir: install_dir.clone(), ..Default::default() };
    let mut stdout = Vec::new();
    build_kernel_helper_module(&options, &kernel_helper_fake_system(&build), &mut stdout, &mut Vec::new()).unwrap();
    {
        let b = build.borrow();
        let kdirs: Vec<&String> = b.env.iter().filter(|item| item.starts_with("KDIR=")).collect();
        let btfs: Vec<&String> = b.env.iter().filter(|item| item.starts_with("VMLINUX_BTF=")).collect();
        assert!(kdirs.len() == 1 && *kdirs[0] == format!("KDIR={kdir}") && btfs.is_empty(), "build env KDIR={kdirs:?} VMLINUX_BTF={btfs:?}");
    }
    let dest = kernel_helper_module_path(&install_dir, "6.12.74");
    let info = std::fs::symlink_metadata(&dest).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert!(info.file_type().is_file() && info.permissions().mode() & 0o777 == 0o644, "installed module mode {:o}", info.permissions().mode());
    assert_eq!(std::fs::read(&dest).unwrap(), build.borrow().module);
    let out = String::from_utf8(stdout).unwrap();
    assert!(out.contains("restart the Veer service"), "missing restart hint: {out}");
    assert!(out.starts_with(&format!("building veer_kfuncs.ko for kernel 6.12.74 with {kdir}\ninstalled {dest}\n")), "{out}");
    let leftovers: Vec<_> = std::fs::read_dir(filepath::dir(&dest)).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with('.')).collect();
    assert!(leftovers.is_empty(), "temporary files left behind");

    let mut stdout = Vec::new();
    build_kernel_helper_module(&options, &kernel_helper_fake_system(&build), &mut stdout, &mut Vec::new()).unwrap();
    let out = String::from_utf8(stdout).unwrap();
    assert!(build.borrow().calls == 1 && out.contains("--force"), "existing module rebuilt without --force: {out}");
    assert_eq!(out.lines().next().unwrap(), format!("{dest} is already installed; pass --force to rebuild it"));
    options.force = true;
    build_kernel_helper_module(&options, &kernel_helper_fake_system(&build), &mut Vec::new(), &mut Vec::new()).unwrap();
    assert_eq!(build.borrow().calls, 2);
    std::env::remove_var("KDIR");
    std::env::remove_var("VMLINUX_BTF");
}

// TestBuildKernelHelperModuleForPendingKernel.
#[test]
fn build_kernel_helper_module_for_pending_kernel() {
    let tmp = TempDir::new();
    let install_dir = tmp.join("install");
    let kdir = kernel_helper_test_kdir(&tmp);
    let btf = tmp.join("vmlinux");
    std::fs::write(&btf, b"btf").unwrap();
    let failing = Rc::new(RefCell::new(FakeBuild { err: Some("exit status 1".into()), ..Default::default() }));
    let mut options = KernelHelperBuildOptions { release: "6.12.80".into(), kdir, install_dir: install_dir.clone(), ..Default::default() };
    let err = build_kernel_helper_module(&options, &kernel_helper_fake_system(&failing), &mut Vec::new(), &mut Vec::new()).unwrap_err();
    assert!(format!("{err:#}").starts_with("build module: exit status 1; ") && format!("{err:#}").contains("--vmlinux-btf"), "{err:#}");

    let build = fake(kernel_helper_test_module("veer_kfuncs", "6.12.80", true), None);
    options.vmlinux_btf = btf.clone();
    let mut stdout = Vec::new();
    build_kernel_helper_module(&options, &kernel_helper_fake_system(&build), &mut stdout, &mut Vec::new()).unwrap();
    let out = String::from_utf8(stdout).unwrap();
    assert!(build.borrow().env.contains(&format!("VMLINUX_BTF={btf}")) && out.contains("boots kernel 6.12.80"), "{out}");
    assert!(kernel_helper_regular_file(&kernel_helper_module_path(&install_dir, "6.12.80")), "pending-kernel module not installed");
}

// TestBuildKernelHelperModuleRejectsUnsafeOrMismatchedBuilds.
#[test]
fn build_kernel_helper_module_rejects_unsafe_or_mismatched_builds() {
    let tmp = TempDir::new();
    let kdir = kernel_helper_test_kdir(&tmp);
    type Tweak = Box<dyn Fn(&mut KernelHelperBuildOptions, &mut KernelHelperBuildSystem)>;
    let cases: Vec<(&str, Tweak, Option<Vec<u8>>, &str)> = vec![
        ("no embedded source", Box::new(|_, s| s.source = Box::new(|| None)), None, "VEER_BUILD_KERNEL_MODULE=1"),
        ("not root", Box::new(|_, s| s.euid = Box::new(|| 1000)), None, "must run as root"),
        ("bad release", Box::new(|o, _| o.release = "../6.12".into()), None, "invalid kernel release"),
        ("no headers", Box::new(|o, _| o.kdir = format!("{}/missing", o.kdir)), None, "linux-headers-6.12.74"),
        ("missing tool", Box::new(|_, s| s.look_path = Box::new(|_| Err(anyhow!("nope")))), None, "is required"),
        ("wrong kernel", Box::new(|_, _| {}), Some(kernel_helper_test_module("veer_kfuncs", "6.12.73", true)), "for kernel 6.12.73"),
        ("missing BTF", Box::new(|_, _| {}), Some(kernel_helper_test_module("veer_kfuncs", "6.12.74", false)), "no BTF"),
        ("missing BTF file", Box::new(|o, _| o.vmlinux_btf = format!("{}/nope", o.kdir)), None, "--vmlinux-btf"),
    ];
    for (name, tweak, module, want) in cases {
        let install_dir = tmp.join(&name.replace(' ', "-"));
        let build = fake(module.unwrap_or_else(|| kernel_helper_test_module("veer_kfuncs", "6.12.74", true)), None);
        let mut system = kernel_helper_fake_system(&build);
        let mut options = KernelHelperBuildOptions { kdir: kdir.clone(), install_dir: install_dir.clone(), ..Default::default() };
        tweak(&mut options, &mut system);
        let err = build_kernel_helper_module(&options, &system, &mut Vec::new(), &mut Vec::new()).expect_err(name);
        assert!(format!("{err:#}").contains(want), "{name}: {err:#}, want {want:?}");
        assert!(!kernel_helper_regular_file(&kernel_helper_module_path(&install_dir, "6.12.74")), "{name}: a rejected build installed a module");
    }
}

// TestKernelHelperStartupDetailExplainsMissingModule.
#[test]
fn kernel_helper_startup_detail_explains_missing_module() {
    const EXECUTABLE: &str = "/opt/veer/veer";
    let missing = anyhow::Error::new(ErrnoContext::new("open optional module", 2));
    let upgraded = KernelHelperInstall { kernel_release: "6.12.74".into(), other_releases: vec!["6.12.73".into()], ..Default::default() };
    let detail = kernel_helper_startup_detail(Some(&missing), EXECUTABLE, &upgraded, true);
    assert!(
        detail.contains("running kernel 6.12.74") && detail.contains("installed for 6.12.73") && detail.contains(&format!("{EXECUTABLE} kfuncs build")),
        "{detail}"
    );
    let dormant = KernelHelperInstall { kernel_release: "6.12.74".into(), ..Default::default() };
    assert_eq!(kernel_helper_startup_detail(Some(&missing), EXECUTABLE, &dormant, true), KERNEL_HELPER_NOT_INSTALLED_REASON);
    assert_eq!(kernel_helper_startup_detail(Some(&missing), EXECUTABLE, &upgraded, false), "open optional module: no such file or directory");
    let denied = anyhow!("load optional module: operation not permitted");
    assert_eq!(kernel_helper_startup_detail(Some(&denied), EXECUTABLE, &upgraded, true), "load optional module: operation not permitted");
    assert_eq!(kernel_helper_startup_detail(None, EXECUTABLE, &upgraded, true), "");
    // A path error of the identity read counts as missing too.
    let path = anyhow::Error::new(PathError::new("open", "/sys/module/veer_kfuncs/parameters/instance", std::io::Error::from_raw_os_error(2)));
    assert!(error_is_not_exist(&path));
    assert_eq!(format!("{path:#}"), "open /sys/module/veer_kfuncs/parameters/instance: no such file or directory");
}

#[test]
fn build_env_overrides_inherited_values() {
    let base = vec!["PATH=/bin".to_string(), "KDIR=/old".to_string(), "VMLINUX_BTF=/old".to_string()];
    assert_eq!(kernel_helper_build_env(&base, "/k", ""), vec!["PATH=/bin", "KDIR=/k"]);
    assert_eq!(kernel_helper_build_env(&base, "/k", "/b"), vec!["PATH=/bin", "KDIR=/k", "VMLINUX_BTF=/b"]);
    assert_eq!(kernel_helper_build_command("/opt/veer/veer", "/opt/veer"), "/opt/veer/veer kfuncs build");
    assert_eq!(kernel_helper_build_command("/opt/veer/veer", "/srv/veer"), "/opt/veer/veer kfuncs build --install-dir /srv/veer");
    assert_eq!(kernel_module_info_field(b"a=1\0vermagic=6.1 SMP\0", "vermagic"), "6.1 SMP");
    assert_eq!(kernel_module_info_field(b"a=1\0", "missing"), "");
}

// The default build runs the staged build.sh in $TMPDIR with the build
// environment and copies its output; a real module build needs the
// kernel's headers.
#[test]
fn default_build_runs_the_staged_script() {
    let tmp = TempDir::new();
    static SCRIPT_SOURCE: KernelHelperSource = &[(
        "build.sh",
        b"#!/bin/sh\necho \"building in $(pwd) KDIR=$KDIR\"\necho warn >&2\nprintf 'module' > veer_kfuncs.ko\n[ -n \"$FAIL\" ] && exit 3\nexit 0\n",
    )];
    let dir = tmp.join("work");
    std::fs::create_dir_all(&dir).unwrap();
    extract_kernel_helper_source(SCRIPT_SOURCE, &dir).unwrap();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let env = kernel_helper_build_env(&["PATH=/usr/bin:/bin".to_string()], "/kd", "");
    (default_kernel_helper_build_system().run)(&dir, &env, &mut stdout, &mut stderr).unwrap();
    assert_eq!(String::from_utf8_lossy(&stdout), format!("building in {dir} KDIR=/kd\n"));
    assert_eq!(String::from_utf8_lossy(&stderr), "warn\n");
    assert_eq!(std::fs::read(format!("{dir}/veer_kfuncs.ko")).unwrap(), b"module");
    let mut env = env;
    env.push("FAIL=1".into());
    let err = (default_kernel_helper_build_system().run)(&dir, &env, &mut Vec::new(), &mut Vec::new()).unwrap_err();
    assert_eq!(format!("{err:#}"), "exit status 3");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(format!("{dir}/build.sh")).unwrap().permissions().mode() & 0o777, 0o600);
}

// `veer kfuncs build` stages the embedded source under $TMPDIR and removes
// it afterwards; without headers it stops before running anything.
#[test]
fn build_without_headers_names_the_packages() {
    let tmp = TempDir::new();
    let build = fake(Vec::new(), None);
    let options = KernelHelperBuildOptions { kdir: tmp.join("nothing-here"), install_dir: tmp.join("install"), ..Default::default() };
    let err = build_kernel_helper_module(&options, &kernel_helper_fake_system(&build), &mut Vec::new(), &mut Vec::new()).unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        format!(
            "kernel headers for 6.12.74 not found in {}; install them (Debian/Ubuntu: linux-headers-6.12.74, Proxmox VE: proxmox-headers-6.12.74, RHEL/Fedora: kernel-devel-6.12.74) or pass --kdir",
            tmp.join("nothing-here")
        )
    );
    assert_eq!(build.borrow().calls, 0);
}

// The staging directory is a fresh 0700 directory in $TMPDIR, removed with
// its guard.
#[test]
fn build_work_directory_is_private_and_removed() {
    use std::os::unix::fs::PermissionsExt;
    let work = veer_gocompat::os::mkdir_temp("", "veer-kfuncs-build-*").unwrap();
    assert!(work.starts_with(&std::env::temp_dir().to_string_lossy().into_owned()) && work.contains("/veer-kfuncs-build-"), "{work}");
    assert_eq!(std::fs::metadata(&work).unwrap().permissions().mode() & 0o777, 0o700);
    drop(RemoveDirOnDrop(work.clone()));
    assert!(std::fs::metadata(&work).is_err());
}

// The status half of TestKernelHelperCLIDispatchAndStatus.
#[test]
fn kernel_helper_cli_status_reports_the_install() {
    if running_kernel_release().is_err() {
        eprintln!("running kernel release unavailable");
        return;
    }
    let tmp = TempDir::new();
    let install_dir = tmp.join("install");
    std::fs::create_dir_all(&install_dir).unwrap();
    let args = |extra: &[&str]| -> Vec<String> { ["kfuncs", "status"].iter().chain(extra).map(|s| s.to_string()).collect() };
    let mut stdout = Vec::new();
    let (handled, result) = run_kernel_helper_cli(&args(&["--json", "--install-dir", &install_dir]), &mut stdout, &mut Vec::new());
    assert!(handled);
    result.unwrap();
    let mut status = KernelHelperCLIStatus::default();
    veer_gocompat::json::unmarshal(&stdout, &mut status).unwrap();
    assert!(
        status.binary_support == OPTIONAL_KERNEL_MODULE_COMPILED && !status.module_installed && status.install_dir == install_dir && !status.next_step.is_empty(),
        "{status:?}"
    );
    if status.binary_support {
        assert!(status.next_step.contains(&format!("kfuncs build --install-dir {install_dir}")), "{}", status.next_step);
    }
    assert!(status.loaded_matches_installed.is_none() && status.installed_src_version.is_empty());
    let json = String::from_utf8(stdout).unwrap();
    assert!(json.contains("\n  \"other_module_releases\": [],\n") && json.ends_with("}\n"), "{json}");

    let mut stdout = Vec::new();
    run_kernel_helper_cli(&args(&["--install-dir", &install_dir]), &mut stdout, &mut Vec::new()).1.unwrap();
    let text = String::from_utf8(stdout).unwrap();
    assert!(text.contains("installed:        no\n") && text.contains("loaded:           ") && !text.contains("same sources"), "{text}");
    assert!(text.contains("other kernels:    none\n") && text.contains("dkms:             no\n") && !text.contains("automatic build"), "{text}");

    // Registered with DKMS, and an automatic build failed.
    let release = running_kernel_release().unwrap();
    write(&kernel_helper_dkms_path(&install_dir), br#"{"package":"veer_kfuncs","version":"1.3.0-0123abcd","source_dir":"/usr/src/x"}"#);
    let failed = crate::model::KernelHelperAutoBuildStatus {
        kernel_release: release.clone(),
        origin: AUTO_BUILD_ORIGIN_BOOT.into(),
        state: AUTO_BUILD_FAILED.into(),
        reason: "no headers".into(),
        finished_at: "2026-12-14T02:00:00Z".into(),
        ..Default::default()
    };
    write_kernel_helper_auto_build(&install_dir, &failed).unwrap();
    let mut stdout = Vec::new();
    run_kernel_helper_cli(&args(&["--install-dir", &install_dir]), &mut stdout, &mut Vec::new()).1.unwrap();
    let text = String::from_utf8(stdout).unwrap();
    assert!(text.contains("dkms:             veer_kfuncs/1.3.0-0123abcd\n"), "{text}");
    assert!(text.contains("automatic build:  failed (boot, 2026-12-14T02:00:00Z): no headers\n"), "{text}");
    let mut stdout = Vec::new();
    run_kernel_helper_cli(&args(&["--json", "--install-dir", &install_dir]), &mut stdout, &mut Vec::new()).1.unwrap();
    let mut status = KernelHelperCLIStatus::default();
    veer_gocompat::json::unmarshal(&stdout, &mut status).unwrap();
    assert_eq!((status.dkms_version.as_str(), status.auto_build.as_deref()), ("1.3.0-0123abcd", Some(&failed)));
}

// `--dkms-output`: a kernel whose BTF cannot be found before it boots gets a
// build without BTF that only checks the source compiles; with its BTF the
// module also goes to Veer's directory. Each leaves a record for the daemon
// and the status page; a manual build supersedes it.
#[test]
fn dkms_builds_record_and_hand_over_only_modules_with_btf() {
    let tmp = TempDir::new();
    let install_dir = tmp.join("install");
    let kdir = kernel_helper_test_kdir(&tmp);
    let out = tmp.join("dkms/veer_kfuncs.ko");
    std::fs::create_dir_all(filepath::dir(&out)).unwrap();
    let source = kernel_helper_source_short_digest(FAKE_SOURCE);
    let options = |release: &str| KernelHelperBuildOptions {
        release: release.into(),
        kdir: kdir.clone(),
        install_dir: install_dir.clone(),
        dkms_output: out.clone(),
        ..Default::default()
    };
    let run = |options: &KernelHelperBuildOptions, system: &KernelHelperBuildSystem| -> (Result<()>, String) {
        let mut stdout = Vec::new();
        let result = build_kernel_helper_module(options, system, &mut stdout, &mut Vec::new());
        (result, String::from_utf8(stdout).unwrap())
    };

    // No BTF of 6.12.80 anywhere: checked only, nothing for Veer.
    let plain = fake(kernel_helper_test_module("veer_kfuncs", "6.12.80", false), None);
    let (result, text) = run(&options("6.12.80"), &kernel_helper_fake_system(&plain));
    result.unwrap();
    assert!(plain.borrow().env.contains(&"VEER_KFUNCS_SKIP_BTF=1".to_string()), "{:?}", plain.borrow().env);
    assert!(text.contains("only checks that the module compiles") && text.contains("Veer does not load it"), "{text}");
    assert_eq!(std::fs::read(&out).unwrap(), plain.borrow().module);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o644);
    assert!(!kernel_helper_regular_file(&kernel_helper_module_path(&install_dir, "6.12.80")));
    let record = read_kernel_helper_auto_build(&install_dir, "6.12.80").expect("record");
    assert!(record.origin == "dkms" && record.state == "checked" && record.source == source && !record.finished_at.is_empty(), "{record:?}");

    // A vmlinux found on disk: built with BTF and handed to Veer.
    let vmlinux = tmp.join("debug/vmlinux-6.12.80");
    write(&vmlinux, b"vmlinux");
    let with_btf = fake(kernel_helper_test_module("veer_kfuncs", "6.12.80", true), None);
    let mut system = kernel_helper_fake_system(&with_btf);
    let found = vmlinux.clone();
    system.vmlinux_candidates = Box::new(move |release| {
        assert_eq!(release, "6.12.80");
        vec!["/nonexistent/vmlinux".to_string(), found.clone()]
    });
    let (result, text) = run(&options("6.12.80"), &system);
    result.unwrap();
    let env = with_btf.borrow().env.clone();
    assert!(env.contains(&format!("VMLINUX_BTF={vmlinux}")) && !env.iter().any(|e| e.starts_with("VEER_KFUNCS_SKIP_BTF=")), "{env:?}");
    let dest = kernel_helper_module_path(&install_dir, "6.12.80");
    assert!(text.contains(&format!("installed {dest}")) && text.contains("Veer loads its own copy"), "{text}");
    assert_eq!(std::fs::read(&dest).unwrap(), with_btf.borrow().module);
    assert_eq!(read_kernel_helper_auto_build(&install_dir, "6.12.80").unwrap().state, "built");
    // Again with Veer's copy in place: DKMS still gets a fresh build.
    let (result, text) = run(&options("6.12.80"), &system);
    result.unwrap();
    assert!(with_btf.borrow().calls == 2 && text.contains(&format!("kept {dest}")), "{text}");

    // The running kernel's own BTF: neither skipped nor looked for.
    let running = fake(kernel_helper_test_module("veer_kfuncs", "6.12.74", true), None);
    let mut system = kernel_helper_fake_system(&running);
    system.vmlinux_candidates = Box::new(|_| panic!("the running kernel has its BTF"));
    run(&options(""), &system).0.unwrap();
    assert!(!running.borrow().env.iter().any(|e| e.starts_with("VEER_KFUNCS_SKIP_BTF=") || e.starts_with("VMLINUX_BTF=")));

    // A failed build, missing headers: an error and a failed record.
    let failing = Rc::new(RefCell::new(FakeBuild { err: Some("exit status 2".into()), ..Default::default() }));
    let err = run(&options("6.12.81"), &kernel_helper_fake_system(&failing)).0.unwrap_err();
    assert_eq!(format!("{err:#}"), "build module: exit status 2");
    let record = read_kernel_helper_auto_build(&install_dir, "6.12.81").unwrap();
    assert!(record.state == "failed" && record.reason == "build module: exit status 2" && !record.headers_missing, "{record:?}");
    let mut no_headers = options("6.12.82");
    no_headers.kdir = tmp.join("missing");
    let err = run(&no_headers, &kernel_helper_fake_system(&failing)).0.unwrap_err();
    let record = read_kernel_helper_auto_build(&install_dir, "6.12.82").unwrap();
    assert!(record.headers_missing && record.reason == format!("{err:#}") && record.reason.contains("proxmox-headers-6.12.82"), "{record:?}");

    // A manual build of 6.12.81 supersedes the record.
    let manual = fake(kernel_helper_test_module("veer_kfuncs", "6.12.81", true), None);
    let options = KernelHelperBuildOptions { release: "6.12.81".into(), kdir: kdir.clone(), install_dir: install_dir.clone(), vmlinux_btf: vmlinux.clone(), ..Default::default() };
    run(&options, &kernel_helper_fake_system(&manual)).0.unwrap();
    assert!(read_kernel_helper_auto_build(&install_dir, "6.12.81").is_none());
}

// The records beside the modules: dkms.json and auto-build.json come back
// through the install's inspection; anything else is ignored.
#[test]
fn inspect_reads_the_dkms_registration_and_the_build_record() {
    let tmp = TempDir::new();
    let install_dir = tmp.join("install");
    let empty = inspect_kernel_helper_install(&install_dir, "6.12.74");
    assert!(empty.dkms.is_none() && empty.auto_build.is_none() && !empty.opted_in());
    write(&kernel_helper_dkms_path(&install_dir), br#"{"package":"veer_kfuncs","version":"1.3.0-0123abcd","source_dir":"/usr/src/veer_kfuncs-1.3.0-0123abcd"}"#);
    let status = crate::model::KernelHelperAutoBuildStatus {
        kernel_release: "6.12.74".into(),
        origin: AUTO_BUILD_ORIGIN_BOOT.into(),
        state: AUTO_BUILD_FAILED.into(),
        reason: "no headers".into(),
        ..Default::default()
    };
    write_kernel_helper_auto_build(&install_dir, &status).unwrap();
    let install = inspect_kernel_helper_install(&install_dir, "6.12.74");
    assert_eq!(install.dkms.as_ref().map(|d| d.version.as_str()), Some("1.3.0-0123abcd"));
    assert_eq!(install.auto_build.as_ref(), Some(&status));
    assert!(install.opted_in() && install.other_releases.is_empty() && !install.module_installed, "a record alone is no module: {install:?}");
    let text = std::fs::read_to_string(kernel_helper_auto_build_path(&install_dir, "6.12.74")).unwrap();
    assert!(text.starts_with("{\n  \"kernel_release\": \"6.12.74\",\n") && text.ends_with("}\n"), "{text}");
    // A record for another kernel under this one's name, or a broken file: none.
    write(&kernel_helper_auto_build_path(&install_dir, "6.12.75"), text.as_bytes());
    assert!(inspect_kernel_helper_install(&install_dir, "6.12.75").auto_build.is_none());
    write(&kernel_helper_dkms_path(&install_dir), b"{");
    assert!(inspect_kernel_helper_install(&install_dir, "6.12.74").dkms.is_none());
    assert!(write_kernel_helper_auto_build(&install_dir, &crate::model::KernelHelperAutoBuildStatus { kernel_release: "../x".into(), ..Default::default() }).is_err());
}
