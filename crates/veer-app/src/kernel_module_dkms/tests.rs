//! `veer kfuncs dkms install|remove` against a fake dkms, /usr/src and DKMS
//! tree in a temporary directory.

use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

use super::*;
use crate::db::test_support::TempDir;
use crate::kernel_module_install::{kernel_helper_module_path, KernelHelperBuildSystem};

static SOURCE: KernelHelperSource = &[
    ("build.sh", b"#!/bin/sh\n"),
    ("Kbuild", b"obj-m += veer_kfuncs.o\n"),
    ("Makefile", b"all:\n"),
    ("veer_kfuncs.c", b"/* fixture */\nMODULE_VERSION(\"1.3.0\");\n"),
];

#[derive(Default)]
struct Fake {
    calls: Vec<Vec<String>>,
    /// `dkms install` leaves Veer's copy, as dkms-build.sh does.
    install_leaves_module: bool,
    fail: Option<&'static str>,
}

struct Rig {
    tmp: TempDir,
    fake: Rc<RefCell<Fake>>,
    install_dir: String,
}

impl Rig {
    fn new() -> Rig {
        let tmp = TempDir::new();
        let install_dir = tmp.join("opt/veer");
        std::fs::create_dir_all(&install_dir).unwrap();
        std::fs::create_dir_all(tmp.join("usr/src")).unwrap();
        std::fs::create_dir_all(tmp.join("var/lib/dkms")).unwrap();
        Rig { tmp, fake: Rc::new(RefCell::new(Fake { install_leaves_module: true, ..Default::default() })), install_dir }
    }

    fn src_root(&self) -> String {
        self.tmp.join("usr/src")
    }

    fn system(&self) -> KernelHelperDkmsSystem {
        let fake = self.fake.clone();
        let tree = self.tmp.join("var/lib/dkms");
        let dkms_tree = tree.clone();
        let install_dir = self.install_dir.clone();
        KernelHelperDkmsSystem {
            source: Box::new(|| Some(SOURCE)),
            euid: Box::new(|| 0),
            running: Box::new(|| Ok("6.12.74".to_string())),
            look_path: Box::new(|name| Ok(format!("/usr/sbin/{name}"))),
            dkms: Box::new(move |args, stdout, _stderr| {
                let mut fake = fake.borrow_mut();
                fake.calls.push(args.to_vec());
                if let Some(fail) = fake.fail.filter(|verb| *verb == args[0]) {
                    return Err(anyhow!("exit status 1 ({fail})"));
                }
                let version = &args[4];
                let entry = format!("{tree}/veer_kfuncs/{version}");
                match args[0].as_str() {
                    "add" => std::fs::create_dir_all(&entry).unwrap(),
                    "remove" => std::fs::remove_dir_all(&entry).unwrap(),
                    "install" if fake.install_leaves_module => {
                        let dest = kernel_helper_module_path(&install_dir, &args[6]);
                        std::fs::create_dir_all(filepath::dir(&dest)).unwrap();
                        std::fs::write(&dest, b"module").unwrap();
                    }
                    _ => {}
                }
                let _ = writeln!(stdout, "dkms {}", args.join(" "));
                Ok(())
            }),
            src_root: self.src_root(),
            dkms_tree,
        }
    }

    fn options(&self, refresh: bool) -> KernelHelperDkmsOptions {
        KernelHelperDkmsOptions { executable: "/opt/ve'er/veer".into(), install_dir: self.install_dir.clone(), refresh }
    }

    fn install(&self, refresh: bool) -> (Result<()>, String) {
        let mut out = Vec::new();
        let result = install_kernel_helper_dkms(&self.options(refresh), &self.system(), &failing_build_system(), &mut out, &mut Vec::new());
        (result, String::from_utf8(out).unwrap())
    }

    fn calls(&self) -> Vec<String> {
        self.fake.borrow().calls.iter().map(|call| call.join(" ")).collect()
    }
}

/// A build system whose build fails at once with its own error, before it
/// looks for headers: what runs it shows in the error.
fn failing_build_system() -> KernelHelperBuildSystem {
    let mut system = crate::kernel_module_install::default_kernel_helper_build_system();
    system.source = Box::new(|| Some(SOURCE));
    system.euid = Box::new(|| 1000);
    system.running = Box::new(|| Ok("6.12.74".to_string()));
    system.look_path = Box::new(|name| Ok(format!("/usr/bin/{name}")));
    system.run = Box::new(|_, _, _, _| Err(anyhow!("fallback build ran")));
    system
}

#[test]
fn the_package_version_names_the_source() {
    let version = kernel_helper_dkms_version(SOURCE);
    let (module, digest) = version.split_once('-').unwrap();
    assert_eq!(module, "1.3.0");
    assert!(digest.len() == 8 && digest.chars().all(|c| c.is_ascii_hexdigit()), "{version}");
    static OTHER: KernelHelperSource = &[("veer_kfuncs.c", b"no version here\n")];
    assert!(kernel_helper_dkms_version(OTHER).starts_with("0-"));
}

#[test]
fn install_registers_the_source_and_builds_for_the_running_kernel() {
    let rig = Rig::new();
    let (result, out) = rig.install(false);
    result.unwrap();
    let version = kernel_helper_dkms_version(SOURCE);
    let dir = format!("{}/veer_kfuncs-{version}", rig.src_root());
    assert_eq!(rig.calls(), vec![format!("add -m veer_kfuncs -v {version}"), format!("install -m veer_kfuncs -v {version} -k 6.12.74")]);
    assert!(out.contains(&format!("registered veer_kfuncs/{version} ({dir})")) && out.contains("hot-restarts"), "{out}");
    for (name, data) in SOURCE.iter() {
        assert_eq!(std::fs::read(format!("{dir}/{name}")).unwrap(), *data, "{name}");
    }
    let conf = std::fs::read_to_string(format!("{dir}/dkms.conf")).unwrap();
    for want in [
        "PACKAGE_NAME=\"veer_kfuncs\"\n",
        &format!("PACKAGE_VERSION=\"{version}\"\n"),
        "BUILT_MODULE_NAME[0]=\"veer_kfuncs\"\n",
        "MAKE[0]=\"sh ./dkms-build.sh '${kernelver}' '${kernel_source_dir}'\"\n",
        "AUTOINSTALL=\"yes\"\n",
    ] {
        assert!(conf.contains(want), "dkms.conf lacks {want:?}:\n{conf}");
    }
    let script = std::fs::read_to_string(format!("{dir}/dkms-build.sh")).unwrap();
    assert!(script.contains("veer='/opt/ve'\\''er/veer'\n") && script.contains(&format!("install_dir='{}'\n", rig.install_dir)), "{script}");
    assert!(script.contains("--dkms-output \"$out\"") && script.contains("VEER_KFUNCS_SKIP_BTF=1") && script.contains("placeholder"), "{script}");
    assert_eq!(std::fs::metadata(format!("{dir}/dkms-build.sh")).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o755);
    assert!(std::fs::read_to_string(format!("{dir}/placeholder/veer_kfuncs.c")).unwrap().contains("return -EOPNOTSUPP;"));
    assert_eq!(std::fs::read_to_string(format!("{dir}/placeholder/Kbuild")).unwrap(), "obj-m := veer_kfuncs.o\n");
    let registration = read_kernel_helper_dkms(&rig.install_dir).expect("dkms.json");
    assert_eq!((registration.package.as_str(), registration.version.as_str(), registration.source_dir.as_str()), ("veer_kfuncs", version.as_str(), dir.as_str()));
    // No stage directories left behind.
    let names: Vec<String> = std::fs::read_dir(rig.src_root()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names, vec![format!("veer_kfuncs-{version}")]);
}

#[test]
fn install_builds_veers_copy_when_dkms_left_none() {
    let rig = Rig::new();
    rig.fake.borrow_mut().install_leaves_module = false;
    let (result, _) = rig.install(false);
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains("the module is installed root-owned for the daemon to load"), "{err}");
}

#[test]
fn install_again_replaces_veers_registration_only() {
    let rig = Rig::new();
    // An older Veer registration, added; a half-done one; a foreign package.
    let old = format!("{}/veer_kfuncs-1.2.0-00000000", rig.src_root());
    let half = format!("{}/veer_kfuncs-1.2.1-11111111", rig.src_root());
    let foreign = format!("{}/veer_kfuncs-9.9", rig.src_root());
    for dir in [&old, &half] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(format!("{dir}/.veer"), b"x").unwrap();
    }
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::create_dir_all(rig.tmp.join("var/lib/dkms/veer_kfuncs/1.2.0-00000000")).unwrap();
    let (result, out) = rig.install(false);
    result.unwrap();
    let version = kernel_helper_dkms_version(SOURCE);
    assert_eq!(rig.calls()[0], "remove -m veer_kfuncs -v 1.2.0-00000000 --all", "only an added version goes through dkms: {:?}", rig.calls());
    assert_eq!(rig.calls()[1], format!("add -m veer_kfuncs -v {version}"));
    assert!(std::fs::metadata(&old).is_err() && std::fs::metadata(&half).is_err() && std::fs::metadata(&foreign).is_ok());
    assert!(out.contains("removed veer_kfuncs/1.2.0-00000000") && out.contains("removed veer_kfuncs/1.2.1-11111111"), "{out}");
    // The same version again: removed and written afresh.
    let (result, _) = rig.install(false);
    result.unwrap();
    assert_eq!(rig.calls()[3], format!("remove -m veer_kfuncs -v {version} --all"));
}

#[test]
fn install_refuses_a_foreign_directory_of_its_version() {
    let rig = Rig::new();
    let dir = format!("{}/veer_kfuncs-{}", rig.src_root(), kernel_helper_dkms_version(SOURCE));
    std::fs::create_dir_all(&dir).unwrap();
    let err = rig.install(false).0.unwrap_err();
    assert!(format!("{err:#}").contains("was not written by Veer"), "{err:#}");
    assert!(rig.calls().is_empty());
}

#[test]
fn install_failures_say_what_happened() {
    let rig = Rig::new();
    rig.fake.borrow_mut().fail = Some("add");
    let err = rig.install(false).0.unwrap_err();
    assert!(format!("{err:#}").starts_with("dkms add veer_kfuncs/"), "{err:#}");
    assert!(std::fs::read_dir(rig.src_root()).unwrap().next().is_none(), "the source directory stays after a failed add");
    assert!(read_kernel_helper_dkms(&rig.install_dir).is_none());

    let rig = Rig::new();
    rig.fake.borrow_mut().fail = Some("install");
    let err = rig.install(false).0.unwrap_err();
    assert!(format!("{err:#}").contains("building it for the running kernel 6.12.74 failed") && format!("{err:#}").contains("kernels installed from now on"), "{err:#}");
    assert!(read_kernel_helper_dkms(&rig.install_dir).is_some(), "the registration stays");

    let rig = Rig::new();
    let mut system = rig.system();
    system.look_path = Box::new(|_| Err(anyhow!("not found")));
    let err = install_kernel_helper_dkms(&rig.options(false), &system, &failing_build_system(), &mut Vec::new(), &mut Vec::new()).unwrap_err();
    assert!(format!("{err:#}").contains("apt install dkms"), "{err:#}");
    let mut system = rig.system();
    system.euid = Box::new(|| 1000);
    let err = install_kernel_helper_dkms(&rig.options(false), &system, &failing_build_system(), &mut Vec::new(), &mut Vec::new()).unwrap_err();
    assert!(format!("{err:#}").contains("must run as root"));
    let mut system = rig.system();
    system.source = Box::new(|| None);
    let err = install_kernel_helper_dkms(&rig.options(false), &system, &failing_build_system(), &mut Vec::new(), &mut Vec::new()).unwrap_err();
    assert!(format!("{err:#}").contains("without veer_kfuncs support"));
}

#[test]
fn refresh_registers_a_changed_source_without_building() {
    let rig = Rig::new();
    let (result, out) = rig.install(true);
    result.unwrap();
    assert!(out.contains("DKMS is not set up") && rig.calls().is_empty(), "{out}");
    rig.install(false).0.unwrap();
    let before = rig.calls().len();
    let (result, out) = rig.install(true);
    result.unwrap();
    assert!(out.contains("is registered already") && rig.calls().len() == before, "{out}");
    // An older registration (Veer was updated): registered again, no build.
    let marker = kernel_helper_dkms_path(&rig.install_dir);
    let stale = std::fs::read_to_string(&marker).unwrap().replace(&kernel_helper_dkms_version(SOURCE), "1.2.0-00000000");
    std::fs::write(&marker, stale).unwrap();
    rig.install(true).0.unwrap();
    let calls = rig.calls();
    assert!(calls[before].starts_with("remove ") && calls[before + 1].starts_with("add ") && calls.len() == before + 2, "{calls:?}");
    assert_eq!(read_kernel_helper_dkms(&rig.install_dir).unwrap().version, kernel_helper_dkms_version(SOURCE));
}

#[test]
fn remove_undoes_the_registration_and_keeps_modules() {
    let rig = Rig::new();
    rig.install(false).0.unwrap();
    let module = kernel_helper_module_path(&rig.install_dir, "6.12.74");
    let foreign = format!("{}/veer_kfuncs-9.9", rig.src_root());
    std::fs::create_dir_all(&foreign).unwrap();
    let mut out = Vec::new();
    remove_kernel_helper_dkms(&rig.options(false), &rig.system(), &mut out, &mut Vec::new()).unwrap();
    let out = String::from_utf8(out).unwrap();
    let version = kernel_helper_dkms_version(SOURCE);
    assert_eq!(rig.calls().last().unwrap(), &format!("remove -m veer_kfuncs -v {version} --all"));
    assert!(read_kernel_helper_dkms(&rig.install_dir).is_none() && std::fs::metadata(&module).is_ok() && std::fs::metadata(&foreign).is_ok());
    assert!(out.contains("no longer builds") && out.contains("stay"), "{out}");
    let mut out = Vec::new();
    remove_kernel_helper_dkms(&rig.options(false), &rig.system(), &mut out, &mut Vec::new()).unwrap();
    assert!(String::from_utf8(out).unwrap().contains("DKMS is not set up"));
}
