//! Every part of the tree says which license it is under; docs/README.md,
//! "License", lists the parts. The kernel lets only programs and modules with
//! a GPL-compatible license use its GPL-only helpers and functions, so the
//! kernel side stays GPL-2.0-only while the rest is AGPL-3.0-only or
//! commercial, and the plugin SDK stays MIT for plugins under any license.

use std::fs;
use std::path::{Path, PathBuf};

const VEER: &str = "license = \"AGPL-3.0-only OR LicenseRef-Veer-Commercial\"";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The entries of a directory of the tree, sorted.
fn entries(dir: &str) -> Vec<PathBuf> {
    let dir = root().join(dir);
    let mut found: Vec<PathBuf> = fs::read_dir(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display())).map(|entry| entry.unwrap().path()).collect();
    found.sort();
    found
}

fn named(files: Vec<PathBuf>, endings: &[&str]) -> Vec<PathBuf> {
    files.into_iter().filter(|path| endings.iter().any(|ending| path.to_string_lossy().ends_with(ending))).collect()
}

fn assert_first_line(path: &Path, license: &str) {
    let text = read(path);
    let first = text.lines().next().unwrap_or_default();
    assert!(first.contains(&format!("SPDX-License-Identifier: {license}")), "{} does not start with its license, {license}: {first:?}", path.display());
}

#[test]
fn kernel_side_is_gpl() {
    let mut programs = named(entries("internal/app/ebpf"), &[".c"]);
    for plugin in entries("plugins").into_iter().filter(|path| path.join("plugin.json").is_file()) {
        let files = fs::read_dir(&plugin).unwrap().map(|entry| entry.unwrap().path()).collect();
        programs.extend(named(files, &[".bpf.c"]));
    }
    assert!(programs.len() > 10, "found only {programs:?}");
    for program in &programs {
        assert_first_line(program, "GPL-2.0-only");
        let text = read(program);
        let section = text.lines().find(|line| line.contains("SEC(\"license\")")).unwrap_or_else(|| panic!("{} has no license section", program.display()));
        assert!(section.ends_with("= \"GPL\";"), "{}: {section}", program.display());
    }
    let mut others = named(entries("internal/app/ebpf/include"), &[".h"]);
    // A module built in place leaves the generated veer_kfuncs.mod.c next to its source.
    others.extend(named(entries("kernel/veer_kfuncs"), &[".c", ".h"]).into_iter().filter(|path| !path.to_string_lossy().ends_with(".mod.c")));
    others.extend(["plugins/include/veer_kfuncs.h", "scripts/verify-flow-time.c", "scripts/verify-nat-probe.c"].map(|path| root().join(path)));
    for file in &others {
        assert_first_line(file, "GPL-2.0-only");
    }
}

#[test]
fn plugin_sdk_is_mit() {
    for header in ["plugins/include/veer_plugin_helpers.h", "sdk/native/include/veer_plugin.h"] {
        assert_first_line(&root().join(header), "MIT");
    }
    for krate in ["sdk/native/rust/veer-plugin", "sdk/native/examples/echo"] {
        let manifest = read(&root().join(krate).join("Cargo.toml"));
        assert!(manifest.lines().any(|line| line == "license = \"MIT\""), "{krate} is not MIT");
    }
    assert!(read(&root().join("LICENSES/MIT.txt")).starts_with("MIT License"));
}

#[test]
fn everything_else_is_agpl_or_commercial() {
    assert!(read(&root().join("Cargo.toml")).lines().any(|line| line == VEER), "the workspace does not say {VEER}");
    let mut crates: Vec<PathBuf> = entries("crates").into_iter().chain(entries("plugins")).filter(|path| path.join("Cargo.toml").is_file()).collect();
    crates.push(root().join("sdk/native/worker"));
    assert!(crates.len() > 20, "found only {crates:?}");
    for krate in &crates {
        let manifest = read(&krate.join("Cargo.toml"));
        assert!(manifest.lines().any(|line| line == "license.workspace = true"), "{} does not take the license of the workspace", krate.display());
    }
    assert!(read(&root().join("LICENSE")).trim_start().starts_with("GNU AFFERO GENERAL PUBLIC LICENSE"));
    assert!(read(&root().join("LICENSE-COMMERCIAL.md")).contains("commercial license"));
}

/// The release archive takes the license files of the root and LICENSES/, and
/// no other part of the tree: what they link to must be among them.
#[test]
fn license_files_link_only_to_each_other() {
    for name in ["LICENSE-COMMERCIAL.md", "THIRD-PARTY-NOTICES.md"] {
        let text = read(&root().join(name));
        for target in text.split("](").skip(1).filter_map(|rest| rest.split(')').next()) {
            let shipped = target.starts_with("https://") || target.starts_with('#') || target == "LICENSE" || target == "THIRD-PARTY-NOTICES.md" || target.starts_with("LICENSES/");
            assert!(shipped, "{name} links to {target}, which is not in the release archive");
            if !target.starts_with("https://") && !target.starts_with('#') {
                assert!(root().join(target).is_file(), "{name} links to {target}, which does not exist");
            }
        }
    }
    assert_eq!(read(&root().join("LICENSES/OFL-1.1.txt")), read(&root().join("internal/app/web/fonts/LICENSE.txt")));
}
