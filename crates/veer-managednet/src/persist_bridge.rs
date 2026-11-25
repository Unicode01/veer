//! Port of internal/managednet/persist_bridge.go (the ifupdown text).
//!
//! The block appended to /etc/network/interfaces and the text kept around it
//! are byte-identical to Go's (see tests/fixtures/persist_bridge.json).

use std::collections::HashSet;

use veer_gocompat::fmt::quote;
use veer_sys::goip::hardware_addr_string;

use crate::gostd::filepath;
use crate::types::{PersistBridgeIssue, PersistedBridgeSpec};

/// Go `BuildPersistedBridgeBlock`.
pub fn build_persisted_bridge_block(spec: &PersistedBridgeSpec) -> Result<String, PersistBridgeIssue> {
    let name = spec.name.trim();
    if name.is_empty() {
        return Err(PersistBridgeIssue { field: "bridge".to_string(), message: "bridge name is required".to_string() });
    }
    if !has_usable_hardware_addr(&spec.hardware_addr) {
        return Err(PersistBridgeIssue {
            field: "bridge".to_string(),
            message: format!("bridge {} has no usable ethernet address", quote(name)),
        });
    }

    let mut lines = vec![
        format!("# BEGIN forward managed bridge {name}"),
        format!("auto {name}"),
        format!("iface {name} inet manual"),
        "\tbridge-ports none".to_string(),
        "\tbridge-stp off".to_string(),
        "\tbridge-fd 0".to_string(),
        format!("\thwaddress ether {}", hardware_addr_string(&spec.hardware_addr)),
    ];
    if spec.bridge_mtu > 0 {
        lines.push(format!("\tmtu {}", spec.bridge_mtu));
    }
    if spec.bridge_vlan_aware {
        lines.push("\tbridge-vlan-aware yes".to_string());
    }
    lines.push(format!("# END forward managed bridge {name}"));
    Ok(lines.join("\n") + "\n")
}

/// Go `hasUsableHardwareAddr`: at least 6 bytes, not all of the first six
/// zero.
pub(crate) fn has_usable_hardware_addr(hw: &[u8]) -> bool {
    hw.len() >= 6 && hw[..6].iter().any(|b| *b != 0)
}

/// Go `interfacesFileDefinesInterface`: a non-comment `iface <name> ...`
/// line with at least three fields.
pub(crate) fn interfaces_file_defines_interface(content: &str, interface_name: &str) -> bool {
    let target = interface_name.trim();
    if target.is_empty() {
        return false;
    }
    for line in content.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() >= 3 && fields[0] == "iface" && fields[1] == target {
            return true;
        }
    }
    false
}

/// Go `InterfacesDirectivePaths`: the files reached by `source <glob>...`
/// (relative to the file's directory, each glob's matches sorted, regular
/// files only) and `source-directory <dir>...` (non-hidden, non-directory
/// entries, sorted), each path once, in directive order. Paths follow Go's
/// Unix `path/filepath` rules.
pub fn interfaces_directive_paths(base_path: &str, content: &str) -> Vec<String> {
    let base_dir = filepath::dir(base_path);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for line in content.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        match fields[0] {
            "source" => {
                for pattern in &fields[1..] {
                    let mut path = pattern.to_string();
                    if !filepath::is_abs(&path) {
                        path = filepath::join(&[&base_dir, &path]);
                    }
                    let Ok(mut matches) = filepath::glob(&path) else {
                        continue;
                    };
                    matches.sort();
                    for m in matches {
                        let Ok(meta) = std::fs::metadata(&m) else {
                            continue;
                        };
                        if meta.is_dir() || seen.contains(&m) {
                            continue;
                        }
                        seen.insert(m.clone());
                        out.push(m);
                    }
                }
            }
            "source-directory" => {
                for dir_text in &fields[1..] {
                    let mut dir = dir_text.to_string();
                    if !filepath::is_abs(&dir) {
                        dir = filepath::join(&[&base_dir, &dir]);
                    }
                    let Ok(entries) = std::fs::read_dir(&dir) else {
                        continue;
                    };
                    // Go os.ReadDir: entries whose type is not a directory
                    // (symlinks are not followed).
                    let mut names: Vec<String> = Vec::new();
                    let mut failed = false;
                    for entry in entries {
                        let Ok(entry) = entry else {
                            failed = true;
                            break;
                        };
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                        if is_dir || name.starts_with('.') {
                            continue;
                        }
                        names.push(name);
                    }
                    if failed {
                        continue;
                    }
                    names.sort();
                    for name in names {
                        let path = filepath::join(&[&dir, &name]);
                        if seen.contains(&path) {
                            continue;
                        }
                        seen.insert(path.clone());
                        out.push(path);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Go `AppendBridgeBlock`: (new content, already defined). Trailing
/// newlines are trimmed and one blank line separates the block.
pub fn append_bridge_block(content: &str, spec: &PersistedBridgeSpec) -> Result<(String, bool), PersistBridgeIssue> {
    let block = build_persisted_bridge_block(spec)?;
    if interfaces_file_defines_interface(content, &spec.name) {
        return Ok((content.to_string(), true));
    }
    let trimmed = content.trim_end_matches('\n');
    if trimmed.is_empty() {
        return Ok((block, false));
    }
    Ok((format!("{trimmed}\n\n{block}"), false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_managed_network_persisted_bridge_block() {
        let block = build_persisted_bridge_block(&PersistedBridgeSpec {
            name: "vmbr9".to_string(),
            bridge_mtu: 9000,
            bridge_vlan_aware: true,
            hardware_addr: vec![0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
        })
        .expect("build_persisted_bridge_block");
        let want_lines = [
            "# BEGIN forward managed bridge vmbr9",
            "auto vmbr9",
            "iface vmbr9 inet manual",
            "\tbridge-ports none",
            "\tbridge-stp off",
            "\tbridge-fd 0",
            "\thwaddress ether 02:aa:bb:cc:dd:ee",
            "\tmtu 9000",
            "\tbridge-vlan-aware yes",
            "# END forward managed bridge vmbr9",
        ];
        for line in want_lines {
            assert!(block.contains(&format!("{line}\n")), "block missing {line:?}:\n{block}");
        }
    }

    #[test]
    fn append_managed_network_bridge_block_skips_existing_interface_definition() {
        let content = "auto vmbr9\niface vmbr9 inet manual\n\tbridge-ports none\n";
        let (updated, existed) = append_bridge_block(
            content,
            &PersistedBridgeSpec { name: "vmbr9".to_string(), hardware_addr: vec![0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee], ..Default::default() },
        )
        .expect("append_bridge_block");
        assert!(existed, "existed = false, want true");
        assert_eq!(updated, content, "updated content changed unexpectedly");
    }

    // Go TestManagedNetworkInterfacesDirectivePathsIncludesSourceAndSourceDirectory
    // (Unix paths; the function only runs on Linux hosts).
    #[cfg(unix)]
    #[test]
    fn interfaces_directive_paths_includes_source_and_source_directory() {
        let base = std::env::temp_dir().join(format!("veer-managednet-directive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("interfaces.d")).unwrap();
        let base_dir = base.to_string_lossy().into_owned();
        let main_path = format!("{base_dir}/interfaces");
        let extra_a = format!("{base_dir}/extra-a.cfg");
        let extra_b = format!("{base_dir}/extra-b.cfg");
        let dir_a = format!("{base_dir}/interfaces.d/10-vmbr0.cfg");
        let dir_b = format!("{base_dir}/interfaces.d/20-vmbr1.cfg");
        for path in [&extra_a, &extra_b, &dir_a, &dir_b] {
            std::fs::write(path, "# test\n").unwrap();
        }
        let content = ["source extra-*.cfg", "source-directory interfaces.d"].join("\n");
        let got = interfaces_directive_paths(&main_path, &content);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(got, vec![extra_a, extra_b, dir_a, dir_b]);
    }
}
