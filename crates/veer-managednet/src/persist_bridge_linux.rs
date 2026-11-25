//! Port of internal/managednet/persist_bridge_linux.go: writing a created
//! bridge into /etc/network/interfaces.

use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use anyhow::{anyhow, Context, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::strings::equal_fold;
use veer_sys::netlink::{self, Link};
use veer_sys::nlretry;

use crate::gostd::{filepath, io_error_text, path_error};
use crate::persist_bridge::{append_bridge_block, has_usable_hardware_addr, interfaces_directive_paths, interfaces_file_defines_interface};
use crate::types::{normalize_managed_network, ManagedNetwork, PersistBridgeIssue, PersistBridgeResult, PersistedBridgeSpec, BRIDGE_MODE_CREATE, MANAGED_NETWORK_HOST_INTERFACES_CONFIG_PATH};

fn issue(field: &str, message: String) -> anyhow::Error {
    anyhow::Error::new(PersistBridgeIssue { field: field.to_string(), message })
}

/// Go `PersistBridge`. A `PersistBridgeIssue` in the error chain is a
/// request problem (HTTP 400).
pub fn persist_bridge(item: &ManagedNetwork) -> Result<PersistBridgeResult> {
    persist_bridge_at(item, MANAGED_NETWORK_HOST_INTERFACES_CONFIG_PATH)
}

/// `persist_bridge` against another interfaces file (tests only use this;
/// Go has the path fixed).
pub fn persist_bridge_at(item: &ManagedNetwork, interfaces_path: &str) -> Result<PersistBridgeResult> {
    let item = normalize_managed_network(item);
    let bridge_name = item.bridge.clone();
    if bridge_name.is_empty() {
        return Err(issue("bridge", "bridge name is required".to_string()));
    }
    if item.bridge_mode != BRIDGE_MODE_CREATE {
        return Err(issue("bridge_mode", "managed network bridge persistence requires create mode".to_string()));
    }

    let link = match nlretry::link_by_name(&bridge_name) {
        Ok(link) => link,
        Err(err) if netlink::is_link_not_found(&err) => {
            return Err(issue("bridge", format!("bridge {} is unavailable on this host", quote(&bridge_name))));
        }
        Err(err) => return Err(anyhow!("load bridge {}: {err:#}", quote(&bridge_name))),
    };
    if link.attrs.index <= 0 {
        return Err(issue("bridge", format!("bridge {} is unavailable on this host", quote(&bridge_name))));
    }
    if !equal_fold(&link.link_type(), "bridge") {
        return Err(issue("bridge", format!("bridge {} is not a linux bridge", quote(&bridge_name))));
    }

    let hw = ensure_bridge_hardware_addr(&link)?;

    let (content, mode, existed) = read_interfaces_file(interfaces_path)?;
    if interfaces_file_defines_interface(&content, &bridge_name) {
        return Ok(PersistBridgeResult {
            status: "already_present".to_string(),
            bridge: bridge_name.clone(),
            interfaces_path: interfaces_path.to_string(),
            backup_path: String::new(),
            message: format!("bridge {} is already defined in host network config", quote(&bridge_name)),
        });
    }

    for sourced_path in interfaces_directive_paths(interfaces_path, &content) {
        let sourced_content = go_read_file(&sourced_path).map_err(|err| anyhow!("read sourced host network config {}: {err:#}", quote(&sourced_path)))?;
        if interfaces_file_defines_interface(&String::from_utf8_lossy(&sourced_content), &bridge_name) {
            return Err(issue(
                "bridge",
                format!("host network sourced config {} already defines interface {}", quote(&sourced_path), quote(&bridge_name)),
            ));
        }
    }

    let (updated_content, _) = append_bridge_block(
        &content,
        &PersistedBridgeSpec { name: bridge_name.clone(), bridge_mtu: item.bridge_mtu, bridge_vlan_aware: item.bridge_vlan_aware, hardware_addr: hw },
    )?;

    let backup_path = write_interfaces_file(interfaces_path, updated_content.as_bytes(), mode, existed)?;
    Ok(PersistBridgeResult {
        status: "persisted".to_string(),
        bridge: bridge_name.clone(),
        interfaces_path: interfaces_path.to_string(),
        backup_path,
        message: format!("bridge {} was written to host network config", quote(&bridge_name)),
    })
}

/// Go `ensureBridgeHardwareAddr`: a bridge without a MAC gets a random
/// locally administered unicast one first.
fn ensure_bridge_hardware_addr(link: &Link) -> Result<Vec<u8>> {
    let current = link.attrs.hardware_addr.clone().unwrap_or_default();
    if has_usable_hardware_addr(&current) {
        return Ok(current);
    }
    let name = &link.attrs.name;
    let hw = generate_bridge_hardware_addr().with_context(|| format!("generate hardware address for bridge {}", quote(name)))?;
    netlink::link_set_hardware_addr(link, &hw).with_context(|| format!("set hardware address for bridge {}", quote(name)))?;
    match nlretry::link_by_name(name).ok().and_then(|refreshed| refreshed.attrs.hardware_addr) {
        Some(refreshed) if has_usable_hardware_addr(&refreshed) => Ok(refreshed),
        _ => Ok(hw),
    }
}

/// Go `generateBridgeHardwareAddr`.
pub(crate) fn generate_bridge_hardware_addr() -> Result<Vec<u8>> {
    for _ in 0..4 {
        let mut hw = vec![0u8; 6];
        random_bytes(&mut hw)?;
        hw[0] &= !0x01;
        hw[0] |= 0x02;
        if has_usable_hardware_addr(&hw) {
            return Ok(hw);
        }
    }
    Err(anyhow!("could not generate a usable ethernet address"))
}

/// Go `crypto/rand.Read` (the kernel's random source).
fn random_bytes(out: &mut [u8]) -> Result<()> {
    let mut file = std::fs::File::open("/dev/urandom").map_err(|err| anyhow!("{}", path_error("open", "/dev/urandom", &err)))?;
    file.read_exact(out).map_err(|err| anyhow!("{}", path_error("read", "/dev/urandom", &err)))?;
    Ok(())
}

/// Go `readInterfacesFile`: (content, permission bits, existed).
fn read_interfaces_file(path: &str) -> Result<(String, u32, bool)> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((String::new(), 0o644, false)),
        Err(err) => return Err(anyhow!("stat host network config {}: {}", quote(path), path_error("stat", path, &err))),
    };
    let data = go_read_file(path).map_err(|err| anyhow!("read host network config {}: {err:#}", quote(path)))?;
    Ok((String::from_utf8_lossy(&data).into_owned(), meta.permissions().mode() & 0o777, true))
}

/// Go `writeInterfacesFile`: backs the old file up to
/// `<path>.forward.bak.<unix nanos>` (old mode), then replaces it
/// atomically. Returns the backup path ("" when there was no file).
fn write_interfaces_file(path: &str, content: &[u8], mode: u32, existed: bool) -> Result<String> {
    let mode = if mode == 0 { 0o644 } else { mode };
    let mut backup_path = String::new();
    if existed {
        let current = go_read_file(path).map_err(|err| anyhow!("read host network config {}: {err:#}", quote(path)))?;
        backup_path = interfaces_backup_path(path);
        crate::runtime_linux::go_write_file(&backup_path, &current, mode).map_err(|err| anyhow!("write host network backup {}: {err:#}", quote(&backup_path)))?;
    }
    write_interfaces_file_atomic(path, content, mode)?;
    Ok(backup_path)
}

fn interfaces_backup_path(path: &str) -> String {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0);
    format!("{path}.forward.bak.{nanos}")
}

/// Go `os.ReadFile` with Go's error text.
fn go_read_file(path: &str) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path).map_err(|err| anyhow!("{}", path_error("open", path, &err)))?;
    let mut body = Vec::new();
    file.read_to_end(&mut body).map_err(|err| anyhow!("{}", path_error("read", path, &err)))?;
    Ok(body)
}

/// Go `os.CreateTemp(dir, pattern)` for a pattern ending in `*`.
fn create_temp(dir: &str, prefix: &str) -> Result<(std::fs::File, String)> {
    let joined_prefix = if dir.ends_with('/') { format!("{dir}{prefix}") } else { format!("{dir}/{prefix}") };
    let mut tries = 0;
    loop {
        let mut raw = [0u8; 4];
        random_bytes(&mut raw)?;
        let name = format!("{joined_prefix}{}", u32::from_ne_bytes(raw));
        match std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&name) {
            Ok(file) => return Ok((file, name)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                tries += 1;
                if tries < 10000 {
                    continue;
                }
                return Err(anyhow!("createtemp {joined_prefix}*: file already exists"));
            }
            Err(err) => return Err(anyhow!("{}", path_error("open", &name, &err))),
        }
    }
}

/// Go `writeInterfacesFileAtomic`: temp file `<base>.forward-*` in the same
/// directory, chmod to `mode`, write, fsync, rename over `path`.
fn write_interfaces_file_atomic(path: &str, content: &[u8], mode: u32) -> Result<()> {
    let dir = filepath::dir(path);
    let (mut tmp, tmp_path) = create_temp(&dir, &format!("{}.forward-", filepath::base(path)))
        .map_err(|err| anyhow!("create temp host network config in {}: {err:#}", quote(&dir)))?;
    let result = (|| -> Result<()> {
        tmp.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|err| anyhow!("set temp host network config mode: {}", path_error("chmod", &tmp_path, &err)))?;
        tmp.write_all(content).map_err(|err| anyhow!("write temp host network config: {}", path_error("write", &tmp_path, &err)))?;
        tmp.sync_all().map_err(|err| anyhow!("sync temp host network config: {}", path_error("sync", &tmp_path, &err)))?;
        Ok(())
    })();
    drop(tmp);
    if let Err(err) = result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(anyhow!("replace host network config {}: rename {tmp_path} {path}: {}", quote(path), io_error_text(&err)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_bridge_mac_is_local_unicast() {
        let hw = generate_bridge_hardware_addr().unwrap();
        assert_eq!(hw.len(), 6);
        assert_eq!(hw[0] & 0x01, 0);
        assert_eq!(hw[0] & 0x02, 0x02);
    }

    #[test]
    fn write_interfaces_file_backs_up_and_keeps_mode() {
        let dir = std::env::temp_dir().join(format!("veer-managednet-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = format!("{}/interfaces", dir.display());
        std::fs::write(&path, "auto lo\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let (content, mode, existed) = read_interfaces_file(&path).unwrap();
        assert!(existed);
        assert_eq!(mode, 0o640);
        let backup = write_interfaces_file(&path, b"auto lo\n\nnew\n", mode, existed).unwrap();
        assert!(backup.starts_with(&format!("{path}.forward.bak.")));
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), content);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "auto lo\n\nnew\n");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().contains(".forward-")).collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
