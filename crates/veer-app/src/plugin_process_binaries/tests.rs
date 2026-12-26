//! Ports of plugin_process_binaries_test.go. Go served the sources from an
//! httptest TLS server and swapped the store's client; here a fetcher
//! serves them by URL path (the HTTPS fetcher itself has its own test).

use std::io::Cursor;
use std::sync::atomic::AtomicUsize;

use super::*;
use crate::db::test_support::TempDir;
use crate::model::Config;
use crate::plugin_control_process::{ManagedProcessSpec, ManagedProcessState, PluginManagedProcess};

/// Go `pluginBinaryTestELF`: an ELF header of this host's machine.
fn test_elf() -> Vec<u8> {
    let mut data = vec![0u8; 64];
    data[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    let machine: u16 = if crate::host_summary::GOARCH == "arm64" { 183 } else { 62 };
    data[16..18].copy_from_slice(&2u16.to_le_bytes());
    data[18..20].copy_from_slice(&machine.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data
}

/// Go `pluginBinaryTestArchive`.
/// A zip with one member, deflated (or stored), with Unix file type bits.
fn test_zip(name: &str, data: &[u8], unix_mode: u32, deflate: bool) -> Vec<u8> {
    let body = if deflate {
        let mut d = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        d.write_all(data).unwrap();
        d.finish().unwrap()
    } else {
        data.to_vec()
    };
    let mut crc = flate2::Crc::new();
    crc.update(data);
    let method: u16 = if deflate { 8 } else { 0 };
    let mut out = Vec::new();
    let common = |out: &mut Vec<u8>| {
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0x21, 0]); // time, date
        out.extend_from_slice(&crc.sum().to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
    };
    out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
    common(&mut out);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&body);
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
    out.extend_from_slice(&(0x0300u16 | 20).to_le_bytes()); // made by Unix
    common(&mut out);
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // comment, disk, internal attributes
    out.extend_from_slice(&(unix_mode << 16).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name.as_bytes());
    let cd_size = out.len() as u32 - cd_offset;
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 1, 0, 1, 0]);
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn test_archive(format: &str, name: &str, data: &[u8], regular: bool) -> Vec<u8> {
    if format == "raw" {
        return data.to_vec();
    }
    if format == "zip" {
        return test_zip(name, data, if regular { 0o100755 } else { 0o120777 }, true);
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    if format == "tar.gz" {
        let mut builder = tar::Builder::new(&mut gz);
        let mut header = tar::Header::new_ustar();
        header.set_path(name).unwrap();
        header.set_mode(0o700);
        if regular {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder.append(&header, data).unwrap();
        } else {
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_link_name("target").unwrap();
            header.set_cksum();
            builder.append(&header, &[][..]).unwrap();
        }
        builder.finish().unwrap();
        drop(builder);
    } else {
        gz.write_all(data).unwrap();
    }
    gz.finish().unwrap()
}

type Handler = Box<dyn Fn(&str, &Arc<AtomicBool>) -> Result<Vec<u8>> + Send + Sync>;

/// The test sources: a handler by URL path.
struct TestFetcher {
    handler: Handler,
    requests: AtomicUsize,
}

impl PluginBinaryFetcher for TestFetcher {
    fn get(&self, url: &str, cancel: Arc<AtomicBool>, _deadline: Instant) -> Result<PluginBinaryDownload> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let path = crate::plugin_control_client::url::parse_go_url(url).map(|url| url.path).unwrap_or_default();
        let body = (self.handler)(&path, &cancel)?;
        let length = body.len() as i64;
        Ok(PluginBinaryDownload { body: Box::new(Cursor::new(body)), content_length: length })
    }
}

const SOURCE: &str = "https://binaries.test";

/// Go `pluginBinaryTestStore`.
fn test_store(handler: impl Fn(&str, &Arc<AtomicBool>) -> Result<Vec<u8>> + Send + Sync + 'static) -> (Arc<PluginBinaryStore>, TempDir) {
    let dir = TempDir::new();
    let cfg = Config { plugins_dir: dir.join("plugins"), ..Default::default() };
    let store = new_plugin_binary_store(Some(&cfg), Weak::new()).unwrap();
    *store.fetcher.lock() = Arc::new(TestFetcher { handler: Box::new(handler), requests: AtomicUsize::new(0) });
    (store, dir)
}

/// Go `pluginBinaryTestInstall`.
fn test_install(store: &PluginBinaryStore, req: &PluginBinaryRequest) -> PluginBinaryStatus {
    store.install("vpn_test", req.clone()).unwrap();
    let job = store.job("vpn_test", &req.id).unwrap();
    assert!(job.done.wait_timeout(Duration::from_secs(10)), "binary installation did not finish");
    store.status("vpn_test", &req.id).unwrap()
}

/// Go `pluginBinaryTestRequest`.
fn test_request(url: &str, data: &[u8]) -> PluginBinaryRequest {
    PluginBinaryRequest {
        id: "mihomo".into(),
        version: "v1.0.0".into(),
        url: url.into(),
        sha256: hex(&Sha256::digest(data)),
        executable: "mihomo".into(),
        format: "raw".into(),
        ..Default::default()
    }
}

fn install_state(status: &PluginBinaryStatus) -> String {
    status.install.as_ref().map(|install| install.state.clone()).unwrap_or_default()
}

/// Go TestPluginBinaryImmutableInstallSelectRollbackAndPersistence.
#[test]
fn immutable_install_select_rollback_and_persistence() {
    let data = test_elf();
    let served = data.clone();
    let (store, _dir) = test_store(move |_, _| Ok(served.clone()));
    let mut req = test_request(SOURCE, &data);
    let first = test_install(&store, &req);
    assert!(install_state(&first) == "ready" && first.version == req.version && first.versions.len() == 1, "first install: {first:?}");
    assert!(first.directory.contains("plugins.veer-state") && !first.path.contains(".staging"), "not persistent: {}", first.path);
    req.version = "v2.0.0".into();
    let second = test_install(&store, &req);
    assert!(install_state(&second) == "ready" && second.previous == first.version && second.version == req.version && second.path != first.path, "update: {second:?}");
    assert!(std::fs::metadata(&first.path).is_ok(), "old version was overwritten");
    // A package replacement leaves the persistent artifact store intact.
    let state = Path::new(&store.root).parent().unwrap().to_string_lossy().into_owned();
    let plugins_dir = state.strip_suffix(crate::plugin_blob_store::pending::PLUGIN_PACKAGE_STATE_SUFFIX).unwrap().to_string();
    std::fs::remove_dir_all(&plugins_dir).unwrap();
    let reopened = new_plugin_binary_store(Some(&Config { plugins_dir, ..Default::default() }), Weak::new()).unwrap();
    let status = reopened.status("vpn_test", &req.id).unwrap();
    assert_eq!(status.version, second.version, "restart lost selection");
    let status = reopened.select("vpn_test", &req.id, &status.previous).unwrap();
    assert!(status.version == first.version && status.previous == second.version, "rollback: {status:?}");
    assert!(reopened.remove("vpn_test", &req.id, &first.version).is_err(), "removed selected version");
    let status = reopened.remove("vpn_test", &req.id, &second.version).unwrap();
    assert!(status.versions.len() == 1 && status.previous.is_empty(), "remove: {status:?}");
    reopened.cancel_owner("", true);
    store.cancel_owner("", true);
}

/// Go TestPluginBinaryFailedUpdatesPreserveDefaultAndCleanStages.
#[test]
fn failed_updates_preserve_default_and_clean_stages() {
    let data = test_elf();
    let mut wrong = data.clone();
    wrong[18] ^= 1;
    let (served, served_wrong) = (data.clone(), wrong.clone());
    let (store, _dir) = test_store(move |path, _| Ok(if path == "/wrong" { served_wrong.clone() } else { served.clone() }));
    let req = test_request(SOURCE, &data);
    let first = test_install(&store, &req);
    for kind in ["checksum", "not_elf", "wrong_arch", "bad_check"] {
        let mut bad = req.clone();
        bad.version = "v2.0.0".into();
        match kind {
            "checksum" => bad.sha256 = "0".repeat(64),
            "not_elf" => bad.format = "gzip".into(),
            "wrong_arch" => {
                bad.url = format!("{SOURCE}/wrong");
                bad.sha256 = hex(&Sha256::digest(&wrong));
            }
            _ => bad.check_args = vec!["--version".to_string()].into(),
        }
        let status = test_install(&store, &bad);
        let install = status.install.as_ref().unwrap();
        assert!(
            install.state == "failed" && !install.error.is_empty() && status.version == first.version && status.path == first.path && status.versions.len() == 1,
            "{kind}: failed update affected default: {status:?}"
        );
        let staging = std::fs::read_dir(filepath_join(&store.root, ".staging")).unwrap().count();
        assert_eq!(staging, 0, "{kind}: leaked install staging");
    }
    store.cancel_owner("", true);
}

/// Go TestPluginBinaryExtractOnlyExpectedRegularExecutable.
#[test]
fn extract_only_expected_regular_executable() {
    let never = || false;
    for format in ["raw", "gzip", "tar.gz", "zip"] {
        let data = test_elf();
        let archive = test_archive(format, "release/mihomo", &data, true);
        let dir = TempDir::new();
        let file = dir.join("mihomo");
        let req = PluginBinaryRequest { format: format.into(), archive_path: "release/mihomo".into(), ..Default::default() };
        let info = extract_plugin_binary(&never, &mut Cursor::new(archive), &file, &req).unwrap_or_else(|err| panic!("{format}: extract: {err:#}"));
        assert_eq!(info.bytes, data.len() as i64);
        assert_eq!(std::fs::read(&file).unwrap(), data, "{format}: binary differs");
    }
    for format in ["tar.gz", "zip"] {
        for name in ["../mihomo", "/mihomo", "release/../mihomo", "release\\mihomo", "missing/mihomo", ""] {
            let archive = test_archive(format, "release/mihomo", &test_elf(), true);
            let dir = TempDir::new();
            let req = PluginBinaryRequest { format: format.into(), archive_path: name.into(), ..Default::default() };
            assert!(extract_plugin_binary(&never, &mut Cursor::new(archive), &dir.join("mihomo"), &req).is_err(), "{format} {name}: accepted invalid or absent member");
        }
        let archive = test_archive(format, "release/mihomo", &[], false);
        let dir = TempDir::new();
        let req = PluginBinaryRequest { format: format.into(), archive_path: "release/mihomo".into(), ..Default::default() };
        assert!(extract_plugin_binary(&never, &mut Cursor::new(archive), &dir.join("mihomo"), &req).is_err(), "{format}: accepted symlink");
    }
    // A stored zip member works too; a corrupt one does not.
    let data = test_elf();
    let req = PluginBinaryRequest { format: "zip".into(), archive_path: "xray".into(), ..Default::default() };
    let dir = TempDir::new();
    let stored = test_zip("xray", &data, 0o100755, false);
    extract_plugin_binary(&never, &mut Cursor::new(stored.clone()), &dir.join("stored"), &req).unwrap();
    assert_eq!(std::fs::read(dir.join("stored")).unwrap(), data);
    let mut corrupt = stored;
    corrupt[40] ^= 0xff;
    assert!(extract_plugin_binary(&never, &mut Cursor::new(corrupt), &dir.join("corrupt"), &req).is_err(), "accepted a CRC mismatch");
    assert!(extract_plugin_binary(&never, &mut Cursor::new(vec![0u8; 10]), &dir.join("short"), &req).is_err());
    let directory = test_zip("xray/", &data, 0o040755, false);
    let req = PluginBinaryRequest { format: "zip".into(), archive_path: "xray/".into(), ..Default::default() };
    assert!(extract_plugin_binary(&never, &mut Cursor::new(directory), &dir.join("dir"), &req).is_err());
}

/// Go TestPluginBinaryOfficialReleaseDigestResolution.
#[test]
fn official_release_digest_resolution() {
    let data = test_archive("gzip", "", &test_elf(), true);
    let digest = hex(&Sha256::digest(&data));
    let bad_digest = Arc::new(AtomicBool::new(false));
    let bad = bad_digest.clone();
    let served = data.clone();
    let (store, _dir) = test_store(move |path, _| {
        if path.starts_with("/repos/") {
            let hash = if bad.load(Ordering::SeqCst) { String::new() } else { format!("sha256:{digest}") };
            return Ok(format!(
                r#"{{"tag_name":"v1.2.3","assets":[{{"name":"mihomo-v1.2.3.gz","digest":"{hash}","browser_download_url":"https://objects.test/artifact"}}]}}"#
            )
            .into_bytes());
        }
        Ok(served.clone())
    });
    let req = PluginBinaryRequest {
        id: "mihomo".into(),
        executable: "mihomo".into(),
        format: "gzip".into(),
        release_url: "https://api.github.com/repos/example/core/releases/latest".into(),
        asset: "mihomo-{tag}.gz".into(),
        ..Default::default()
    };
    let status = test_install(&store, &req);
    assert!(install_state(&status) == "ready" && status.version == "v1.2.3", "release install: {status:?}");
    bad_digest.store(true, Ordering::SeqCst);
    let status = test_install(&store, &req);
    assert!(install_state(&status) == "failed" && status.install.as_ref().unwrap().error.contains("SHA256"), "missing digest accepted: {status:?}");
    store.cancel_owner("", true);
}

/// Go TestPluginBinaryCancelAndBusyInstall.
#[test]
fn cancel_and_busy_install() {
    let started = Arc::new(Latch::default());
    let signal = started.clone();
    let (store, _dir) = test_store(move |_, cancel| {
        signal.set();
        while !cancel.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(anyhow!("binary source request failed"))
    });
    let req = test_request(SOURCE, &test_elf());
    store.install("vpn_test", req.clone()).unwrap();
    assert!(started.wait_timeout(Duration::from_secs(5)), "download did not start");
    assert!(store.install("vpn_test", req.clone()).is_err(), "concurrent install accepted");
    store.cancel_owner("vpn_test", false);
    let status = store.status("vpn_test", &req.id).unwrap();
    assert!(install_state(&status) == "failed" && status.version.is_empty(), "cancelled install published: {status:?}");
    store.cancel_owner("", true);
}

/// Go TestPluginBinaryRejectsUnsafeSourcesOwnersAndChangedArtifacts.
#[test]
fn rejects_unsafe_sources_owners_and_changed_artifacts() {
    let data = test_elf();
    let served = data.clone();
    let (store, _dir) = test_store(move |_, _| Ok(served.clone()));
    let req = test_request(SOURCE, &data);
    for source in ["http://example.com/core", "file:///etc/passwd", "https://user:secret@example.com/core", "https://example.com/core#fragment"] {
        let mut bad = req.clone();
        bad.url = source.into();
        assert!(store.install("vpn_test", bad).is_err(), "accepted unsafe URL {source}");
    }
    for id in ["../other", "/tmp", "bad.id"] {
        assert!(store.status("vpn_test", id).is_err(), "accepted id {id}");
    }
    let status = test_install(&store, &req);
    std::fs::write(&status.path, vec![b'x'; data.len()]).unwrap();
    assert!(store.select("vpn_test", &req.id, &req.version).is_err(), "selected modified executable");
    store.cancel_owner("", true);
}

/// Go TestPluginBinaryVersionsAndRunningReferenceLimits.
#[test]
fn versions_and_running_reference_limits() {
    let data = test_elf();
    let served = data.clone();
    let (store, _dir) = test_store(move |_, _| Ok(served.clone()));
    let mut req = test_request(SOURCE, &data);
    let mut first = PluginBinaryStatus::default();
    for version in 1..=4 {
        req.version = format!("v{version}.0.0");
        let status = test_install(&store, &req);
        assert_eq!(install_state(&status), "ready", "{:?}", status.install);
        if version == 1 {
            first = status;
        }
    }
    req.version = "v5.0.0".into();
    let status = test_install(&store, &req);
    assert!(install_state(&status) == "failed" && status.version == "v4.0.0" && status.versions.len() == 4, "version quota corrupted default: {status:?}");
    let registry = PluginProcessRegistry::empty(None);
    let process = PluginManagedProcess::new(
        ManagedProcessSpec {
            fingerprint: [0; 32],
            command: first.path.clone(),
            max_restarts: 0,
            limit_owner: String::new(),
            limit_config: None,
            state: ManagedProcessState::new(Default::default(), "", "never", Duration::from_secs(1), "vpn_test"),
        },
        Weak::new(),
    );
    registry.mu.lock().entries.insert("vpn_test/core".into(), process);
    *store.registry.lock() = Arc::downgrade(&registry);
    assert!(store.remove("vpn_test", &req.id, &first.version).is_err(), "deleted referenced executable");
    registry.mu.lock().entries.remove("vpn_test/core");
    store.remove("vpn_test", &req.id, &first.version).unwrap();
    store.cancel_owner("", true);
}

/// Go TestPluginBinaryNoSymlinksAndBackupExcludesStaging.
#[test]
fn no_symlinks_and_backup_excludes_staging() {
    let (store, _dir) = test_store(|_, _| Ok(Vec::new()));
    let status = store.status("vpn_test", "mihomo").unwrap();
    let target = TempDir::new();
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&target.0, Path::new(&status.directory).join("v1.0.0"));
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_dir(&target.0, Path::new(&status.directory).join("v1.0.0"));
    if linked.is_ok() {
        assert!(store.status("vpn_test", "mihomo").is_err(), "followed version directory symlink");
    }
    assert!(crate::plugin_state_backup::plugin_state_backup_skip_volatile("cores/.staging/123-core/download", false));
    assert!(!crate::plugin_state_backup::plugin_state_backup_skip_volatile("cores/vpn_test/mihomo/linux-amd64/v1/mihomo", false));
    store.cancel_owner("", true);
}

/// The request checks of Go's validatePluginBinaryRequest.
#[test]
fn request_validation_follows_go() {
    let valid = test_request("https://example.com/core", &test_elf());
    assert!(validate_plugin_binary_request(&valid).is_ok());
    let release = PluginBinaryRequest {
        id: "mihomo".into(),
        executable: "mihomo".into(),
        format: "gzip".into(),
        release_url: "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/v1.19.0".into(),
        asset: "mihomo-linux-amd64-{tag}.gz".into(),
        ..Default::default()
    };
    assert!(validate_plugin_binary_request(&release).is_ok());
    for (mutate, want) in [
        (Box::new(|r: &mut PluginBinaryRequest| r.release_url = "https://example.com/repos/a/b/releases/latest".into()) as Box<dyn Fn(&mut PluginBinaryRequest)>, "release_url must identify a GitHub release; direct source fields cannot be combined"),
        (Box::new(|r: &mut PluginBinaryRequest| r.release_url.push_str("?x=1")), "release_url must identify a GitHub release; direct source fields cannot be combined"),
        (Box::new(|r: &mut PluginBinaryRequest| r.version = "v1".into()), "release_url must identify a GitHub release; direct source fields cannot be combined"),
        (Box::new(|r: &mut PluginBinaryRequest| r.sha256 = "zz".into()), "sha256 must be 64 lowercase hexadecimal characters"),
        (Box::new(|r: &mut PluginBinaryRequest| r.format = "7z".into()), "unsupported binary format"),
        (Box::new(|r: &mut PluginBinaryRequest| r.executable = "Bad".into()), "invalid binary id or executable name"),
        (Box::new(|r: &mut PluginBinaryRequest| r.check_args = vec!["a\0".to_string()].into()), "invalid binary check argument"),
    ] {
        let mut req = release.clone();
        mutate(&mut req);
        assert_eq!(format!("{:#}", validate_plugin_binary_request(&req).unwrap_err()), want);
    }
    let mut direct = valid.clone();
    direct.version = "v1..2".into();
    assert_eq!(format!("{:#}", validate_plugin_binary_request(&direct).unwrap_err()), "invalid binary version");
    direct = valid.clone();
    direct.sha256.clear();
    assert_eq!(format!("{:#}", validate_plugin_binary_request(&direct).unwrap_err()), "binary SHA256 is required");
}

/// Go TestPluginBinaryRealCores: the real Mihomo and sing-box cores
/// (VEER_TEST_MIHOMO, VEER_TEST_SING_BOX), packed as their releases ship
/// them (gzip, tar.gz with release/sing-box), install through the store
/// and pass its version check. scripts/verify-vpn-cores.sh runs it with
/// VEER_RUN_VPN_CORE_TESTS=1.
#[test]
fn real_cores() {
    if std::env::var("VEER_RUN_VPN_CORE_TESTS").as_deref() != Ok("1") {
        eprintln!("skip: requires real downloaded VPN cores (VEER_RUN_VPN_CORE_TESTS=1)");
        return;
    }
    for driver in ["mihomo", "sing_box"] {
        let (executable, env_name, format, member, check) = if driver == "sing_box" {
            ("sing-box", "VEER_TEST_SING_BOX", "tar.gz", "release/sing-box", "version")
        } else {
            ("mihomo", "VEER_TEST_MIHOMO", "gzip", "", "-v")
        };
        let core = std::env::var(env_name).unwrap_or_default();
        let data = std::fs::read(&core).unwrap_or_else(|err| panic!("{driver}: read {env_name} {core:?}: {err}"));
        let archive = test_archive(format, member, &data, true);
        let req = PluginBinaryRequest {
            id: driver.into(),
            version: "vtest".into(),
            url: format!("{SOURCE}/core"),
            sha256: hex(&Sha256::digest(&archive)),
            executable: executable.into(),
            format: format.into(),
            archive_path: member.into(),
            check_args: vec![check.to_string()].into(),
            ..Default::default()
        };
        let (store, _dir) = test_store(move |_, _| Ok(archive.clone()));
        store.install("vpn_test", req.clone()).unwrap();
        let job = store.job("vpn_test", &req.id).unwrap();
        // A real core is tens of MB to hash, unpack and check.
        assert!(job.done.wait_timeout(Duration::from_secs(120)), "{driver}: binary installation did not finish");
        let status = store.status("vpn_test", &req.id).unwrap();
        assert_eq!(install_state(&status), "ready", "{driver}: real core failed install: {:?}", status.install);
        assert!(std::fs::metadata(&status.path).is_ok(), "{driver}: installed core {} is missing", status.path);
        store.cancel_owner("", true);
    }
}

/// The HTTPS fetcher against a real GitHub release: the release metadata,
/// then the first asset through its redirect (the first 64 KiB, then the
/// download is cancelled). Ignored; needs the network and
/// RIIR_BINARY_RELEASE_URL (an api.github.com release URL).
#[test]
#[ignore = "network: set RIIR_BINARY_RELEASE_URL to an api.github.com release"]
fn https_fetcher_follows_a_real_release() {
    let url = std::env::var("RIIR_BINARY_RELEASE_URL").expect("RIIR_BINARY_RELEASE_URL");
    let fetcher = HttpsPluginBinaryFetcher::default();
    let cancel = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut download = fetcher.get(&url, cancel.clone(), deadline).unwrap_or_else(|err| panic!("release metadata: {err:#}"));
    let mut data = Vec::new();
    (&mut download.body).take(2 << 20).read_to_end(&mut data).unwrap();
    let mut release = GoValue::Nil;
    json::unmarshal(&data, &mut release).unwrap();
    let GoValue::Object(release) = release else { panic!("release is not an object") };
    let Some(GoValue::Array(assets)) = release.get("assets") else { panic!("release has no assets") };
    let Some(GoValue::Object(asset)) = assets.first() else { panic!("release has no assets") };
    let Some(GoValue::String(asset_url)) = asset.get("browser_download_url") else { panic!("asset has no URL") };
    eprintln!("release {:?}, asset {asset_url}", release.get("tag_name"));
    let mut download = fetcher.get(asset_url, cancel.clone(), deadline).unwrap_or_else(|err| panic!("asset: {err:#}"));
    let mut buf = vec![0u8; 64 << 10];
    let mut read = 0;
    while read < buf.len() {
        match download.body.read(&mut buf[read..]).unwrap() {
            0 => break,
            n => read += n,
        }
    }
    assert!(read > 0, "the asset body is empty");
    cancel.store(true, Ordering::SeqCst);
    let err = download.body.read(&mut buf).map(|_| ()).err();
    eprintln!("read {read} bytes of {} (length {}), after cancel: {err:?}", asset.get("name").map(|name| format!("{name:?}")).unwrap_or_default(), download.content_length);
    // Plain HTTP and an unreachable host fail with Go's text.
    let err = fetcher.get("https://127.0.0.1:1/core", cancel.clone(), deadline).err().map(|err| format!("{err:#}"));
    assert_eq!(err.as_deref(), Some("binary source request failed"));
}

/// vpn_core's Xray request (plugins/vpn_core/src/drivers.rs) against the
/// real GitHub releases: release resolution with the official digest, zip
/// extraction, the version check, a switch to a second release and the
/// rollback. Ignored; needs the network, Linux and
/// VEER_TEST_XRAY_RELEASES="<tag> <other tag>"; VEER_TEST_XRAY_KEEP=<dir>
/// keeps the selected binary there as `xray`.
#[test]
#[ignore = "network: set VEER_TEST_XRAY_RELEASES to two Xray release tags"]
fn xray_release_installs_switches_and_rolls_back() {
    let tags = std::env::var("VEER_TEST_XRAY_RELEASES").expect("VEER_TEST_XRAY_RELEASES");
    let tags: Vec<&str> = tags.split_whitespace().collect();
    assert_eq!(tags.len(), 2, "two release tags");
    let asset = match std::env::consts::ARCH {
        "x86_64" => "Xray-linux-64.zip",
        "aarch64" => "Xray-linux-arm64-v8a.zip",
        other => panic!("no Xray asset for {other}"),
    };
    let dir = TempDir::new();
    let cfg = Config { plugins_dir: dir.join("plugins"), ..Default::default() };
    let store = new_plugin_binary_store(Some(&cfg), Weak::new()).unwrap();
    let install = |tag: &str| {
        let req = PluginBinaryRequest {
            id: "xray".into(),
            executable: "xray".into(),
            format: "zip".into(),
            release_url: format!("https://api.github.com/repos/XTLS/Xray-core/releases/tags/{tag}"),
            asset: asset.into(),
            archive_path: "xray".into(),
            check_args: vec!["version".to_string()].into(),
            ..Default::default()
        };
        validate_plugin_binary_request(&req).unwrap();
        store.install("vpn_core", req).unwrap();
        let job = store.job("vpn_core", "xray").unwrap();
        assert!(job.done.wait_timeout(Duration::from_secs(300)), "{tag}: installation did not finish");
        let status = store.status("vpn_core", "xray").unwrap();
        assert_eq!(install_state(&status), "ready", "{tag}: {:?}", status.install);
        let out = std::process::Command::new(&status.path).arg("version").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(out.status.success() && text.contains(tag.trim_start_matches('v')), "{tag}: {text}");
        eprintln!("{tag}: {} ({} bytes)", text.lines().next().unwrap_or(""), std::fs::metadata(&status.path).unwrap().len());
        status
    };
    let first = install(tags[0]);
    assert_eq!(first.version, tags[0]);
    let second = install(tags[1]);
    assert_eq!((second.version.as_str(), second.previous.as_str(), second.versions.len()), (tags[1], tags[0], 2));
    assert_ne!(first.path, second.path);
    // The rollback selects the previous release again; both stay installed.
    let rolled = store.select("vpn_core", "xray", &second.previous).unwrap();
    assert_eq!((rolled.version.as_str(), rolled.previous.as_str(), rolled.path.as_str()), (tags[0], tags[1], first.path.as_str()));
    assert!(std::fs::metadata(&second.path).is_ok());
    if let Ok(keep) = std::env::var("VEER_TEST_XRAY_KEEP") {
        std::fs::copy(&rolled.path, Path::new(&keep).join("xray")).unwrap();
    }
    store.cancel_owner("", true);
}

/// An import from a file area (control.files.v1): the opened file is the
/// source, nothing is downloaded, its SHA256 is checked, and an archive's
/// executable may be named by its base name only.
#[test]
fn file_imports_install_without_a_download() {
    let (store, _dir) = test_store(|path, _| Err(anyhow!("unexpected download of {path}")));
    let data = test_elf();
    for (i, (format, member, archive_path)) in [("raw", "", ""), ("gzip", "", ""), ("tar.gz", "sing-box-1.2.3-linux-amd64/sing-box", "sing-box"), ("zip", "Xray/xray", "xray")].into_iter().enumerate() {
        let archive = test_archive(format, member, &data, true);
        let req = PluginBinaryRequest {
            id: "core".into(),
            executable: "core".into(),
            version: format!("v1.0.{i}"),
            format: format.into(),
            archive_path: archive_path.into(),
            file: "cores/upload.bin".into(),
            sha256: hex(&Sha256::digest(&archive)),
            ..Default::default()
        };
        // The file and its digest come together.
        assert!(store.install_from("vpn_test", req.clone(), None).is_err());
        let source = PluginBinaryDownload { body: Box::new(Cursor::new(archive.clone())), content_length: archive.len() as i64 };
        store.install_from("vpn_test", req.clone(), Some(source)).unwrap_or_else(|err| panic!("{format}: {err:#}"));
        let job = store.job("vpn_test", "core").unwrap();
        assert!(job.done.wait_timeout(Duration::from_secs(10)), "{format}: import did not finish");
        let status = store.status("vpn_test", "core").unwrap();
        assert!(install_state(&status) == "ready" && status.version == req.version, "{format}: {status:?}");
        assert_eq!(std::fs::read(&status.path).unwrap(), data, "{format}");
    }
    // A wrong digest fails the import and keeps the selected version.
    let archive = test_archive("raw", "", &data, true);
    let req = PluginBinaryRequest { id: "core".into(), executable: "core".into(), version: "v9.0.0".into(), format: "raw".into(), file: "cores/x.bin".into(), sha256: "0".repeat(64), ..Default::default() };
    store.install_from("vpn_test", req, Some(PluginBinaryDownload { body: Box::new(Cursor::new(archive.clone())), content_length: archive.len() as i64 })).unwrap();
    assert!(store.job("vpn_test", "core").unwrap().done.wait_timeout(Duration::from_secs(10)));
    let status = store.status("vpn_test", "core").unwrap();
    assert!(install_state(&status) == "failed" && status.version == "v1.0.3", "{status:?}");
    // Base names are for imports only: a download names the exact member.
    let never = || false;
    let dir = TempDir::new();
    let archive = test_archive("tar.gz", "pkg/core", &data, true);
    let download = PluginBinaryRequest { format: "tar.gz".into(), archive_path: "core".into(), ..Default::default() };
    assert!(extract_plugin_binary(&never, &mut Cursor::new(archive.clone()), &dir.join("a"), &download).is_err());
    let import = PluginBinaryRequest { file: "cores/x.tgz".into(), ..download };
    extract_plugin_binary(&never, &mut Cursor::new(archive), &dir.join("b"), &import).unwrap();
    store.cancel_owner("", true);
}

#[test]
fn file_and_interface_requests_are_validated() {
    let file = PluginBinaryRequest { id: "core".into(), executable: "core".into(), version: "v1.0.0".into(), format: "raw".into(), file: "cores/core.bin".into(), ..Default::default() };
    assert!(validate_plugin_binary_request(&file).is_ok());
    let release = PluginBinaryRequest {
        id: "mihomo".into(),
        executable: "mihomo".into(),
        format: "gzip".into(),
        release_url: "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest".into(),
        asset: "mihomo-linux-amd64-{tag}.gz".into(),
        interface: "veervpn1".into(),
        source_ip: "10.0.0.2".into(),
        ..Default::default()
    };
    assert!(validate_plugin_binary_request(&release).is_ok());
    for (req, want) in [
        (PluginBinaryRequest { file: "core.bin".into(), ..file.clone() }, "file must name"),
        (PluginBinaryRequest { file: "cores/../x".into(), ..file.clone() }, "file must name"),
        (PluginBinaryRequest { url: "https://example.com/core".into(), ..file.clone() }, "cannot be combined with download fields"),
        (PluginBinaryRequest { version: String::new(), ..file.clone() }, "invalid binary version"),
        (PluginBinaryRequest { interface: "lo".into(), ..release.clone() }, "interface lo cannot reach a binary source"),
        (PluginBinaryRequest { interface: "bad name!".into(), ..release.clone() }, "interface"),
        (PluginBinaryRequest { interface: String::new(), ..release.clone() }, "source_ip must be an IP address and needs interface"),
        (PluginBinaryRequest { source_ip: "not-an-ip".into(), ..release.clone() }, "source_ip must be an IP address"),
        (PluginBinaryRequest { interface: String::new(), source_ip: String::new(), resolvers: vec!["1.1.1.1".to_string()].into(), ..release.clone() }, "resolvers need interface"),
        (PluginBinaryRequest { resolvers: vec!["dns.example".to_string()].into(), ..release.clone() }, "must be an IP address with an optional port"),
        (PluginBinaryRequest { resolvers: vec!["1.1.1.1".to_string(), "1.1.1.1:53".to_string()].into(), ..release.clone() }, "resolver 1.1.1.1:53 is listed twice"),
        (PluginBinaryRequest { proxy: "https://192.0.2.1:3128".into(), ..release.clone() }, "over TLS (https://) is not supported"),
        (PluginBinaryRequest { proxy: "http://192.0.2.1".into(), ..release.clone() }, "port"),
        (PluginBinaryRequest { proxy: "http://192.0.2.1:3128".into(), interface: String::new(), source_ip: String::new(), ..release.clone() }, "proxy needs interface"),
        (PluginBinaryRequest { proxy_username: "me".into(), ..release.clone() }, "proxy_username and proxy_password need a proxy"),
        (PluginBinaryRequest { proxy: "http://192.0.2.1:3128".into(), ..file.clone() }, "cannot be combined with download fields"),
        (PluginBinaryRequest { resolvers: (1..=5).map(|i| format!("192.0.2.{i}")).collect::<Vec<_>>().into(), ..release.clone() }, "resolvers may list at most 4 servers"),
    ] {
        let err = format!("{:#}", validate_plugin_binary_request(&req).unwrap_err());
        assert!(err.contains(want), "{req:?}: {err}");
    }
    // A server list is asked in order through the interface.
    let listed = PluginBinaryRequest { resolvers: vec!["1.1.1.1".to_string(), "8.8.8.8:5353".to_string()].into(), ..release.clone() };
    validate_plugin_binary_request(&listed).unwrap();
    assert_eq!(PluginBinaryRoute::of(&listed).resolvers, vec![("1.1.1.1".parse().unwrap(), 53), ("8.8.8.8".parse().unwrap(), 5353)]);
    assert!(PluginBinaryRoute::of(&release).resolvers.is_empty());
    let proxied = PluginBinaryRequest { proxy: "socks5://192.0.2.1:1080".into(), proxy_username: "me".into(), proxy_password: "secret".into(), ..release };
    validate_plugin_binary_request(&proxied).unwrap();
    let proxy = PluginBinaryRoute::of(&proxied).proxy.unwrap();
    assert_eq!((proxy.address().as_str(), proxy.password.as_str()), ("192.0.2.1:1080", "secret"));
}

/// The sources are the host's, the proxy on the way to them the plugin's
/// choice: it has to be where the plugin may send HTTP.
#[test]
fn the_proxy_of_a_download_is_held_against_net_access() {
    use crate::model::{LoadedPlugin, PluginControl, PluginNetAccess};
    let db = crate::db::test_support::open_test_db();
    let dir = TempDir::new();
    let cfg = Arc::new(crate::plugin_control_runtime::test_support::plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let rt = crate::plugin_control_runtime::test_support::new_test_runtime(&db, &cfg);
    let access = |interface: &str, cidrs: &[&str], ports: &[i64]| PluginNetAccess {
        interfaces: vec![interface.to_string()].into(),
        operations: vec!["http".to_string()].into(),
        remote_cidrs: cidrs.iter().map(|cidr| cidr.to_string()).collect::<Vec<_>>().into(),
        remote_ports: ports.to_vec().into(),
        ..Default::default()
    };
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "one".into();
    let control = PluginControl {
        permissions: vec!["exec".to_string()].into(),
        net_access: vec![access("eth0", &["0.0.0.0/0", "::/0"], &[]), access("eth1", &["192.0.2.0/24"], &[3128]), access("lo", &["127.0.0.1/32"], &[39090])].into(),
        ..Default::default()
    };
    plugin.plugin_manifest__control = Some(Box::new(control));
    let host = crate::plugin_control_runtime::test_support::runtime_test_host(&rt, &plugin, true);
    let check = |interface: &str, proxy: &str| {
        let req = PluginBinaryRequest { interface: interface.into(), proxy: proxy.into(), ..Default::default() };
        host.require_binary_proxy_access(&req).map_err(|err| format!("{err:?}"))
    };
    for (interface, proxy) in [("eth0", "http://192.0.2.1:3128"), ("eth0", "socks5://proxy.example:1080"), ("eth0", "http://[2001:db8::1]:3128"), ("eth1", "http://192.0.2.1:3128"), ("eth1", "")] {
        assert_eq!(check(interface, proxy), Ok(()), "{interface} {proxy}");
    }
    for (interface, proxy, want) in [
        ("eth1", "http://198.51.100.1:3128", "outside remote_cidrs"),
        ("eth1", "http://192.0.2.1:22", "is not declared"),
        ("eth1", "http://proxy.example:3128", "must be given by its address"),
        ("lo", "http://127.0.0.1:22", "is not declared"),
        ("wg0", "http://192.0.2.1:3128", "is not declared"),
    ] {
        let err = check(interface, proxy).unwrap_err();
        assert!(err.contains(want), "{interface} {proxy}: {err}");
    }
    rt.close_runtime().unwrap();
}

/// A fetcher that cannot bind an interface refuses a routed download
/// instead of leaving through the host's routes.
#[test]
fn a_routed_download_needs_a_fetcher_that_binds_the_interface() {
    let data = test_elf();
    let served = data.clone();
    let (store, _dir) = test_store(move |_, _| Ok(served.clone()));
    let mut req = test_request(SOURCE, &data);
    req.interface = "veervpn1".into();
    let status = test_install(&store, &req);
    let error = status.install.as_ref().map(|install| install.error.clone()).unwrap_or_default();
    assert!(install_state(&status) == "failed" && error.contains("cannot bind an interface"), "{status:?}");
    store.cancel_owner("", true);
}
