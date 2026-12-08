//! Test helpers of plugin_repository_test.go: a local HTTPS server (Go's
//! `httptest.NewTLSServer`, here with the "veer test" certificate of the
//! plugin HTTP client tests) and the TUF test repository
//! (`newPluginRepositoryTestServer`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use veer_gocompat::json::{GoSlice, RawJson};
use veer_gocompat::time::GoDuration;

use super::PluginRepositoryHttpClient;
use crate::model::{PluginCompatibility, PluginConflict, PluginDependency, PluginRepositoryRequest, PluginRepositoryTargetMetadata};
use crate::plugin_repository_tuf::{self as tuf, Key, MetaFiles, TargetFiles};
use crate::plugin_repository_types::{PLUGIN_REPOSITORY_TARGET_FORMAT_VERSION, PLUGIN_REPOSITORY_TARGET_KIND};

pub const TEST_CA: &str = include_str!("../../tests/fixtures/plugin_control_client/test-ca.pem");
const TEST_SERVER_CHAIN: &str = include_str!("../../tests/fixtures/plugin_control_client/test-server-chain.pem");
const TEST_SERVER_KEY: &str = include_str!("../../tests/fixtures/plugin_control_client/test-server-key.pem");

/// What a [`TestHttpsServer`] serves.
#[derive(Clone)]
enum Content {
    Files(Arc<RwLock<BTreeMap<String, Vec<u8>>>>),
    Dir(Arc<RwLock<PathBuf>>),
}

/// A loopback HTTPS server: one request per connection, 200 with the file
/// or 404.
pub struct TestHttpsServer {
    pub port: u16,
    content: Content,
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

struct ReadHalf<'a>(&'a mut dyn ReadWrite);

impl Read for ReadHalf<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl TestHttpsServer {
    fn start(content: Content, port: u16) -> TestHttpsServer {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|err| panic!("bind 127.0.0.1:{port}: {err}"));
        let port = listener.local_addr().expect("local addr").port();
        use rustls::pki_types::pem::PemObject;
        let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(TEST_SERVER_CHAIN.as_bytes()).map(|cert| cert.expect("cert")).collect();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY.as_bytes()).expect("key");
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("protocols")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server cert"),
        );
        let serve = content.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let config = config.clone();
                let serve = serve.clone();
                std::thread::spawn(move || {
                    let Ok(connection) = rustls::ServerConnection::new(config) else { return };
                    let mut tls = rustls::StreamOwned::new(connection, stream);
                    let mut reader = BufReader::new(ReadHalf(&mut tls));
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        return;
                    }
                    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                    loop {
                        let mut header = String::new();
                        if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                            break;
                        }
                    }
                    drop(reader);
                    let body = match &serve {
                        Content::Files(files) => files.read().expect("files").get(&path).cloned(),
                        Content::Dir(root) => {
                            let root = root.read().expect("dir").clone();
                            let relative = path.trim_start_matches('/');
                            if relative.split('/').any(|part| part == "..") {
                                None
                            } else {
                                std::fs::read(root.join(relative)).ok().filter(|_| root.join(relative).is_file())
                            }
                        }
                    };
                    // Go's server sends a body above its 2048-byte buffer chunked
                    // when the handler set no length (the files server's case);
                    // http.FileServer sets one.
                    let chunked = matches!(serve, Content::Files(_));
                    let response = match body {
                        Some(body) if chunked && body.len() > 2048 => {
                            let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
                            for chunk in body.chunks(4096) {
                                response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                                response.extend_from_slice(chunk);
                                response.extend_from_slice(b"\r\n");
                            }
                            response.extend_from_slice(b"0\r\n\r\n");
                            response
                        }
                        Some(body) => {
                            let mut response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
                            response.extend_from_slice(&body);
                            response
                        }
                        None => b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 19\r\nConnection: close\r\n\r\n404 page not found\n".to_vec(),
                    };
                    let _ = tls.write_all(&response);
                    let _ = tls.flush();
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        TestHttpsServer { port, content }
    }

    /// A server of the files set with [`TestHttpsServer::set_files`].
    pub fn files() -> TestHttpsServer {
        Self::start(Content::Files(Arc::new(RwLock::new(BTreeMap::new()))), 0)
    }

    /// Go `http.FileServer(http.Dir(root))`, on `port` (0: any).
    pub fn dir(root: &str, port: u16) -> TestHttpsServer {
        Self::start(Content::Dir(Arc::new(RwLock::new(PathBuf::from(root)))), port)
    }

    /// Serves another directory from now on (a `dir` server).
    pub fn set_dir(&self, root: &str) {
        if let Content::Dir(current) = &self.content {
            *current.write().expect("dir") = PathBuf::from(root);
        }
    }

    pub fn set_files(&self, files: BTreeMap<String, Vec<u8>>) {
        if let Content::Files(current) = &self.content {
            *current.write().expect("files") = files;
        }
    }

    /// `https://127.0.0.1:<port>`.
    pub fn url(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    /// Go `server.Client()`: a client trusting the server's certificate.
    pub fn client(&self) -> PluginRepositoryHttpClient {
        use rustls::pki_types::pem::PemObject;
        let roots = rustls::pki_types::CertificateDer::pem_slice_iter(TEST_CA.as_bytes()).map(|cert| cert.expect("ca")).collect();
        PluginRepositoryHttpClient { extra_roots: roots, timeout: Some(std::time::Duration::from_secs(5)) }
    }
}

/// Go `pluginRepositoryTestTarget`.
#[derive(Debug, Clone, Default)]
pub struct PluginRepositoryTestTarget {
    pub path: String,
    pub archive: Vec<u8>,
    pub plugin_id: String,
    pub version: String,
    pub channel: String,
    pub stability: String,
    pub compatibility: Option<PluginCompatibility>,
    pub dependencies: Vec<PluginDependency>,
    pub conflicts: Vec<PluginConflict>,
    pub revoked: bool,
    pub reason: String,
}

impl PluginRepositoryTestTarget {
    /// A stable target at `plugins/stable/<id>/<version>/package.tar.gz`.
    pub fn stable(plugin_id: &str, version: &str, archive: Vec<u8>) -> PluginRepositoryTestTarget {
        PluginRepositoryTestTarget {
            path: format!("plugins/stable/{plugin_id}/{version}/package.tar.gz"),
            archive,
            plugin_id: plugin_id.to_string(),
            version: version.to_string(),
            channel: "stable".to_string(),
            stability: "stable".to_string(),
            ..Default::default()
        }
    }
}

/// Go `pluginRepositoryTestServer`.
pub struct PluginRepositoryTestServer {
    pub server: TestHttpsServer,
    pub root: Vec<u8>,
    pub keys: BTreeMap<String, [u8; 64]>,
}

fn days(n: i64) -> GoDuration {
    GoDuration::from_secs(n * 24 * 60 * 60)
}

/// Go `pluginRepositorySignMetadata`.
pub fn sign_for_test<T: tuf::SignedType>(metadata: &mut tuf::Metadata<T>, key: &[u8; 64]) {
    crate::plugin_repository_cli::sign_plugin_repository_metadata(metadata, key).expect("sign metadata");
}

impl PluginRepositoryTestServer {
    /// Go `newPluginRepositoryTestServer`.
    pub fn new() -> PluginRepositoryTestServer {
        let mut root = tuf::new_root(tuf::now_utc().add(days(365)));
        root.signed.consistent_snapshot = true;
        let mut keys = BTreeMap::new();
        for role in [tuf::ROOT, tuf::TARGETS, tuf::SNAPSHOT, tuf::TIMESTAMP] {
            let (seed, public_key) = crate::plugin_package_cli::generate_ed25519_key().expect("key");
            keys.insert(role.to_string(), crate::plugin_package_cli::private_key_from_seed(&seed).expect("key"));
            root.signed.add_key(&Key::from_ed25519_public_key(&public_key), role).expect("add key");
        }
        sign_for_test(&mut root, &keys[tuf::ROOT]);
        let root = root.to_bytes().expect("root bytes");
        PluginRepositoryTestServer { server: TestHttpsServer::files(), root, keys }
    }

    /// Go `publish`: targets, snapshot and timestamp metadata of `version`
    /// and the target files (hash-prefixed), replacing what was served.
    pub fn publish(&self, version: i64, targets: &[PluginRepositoryTestTarget]) {
        let expires = tuf::now_utc().add(days(7));
        let mut targets_metadata = tuf::new_targets(expires.clone());
        targets_metadata.signed.version = version;
        let mut files = BTreeMap::new();
        for target in targets {
            let mut info = TargetFiles::from_bytes(&target.path, &target.archive, &["sha256"]).expect("target file");
            let custom = PluginRepositoryTargetMetadata {
                format_version: PLUGIN_REPOSITORY_TARGET_FORMAT_VERSION,
                kind: PLUGIN_REPOSITORY_TARGET_KIND.to_string(),
                plugin_id: target.plugin_id.clone(),
                name: target.plugin_id.clone(),
                version: target.version.clone(),
                channel: target.channel.clone(),
                stability: target.stability.clone(),
                compatibility: target.compatibility.clone().map(Box::new),
                dependencies: if target.dependencies.is_empty() { GoSlice::nil() } else { GoSlice::from(target.dependencies.clone()) },
                conflicts: if target.conflicts.is_empty() { GoSlice::nil() } else { GoSlice::from(target.conflicts.clone()) },
                revoked: target.revoked,
                revocation_reason: target.reason.clone(),
                ..Default::default()
            };
            info.custom = Some(RawJson::new(veer_gocompat::json::marshal(&custom).expect("custom")));
            let digest = tuf::hex_string(&info.hashes["sha256"]);
            targets_metadata.signed.targets.insert(target.path.clone(), Some(info));
            let (dir, base) = match target.path.rfind('/') {
                Some(i) => (&target.path[..=i], &target.path[i + 1..]),
                None => ("", target.path.as_str()),
            };
            files.insert(format!("/targets/{dir}{digest}.{base}"), target.archive.clone());
        }
        sign_for_test(&mut targets_metadata, &self.keys[tuf::TARGETS]);
        let mut snapshot = tuf::new_snapshot(expires);
        snapshot.signed.version = version;
        snapshot.signed.meta.insert("targets.json".to_string(), Some(MetaFiles::new(version)));
        sign_for_test(&mut snapshot, &self.keys[tuf::SNAPSHOT]);
        let mut timestamp = tuf::new_timestamp(tuf::now_utc().add(days(1)));
        timestamp.signed.version = version;
        timestamp.signed.meta.insert("snapshot.json".to_string(), Some(MetaFiles::new(version)));
        sign_for_test(&mut timestamp, &self.keys[tuf::TIMESTAMP]);
        files.insert(format!("/metadata/{version}.targets.json"), targets_metadata.to_bytes().expect("targets"));
        files.insert(format!("/metadata/{version}.snapshot.json"), snapshot.to_bytes().expect("snapshot"));
        files.insert("/metadata/timestamp.json".to_string(), timestamp.to_bytes().expect("timestamp"));
        self.server.set_files(files);
    }

    /// Go `request`.
    pub fn request(&self, id: &str, channel: &str) -> PluginRepositoryRequest {
        PluginRepositoryRequest {
            id: id.to_string(),
            name: "Test Repository".to_string(),
            metadata_url: format!("{}/metadata/", self.server.url()),
            targets_url: format!("{}/targets/", self.server.url()),
            channel: channel.to_string(),
            root: RawJson::new(self.root.clone()),
        }
    }
}
