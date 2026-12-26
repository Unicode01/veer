//! Looking at and changing the certificate the panel serves (not in Go):
//! the panel's Settings page. A new certificate is checked, written under
//! tls/, named in config.json and then served from the next handshake on,
//! in that order, so a failure leaves the panel with the one it had.

use anyhow::{anyhow, Result};
use veer_gocompat::time::GoTime;

use super::x509::{self, KeyPair};
use super::{
    load_or_create_self_signed_panel_certificate, p256_chain_notes, panel_certificate_fingerprint, panel_certificate_names, panel_tls_paths,
    resolve_panel_tls_path, write_panel_tls_file, write_self_signed_panel_certificate, PanelTls, ReloadingPanelCertificate, ServedCertificate,
    PANEL_TLS_DIR_NAME,
};
use crate::config::load_config_data;
use crate::config_document::ConfigDocument;
use crate::model::Config;

/// How long before its end a certificate is said to expire soon.
const EXPIRES_SOON_SECONDS: i64 = 30 * 24 * 3600;
/// The largest certificate chain or key that is read.
pub const PANEL_PEM_MAX_BYTES: usize = 256 << 10;
/// `tls/uploaded-<start of the fingerprint>.crt` and `.key`.
const UPLOADED_PREFIX: &str = "uploaded-";

/// Why a certificate is not taken: a code for the panel to explain and the
/// text for everyone else.
#[derive(Debug)]
pub struct CertificateRefusal {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for CertificateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CertificateRefusal {}

fn refuse(code: &'static str, message: impl Into<String>) -> CertificateRefusal {
    CertificateRefusal { code, message: message.into() }
}

/// Where the served certificate is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateOrigin {
    /// Made by Veer.
    Generated,
    /// Uploaded in the panel.
    Uploaded,
    /// Files someone else keeps up to date, named in config.json.
    Files,
}

impl CertificateOrigin {
    pub fn name(self) -> &'static str {
        match self {
            CertificateOrigin::Generated => "generated",
            CertificateOrigin::Uploaded => "uploaded",
            CertificateOrigin::Files => "files",
        }
    }
}

/// The origin of what `panel` serves.
pub fn certificate_origin(panel: &PanelTls, base_dir: &str) -> CertificateOrigin {
    match panel.served() {
        ServedCertificate::SelfSigned { .. } => CertificateOrigin::Generated,
        ServedCertificate::Files(source) if uploaded_file(base_dir, &source.cert_file) => CertificateOrigin::Uploaded,
        ServedCertificate::Files(_) => CertificateOrigin::Files,
    }
}

/// Whether `path` is one [`install_certificate`] wrote.
fn uploaded_file(base_dir: &str, path: &str) -> bool {
    let prefix = resolve_panel_tls_path(base_dir, &format!("{PANEL_TLS_DIR_NAME}/{UPLOADED_PREFIX}"));
    veer_gocompat::filepath::clean(path).starts_with(&veer_gocompat::filepath::clean(&prefix))
}

/// What is worth knowing about a certificate that works, by code:
/// `expired`, `not_yet_valid`, `expires_soon`, `p256_key`, `p256_issuer`,
/// `chain_order`.
pub fn certificate_warnings(pair: &KeyPair, now: i64) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    if now >= pair.leaf.not_after {
        warnings.push("expired");
    } else if now < pair.leaf.not_before {
        warnings.push("not_yet_valid");
    } else if pair.leaf.not_after - now < EXPIRES_SOON_SECONDS {
        warnings.push("expires_soon");
    }
    let (own, issuer) = p256_chain_notes(pair);
    if own {
        warnings.push("p256_key");
    }
    if issuer {
        warnings.push("p256_issuer");
    }
    if !chain_in_order(pair) {
        warnings.push("chain_order");
    }
    warnings
}

/// Whether each certificate of the chain is followed by its issuer's.
fn chain_in_order(pair: &KeyPair) -> bool {
    let chain: Vec<_> = pair.chain.iter().map(|der| x509::parse_certificate(der)).collect();
    chain.windows(2).all(|two| matches!((&two[0], &two[1]), (Ok(one), Ok(next)) if one.issuer_der == next.subject_der))
}

/// The chain as PEM: what a client downloads to trust or pin it. Never the
/// key.
pub fn certificate_chain_pem(pair: &KeyPair) -> Vec<u8> {
    pair.chain.iter().flat_map(|der| crate::plugin_package_cli::keys::pem_encode("CERTIFICATE", der)).collect()
}

/// Reads a certificate chain and its key for the panel, and refuses what a
/// browser could not use: another key's, expired, not for servers.
pub fn check_certificate(cert_pem: &[u8], key_pem: &[u8], now: i64) -> std::result::Result<KeyPair, CertificateRefusal> {
    if cert_pem.len() > PANEL_PEM_MAX_BYTES || key_pem.len() > PANEL_PEM_MAX_BYTES {
        return Err(refuse("too_large", "the certificate or key is larger than 256 KB"));
    }
    let text = String::from_utf8_lossy(key_pem);
    if text.contains("BEGIN ENCRYPTED PRIVATE KEY") || text.contains("Proc-Type: 4,ENCRYPTED") {
        return Err(refuse("key_encrypted", "the private key is protected with a passphrase: remove it first"));
    }
    let pair = x509::x509_key_pair(cert_pem, key_pem).map_err(|err| {
        let message = format!("{err:#}");
        let code = match message.as_str() {
            text if text.contains("may have been switched") || text.contains("certificate rather than a key") => "switched",
            text if text.contains("certificate input") || text.starts_with("x509:") => "certificate_pem",
            text if text.contains("does not match") => "key_mismatch",
            text if text.contains("key input") => "key_pem",
            text if text.contains("parse private key") => "key_unsupported",
            _ => "invalid",
        };
        refuse(code, message)
    })?;
    for der in pair.chain.iter().skip(1) {
        x509::parse_certificate(der).map_err(|err| refuse("certificate_pem", format!("a certificate of the chain: {err:#}")))?;
    }
    if now >= pair.leaf.not_after {
        return Err(refuse("expired", format!("the certificate expired on {}", GoTime::unix(pair.leaf.not_after, 0).utc().format_rfc3339())));
    }
    if now < pair.leaf.not_before {
        return Err(refuse("not_yet_valid", format!("the certificate is valid from {}", GoTime::unix(pair.leaf.not_before, 0).utc().format_rfc3339())));
    }
    if !pair.leaf.for_servers {
        return Err(refuse("not_for_servers", "the certificate is not for servers (no serverAuth in its extended key usage)"));
    }
    if pair.leaf.dns_names.is_empty() && pair.leaf.ip_addresses.is_empty() {
        return Err(refuse("no_names", "the certificate names no host or address (no subject alternative names), so no browser accepts it"));
    }
    Ok(pair)
}

/// The files of the installation a certificate change touches.
pub struct CertificateStore<'a> {
    pub base_dir: &'a str,
    pub config_path: &'a str,
}

impl CertificateStore<'_> {
    /// Takes a checked pair into use: writes it, names it in config.json,
    /// serves it. Files uploaded before go.
    pub fn install(&self, panel: &PanelTls, cert_pem: &[u8], key_pem: &[u8]) -> Result<KeyPair> {
        let pair = check_certificate(cert_pem, key_pem, GoTime::now().unix_sec())?;
        let fingerprint = panel_certificate_fingerprint(&pair.chain[0]).replace(':', "").to_ascii_lowercase();
        let name = format!("{PANEL_TLS_DIR_NAME}/{UPLOADED_PREFIX}{}", &fingerprint[..16]);
        let (cert_name, key_name) = (format!("{name}.crt"), format!("{name}.key"));
        let (cert_file, key_file) = (resolve_panel_tls_path(self.base_dir, &cert_name), resolve_panel_tls_path(self.base_dir, &key_name));
        let dir = resolve_panel_tls_path(self.base_dir, PANEL_TLS_DIR_NAME);
        veer_gocompat::os::mkdir_all(&dir, 0o700).map_err(|err| anyhow!("create {dir}: {err}"))?;
        write_panel_tls_file(&key_file, key_pem, 0o600)?;
        write_panel_tls_file(&cert_file, cert_pem, 0o644)?;
        let source = std::sync::Arc::new(ReloadingPanelCertificate::new(&cert_file, &key_file, std::sync::Arc::new(GoTime::now)));
        source.load()?;
        self.name_in_config(Some((&cert_name, &key_name)))?;
        panel.serve(ServedCertificate::Files(source));
        self.remove_uploaded_except(&[&cert_file, &key_file]);
        veer_gocompat::log::printf!("web TLS: serving the uploaded certificate {cert_file} (sha256 {})", panel_certificate_fingerprint(&pair.chain[0]));
        Ok(pair)
    }

    /// Serves a certificate Veer made: a new one with `renew`, else the one
    /// it has while that is valid.
    pub fn use_self_signed(&self, panel: &PanelTls, cfg: &Config, renew: bool) -> Result<KeyPair> {
        let (cert_path, key_path) = panel_tls_paths(self.base_dir);
        let (names, now) = (panel_certificate_names(Some(cfg)), GoTime::now());
        let pair = if renew {
            write_self_signed_panel_certificate(&cert_path, &key_path, &names, &now)?
        } else {
            load_or_create_self_signed_panel_certificate(&cert_path, &key_path, &names, &now)?.0
        };
        self.name_in_config(None)?;
        panel.serve(ServedCertificate::SelfSigned { cert_path: cert_path.clone(), pair: Box::new(pair.clone()) });
        self.remove_uploaded_except(&[]);
        veer_gocompat::log::printf!("web TLS: serving the self-signed certificate {cert_path} (sha256 {})", panel_certificate_fingerprint(&pair.chain[0]));
        Ok(pair)
    }

    /// Puts the files into config.json or, with None, takes them out;
    /// nothing is written when they are as they should be.
    fn name_in_config(&self, files: Option<(&str, &str)>) -> Result<()> {
        let doc = ConfigDocument::read(self.config_path)?;
        let before = doc.data.clone();
        let doc = match files {
            Some((cert, key)) => {
                let quoted = |text: &str| veer_gocompat::json::marshal(&text.to_string());
                doc.with("web_tls_cert_file", &quoted(cert)?)?.with("web_tls_key_file", &quoted(key)?)?
            }
            None => doc.without("web_tls_cert_file")?.without("web_tls_key_file")?,
        };
        if doc.data == before {
            return Ok(());
        }
        load_config_data(&doc.data)?;
        crate::plugin_repository::write_plugin_package_file_atomic(self.config_path, &doc.data, true, 0o600)
            .map_err(|err| anyhow!("write {}: {err:#}", self.config_path))
    }

    fn remove_uploaded_except(&self, keep: &[&str]) {
        let dir = resolve_panel_tls_path(self.base_dir, PANEL_TLS_DIR_NAME);
        let Ok(entries) = std::fs::read_dir(&dir) else { return };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = veer_gocompat::filepath::join(&[&dir, &name]);
            let ours = name.starts_with(UPLOADED_PREFIX) && (name.ends_with(".crt") || name.ends_with(".key"));
            if ours && !keep.contains(&path.as_str()) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

#[cfg(test)]
mod tests;
