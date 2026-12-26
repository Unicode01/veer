//! An installation in a temporary directory: config, database with a rule
//! and an encrypted plugin secret, plugin data, the panel's certificate.

use veer_store::{Db, RuleStore};

use super::*;
use crate::plugin_control_runtime::test_support::TempDir;

pub const WEB_TOKEN: &str = "fixture-web-token-000001";

pub struct Install {
    /// Removed with this.
    pub _dir: TempDir,
    pub host: HostPaths,
    pub db: Option<Db>,
}

impl Install {
    /// `marker` is the rule's remark, the plugin secret and the content of
    /// the plugin files.
    pub fn new(marker: &str) -> Install {
        let dir = TempDir::new();
        let base = dir.0.to_string_lossy().into_owned();
        let config = format!("{{\n  \"web_port\": 8443,\n  \"api_key\": \"{WEB_TOKEN}\",\n  \"max_workers\": {},\n  \"plugins_dir\": \"plugins\"\n}}\n", marker.len());
        std::fs::write(dir.0.join("config.json"), config).unwrap();
        let host = HostPaths::new(&base, "config.json", "plugins").unwrap();
        std::fs::create_dir_all(&host.plugins_root).unwrap();
        let db = crate::db::init_db(&host.database).unwrap();
        db.exec("INSERT INTO rules (in_port, out_ip, out_port, remark) VALUES (41000, '192.0.2.10', 41000, ?)", &[&marker]).unwrap();
        let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
        let envelope = secrets.encrypt_json("demo", "settings", "default", "password", format!("\"{marker}\"").as_bytes()).unwrap();
        veer_store::add_plugin_record(
            &db,
            &veer_store::PluginRecord {
                plugin_id: "demo".into(),
                resource_id: "settings".into(),
                record_key: "default".into(),
                data_json: format!("{{\"password\":{},\"user\":\"u\"}}", String::from_utf8(envelope).unwrap()),
                enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        db.exec("INSERT INTO plugin_audit_logs (plugin_id, operation, actor, outcome, details_json) VALUES ('demo', 'x', 'test', ?, '{}')", &[&marker]).unwrap();
        for (name, data) in host.plugin_data() {
            std::fs::create_dir_all(std::path::Path::new(&data).join("demo")).unwrap();
            std::fs::write(std::path::Path::new(&data).join("demo").join(format!("{name}.txt")), marker).unwrap();
        }
        let staging = std::path::Path::new(&host.plugin_data()[1].1).join(PLUGIN_FILE_STAGING_DIRECTORY_NAME);
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("upload"), "half").unwrap();
        std::fs::create_dir_all(host.tls_dir()).unwrap();
        std::fs::write(paths::join(&host.tls_dir(), "panel.key"), format!("key {marker}")).unwrap();
        std::fs::write(paths::join(&host.tls_dir(), "panel.crt"), format!("cert {marker}")).unwrap();
        std::fs::write(paths::join(&host.tls_dir(), ".panel.crt.tmp-1"), "leftover").unwrap();
        Install { _dir: dir, host, db: Some(db) }
    }

    pub fn db(&self) -> &Db {
        self.db.as_ref().unwrap()
    }

    pub fn close(&mut self) {
        if let Some(db) = self.db.take() {
            db.close().unwrap();
        }
    }

    pub fn path(&self, name: &str) -> String {
        paths::join(&self.host.base_dir, name)
    }

    pub fn backup(&self, include_secrets: bool) -> (String, HostBackupResult) {
        let output = self.path(&format!("backup-{include_secrets}.tar.gz"));
        let info = HostBackupInfo { hostname: "fixture".into(), veer_version: "v0.7.0".into(), store: veer_store::ENGINE_NAME.into(), ..Default::default() };
        let result = create_host_backup(self.db(), &self.host, &HostBackupOptions { include_secrets, info }, &output).unwrap();
        (output, result)
    }

    /// The marker as the database, the secret and the plugin files have it.
    pub fn state(&self) -> (String, String, String, String) {
        let db = crate::db::init_db(&self.host.database).unwrap();
        let state = state_of(&db);
        db.close().unwrap();
        let read = |index: usize, name: &str| std::fs::read_to_string(paths::join(&self.host.plugin_data()[index].1, name)).unwrap_or_default();
        (state.0, state.1, read(0, "demo/blobs.txt"), read(1, "demo/files.txt"))
    }
}

/// The rule's remark and the plugin secret in the clear.
pub fn state_of(db: &Db) -> (String, String) {
    let remark = query_row(db, "SELECT remark FROM rules ORDER BY id LIMIT 1", &[], |row| row.string(0)).unwrap();
    let data = query_row(db, "SELECT data_json FROM plugin_records LIMIT 1", &[], |row| row.string(0)).unwrap();
    let mut record: BTreeMap<String, veer_gocompat::json::GoValue> = BTreeMap::new();
    veer_gocompat::json::unmarshal(data.as_bytes(), &mut record).unwrap();
    let value = veer_gocompat::json::marshal(&record["password"]).unwrap();
    let secrets = new_plugin_secret_store(Some(db)).unwrap().unwrap();
    let secret = match secrets.decrypt_json("demo", "settings", "default", "password", &value) {
        Ok((clear, _)) => String::from_utf8(clear).unwrap(),
        Err(_) => String::from_utf8(value).unwrap(),
    };
    (remark, secret.trim_matches('"').to_string())
}
