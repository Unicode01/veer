//! Port of internal/store/db_sites.go. List queries: Go returns a nil
//! slice when there are no rows.

use anyhow::Result;

use crate::db::bool_to_int;
use crate::sql::{query_row, query_rows, GoRow, RuleStore};
use crate::types::Site;

const SITE_SELECT: &str = "SELECT id, domain, listen_ip, listen_iface, backend_ip, backend_source_ip, backend_http, backend_https, quic, tag, enabled, transparent FROM sites";

fn scan_site(row: &GoRow<'_>) -> Result<Site> {
    Ok(Site {
        id: row.int64(0)?,
        domain: row.string(1)?,
        listen_ip: row.string(2)?,
        listen_iface: row.string(3)?,
        backend_ip: row.string(4)?,
        backend_source_ip: row.string(5)?,
        backend_http: row.int(6)?,
        backend_https: row.int(7)?,
        quic: row.int(8)? != 0,
        tag: row.string(9)?,
        enabled: row.int(10)? != 0,
        transparent: row.int(11)? != 0,
    })
}

/// Go `AddSite`; returns the new id.
pub fn add_site(db: &dyn RuleStore, s: &Site) -> Result<i64> {
    let res = db.exec(
        "INSERT INTO sites (domain, listen_ip, listen_iface, backend_ip, backend_source_ip, backend_http, backend_https, quic, tag, enabled, transparent)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            &s.domain,
            &s.listen_ip,
            &s.listen_iface,
            &s.backend_ip,
            &s.backend_source_ip,
            &s.backend_http,
            &s.backend_https,
            &bool_to_int(s.quic),
            &s.tag,
            &bool_to_int(s.enabled),
            &bool_to_int(s.transparent),
        ],
    )?;
    Ok(res.last_insert_id)
}

/// Go `UpdateSite`.
pub fn update_site(db: &dyn RuleStore, s: &Site) -> Result<()> {
    db.exec(
        "UPDATE sites SET domain=?, listen_ip=?, listen_iface=?, backend_ip=?, backend_source_ip=?, backend_http=?, backend_https=?, quic=?, tag=?, enabled=?, transparent=? WHERE id=?",
        &[
            &s.domain,
            &s.listen_ip,
            &s.listen_iface,
            &s.backend_ip,
            &s.backend_source_ip,
            &s.backend_http,
            &s.backend_https,
            &bool_to_int(s.quic),
            &s.tag,
            &bool_to_int(s.enabled),
            &bool_to_int(s.transparent),
            &s.id,
        ],
    )?;
    Ok(())
}

/// Go `DeleteSite`.
pub fn delete_site(db: &dyn RuleStore, id: i64) -> Result<()> {
    db.exec("DELETE FROM sites WHERE id = ?", &[&id])?;
    Ok(())
}

/// Go `GetSites`.
pub fn get_sites(db: &dyn RuleStore) -> Result<Vec<Site>> {
    query_rows(db, SITE_SELECT, &[], scan_site)
}

/// Go `GetEnabledSites`.
pub fn get_enabled_sites(db: &dyn RuleStore) -> Result<Vec<Site>> {
    query_rows(db, &format!("{SITE_SELECT} WHERE enabled = 1"), &[], scan_site)
}

/// Go `CountEnabledSites`.
pub fn count_enabled_sites(db: &dyn RuleStore) -> Result<i64> {
    query_row(db, "SELECT COUNT(*) FROM sites WHERE enabled = 1", &[], |row| row.int(0))
}

/// Go `GetSite`; a missing id is `ErrNoRows`.
pub fn get_site(db: &dyn RuleStore, id: i64) -> Result<Site> {
    query_row(db, &format!("{SITE_SELECT} WHERE id = ?"), &[&id], scan_site)
}

/// Go `SetSiteEnabled`.
pub fn set_site_enabled(db: &dyn RuleStore, id: i64, enabled: bool) -> Result<()> {
    db.exec("UPDATE sites SET enabled=? WHERE id=?", &[&bool_to_int(enabled), &id])?;
    Ok(())
}
