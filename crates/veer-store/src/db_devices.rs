//! The terminal table's rows (docs/DEVICES.md 3.3): one per device, by MAC
//! address. Not in Go. Counters are unsigned 64-bit values kept in SQLite's
//! signed integers (the bit pattern round-trips).

use std::collections::BTreeMap;

use anyhow::Result;

use crate::db::bool_to_int;
use crate::sql::{query_rows, Db, GoRow, RuleStore};

/// One row of `devices`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceRecord {
    /// Lowercase `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
    /// The device's index in the dataplane's terminal table.
    pub device_index: i64,
    pub upload_kbps: i64,
    pub download_kbps: i64,
    pub blocked: bool,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub upload_packets: u64,
    pub download_packets: u64,
    pub upload_dropped: u64,
    pub download_dropped: u64,
    /// RFC 3339, UTC.
    pub first_seen: String,
    pub last_seen: String,
}

const DEVICE_COLUMNS: &str = "mac, device_index, upload_kbps, download_kbps, blocked, upload_bytes, download_bytes, upload_packets, download_packets, upload_dropped, download_dropped, first_seen, last_seen";

fn scan_device(row: &GoRow<'_>) -> Result<DeviceRecord> {
    Ok(DeviceRecord {
        mac: row.string(0)?,
        device_index: row.int64(1)?,
        upload_kbps: row.int64(2)?,
        download_kbps: row.int64(3)?,
        blocked: row.int(4)? != 0,
        upload_bytes: row.int64(5)? as u64,
        download_bytes: row.int64(6)? as u64,
        upload_packets: row.int64(7)? as u64,
        download_packets: row.int64(8)? as u64,
        upload_dropped: row.int64(9)? as u64,
        download_dropped: row.int64(10)? as u64,
        first_seen: row.string(11)?,
        last_seen: row.string(12)?,
    })
}

/// Every stored device, by MAC.
pub fn get_devices(db: &dyn RuleStore) -> Result<Vec<DeviceRecord>> {
    query_rows(db, &format!("SELECT {DEVICE_COLUMNS} FROM devices ORDER BY mac"), &[], scan_device)
}

/// Writes one device, replacing the stored row of its MAC.
pub fn upsert_device(db: &dyn RuleStore, item: &DeviceRecord) -> Result<()> {
    db.exec(
        &format!("INSERT OR REPLACE INTO devices ({DEVICE_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
        &[
            &item.mac,
            &item.device_index,
            &item.upload_kbps,
            &item.download_kbps,
            &bool_to_int(item.blocked),
            &(item.upload_bytes as i64),
            &(item.download_bytes as i64),
            &(item.upload_packets as i64),
            &(item.download_packets as i64),
            &(item.upload_dropped as i64),
            &(item.download_dropped as i64),
            &item.first_seen,
            &item.last_seen,
        ],
    )?;
    Ok(())
}

/// Deletes the stored rows of `macs`; how many there were.
pub fn delete_devices(db: &Db, macs: &[String]) -> Result<usize> {
    if macs.is_empty() {
        return Ok(0);
    }
    let tx = db.begin()?;
    let deleted = (|| -> Result<usize> {
        let mut count = 0;
        for mac in macs {
            count += tx.exec("DELETE FROM devices WHERE mac = ?", &[mac])?.rows_affected as usize;
        }
        Ok(count)
    })();
    match deleted {
        Ok(count) => {
            tx.commit()?;
            Ok(count)
        }
        Err(err) => {
            let _ = tx.rollback();
            Err(err)
        }
    }
}

/// A setting of the device list (`device_settings`), None when unset.
pub fn get_device_setting(db: &dyn RuleStore, name: &str) -> Result<Option<i64>> {
    let rows = query_rows(db, "SELECT value FROM device_settings WHERE name = ?", &[&name], |row| row.int64(0))?;
    Ok(rows.into_iter().next())
}

/// Writes a setting of the device list.
pub fn set_device_setting(db: &dyn RuleStore, name: &str, value: i64) -> Result<()> {
    db.exec("INSERT OR REPLACE INTO device_settings (name, value) VALUES (?, ?)", &[&name, &value])?;
    Ok(())
}

/// The names given to devices (`device_names`), by MAC address.
pub fn get_device_names(db: &dyn RuleStore) -> Result<BTreeMap<String, String>> {
    Ok(query_rows(db, "SELECT mac, name FROM device_names ORDER BY mac", &[], |row| Ok((row.string(0)?, row.string(1)?)))?.into_iter().collect())
}

/// Gives the device of `mac` a name; an empty one takes it back.
pub fn set_device_name(db: &dyn RuleStore, mac: &str, name: &str) -> Result<()> {
    if name.is_empty() {
        db.exec("DELETE FROM device_names WHERE mac = ?", &[&mac])?;
    } else {
        db.exec("INSERT OR REPLACE INTO device_names (mac, name) VALUES (?, ?)", &[&mac, &name])?;
    }
    Ok(())
}

/// Replaces every stored device with `items` in one transaction.
pub fn replace_devices(db: &Db, items: &[DeviceRecord]) -> Result<()> {
    let tx = db.begin()?;
    let written = (|| -> Result<()> {
        tx.exec("DELETE FROM devices", &[])?;
        for item in items {
            upsert_device(&tx, item)?;
        }
        Ok(())
    })();
    match written {
        Ok(()) => tx.commit(),
        Err(err) => {
            let _ = tx.rollback();
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(mac: &str, index: i64) -> DeviceRecord {
        DeviceRecord {
            mac: mac.into(),
            device_index: index,
            download_kbps: 10_000,
            upload_bytes: u64::MAX - 1,
            download_bytes: 7,
            first_seen: "2026-12-13T02:10:00Z".into(),
            last_seen: "2026-12-13T03:41:07Z".into(),
            ..Default::default()
        }
    }

    #[test]
    fn devices_round_trip_and_replace() {
        let dir = std::env::temp_dir().join(format!("veer-store-devices-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::db::init_db(&dir.join("forward.db").to_string_lossy()).unwrap();
        assert!(get_devices(&db).unwrap().is_empty());
        let a = record("aa:bb:cc:dd:ee:01", 1);
        let mut b = record("aa:bb:cc:dd:ee:02", 2);
        b.blocked = true;
        upsert_device(&db, &b).unwrap();
        upsert_device(&db, &a).unwrap();
        assert_eq!(get_devices(&db).unwrap(), vec![a.clone(), b.clone()]);
        b.upload_kbps = 500;
        upsert_device(&db, &b).unwrap();
        assert_eq!(get_devices(&db).unwrap()[1].upload_kbps, 500);
        let c = record("aa:bb:cc:dd:ee:03", 3);
        replace_devices(&db, std::slice::from_ref(&c)).unwrap();
        assert_eq!(get_devices(&db).unwrap(), vec![c.clone()]);
        upsert_device(&db, &a).unwrap();
        assert_eq!(delete_devices(&db, &[a.mac.clone(), "aa:bb:cc:dd:ee:09".into()]).unwrap(), 1);
        assert_eq!(delete_devices(&db, &[]).unwrap(), 0);
        assert_eq!(get_devices(&db).unwrap(), vec![c]);
        assert_eq!(get_device_setting(&db, "auto_cleanup_days").unwrap(), None);
        set_device_setting(&db, "auto_cleanup_days", 30).unwrap();
        set_device_setting(&db, "auto_cleanup_days", 0).unwrap();
        assert_eq!(get_device_setting(&db, "auto_cleanup_days").unwrap(), Some(0));
        // A name needs no record, and stays without one.
        set_device_name(&db, &a.mac, "NAS").unwrap();
        set_device_name(&db, &a.mac, "书房 NAS").unwrap();
        set_device_name(&db, "aa:bb:cc:dd:ee:09", "TV").unwrap();
        replace_devices(&db, &[]).unwrap();
        assert_eq!(get_device_names(&db).unwrap(), BTreeMap::from([(a.mac.clone(), "书房 NAS".into()), ("aa:bb:cc:dd:ee:09".into(), "TV".into())]));
        set_device_name(&db, &a.mac, "").unwrap();
        set_device_name(&db, &a.mac, "").unwrap();
        assert_eq!(get_device_names(&db).unwrap().len(), 1);
        db.close().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
