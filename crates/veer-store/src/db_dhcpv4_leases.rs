//! The DHCPv4 leases kept across restarts (docs/DEVICES.md 6.6): one row
//! per lease, by bridge and client key. Not in Go.

use anyhow::Result;

use crate::sql::{query_rows, Db, GoRow, RuleStore};

/// One row of `dhcpv4_leases`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredDHCPv4Lease {
    pub bridge: String,
    /// The lease's client key as lowercase hex (option 61 need not be
    /// text).
    pub client_key: String,
    /// Lowercase `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    /// Unix seconds.
    pub expires_at: i64,
}

const DHCPV4_LEASE_COLUMNS: &str = "bridge, client_key, mac, ip, hostname, expires_at";

fn scan_dhcpv4_lease(row: &GoRow<'_>) -> Result<StoredDHCPv4Lease> {
    Ok(StoredDHCPv4Lease {
        bridge: row.string(0)?,
        client_key: row.string(1)?,
        mac: row.string(2)?,
        ip: row.string(3)?,
        hostname: row.string(4)?,
        expires_at: row.int64(5)?,
    })
}

/// Every stored lease, in the order they were written.
pub fn get_dhcpv4_leases(db: &dyn RuleStore) -> Result<Vec<StoredDHCPv4Lease>> {
    query_rows(db, &format!("SELECT {DHCPV4_LEASE_COLUMNS} FROM dhcpv4_leases ORDER BY rowid"), &[], scan_dhcpv4_lease)
}

/// Replaces every stored lease with `items` in one transaction.
pub fn replace_dhcpv4_leases(db: &Db, items: &[StoredDHCPv4Lease]) -> Result<()> {
    let tx = db.begin()?;
    let written = (|| -> Result<()> {
        tx.exec("DELETE FROM dhcpv4_leases", &[])?;
        for item in items {
            tx.exec(
                &format!("INSERT OR REPLACE INTO dhcpv4_leases ({DHCPV4_LEASE_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?)"),
                &[&item.bridge, &item.client_key, &item.mac, &item.ip, &item.hostname, &item.expires_at],
            )?;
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

    fn lease(bridge: &str, key: &str, ip: &str, expires_at: i64) -> StoredDHCPv4Lease {
        StoredDHCPv4Lease {
            bridge: bridge.into(),
            client_key: key.into(),
            mac: "aa:bb:cc:dd:ee:01".into(),
            ip: ip.into(),
            hostname: "laptop".into(),
            expires_at,
        }
    }

    #[test]
    fn dhcpv4_leases_round_trip_and_replace() {
        let dir = std::env::temp_dir().join(format!("veer-store-dhcpv4-leases-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = crate::db::init_db(&dir.join("forward.db").to_string_lossy()).unwrap();
        assert!(get_dhcpv4_leases(&db).unwrap().is_empty());
        let a = lease("br-lan", "69643a61", "192.168.1.50", 1_797_000_000);
        let b = lease("br-guest", "6d61633a", "192.168.2.50", 1_797_000_001);
        // The same bridge and client key twice: the later row wins.
        let a2 = StoredDHCPv4Lease { ip: "192.168.1.51".into(), ..a.clone() };
        replace_dhcpv4_leases(&db, &[a.clone(), b.clone(), a2.clone()]).unwrap();
        let got = get_dhcpv4_leases(&db).unwrap();
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got.contains(&a2) && got.contains(&b), "{got:?}");
        let c = lease("br-lan", "69643a62", "192.168.1.60", 1_797_000_002);
        replace_dhcpv4_leases(&db, std::slice::from_ref(&c)).unwrap();
        assert_eq!(get_dhcpv4_leases(&db).unwrap(), vec![c]);
        replace_dhcpv4_leases(&db, &[]).unwrap();
        assert!(get_dhcpv4_leases(&db).unwrap().is_empty());
        db.close().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
