//! Test helpers shared by the integration tests (Go `t.TempDir()`).

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use veer_store::{init_db, Db};

/// A directory removed when dropped, like Go's `t.TempDir()`.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!("veer-store-test-{}-{nanos}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        TempDir(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// `filepath.Join(dir, name)` as the string `InitDB` takes.
    pub fn join(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `InitDB(filepath.Join(t.TempDir(), name))`; keep the TempDir alive.
pub fn open_db(name: &str) -> (TempDir, Db) {
    let dir = TempDir::new();
    let db = init_db(&dir.join(name)).expect("InitDB");
    (dir, db)
}

/// Milliseconds since the epoch (Go `time.Now().UnixMilli()`).
pub fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

/// Go `time.Now().UTC().Format(time.RFC3339Nano)` is only used as an
/// opaque non-empty string by these tests.
pub fn now_rfc3339() -> String {
    "2026-11-25T10:20:30.123456789Z".to_string()
}
