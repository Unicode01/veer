//! Read-only states, and on Linux the watch: changes by `veer readonly`'s
//! writes and the end of a pause, nothing for other files.

use super::*;
use crate::api_read_only::{ReadOnlyRecord, ReadOnlyStatus};

fn status(active: bool, record: Option<ReadOnlyRecord>, error: &str) -> ReadOnlyStatus {
    ReadOnlyStatus { active, record, error: error.to_string() }
}

#[test]
fn states() {
    let on = ReadOnlyRecord { enabled: true, ..Default::default() };
    let paused = ReadOnlyRecord { enabled: true, paused_until: 2_000_000_000, ..Default::default() };
    let off = ReadOnlyRecord { enabled: false, paused_until: 2_000_000_000, ..Default::default() };
    for (status, want) in [
        (status(false, None, ""), ReadOnlyState { read_only: false, paused_until: 0 }),
        (status(true, Some(on), ""), ReadOnlyState { read_only: true, paused_until: 0 }),
        (status(false, Some(paused.clone()), ""), ReadOnlyState { read_only: false, paused_until: 2_000_000_000 }),
        // A pause that has ended.
        (status(true, Some(paused), ""), ReadOnlyState { read_only: true, paused_until: 0 }),
        (status(false, Some(off), ""), ReadOnlyState { read_only: false, paused_until: 0 }),
        (status(true, None, "not owned by the daemon's user"), ReadOnlyState { read_only: true, paused_until: 0 }),
    ] {
        assert_eq!(ReadOnlyState::of(&status), want, "{status:?}");
    }
    assert_eq!(read_only_state(None), ReadOnlyState::default());
}

#[cfg(target_os = "linux")]
#[test]
fn watch_follows_writes_and_pauses() {
    use std::sync::mpsc;
    use std::time::Duration;

    use crate::api_read_only::{write_read_only_file, ReadOnlyMode};

    let dir = std::env::temp_dir().join(format!("veer-readonly-watch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mode = ReadOnlyMode::in_dir(&dir.to_string_lossy());
    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let mut watcher = ReadOnlyWatcher::start(Arc::clone(&mode), Arc::new(move |state| tx.lock().unwrap().send(state).unwrap())).unwrap();
    let next = |what: &str| rx.recv_timeout(Duration::from_secs(3)).unwrap_or_else(|_| panic!("no change after {what}"));
    let now = veer_gocompat::time::GoTime::now().unix_sec();

    write_read_only_file(mode.path(), &ReadOnlyRecord { enabled: true, ..Default::default() }).unwrap();
    assert_eq!(next("on"), ReadOnlyState { read_only: true, paused_until: 0 });
    // The same state again, and other files: no change.
    write_read_only_file(mode.path(), &ReadOnlyRecord { enabled: true, changed_at: 1, ..Default::default() }).unwrap();
    std::fs::write(dir.join("other.json"), b"{}").unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(500)).is_err(), "a change without one");
    // A pause, and its end without a write.
    let until = now + 2;
    write_read_only_file(mode.path(), &ReadOnlyRecord { enabled: true, paused_until: until, ..Default::default() }).unwrap();
    assert_eq!(next("pause"), ReadOnlyState { read_only: false, paused_until: until });
    let ended = next("the pause's end");
    assert_eq!(ended, ReadOnlyState { read_only: true, paused_until: 0 });
    assert!(veer_gocompat::time::GoTime::now().unix_sec() >= until);
    write_read_only_file(mode.path(), &ReadOnlyRecord { enabled: false, ..Default::default() }).unwrap();
    assert_eq!(next("off"), ReadOnlyState { read_only: false, paused_until: 0 });
    // A file the daemon cannot trust keeps the API read-only.
    std::fs::write(dir.join("read-only.json"), b"not json").unwrap();
    assert_eq!(next("an invalid file"), ReadOnlyState { read_only: true, paused_until: 0 });
    std::fs::remove_file(dir.join("read-only.json")).unwrap();
    assert_eq!(next("removal"), ReadOnlyState { read_only: false, paused_until: 0 });
    watcher.close();
    let _ = std::fs::remove_dir_all(&dir);
}
