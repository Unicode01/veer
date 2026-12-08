//! Port of internal/hotrestart (preserve_linux.go, preserve_other.go).

/// Go `ShouldPreserveOnClose`: on Linux, whether the hot-restart marker file
/// exists, i.e. whether a closing runtime must leave its kernel state in
/// place for the next process. Never on other systems.
#[cfg(target_os = "linux")]
pub fn should_preserve_on_close(marker_path: &str) -> bool {
    if marker_path.trim().is_empty() {
        return false;
    }
    std::fs::metadata(marker_path).is_ok()
}

/// Go `ShouldPreserveOnClose` on other systems: never.
#[cfg(not(target_os = "linux"))]
pub fn should_preserve_on_close(_marker_path: &str) -> bool {
    false
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn preserve_follows_the_marker_file() {
        assert!(!should_preserve_on_close(""));
        assert!(!should_preserve_on_close("  "));
        let marker = std::env::temp_dir().join(format!("veer-sys-hotrestart-{}", std::process::id()));
        let marker = marker.to_string_lossy().into_owned();
        assert!(!should_preserve_on_close(&marker));
        std::fs::write(&marker, b"").unwrap();
        assert!(should_preserve_on_close(&marker));
        std::fs::remove_file(&marker).unwrap();
    }
}
