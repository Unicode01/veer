//! Port of internal/app/plugin_host_environment_linux.go and
//! plugin_host_environment_other.go: the kernel release plugins are
//! checked against.

/// Go `currentPluginKernelRelease`: `uname -r` up to its first NUL,
/// trimmed.
#[cfg(target_os = "linux")]
pub fn current_plugin_kernel_release() -> String {
    let uname = rustix::system::uname();
    let raw = uname.release().to_bytes();
    crate::config::go_trim_space(&String::from_utf8_lossy(raw)).to_string()
}

/// Go `currentPluginKernelRelease` off Linux: empty.
#[cfg(not(target_os = "linux"))]
pub fn current_plugin_kernel_release() -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    #[test]
    fn kernel_release_is_trimmed() {
        let release = super::current_plugin_kernel_release();
        assert_eq!(release, release.trim());
        assert_eq!(release.is_empty(), !cfg!(target_os = "linux"));
    }
}
