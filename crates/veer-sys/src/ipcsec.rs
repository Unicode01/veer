//! Port of internal/ipcsec (ipc_security_linux.go, ipc_security_other.go):
//! the daemon's control socket for its worker processes, in a private
//! directory next to the executable, and the peer check on its
//! connections.

use std::path::Path;

use anyhow::{anyhow, Result};

pub const CONTROL_SOCKET_DIR_NAME: &str = ".forward-run";
pub const CONTROL_SOCKET_FILE_NAME: &str = "forward-ctl.sock";

/// The listener [`prepare_secure_ipc_listener`] returns. Convert it with
/// `tokio::net::UnixListener::from_std` after `set_nonblocking(true)`.
#[cfg(unix)]
pub type IpcListener = std::os::unix::net::UnixListener;

/// No Unix-domain listener exists on this platform.
#[cfg(not(unix))]
pub enum IpcListener {}

use veer_gocompat::os::path_error;

fn quote(s: &str) -> String {
    veer_gocompat::fmt::quote(s)
}

fn socket_dir_of(exe_path: &str) -> String {
    // Go filepath.Join(filepath.Dir(exe), ...): a bare name has the
    // directory ".", which Join drops.
    match Path::new(exe_path).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(CONTROL_SOCKET_DIR_NAME).to_string_lossy().into_owned(),
        _ => CONTROL_SOCKET_DIR_NAME.to_string(),
    }
}

/// Go `PrepareSecureIPCListener(exePath)`: `<exe dir>/.forward-run` (0700,
/// mode forced on Linux), any stale socket removed, a fresh listener on
/// `forward-ctl.sock` (0600 on Linux). Returns the listener and its path.
pub fn prepare_secure_ipc_listener(exe_path: &str) -> Result<(IpcListener, String)> {
    let socket_dir = socket_dir_of(exe_path);
    create_private_dir(&socket_dir).map_err(|err| anyhow!("create control socket dir {}: {}", quote(&socket_dir), path_error("mkdir", &socket_dir, &err)))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|err| anyhow!("chmod control socket dir {}: {}", quote(&socket_dir), path_error("chmod", &socket_dir, &err)))?;
    }
    let sock_path = Path::new(&socket_dir).join(CONTROL_SOCKET_FILE_NAME).to_string_lossy().into_owned();
    let _ = std::fs::remove_file(&sock_path);
    listen(&sock_path)
}

#[cfg(unix)]
fn create_private_dir(dir: &str) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn listen(sock_path: &str) -> Result<(IpcListener, String)> {
    let ln = IpcListener::bind(sock_path)
        .map_err(|err| anyhow!("listen unix socket {}: listen unix {sock_path}: {}", quote(sock_path), crate::cmdexec::io_text(&err)))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600)) {
            drop(ln);
            let _ = std::fs::remove_file(sock_path);
            return Err(anyhow!("chmod control socket {}: {}", quote(sock_path), path_error("chmod", sock_path, &err)));
        }
    }
    Ok((ln, sock_path.to_string()))
}

#[cfg(not(unix))]
fn listen(sock_path: &str) -> Result<(IpcListener, String)> {
    Err(anyhow!("listen unix socket {}: unix domain sockets are not supported on this platform", quote(sock_path)))
}

/// Go `CleanupSecureIPCListener(sockPath)`: removes the socket and, when it
/// sits in `.forward-run`, the (then empty) directory.
pub fn cleanup_secure_ipc_listener(sock_path: &str) {
    if sock_path.trim().is_empty() {
        return;
    }
    let _ = std::fs::remove_file(sock_path);
    if let Some(dir) = Path::new(sock_path).parent() {
        if dir.file_name().is_some_and(|name| name == CONTROL_SOCKET_DIR_NAME) {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// The process at the other end of a connected Unix socket (SO_PEERCRED).
#[cfg(target_os = "linux")]
pub fn ipc_peer_pid<S: std::os::fd::AsFd>(conn: &S) -> Result<i64> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills a ucred of the given length.
    let rc = unsafe {
        libc::getsockopt(conn.as_fd().as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut libc::ucred as *mut libc::c_void, &mut len)
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return Err(anyhow!("read peer credentials: {}", crate::cmdexec::io_text(&err)));
    }
    Ok(cred.pid as i64)
}

/// Go `ValidateIPCPeerProcess(conn, expectedPID)`: the connected peer must
/// be the process `expected_pid` (SO_PEERCRED).
#[cfg(target_os = "linux")]
pub fn validate_ipc_peer_process<S: std::os::fd::AsFd>(conn: &S, expected_pid: i64) -> Result<()> {
    if expected_pid <= 0 {
        return Err(anyhow!("invalid expected pid {expected_pid}"));
    }
    let pid = ipc_peer_pid(conn)?;
    if pid != expected_pid {
        return Err(anyhow!("unexpected peer pid {pid}, want {expected_pid}"));
    }
    Ok(())
}

/// Go `ValidateIPCPeerProcess` on other systems: no check.
#[cfg(not(target_os = "linux"))]
pub fn validate_ipc_peer_process<S>(_conn: &S, _expected_pid: i64) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_removes_the_socket_and_its_directory() {
        let root = std::env::temp_dir().join(format!("veer-sys-ipcsec-{}", std::process::id()));
        let dir = root.join(CONTROL_SOCKET_DIR_NAME);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join(CONTROL_SOCKET_FILE_NAME);
        std::fs::write(&sock, b"").unwrap();
        cleanup_secure_ipc_listener(&sock.to_string_lossy());
        assert!(!dir.exists());
        cleanup_secure_ipc_listener(" ");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn listener_is_private_and_checks_its_peer() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("veer-sys-ipcsec-l-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let exe = root.join("veer").to_string_lossy().into_owned();
        let (ln, sock) = prepare_secure_ipc_listener(&exe).unwrap();
        assert_eq!(sock, root.join(".forward-run/forward-ctl.sock").to_string_lossy());
        let dir_mode = std::fs::metadata(root.join(".forward-run")).unwrap().permissions().mode() & 0o777;
        let sock_mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!((dir_mode, sock_mode), (0o700, 0o600));

        let client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let (server, _) = ln.accept().unwrap();
        let me = std::process::id() as i64;
        validate_ipc_peer_process(&server, me).unwrap();
        assert_eq!(validate_ipc_peer_process(&server, me + 1).unwrap_err().to_string(), format!("unexpected peer pid {me}, want {}", me + 1));
        assert_eq!(validate_ipc_peer_process(&server, 0).unwrap_err().to_string(), "invalid expected pid 0");
        drop((client, server));

        // A second prepare replaces the stale socket.
        drop(ln);
        let (_ln, sock2) = prepare_secure_ipc_listener(&exe).unwrap();
        assert_eq!(sock2, sock);
        cleanup_secure_ipc_listener(&sock);
        assert!(!root.join(".forward-run").exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
