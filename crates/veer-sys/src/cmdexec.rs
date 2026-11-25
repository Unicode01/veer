//! Go `os/exec` behaviour that ipcmd and tproxysetup rely on:
//! `exec.Command(name, args...).CombinedOutput()` and `exec.LookPath`.
//!
//! RIIR-NEEDS: Go standard-library behaviour; could move to veer-gocompat.

use std::path::Path;

/// What Go's `CombinedOutput` returns: the output, and the error (nil on
/// success).
#[derive(Debug, Default)]
pub struct CommandResult {
    pub output: Vec<u8>,
    pub error: Option<anyhow::Error>,
}

impl CommandResult {
    pub fn ok(output: impl Into<Vec<u8>>) -> CommandResult {
        CommandResult { output: output.into(), error: None }
    }

    pub fn err(output: impl Into<Vec<u8>>, error: anyhow::Error) -> CommandResult {
        CommandResult { output: output.into(), error: Some(error) }
    }
}

/// Go `strings.TrimSpace`. Rust's `trim` drops the same characters (the
/// Unicode White_Space set Go's `unicode.IsSpace` uses).
pub fn trim_space(s: &str) -> &str {
    s.trim()
}

/// Go `exec.Command(name, args...).CombinedOutput()`: stdin from the null
/// device, stdout and stderr into one pipe, so the output keeps the order
/// the command wrote it in.
pub fn combined_output(name: &str, args: &[String]) -> CommandResult {
    let (mut reader, writer) = match std::io::pipe() {
        Ok(pipe) => pipe,
        Err(err) => return CommandResult::err(Vec::new(), anyhow::anyhow!("{}", io_text(&err))),
    };
    let writer_err = match writer.try_clone() {
        Ok(w) => w,
        Err(err) => return CommandResult::err(Vec::new(), anyhow::anyhow!("{}", io_text(&err))),
    };
    let mut cmd = std::process::Command::new(name);
    cmd.args(args).stdin(std::process::Stdio::null()).stdout(writer).stderr(writer_err);
    let child = cmd.spawn();
    // The command holds the write ends until it is dropped; drop it so the
    // read below ends when the child exits.
    drop(cmd);
    let mut child = match child {
        Ok(child) => child,
        Err(err) => return CommandResult::err(Vec::new(), anyhow::anyhow!("fork/exec {name}: {}", io_text(&err))),
    };
    let mut output = Vec::new();
    let _ = std::io::Read::read_to_end(&mut reader, &mut output);
    match child.wait() {
        Ok(status) if status.success() => CommandResult::ok(output),
        Ok(status) => CommandResult::err(output, anyhow::anyhow!("{}", exit_status_text(&status))),
        Err(err) => CommandResult::err(output, anyhow::anyhow!("wait: {}", io_text(&err))),
    }
}

/// The text Go prints for an OS error: Go's errno table on Unix.
pub fn io_text(err: &std::io::Error) -> String {
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        return crate::errno::errno_text(code);
    }
    err.to_string()
}

/// Go `(*os.ProcessState).String()` of a failed command, the text of its
/// `*exec.ExitError`: "exit status N", or "signal: NAME" with
/// " (core dumped)".
pub fn exit_status_text(status: &std::process::ExitStatus) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            let mut text = format!("signal: {}", signal_name(sig));
            if status.core_dumped() {
                text.push_str(" (core dumped)");
            }
            return text;
        }
    }
    match status.code() {
        Some(code) => format!("exit status {code}"),
        None => "exit status -1".to_string(),
    }
}

/// Go `syscall.Signal.String()` on Linux.
#[cfg(unix)]
fn signal_name(sig: i32) -> String {
    let name = match sig {
        1 => "hangup",
        2 => "interrupt",
        3 => "quit",
        4 => "illegal instruction",
        5 => "trace/breakpoint trap",
        6 => "aborted",
        7 => "bus error",
        8 => "floating point exception",
        9 => "killed",
        10 => "user defined signal 1",
        11 => "segmentation fault",
        12 => "user defined signal 2",
        13 => "broken pipe",
        14 => "alarm clock",
        15 => "terminated",
        16 => "stack fault",
        17 => "child exited",
        18 => "continued",
        19 => "stopped (signal)",
        20 => "stopped",
        21 => "stopped (tty input)",
        22 => "stopped (tty output)",
        23 => "urgent I/O condition",
        24 => "CPU time limit exceeded",
        25 => "file size limit exceeded",
        26 => "virtual timer expired",
        27 => "profiling timer expired",
        28 => "window changed",
        29 => "I/O possible",
        30 => "power failure",
        31 => "bad system call",
        _ => return format!("signal {sig}"),
    };
    name.to_string()
}

/// Go `exec.LookPath(name)` for a name without a path separator: the first
/// executable regular file named `name` in $PATH. Like Go, an entry found
/// through a relative PATH directory is refused (exec.ErrDot).
pub fn look_path(name: &str) -> Option<String> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let dir = if dir.as_os_str().is_empty() { Path::new(".").to_path_buf() } else { dir };
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            if !candidate.is_absolute() {
                return None;
            }
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => !meta.is_dir() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| !meta.is_dir())
}

/// Go `errors.Join(errs...).Error()`: the texts on separate lines.
pub fn join_errors(errs: &[anyhow::Error]) -> String {
    errs.iter().map(|e| format!("{e:#}")).collect::<Vec<_>>().join("\n")
}

/// Go's `commandBaseName` (ipcmd and tproxysetup): the last path element,
/// with either slash.
pub fn command_base_name(name: &str) -> String {
    let name = trim_space(name);
    if name.is_empty() {
        return String::new();
    }
    let name = name.replace('\\', "/");
    match name.rfind('/') {
        Some(idx) => name[idx + 1..].to_string(),
        None => name,
    }
}

/// Go's `resolveCommand` (ipcmd and tproxysetup).
pub fn resolve_command(name: &str) -> anyhow::Result<String> {
    let name = trim_space(name);
    if name.is_empty() {
        return Err(anyhow::anyhow!("empty command candidate"));
    }
    if name.contains(['/', '\\']) {
        return match std::fs::metadata(name) {
            Ok(meta) if !meta.is_dir() => Ok(name.to_string()),
            _ => Err(anyhow::anyhow!("{name} not found")),
        };
    }
    look_path(name).ok_or_else(|| anyhow::anyhow!("{name} not found in PATH"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_names_take_either_slash() {
        assert_eq!(command_base_name(" /usr/sbin/ip "), "ip");
        assert_eq!(command_base_name("C:\\tools\\ip-good"), "ip-good");
        assert_eq!(command_base_name("ip"), "ip");
        assert_eq!(command_base_name("  "), "");
    }

    #[test]
    fn resolve_reports_like_go() {
        assert_eq!(resolve_command(" ").unwrap_err().to_string(), "empty command candidate");
        assert_eq!(resolve_command("/no/such/veer-ip").unwrap_err().to_string(), "/no/such/veer-ip not found");
        assert_eq!(resolve_command("veer-no-such-command-x").unwrap_err().to_string(), "veer-no-such-command-x not found in PATH");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn combined_output_keeps_both_streams_and_the_exit_status() {
        let args = vec!["-c".to_string(), "echo out; echo err 1>&2; exit 3".to_string()];
        let result = combined_output("/bin/sh", &args);
        assert_eq!(result.output, b"out\nerr\n");
        assert_eq!(result.error.unwrap().to_string(), "exit status 3");
        let result = combined_output("/no/such/binary", &[]);
        assert_eq!(result.error.unwrap().to_string(), "fork/exec /no/such/binary: no such file or directory");
        let args = vec!["-c".to_string(), "kill -9 $$".to_string()];
        assert_eq!(combined_output("/bin/sh", &args).error.unwrap().to_string(), "signal: killed");
    }
}
