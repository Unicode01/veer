//! Go `log` package output with the standard logger's flags (LstdFlags):
//! `YYYY/MM/DD HH:MM:SS message\n` on stderr in local time, a newline
//! added only when the message lacks one, one write per line.
//!
//! Port of log/log.go (Printf, Print, Println, Fatal*, formatHeader).
//!
//! ```
//! use veer_gocompat::log;
//! log::printf!("load config: {}", "missing web_token");
//! ```
//!
//! `printf!` takes Rust format syntax; convert Go verbs with the helpers
//! in [`crate::fmt`] (`%q` -> `fmt::quote`, `%v` of floats -> `fmt::v_float`,
//! `%v` of durations -> `GoDuration::go_string`). `print!` and `println!`
//! take a ready message (Go's Print/Println spacing rules are the
//! caller's).

use std::io::Write;
use std::sync::Mutex;

use crate::time::GoTime;

static OUTPUT_LOCK: Mutex<()> = Mutex::new(());

/// Go `formatHeader` with LstdFlags: "2009/01/23 01:23:23 ".
pub fn format_header(t: &GoTime) -> String {
    let (y, m, d, hh, mm, ss) = t.fields();
    format!("{y:04}/{m:02}/{d:02} {hh:02}:{mm:02}:{ss:02} ")
}

/// Builds the line Go's logger writes for `msg` at time `t`.
pub fn format_line(t: &GoTime, msg: &str) -> Vec<u8> {
    let mut line = format_header(t).into_bytes();
    line.extend_from_slice(msg.as_bytes());
    if !msg.ends_with('\n') {
        line.push(b'\n');
    }
    line
}

/// Writes one log line (Go `log.Output`). Write errors are ignored like
/// Go's standard logger callers do.
pub fn output(msg: &str) {
    let line = format_line(&GoTime::now().local(), msg);
    let _guard = OUTPUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(&line);
}

/// Writes the line and exits with status 1 (Go `log.Fatal*`).
pub fn fatal(msg: &str) -> ! {
    output(msg);
    std::process::exit(1);
}

/// Go `log.Printf`.
#[macro_export]
macro_rules! __go_log_printf {
    ($($arg:tt)*) => { $crate::log::output(&::std::format!($($arg)*)) };
}

/// Go `log.Print` (message already formatted).
#[macro_export]
macro_rules! __go_log_print {
    ($($arg:tt)*) => { $crate::log::output(&::std::format!($($arg)*)) };
}

/// Go `log.Println`: the message plus a newline (the logger adds no
/// second one).
#[macro_export]
macro_rules! __go_log_println {
    ($($arg:tt)*) => {{
        let mut msg = ::std::format!($($arg)*);
        msg.push('\n');
        $crate::log::output(&msg)
    }};
}

/// Go `log.Fatalf`: logs and exits with status 1.
#[macro_export]
macro_rules! __go_log_fatalf {
    ($($arg:tt)*) => { $crate::log::fatal(&::std::format!($($arg)*)) };
}

/// Go `log.Fatal`.
#[macro_export]
macro_rules! __go_log_fatal {
    ($($arg:tt)*) => { $crate::log::fatal(&::std::format!($($arg)*)) };
}

/// Go `log.Fatalln`.
#[macro_export]
macro_rules! __go_log_fatalln {
    ($($arg:tt)*) => {{
        let mut msg = ::std::format!($($arg)*);
        msg.push('\n');
        $crate::log::fatal(&msg)
    }};
}

pub use crate::__go_log_fatal as fatal;
pub use crate::__go_log_fatalf as fatalf;
pub use crate::__go_log_fatalln as fatalln;
pub use crate::__go_log_print as print;
pub use crate::__go_log_printf as printf;
pub use crate::__go_log_println as println;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::Location;

    #[test]
    fn header_and_newline() {
        let t = GoTime::date(2009, 1, 23, 1, 23, 23, 5, Location::Utc);
        assert_eq!(format_header(&t), "2009/01/23 01:23:23 ");
        assert_eq!(format_line(&t, "hello"), b"2009/01/23 01:23:23 hello\n");
        assert_eq!(format_line(&t, "hello\n"), b"2009/01/23 01:23:23 hello\n");
        assert_eq!(format_line(&t, ""), b"2009/01/23 01:23:23 \n");
    }
}
