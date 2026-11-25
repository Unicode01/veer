//! Go's `log.Printf` with the default flags: `YYYY/MM/DD HH:MM:SS message`
//! in local time on stderr, one write per line.

use std::io::Write;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static LOG_LOCK: Mutex<()> = Mutex::new(());

/// Writes message as one Go `log` line (a newline is added unless message
/// ends in one).
pub(crate) fn log_line(message: &str) {
    let mut line = timestamp_prefix();
    line.push_str(message);
    if !message.ends_with('\n') {
        line.push('\n');
    }
    let _guard = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = std::io::stderr().write_all(line.as_bytes());
}

fn timestamp_prefix() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (year, month, day, hour, minute, second) = local_time(secs);
    format!("{year:04}/{month:02}/{day:02} {hour:02}:{minute:02}:{second:02} ")
}

#[cfg(unix)]
fn local_time(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let t = secs as libc::time_t;
    // SAFETY: localtime_r writes only into tm, which lives on this stack.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the duration of the call.
    let ok = unsafe { !libc::localtime_r(&t, &mut tm).is_null() };
    if !ok {
        return utc_time(secs);
    }
    (
        i64::from(tm.tm_year) + 1900,
        i64::from(tm.tm_mon) + 1,
        i64::from(tm.tm_mday),
        i64::from(tm.tm_hour),
        i64::from(tm.tm_min),
        i64::from(tm.tm_sec),
    )
}

#[cfg(not(unix))]
fn local_time(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    utc_time(secs)
}

/// Civil date and time of a Unix timestamp in UTC.
fn utc_time(secs: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    #[test]
    fn utc_time_is_civil() {
        assert_eq!(super::utc_time(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(super::utc_time(1_800_000_000), (2027, 1, 15, 8, 0, 0));
        assert_eq!(super::utc_time(951_782_400), (2000, 2, 29, 0, 0, 0));
    }
}
