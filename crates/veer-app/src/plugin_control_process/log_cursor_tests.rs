//! `process.logs` cursors: offsets in a bounded log, characters split
//! across writes or by a drop, and the cursor text.

use super::*;

#[test]
fn reads_after_an_offset_and_holds_back_a_split_character() {
    let log = PluginProcessLog::default();
    assert_eq!(log.read_from(None), (String::new(), false, 0));
    log.write(b"hello ");
    assert_eq!(log.read_from(None), ("hello ".to_string(), false, 6));
    assert_eq!(log.read_from(Some(0)), ("hello ".to_string(), false, 6));
    assert_eq!(log.read_from(Some(6)), (String::new(), false, 6));
    // "ö" arrives in two writes: the first half waits for the second.
    log.write(b"w\xc3");
    assert_eq!(log.read_from(Some(6)), ("w".to_string(), false, 7));
    assert_eq!(log.read_from(Some(7)), (String::new(), false, 7));
    log.write(b"\xb6rld");
    assert_eq!(log.read_from(Some(7)), ("örld".to_string(), false, 12));
    assert_eq!(log.total(), 12);
    // Past the end (another daemon's cursor is caught before this).
    assert_eq!(log.read_from(Some(99)), (String::new(), false, 99));
    // Invalid bytes still read as Go's U+FFFD runs.
    log.write(b"\xff\xfe!");
    assert_eq!(log.read_from(Some(12)), ("\u{FFFD}!".to_string(), false, 15));
}

#[test]
fn a_dropped_start_is_reported_and_skips_a_cut_character() {
    let log = PluginProcessLog::default();
    // 3-byte characters: the 64 KiB tail starts inside one.
    let count = PLUGIN_EXEC_MAX_OUTPUT_BYTES / 3 + 100;
    log.write("€".repeat(count).as_bytes());
    let total = (count * 3) as u64;
    assert_ne!((total - PLUGIN_EXEC_MAX_OUTPUT_BYTES as u64) % 3, 0, "the tail must start inside a character");
    let (text, dropped, next) = log.read_from(Some(0));
    assert!(dropped && next == total);
    assert!(text.starts_with('€') && text.chars().all(|c| c == '€'), "{:?}", &text[..12]);
    assert_eq!(text.len(), PLUGIN_EXEC_MAX_OUTPUT_BYTES / 3 * 3);
    // Without a cursor the text is the tail as before (Go's U+FFFD first).
    let (text, truncated, next) = log.read_from(None);
    assert!(truncated && next == total && text.starts_with('\u{FFFD}'));
    // An offset still inside the tail is not a drop.
    let (text, dropped, _) = log.read_from(Some(total - 6));
    assert_eq!((text.as_str(), dropped), ("€€", false));
}

#[test]
fn incomplete_utf8_suffixes() {
    for (data, want) in [
        (&b""[..], 0),
        (b"a", 0),
        (b"\xc3", 1),
        (b"\xc3\xb6", 0),
        (b"\xe2\x82", 2),
        (b"\xe2\x82\xac", 0),
        (b"a\xf0\x9f", 2),
        (b"\xf0\x9f\x98", 3),
        (b"\xf0\x9f\x98\x80", 0),
        (b"\xff", 0),
        (b"\x80\x80\x80", 0),
        (b"\xc0", 0),
    ] {
        assert_eq!(incomplete_utf8_suffix(data), want, "{data:x?}");
    }
}

#[test]
fn cursor_text() {
    let cursor = plugin_process_log_cursor(0xff, 1, 22);
    assert_eq!(cursor, "00000000000000ff.1.22");
    assert_eq!(parse_plugin_process_log_cursor(&cursor), Some((0xff, 1, 22)));
    assert_eq!(parse_plugin_process_log_cursor(&plugin_process_log_cursor(u64::MAX, u64::MAX, 0)), Some((u64::MAX, u64::MAX, 0)));
    for bad in ["", "ff.1.2", "0000000000000000.1", "0000000000000000.1.2.3", "0000000000000000.-1.2", "0000000000000000.1.x", "zzzzzzzzzzzzzzzz.1.2", "0000000000000000..2", "0000000000000000.+1.2"] {
        assert_eq!(parse_plugin_process_log_cursor(bad), None, "{bad:?}");
    }
    assert_ne!(new_log_epoch(), new_log_epoch());
}
