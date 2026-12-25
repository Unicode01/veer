//! Bounds for what other machines send. The plugin shares its process with
//! those of the WAN, PPPoE and DHCP: a document that takes all the memory
//! takes the router's Internet access down.

use veer_plugin::Value;

/// About what a parsed JSON document may take.
const PARSED_MAX: usize = 128 << 20;
// What serde_json needs on 64 bits: a map comes in nodes of 632 bytes for
// 5 to 11 members, a list has 32 bytes for a value and grows by doubling, and
// every string has an allocation of its own.
const OBJECT: usize = 700;
const MEMBER: usize = 160;
const ELEMENT: usize = 96;
const STRING: usize = 32;

/// Parses a JSON document from outside. None when it is not valid, or when
/// its values would take too much memory: `[{"":0},...` needs a hundred
/// times its own size.
pub(crate) fn json(text: &str) -> Option<Value> {
    if parsed_size(text) > PARSED_MAX {
        return None;
    }
    serde_json::from_str(text).ok()
}

/// The memory a JSON document takes once it is parsed, rather too much than
/// too little.
fn parsed_size(text: &str) -> usize {
    let mut size = text.len();
    // The open brackets, one bit each (1: an object); serde_json stops at 128.
    let mut open = 0u128;
    let (mut quoted, mut escaped) = (false, false);
    for byte in text.bytes() {
        if quoted {
            quoted = escaped || byte != b'"';
            escaped = !escaped && byte == b'\\';
            continue;
        }
        size += match byte {
            b'"' => {
                quoted = true;
                STRING
            }
            b'{' | b'[' => {
                open = open << 1 | u128::from(byte == b'{');
                if byte == b'{' { OBJECT } else { ELEMENT * 4 }
            }
            b'}' | b']' => {
                open >>= 1;
                0
            }
            b',' => if open & 1 == 1 { MEMBER } else { ELEMENT },
            _ => 0,
        };
    }
    size
}

/// The size of a stored value as the host counts it: its JSON encoder also
/// escapes what HTML could read, and the line separators.
pub(crate) fn stored_size(value: &Value) -> usize {
    let text = value.to_string();
    let extra: usize = text.chars().map(|c| if matches!(c, '<' | '>' | '&' | '\u{2028}' | '\u{2029}') { 6 - c.len_utf8() } else { 0 }).sum();
    text.len() + extra
}

/// An error in a length that fits into a record: one of the host may quote
/// what a server sent.
pub(crate) fn short_error(text: &str) -> String {
    const MAX_CHARS: usize = 400;
    match text.char_indices().nth(MAX_CHARS) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use veer_plugin::json;
    use veer_plugin::testing::fuzz::{self, Fuzz};

    use super::*;

    #[test]
    fn a_document_counts_by_its_values() {
        let list = |item: &str, count: usize| format!("[{}0]", format!("{item},").repeat(count));
        for (text, at_least) in [
            (list("{\"\":0}", 1000), 1000 * (632 + 32)),
            (list("0", 1000), 1000 * 64),
            (list("[]", 1000), 1000 * 64),
            (list("\"a\"", 1000), 1000 * 80),
            (format!("{{{}\"\":0}}", (0..1000).map(|n| format!("\"{n}\":0,")).collect::<String>()), 1000 * 150),
        ] {
            assert!(parsed_size(&text) >= at_least, "{} {}", &text[..20], parsed_size(&text));
            assert!(json(&text).is_some());
        }
        // Text counts once, whatever is in it.
        let text = json!({"a": "[{,\"\\".repeat(1000)}).to_string();
        assert!(parsed_size(&text) < text.len() + 1000);
        assert_eq!(json(&text), serde_json::from_str(&text).ok());
        // 7 MiB that would take 800 MiB.
        assert_eq!(json(&list("{\"\":0}", 1 << 20)), None);
        assert_eq!(json("{\"a\":"), None);
        assert_eq!(json(&"[".repeat(100_000)), None);
    }

    fn random(fuzz: &mut Fuzz, depth: usize) -> Value {
        match fuzz.below(if depth == 0 { 4 } else { 8 }) {
            0 => Value::Null,
            1 => json!(fuzz.number() as i64),
            2 => json!(fuzz.pick(&["", "a", "\"", "\\", "{[,", "a\u{1f600}\n"])),
            3 => json!(fuzz.one_in(2)),
            4..=5 => (0..fuzz.below(12)).map(|_| random(fuzz, depth - 1)).collect(),
            _ => Value::Object((0..fuzz.below(14)).map(|n| (format!("{n}\\\""), random(fuzz, depth - 1))).collect()),
        }
    }

    /// What the parsed value has allocated at least.
    fn held(value: &Value) -> usize {
        match value {
            Value::String(text) => text.len(),
            Value::Array(items) => items.len() * size_of::<Value>() + items.iter().map(held).sum::<usize>(),
            Value::Object(fields) => {
                let nodes = fields.len().div_ceil(11);
                nodes * 11 * (size_of::<String>() + size_of::<Value>()) + fields.iter().map(|(key, value)| key.len() + held(value)).sum::<usize>()
            }
            _ => 0,
        }
    }

    #[test]
    fn no_document_takes_more_than_it_counts() {
        let tokens = ["{", "}", "[", "]", ",", ":", "\"", "\\", "\\\"", "{\"\":0},", "0,", "\"a\":"];
        fuzz::run("json sizes", 1000, |fuzz| {
            let mut text = random(fuzz, 4).to_string();
            if fuzz.one_in(2) {
                text = fuzz.damaged_text(&text, &tokens);
            }
            let parsed = json(&text);
            assert_eq!(parsed, serde_json::from_str(&text).ok());
            if let Some(value) = parsed {
                assert!(held(&value) <= parsed_size(&text), "{text}");
            }
        });
    }

    #[test]
    fn sizes_and_errors_are_those_of_a_record() {
        assert_eq!(stored_size(&json!({"a": "<é\u{2028}\""})), r#"{"a":"\u003cé\u2028\""}"#.len());
        assert_eq!(short_error("短"), "短");
        let cut = short_error(&"短".repeat(30_000));
        assert!(cut.starts_with("短") && cut.ends_with("...") && cut.len() < 1300);
    }
}
