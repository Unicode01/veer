//! Errors and answers of other servers as texts that can be stored and shown.

use veer_plugin::Value;

/// The longest message in a record, in the history and in an answer.
pub const MAX_BYTES: usize = 300;

/// `text` on one line, cut after at most `max` bytes.
pub fn cut(text: &str, max: usize) -> String {
    let mut line: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if line.len() > max {
        let mut end = max;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
        line.push('…');
    }
    line
}

/// Cuts the quoted URLs in an error of the host down to `scheme://host`: the
/// rest may hold keys, and a signed request makes it long.
pub fn shorten_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = ["\"https://", "\"http://"].iter().filter_map(|scheme| rest.find(scheme)).min() {
        let (before, url) = rest.split_at(start + 1);
        let (scheme, address) = url.split_once("://").unwrap_or_default();
        let authority = address.split(['/', '?', '#', '"', '\\']).next().unwrap_or_default();
        let host = authority.rsplit('@').next().unwrap_or_default();
        out.push_str(&format!("{before}{scheme}://{host}"));
        rest = &url[quoted_len(url)..];
    }
    out + rest
}

/// How far the text goes before the quote that ends it.
fn quoted_len(text: &str) -> usize {
    let mut escaped = false;
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return at,
            _ => {}
        }
    }
    text.len()
}

/// The length of the host's JSON for `value`, which has six bytes for each
/// `&`, `<` and `>`.
pub fn json_len(value: &Value) -> usize {
    let text = value.to_string();
    text.len() + 5 * text.bytes().filter(|byte| matches!(byte, b'&' | b'<' | b'>')).count()
}

/// The first of `entries` that fit into `room` bytes of JSON together.
pub fn that_fit(entries: Vec<Value>, mut room: usize) -> Vec<Value> {
    let fits = |entry: &Value| {
        let len = json_len(entry) + 1;
        let fits = len <= room;
        room = room.saturating_sub(len);
        fits
    };
    entries.into_iter().take_while(fits).collect()
}
