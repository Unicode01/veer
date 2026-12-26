//! gzip of what the panel reads (not in Go): its lists and plugin pages are
//! text and shrink to a fraction, and nothing the API sends is cached.
//!
//! A response's length then tells something about its contents (BREACH).
//! Another site cannot use that: the session cookie is SameSite=Strict, so
//! it cannot make the browser ask for a response with the user's data.

use std::io::Write as _;
use std::sync::Arc;

use super::header::trim_string;
use super::{BoxHandler, Request, ResponseWriter};

/// A smaller body fits one packet either way.
const MIN_SIZE: usize = 1400;

/// Whether the client takes a gzip body (RFC 9110 12.5.3): named, or by
/// "*", and not with q=0.
pub fn accepts_gzip(r: &Request) -> bool {
    let mut any = false;
    for item in r.header.values("Accept-Encoding").iter().flat_map(|value| value.split(',')) {
        let mut parts = item.split(';').map(trim_string);
        let coding = parts.next().unwrap_or_default().to_ascii_lowercase();
        let refused = parts.any(|part| part.strip_prefix("q=").or_else(|| part.strip_prefix("Q=")).is_some_and(|q| q.parse::<f32>().map_or(true, |q| q <= 0.0)));
        match coding.as_str() {
            "gzip" | "x-gzip" => return !refused,
            "*" => any = !refused,
            _ => {}
        }
    }
    any
}

/// Text the API and the plugin pages are made of. Images, fonts, plugin
/// packages and file downloads stay as they are.
fn is_text(content_type: &str) -> bool {
    let essence = trim_string(content_type.split(';').next().unwrap_or_default()).to_ascii_lowercase();
    essence.starts_with("text/") || matches!(essence.as_str(), "application/json" | "application/javascript" | "image/svg+xml")
}

/// Compresses the whole text bodies of `next` for clients that take gzip.
pub fn gzip_middleware(next: BoxHandler) -> BoxHandler {
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        let wanted = r.method != "HEAD" && accepts_gzip(r);
        next.serve_http(w, r);
        if !wanted || w.body().len() < MIN_SIZE || w.code() == 206 {
            return;
        }
        let header = w.result_header();
        // An entity tag names these very bytes.
        if header.has("Content-Encoding") || header.has("Transfer-Encoding") || header.has("Etag") || !is_text(header.get("Content-Type")) {
            return;
        }
        // The fastest level: it already takes a list to a few percent.
        let mut encoder = flate2::write::GzEncoder::new(Vec::with_capacity(w.body().len() / 8), flate2::Compression::fast());
        let Ok(gzip) = encoder.write_all(w.body()).and_then(|()| encoder.finish()) else { return };
        if gzip.len() < w.body().len() {
            w.replace_body(gzip, "gzip");
        }
    })
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;
    use crate::gohttp::handler_func;

    fn ask(accept: &str, handler: fn(&mut ResponseWriter, &mut Request)) -> ResponseWriter {
        let mut r = Request::new("GET", "/api/rules", Vec::new());
        if !accept.is_empty() {
            r.header.set("Accept-Encoding", accept);
        }
        let mut w = ResponseWriter::new();
        gzip_middleware(handler_func(handler)).serve_http(&mut w, &mut r);
        w
    }

    fn list(w: &mut ResponseWriter, _r: &mut Request) {
        w.header().set("Content-Type", "application/json");
        w.write_str(&r#"{"id":1,"remark":"web"},"#.repeat(500));
    }

    #[test]
    fn accept_encoding_is_read_like_the_rfc() {
        for (value, taken) in [
            ("", false),
            ("gzip", true),
            ("gzip, deflate, br, zstd", true),
            ("br, GZIP;q=0.5", true),
            ("gzip;q=0", false),
            ("gzip; q=0.000, *", false),
            ("*", true),
            ("*;q=0", false),
            ("identity", false),
            ("gzipped", false),
        ] {
            let mut r = Request::new("GET", "/", Vec::new());
            if !value.is_empty() {
                r.header.set("Accept-Encoding", value);
            }
            assert_eq!(accepts_gzip(&r), taken, "{value:?}");
        }
    }

    #[test]
    fn a_list_is_compressed_for_a_client_that_takes_it() {
        let plain = ask("", list);
        assert!(!plain.result_header().has("Content-Encoding") && !plain.result_header().has("Vary"));
        let packed = ask("gzip, br", list).finish("GET", true);
        assert_eq!((packed.status, packed.header.get("Content-Encoding"), packed.header.get("Vary")), (200, "gzip", "Accept-Encoding"));
        assert_eq!(packed.header.get("Content-Type"), "application/json");
        assert_eq!(packed.framing, crate::gohttp::response::Framing::Length(packed.body.len() as u64));
        assert!(packed.body.len() * 20 < plain.body().len(), "{} of {}", packed.body.len(), plain.body().len());
        let mut text = Vec::new();
        flate2::read::GzDecoder::new(&packed.body[..]).read_to_end(&mut text).unwrap();
        assert_eq!(text, plain.body());
    }

    #[test]
    fn what_is_not_a_whole_text_body_is_left_alone() {
        let cases: [(&str, fn(&mut ResponseWriter, &mut Request)); 5] = [
            ("short", |w, _| w.write_str("{}")),
            ("binary", |w, _| {
                w.header().set("Content-Type", "application/octet-stream");
                w.write_str(&"a".repeat(5000));
            }),
            ("tagged", |w, _| {
                w.header().set("Content-Type", "text/plain");
                w.header().set("ETag", "\"1\"");
                w.write_str(&"a".repeat(5000));
            }),
            ("a range", |w, _| {
                w.header().set("Content-Type", "text/plain");
                w.write_header(206);
                w.write_str(&"a".repeat(5000));
            }),
            ("encoded", |w, _| {
                w.header().set("Content-Type", "text/plain");
                w.header().set("Content-Encoding", "br");
                w.write_str(&"a".repeat(5000));
            }),
        ];
        for (name, handler) in cases {
            let w = ask("gzip", handler);
            assert_ne!(w.result_header().get("Content-Encoding"), "gzip", "{name}");
        }
    }
}
