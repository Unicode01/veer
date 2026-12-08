//! Port of internal/app/api_request.go: strict JSON request bodies.

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, Decoder, Unmarshal};

use crate::gohttp::{Request, ResponseWriter};

pub const API_JSON_BODY_MAX_BYTES: i64 = 1 << 20;
pub const API_JSON_BATCH_BODY_MAX_BYTES: i64 = 4 << 20;

/// Go `decodeJSONRequestBody`: at most `max_bytes` (1 MiB when <= 0; past
/// it the connection closes after the response), unknown fields refused,
/// exactly one JSON value.
pub fn decode_json_request_body<T: Unmarshal + ?Sized>(_w: &mut ResponseWriter, r: &mut Request, target: &mut T, max_bytes: i64) -> Result<()> {
    let max_bytes = if max_bytes <= 0 { API_JSON_BODY_MAX_BYTES } else { max_bytes };
    r.body.limit(max_bytes);
    let mut decoder = Decoder::new(&mut r.body);
    decoder.disallow_unknown_fields();
    decoder.decode(target).map_err(|e| anyhow!("{e}"))?;
    let mut rest = json::EmptyStruct;
    match decoder.decode(&mut rest) {
        Err(e) if e.is_eof() => Ok(()),
        Err(e) => Err(anyhow!("{e}")),
        Ok(()) => Err(anyhow!("unexpected trailing json payload")),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn decode(body: &[u8], max: i64) -> (Result<BTreeMap<String, i64>>, bool) {
        let mut r = Request::new("POST", "/api/x", body.to_vec());
        let mut w = ResponseWriter::for_request(&r);
        let mut target: BTreeMap<String, i64> = BTreeMap::new();
        let res = decode_json_request_body(&mut w, &mut r, &mut target, max).map(|_| target);
        w.write_header(400);
        let finished = w.finish("POST", true);
        (res, finished.close)
    }

    #[test]
    fn decodes_one_strict_value() {
        assert_eq!(decode(b"{\"a\":1}", 0).0.unwrap()["a"], 1);
        assert_eq!(decode(b"{\"a\":1} {}", 0).0.unwrap_err().to_string(), "unexpected trailing json payload");
        assert!(decode(b"{\"a\":1} x", 0).0.is_err());
        let (res, close) = decode(b"{\"a\":123456}", 5);
        assert_eq!(res.unwrap_err().to_string(), "http: request body too large");
        assert!(close, "a body past the limit closes the connection");
        assert!(!decode(b"{\"a\":1}", 0).1);
    }
}
