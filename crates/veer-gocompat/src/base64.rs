//! Go `encoding/base64` StdEncoding (padded, non-strict) as encoding/json
//! uses it for `[]byte`.

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn decode_map(c: u8) -> u8 {
    match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => 0xFF,
    }
}

/// `base64.StdEncoding.AppendEncode`.
pub fn append_encode(dst: &mut Vec<u8>, src: &[u8]) {
    let mut chunks = src.chunks_exact(3);
    for c in &mut chunks {
        let v = (c[0] as u32) << 16 | (c[1] as u32) << 8 | c[2] as u32;
        dst.push(STD[(v >> 18) as usize & 0x3F]);
        dst.push(STD[(v >> 12) as usize & 0x3F]);
        dst.push(STD[(v >> 6) as usize & 0x3F]);
        dst.push(STD[v as usize & 0x3F]);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let v = (rem[0] as u32) << 16;
            dst.push(STD[(v >> 18) as usize & 0x3F]);
            dst.push(STD[(v >> 12) as usize & 0x3F]);
            dst.extend_from_slice(b"==");
        }
        2 => {
            let v = (rem[0] as u32) << 16 | (rem[1] as u32) << 8;
            dst.push(STD[(v >> 18) as usize & 0x3F]);
            dst.push(STD[(v >> 12) as usize & 0x3F]);
            dst.push(STD[(v >> 6) as usize & 0x3F]);
            dst.push(b'=');
        }
        _ => {}
    }
}

/// `base64.StdEncoding.EncodeToString`.
pub fn encode_to_string(src: &[u8]) -> String {
    let mut out = Vec::with_capacity(src.len().div_ceil(3) * 4);
    append_encode(&mut out, src);
    String::from_utf8(out).expect("base64 is ASCII")
}

/// Go `base64.CorruptInputError`: "illegal base64 data at input byte N".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorruptInputError(pub i64);

impl std::fmt::Display for CorruptInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "illegal base64 data at input byte {}", self.0)
    }
}

impl std::error::Error for CorruptInputError {}

/// `decodeQuantum` of Go's StdEncoding (padding '=', not strict): returns
/// the next source index, the bytes written and an error.
fn decode_quantum(
    dst: &mut Vec<u8>,
    src: &[u8],
    mut si: usize,
) -> (usize, Result<(), CorruptInputError>) {
    let mut dbuf = [0u8; 4];
    let mut dlen = 4;
    let mut err = Ok(());
    let mut j: isize = 0;
    while j < 4 {
        if src.len() == si {
            if j == 0 {
                return (si, Ok(()));
            }
            // j == 1 or padding required.
            return (si, Err(CorruptInputError(si as i64 - j as i64)));
        }
        let input = src[si];
        si += 1;
        let out = decode_map(input);
        if out != 0xFF {
            dbuf[j as usize] = out;
            j += 1;
            continue;
        }
        if input == b'\n' || input == b'\r' {
            continue;
        }
        if input != b'=' {
            return (si, Err(CorruptInputError(si as i64 - 1)));
        }
        match j {
            0 | 1 => return (si, Err(CorruptInputError(si as i64 - 1))),
            2 => {
                while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                    si += 1;
                }
                if si == src.len() {
                    return (si, Err(CorruptInputError(src.len() as i64)));
                }
                if src[si] != b'=' {
                    return (si, Err(CorruptInputError(si as i64 - 1)));
                }
                si += 1;
            }
            _ => {}
        }
        while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
            si += 1;
        }
        if si < src.len() {
            err = Err(CorruptInputError(si as i64));
        }
        dlen = j as usize;
        break;
    }
    let val = (dbuf[0] as u32) << 18 | (dbuf[1] as u32) << 12 | (dbuf[2] as u32) << 6 | dbuf[3] as u32;
    let bytes = [(val >> 16) as u8, (val >> 8) as u8, val as u8];
    match dlen {
        4 => dst.extend_from_slice(&bytes[..3]),
        3 => dst.extend_from_slice(&bytes[..2]),
        2 => dst.extend_from_slice(&bytes[..1]),
        _ => {}
    }
    (si, err)
}

/// `base64.StdEncoding.Decode`: newlines are ignored; on error the bytes
/// decoded so far are returned with the error.
pub fn decode(src: &[u8]) -> (Vec<u8>, Result<(), CorruptInputError>) {
    let mut dst = Vec::with_capacity(src.len() / 4 * 3 + 3);
    let mut si = 0;
    while si < src.len() {
        let (nsi, res) = decode_quantum(&mut dst, src, si);
        si = nsi;
        if res.is_err() {
            return (dst, res);
        }
    }
    (dst, Ok(()))
}

/// `base64.StdEncoding.DecodeString`.
pub fn decode_string(s: &str) -> Result<Vec<u8>, CorruptInputError> {
    let (out, res) = decode(s.as_bytes());
    res.map(|_| out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_errors() {
        assert_eq!(encode_to_string(b""), "");
        assert_eq!(encode_to_string(b"f"), "Zg==");
        assert_eq!(encode_to_string(b"fo"), "Zm8=");
        assert_eq!(encode_to_string(b"foo"), "Zm9v");
        assert_eq!(decode_string("Zm9v").unwrap(), b"foo");
        assert_eq!(decode_string("Zm8=").unwrap(), b"fo");
        assert_eq!(decode_string("Zm\n8=").unwrap(), b"fo");
        assert_eq!(decode_string("Zm8").unwrap_err().to_string(), "illegal base64 data at input byte 0");
        assert_eq!(decode_string("Zm9v!").unwrap_err(), CorruptInputError(4));
        assert_eq!(decode_string("Zg==Zg==").unwrap_err(), CorruptInputError(4));
        assert_eq!(decode_string("Z===").unwrap_err(), CorruptInputError(1));
    }
}
