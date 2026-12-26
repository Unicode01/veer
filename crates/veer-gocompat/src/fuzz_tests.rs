//! Random and damaged input for the parsers: nothing panics, what is
//! encoded is read back as it was, and a stream gives the same however its
//! bytes arrive.

use std::io::Read;

use veer_plugin::testing::fuzz::{self, Fuzz};

use crate::json::{self, Decoder, GoMap, GoSlice, GoValue, Number, RawJson, Token};
use crate::time::{GoTime, Location, ZoneData, RFC3339, RFC3339_NANO};

const DOCUMENT: &str = r#"{"port": 80, "Name": "a\u00e9\ud83d\ude00\n<b>&", "tags": ["x", "", null], "quoted": "5", "opt": 7, "ratio": -1.5e-7, "on": true, "data": "Zm9v",
 "raw": {"a": [1, 2, {"b": null}]}, "any": [1e21, "\u2028", {"k": false}], "when": "2026-02-28T23:59:59.123456789+05:30", "number": 12.50, "map": {"2": "b", "1": "a"}}"#;
const TOKENS: &[&str] = &["{", "}", "[", "]", ",", ":", "\"", "\\u", "\\ud800", "null", "true", "1e999", "-", "0", ".5", "\"port\":", "\"\u{17f}\"", "[[[[[[[[", "\u{fffd}"];

crate::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    struct Every ["json.Every"] {
        port: i64 => "port" as "int",
        name: String => "name" [omitempty],
        tags: GoSlice<String> => "tags",
        quoted: i64 => "quoted" [string] as "int64",
        opt: Option<Box<i64>> => "opt" [omitempty] as "*int",
        ratio: f64 => "ratio",
        on: bool => "on",
        raw: RawJson => "raw" [omitempty],
        any: GoValue => "any",
        when: GoTime => "when",
        number: Number => "number",
        map: GoMap<String, String> => "map",
    }
}

/// Brings its pieces one by one.
struct Pieces<'a>(std::vec::IntoIter<&'a [u8]>);

impl Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(piece) = self.0.next() else { return Ok(0) };
        let n = piece.len();
        buf[..n].copy_from_slice(piece);
        Ok(n)
    }
}

fn document(fuzz: &mut Fuzz) -> Vec<u8> {
    match fuzz.below(8) {
        0 => fuzz.bytes(60),
        1 | 2 => fuzz.damaged(DOCUMENT.as_bytes()),
        3 => DOCUMENT.into(),
        _ => fuzz.damaged_text(DOCUMENT, TOKENS).into_bytes(),
    }
}

/// How many bytes one byte of a document can become: `\u00xx`, and U+FFFD
/// for a byte that is no text.
const WIDEST: usize = 6;

#[test]
fn json_that_is_read_is_written_and_read_again() {
    let mut read = 0;
    fuzz::run("json values", 6_000, |fuzz| {
        let input = document(fuzz);
        let mut value = GoValue::Nil;
        let result = json::unmarshal(&input, &mut value);
        if let Err(err) = &result {
            // The one thing a value of any kind refuses in valid JSON is a
            // number no float64 holds.
            assert_eq!(json::valid(&input), err.is_unmarshal_type(), "{err}");
            assert!(json::compact(&mut Vec::new(), &input).is_ok() == json::valid(&input));
            return;
        }
        read += 1;
        assert!(json::valid(&input));
        let written = json::marshal(&value).unwrap();
        assert!(written.len() <= input.len() * WIDEST);
        let again: GoValue = json::from_slice(&written).unwrap();
        assert_eq!(json::marshal(&again).unwrap(), written);
        // The same value without spaces, indented, and taken as a stream.
        let (mut compact, mut indented) = (Vec::new(), Vec::new());
        json::compact(&mut compact, &input).unwrap();
        json::indent(&mut indented, &input, "", "  ").unwrap();
        for text in [&compact, &indented, &json::marshal_indent(&value, "", "\t").unwrap()] {
            assert_eq!(json::marshal(&json::from_slice::<GoValue>(text).unwrap()).unwrap(), written);
        }
        assert!(compact.len() <= input.len());
    });
    assert!(read > 600 || std::env::var("VEER_FUZZ_SEED").is_ok(), "{read} documents were read");
}

#[test]
fn json_structs_take_any_document() {
    let mut read = 0;
    fuzz::run("json structs", 6_000, |fuzz| {
        let input = document(fuzz);
        let mut value = Every::default();
        if json::unmarshal(&input, &mut value).is_err() {
            return;
        }
        read += 1;
        let Ok(written) = json::marshal(&value) else { return };
        let again: Every = json::from_slice(&written).unwrap();
        assert_eq!(String::from_utf8(json::marshal(&again).unwrap()), String::from_utf8(written));
        assert_eq!(again.when, value.when);
        assert_eq!(again.ratio.to_bits(), value.ratio.to_bits());
    });
    assert!(read > 600 || std::env::var("VEER_FUZZ_SEED").is_ok(), "{read} documents were read");
}

/// Reads value after value until one fails; what came out.
fn values_of(reader: impl Read, strict: bool) -> (Vec<Vec<u8>>, String, i64) {
    let mut decoder = Decoder::new(reader);
    if strict {
        decoder.use_number();
    }
    let mut out = Vec::new();
    loop {
        let mut value = GoValue::Nil;
        match decoder.decode(&mut value) {
            Ok(()) => out.push(json::marshal(&value).unwrap()),
            Err(err) if err.is_unmarshal_type() => out.push(err.to_string().into_bytes()),
            Err(err) => return (out, err.to_string(), decoder.input_offset()),
        }
    }
}

fn tokens_of(reader: impl Read) -> (Vec<Token>, String) {
    let mut decoder = Decoder::new(reader);
    let mut out = Vec::new();
    loop {
        match decoder.token() {
            Ok(token) => out.push(token),
            Err(err) => return (out, err.to_string()),
        }
    }
}

#[test]
fn a_json_stream_gives_the_same_in_any_pieces() {
    fuzz::run("json streams", 3_000, |fuzz| {
        let mut input = document(fuzz);
        for _ in 0..fuzz.below(3) {
            input.extend_from_slice(fuzz.pick(&["", " ", "\n", "1", "[2]", "}"]).as_bytes());
            input.extend(document(fuzz));
        }
        let strict = fuzz.one_in(2);
        let pieces = fuzz.pieces(&input);
        // A piece is at most what the decoder makes room for.
        let pieces: Vec<&[u8]> = pieces.iter().flat_map(|piece| piece.chunks(512)).collect();
        assert_eq!(values_of(&input[..], strict), values_of(Pieces(pieces.clone().into_iter()), strict));
        let (tokens, err) = tokens_of(&input[..]);
        assert!(tokens.len() <= input.len());
        assert_eq!((tokens, err), tokens_of(Pieces(pieces.into_iter())));
    });
}

#[test]
fn strings_go_through_json_and_base64_and_back() {
    fuzz::run("strings", 8_000, |fuzz| {
        let bytes = fuzz.bytes(60);
        let text = if fuzz.one_in(2) { fuzz.damaged_text("a\u{e9}\u{2028}<\u{1f600}>&\"\\", TOKENS) } else { crate::unicode::lossy_string(&bytes) };
        for written in [json::marshal(&text).unwrap(), json::marshal_no_html_escape(&text).unwrap()] {
            assert_eq!(json::from_slice::<String>(&written).unwrap(), text);
            assert_eq!(json::unquote(&written).as_deref(), Some(text.as_str()));
        }
        let literal = [b"\"", &fuzz.damaged(b"a\\u00e9\\ud83d\\ude00\\n\\\\")[..], b"\""].concat();
        let unquoted = json::unquote(&literal);
        if let Ok(text) = json::from_slice::<String>(&literal) {
            assert_eq!(unquoted.as_deref(), Some(text.as_str()), "{literal:?}");
        }
        // Quoted for a log: one line of printable text.
        assert!(crate::fmt::quote_bytes(&bytes).chars().all(|c| crate::unicode::is_print(c as u32)));

        let encoded = crate::base64::encode_to_string(&bytes);
        assert_eq!(crate::base64::decode_string(&encoded).unwrap(), bytes);
        let damaged = fuzz.damaged(encoded.as_bytes());
        assert!(crate::base64::decode(&damaged).0.len() <= damaged.len());
    });
}

#[test]
fn numbers_are_read_as_they_were_written() {
    const NUMBERS: &[&str] = &["-9223372036854775808", "18446744073709551615", "1.7976931348623157e+308", "5e-324", "0x1F", "1_000", "+Inf", "NaN", ".5", "3.", "1e400"];
    fuzz::run("numbers", 20_000, |fuzz| {
        let bits = fuzz.number();
        let float = f64::from_bits(bits);
        assert_eq!(crate::strconv::parse_float(&crate::fmt::v_float(float), 64).unwrap().to_bits(), if float.is_nan() { f64::NAN.to_bits() } else { bits });
        let short = f32::from_bits(bits as u32);
        if !short.is_nan() {
            assert_eq!(crate::strconv::parse_float(&crate::fmt::v_float32(short), 32).unwrap() as f32, short);
        }
        if float.is_finite() {
            let written = json::marshal(&float).unwrap();
            assert_eq!(json::from_slice::<f64>(&written).unwrap().to_bits(), bits);
            let javascript = crate::hostvalue::format_number(float);
            assert_eq!(crate::hostvalue::string_to_number(&javascript), float);
        }
        assert_eq!(crate::strconv::parse_int(&(bits as i64).to_string(), 10, 64), Ok(bits as i64));
        assert_eq!(crate::strconv::parse_uint(&bits.to_string(), 10, 64), Ok(bits));

        let text = fuzz.damaged_text(fuzz_pick(bits, NUMBERS), &["-", "+", "_", "e", "E", ".", "0", "999", "0x", "inf"]);
        let base = 2 + (bits % 35) as u32;
        for size in [8, 16, 32, 64] {
            if let Ok(value) = crate::strconv::parse_int(&text, base, size) {
                assert!(size == 64 || value.unsigned_abs() <= 1 << (size - 1), "{text} in {size} bits: {value}");
                if base == 10 {
                    assert_eq!(crate::strconv::parse_int(&value.to_string(), 10, size), Ok(value));
                }
            }
            if let Ok(value) = crate::strconv::parse_uint(&text, base, size) {
                assert!(size == 64 || value < 1 << size, "{text} in {size} bits: {value}");
            }
        }
        if let Ok(value) = crate::strconv::parse_float(&text, 64) {
            assert_eq!(crate::strconv::parse_float(&crate::fmt::v_float(value), 64).unwrap().to_bits(), value.to_bits(), "{text}");
        }
        let _ = (crate::strconv::atoi(&text), crate::strconv::parse_float(&text, 32), crate::strconv::parse_bool(&text));
        let _ = crate::hostvalue::string_to_number(&text);
        if json::is_valid_number(&text) {
            assert!(json::valid(text.as_bytes()), "{text}");
        }
    });
}

fn fuzz_pick(number: u64, from: &[&'static str]) -> &'static str {
    from[number as usize % from.len()]
}

#[test]
fn times_are_read_as_they_were_written() {
    const LAYOUTS: &[&str] = &[RFC3339, RFC3339_NANO, "2006-01-02", "06-1-2 15:4:5", "20060102T150405.000000000Z", "3:04 -070000", "2006-01-02T15:04:05.000-07:00:00", "02 03 -07"];
    const TOKENS: &[&str] = &["é", "€", ":", "-", "+", "Z", ".", "0", "99", "2026", "T", " "];
    let mut read = 0;
    fuzz::run("times", 20_000, |fuzz| {
        // From before the first year to after the last one four digits hold.
        let seconds = fuzz.below(400_000_000_000) as i64 - 70_000_000_000;
        let zone = Location::fixed("", (fuzz.below(2 * 24 * 60) as i32 - 24 * 60) * 60);
        let time = GoTime::unix(seconds, fuzz.below(1_000_000_000) as i64).in_location(if fuzz.one_in(2) { zone } else { Location::Utc });
        let text = time.format_rfc3339_nano();
        if (0..=9999).contains(&time.year()) {
            let read = GoTime::parse(RFC3339_NANO, &text).unwrap();
            assert!(read.equal(&time) && read.zone().1 == time.zone().1, "{text}");
        }
        let layout = fuzz.pick(LAYOUTS);
        let written = time.format(layout);
        let value = if fuzz.one_in(4) { written } else { fuzz.damaged_text(&written, TOKENS) };
        match GoTime::parse(layout, &value) {
            Ok(time) => {
                read += 1;
                let text = time.format_rfc3339_nano();
                if layout == RFC3339 || layout == RFC3339_NANO {
                    assert!(GoTime::parse(layout, &text).unwrap().equal(&time), "{value} is {text}");
                }
            }
            Err(err) => assert!(err.to_string().len() < 1_000 + value.len() * 12),
        }
        let quoted = json::marshal(&value).unwrap();
        assert_eq!(json::from_slice::<GoTime>(&quoted).is_ok(), GoTime::parse(RFC3339, &value).is_ok() && !quoted.contains(&b'\\'), "{value}");
    });
    assert!(read > 1_000 || std::env::var("VEER_FUZZ_SEED").is_ok(), "{read} times were read");
}

/// A TZif file with one change of the clock and a rule for the years after.
fn zone_file() -> Vec<u8> {
    let counts = |times: u32| [0u32, 0, 0, times, 2, 8].iter().flat_map(|n| n.to_be_bytes()).collect::<Vec<u8>>();
    let head = |times: u32| [&b"TZif2"[..], &[0; 15], &counts(times)].concat();
    let zones = [&3600i32.to_be_bytes()[..], &[0, 0], &7200i32.to_be_bytes(), &[1, 4], b"CET\0CEST"].concat();
    let mut out = head(1);
    out.extend_from_slice(&1_000i32.to_be_bytes());
    out.push(1);
    out.extend_from_slice(&zones);
    out.extend(head(2));
    for when in [-1_000i64, 1_000] {
        out.extend_from_slice(&when.to_be_bytes());
    }
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&zones);
    out.extend_from_slice(b"\nCET-1CEST,M3.5.0,M10.5.0/3\n");
    out
}

#[test]
fn a_damaged_zone_file_is_refused_or_gives_times() {
    let valid = zone_file();
    let zone = ZoneData::from_tzif("test", &valid).unwrap();
    let summer = GoTime::unix(1_783_000_000, 0).in_location(Location::Zone(zone.into()));
    assert_eq!(summer.zone(), ("CEST".to_string(), 7200));
    fuzz::run("zone files", 10_000, |fuzz| {
        let Ok(zone) = ZoneData::from_tzif("test", &fuzz.damaged(&valid)) else { return };
        let zone = Location::Zone(zone.into());
        for seconds in [i32::MIN as i64, -1_000, 0, 1_000, 1_783_000_000, fuzz.number() as u32 as i64] {
            let _ = GoTime::unix(seconds, 0).in_location(zone.clone()).format_rfc3339_nano();
        }
    });
}

#[test]
fn patterns_and_paths_take_any_text() {
    fuzz::run("patterns", 10_000, |fuzz| {
        let tokens = ["*", "?", "[", "]", "^", "-", "\\", "/", "..", ".", "//"];
        let name = fuzz.damaged_text("plugins/demo/file.json", &tokens);
        let pattern = fuzz.damaged_text("plugins/*/[a-f]il?.js*", &tokens);
        let _ = crate::filepath::match_pattern(&pattern, &name);
        let clean = crate::filepath::clean(&name);
        assert_eq!(crate::filepath::clean(&clean), clean, "{name:?}");
        assert_eq!(clean.starts_with('/'), name.starts_with('/'));
        assert!(!clean.contains("//") && !clean.trim_start_matches("../").contains("/../"), "{name:?} -> {clean:?}");
        let (dir, file) = crate::filepath::split(&name);
        assert_eq!(format!("{dir}{file}"), name);
        assert!(name.ends_with(crate::filepath::ext(&name)));
    });
}
