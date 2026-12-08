//! Byte-for-byte comparison with Go 1.26.11 output, from the fixtures that
//! tests/fixtures/gen writes. The generator (a Go program) left the tree
//! with the Go sources in phase 6; its main.go, in the history before that
//! (`git log --diff-filter=D -- crates/veer-gocompat/tests/fixtures/gen`),
//! says how to regenerate them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use veer_gocompat::fmt::{format_float, quote_bytes, quote_rune, v_float, v_float32};
use veer_gocompat::go_json_struct;
use veer_gocompat::hash::{fmix64, fnv32a, fnv64a};
use veer_gocompat::json::{
    self, append_string, compact, html_escape, indent, marshal, marshal_indent, unmarshal, valid, Decoder, EmptyStruct,
    Encoder, GoMap, GoSlice, GoValue, Number, RawJson, Token,
};
use veer_gocompat::time::{GoDuration, GoTime, Location, ZoneData};
use veer_gocompat::unicode::decode_rune;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

type Line = BTreeMap<String, GoValue>;

fn lines(name: &str) -> Vec<Line> {
    let data = std::fs::read(dir().join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"));
    data.split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut v = GoValue::Nil;
            unmarshal(l, &mut v).expect("fixture line");
            match v {
                GoValue::Object(m) => m,
                other => panic!("fixture line is not an object: {other:?}"),
            }
        })
        .collect()
}

fn s<'a>(l: &'a Line, k: &str) -> &'a str {
    l.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn has(l: &Line, k: &str) -> bool {
    l.contains_key(k)
}

fn b(l: &Line, k: &str) -> Vec<u8> {
    veer_gocompat::base64::decode_string(s(l, k)).expect("base64")
}

fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn err_text<T>(r: &Result<T, json::Error>) -> String {
    match r {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    }
}

/// Collects mismatches and fails once with all of them.
#[derive(Default)]
struct Check {
    fails: Vec<String>,
    count: usize,
}

impl Check {
    fn eq(&mut self, what: impl std::fmt::Display, got: impl AsRef<[u8]>, want: impl AsRef<[u8]>) {
        self.count += 1;
        if got.as_ref() != want.as_ref() {
            self.fails.push(format!("{what}\n   got: {}\n  want: {}", show(got.as_ref()), show(want.as_ref())));
        }
    }
    fn done(self, name: &str) {
        assert!(
            self.fails.is_empty(),
            "{name}: {} of {} checks differ from Go:\n{}",
            self.fails.len(),
            self.count,
            self.fails.iter().take(40).cloned().collect::<Vec<_>>().join("\n")
        );
    }
}

// ---- types mirrored from gen/fixtures.go -------------------------------------

go_json_struct! {
    #[derive(Debug, Clone, Default, PartialEq)]
    pub struct Inner ["main.Inner"] {
        pub a: i64 => "a" as "int",
        pub b: String => "b" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Clone, Default)]
    pub struct Sample ["main.Sample"] {
        pub port: i64 => "port" as "int",
        pub name: String => "name" [omitempty],
        pub tags: GoSlice<String> => "tags",
        pub quoted: i64 => "quoted" [string],
        pub opt: Option<i64> => "opt" [omitempty] as "*int",
        pub f64_: f64 => "f64",
        pub f32_: f32 => "f32",
        pub u8_: u8 => "u8",
        pub i8_: i8 => "i8",
        pub u64_: u64 => "u64",
        pub bytes: GoSlice<u8> => "bytes",
        pub map: GoMap<String, i64> => "map" as "map[string]int",
        pub int_map: GoMap<i64, String> => "int_map" as "map[int]string",
        pub any: GoValue => "any",
        pub raw: RawJson => "raw",
        pub num: Number => "num",
        pub time: GoTime => "time",
        pub time_z: GoTime => "time_z" [omitzero],
        pub dur: GoDuration => "dur",
        pub inner: Inner => "inner",
        pub inner_p: Option<Box<Inner>> => "inner_p",
        pub inners: GoSlice<Inner> => "inners",
        pub arr: [i64; 3] => "arr" as "[3]int",
        pub bool_: bool => "bool" [omitempty],
        pub qbool: bool => "qbool" [string],
        pub qstr: String => "qstr" [string],
        pub qf: f64 => "qf" [string],
        pub qopt: Option<i64> => "qopt" [string] as "*int",
        pub empty: GoSlice<i64> => "empty" [omitempty] as "[]int",
        pub zero_s: GoSlice<i64> => "zero_s" [omitzero] as "[]int",
        pub zero_m: GoMap<String, bool> => "zero_m" [omitzero],
        pub zero_i: Inner => "zero_i" [omitzero],
        pub empty_m: GoMap<String, String> => "empty_m" [omitempty],
        pub nested: GoMap<String, GoSlice<i64>> => "nested" as "map[string][]int",
        pub any_list: GoSlice<GoValue> => "any_list" as "[]interface {}",
    }
}

go_json_struct! {
    #[derive(Debug, Clone, Default)]
    pub struct SingleA ["struct { A int \"json:\\\"a\\\"\" }"] {
        pub a: i64 => "a" as "int",
    }
}

fn zone(name: &str) -> Location {
    let file = format!("tz_{}.tzif", name.replace('/', "_"));
    let data = std::fs::read(dir().join(file)).expect("tzif fixture");
    Location::Zone(Arc::new(ZoneData::from_tzif(name, &data).expect("tzif")))
}

fn location(spec: &str) -> Location {
    if spec == "UTC" {
        Location::Utc
    } else if let Some(off) = spec.strip_prefix("fixed:") {
        let off: i32 = off.parse().unwrap();
        Location::fixed(if off == 28800 { "CST" } else { "" }, off)
    } else if let Some(name) = spec.strip_prefix("tz:") {
        zone(name)
    } else {
        panic!("location {spec}")
    }
}

fn obj(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn encode_case(name: &str) -> GoValue {
    let sample = |s: Sample| GoValue::dynamic(s);
    match name {
        "zero" => sample(Sample::default()),
        "full" => sample(Sample {
            port: 8080,
            name: "veer <&>".into(),
            tags: GoSlice::from_vec(vec!["a".into(), "b".into()]),
            quoted: -42,
            opt: Some(0),
            f64_: 1e21,
            f32_: 0.1,
            u8_: 255,
            i8_: -128,
            u64_: u64::MAX,
            bytes: GoSlice::from_vec(b"hello\x00\xff".to_vec()),
            map: [("z".to_string(), 1), ("a".to_string(), 2), ("<".to_string(), 3)].into_iter().collect(),
            int_map: [(10, "ten".to_string()), (9, "nine".to_string()), (-1, "minus".to_string())].into_iter().collect(),
            any: obj(vec![(
                "k",
                GoValue::Array(vec![GoValue::Float(1.5), "x".into(), GoValue::Nil, GoValue::Bool(true)]),
            )]),
            raw: RawJson::from(r#" { "x" : [1, 2] , "<" : "&" } "#),
            num: Number("12.50".into()),
            time: GoTime::unix(1700000000, 1500).in_location(Location::fixed("", 19800)),
            time_z: GoTime::unix(0, 0).utc(),
            dur: GoDuration(1_500_000_000),
            inner: Inner { a: 1, b: "b".into() },
            inner_p: Some(Box::new(Inner { a: 2, b: String::new() })),
            inners: GoSlice::from_vec(vec![Inner { a: 3, b: String::new() }, Inner { a: 0, b: "c".into() }]),
            arr: [1, 2, 3],
            bool_: true,
            qbool: true,
            qstr: "q\"<".into(),
            qf: 0.000001,
            qopt: Some(7),
            empty: GoSlice::new(),
            zero_s: GoSlice::new(),
            zero_m: GoMap::new(),
            zero_i: Inner { a: 1, b: String::new() },
            empty_m: GoMap::new(),
            nested: [
                ("n".to_string(), GoSlice::nil()),
                ("e".to_string(), GoSlice::new()),
                ("v".to_string(), GoSlice::from_vec(vec![1])),
            ]
            .into_iter()
            .collect(),
            any_list: GoSlice::new(),
            ..Sample::default()
        }),
        "empty_slices" => sample(Sample {
            tags: GoSlice::new(),
            bytes: GoSlice::new(),
            map: GoMap::new(),
            inners: GoSlice::new(),
            raw: RawJson::from("null"),
            ..Sample::default()
        }),
        "ny_time" => sample(Sample {
            time: GoTime::unix(1710054000, 0).in_location(zone("America/New_York")),
            num: Number("-0".into()),
            ..Sample::default()
        }),
        "raw_bad" => sample(Sample { raw: RawJson::from("{bad"), ..Sample::default() }),
        "raw_empty" => sample(Sample { raw: RawJson::new(Vec::new()), ..Sample::default() }),
        "num_bad" => sample(Sample { num: Number("1.2.3".into()), ..Sample::default() }),
        "nan" => sample(Sample { f64_: f64::NAN, ..Sample::default() }),
        "inf32" => sample(Sample { f32_: f32::INFINITY, ..Sample::default() }),
        "qnan" => sample(Sample { qf: f64::NEG_INFINITY, ..Sample::default() }),
        "year_10000" => sample(Sample { time: GoTime::date(10000, 1, 1, 0, 0, 0, 0, Location::Utc), ..Sample::default() }),
        "year_neg" => sample(Sample { time: GoTime::date(-1, 1, 1, 0, 0, 0, 0, Location::Utc), ..Sample::default() }),
        "map_any" => obj(vec![
            ("b", GoValue::Int(1)),
            ("a", GoValue::dynamic(GoSlice::<i64>::nil())),
            ("c", GoValue::dynamic(GoMap::<String, GoValue>::nil())),
            ("d", GoValue::dynamic(0.1f32)),
            ("e", GoValue::Int(i64::MAX)),
            ("f", GoValue::Uint(7)),
        ]),
        "slice_nil" => GoValue::dynamic(GoSlice::<String>::nil()),
        "bytes_arr" => GoValue::dynamic([1u8, 2]),
        "str" => GoValue::from("<x>"),
        "nil_any" => GoValue::Nil,
        "int_keys" => GoValue::dynamic([(100i64, 1i64), (20, 2), (3, 3), (-5, 4)].into_iter().collect::<GoMap<i64, i64>>()),
        "uint_keys" => GoValue::dynamic([(65535u16, true), (0, false)].into_iter().collect::<GoMap<u16, bool>>()),
        other => panic!("unknown encode case {other}"),
    }
}

#[test]
fn encode_matches_go() {
    let mut c = Check::default();
    for l in lines("encode.jsonl") {
        let name = s(&l, "name");
        let v = encode_case(name);
        let got = marshal(&v);
        c.eq(format!("{name} err"), err_text(&got), s(&l, "err"));
        c.eq(format!("{name} json"), got.unwrap_or_default(), b(&l, "json"));
        let got = marshal_indent(&v, "", "  ");
        c.eq(format!("{name} indent err"), err_text(&got), s(&l, "indent_err"));
        c.eq(format!("{name} indent"), got.unwrap_or_default(), b(&l, "indent"));
        let mut out = Vec::new();
        let r = Encoder::new(&mut out).encode(&v);
        c.eq(format!("{name} encoder err"), err_text(&r), s(&l, "encoder_err"));
        c.eq(format!("{name} encoder"), &out, b(&l, "encoder"));
        let mut out = Vec::new();
        let mut enc = Encoder::new(&mut out);
        enc.set_escape_html(false);
        let _ = enc.encode(&v);
        c.eq(format!("{name} nohtml"), &out, b(&l, "nohtml"));
    }
    c.done("encode");
}

fn decode_sample(input: &[u8], mode: &str) -> (Result<(), json::Error>, Sample) {
    let mut v = Sample::default();
    if mode == "prefilled" {
        v = Sample {
            port: 9,
            name: "pre".into(),
            tags: GoSlice::from_vec(vec!["p1".into(), "p2".into(), "p3".into()]),
            map: [("old".to_string(), 1)].into_iter().collect(),
            opt: Some(4),
            inners: GoSlice::from_vec(vec![Inner { a: 1, b: "keep".into() }, Inner { a: 2, b: "keep2".into() }]),
            inner_p: Some(Box::new(Inner { a: 0, b: "kept".into() })),
            any: "old".into(),
            ..Sample::default()
        };
    }
    let r = match mode {
        "unmarshal" | "prefilled" => unmarshal(input, &mut v),
        _ => {
            let mut dec = Decoder::new(input);
            if mode == "strict" {
                dec.disallow_unknown_fields();
            } else {
                dec.use_number();
            }
            dec.decode(&mut v)
        }
    };
    (r, v)
}

#[test]
fn decode_matches_go() {
    let mut c = Check::default();
    for l in lines("decode.jsonl") {
        let input = b(&l, "in");
        let mode = s(&l, "mode");
        let what = format!("{mode} {}", show(&input));
        let (r, out) = match mode {
            "any" => {
                let mut v = GoValue::Nil;
                let r = unmarshal(&input, &mut v);
                (r, marshal(&v))
            }
            "slice_int" => {
                let mut v: GoSlice<i64> = GoSlice::nil();
                let r = json::unmarshal_as(&input, &mut v, "[]int");
                (r, marshal(&v))
            }
            "map_int" => {
                let mut v: GoMap<String, i64> = GoMap::nil();
                let r = json::unmarshal_as(&input, &mut v, "map[string]int");
                (r, marshal(&v))
            }
            "bytes" => {
                let mut v: GoSlice<u8> = GoSlice::nil();
                let r = unmarshal(&input, &mut v);
                (r, marshal(&v))
            }
            _ => {
                let (r, v) = decode_sample(&input, mode);
                let out = marshal(&v);
                c.eq(format!("{what} out_err"), err_text(&out), s(&l, "out_err"));
                (r, out)
            }
        };
        c.eq(format!("{what} err"), err_text(&r), s(&l, "err"));
        c.eq(format!("{what} out"), out.unwrap_or_default(), b(&l, "out"));
    }
    c.done("decode");
}

fn hex_f64(s: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(s, 16).unwrap())
}

#[test]
fn floats_match_go() {
    let mut c = Check::default();
    for l in lines("floats.jsonl") {
        let bits: u32 = s(&l, "bits").parse().unwrap();
        let f = hex_f64(s(&l, "hex"));
        let what = format!("{bits} {f:e}");
        c.eq(format!("{what} g"), format_float(f, b'g', -1, bits), s(&l, "g"));
        c.eq(format!("{what} e"), format_float(f, b'e', -1, bits), s(&l, "e"));
        c.eq(format!("{what} f"), format_float(f, b'f', -1, bits), s(&l, "f"));
        c.eq(format!("{what} f2"), format_float(f, b'f', 2, bits), s(&l, "f2"));
        c.eq(format!("{what} e3"), format_float(f, b'e', 3, bits), s(&l, "e3"));
        c.eq(format!("{what} g4"), format_float(f, b'g', 4, bits), s(&l, "g4"));
        c.eq(format!("{what} g10"), format_float(f, b'g', 10, bits), s(&l, "g10"));
        let v = if bits == 32 { v_float32(f as f32) } else { v_float(f) };
        c.eq(format!("{what} v"), v, s(&l, "v"));
        let got = if bits == 32 { marshal(&(f as f32)) } else { marshal(&f) };
        c.eq(format!("{what} json err"), err_text(&got), s(&l, "err"));
        c.eq(format!("{what} json"), got.as_deref().unwrap_or_default(), s(&l, "json"));
        if has(&l, "back_hex") {
            let text = got.unwrap_or_default();
            let back_bits = if bits == 32 {
                let mut x = 0f32;
                let r = unmarshal(&text, &mut x);
                c.eq(format!("{what} back err"), err_text(&r), s(&l, "back_err"));
                (x as f64).to_bits()
            } else {
                let mut x = 0f64;
                let r = unmarshal(&text, &mut x);
                c.eq(format!("{what} back err"), err_text(&r), s(&l, "back_err"));
                x.to_bits()
            };
            c.eq(format!("{what} back"), format!("{back_bits:x}"), s(&l, "back_hex"));
        }
    }
    c.done("floats");
}

#[test]
fn strings_match_go() {
    let mut c = Check::default();
    for l in lines("strings.jsonl") {
        if has(&l, "lit") {
            let lit = b(&l, "lit");
            let mut out = String::new();
            let r = unmarshal(&lit, &mut out);
            c.eq(format!("lit {} err", show(&lit)), err_text(&r), s(&l, "lit_err"));
            c.eq(format!("lit {}", show(&lit)), out.as_bytes(), b(&l, "decoded"));
            continue;
        }
        let input = b(&l, "in");
        let what = format!("{:?}", show(&input));
        let mut html = Vec::new();
        append_string(&mut html, &input, true);
        c.eq(format!("{what} html"), &html, b(&l, "html"));
        let mut nohtml = Vec::new();
        append_string(&mut nohtml, &input, false);
        nohtml.push(b'\n');
        c.eq(format!("{what} nohtml"), &nohtml, b(&l, "nohtml"));
        let mut inner = Vec::new();
        append_string(&mut inner, &input, true);
        let mut quoted = b"{\"s\":".to_vec();
        append_string(&mut quoted, &inner, false);
        quoted.push(b'}');
        c.eq(format!("{what} quoted"), &quoted, b(&l, "quoted"));
        c.eq(format!("{what} quote"), quote_bytes(&input), b(&l, "quote"));
        let mut back = String::new();
        let r = unmarshal(&html, &mut back);
        c.eq(format!("{what} back err"), err_text(&r), s(&l, "back_err"));
        c.eq(format!("{what} back"), back.as_bytes(), b(&l, "back"));
        c.eq(format!("{what} valid"), valid(&input).to_string(), s(&l, "valid"));
        if has(&l, "rune") {
            let (r, _) = decode_rune(&input);
            c.eq(format!("{what} rune"), r.to_string(), s(&l, "rune"));
            c.eq(format!("{what} quote_rune"), quote_rune(r), b(&l, "quote_rune"));
        }
    }
    c.done("strings");
}

#[test]
fn hashes_match_go() {
    let mut c = Check::default();
    for l in lines("hashes.jsonl") {
        let input = b(&l, "in");
        c.eq(format!("fnv32a {input:?}"), fnv32a(&input).to_string(), s(&l, "fnv32a"));
        c.eq(format!("fnv64a {input:?}"), fnv64a(&input).to_string(), s(&l, "fnv64a"));
        let x: u64 = s(&l, "x").parse().unwrap();
        c.eq(format!("fmix64 {x}"), fmix64(x).to_string(), s(&l, "fmix64"));
    }
    c.done("hashes");
}

#[test]
fn durations_match_go() {
    let mut c = Check::default();
    for l in lines("durations.jsonl") {
        let d = GoDuration(s(&l, "ns").parse().unwrap());
        c.eq(format!("{} str", d.0), d.go_string(), s(&l, "str"));
        c.eq(format!("{} json", d.0), marshal(&d).unwrap(), s(&l, "json"));
        c.eq(format!("{} seconds", d.0), format_float(d.seconds(), b'g', -1, 64), s(&l, "seconds"));
    }
    c.done("durations");
}

#[test]
fn times_match_go() {
    let mut c = Check::default();
    let mut zones: BTreeMap<String, Location> = BTreeMap::new();
    for l in lines("times.jsonl") {
        if has(&l, "loc") {
            let spec = s(&l, "loc").to_string();
            let loc = zones.entry(spec.clone()).or_insert_with(|| location(&spec)).clone();
            let t = GoTime::unix(s(&l, "unix").parse().unwrap(), s(&l, "nsec").parse().unwrap()).in_location(loc);
            let what = format!("{} {} {spec}", s(&l, "unix"), s(&l, "nsec"));
            c.eq(format!("{what} rfc3339"), t.format_rfc3339(), s(&l, "rfc3339"));
            c.eq(format!("{what} rfc3339nano"), t.format_rfc3339_nano(), s(&l, "rfc3339nano"));
            c.eq(format!("{what} date"), t.format("2006-01-02"), s(&l, "date"));
            c.eq(format!("{what} clock"), t.format("15:04:05.000"), s(&l, "clock"));
            c.eq(format!("{what} compact"), t.utc().format("20060102T150405.000000000Z"), s(&l, "compact"));
            let j = marshal(&t);
            c.eq(format!("{what} json err"), err_text(&j), s(&l, "json_err"));
            c.eq(format!("{what} json"), j.unwrap_or_default(), s(&l, "json"));
            let (zname, off) = t.zone();
            c.eq(format!("{what} zone"), zname, s(&l, "zone"));
            c.eq(format!("{what} offset"), off.to_string(), s(&l, "offset"));
            let (y, m, d, ..) = t.fields();
            c.eq(format!("{what} ymd"), format!("{y}-{m}-{d}"), s(&l, "ymd"));
            c.eq(format!("{what} log"), veer_gocompat::log::format_header(&t), s(&l, "log"));
            c.eq(format!("{what} iszero"), t.is_zero().to_string(), s(&l, "iszero"));
        } else if has(&l, "parse") {
            let input = s(&l, "parse");
            let layout = s(&l, "layout");
            let what = format!("parse {layout} {input:?}");
            match GoTime::parse(layout, input) {
                Ok(t) => {
                    c.eq(format!("{what} err"), "", s(&l, "err"));
                    c.eq(format!("{what} unix"), t.unix_sec().to_string(), s(&l, "unix"));
                    c.eq(format!("{what} nsec"), t.nanosecond().to_string(), s(&l, "nsec"));
                    c.eq(format!("{what} offset"), t.zone().1.to_string(), s(&l, "offset"));
                    c.eq(format!("{what} out"), t.format_rfc3339_nano(), s(&l, "out"));
                }
                Err(e) => c.eq(format!("{what} err"), e.to_string(), s(&l, "err")),
            }
        } else if has(&l, "json_in") {
            let input = s(&l, "json_in");
            let mut t = if has(&l, "pre") { GoTime::unix(5, 0).utc() } else { GoTime::default() };
            let r = unmarshal(input.as_bytes(), &mut t);
            c.eq(format!("json {input} err"), err_text(&r), s(&l, "err"));
            c.eq(format!("json {input} out"), marshal(&t).unwrap_or_default(), s(&l, "out"));
        }
    }
    c.done("times");
}

#[test]
fn indent_compact_valid_match_go() {
    let mut c = Check::default();
    for l in lines("indent.jsonl") {
        let input = b(&l, "in");
        let what = format!("{:?}", show(&input));
        let mut out = Vec::new();
        let r = indent(&mut out, &input, ">", "\t");
        c.eq(format!("{what} indent err"), err_text(&r), s(&l, "indent_err"));
        c.eq(format!("{what} indent"), &out, b(&l, "indent"));
        let mut out = Vec::new();
        let r = compact(&mut out, &input);
        c.eq(format!("{what} compact err"), err_text(&r), s(&l, "compact_err"));
        c.eq(format!("{what} compact"), &out, b(&l, "compact"));
        let mut out = Vec::new();
        html_escape(&mut out, &input);
        c.eq(format!("{what} escape"), &out, b(&l, "escape"));
        c.eq(format!("{what} valid"), valid(&input).to_string(), s(&l, "valid"));
        let mut v = GoValue::Nil;
        let r = unmarshal(&input, &mut v);
        c.eq(format!("{what} unmarshal err"), err_text(&r), s(&l, "unmarshal_err"));
        if r.is_ok() {
            c.eq(format!("{what} marshal_indent"), marshal_indent(&v, "", "  ").unwrap(), b(&l, "marshal_indent"));
        }
    }
    c.done("indent");
}

#[test]
fn stream_matches_go() {
    let mut c = Check::default();
    for l in lines("stream.jsonl") {
        let input = b(&l, "in");
        let what = format!("{:?}", show(&input));
        let mut dec = Decoder::new(&input[..]);
        let mut parts = Vec::new();
        for _ in 0..6 {
            let mut v = GoValue::Nil;
            match dec.decode(&mut v) {
                Ok(()) => parts.push(format!("V:{}", show(&marshal(&v).unwrap()))),
                Err(e) => {
                    parts.push(format!("E:{e}"));
                    break;
                }
            }
        }
        c.eq(format!("{what} decode"), parts.join("\u{1f}"), s(&l, "decode"));
        let mut dec = Decoder::new(&input[..]);
        let mut toks = Vec::new();
        for _ in 0..40 {
            match dec.token() {
                Ok(t) => {
                    toks.push(match t {
                        Token::Delim(d) => format!("D:{d}"),
                        Token::String(x) => format!("S:{x}"),
                        Token::Float(f) => format!("F:{}", format_float(f, b'g', -1, 64)),
                        Token::Bool(x) => format!("B:{x}"),
                        Token::Null => "N:".to_string(),
                        Token::Number(n) => format!("F:{n}"),
                    });
                    toks.push(format!("M:{}", dec.more()));
                }
                Err(e) => {
                    toks.push(format!("E:{e}"));
                    break;
                }
            }
        }
        c.eq(format!("{what} tokens"), toks.join("\u{1f}"), s(&l, "tokens"));
        let mut dec = Decoder::new(&input[..]);
        dec.disallow_unknown_fields();
        let mut target = SingleA::default();
        let single = match dec.decode(&mut target) {
            Err(e) => format!("E:{e}"),
            Ok(()) => match dec.decode(&mut EmptyStruct) {
                Err(e) if e.is_eof() => "ok".to_string(),
                Ok(()) => "trailing".to_string(),
                Err(e) => format!("E2:{e}"),
            },
        };
        c.eq(format!("{what} single"), single, s(&l, "single"));
        c.eq(format!("{what} buffered"), dec.buffered(), b(&l, "buffered"));
    }
    c.done("stream");
}
