//! Unit tests of Go encoding/json behaviour that do not need fixtures
//! (the byte-for-byte fixture comparison is in tests/fixtures.rs).

use std::collections::BTreeMap;

use super::*;

crate::go_json_struct! {
    #[derive(Debug, Clone, Default, PartialEq)]
    struct Sample ["json.Sample"] {
        port: i64 => "port" as "int",
        name: String => "name" [omitempty],
        tags: GoSlice<String> => "tags",
        quoted: i64 => "quoted" [string] as "int64",
        opt: Option<Box<i64>> => "opt" [omitempty] as "*int",
    }
}

#[test]
fn marshal_basic() {
    let s = Sample { port: 80, name: String::new(), tags: GoSlice::nil(), quoted: 5, opt: None };
    assert_eq!(marshal_string(&s).unwrap(), r#"{"port":80,"tags":null,"quoted":"5"}"#);
    let s = Sample { tags: GoSlice::new(), opt: Some(Box::new(1)), ..s };
    assert_eq!(marshal_string(&s).unwrap(), r#"{"port":80,"tags":[],"quoted":"5","opt":1}"#);
}

#[test]
fn escapes() {
    assert_eq!(marshal_string("<a&b>\u{2028}").unwrap(), "\"\\u003ca\\u0026b\\u003e\\u2028\"");
    assert_eq!(marshal_no_html_escape("<a>\u{2029}").unwrap(), b"\"<a>\\u2029\"");
    assert_eq!(marshal_string("\u{0}\u{1f}\"\\\n").unwrap(), r#""\u0000\u001f\"\\\n""#);
}

#[test]
fn floats() {
    let cases: &[(f64, &str)] = &[
        (0.0, "0"),
        (-0.0, "-0"),
        (1.0, "1"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (1e-6, "0.000001"),
        (1e-7, "1e-7"),
        (1.5e-7, "1.5e-7"),
        (123456789.125, "123456789.125"),
        (5e-324, "5e-324"),
    ];
    for (f, want) in cases {
        assert_eq!(marshal_string(f).unwrap(), *want, "{f}");
    }
    assert_eq!(marshal_string(&f64::NAN).unwrap_err().to_string(), "json: unsupported value: NaN");
    assert_eq!(marshal_string(&f64::NEG_INFINITY).unwrap_err().to_string(), "json: unsupported value: -Inf");
    assert_eq!(marshal_string(&1e21f32).unwrap(), "1e+21");
    assert_eq!(marshal_string(&0.1f32).unwrap(), "0.1");
}

#[test]
fn maps_sorted_by_key_string() {
    let mut m = BTreeMap::new();
    m.insert(10i64, 1);
    m.insert(9i64, 2);
    m.insert(-1i64, 3);
    assert_eq!(marshal_string(&m).unwrap(), r#"{"-1":3,"10":1,"9":2}"#);
    let nil: GoMap<String, i64> = GoMap::nil();
    assert_eq!(marshal_string(&nil).unwrap(), "null");
    assert_eq!(marshal_string(&GoMap::<String, i64>::new()).unwrap(), "{}");
}

#[test]
fn bytes_base64() {
    assert_eq!(marshal_string(&GoSlice::from_vec(b"hi".to_vec())).unwrap(), r#""aGk=""#);
    assert_eq!(marshal_string(&GoSlice::<u8>::nil()).unwrap(), "null");
    assert_eq!(marshal_string(&[1u8, 2]).unwrap(), "[1,2]");
    let mut b: GoSlice<u8> = GoSlice::nil();
    unmarshal(br#""aGk=""#, &mut b).unwrap();
    assert_eq!(b.as_slice(), b"hi");
    unmarshal(b"[1,2,3]", &mut b).unwrap();
    assert_eq!(b.as_slice(), &[1, 2, 3]);
}

#[test]
fn raw_message() {
    let r = RawJson::from(" { \"a\" : [1, 2] , \"<\":1} ");
    assert_eq!(marshal_string(&r).unwrap(), "{\"a\":[1,2],\"\\u003c\":1}");
    assert_eq!(marshal_string(&RawJson::nil()).unwrap(), "null");
    assert_eq!(
        marshal_string(&RawJson::from("")).unwrap_err().to_string(),
        "json: error calling MarshalJSON for type json.RawMessage: unexpected end of JSON input"
    );
    let mut r = RawJson::nil();
    unmarshal(b" [1, 2 ] ", &mut r).unwrap();
    assert_eq!(r.as_bytes(), b"[1, 2 ]");
    unmarshal(b"null", &mut r).unwrap();
    assert_eq!(r.as_bytes(), b"null");
}

#[test]
fn decode_rules() {
    let mut s = Sample::default();
    unmarshal(br#"{"PORT": 8080, "Name": "x", "name": "y", "tags": [], "quoted": "12"}"#, &mut s).unwrap();
    assert_eq!(s.port, 8080);
    assert_eq!(s.name, "y");
    assert_eq!(s.tags, GoSlice::new());
    assert_eq!(s.quoted, 12);
    unmarshal(br#"{"port": null, "tags": null}"#, &mut s).unwrap();
    assert_eq!(s.port, 8080);
    assert!(s.tags.is_nil());
    let err = unmarshal(br#"{"port": "80", "name": "z"}"#, &mut s).unwrap_err();
    assert_eq!(err.to_string(), "json: cannot unmarshal string into Go struct field Sample.port of type int");
    assert_eq!(s.name, "z");
    let err = unmarshal(br#"{"port": 1.5}"#, &mut s).unwrap_err();
    assert_eq!(err.to_string(), "json: cannot unmarshal number 1.5 into Go struct field Sample.port of type int");
    let err = unmarshal(br#"{"port": 1} x"#, &mut s).unwrap_err();
    assert_eq!(err.to_string(), "invalid character 'x' after top-level value");
    let err = unmarshal(b"", &mut s).unwrap_err();
    assert_eq!(err.to_string(), "unexpected end of JSON input");
    let err = unmarshal(br#"{"opt": "x"}"#, &mut s).unwrap_err();
    assert_eq!(err.to_string(), "json: cannot unmarshal string into Go struct field Sample.opt of type int");
    assert_eq!(s.opt.as_deref(), Some(&0));
}

#[test]
fn decoder_strict() {
    let mut dec = Decoder::new(&br#"{"port":1,"bogus":2}"#[..]);
    dec.disallow_unknown_fields();
    let mut s = Sample::default();
    assert_eq!(dec.decode(&mut s).unwrap_err().to_string(), r#"json: unknown field "bogus""#);
    let mut dec = Decoder::new(&br#"{"port":1} {}"#[..]);
    let mut s = Sample::default();
    assert!(!decode_single(&mut dec, &mut s).unwrap());
    let mut dec = Decoder::new(&br#"{"port":1}  "#[..]);
    assert!(decode_single(&mut dec, &mut s).unwrap());
    let mut dec = Decoder::new(&br#"{"port":1"#[..]);
    assert_eq!(dec.decode(&mut s).unwrap_err().to_string(), "unexpected EOF");
    let mut dec = Decoder::new(&b"  "[..]);
    assert!(dec.decode(&mut s).unwrap_err().is_eof());
}

#[test]
fn tokens() {
    let mut dec = Decoder::new(&br#"{"a": [1, "x", true, null], "b": {}}"#[..]);
    let mut toks = Vec::new();
    loop {
        match dec.token() {
            Ok(t) => toks.push(t),
            Err(e) => {
                assert!(e.is_eof());
                break;
            }
        }
    }
    assert_eq!(
        toks,
        vec![
            Token::Delim('{'),
            Token::String("a".into()),
            Token::Delim('['),
            Token::Float(1.0),
            Token::String("x".into()),
            Token::Bool(true),
            Token::Null,
            Token::Delim(']'),
            Token::String("b".into()),
            Token::Delim('{'),
            Token::Delim('}'),
            Token::Delim('}'),
        ]
    );
}

#[test]
fn indent_and_encoder() {
    let v = GoValue::Object(BTreeMap::from([
        ("a".to_string(), GoValue::Array(vec![])),
        ("b".to_string(), GoValue::Object(BTreeMap::new())),
        ("c".to_string(), GoValue::Array(vec![GoValue::Float(1.0), GoValue::Nil])),
    ]));
    let out = marshal_indent(&v, "", "  ").unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "{\n  \"a\": [],\n  \"b\": {},\n  \"c\": [\n    1,\n    null\n  ]\n}");
    let mut buf = Vec::new();
    let mut enc = Encoder::new(&mut buf);
    enc.set_indent("", "  ");
    enc.encode(&v).unwrap();
    assert!(buf.ends_with(b"}\n"));
    assert_eq!(encode_to_vec("x").unwrap(), b"\"x\"\n");
}

#[test]
fn interface_values() {
    let mut v = GoValue::Nil;
    unmarshal(br#"{"b": [1, 2.5, "s", false, null], "a": {"x": 1e3}}"#, &mut v).unwrap();
    assert_eq!(marshal_string(&v).unwrap(), r#"{"a":{"x":1000},"b":[1,2.5,"s",false,null]}"#);
    assert_eq!(v.sprint(), "map[a:map[x:1000] b:[1 2.5 s false <nil>]]");
    let mut dec = Decoder::new(&b"12345678901234567890"[..]);
    dec.use_number();
    let mut v = GoValue::Nil;
    dec.decode(&mut v).unwrap();
    assert_eq!(v, GoValue::Number(Number("12345678901234567890".into())));
}

#[test]
fn struct_name_of_type() {
    assert_eq!(go_struct_name("app.Config"), "Config");
    assert_eq!(go_struct_name("struct { A int }"), "");
    assert_eq!(go_struct_name("Config"), "Config");
}

/// Everything that decodes shares the scanner's limit, and the deepest value
/// it lets through fits a small stack in a debug build, read and written.
#[test]
fn nesting_is_limited_before_the_stack_is() {
    let nested = |depth: usize| ["[".repeat(depth), "]".repeat(depth)].concat();
    let objects = |depth: usize| [r#"{"a":"#.repeat(depth), "1".to_string(), "}".repeat(depth)].concat();
    let limit = super::scanner::MAX_NESTING_DEPTH;
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            for text in [nested(limit), objects(limit)] {
                let mut value = GoValue::Nil;
                unmarshal(text.as_bytes(), &mut value).unwrap();
                assert_eq!(marshal_string(&value).unwrap(), text);
            }
            for text in [nested(limit + 1), objects(limit + 1), nested(1_000_000)] {
                let mut value = GoValue::Nil;
                let err = unmarshal(text.as_bytes(), &mut value).unwrap_err().to_string();
                assert!(err.ends_with("exceeded max depth"), "{err}");
                let mut decoder = Decoder::new(text.as_bytes());
                assert!(decoder.decode(&mut value).is_err());
                assert!(!valid(text.as_bytes()));
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
