package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Every fixture line is a JSON object of strings; byte strings are base64
// so the Rust side compares raw bytes.

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// u builds a JSON \u escape (spelled out so no tool rewrites the source).
func u(hex string) string { return string([]byte{92}) + "u" + hex }

// q wraps JSON string content in quotes.
func q(s string) string { return `"` + s + `"` }

type writer struct {
	f *os.File
}

func newWriter(dir, name string) (*writer, error) {
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	return &writer{f}, nil
}

func (w *writer) line(fields map[string]string) {
	b, err := json.Marshal(fields)
	if err != nil {
		panic(err)
	}
	w.f.Write(b)
	w.f.Write([]byte("\n"))
}

func (w *writer) close() error { return w.f.Close() }

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// splitmix64 for deterministic pseudo-random cases.
type rng uint64

func (r *rng) next() uint64 {
	*r += 0x9e3779b97f4a7c15
	z := uint64(*r)
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func writeFixtures(dir string) error {
	for _, step := range []func(string) error{
		writeFloats, writeStrings, writeHashes, writeDurations, writeTimes, writeTZ,
		writeIndent, writeEncode, writeDecode, writeStream,
	} {
		if err := step(dir); err != nil {
			return err
		}
	}
	return nil
}

// ---- floats ----------------------------------------------------------------

func floatCases() []float64 {
	cases := []float64{
		0, math.Copysign(0, -1), 1, -1, 0.1, 0.2, 0.3, 1.5, 100, 123456789, 1e6, 1e7, 1e20, 1e21, 1e22,
		9.999999999999999e20, 1e-6, 1e-7, 0.000001, 0.0000012345, 1.5e-7, 5e-324, math.SmallestNonzeroFloat64,
		math.MaxFloat64, -math.MaxFloat64, math.MaxInt64, math.MaxUint64, 1 << 53, 1<<53 + 1, 123.456, 2.5, 0.5,
		0.125, 1.005, 33.3333333333, 1e100, 1e-100, 1e300, 12345678901234567890, 0.1 + 0.2, 3.141592653589793,
		math.NaN(), math.Inf(1), math.Inf(-1), 1e-5, 0.0001, 1e15, 1e16, 999999.5, 9999999, 123456,
	}
	cases = append(cases, math.Nextafter(1e21, 0), math.Nextafter(1e21, math.Inf(1)), math.Nextafter(1e-6, 0), math.Nextafter(1e-6, 1))
	for e := -30; e <= 30; e++ {
		cases = append(cases, math.Pow(10, float64(e)), 1.25*math.Pow(10, float64(e)), -7.000001*math.Pow(10, float64(e)))
	}
	r := rng(1)
	for i := 0; i < 300; i++ {
		f := math.Float64frombits(r.next())
		cases = append(cases, f)
	}
	for i := 0; i < 200; i++ {
		cases = append(cases, float64(int64(r.next()>>uint(r.next()%60)))/float64(uint64(1)<<(r.next()%40)))
	}
	return cases
}

func writeFloats(dir string) error {
	w, err := newWriter(dir, "floats.jsonl")
	if err != nil {
		return err
	}
	for _, f := range floatCases() {
		for _, bits := range []int{64, 32} {
			v := f
			if bits == 32 {
				v = float64(float32(f))
			}
			line := map[string]string{
				"bits": strconv.Itoa(bits),
				"hex":  strconv.FormatUint(math.Float64bits(v), 16),
				"g":    strconv.FormatFloat(v, 'g', -1, bits),
				"e":    strconv.FormatFloat(v, 'e', -1, bits),
				"f":    strconv.FormatFloat(v, 'f', -1, bits),
				"f2":   strconv.FormatFloat(v, 'f', 2, bits),
				"e3":   strconv.FormatFloat(v, 'e', 3, bits),
				"g4":   strconv.FormatFloat(v, 'g', 4, bits),
				"g10":  strconv.FormatFloat(v, 'g', 10, bits),
				"v":    fmt.Sprint(v),
			}
			if bits == 32 {
				line["v"] = fmt.Sprint(float32(v))
			}
			var b []byte
			var err error
			if bits == 32 {
				b, err = json.Marshal(float32(v))
			} else {
				b, err = json.Marshal(v)
			}
			line["json"] = string(b)
			line["err"] = errText(err)
			// Decoding the JSON text back.
			if err == nil {
				if bits == 32 {
					var back float32
					line["back_err"] = errText(json.Unmarshal(b, &back))
					line["back_hex"] = strconv.FormatUint(math.Float64bits(float64(back)), 16)
				} else {
					var back float64
					line["back_err"] = errText(json.Unmarshal(b, &back))
					line["back_hex"] = strconv.FormatUint(math.Float64bits(back), 16)
				}
			}
			w.line(line)
		}
	}
	return w.close()
}

// ---- strings -----------------------------------------------------------------

func stringCases() [][]byte {
	cases := []string{
		"", "plain", "<script>alert('x')&</script>", "quote\" backslash\\ slash/", "\b\f\n\r\t\x00\x01\x1f\x7f",
		"\xe2\x80\xa8\xe2\x80\xa9", "中文 ünïcödé", "emoji \xf0\x9f\x98\x80", "\xff\xfe", "a\xe2\x82b", "\xed\xa0\x80",
		"\xc0\x80", "\xef\xbf\xbd", "\xc2\xa0\xc2\xad", "\xe2\x80\x8b zero width", "tab\tnew\nline", "\xf4\x90\x80\x80",
		"'single'", "\xe0\xa0\x80", "\xf0\x90\x80\x80", "\xc2\x80", "\xc2\x9f", "\xe2\x80\x8e", "\xee\x80\x80",
		"\xf3\xa0\x80\x81", "&amp;", "a<b>c&d", "\x1b[0m",
	}
	out := make([][]byte, 0, len(cases)+300)
	for _, c := range cases {
		out = append(out, []byte(c))
	}
	r := rng(7)
	for i := 0; i < 300; i++ {
		n := int(r.next() % 12)
		b := make([]byte, n)
		for j := range b {
			switch r.next() % 4 {
			case 0:
				b[j] = byte(r.next())
			case 1:
				b[j] = byte(0x20 + r.next()%0x60)
			default:
				b[j] = "<>&\"\\\n\xe2\x80\xa8\xc3\xa9a"[r.next()%12]
			}
		}
		out = append(out, b)
	}
	return out
}

func writeStrings(dir string) error {
	w, err := newWriter(dir, "strings.jsonl")
	if err != nil {
		return err
	}
	for _, c := range stringCases() {
		s := string(c)
		html, _ := json.Marshal(s)
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(s)
		type quotedT struct {
			S string `json:"s,string"`
		}
		quoted, _ := json.Marshal(quotedT{s})
		// Decode of the encoded form gives the Go string back.
		var back string
		backErr := json.Unmarshal(html, &back)
		line := map[string]string{
			"in":       b64(c),
			"html":     b64(html),
			"nohtml":   b64(buf.Bytes()),
			"quoted":   b64(quoted),
			"quote":    b64([]byte(strconv.Quote(s))),
			"back":     b64([]byte(back)),
			"back_err": errText(backErr),
			"valid":    strconv.FormatBool(json.Valid(c)),
		}
		if r := []rune(s); len(r) > 0 {
			line["quote_rune"] = b64([]byte(strconv.QuoteRune(r[0])))
			line["rune"] = strconv.Itoa(int(r[0]))
		}
		w.line(line)
	}
	// Raw JSON string literals: escapes, surrogates, invalid UTF-8 inside.
	for _, lit := range []string{
		`"plain"`, `"\"\\\/\b\f\n\r\t"`, q(u("0041") + u("00e9") + u("4e2d")), q(u("d83d") + u("de00")), q(u("d83d")),
		q(u("de00") + "x"), q(u("d83d") + u("0041")), q(u("D83D") + u("DE00")), "\"\xff\xfe\"", "\"a\xe2\x82b\"",
		q(u("0000")), q(u("2028")),
		"\"\xed\xa0\x80\"",
	} {
		var s string
		err := json.Unmarshal([]byte(lit), &s)
		w.line(map[string]string{"lit": b64([]byte(lit)), "decoded": b64([]byte(s)), "lit_err": errText(err)})
	}
	return w.close()
}

// ---- hashes ------------------------------------------------------------------

func writeHashes(dir string) error {
	w, err := newWriter(dir, "hashes.jsonl")
	if err != nil {
		return err
	}
	r := rng(3)
	inputs := [][]byte{nil, []byte("a"), []byte("ab"), []byte("abc"), []byte("1\x00rule:eth0"), []byte("veer")}
	for i := 0; i < 100; i++ {
		b := make([]byte, int(r.next()%40))
		for j := range b {
			b[j] = byte(r.next())
		}
		inputs = append(inputs, b)
	}
	for _, in := range inputs {
		h32 := fnv.New32a()
		h32.Write(in)
		h64 := fnv.New64a()
		h64.Write(in)
		x := r.next()
		u := x
		u ^= u >> 33
		u *= 0xff51afd7ed558ccd
		u ^= u >> 33
		u *= 0xc4ceb9fe1a85ec53
		u ^= u >> 33
		w.line(map[string]string{
			"in":     b64(in),
			"fnv32a": strconv.FormatUint(uint64(h32.Sum32()), 10),
			"fnv64a": strconv.FormatUint(h64.Sum64(), 10),
			"x":      strconv.FormatUint(x, 10),
			"fmix64": strconv.FormatUint(u, 10),
		})
	}
	return w.close()
}

// ---- durations ---------------------------------------------------------------

func writeDurations(dir string) error {
	w, err := newWriter(dir, "durations.jsonl")
	if err != nil {
		return err
	}
	ds := []time.Duration{0, 1, 999, 1000, 1001, 1500, 999999, 1000000, 1500000, 999999999, time.Second,
		1500 * time.Millisecond, time.Minute, 61 * time.Second, time.Hour, 90 * time.Minute, 25*time.Hour + time.Nanosecond,
		-1, -time.Hour, math.MaxInt64, math.MinInt64, 2*time.Hour + 3*time.Minute + 4*time.Second + 5*time.Millisecond}
	r := rng(11)
	for i := 0; i < 200; i++ {
		ds = append(ds, time.Duration(int64(r.next())>>uint(r.next()%63)))
	}
	for _, d := range ds {
		b, _ := json.Marshal(d)
		w.line(map[string]string{"ns": strconv.FormatInt(int64(d), 10), "str": d.String(), "json": string(b),
			"seconds": strconv.FormatFloat(d.Seconds(), 'g', -1, 64)})
	}
	return w.close()
}

// ---- times -------------------------------------------------------------------

func zipZone(name string) ([]byte, error) {
	zr, err := zip.OpenReader(filepath.Join(runtime.GOROOT(), "lib", "time", "zoneinfo.zip"))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return io.ReadAll(rc)
		}
	}
	return nil, fmt.Errorf("zone %s not found", name)
}

var tzNames = []string{"America/New_York", "Asia/Shanghai", "Europe/London", "Australia/Lord_Howe", "America/Sao_Paulo"}

func writeTZ(dir string) error {
	for _, name := range tzNames {
		data, err := zipZone(name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "tz_"+strings.ReplaceAll(name, "/", "_")+".tzif"), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func timeLocations() ([]string, []*time.Location, error) {
	names := []string{"UTC", "fixed:+0", "fixed:+28800", "fixed:-34200", "fixed:+20700", "fixed:+50400"}
	locs := []*time.Location{time.UTC, time.FixedZone("", 0), time.FixedZone("CST", 28800), time.FixedZone("", -34200),
		time.FixedZone("", 20700), time.FixedZone("", 50400)}
	for _, n := range tzNames {
		data, err := zipZone(n)
		if err != nil {
			return nil, nil, err
		}
		loc, err := time.LoadLocationFromTZData(n, data)
		if err != nil {
			return nil, nil, err
		}
		names = append(names, "tz:"+n)
		locs = append(locs, loc)
	}
	return names, locs, nil
}

func writeTimes(dir string) error {
	w, err := newWriter(dir, "times.jsonl")
	if err != nil {
		return err
	}
	names, locs, err := timeLocations()
	if err != nil {
		return err
	}
	instants := [][2]int64{{0, 0}, {-62135596800, 0}, {1700000000, 123456789}, {1700000000, 120000000}, {1710054000, 0},
		{1710053999, 999999999}, {1730613600, 1}, {253402300799, 999999999}, {253402300800, 0}, {-62135596801, 0},
		{951782400, 500}, {4102444800, 100}, {2147483647, 0}, {-1, 999999999}, {1234567890, 1000}}
	r := rng(5)
	for i := 0; i < 40; i++ {
		instants = append(instants, [2]int64{int64(r.next()%(4*4102444800)) - 4102444800, int64(r.next() % 1e9)})
	}
	for _, in := range instants {
		for i, loc := range locs {
			t := time.Unix(in[0], in[1]).In(loc)
			jb, jerr := json.Marshal(t)
			name, off := t.Zone()
			y, mo, d := t.Date()
			w.line(map[string]string{
				"unix": strconv.FormatInt(in[0], 10), "nsec": strconv.FormatInt(in[1], 10), "loc": names[i],
				"rfc3339": t.Format(time.RFC3339), "rfc3339nano": t.Format(time.RFC3339Nano),
				"date": t.Format("2006-01-02"), "clock": t.Format("15:04:05.000"),
				"compact": t.UTC().Format("20060102T150405.000000000Z"),
				"json":    string(jb), "json_err": errText(jerr), "zone": name, "offset": strconv.Itoa(off),
				"ymd": fmt.Sprintf("%d-%d-%d", y, mo, d), "log": t.Format("2006/01/02 15:04:05 "),
				"iszero": strconv.FormatBool(t.IsZero()),
			})
		}
	}
	// Parsing: RFC3339 / RFC3339Nano and JSON.
	inputs := []string{
		"2024-01-02T03:04:05Z", "2024-01-02T03:04:05.123Z", "2024-01-02T03:04:05.123456789123Z", "2024-01-02T03:04:05+08:00",
		"2024-01-02T03:04:05.5-03:30", "2024-01-02T03:04:05+00:00", "2024-02-29T00:00:00Z", "2023-02-29T00:00:00Z",
		"2024-13-01T00:00:00Z", "2024-00-01T00:00:00Z", "2024-01-32T00:00:00Z", "2024-01-01T24:00:00Z", "2024-01-01T23:60:00Z",
		"2024-01-01T23:59:60Z", "2024-01-01T1:02:03Z", "2024-01-01T01:02:03,5Z", "2024-01-01T01:02:03", "2024-01-01",
		"", "nope", "2024-01-01T01:02:03Zjunk", "2024-01-01T01:02:03+25:00", "2024-01-01T01:02:03+08:60",
		"2024-01-01t01:02:03Z", "0000-01-01T00:00:00Z", "9999-12-31T23:59:59.999999999Z", "2024-01-01T01:02:03+0800",
		"2024-01-01T01:02:03 +08:00", "2024-1-01T01:02:03Z", "2024-01-1T01:02:03Z", "2024-01-01T01:02:03.Z",
		"2024-01-01T01:02:03.Z", "+2024-01-01T01:02:03Z", "2024-01-01T01:02:03-00:00", "2024-01-01T01:02:3Z",
		"2024-01-01T01:2:03Z", "2024-01-01T01:02:03.123456789+05:45",
	}
	for _, s := range inputs {
		for _, layout := range []string{time.RFC3339, time.RFC3339Nano} {
			t, err := time.Parse(layout, s)
			line := map[string]string{"parse": s, "layout": layout, "err": errText(err)}
			if err == nil {
				_, off := t.Zone()
				line["unix"] = strconv.FormatInt(t.Unix(), 10)
				line["nsec"] = strconv.Itoa(t.Nanosecond())
				line["offset"] = strconv.Itoa(off)
				line["out"] = t.Format(time.RFC3339Nano)
			}
			w.line(line)
		}
		var t time.Time
		jerr := json.Unmarshal([]byte(strconv.Quote(s)), &t)
		back, _ := json.Marshal(t)
		w.line(map[string]string{"json_in": strconv.Quote(s), "err": errText(jerr), "out": string(back)})
	}
	for _, raw := range []string{`null`, `123`, `"x"`, `[]`, `{"a":1}`, `true`} {
		t := time.Unix(5, 0).UTC()
		jerr := json.Unmarshal([]byte(raw), &t)
		back, _ := json.Marshal(t)
		w.line(map[string]string{"json_in": raw, "pre": "5", "err": errText(jerr), "out": string(back)})
	}
	return w.close()
}

// ---- indent / compact / valid -----------------------------------------------------

func indentInputs() []string {
	return []string{
		`{}`, `[]`, `{"a":1}`, ` { "a" : [ 1 , 2 , { } , [ ] ] , "b" : { "c" : null } } `, `[1,[2,[3]]]`, `"str"`, `1.5e3`,
		`{"a":"<>&` + "\xe2\x80\xa8" + `"}`, `[`, `{"a"}`, `{"a":1,}`, `[1,]`, `01`, `-`, `1.`, `1e`, `tru`, `nul`, `"abc`,
		"\"a\x01\"", `{"a":1}x`, `{"a":1} {"b":2}`, `[1 2]`, `{1:2}`, `'a'`, `"\x"`, `"\u12g4"`, ``, `   `, "\xff",
		`{"a":"b"`, `[[[[[[[[[[]]]]]]]]]]`, `{"a":{"b":{"c":[{"d":"e"}]}}}`, `-0.0e-0`, `1E+2`, `{"":""}`, `[true,false,null]`,
	}
}

func writeIndent(dir string) error {
	w, err := newWriter(dir, "indent.jsonl")
	if err != nil {
		return err
	}
	for _, in := range indentInputs() {
		var ind, cmp, esc bytes.Buffer
		ierr := json.Indent(&ind, []byte(in), ">", "\t")
		cerr := json.Compact(&cmp, []byte(in))
		json.HTMLEscape(&esc, []byte(in))
		var anyV any
		uerr := json.Unmarshal([]byte(in), &anyV)
		var re []byte
		if uerr == nil {
			re, _ = json.MarshalIndent(anyV, "", "  ")
		}
		w.line(map[string]string{
			"in": b64([]byte(in)), "indent": b64(ind.Bytes()), "indent_err": errText(ierr),
			"compact": b64(cmp.Bytes()), "compact_err": errText(cerr), "escape": b64(esc.Bytes()),
			"valid": strconv.FormatBool(json.Valid([]byte(in))), "unmarshal_err": errText(uerr),
			"marshal_indent": b64(re),
		})
	}
	return w.close()
}

// ---- encode ------------------------------------------------------------------------

type Inner struct {
	A int    `json:"a"`
	B string `json:"b,omitempty"`
}

type Sample struct {
	Port    int               `json:"port"`
	Name    string            `json:"name,omitempty"`
	Tags    []string          `json:"tags"`
	Quoted  int64             `json:"quoted,string"`
	Opt     *int              `json:"opt,omitempty"`
	F64     float64           `json:"f64"`
	F32     float32           `json:"f32"`
	U8      uint8             `json:"u8"`
	I8      int8              `json:"i8"`
	U64     uint64            `json:"u64"`
	Bytes   []byte            `json:"bytes"`
	Map     map[string]int    `json:"map"`
	IntMap  map[int]string    `json:"int_map"`
	Any     any               `json:"any"`
	Raw     json.RawMessage   `json:"raw"`
	Num     json.Number       `json:"num"`
	Time    time.Time         `json:"time"`
	TimeZ   time.Time         `json:"time_z,omitzero"`
	Dur     time.Duration     `json:"dur"`
	Inner   Inner             `json:"inner"`
	InnerP  *Inner            `json:"inner_p"`
	Inners  []Inner           `json:"inners"`
	Arr     [3]int            `json:"arr"`
	Bool    bool              `json:"bool,omitempty"`
	QBool   bool              `json:"qbool,string"`
	QStr    string            `json:"qstr,string"`
	QF      float64           `json:"qf,string"`
	QOpt    *int              `json:"qopt,string"`
	Empty   []int             `json:"empty,omitempty"`
	ZeroS   []int             `json:"zero_s,omitzero"`
	ZeroM   map[string]bool   `json:"zero_m,omitzero"`
	ZeroI   Inner             `json:"zero_i,omitzero"`
	EmptyM  map[string]string `json:"empty_m,omitempty"`
	Nested  map[string][]int  `json:"nested"`
	AnyList []any             `json:"any_list"`
}

func intp(v int) *int { return &v }

func writeEncode(dir string) error {
	w, err := newWriter(dir, "encode.jsonl")
	if err != nil {
		return err
	}
	ny, _ := time.LoadLocationFromTZData("America/New_York", must(zipZone("America/New_York")))
	cases := map[string]any{
		"zero": Sample{},
		"full": Sample{
			Port: 8080, Name: "veer <&>", Tags: []string{"a", "b"}, Quoted: -42, Opt: intp(0), F64: 1e21, F32: 0.1,
			U8: 255, I8: -128, U64: math.MaxUint64, Bytes: []byte("hello\x00\xff"), Map: map[string]int{"z": 1, "a": 2, "<": 3},
			IntMap: map[int]string{10: "ten", 9: "nine", -1: "minus"}, Any: map[string]any{"k": []any{1.5, "x", nil, true}},
			Raw: json.RawMessage(` { "x" : [1, 2] , "<" : "&" } `), Num: "12.50", Time: time.Unix(1700000000, 1500).In(time.FixedZone("", 19800)),
			TimeZ: time.Unix(0, 0).UTC(), Dur: 1500 * time.Millisecond, Inner: Inner{A: 1, B: "b"}, InnerP: &Inner{A: 2},
			Inners: []Inner{{A: 3}, {B: "c"}}, Arr: [3]int{1, 2, 3}, Bool: true, QBool: true, QStr: "q\"<", QF: 0.000001,
			QOpt: intp(7), Empty: []int{}, ZeroS: []int{}, ZeroM: map[string]bool{}, ZeroI: Inner{A: 1},
			EmptyM: map[string]string{}, Nested: map[string][]int{"n": nil, "e": {}, "v": {1}}, AnyList: []any{},
		},
		"empty_slices": Sample{Tags: []string{}, Bytes: []byte{}, Map: map[string]int{}, Inners: []Inner{}, Raw: json.RawMessage(`null`)},
		"ny_time":      Sample{Time: time.Unix(1710054000, 0).In(ny), Num: "-0"},
		"raw_bad":      Sample{Raw: json.RawMessage(`{bad`)},
		"raw_empty":    Sample{Raw: json.RawMessage{}},
		"num_bad":      Sample{Num: "1.2.3"},
		"nan":          Sample{F64: math.NaN()},
		"inf32":        Sample{F32: float32(math.Inf(1))},
		"qnan":         Sample{QF: math.Inf(-1)},
		"year_10000":   Sample{Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
		"year_neg":     Sample{Time: time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)},
		"map_any":      map[string]any{"b": 1, "a": []int(nil), "c": map[string]any(nil), "d": float32(0.1), "e": int64(math.MaxInt64), "f": uint8(7)},
		"slice_nil":    []string(nil),
		"bytes_arr":    [2]byte{1, 2},
		"str":          "<x>",
		"nil_any":      nil,
		"int_keys":     map[int64]int{100: 1, 20: 2, 3: 3, -5: 4},
		"uint_keys":    map[uint16]bool{65535: true, 0: false},
	}
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		v := cases[name]
		b, err := json.Marshal(v)
		ind, ierr := json.MarshalIndent(v, "", "  ")
		var buf bytes.Buffer
		eerr := json.NewEncoder(&buf).Encode(v)
		var nb bytes.Buffer
		ne := json.NewEncoder(&nb)
		ne.SetEscapeHTML(false)
		_ = ne.Encode(v)
		w.line(map[string]string{"name": name, "json": b64(b), "err": errText(err), "indent": b64(ind), "indent_err": errText(ierr),
			"encoder": b64(buf.Bytes()), "encoder_err": errText(eerr), "nohtml": b64(nb.Bytes())})
	}
	return w.close()
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// ---- decode ------------------------------------------------------------------------

func decodeInputs() []string {
	return []string{
		`{}`, `null`, `{"port":8080}`, `{"PORT":1,"Port":2}`, `{"port":1,"port":2}`, `{"Name":"N","name":"n"}`,
		`{"port":"80"}`, `{"port":1.5}`, `{"port":1e3}`, `{"port":-0}`, `{"port":9223372036854775808}`, `{"port":true}`,
		`{"port":[1]}`, `{"port":{"a":1}}`, `{"port":null}`, `{"name":5,"port":7}`, `{"i8":128}`, `{"i8":-129}`, `{"u8":-1}`,
		`{"u8":256}`, `{"u64":18446744073709551615}`, `{"u64":18446744073709551616}`, `{"f64":1e400}`, `{"f32":1e39}`,
		`{"f32":3.4e38}`, `{"f64":"1"}`, `{"tags":["a",1,"c"]}`, `{"tags":null}`, `{"tags":[]}`, `{"tags":"x"}`,
		`{"quoted":"12"}`, `{"quoted":12}`, `{"quoted":"x"}`, `{"quoted":"1.5"}`, `{"quoted":null}`, `{"quoted":"null"}`,
		`{"quoted":""}`, `{"quoted":"\"3\""}`, `{"quoted":"true"}`, `{"quoted":[1]}`, `{"qbool":"true"}`, `{"qbool":"1"}`,
		`{"qbool":true}`, `{"qstr":"\"x\""}`, `{"qstr":"x"}`, `{"qstr":"12"}`, `{"qstr":"null"}`, `{"qf":"1.5"}`, `{"qf":"-Inf"}`,
		`{"qf":"abc"}`, `{"qopt":"5"}`, `{"qopt":"null"}`, `{"qopt":null}`, `{"qopt":"nul"}`, `{"opt":null}`, `{"opt":"x"}`,
		`{"opt":3}`, `{"bytes":"aGVsbG8="}`, `{"bytes":"aGVsbG8"}`, `{"bytes":"!!"}`, `{"bytes":[1,2,3]}`, `{"bytes":null}`,
		`{"bytes":"aGVs\nbG8="}`, `{"map":{"a":1,"b":"x","c":3}}`, `{"map":null}`, `{"map":[]}`, `{"int_map":{"1":"a","x":"b","-2":"c"}}`,
		`{"int_map":{"99999999999999999999":"a"}}`, `{"any":{"a":[1,"2",null,true,{"b":1.5e300}]}}`, `{"any":1e400}`,
		`{"any":12345678901234567890}`, `{"raw":  { "a" : 1 } }`, `{"raw":null}`, `{"raw":"s"}`, `{"num":12.5e3}`,
		`{"num":"12"}`, `{"num":"abc"}`, `{"num":true}`, `{"time":"2024-01-02T03:04:05.5+08:00"}`, `{"time":"bad"}`,
		`{"time":null}`, `{"time":5}`, `{"dur":1500}`, `{"dur":"1s"}`, `{"inner":{"a":1,"B":"x"}}`, `{"inner":null}`,
		`{"inner":"x"}`, `{"inner":{"a":"x"}}`, `{"inner_p":{"a":2}}`, `{"inner_p":null}`, `{"inner_p":{"a":"bad"}}`,
		`{"inners":[{"a":1},{"a":"x"},null]}`, `{"arr":[1,2]}`, `{"arr":[1,2,3,4]}`, `{"arr":null}`, `{"unknown":1,"port":2}`,
		`{"port":1} trailing`, `{"port":}`, `{"port":1,}`, ``, `[]`, `"str"`, `{"nested":{"a":[1,2],"b":null}}`,
		`{"any_list":[1,{"x":[]}]}`, `{"ſort":1}`, `{"port":1,"PORT":2}`, `{"zero_i":{"a":4}}`, `{"inner":{"a":1e2}}`,
		`{"tags":["a"],"tags":null}`, `{"name":` + q(u("d83d")+u("de00")+u("d800")) + `}`, "{\"name\":\"\xff\"}", `{"time":"2024-01-01T1:02:03Z"}`,
		`{"inners":[{"a":1}],"inners":[{"b":"x"}]}`, `{"any":{"a":1,"a":2}}`, `{"map":{"k":1,"k":2}}`,
	}
}

func writeDecode(dir string) error {
	w, err := newWriter(dir, "decode.jsonl")
	if err != nil {
		return err
	}
	for _, in := range decodeInputs() {
		for _, mode := range []string{"unmarshal", "strict", "number", "prefilled"} {
			var v Sample
			var err error
			if mode == "prefilled" {
				v = Sample{Port: 9, Name: "pre", Tags: []string{"p1", "p2", "p3"}, Map: map[string]int{"old": 1}, Opt: intp(4),
					Inners: []Inner{{A: 1, B: "keep"}, {A: 2, B: "keep2"}}, InnerP: &Inner{B: "kept"}, Any: "old"}
			}
			switch mode {
			case "unmarshal", "prefilled":
				err = json.Unmarshal([]byte(in), &v)
			case "strict", "number":
				dec := json.NewDecoder(strings.NewReader(in))
				if mode == "strict" {
					dec.DisallowUnknownFields()
				} else {
					dec.UseNumber()
				}
				err = dec.Decode(&v)
			}
			out, merr := json.Marshal(v)
			w.line(map[string]string{"in": b64([]byte(in)), "mode": mode, "err": errText(err), "out": b64(out), "out_err": errText(merr)})
		}
		// Into interface{} and a few non-struct targets.
		var a any
		aerr := json.Unmarshal([]byte(in), &a)
		aout, _ := json.Marshal(a)
		w.line(map[string]string{"in": b64([]byte(in)), "mode": "any", "err": errText(aerr), "out": b64(aout)})
	}
	for _, in := range []string{`[1,2,3]`, `[1,"x",3]`, `null`, `{}`, `[1.5]`, `"aGk="`, `[300]`} {
		var s []int
		serr := json.Unmarshal([]byte(in), &s)
		sout, _ := json.Marshal(s)
		w.line(map[string]string{"in": b64([]byte(in)), "mode": "slice_int", "err": errText(serr), "out": b64(sout)})
		var m map[string]int
		merr := json.Unmarshal([]byte(in), &m)
		mout, _ := json.Marshal(m)
		w.line(map[string]string{"in": b64([]byte(in)), "mode": "map_int", "err": errText(merr), "out": b64(mout)})
		var bs []byte
		berr := json.Unmarshal([]byte(in), &bs)
		bout, _ := json.Marshal(bs)
		w.line(map[string]string{"in": b64([]byte(in)), "mode": "bytes", "err": errText(berr), "out": b64(bout)})
	}
	return w.close()
}

// ---- stream ------------------------------------------------------------------------

func writeStream(dir string) error {
	w, err := newWriter(dir, "stream.jsonl")
	if err != nil {
		return err
	}
	inputs := []string{
		`{"a":1} {"b":2}`, `1 2 3`, `{"a":1}x`, `[1,2`, `   `, ``, `{"a":[1,"x",true,null,{"b":{}}]}`, `[1 2]`, `{"a" 1}`,
		`"x" "y"`, `{"a":1}}`, `]`, `{,}`, `{"a":1,}`, `123abc`, `nul`, `{"a":"b"`, `[{"a":1},{"a":2}]`,
	}
	for _, in := range inputs {
		// Decode loop.
		dec := json.NewDecoder(strings.NewReader(in))
		var parts []string
		for i := 0; i < 6; i++ {
			var v any
			err := dec.Decode(&v)
			if err != nil {
				parts = append(parts, "E:"+err.Error())
				break
			}
			b, _ := json.Marshal(v)
			parts = append(parts, "V:"+string(b))
		}
		// Token loop.
		tdec := json.NewDecoder(strings.NewReader(in))
		var toks []string
		for i := 0; i < 40; i++ {
			t, err := tdec.Token()
			if err != nil {
				toks = append(toks, "E:"+err.Error())
				break
			}
			switch x := t.(type) {
			case json.Delim:
				toks = append(toks, "D:"+x.String())
			case string:
				toks = append(toks, "S:"+x)
			case float64:
				toks = append(toks, "F:"+strconv.FormatFloat(x, 'g', -1, 64))
			case bool:
				toks = append(toks, "B:"+strconv.FormatBool(x))
			case nil:
				toks = append(toks, "N:")
			}
			toks = append(toks, "M:"+strconv.FormatBool(tdec.More()))
		}
		// Strict single-value request decode (decodeJSONRequestBody).
		sdec := json.NewDecoder(strings.NewReader(in))
		sdec.DisallowUnknownFields()
		var target struct {
			A int `json:"a"`
		}
		single := "ok"
		if err := sdec.Decode(&target); err != nil {
			single = "E:" + err.Error()
		} else if err := sdec.Decode(&struct{}{}); err != io.EOF {
			if err == nil {
				single = "trailing"
			} else {
				single = "E2:" + err.Error()
			}
		}
		buf, _ := io.ReadAll(sdec.Buffered())
		var off [8]byte
		binary.BigEndian.PutUint64(off[:], uint64(sdec.InputOffset()))
		w.line(map[string]string{"in": b64([]byte(in)), "decode": strings.Join(parts, "\x1f"), "tokens": strings.Join(toks, "\x1f"),
			"single": single, "buffered": b64(buf)})
	}
	return w.close()
}
