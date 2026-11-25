// Command typegen generates crates/veer-model from the Go source: every
// named struct type under internal/ that has JSON tags, and every named type
// reachable from one, becomes a Rust type with veer-gocompat's Go
// encoding/json behaviour (go_json_struct!).
//
//	go run ./scripts/riir/typegen [-out crates/veer-model/src]
//
// It reads the source with go/parser only (no type checker), as the
// linux/amd64 build sees it. Embedded structs are expanded with
// encoding/json's field rules (typeFields/dominantField). Types with their
// own MarshalJSON/UnmarshalJSON/MarshalText/UnmarshalText methods are
// declared without the generated impls and listed for hand-written ones.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type pkg struct {
	name  string // Go package name
	dir   string // repo-relative directory
	types map[string]*typeDecl
	// methods by receiver type name
	methods map[string]map[string]bool
}

type typeDecl struct {
	pkg  *pkg
	name string
	file string // base name of the Go file
	spec *ast.TypeSpec
}

type gen struct {
	fset     *token.FileSet
	pkgs     map[string]*pkg // by Go package name (internal/* names are unique)
	needed   map[*typeDecl]bool
	queue    []*typeDecl
	problems []string
	custom   []string
	// hidden fields (unexported or json:"-") whose type has no Rust mapping
	hidden []string
}

var builtinMap = map[string]string{
	"string": "String", "bool": "bool",
	"int": "i64", "int64": "i64", "int32": "i32", "int16": "i16", "int8": "i8",
	"uint": "u64", "uint64": "u64", "uintptr": "u64", "uint32": "u32", "uint16": "u16", "uint8": "u8", "byte": "u8",
	"float64": "f64", "float32": "f32", "rune": "i32",
}

// Go type names for decode error messages of integer fields.
var intGoTypes = map[string]bool{
	"int": true, "int64": true, "int32": true, "int16": true, "int8": true,
	"uint": true, "uint64": true, "uintptr": true, "uint32": true, "uint16": true, "uint8": true, "byte": true,
}

var qualifiedMap = map[string]string{
	"time.Time":       "GoTime",
	"time.Duration":   "GoDuration",
	"json.RawMessage": "RawJson",
	"json.Number":     "Number",
	// cilium/ebpf MapType is a uint32 enum without JSON methods.
	"ebpf.MapType": "u32",
}

var rustKeywords = map[string]bool{
	"as": true, "break": true, "const": true, "continue": true, "crate": true, "else": true, "enum": true,
	"extern": true, "false": true, "fn": true, "for": true, "if": true, "impl": true, "in": true, "let": true,
	"loop": true, "match": true, "mod": true, "move": true, "mut": true, "pub": true, "ref": true,
	"return": true, "self": true, "static": true, "struct": true, "super": true, "trait": true, "true": true,
	"type": true, "unsafe": true, "use": true, "where": true, "while": true, "async": true, "await": true,
	"dyn": true, "abstract": true, "become": true, "box": true, "do": true, "final": true, "macro": true,
	"override": true, "priv": true, "typeof": true, "unsized": true, "virtual": true, "yield": true, "try": true,
	"gen": true,
}

func main() {
	out := flag.String("out", "crates/veer-model/src", "output directory")
	goTest := flag.String("gotest", "", "also write Go fixture tests, one per package, under this directory (copy them into a scratch checkout of riir-go-baseline)")
	rustTest := flag.String("rusttest", "", "also write the Rust round-trip test to this file")
	flag.Parse()
	g := &gen{fset: token.NewFileSet(), pkgs: map[string]*pkg{}, needed: map[*typeDecl]bool{}}
	dirs, err := filepath.Glob("internal/*")
	check(err)
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = "linux", "amd64", false
	for _, dir := range dirs {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			continue
		}
		g.loadPackage(&ctx, filepath.ToSlash(dir))
	}
	// Roots: named structs with at least one json tag.
	for _, name := range sortedPkgNames(g.pkgs) {
		p := g.pkgs[name]
		for _, tn := range sortedKeys(p.types) {
			td := p.types[tn]
			if st, ok := td.spec.Type.(*ast.StructType); ok && hasJSONTag(st) && td.spec.TypeParams == nil {
				g.need(td)
			}
		}
	}
	for len(g.queue) > 0 {
		td := g.queue[0]
		g.queue = g.queue[1:]
		g.walkType(td.pkg, td.spec.Type)
	}
	check(g.write(*out))
	if *goTest != "" {
		check(g.writeGoFixtureTests(*goTest))
	}
	if *rustTest != "" {
		check(g.writeRustRoundTrip(*rustTest, false))
		check(g.writeRustRoundTrip(filepath.FromSlash("crates/veer-app/tests/model_roundtrip.rs"), true))
	}
	sort.Strings(g.custom)
	sort.Strings(g.problems)
	fmt.Printf("generated %d types\n", len(g.needed))
	for _, c := range g.custom {
		fmt.Println("RIIR-CUSTOM-JSON", c)
	}
	for _, p := range g.problems {
		fmt.Println("PROBLEM", p)
	}
	sort.Strings(g.hidden)
	for _, h := range g.hidden {
		fmt.Println("RIIR-HIDDEN-UNMAPPED", h)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "typegen:", err)
		os.Exit(1)
	}
}

func (g *gen) loadPackage(ctx *build.Context, dir string) {
	entries, err := os.ReadDir(dir)
	check(err)
	var p *pkg
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if ok, err := ctx.MatchFile(dir, name); err != nil || !ok {
			continue
		}
		f, err := parser.ParseFile(g.fset, filepath.Join(dir, name), nil, parser.ParseComments)
		check(err)
		if p == nil {
			p = &pkg{name: f.Name.Name, dir: dir, types: map[string]*typeDecl{}, methods: map[string]map[string]bool{}}
			g.pkgs[p.name] = p
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok != token.TYPE {
					continue
				}
				for _, s := range d.Specs {
					ts := s.(*ast.TypeSpec)
					p.types[ts.Name.Name] = &typeDecl{pkg: p, name: ts.Name.Name, file: name, spec: ts}
				}
			case *ast.FuncDecl:
				if d.Recv == nil || len(d.Recv.List) == 0 {
					continue
				}
				recv := d.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				if id, ok := recv.(*ast.Ident); ok {
					if p.methods[id.Name] == nil {
						p.methods[id.Name] = map[string]bool{}
					}
					p.methods[id.Name][d.Name.Name] = true
				}
			}
		}
	}
}

func hasJSONTag(st *ast.StructType) bool {
	for _, f := range st.Fields.List {
		if f.Tag != nil {
			tag, _ := strconv.Unquote(f.Tag.Value)
			if _, ok := reflect.StructTag(tag).Lookup("json"); ok {
				return true
			}
		}
	}
	return false
}

func (g *gen) need(td *typeDecl) {
	if !g.needed[td] {
		g.needed[td] = true
		g.queue = append(g.queue, td)
	}
}

// walkType queues every named type an expression refers to.
func (g *gen) walkType(p *pkg, e ast.Expr) {
	switch t := e.(type) {
	case *ast.Ident:
		if td := p.types[t.Name]; td != nil {
			g.need(td)
		}
	case *ast.SelectorExpr:
		if x, ok := t.X.(*ast.Ident); ok {
			if q := g.pkgs[x.Name]; q != nil {
				if td := q.types[t.Sel.Name]; td != nil {
					g.need(td)
				}
			}
		}
	case *ast.StarExpr:
		g.walkType(p, t.X)
	case *ast.ArrayType:
		g.walkType(p, t.Elt)
	case *ast.MapType:
		g.walkType(p, t.Key)
		g.walkType(p, t.Value)
	case *ast.StructType:
		for _, f := range t.Fields.List {
			if len(f.Names) > 0 && !anyExported(f.Names) {
				continue
			}
			if tagSkip(f) {
				continue
			}
			g.walkType(p, f.Type)
		}
	}
}

func anyExported(names []*ast.Ident) bool {
	for _, n := range names {
		if n.IsExported() {
			return true
		}
	}
	return false
}

func tagSkip(f *ast.Field) bool {
	if f.Tag == nil {
		return false
	}
	tag, _ := strconv.Unquote(f.Tag.Value)
	v, _ := reflect.StructTag(tag).Lookup("json")
	return v == "-"
}

// ---- Rust names ----

func rustTypeName(td *typeDecl) string {
	n := td.name
	r := []rune(n)
	r[0] = unicode.ToUpper(r[0])
	name := string(r)
	if !td.spec.Name.IsExported() {
		// keep unexported Go types apart from an exported one with the same spelling
		if td.pkg.types[name] != nil {
			name += "Unexported"
		}
	}
	return name
}

func snake(s string) string {
	var b strings.Builder
	rs := []rune(s)
	// pluralAcronym: an upper-case letter that ends an acronym followed by a
	// plural "s" ("PIDs", "IDs", "IPs"): the "s" stays with the acronym.
	pluralAcronym := func(i int) bool {
		return i > 0 && unicode.IsUpper(rs[i-1]) && i+1 < len(rs) && rs[i+1] == 's' &&
			(i+2 == len(rs) || unicode.IsUpper(rs[i+2]) || unicode.IsDigit(rs[i+2]))
	}
	for i, r := range rs {
		if unicode.IsUpper(r) {
			nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1]) && !pluralAcronym(i)
			if i > 0 && (unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1]) || nextLower) {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if rustKeywords[out] {
		return "r#" + out
	}
	return out
}

// rustType maps a Go type expression in package p to Rust.
func (g *gen) rustType(p *pkg, e ast.Expr) (string, error) {
	switch t := e.(type) {
	case *ast.Ident:
		if r, ok := builtinMap[t.Name]; ok {
			return r, nil
		}
		if t.Name == "any" || t.Name == "error" {
			if t.Name == "error" {
				return "", fmt.Errorf("error-typed field")
			}
			return "GoValue", nil
		}
		if td := p.types[t.Name]; td != nil {
			return g.qualify(p, td), nil
		}
		return "", fmt.Errorf("unknown identifier %s", t.Name)
	case *ast.SelectorExpr:
		x, _ := t.X.(*ast.Ident)
		if x == nil {
			return "", fmt.Errorf("odd selector")
		}
		q := x.Name + "." + t.Sel.Name
		if r, ok := qualifiedMap[q]; ok {
			return r, nil
		}
		if qp := g.pkgs[x.Name]; qp != nil {
			if td := qp.types[t.Sel.Name]; td != nil {
				return g.qualify(p, td), nil
			}
		}
		return "", fmt.Errorf("unmapped type %s", q)
	case *ast.StarExpr:
		inner, err := g.rustType(p, t.X)
		if err != nil {
			return "", err
		}
		return "Option<Box<" + inner + ">>", nil
	case *ast.ArrayType:
		inner, err := g.rustType(p, t.Elt)
		if err != nil {
			return "", err
		}
		if t.Len == nil {
			return "GoSlice<" + inner + ">", nil
		}
		lit, ok := t.Len.(*ast.BasicLit)
		if !ok {
			return "", fmt.Errorf("array length is not a literal")
		}
		return "[" + inner + "; " + lit.Value + "]", nil
	case *ast.MapType:
		k, err := g.rustType(p, t.Key)
		if err != nil {
			return "", err
		}
		v, err := g.rustType(p, t.Value)
		if err != nil {
			return "", err
		}
		return "GoMap<" + k + ", " + v + ">", nil
	case *ast.InterfaceType:
		if t.Methods == nil || len(t.Methods.List) == 0 {
			return "GoValue", nil
		}
		return "", fmt.Errorf("non-empty interface")
	case *ast.StructType:
		return "", fmt.Errorf("anonymous struct type")
	}
	return "", fmt.Errorf("unsupported type expression %T", e)
}

// appPackage's types are generated into veer-app at appModelPath; every
// other package's into veer-model.
const appPackage = "app"

var appModelPath = filepath.FromSlash("crates/veer-app/src/model.rs")

func (g *gen) qualify(from *pkg, td *typeDecl) string {
	if td.pkg == from {
		return rustTypeName(td)
	}
	if from.name == appPackage {
		return "veer_model::" + modName(td.pkg) + "::" + rustTypeName(td)
	}
	return "crate::" + modName(td.pkg) + "::" + rustTypeName(td)
}

// rustPath is the path a test outside both crates uses for td.
func rustPath(td *typeDecl) string {
	if td.pkg.name == appPackage {
		return "veer_app::model::" + rustTypeName(td)
	}
	return "veer_model::" + modName(td.pkg) + "::" + rustTypeName(td)
}

func modName(p *pkg) string {
	if rustKeywords[p.name] {
		return "r#" + p.name
	}
	return p.name
}

func goTypeString(e ast.Expr) string {
	var b bytes.Buffer
	writeGoType(&b, e)
	return b.String()
}

func writeGoType(b *bytes.Buffer, e ast.Expr) {
	switch t := e.(type) {
	case *ast.Ident:
		b.WriteString(t.Name)
	case *ast.SelectorExpr:
		writeGoType(b, t.X)
		b.WriteByte('.')
		b.WriteString(t.Sel.Name)
	case *ast.StarExpr:
		b.WriteByte('*')
		writeGoType(b, t.X)
	case *ast.ArrayType:
		b.WriteByte('[')
		if t.Len != nil {
			writeGoType(b, t.Len)
		}
		b.WriteByte(']')
		writeGoType(b, t.Elt)
	case *ast.MapType:
		b.WriteString("map[")
		writeGoType(b, t.Key)
		b.WriteByte(']')
		writeGoType(b, t.Value)
	case *ast.BasicLit:
		b.WriteString(t.Value)
	case *ast.InterfaceType:
		b.WriteString("interface {}")
	default:
		fmt.Fprintf(b, "%T", e)
	}
}

// ---- encoding/json field rules ----

type field struct {
	name      string // JSON name
	tagged    bool
	index     []int
	goName    string
	typ       ast.Expr
	pkg       *pkg // package the field's type expression belongs to
	omitEmpty bool
	omitZero  bool
	quoted    bool
	path      []string // Go field names from the outer struct
}

func (g *gen) structOf(p *pkg, e ast.Expr) (*ast.StructType, *pkg, *typeDecl) {
	switch t := e.(type) {
	case *ast.Ident:
		if td := p.types[t.Name]; td != nil {
			if st, ok := td.spec.Type.(*ast.StructType); ok {
				return st, p, td
			}
		}
	case *ast.SelectorExpr:
		if x, ok := t.X.(*ast.Ident); ok {
			if q := g.pkgs[x.Name]; q != nil {
				if td := q.types[t.Sel.Name]; td != nil {
					if st, ok := td.spec.Type.(*ast.StructType); ok {
						return st, q, td
					}
				}
			}
		}
	}
	return nil, nil, nil
}

func embeddedName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.StarExpr:
		return embeddedName(t.X)
	}
	return ""
}

// typeFields is encoding/json's typeFields over AST structs.
func (g *gen) typeFields(td *typeDecl, st *ast.StructType) ([]field, error) {
	type item struct {
		st    *ast.StructType
		pkg   *pkg
		index []int
		path  []string
		name  string
	}
	current := []item{}
	next := []item{{st: st, pkg: td.pkg, name: td.pkg.name + "." + td.name}}
	count, nextCount := map[string]int{}, map[string]int{}
	visited := map[string]bool{}
	var fields []field
	for len(next) > 0 {
		current, next = next, current[:0]
		count, nextCount = nextCount, map[string]int{}
		for _, it := range current {
			if visited[it.name] {
				continue
			}
			visited[it.name] = true
			i := -1
			for _, f := range it.st.Fields.List {
				names := f.Names
				embedded := len(names) == 0
				if embedded {
					names = []*ast.Ident{ast.NewIdent(embeddedName(f.Type))}
				}
				for _, n := range names {
					i++
					tagStr := ""
					if f.Tag != nil {
						tagStr, _ = strconv.Unquote(f.Tag.Value)
					}
					tag := reflect.StructTag(tagStr).Get("json")
					if embedded {
						if _, isPtr := f.Type.(*ast.StarExpr); isPtr {
							inner, _, _ := g.structOf(it.pkg, f.Type.(*ast.StarExpr).X)
							if inner != nil {
								return nil, fmt.Errorf("embedded pointer to struct %s", goTypeString(f.Type))
							}
						}
						inner, _, _ := g.structOf(it.pkg, f.Type)
						if !n.IsExported() && inner == nil {
							continue
						}
					} else if !n.IsExported() {
						continue
					}
					if tag == "-" {
						continue
					}
					name, opts, _ := strings.Cut(tag, ",")
					index := append(append([]int{}, it.index...), i)
					path := append(append([]string{}, it.path...), n.Name)
					ft := f.Type
					inner, innerPkg, innerTD := g.structOf(it.pkg, ft)
					if name != "" || !embedded || inner == nil {
						tagged := name != ""
						if name == "" {
							name = n.Name
						}
						fl := field{name: name, tagged: tagged, index: index, goName: n.Name, typ: ft, pkg: it.pkg, path: path}
						for _, o := range strings.Split(opts, ",") {
							switch o {
							case "omitempty":
								fl.omitEmpty = true
							case "omitzero":
								fl.omitZero = true
							case "string":
								if isScalar(it.pkg, ft, g) {
									fl.quoted = true
								}
							}
						}
						fields = append(fields, fl)
						if count[it.name] > 1 {
							fields = append(fields, fields[len(fields)-1])
						}
						continue
					}
					nextCount[innerTD.pkg.name+"."+innerTD.name]++
					if nextCount[innerTD.pkg.name+"."+innerTD.name] == 1 {
						next = append(next, item{st: inner, pkg: innerPkg, index: index, path: path, name: innerTD.pkg.name + "." + innerTD.name})
					}
				}
			}
		}
	}
	sort.SliceStable(fields, func(i, j int) bool {
		x := fields
		if x[i].name != x[j].name {
			return x[i].name < x[j].name
		}
		if len(x[i].index) != len(x[j].index) {
			return len(x[i].index) < len(x[j].index)
		}
		if x[i].tagged != x[j].tagged {
			return x[i].tagged
		}
		return lessIndex(x[i].index, x[j].index)
	})
	out := fields[:0]
	for advance, i := 0, 0; i < len(fields); i += advance {
		fi := fields[i]
		name := fi.name
		for advance = 1; i+advance < len(fields); advance++ {
			if fields[i+advance].name != name {
				break
			}
		}
		if advance == 1 {
			out = append(out, fi)
			continue
		}
		if dominant, ok := dominantField(fields[i : i+advance]); ok {
			out = append(out, dominant)
		}
	}
	fields = out
	sort.Slice(fields, func(i, j int) bool { return lessIndex(fields[i].index, fields[j].index) })
	return fields, nil
}

func dominantField(fields []field) (field, bool) {
	if len(fields) > 1 && len(fields[0].index) == len(fields[1].index) && fields[0].tagged == fields[1].tagged {
		return field{}, false
	}
	return fields[0], true
}

func lessIndex(a, b []int) bool {
	for k, x := range a {
		if k >= len(b) {
			return false
		}
		if x != b[k] {
			return x < b[k]
		}
	}
	return len(a) < len(b)
}

// isScalar reports whether the ",string" option applies (bool, numbers, string,
// possibly behind one pointer).
func isScalar(p *pkg, e ast.Expr, g *gen) bool {
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	id, ok := e.(*ast.Ident)
	if !ok {
		return false
	}
	if _, ok := builtinMap[id.Name]; ok {
		return true
	}
	if td := p.types[id.Name]; td != nil {
		return isScalar(p, td.spec.Type, g)
	}
	return false
}

// ---- output ----

func (g *gen) hasCustomJSON(td *typeDecl) bool {
	m := td.pkg.methods[td.name]
	return m["MarshalJSON"] || m["UnmarshalJSON"] || m["MarshalText"] || m["UnmarshalText"]
}

func (g *gen) write(outDir string) error {
	byPkg := map[*pkg][]*typeDecl{}
	for td := range g.needed {
		byPkg[td.pkg] = append(byPkg[td.pkg], td)
	}
	var mods []string
	for p, tds := range byPkg {
		sort.Slice(tds, func(i, j int) bool {
			if tds[i].file != tds[j].file {
				return tds[i].file < tds[j].file
			}
			return tds[i].name < tds[j].name
		})
		var b bytes.Buffer
		fmt.Fprintf(&b, "// Code generated by scripts/riir/typegen; DO NOT EDIT.\n\n")
		fmt.Fprintf(&b, "//! JSON data types of Go package %s (%s).\n\n", p.name, p.dir)
		b.WriteString("#![allow(non_camel_case_types, clippy::all)]\n\n")
		b.WriteString("#[allow(unused_imports)]\nuse veer_gocompat::json::{GoMap, GoSlice, GoValue, Number, RawJson};\n")
		b.WriteString("#[allow(unused_imports)]\nuse veer_gocompat::time::{GoDuration, GoTime};\n")
		lastFile := ""
		for _, td := range tds {
			if td.file != lastFile {
				fmt.Fprintf(&b, "\n// ---- %s/%s ----\n", p.dir, td.file)
				lastFile = td.file
			}
			if err := g.writeType(&b, td); err != nil {
				g.problems = append(g.problems, fmt.Sprintf("%s.%s: %v", p.name, td.name, err))
			}
		}
		// internal/app's types go into veer-app itself, so the port can give
		// them inherent methods as Go does; the other packages' types stay in
		// veer-model.
		path := filepath.Join(outDir, p.name+".rs")
		if p.name == appPackage {
			path = appModelPath
		} else {
			mods = append(mods, p.name)
		}
		if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
			return err
		}
	}
	sort.Strings(mods)
	var lib bytes.Buffer
	lib.WriteString("// Code generated by scripts/riir/typegen; DO NOT EDIT.\n\n")
	lib.WriteString("//! JSON-tagged data types of the Go daemon's internal/ packages, generated by\n//! scripts/riir/typegen from the Go source. Each module is one Go package;\n//! internal/app's types are generated into veer-app (src/model.rs).\n\n")
	for _, m := range mods {
		fmt.Fprintf(&lib, "pub mod %s;\n", m)
	}
	return os.WriteFile(filepath.Join(outDir, "lib.rs"), lib.Bytes(), 0o644)
}

func (g *gen) writeType(b *bytes.Buffer, td *typeDecl) error {
	rname := rustTypeName(td)
	goName := td.pkg.name + "." + td.name
	custom := g.hasCustomJSON(td)
	if custom {
		g.custom = append(g.custom, goName)
	}
	switch t := td.spec.Type.(type) {
	case *ast.StructType:
		fields, err := g.typeFields(td, t)
		if err != nil {
			fmt.Fprintf(b, "\n/// Go `%s`: RIIR-TODO %v\n#[derive(Debug, Clone, Default)]\npub struct %s;\n", goName, err, rname)
			return err
		}
		type rf struct {
			field
			rust string
			err  error
		}
		var rfs []rf
		for _, f := range fields {
			rt, err := g.rustType(f.pkg, f.typ)
			rfs = append(rfs, rf{field: f, rust: rt, err: err})
		}
		for _, f := range rfs {
			if f.err != nil {
				fmt.Fprintf(b, "\n/// Go `%s`: RIIR-TODO field %s: %v\n#[derive(Debug, Clone, Default)]\npub struct %s;\n", goName, f.goName, f.err, rname)
				return fmt.Errorf("field %s: %v", f.goName, f.err)
			}
		}
		fmt.Fprintf(b, "\n")
		if custom {
			fmt.Fprintf(b, "/// Go `%s` (RIIR-CUSTOM-JSON: Go has its own JSON methods; impls are hand-written).\n", goName)
			fmt.Fprintf(b, "#[derive(Debug, Clone, Default)]\npub struct %s {\n", rname)
			for _, f := range rfs {
				fmt.Fprintf(b, "    pub %s: %s,\n", snake(strings.Join(f.path, "_")), f.rust)
			}
			b.WriteString("}\n")
			return nil
		}
		fmt.Fprintf(b, "veer_gocompat::go_json_struct! {\n")
		fmt.Fprintf(b, "    /// Go `%s`.\n", goName)
		fmt.Fprintf(b, "    #[derive(Debug, Clone, Default)]\n")
		fmt.Fprintf(b, "    pub struct %s [%q] {\n", rname, goName)
		seen := map[string]int{}
		for _, f := range rfs {
			fname := snake(strings.Join(f.path, "_"))
			if n := seen[fname]; n > 0 {
				fname = fmt.Sprintf("%s_%d", fname, n+1)
			}
			seen[fname]++
			var opts []string
			if f.omitEmpty {
				opts = append(opts, "omitempty")
			}
			if f.omitZero {
				opts = append(opts, "omitzero")
			}
			if f.quoted {
				opts = append(opts, "string")
			}
			line := fmt.Sprintf("        pub %s: %s => %q", fname, f.rust, f.name)
			if len(opts) > 0 {
				line += " [" + strings.Join(opts, ", ") + "]"
			}
			if id, ok := f.typ.(*ast.Ident); ok && intGoTypes[id.Name] {
				line += fmt.Sprintf(" as %q", id.Name)
			}
			if len(f.path) > 1 {
				fmt.Fprintf(b, "        /// Promoted from embedded %s.\n", strings.Join(f.path[:len(f.path)-1], "."))
			}
			b.WriteString(line + ",\n")
		}
		b.WriteString("    }\n")
		// Fields encoding/json ignores (unexported or tagged "-") are part
		// of the Go value the port works with; declare them without JSON.
		var extra []string
		for _, f := range t.Fields.List {
			if len(f.Names) == 0 {
				continue
			}
			for _, n := range f.Names {
				if n.IsExported() && !tagSkip(f) {
					continue
				}
				rt, err := g.rustType(td.pkg, f.Type)
				if err != nil {
					g.hidden = append(g.hidden, fmt.Sprintf("%s.%s: %v", goName, n.Name, err))
					continue
				}
				name := snake(n.Name)
				if seen[name] > 0 {
					name += "_hidden"
				}
				extra = append(extra, fmt.Sprintf("        /// Go `%s` (not in JSON).\n        pub %s: %s,\n", n.Name, name, rt))
			}
		}
		if len(extra) > 0 {
			b.WriteString("    extra {\n")
			for _, e := range extra {
				b.WriteString(e)
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
		return nil
	default:
		rt, err := g.rustType(td.pkg, td.spec.Type)
		if err != nil {
			fmt.Fprintf(b, "\n/// Go `%s`: RIIR-TODO %v\npub type %s = GoValue;\n", goName, err, rname)
			return err
		}
		note := ""
		if custom {
			note = " (RIIR-CUSTOM-JSON: Go has its own JSON methods; this alias encodes like the underlying type)"
		}
		fmt.Fprintf(b, "\n/// Go `%s` (`%s`)%s.\npub type %s = %s;\n", goName, goTypeString(td.spec.Type), note, rname, rt)
		return nil
	}
}

func sortedPkgNames(m map[string]*pkg) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]*typeDecl) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
