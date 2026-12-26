//go:build ignore

// Writes rulesets.txt, the binary rule sets src/formats is tested with:
// name, what the reader skips, the names it must find, the file in hex. A
// name is written as in the `domains` of a rule set: `example.com` covers
// everything under it, `=host.example.com` that name only; `many` stands for
// the names of many().
// The .srs files come from sing-box's common/srs, the .mrs files from
// Mihomo's component/trie behind the header of rules/provider's
// ConvertToMrs, the .dat file from Mihomo's component/geodata.
// Run it in a module that requires both: go run rulesets.go > rulesets.txt
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/metacubex/mihomo/component/cidr"
	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/component/trie"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"google.golang.org/protobuf/proto"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func line(name string, skipped int, want string, data []byte) {
	fmt.Println(name, skipped, want, hex.EncodeToString(data))
}

func singBox(name string, skipped int, want, text string, adguard ...string) {
	var set option.PlainRuleSetCompat
	check(json.Unmarshal([]byte(text), &set))
	plain, err := set.Upgrade()
	check(err)
	if len(adguard) > 0 {
		plain.Rules[0].DefaultOptions.AdGuardDomain = adguard
	}
	var out bytes.Buffer
	check(srs.Write(&out, plain, set.Version))
	line(name, skipped, want, out.Bytes())
}

func mrs(name string, skipped int, want string, behavior byte, count int, write func(io.Writer) error) {
	var out bytes.Buffer
	encoder, err := zstd.NewWriter(&out)
	check(err)
	_, err = encoder.Write([]byte{'M', 'R', 'S', 1, behavior})
	check(err)
	check(binary.Write(encoder, binary.BigEndian, int64(count)))
	check(binary.Write(encoder, binary.BigEndian, int64(0)))
	check(write(encoder))
	check(encoder.Close())
	line(name, skipped, want, out.Bytes())
}

func mihomo(name string, skipped int, want string, names []string) {
	var set trie.DomainSetBuilder
	for _, name := range names {
		check(set.Insert(name))
	}
	mrs(name, skipped, want, 0, len(names), set.Build().WriteBin)
}

// many is a list large enough for several zstd sequences and bitmap words:
// name i covers what is under it when i is even.
func many() (exact, suffix []string) {
	for i := 0; i < 1500; i++ {
		name := fmt.Sprintf("h%d.z%d.example", i*7919%10007, i%37)
		if i%2 == 0 {
			suffix = append(suffix, name)
		} else {
			exact = append(exact, name)
		}
	}
	return
}

func quoted(names []string) string {
	return `"` + strings.Join(names, `","`) + `"`
}

func domain(kind router.Domain_Type, value string, attributes ...string) *router.Domain {
	d := &router.Domain{Type: kind, Value: value}
	for _, key := range attributes {
		d.Attribute = append(d.Attribute, &router.Domain_Attribute{Key: key, TypedValue: &router.Domain_Attribute_BoolValue{BoolValue: true}})
	}
	return d
}

func main() {
	fmt.Println("# name, what is skipped, names, file in hex; written by rulesets.go")
	plain := `"domain":["one.example","www.two.example"],"domain_suffix":["two.example",".under.example","cn"]`
	// Version 1 writes a suffix as two keys, later ones as one.
	singBox("v1.srs", 0, "=one.example,two.example,under.example,cn,=www.two.example", `{"version":1,"rules":[{`+plain+`}]}`)
	singBox("v2.srs", 0, "=one.example,two.example,under.example,cn,=www.two.example", `{"version":2,"rules":[{`+plain+`}]}`)
	singBox("mixed.srs", 11, "=a.cn,b.cn,c.cn,=d.cn", `{"version":3,"rules":[
		{"domain":["a.cn"],"domain_suffix":["b.cn","c.cn"],"domain_keyword":["qq","wx"],"domain_regex":["^x"],"ip_cidr":["1.0.1.0/24","2001:250::/35"]},
		{"domain":["no.cn"],"query_type":["A"],"network":["tcp"],"source_ip_cidr":["10.0.0.0/8"],"source_port":[1],"source_port_range":["1:2"],"port":[53,80],"port_range":["1:2"],
		 "process_name":["p"],"process_path":["/p"],"process_path_regex":["^p"],"package_name":["q"],"network_type":["wifi"],"network_is_expensive":true,"network_is_constrained":true,"wifi_ssid":["s"],"wifi_bssid":["b"]},
		{"domain_suffix":["not.cn"],"invert":true},
		{"type":"logical","mode":"or","rules":[{"domain":["d.cn"]},{"ip_cidr":["42.0.0.0/8"]},{"domain":["e.cn"],"port":443}]},
		{"type":"logical","mode":"and","rules":[{"domain":["f.cn"]},{"port":443}]},
		{"type":"logical","mode":"or","invert":true,"rules":[{"domain":["g.cn"]}]}]}`)
	singBox("adguard.srs", 3, "ads.example,=only.example,x.example", `{"version":5,"rules":[
		{"domain_suffix":["x.example"]},
		{"domain":["y.example"],"package_name_regex":["^a"],"network_interface_address":{"wifi":["192.168.0.0/16","fd00::/8"]},"default_interface_address":["10.0.0.0/8"]}]}`,
		"||ads.example^", "|only.example^", "floating.example^", "||open.example")
	singBox("addresses.srs", 1, "-", `{"version":2,"rules":[{"ip_cidr":["1.0.1.0/24"]}]}`)
	exact, suffix := many()
	singBox("many.srs", 0, "many", `{"version":3,"rules":[{"domain":[`+quoted(exact)+`],"domain_suffix":[`+quoted(suffix)+`]}]}`)

	mihomo("plain.mrs", 1, "=one.example,two.example,under.example,star.example,=www.three.example",
		[]string{"one.example", "+.two.example", ".under.example", "*.star.example", "a.*.mid.example", "www.three.example"})
	lines := append([]string{}, exact...)
	for _, name := range suffix {
		lines = append(lines, "+."+name)
	}
	mihomo("many.mrs", 0, "many", lines)
	addresses := cidr.NewIpCidrSet()
	check(addresses.AddIpCidrForString("1.0.1.0/24"))
	check(addresses.Merge())
	mrs("addresses.mrs", 1, "-", 1, 1, addresses.WriteBin)

	list := &router.GeoSiteList{Entry: []*router.GeoSite{
		{CountryCode: "ADS", Domain: []*router.Domain{domain(router.Domain_Domain, "ads.example")}},
		{CountryCode: "CN", Domain: []*router.Domain{
			domain(router.Domain_Domain, "cn"), domain(router.Domain_Full, "www.one.example"),
			domain(router.Domain_Plain, "qq"), domain(router.Domain_Regex, "^x[0-9]+$")}},
		{CountryCode: "EMPTY"},
		{CountryCode: "GEOLOCATION-!CN", Domain: []*router.Domain{domain(router.Domain_Domain, "abroad.example")}},
		{CountryCode: "GOOGLE", Domain: []*router.Domain{
			domain(router.Domain_Domain, "google.example"), domain(router.Domain_Domain, "ads.google.example", "ads"),
			domain(router.Domain_Full, "cn.google.example", "cn", "ads"), domain(router.Domain_Regex, "^ads", "ads")}},
	}}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(list)
	check(err)
	line("geosite.dat", 2, "cn,=www.one.example", data)
}
