//go:build ignore

// Writes rulesets.txt, the binary rule sets src/ipset.rs is tested with:
// name, rules the reader skips, the prefixes it must find, the file in hex.
// The .srs files come from sing-box's common/srs, the .mrs files from
// Mihomo's component/cidr behind the header of rules/provider's
// ConvertToMrs. Run it in a module that requires both:
// go run rulesets.go > rulesets.txt
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/metacubex/mihomo/component/cidr"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func singBox(name string, skipped int, want, text string, adguard ...string) {
	var set option.PlainRuleSetCompat
	check(json.Unmarshal([]byte(text), &set))
	plain, err := set.Upgrade()
	check(err)
	plain.Rules[0].DefaultOptions.AdGuardDomain = adguard
	var out bytes.Buffer
	check(srs.Write(&out, plain, set.Version))
	fmt.Println(name, skipped, want, hex.EncodeToString(out.Bytes()))
}

func mihomo(name string, skipped int, want string, behavior byte, prefixes []string) {
	set := cidr.NewIpCidrSet()
	for _, prefix := range prefixes {
		check(set.AddIpCidrForString(prefix))
	}
	check(set.Merge())
	var out bytes.Buffer
	encoder, err := zstd.NewWriter(&out)
	check(err)
	_, err = encoder.Write([]byte{'M', 'R', 'S', 1, behavior})
	check(err)
	check(binary.Write(encoder, binary.BigEndian, int64(len(prefixes))))
	check(binary.Write(encoder, binary.BigEndian, int64(0)))
	check(set.WriteBin(encoder))
	check(encoder.Close())
	fmt.Println(name, skipped, want, hex.EncodeToString(out.Bytes()))
}

func main() {
	fmt.Println("# name, skipped rules, prefixes, file in hex; written by rulesets.go")
	singBox("plain.srs", 0, "1.0.1.0/24,1.0.2.0/23,36.0.0.0/8,2001:250::/35", `{"version":1,"rules":[{"ip_cidr":["1.0.1.0/24","1.0.2.0/23","36.0.0.0/8","2001:250::/35"]}]}`)
	singBox("mixed.srs", 7, "1.0.1.0/24,42.0.0.0/8", `{"version":3,"rules":[
		{"domain":["a.cn"],"domain_suffix":["b.cn","c.cn"],"domain_keyword":["qq"],"domain_regex":["^x"],"ip_cidr":["1.0.1.0/24"]},
		{"query_type":["A"],"network":["tcp"],"ip_cidr":["2.0.0.0/8"],"source_ip_cidr":["10.0.0.0/8"],"source_port":[1],"source_port_range":["1:2"],"port":[53,80],"port_range":["1:2"],
		 "process_name":["p"],"process_path":["/p"],"process_path_regex":["^p"],"package_name":["q"],"network_type":["wifi"],"network_is_expensive":true,"network_is_constrained":true,"wifi_ssid":["s"],"wifi_bssid":["b"]},
		{"ip_cidr":["3.0.0.0/8"],"invert":true},
		{"type":"logical","mode":"or","rules":[{"ip_cidr":["42.0.0.0/8"]},{"domain":["d.cn"]}]},
		{"type":"logical","mode":"and","rules":[{"ip_cidr":["43.0.0.0/8"]},{"port":443}]}]}`)
	singBox("newest.srs", 2, "1.0.8.0/21", `{"version":5,"rules":[
		{"ip_cidr":["1.0.8.0/21"]},
		{"ip_cidr":["5.0.0.0/8"],"package_name_regex":["^a"],"network_interface_address":{"wifi":["192.168.0.0/16","fd00::/8"]},"default_interface_address":["10.0.0.0/8"]}]}`, "||ads.example^")
	singBox("domains.srs", 1, "-", `{"version":2,"rules":[{"domain_suffix":["example.cn"]}]}`)
	mihomo("plain.mrs", 0, "1.0.1.0/24,1.0.2.0/23,36.0.0.0/8,2001:250::/35", 1, []string{"1.0.1.0/24", "1.0.2.0/23", "36.0.0.0/8", "2001:250::/35"})
	var many, want []string
	for i := 0; i < 400; i++ {
		many = append(many, fmt.Sprintf("%d.%d.%d.0/24", 1+i%200, i*7%256, i*13%128*2))
	}
	for a := 1; a <= 200; a++ {
		for _, i := range []int{a - 1, a + 199} {
			want = append(want, fmt.Sprintf("%03d.%03d.%03d", a, i*7%256, i*13%128*2))
		}
	}
	for at := 0; at < len(want); at += 2 {
		if want[at] > want[at+1] {
			want[at], want[at+1] = want[at+1], want[at]
		}
	}
	for at, text := range want {
		var a, b, c int
		_, err := fmt.Sscanf(text, "%d.%d.%d", &a, &b, &c)
		check(err)
		want[at] = fmt.Sprintf("%d.%d.%d.0/24", a, b, c)
	}
	mihomo("many.mrs", 0, strings.Join(want, ","), 1, many)
	mihomo("domains.mrs", 3, "-", 0, []string{"1.0.1.0/24", "1.0.2.0/23", "36.0.0.0/8"})
}
