use super::text::MAX_LINE;
use super::*;
use crate::rules::{domain_entry, Table};

/// Reads a list fed in parts of `size` bytes: what it holds and its format.
fn read_in(category: &str, data: &[u8], size: usize) -> Result<(Found, &'static str)> {
    let mut reader = Reader::new(category);
    for part in data.chunks(size.max(1)) {
        reader.feed(part)?;
    }
    let found = reader.finish()?;
    Ok((found, reader.format()))
}

fn read(data: &[u8]) -> Result<(Found, &'static str)> {
    read_in("", data, data.len())
}

/// Names as in the `domains` of a rule set, as a table.
fn table<'a>(names: impl IntoIterator<Item = &'a str>) -> Table {
    Table::from_unsorted(names.into_iter().map(|name| domain_entry(name).unwrap_or_else(|| panic!("{name}"))).collect())
}

/// The list holds these names (separated by spaces) and skips that much,
/// whatever parts it arrives in.
#[track_caller]
fn holds(category: &str, data: &[u8], format: &str, names: &str, skipped: u64) {
    for size in [1, 7, HEAD - 1, HEAD, HEAD + 1, data.len()] {
        let (found, read_as) = read_in(category, data, size).unwrap_or_else(|error| panic!("parts of {size}: {error}"));
        assert_eq!(read_as, format);
        assert_eq!(found.skipped, skipped, "parts of {size}");
        assert_eq!(Table::from_unsorted(found.entries), table(names.split_whitespace()), "parts of {size}");
    }
}

#[track_caller]
fn fails(category: &str, data: &[u8], error: &str) {
    for size in [1, HEAD, data.len()] {
        assert_eq!(read_in(category, data, size).map(|(found, format)| (found.entries.len(), format)), Err(error.to_string()), "parts of {size}");
    }
}

#[test]
fn hosts_plain_adblock_and_dnsmasq_lists() {
    let list = concat!(
        "# comment\n",
        "! adblock comment\n",
        "[Adblock Plus 2.0]\n",
        "\n",
        "0.0.0.0 a.example b.example # trailing\n",
        "127.0.0.1 localhost\n",
        "::1 ip6-localhost c.example\n",
        ":: d.example\r\n",
        "e.example\n",
        "*.f.example\n",
        ".g.example\n",
        "||h.example^\n",
        "||i.example^$important\n",
        "@@||j.example^\n",
        "address=/k.example/l.example/0.0.0.0\n",
        "server=/m.example/1.2.3.4\n",
        "local=/n.example/\n",
        "||o.example^$third-party\n",
        "||p.example/path^\n",
        "||*.q.example^\n",
        "192.168.1.1 router.example\n",
        "two words\n",
        "ü.example\n",
        "address=/#/0.0.0.0\n",
        "r.example",
    );
    let names = "=a.example =b.example =c.example =d.example e.example f.example g.example h.example i.example k.example l.example m.example n.example r.example";
    // Skipped: o, p, q, the router line, two words, non-ASCII, address=/#/.
    holds("", list.as_bytes(), "text", names, 7);
    assert_eq!(Table::from_unsorted(read(list.as_bytes()).unwrap().0.exceptions), table(["j.example"]));
}

#[test]
fn dnsmasq_server_and_local_lines() {
    let list = concat!(
        "server=/a.example/223.5.5.5\n",
        "server=/b.example/c.example/223.5.5.5#5353\n",
        "server=/d.example/\n",
        "server=/e.example/#\n",
        "local=/f.example/\n",
        "local=/g.example/h.example/\n",
        "server=/.i.example/2400:3200::1\n",
        "server=/*.j.example/1.1.1.1@eth0\r\n",
        "server=1.1.1.1\n",
        "server=//1.1.1.1\n",
        "server=/k.example\n",
        "server=/l.example/bad name/1.1.1.1\n",
        "ipset=/m.example/set\n",
    );
    holds("", list.as_bytes(), "text", "a.example b.example c.example d.example e.example f.example g.example h.example i.example j.example", 5);
}

#[test]
fn clash_surge_and_quantumult_lines() {
    // Rules of Clash, Mihomo and Surge; Quantumult X says HOST.
    let list = concat!(
        "; a comment\n",
        "// another\n",
        "DOMAIN,a.example\n",
        "DOMAIN-SUFFIX,b.example\n",
        "DOMAIN-SUFFIX,c.example,Proxy,no-resolve\n",
        "domain-suffix , .d.example , DIRECT\n",
        "HOST,e.example,proxy\n",
        "host-suffix, f.example, proxy\r\n",
        "DOMAIN,g.example // the last one\n",
        "DOMAIN-SUFFIX,cn # top level\n",
        "DOMAIN-KEYWORD,ads\n",
        "HOST-KEYWORD,ads,reject\n",
        "DOMAIN-WILDCARD,*.x.example\n",
        "IP-CIDR,1.0.1.0/24,no-resolve\n",
        "USER-AGENT,Game*\n",
        "AND,((DOMAIN,x.example),(DST-PORT,443))\n",
        "DOMAIN,\n",
        "DOMAIN-SUFFIX,bad name\n",
        "DOMAIN-SUFFIX,bad..example\n",
    );
    holds("", list.as_bytes(), "text", "=a.example b.example c.example d.example =e.example f.example =g.example cn bad", 8);

    // In the domain lists of Clash and Mihomo a bare name is that name only,
    // wherever the first +. comes.
    holds("", b"www.a.example\n+.b.example\nc.example\n*.d.example\n", "text", "=www.a.example b.example =c.example d.example", 0);
    // Without any +. it is an ordinary list of names.
    holds("", b".a.example\nb.example\n", "text", "a.example b.example", 0);
    holds("", b"a.example\n+.\n+.b..example\n", "text", "a.example", 2);
}

#[test]
fn yaml_lists_of_clash() {
    let list = concat!(
        "# NAME: a list\n",
        "---\n",
        "name: list\n",
        "payload: # rules\n",
        "  # more\n",
        "  - '+.a.example'\n",
        "  - \"b.example\" # only this one\n",
        "  - .c.example\n",
        "- '*.d.example'\r\n",
        "\n",
        "  - DOMAIN,e.example\n",
        "  - 'DOMAIN-SUFFIX,f.example'\n",
        "  - DOMAIN-SUFFIX,g.example,Proxy # with a target\n",
        "  - DOMAIN-KEYWORD,ads\n",
        "  - IP-CIDR,1.0.1.0/24\n",
        "  - 'a.*.x.example'\n",
        "  stray\n",
        "  - h.example\n",
        "other:\n",
        "  - no.example\n",
        "rules:\n",
        "  - DOMAIN,i.example,DIRECT\n",
    );
    holds("", list.as_bytes(), "yaml", "a.example =b.example c.example d.example =e.example f.example g.example =h.example =i.example", 5);
    // A list in one line is not read.
    assert!(read(b"payload: ['+.a.example']\n").unwrap().0.entries.is_empty());
}

#[test]
fn v2fly_domain_lists() {
    // The data files of domain-list-community, then the lists of its releases.
    let list = concat!(
        "# comment\n",
        "a.example\n",
        "b.example @ads # with an attribute\n",
        "full:www.c.example\n",
        "full:www.d.example @cn @!cn &group\n",
        "domain:e.example\n",
        "include:other @ads\n",
        "keyword:ads\n",
        "regexp:^ads[0-9]+ ?\\.example$\n",
        "full:bad name\n",
        "domain:\n",
        "domain:f.example:@ads,@cn\n",
        "full:www.g.example:@!cn\n",
        "regexp:(^|\\.)x\\.example$:@ads\n",
    );
    holds("", list.as_bytes(), "text", "a.example b.example =www.c.example =www.d.example e.example f.example =www.g.example", 6);
}

#[test]
fn a_line_cut_between_parts_is_read_whole() {
    let text = "0.0.0.0 first.example\n||second.example^\nthird.example\r\n+.fourth.example";
    for size in 1..text.len() {
        let (found, _) = read_in("", text.as_bytes(), size).unwrap();
        assert_eq!((found.entries.len(), found.skipped), (4, 0), "parts of {size}");
        assert_eq!(Table::from_unsorted(found.entries), table(["=first.example", "second.example", "=third.example", "fourth.example"]), "parts of {size}");
    }
}

#[test]
fn an_overlong_line_is_skipped_without_being_kept() {
    let mut found = Found::default();
    let mut text = text::Text::default();
    text.feed(b"a.example\n", &mut found);
    for part in vec![b'x'; MAX_LINE + 10].chunks(1000) {
        text.feed(part, &mut found);
        assert!(text.carried() <= MAX_LINE);
    }
    text.feed(b"yyy\nb.example\n", &mut found);
    text.feed(&vec![b'z'; MAX_LINE + 1], &mut found);
    text.finish(&mut found);
    assert_eq!(Table::from_unsorted(found.entries), table(["a.example", "b.example"]));
    assert_eq!(found.skipped, 2);
}

#[test]
fn the_format_is_told_by_the_first_bytes() {
    // A byte-order mark is not part of the first name.
    holds("", "\u{feff}a.example\n".as_bytes(), "text", "a.example", 0);
    holds("", "\u{feff} \r\n{\"rules\":[{\"domain\":[\"a.example\"]}]}".as_bytes(), "json", "=a.example", 0);
    // Text that begins like a binary format.
    holds("", b"SRS.example\nsrs\n", "text", "srs.example srs", 0);
    holds("", b"\n\n\na.example\n", "text", "a.example", 0);
    holds("", b"\n!\n# a comment of the length that the byte above it says\na.example\n", "text", "a.example", 0);
    holds("", b"", "text", "", 0);
    holds("", b"MRS\n", "text", "mrs", 0);
    fails("", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", "the list is a gzip file, which is not supported");
}

#[test]
fn sing_box_source_rule_sets() {
    let json = r#" {"version": 3, "comment": {"rules": [{"domain": "no.example"}], "x": [[1, -2.5e3, null], {}]}, "rules": [
        {"domain": ["a.example", "www.b.example"], "domain_suffix": ["b.example", ".c.example", "cn"]},
        {"domain": "d.example", "domain_suffix": "e.example"},
        {"domain_suffix": ["f.example"], "domain_keyword": ["ads", "x"], "domain_regex": "^x", "ip_cidr": ["1.0.1.0/24"], "invert": false},
        {"port": 53, "domain": ["no1.example"], "domain_regex": ["^y"]},
        {"domain": ["no2.example"], "process_name": ["p"]},
        {"domain": ["no3.example"], "invert": true},
        {"type": "logical", "mode": "or", "rules": [{"domain": ["g.example"]}, {"domain": ["no4.example"], "port": [443]}, {"ip_cidr": ["1.0.0.0/24"]}]},
        {"rules": [{"domain": ["h.example"]}], "mode": "or", "type": "logical"},
        {"type": "logical", "mode": "and", "rules": [{"domain": ["no5.example"]}, {"port": 443}]},
        {"type": "logical", "mode": "or", "invert": true, "rules": [{"domain": ["no6.example"]}]},
        {"type": "default", "domain": ["\u0069.example", "j\u002eexample", "k\/x.example", "\u4e2d.example", "l.example"]},
        {"domain": ["bad name", "", 5, null, ["x.example"], "m.example"]},
        {}
    ]}
"#;
    let names = "=a.example =www.b.example b.example c.example cn =d.example e.example f.example =g.example =h.example =i.example =j.example =l.example =m.example";
    // 4 in the third rule, one for each of the rules left out (3, 1 of three,
    // 1, 1), the address in the first logical one, 2 and 2 of the last names.
    holds("", json.as_bytes(), "json", names, 4 + 3 + 2 + 1 + 1 + 2 + 2);
}

#[test]
fn malformed_json_is_an_error() {
    let invalid = "the list is not valid JSON";
    for bad in [
        r#"{"rules" [{}]}"#,
        r#"{"rules": [{}}"#,
        r#"{"rules": [{]]}"#,
        r#"{"rules": [{"domain": ["a.example" "b.example"]}]}"#,
        r#"{"rules": [{"domain": tru}]}"#,
        r#"{"rules": [{"domain": -inf}]}"#,
        r#"{"rules": [{"domain": 1.2.3}]}"#,
        r#"{"rules": [{"domain": "\x41"}]}"#,
        r#"{"rules": [{"domain": "\u00g0"}]}"#,
        "{\"rules\": [{\"domain\": \"a\nb\"}]}",
        r#"{"rules": []} x"#,
        r#"{"rules": []} {}"#,
        r#"{rules: []}"#,
        r#"{,}"#,
        "{'rules': []}",
    ] {
        fails("", bad.as_bytes(), invalid);
    }
    let early = "the JSON list ends early";
    let whole = r#"{"version":2,"rules":[{"domain":["a.example"],"invert":false}]}"#;
    assert!(read(whole.as_bytes()).is_ok());
    for end in 1..whole.len() {
        fails("", &whole.as_bytes()[..end], early);
    }
    fails("", br#"{"version": 2}"#, "the JSON file has no rules: it is not a sing-box rule set");
    fails("", br#"{"rules": {"domain": ["a.example"]}}"#, "the JSON file has no rules: it is not a sing-box rule set");
    let deep = format!("{{\"rules\":{}", "[".repeat(100_000));
    fails("", deep.as_bytes(), "the JSON list is nested too deep");
    // A string of any length is passed over, and takes no room.
    let long = format!(r#"{{"rules":[{{"domain_regex":["{}"],"domain":["{}","a.example"]}}]}}"#, "x".repeat(300_000), "y".repeat(300_000));
    holds("", long.as_bytes(), "json", "=a.example", 2);
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// The files of data/rulesets.txt: name, what is skipped, names, file.
fn files() -> Vec<(&'static str, u64, String, Vec<u8>)> {
    let lines = include_str!("data/rulesets.txt").lines().filter(|line| !line.starts_with('#'));
    lines
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let [name, skipped, names, file] = fields[..] else { panic!("{line}") };
            let names = match names {
                "-" => String::new(),
                // The same as many() in data/rulesets.go.
                "many" => (0..1500).map(|i| format!("{}h{}.z{}.example ", if i % 2 == 0 { "" } else { "=" }, i * 7919 % 10007, i % 37)).collect(),
                names => names.replace(',', " "),
            };
            (name, skipped.parse().unwrap(), names, unhex(file))
        })
        .collect()
}

/// One of the files of data/rulesets.txt.
pub fn file(name: &str) -> Vec<u8> {
    files().into_iter().find(|file| file.0 == name).unwrap().3
}

/// Files that the cores' own code wrote (data/rulesets.go).
#[test]
fn binary_rule_sets_of_the_cores() {
    let mut seen = Vec::new();
    for (name, skipped, names, data) in files() {
        seen.push(name);
        match name {
            "addresses.mrs" => fails("", &data, "the rule set has addresses, not domain names"),
            "geosite.dat" => holds("cn", &data, "geosite", &names, skipped),
            _ => holds("", &data, name.rsplit('.').next().unwrap(), &names, skipped),
        }
    }
    assert_eq!(seen, ["v1.srs", "v2.srs", "mixed.srs", "adguard.srs", "addresses.srs", "many.srs", "plain.mrs", "many.mrs", "addresses.mrs", "geosite.dat"]);
}

/// Cut or changed files are errors or other lists, never a panic, a loop or
/// more memory than the limits allow.
#[test]
fn damaged_binary_files() {
    for (name, _, _, data) in files() {
        let category = if name == "geosite.dat" { "google" } else { "" };
        let step = 1 + data.len() / 400;
        for at in (0..data.len()).step_by(step) {
            // Cut inside the first bytes it can look like text.
            let cut = read_in(category, &data[..at], at);
            assert!(cut.is_err() || cut.is_ok_and(|(_, format)| format == "text" && at < 16), "{name} cut at {at}");
            for change in [0x01, 0x15, 0x80, 0xff] {
                let mut changed = data.clone();
                changed[at] ^= change;
                let _ = read_in(category, &changed, changed.len());
            }
        }
    }
    let mut checksum = file("v2.srs");
    *checksum.last_mut().unwrap() ^= 1;
    fails("", &checksum, "the rule set does not unpack");
    let mut version = file("v2.srs");
    version[3] = 6;
    fails("", &version, "sing-box rule sets of version 6 are not supported");
    fails("", b"SRS\x02", "the rule set ends early");
}

/// A `.srs` file around `rules`, whose count comes first.
fn srs(rules: &[u8]) -> Vec<u8> {
    let mut file = b"SRS\x02".to_vec();
    file.extend(miniz_oxide::deflate::compress_to_vec_zlib(rules, 6));
    file
}

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// A rule with a set of the given words and labels.
fn set(leaves: &[u64], bitmap: &[u64], labels: &[u8]) -> Vec<u8> {
    let mut out = vec![1, 0, 2, 0];
    for words in [leaves, bitmap] {
        out.extend(varint(words.len() as u64));
        out.extend(words.iter().flat_map(|word| word.to_be_bytes()));
    }
    out.extend(varint(labels.len() as u64));
    out.extend(labels);
    out.extend([0xff, 0]);
    out
}

#[test]
fn sets_that_are_no_trees() {
    // `ab` and `a`, reversed `ba` and `a`: the nodes are the root, a, b, ba.
    holds("", &srs(&set(&[0b1010], &[0b1101100], b"aba")), "srs", "=a =ab", 0);
    let damaged = "the rule set is damaged";
    for (leaves, bitmap, labels) in [
        (&[1u64][..], &[][..], &b""[..]),
        (&[1], &[0], b""),
        (&[1], &[0b111], b"a"),
        (&[1], &[0b100], b"ab"),
        (&[1], &[0b1101100], b"abaa"),
        (&[1], &[u64::MAX, u64::MAX], b"a"),
        (&[], &[1 << 63], &[b'a'; 64]),
    ] {
        fails("", &srs(&set(leaves, bitmap, labels)), damaged);
    }
    // As many ones as a tree has, but the edges belong to the second node,
    // which leads to itself and is never reached.
    holds("", &srs(&set(&[u64::MAX], &[0b1110001], b"abc")), "srs", "", 0);
    // Leaves that are not there are no names.
    holds("", &srs(&set(&[], &[0b1101100], b"aba")), "srs", "", 0);
    // A chain longer than any name ends at its limit.
    let (mut bitmap, mut leaves) = (vec![0u64; 64], vec![0u64; 32]);
    for node in 0..2000usize {
        let one = 2 * node + 1;
        bitmap[one / 64] |= 1 << (one % 64);
    }
    bitmap[4000 / 64] |= 1 << (4000 % 64);
    leaves[0] = 1 << 5;
    holds("", &srs(&set(&leaves, &bitmap, &[b'a'; 2000])), "srs", "=aaaaa", 1);
}

/// A small file can repeat long names in ways that do not count as entries,
/// so the work is counted by itself.
#[test]
fn the_names_of_a_binary_rule_set_are_walked_for_a_bounded_time() {
    let error = Err("the names in the rule set are too long together".to_string());
    let set = set(&[0b1010], &[0b1101100], b"aba");
    let walk = |walked: u64, file: &[u8]| {
        let mut found = Found { walked, ..Found::default() };
        packed::srs(file, &mut found).map(|()| (found.count(), found.skipped, found.walked - walked))
    };
    // Three steps, and names of one and two characters.
    let one = [&[1][..], &set].concat();
    assert_eq!(walk(0, &srs(&one[1..])), Ok((2, 0, 6)));
    assert_eq!(walk(MAX_WALK - 6, &srs(&one[1..])), Ok((2, 0, 6)));
    assert_eq!(walk(MAX_WALK - 5, &srs(&one[1..])), error);
    // Rules with a further condition take their names back, not the work.
    // The set stands between "a rule", its kind and the end.
    let rule = &set[1..];
    let further = [&rule[..rule.len() - 2], &[19, 0xff, 0]].concat();
    let repeated = [vec![100], further.repeat(100)].concat();
    assert_eq!(walk(0, &srs(&repeated)), Ok((0, 100, 600)));
    assert_eq!(walk(MAX_WALK - 599, &srs(&repeated)), error);
    // Also in rules in rules, which end at once.
    let nested = [&[1, 1, 1, 100][..], &further.repeat(100), &[0]].concat();
    assert_eq!(walk(MAX_WALK - 599, &srs(&nested)), error);
    let mut mrs = Found { walked: MAX_WALK, ..Found::default() };
    assert_eq!(packed::mrs(file("plain.mrs"), &mut mrs), error.map(|_: (usize, u64, u64)| ()));
}

#[test]
fn what_unpacks_to_too_much() {
    // A count that the file does not hold takes no memory.
    for (rules, error) in [
        ([vec![1, 0, 2, 0], varint(1 << 60)].concat(), "a set of names in the rule set is too large"),
        ([vec![1, 0, 2, 0], varint(1 << 20)].concat(), "the rule set ends early"),
        ([vec![1, 0, 3], varint(u64::MAX)].concat(), "the rule set ends early"),
        ([vec![1, 0, 6, 1], vec![0xff; 8]].concat(), "the rule set ends early"),
        (varint(u64::MAX), "the rule set ends early"),
        (vec![0x80; 12], "the rule set is damaged"),
        ([vec![1], [1, 1, 1].repeat(50)].concat(), "the rule set is nested too deep"),
        (vec![1, 0, 99], "the rule set has an unknown kind of rule item"),
        (vec![1, 7], "the rule set has an unknown kind of rule"),
        (vec![0, 0], "the rule set is damaged"),
    ] {
        fails("", &srs(&rules), error);
    }
    // 65 MiB of a keyword in 64 KiB.
    let bomb = srs(&[vec![1, 0, 3, 1], varint(65 << 20), vec![0; 65 << 20]].concat());
    assert!(bomb.len() < 100 << 10, "{}", bomb.len());
    assert_eq!(read(&bomb).unwrap_err(), "the unpacked rule set is too large");
    // A zstd frame of 129 blocks, each 128 KiB of one byte.
    let mut frame = packed::ZSTD_MAGIC.to_vec();
    frame.extend([0, 0x58]);
    for _ in 0..129 {
        frame.extend(&(1u32 << 1 | (128 << 10) << 3).to_le_bytes()[..3]);
        frame.push(0);
    }
    assert_eq!(read(&frame).unwrap_err(), "the rule set does not unpack: the unpacked data is too large");
}

#[test]
fn mihomo_files_of_other_kinds() {
    // Unpacked data in one raw block.
    let mrs = |data: &[u8]| {
        let mut frame = packed::ZSTD_MAGIC.to_vec();
        frame.extend([0, 0x58]);
        frame.extend(&(1u32 | (data.len() as u32) << 3).to_le_bytes()[..3]);
        frame.extend(data);
        frame
    };
    let number = |value: u64| value.to_be_bytes().to_vec();
    let header = |behavior: u8, extra: &[u8]| [&b"MRS\x01"[..], &[behavior], &number(1), &number(extra.len() as u64), extra, &[1]].concat();
    let parts = [number(1), number(0b1010), number(1), number(0b1101100), number(3), b"aba".to_vec()].concat();
    holds("", &mrs(&[header(0, b""), parts.clone()].concat()), "mrs", "=a =ab", 0);
    holds("", &mrs(&[header(0, b"later"), parts.clone()].concat()), "mrs", "=a =ab", 0);
    fails("", &mrs(b"MRS\x02\x00"), "the file is not a Mihomo .mrs rule set of a known version");
    fails("", &mrs(b"something else"), "the file is not a Mihomo .mrs rule set of a known version");
    fails("", &mrs(&header(2, b"")), "the rule set has addresses, not domain names");
    fails("", &mrs(&header(0, b"")), "the rule set ends early");
    fails("", &mrs(&[header(0, b""), number(u64::MAX)].concat()), "the rule set is damaged");
    fails("", &mrs(&[header(0, b""), number(1 << 40)].concat()), "the rule set ends early");
    fails("", &mrs(&[header(0, b""), number(1), number(0), number(0), number(0)].concat()), "the rule set is damaged");
}

#[test]
fn geosite_categories_and_attributes() {
    let data = file("geosite.dat");
    holds("geolocation-!cn", &data, "geosite", "abroad.example", 0);
    holds("cn,geolocation-!cn", &data, "geosite", "cn =www.one.example abroad.example", 2);
    holds("google", &data, "geosite", "google.example ads.google.example =cn.google.example", 1);
    holds("google@ads", &data, "geosite", "ads.google.example =cn.google.example", 1);
    holds("google@cn,ads", &data, "geosite", "=cn.google.example ads.example", 0);
    holds("google@cn,google", &data, "geosite", "google.example ads.google.example =cn.google.example", 1);
    holds("google@none", &data, "geosite", "", 0);
    holds("empty", &data, "geosite", "", 0);
    fails("nowhere", &data, "the geosite file has no category \"nowhere\"");
    fails("cn,nowhere", &data, "the geosite file has no category \"nowhere\"");
    let many = "the geosite file has many categories: say which to use, such as cn or geolocation-!cn";
    fails("", &data, many);
    // The first category alone is a whole file, and needs no name.
    holds("", &data[..2 + 22], "geosite", "ads.example", 0);
    // What is wanted is read to its end and not further.
    let long = bytes(0x0a, &[bytes(0x0a, b"LONG"), bytes(0x12, &[0; 1000])].concat());
    let mut reader = Reader::new("cn");
    let end = long.len() + 80;
    let data = [long, data].concat();
    reader.feed(&data[..end - 1]).unwrap();
    assert!(!reader.complete());
    reader.feed(&data[end - 1..]).unwrap();
    assert!(reader.complete());
    reader.feed(b"\xff\xff\xff").unwrap();
    assert_eq!(reader.finish().unwrap().entries.len(), 2);

    assert_eq!(parse_category("").unwrap(), "");
    assert_eq!(parse_category(" , ").unwrap(), "");
    assert_eq!(parse_category("CN google@ads\n,cn").unwrap(), "cn,google@ads");
    for bad in ["a/b", "cn@", "@ads", "谷歌", "a\"b", &"a".repeat(300)] {
        assert!(parse_category(bad).is_err(), "{bad}");
    }
    let names = |count: usize| (0..count).map(|i| format!("c{i}")).collect::<Vec<_>>().join(",");
    assert!(parse_category(&names(16)).is_ok());
    assert_eq!(parse_category(&names(17)).unwrap_err(), "at most 16 categories of a geosite.dat");
}

/// A protobuf field of bytes.
pub fn bytes(tag: u8, body: &[u8]) -> Vec<u8> {
    [vec![tag], varint(body.len() as u64), body.to_vec()].concat()
}

#[test]
fn geosite_files_with_something_wrong() {
    let domain = |kind: u8, name: &str| bytes(0x12, &[vec![0x08, kind], bytes(0x12, name.as_bytes())].concat());
    let category = |name: &str, domains: &[Vec<u8>]| bytes(0x0a, &[bytes(0x0a, name.as_bytes()), domains.concat()].concat());
    let first = category("A", &[domain(2, "a.example")]);
    // Fields of later versions, an entry without a kind (a keyword), a name
    // that is none and an entry longer than any name.
    let rich = category(
        "B",
        &[
            domain(3, "b.example"),
            bytes(0x1a, &[7; 32]),
            vec![0x28, 0x96, 0x01],
            bytes(0x12, &bytes(0x12, b"word")),
            domain(2, "bad name"),
            domain(1, &"x".repeat(100_000)),
            bytes(0x12, &[vec![0x08, 2], bytes(0x12, b"c.example"), vec![0x21, 0, 0, 0, 0, 0, 0, 0, 0], vec![0x2d, 0, 0, 0, 0]].concat()),
        ],
    );
    let data = [first.clone(), rich, category("C", &[domain(2, "d.example")])].concat();
    holds("b", &data, "geosite", "=b.example c.example", 3);
    holds("c", &data, "geosite", "d.example", 0);

    let damaged = "the geosite file is damaged";
    fails("b", &[&first[..], b"\x12\x01x"].concat(), damaged);
    fails("b", &[&first[..], b"\x0a\x03\x12\x01x"].concat(), damaged);
    // A name, a field and a domain that are longer than what holds them.
    fails("b", &[&first[..], b"\x0a\x03\x0a\x09bbbbbbbbb"].concat(), damaged);
    fails("b", &[&first[..], b"\x0a\x06\x0a\x01b\x12\x09123456789"].concat(), damaged);
    fails("b", &[&first[..], b"\x0a\x08\x0a\x01b\x12\x03\x12\x09x"].concat(), damaged);
    fails("b", &[&first[..], b"\x0a\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"].concat(), damaged);
    fails("b", &[&first[..], b"\x0a\x06\x0a\x01b\x13\x01x"].concat(), damaged);
    let early = "the geosite file ends early";
    fails("a", &first[..first.len() - 1], early);
    fails("b", &[&first[..], b"\x0a\xff\xff\xff\x0f\x0a\x01c"].concat(), early);
    fails("b", &[&first[..], b"\x0a"].concat(), early);
}

#[test]
fn a_list_with_too_many_names_is_an_error_and_not_cut() {
    let error = format!("the list has more than {MAX_ENTRIES} entries");
    let lines = |count: usize, line: &str| line.repeat(count).into_bytes();
    for line in ["a.example\n", "+.a.example\n", "||a.example^\n", "@@||a.example^\n", "0.0.0.0 a.example\n", "DOMAIN,a.example\n"] {
        assert_eq!(read(&lines(MAX_ENTRIES + 1, line)).unwrap_err(), error, "{line}");
    }
    assert_eq!(read(&lines(MAX_ENTRIES, "a.example\n")).unwrap().0.count(), MAX_ENTRIES);
    let json = [br#"{"rules":[{"domain":["#.to_vec(), lines(MAX_ENTRIES + 1, "\"a.example\",")].concat();
    assert_eq!(read(&json).unwrap_err(), error);

    // Two levels of 1024 letters each would be a million names and more.
    let wide = |count: usize| -> Vec<u8> { (0..count).map(|i| b'a' + (i % 26) as u8).collect() };
    let (mut bitmap, mut at) = (vec![0u64; (3 * 1_100_000) / 64], 0);
    let mut children = |count: usize| {
        at += count;
        bitmap[at / 64] |= 1 << (at % 64);
        at += 1;
    };
    children(1024);
    (0..1024).for_each(|_| children(1024));
    (0..1024 * 1024).for_each(|_| children(0));
    bitmap.truncate(at / 64 + 1);
    let leaves = vec![u64::MAX; 1_100_000 / 64];
    assert_eq!(read(&srs(&set(&leaves, &bitmap, &wide(1024 + 1024 * 1024)))).unwrap_err(), error);
}

#[test]
fn a_file_over_the_limit_of_its_format() {
    let mut reader = Reader::new("");
    assert_eq!((reader.max_file(), reader.format()), (MAX_FILE, ""));
    reader.feed(b"SRS\x02").unwrap();
    for _ in 0..8 {
        reader.feed(&vec![0; 1 << 20][..(1 << 20) - 1]).unwrap();
    }
    assert_eq!((reader.max_file(), reader.format()), (MAX_PACKED, "srs"));
    assert_eq!(reader.feed(&[0; 5]).unwrap_err(), "the list is larger than 8 MiB");
}

/// Counts what the thread that asks for it has on the heap.
mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    struct Counting;

    #[global_allocator]
    static HEAP: Counting = Counting;

    thread_local! {
        static NOW: Cell<isize> = const { Cell::new(0) };
        static PEAK: Cell<isize> = const { Cell::new(0) };
    }

    fn count(change: isize) {
        let now = NOW.get() + change;
        NOW.set(now);
        PEAK.set(PEAK.get().max(now));
    }

    // SAFETY: everything is passed on to the system's allocator.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            count(layout.size() as isize);
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            count(layout.size() as isize);
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
            count(-(layout.size() as isize));
            unsafe { System.dealloc(at, layout) }
        }

        // Large blocks are moved by the kernel (mremap), not copied.
        unsafe fn realloc(&self, at: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            count(size as isize - layout.size() as isize);
            unsafe { System.realloc(at, layout, size) }
        }
    }

    /// The most that `work` had on the heap, beyond what was there before.
    pub fn peak<T>(work: impl FnOnce() -> T) -> (usize, T) {
        let before = NOW.get();
        PEAK.set(before);
        let result = work();
        ((PEAK.get() - before) as usize, result)
    }
}

/// Reads a list in parts of 1 MiB as the download does, for the most it has
/// on the heap.
fn peak(category: &str, data: &[u8]) -> (usize, Result<(Found, &'static str)>) {
    heap::peak(|| read_in(category, data, 1 << 20))
}

#[test]
fn what_is_not_used_of_a_list_takes_no_memory() {
    let domain = |name: &str| bytes(0x12, &[vec![0x08, 2], bytes(0x12, name.as_bytes())].concat());
    let category = |name: &str, domains: Vec<u8>| bytes(0x0a, &[bytes(0x0a, name.as_bytes()), domains].concat());
    let other = category("OTHER", (0..200_000).flat_map(|i| domain(&format!("h{i}.example"))).collect());
    let long = "x".repeat(3 << 20);
    let rules = |rules: &[u8]| srs(&[&[1, 0], rules].concat());
    for (what, category, data) in [
        ("a line", "", format!("a.example\n{long}\nb.example\n").into_bytes()),
        ("a comment", "", format!("a.example\n# {long}").into_bytes()),
        ("a JSON string", "", format!("{{\"rules\":[{{\"domain\":[\"a.example\",\"{long}\"]}}]}}").into_bytes()),
        ("other categories", "cn", [other, category("CN", domain("a.example"))].concat()),
        ("a long domain", "cn", category("CN", [domain("a.example"), bytes(0x12, long.as_bytes()), domain("b.example")].concat())),
        ("a keyword", "", rules(&[&[3, 1], &varint(65 << 20)[..], &vec![0; 65 << 20]].concat())),
        ("a count of leaves", "", rules(&[&[2, 0], &varint(2 << 20)[..]].concat())),
        ("a count of labels", "", rules(&[&[2, 0, 0, 0], &varint(16 << 20)[..]].concat())),
    ] {
        let (peak, result) = peak(category, &data);
        assert!(peak < 200 << 10, "{what}: {peak} bytes");
        assert!(result.map_or_else(|error| error.contains("large") || error.contains("early"), |(found, _)| found.count() > 0), "{what}");
    }
}

/// The files that need the most memory: as large as the limits allow. Run by
/// hand, optimized, for the numbers in DESIGN.md 13.5.
#[test]
#[ignore = "measures: cargo test --release -p veer-plugin-dns-core largest -- --ignored --nocapture"]
fn the_largest_files() {
    // A million names: a thousand times a thousand, then one label after
    // another for as long as the set may be.
    let mut random = 88_172_645_463_325_252u64;
    let mut letter = || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        b"abcdefghijklmnopqrstuvwxyz012345"[random as usize >> 8 & 31]
    };
    let mut words = Vec::<u64>::new();
    let mut at = 0usize;
    let mut children = |count: usize| {
        at += count;
        if words.len() <= at / 64 {
            words.resize(at / 64 + 1, 0);
        }
        words[at / 64] |= 1 << (at % 64);
        at += 1;
    };
    let chain = 10;
    children(1_000);
    (0..1_000).for_each(|_| children(999));
    (0..chain * 999_000).for_each(|_| children(1));
    (0..999_000).for_each(|_| children(0));
    let edges = 1_000 + (1 + chain) * 999_000;
    let labels: Vec<u8> = (0..edges).map(|_| letter()).collect();
    let mut leaves = vec![0u64; edges / 64 + 1];
    for node in edges + 1 - 999_000..=edges {
        leaves[node / 64] |= 1 << (node % 64);
    }
    let number = |value: usize| (value as u64).to_be_bytes().to_vec();
    let raw: Vec<u8> = [
        [&b"MRS\x01\x00"[..], &number(1), &number(0), &[1]].concat(),
        number(leaves.len()),
        leaves.iter().flat_map(|word| word.to_be_bytes()).collect(),
        number(words.len()),
        words.iter().flat_map(|word| word.to_be_bytes()).collect(),
        number(labels.len()),
        labels.clone(),
    ]
    .concat();
    let text: Vec<u8> = (0..999_999).flat_map(|i| format!("+.h{i}.a-longer-name-than-most-of-them-have.example.com\n").into_bytes()).collect();
    let json: Vec<u8> = [&b"{\"rules\":[{\"domain\":["[..], &(0..999_999).map(|i| format!("\"h{i}.a-longer-name-than-most-have.example.com\"")).collect::<Vec<_>>().join(",").into_bytes(), b"]}]}"].concat();
    println!("unpacked set: {} bytes", raw.len());
    let set_srs = srs(&set(&leaves, &words, &labels));
    for (name, data) in [("srs", set_srs), ("text", text), ("json", json)] {
        let start = std::time::Instant::now();
        let (peak, result) = peak("", &data);
        let (found, _) = result.unwrap();
        let read = start.elapsed();
        let count = found.count();
        let start = std::time::Instant::now();
        let table = Table::from_unsorted(found.entries);
        println!("{name}: file {} bytes, {count} entries, peak {peak} bytes, read in {read:?}, {} sorted in {:?}", data.len(), table.len(), start.elapsed());
    }
}
