//! config.json edited in place: only the members an edit names change,
//! every other byte (order, formatting, keys this binary does not know)
//! stays. The callers check that the result loads (`load_config_data`)
//! before it replaces the file.

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, DecodeState, Kind, Unmarshal};

/// A member of the config's top-level object: the key, its raw value and
/// where the member text starts (the key's quote) and ends (after the
/// value) in the file.
pub(crate) struct Member {
    pub key: String,
    pub raw: Vec<u8>,
    pub start: usize,
    pub end: usize,
}

/// Collects the top-level members of a JSON document in file order.
struct TopLevelMembers {
    base: usize,
    object: bool,
    members: Vec<Member>,
}

impl Unmarshal for TopLevelMembers {
    fn go_type_name() -> std::borrow::Cow<'static, str> {
        "map[string]json.RawMessage".into()
    }

    fn unmarshal_json(&mut self, d: &mut DecodeState<'_>) -> json::Result<()> {
        if d.peek() != Kind::Object {
            d.skip();
            return Ok(());
        }
        self.object = true;
        let (base, members) = (self.base, &mut self.members);
        d.object_each(|d, key, key_off| {
            let raw = d.raw_value();
            let end = raw.as_ptr() as usize - base + raw.len();
            members.push(Member { key: key.into_owned(), raw: raw.to_vec(), start: key_off as usize, end });
            Ok(())
        })
    }
}

pub(crate) struct ConfigDocument {
    pub path: String,
    pub data: Vec<u8>,
    pub members: Vec<Member>,
}

impl ConfigDocument {
    pub fn read(path: &str) -> Result<ConfigDocument> {
        let data = std::fs::read(path).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", path, &err)))?;
        ConfigDocument::parse(path, data)
    }

    /// The document `data`, called `path` in errors.
    pub fn parse(path: &str, data: Vec<u8>) -> Result<ConfigDocument> {
        let mut top = TopLevelMembers { base: data.as_ptr() as usize, object: false, members: Vec::new() };
        json::unmarshal(&data, &mut top).map_err(|err| anyhow!("{path}: {err}"))?;
        if !top.object {
            return Err(anyhow!("{path}: the config is not a JSON object"));
        }
        Ok(ConfigDocument { path: path.to_string(), data, members: top.members })
    }

    /// The member named `key`, matched without case like the daemon's
    /// decoder does; an error when the file has it twice (the daemon would
    /// read only the last one).
    pub fn member(&self, key: &str) -> Result<Option<&Member>> {
        let mut found = self.members.iter().filter(|member| veer_gocompat::strings::equal_fold(&member.key, key));
        let first = found.next();
        if found.next().is_some() {
            return Err(anyhow!("{}: {key} appears more than once; remove the extra ones first", self.path));
        }
        Ok(first)
    }

    pub fn string_value(&self, member: &Member) -> Result<String> {
        let mut value = String::new();
        json::unmarshal(&member.raw, &mut value).map_err(|_| anyhow!("{}: {} must be a string", self.path, member.key))?;
        Ok(value)
    }

    fn edited(&self, edit: Edit) -> Result<ConfigDocument> {
        ConfigDocument::parse(&self.path, apply_edits(&self.data, vec![edit]))
    }

    /// The document without the member `key` (every one of that name).
    pub fn without(self, key: &str) -> Result<ConfigDocument> {
        self.without_any(|name| veer_gocompat::strings::equal_fold(name, key))
    }

    /// The document without the members whose key `gone` is true for.
    pub fn without_any(self, mut gone: impl FnMut(&str) -> bool) -> Result<ConfigDocument> {
        let members = &self.members;
        let gone: Vec<bool> = members.iter().map(|member| gone(&member.key)).collect();
        let mut edits = Vec::new();
        let mut from = 0;
        // Members beside each other go in one piece, with the comma after
        // them, or the one before them at the end of the object.
        while let Some(first) = (from..members.len()).find(|&index| gone[index]) {
            let next = (first..members.len()).find(|&index| !gone[index]).unwrap_or(members.len());
            let (start, end) = match (members.get(next), first) {
                (Some(next), _) => (members[first].start, next.start),
                (None, 0) => (members[0].start, members[next - 1].end),
                (None, _) => (members[first - 1].end, members[next - 1].end),
            };
            edits.push(Edit { start, end, text: String::new() });
            from = next;
        }
        if edits.is_empty() {
            return Ok(self);
        }
        ConfigDocument::parse(&self.path, apply_edits(&self.data, edits))
    }

    /// The document with the member `key` as `raw` (a JSON value): in the
    /// place it has, else at the end.
    pub fn with(self, key: &str, raw: &[u8]) -> Result<ConfigDocument> {
        let name = json::marshal(&key.to_string()).map_err(|err| anyhow!("{err}"))?;
        let text = format!("{}: {}", String::from_utf8_lossy(&name), String::from_utf8_lossy(raw));
        let edit = match self.member(key)? {
            Some(member) => Edit::replace(member, text),
            None => self.insert_after(self.members.last(), text),
        };
        self.edited(edit)
    }

    /// Inserts `text` as a new member after `anchor`, indented like it, or
    /// as the only member of an empty object.
    pub fn insert_after(&self, anchor: Option<&Member>, text: String) -> Edit {
        let Some(anchor) = anchor else {
            let brace = self.data.iter().position(|&b| b == b'{').unwrap_or(0);
            return Edit { start: brace + 1, end: brace + 1, text };
        };
        let indent_start = self.data[..anchor.start].iter().rposition(|b| !b.is_ascii_whitespace()).map_or(0, |i| i + 1);
        let indent = String::from_utf8_lossy(&self.data[indent_start..anchor.start]);
        let indent = if indent.is_empty() { " ".into() } else { indent };
        Edit { start: anchor.end, end: anchor.end, text: format!(",{indent}{text}") }
    }
}

/// Replaces data[start..end] with text.
pub(crate) struct Edit {
    pub start: usize,
    pub end: usize,
    pub text: String,
}

impl Edit {
    pub fn replace(member: &Member, text: String) -> Edit {
        Edit { start: member.start, end: member.end, text }
    }
}

/// Applies edits that do not overlap.
pub(crate) fn apply_edits(data: &[u8], mut edits: Vec<Edit>) -> Vec<u8> {
    edits.sort_by_key(|edit| edit.start);
    let mut out = Vec::with_capacity(data.len());
    let mut done = 0;
    for edit in edits {
        out.extend_from_slice(&data[done..edit.start]);
        out.extend_from_slice(edit.text.as_bytes());
        done = edit.end;
    }
    out.extend_from_slice(&data[done..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> ConfigDocument {
        ConfigDocument::parse("config.json", text.as_bytes().to_vec()).unwrap()
    }

    fn text(doc: ConfigDocument) -> String {
        String::from_utf8(doc.data).unwrap()
    }

    #[test]
    fn members_go_and_come_without_touching_the_rest() {
        let config = "{\n  \"web_port\": 8080,\n  \"web_token\": \"a\",\n  \"mine\": [1, 2]\n}\n";
        assert_eq!(text(doc(config).without("web_token").unwrap()), "{\n  \"web_port\": 8080,\n  \"mine\": [1, 2]\n}\n");
        assert_eq!(text(doc(config).without("mine").unwrap()), "{\n  \"web_port\": 8080,\n  \"web_token\": \"a\"\n}\n");
        assert_eq!(text(doc(config).without("other").unwrap()), config);
        assert_eq!(text(doc("{\"a\": 1}").without("A").unwrap()), "{}");
        assert_eq!(text(doc("{\"a\": 1, \"a\": 2, \"b\": 3}").without("a").unwrap()), "{\"b\": 3}");
        assert_eq!(text(doc(config).with("web_port", b"9090").unwrap()), config.replace("8080", "9090"));
        assert_eq!(text(doc(config).with("tags", b"[]").unwrap()), config.replace("[1, 2]", "[1, 2],\n  \"tags\": []"));
        assert!(doc("{\"a\": 1, \"A\": 2}").with("a", b"3").is_err());
        let not_a = |text_of: &str| text(doc(text_of).without_any(|key| key.starts_with('a')).unwrap());
        assert_eq!(not_a("{\"a\": 1, \"b\": 2, \"a2\": 3, \"a3\": 4, \"c\": 5, \"a4\": 6}"), "{\"b\": 2, \"c\": 5}");
        assert_eq!(not_a("{ \"a\": 1 , \"a2\": 2 }"), "{  }");
        assert_eq!(not_a("{\"b\": 1,\n \"a\": 2,\n \"a2\": 3\n}"), "{\"b\": 1\n}");
    }

    #[test]
    fn a_key_with_quotes_stays_a_key() {
        let odd = "a\": 1, \"b\\\n";
        let changed = doc("{\"c\": 1}").with(odd, b"2").unwrap();
        assert_eq!(changed.members.iter().map(|member| member.key.as_str()).collect::<Vec<_>>(), ["c", odd]);
        assert_eq!(text(changed.with(odd, b"3").unwrap().without(odd).unwrap()), "{\"c\": 1}");
    }

    /// A document taken apart and put together again and again: what an edit
    /// says is what a reader of the result gets, and nothing else changes.
    #[test]
    fn an_edit_of_an_odd_document_fails_or_does_what_it_says() {
        use veer_plugin::testing::fuzz;
        const VALID: &str = "{\n  \"web_port\": 8443,\n  \"api_key\": \"a, b\",\n  \"tags\": [\"x\", {\"web_port\": 1}],\n  \"max_workers\": 3, \"plugins_dir\" :\"p\"\n}\n";
        const TOKENS: &[&str] = &["{", "}", "[", "]", ",", ":", "\"", "\\", "\\u017f", "null", "\"web_port\": 2,", "\"WEB_PORT\": 3,", ", \"plugin\\u017f_dir\": \"q\"", " ", "\n"];
        let values = |doc: &ConfigDocument| doc.members.iter().map(|member| (member.key.clone(), member.raw.clone())).collect::<Vec<_>>();
        let mut parsed = 0;
        fuzz::run("config documents", 3_000, |fuzz| {
            let mut valid = VALID.to_string();
            if fuzz.one_in(2) {
                let at = 1 + valid[1..].find(',').unwrap() + 1;
                valid.insert_str(at, fuzz.pick(TOKENS));
            }
            let input = if fuzz.one_in(8) { valid } else { fuzz.damaged_text(&valid, TOKENS) };
            let Ok(doc) = ConfigDocument::parse("config.json", input.clone().into_bytes()) else { return };
            parsed += 1;
            let before = values(&doc);
            for member in &doc.members {
                assert_eq!(doc.data[member.start], b'"', "{input:?}");
                assert_eq!(&doc.data[member.end - member.raw.len()..member.end], &member.raw[..], "{input:?}");
            }
            let key = if before.is_empty() || fuzz.one_in(3) { fuzz.pick(&["web_port", "plugins_dir", "new \"one\"", ""]).to_string() } else { before[fuzz.below(before.len())].0.clone() };
            let named = |name: &str| veer_gocompat::strings::equal_fold(name, &key);
            let rest: Vec<_> = before.iter().filter(|(name, _)| !named(name)).cloned().collect();
            let again = |data: &[u8]| ConfigDocument::parse("config.json", data.to_vec()).unwrap();
            if fuzz.one_in(2) {
                let without = doc.without(&key).unwrap();
                assert_eq!(values(&without), rest, "{input:?} without {key:?}");
                assert!(again(&without.data).member(&key).unwrap().is_none());
                assert!(without.data.len() <= input.len());
                return;
            }
            let value = fuzz.pick(&["1", "\"x\"", "{\"web_port\": [2]}", "null"]).as_bytes();
            let several = before.len() - rest.len() > 1;
            match doc.with(&key, value) {
                Err(_) => assert!(several, "{input:?} with {key:?}"),
                Ok(with) => {
                    assert!(!several);
                    let with = again(&with.data);
                    assert_eq!(with.member(&key).unwrap().unwrap().raw, value, "{input:?} with {key:?}");
                    assert_eq!(values(&with).into_iter().filter(|(name, _)| !named(name)).collect::<Vec<_>>(), rest, "{input:?} with {key:?}");
                }
            }
        });
        assert!(parsed > 300 || std::env::var("VEER_FUZZ_SEED").is_ok(), "{parsed} documents were read");
    }
}
