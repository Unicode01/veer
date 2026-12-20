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
        let mut doc = self;
        while let Some(index) = doc.members.iter().position(|member| veer_gocompat::strings::equal_fold(&member.key, key)) {
            let (start, end) = match (doc.members.get(index + 1), index) {
                (Some(next), _) => (doc.members[index].start, next.start),
                (None, 0) => (doc.members[index].start, doc.members[index].end),
                (None, _) => (doc.members[index - 1].end, doc.members[index].end),
            };
            doc = doc.edited(Edit { start, end, text: String::new() })?;
        }
        Ok(doc)
    }

    /// The document with the member `key` as `raw` (a JSON value): in the
    /// place it has, else at the end.
    pub fn with(self, key: &str, raw: &[u8]) -> Result<ConfigDocument> {
        let text = format!("\"{key}\": {}", String::from_utf8_lossy(raw));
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

/// Applies edits that do not overlap, from the end of the file back so
/// earlier offsets stay valid.
pub(crate) fn apply_edits(data: &[u8], mut edits: Vec<Edit>) -> Vec<u8> {
    edits.sort_by_key(|edit| std::cmp::Reverse(edit.start));
    let mut out = data.to_vec();
    for edit in edits {
        out.splice(edit.start..edit.end, edit.text.into_bytes());
    }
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
    }
}
