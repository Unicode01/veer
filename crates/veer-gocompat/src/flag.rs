//! Go's `flag` package as the Veer CLIs use it: a [`FlagSet`] with
//! `ContinueOnError`, bool and string flags with defaults and custom
//! [`Value`]s (`flags.Var`), `Visit`, `Args`/`Arg`/`NArg`, and Go's error
//! texts and usage output (`defaultUsage` and `PrintDefaults`).
//!
//! Parsing follows `(*FlagSet).parseOne`: `-name`, `--name`, `-name=value`
//! and, for flags that are not bool flags, `-name value`; `--` and the first
//! non-flag argument end the flags. An error is printed with the usage to
//! the output (Go's `failf`); `-h`/`-help` (when not defined) print the usage
//! and give [`ParseError::Help`] (Go's `flag.ErrHelp`).

use std::any::Any;
use std::io::Write;

use crate::fmt::quote;
use crate::strconv::parse_bool;

/// Go `flag.Value`, and what `UnquoteUsage` and `isZeroValue` learn from
/// the value's type.
pub trait Value: Any {
    /// Go `String()`.
    fn string(&self) -> String;
    /// Go `Set(value)`; the error is printed with `%v`.
    fn set(&mut self, value: &str) -> Result<(), String>;
    /// Go `boolFlag.IsBoolFlag()`: `-name` alone sets "true" and the next
    /// argument is never taken as the value.
    fn is_bool_flag(&self) -> bool {
        false
    }
    /// The name `UnquoteUsage` gives a flag of this type without a
    /// back-quoted name ("value" for custom types).
    fn type_name(&self) -> &'static str {
        "value"
    }
    /// `String()` of the type's zero value: a default equal to it is not
    /// printed (Go's `isZeroValue`).
    fn zero_string(&self) -> String {
        String::new()
    }
    /// The default is printed with `%q` (Go does this for `*stringValue`).
    fn quote_default(&self) -> bool {
        false
    }
}

/// Go's `*boolValue`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BoolValue(pub bool);

impl Value for BoolValue {
    fn string(&self) -> String {
        self.0.to_string()
    }
    fn set(&mut self, value: &str) -> Result<(), String> {
        // Go's boolValue.Set reports errParse whatever ParseBool said.
        self.0 = parse_bool(value).map_err(|_| "parse error".to_string())?;
        Ok(())
    }
    fn is_bool_flag(&self) -> bool {
        true
    }
    fn zero_string(&self) -> String {
        "false".to_string()
    }
}

/// Go's `*stringValue`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StringValue(pub String);

impl Value for StringValue {
    fn string(&self) -> String {
        self.0.clone()
    }
    fn set(&mut self, value: &str) -> Result<(), String> {
        self.0 = value.to_string();
        Ok(())
    }
    fn type_name(&self) -> &'static str {
        "string"
    }
    fn quote_default(&self) -> bool {
        true
    }
}

/// The error of [`FlagSet::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Go `flag.ErrHelp`: -h or -help was given; the usage is printed.
    Help,
    /// Any other error: the message Go's `failf` printed and returned.
    Invalid(String),
}

impl ParseError {
    /// `errors.Is(err, flag.ErrHelp)`.
    pub fn is_help(&self) -> bool {
        matches!(self, ParseError::Help)
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::Help => f.write_str("flag: help requested"),
            ParseError::Invalid(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ParseError {}

struct Flag {
    name: String,
    usage: String,
    value: Box<dyn Value>,
    /// Go `DefValue`: the value's `String()` when it was defined.
    def_value: String,
}

/// Go `flag.FlagSet` with `ContinueOnError`.
pub struct FlagSet {
    name: String,
    /// In definition order; usage and `visit` sort by name like Go.
    flags: Vec<Flag>,
    /// Go `actual`: the flags set by the last parse, by name.
    actual: Vec<String>,
    args: Vec<String>,
    usage: Option<Box<dyn Fn(&FlagSet, &mut dyn Write)>>,
}

impl std::fmt::Debug for FlagSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlagSet").field("name", &self.name).field("actual", &self.actual).field("args", &self.args).finish_non_exhaustive()
    }
}

impl FlagSet {
    /// Go `flag.NewFlagSet(name, flag.ContinueOnError)`.
    pub fn new(name: &str) -> FlagSet {
        FlagSet { name: name.to_string(), flags: Vec::new(), actual: Vec::new(), args: Vec::new(), usage: None }
    }

    /// Go `fs.Name()`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Go `fs.Var(value, name, usage)`. Panics on a redefinition, like Go.
    pub fn var(&mut self, value: Box<dyn Value>, name: &str, usage: &str) {
        if self.flags.iter().any(|f| f.name == name) {
            panic!("{} flag redefined: {name}", self.name);
        }
        let def_value = value.string();
        self.flags.push(Flag { name: name.to_string(), usage: usage.to_string(), value, def_value });
    }

    /// Go `fs.Bool(name, value, usage)`.
    pub fn bool(&mut self, name: &str, value: bool, usage: &str) {
        self.var(Box::new(BoolValue(value)), name, usage);
    }

    /// Go `fs.String(name, value, usage)`.
    pub fn string(&mut self, name: &str, value: &str, usage: &str) {
        self.var(Box::new(StringValue(value.to_string())), name, usage);
    }

    /// Go `fs.Usage = ...`: replaces the default usage output.
    pub fn set_usage(&mut self, usage: impl Fn(&FlagSet, &mut dyn Write) + 'static) {
        self.usage = Some(Box::new(usage));
    }

    fn lookup(&self, name: &str) -> Option<&Flag> {
        self.flags.iter().find(|f| f.name == name)
    }

    /// The value of a flag defined with `var`, as its type.
    pub fn value<T: Value>(&self, name: &str) -> Option<&T> {
        let value: &dyn Any = self.lookup(name)?.value.as_ref();
        value.downcast_ref::<T>()
    }

    /// The value of a bool flag (false for an unknown name).
    pub fn get_bool(&self, name: &str) -> bool {
        self.value::<BoolValue>(name).is_some_and(|v| v.0)
    }

    /// The value of a string flag ("" for an unknown name).
    pub fn get_string(&self, name: &str) -> String {
        self.value::<StringValue>(name).map(|v| v.0.clone()).unwrap_or_default()
    }

    /// Go `fs.Visit`: the names of the flags the parse set, sorted.
    pub fn visit(&self) -> Vec<String> {
        let mut names = self.actual.clone();
        names.sort();
        names
    }

    /// Go `fs.Args()`: the arguments after the flags.
    pub fn args(&self) -> &[String] {
        &self.args
    }

    /// Go `fs.NArg()`.
    pub fn narg(&self) -> usize {
        self.args.len()
    }

    /// Go `fs.Arg(i)` ("" when out of range).
    pub fn arg(&self, i: usize) -> String {
        self.args.get(i).cloned().unwrap_or_default()
    }

    /// Go `fs.PrintDefaults()`.
    pub fn print_defaults(&self, w: &mut dyn Write) {
        let mut flags: Vec<&Flag> = self.flags.iter().collect();
        flags.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = String::new();
        for flag in flags {
            let mut line = format!("  -{}", flag.name);
            let (name, usage) = unquote_usage(flag);
            if !name.is_empty() {
                line.push(' ');
                line.push_str(&name);
            }
            if line.len() <= 4 {
                line.push('\t');
            } else {
                line.push_str("\n    \t");
            }
            line.push_str(&usage.replace('\n', "\n    \t"));
            if flag.def_value != flag.value.zero_string() {
                if flag.value.quote_default() {
                    line.push_str(&format!(" (default {})", quote(&flag.def_value)));
                } else {
                    line.push_str(&format!(" (default {})", flag.def_value));
                }
            }
            out.push_str(&line);
            out.push('\n');
        }
        let _ = w.write_all(out.as_bytes());
    }

    /// Go `defaultUsage`: `Usage of <name>:` and the defaults.
    pub fn default_usage(&self, w: &mut dyn Write) {
        let header = if self.name.is_empty() { "Usage:\n".to_string() } else { format!("Usage of {}:\n", self.name) };
        let _ = w.write_all(header.as_bytes());
        self.print_defaults(w);
    }

    fn write_usage(&self, w: &mut dyn Write) {
        match &self.usage {
            Some(usage) => usage(self, w),
            None => self.default_usage(w),
        }
    }

    fn failf(&self, output: &mut dyn Write, msg: String) -> ParseError {
        let _ = writeln!(output, "{msg}");
        self.write_usage(output);
        ParseError::Invalid(msg)
    }

    /// Go `fs.Parse(args)` with `fs.SetOutput(output)`.
    pub fn parse(&mut self, args: &[String], output: &mut dyn Write) -> Result<(), ParseError> {
        let mut rest: &[String] = args;
        loop {
            let Some(s) = rest.first() else { break };
            if s.len() < 2 || !s.starts_with('-') {
                break;
            }
            let mut minuses = 1;
            if s.as_bytes()[1] == b'-' {
                minuses = 2;
                if s.len() == 2 {
                    rest = &rest[1..];
                    break;
                }
            }
            let mut name = &s[minuses..];
            if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
                return Err(self.failf(output, format!("bad flag syntax: {s}")));
            }
            rest = &rest[1..];
            let mut value: Option<&str> = None;
            if let Some(i) = name.bytes().skip(1).position(|b| b == b'=').map(|i| i + 1) {
                value = Some(&name[i + 1..]);
                name = &name[..i];
            }
            let Some(index) = self.flags.iter().position(|f| f.name == name) else {
                if name == "help" || name == "h" {
                    self.write_usage(output);
                    return Err(ParseError::Help);
                }
                return Err(self.failf(output, format!("flag provided but not defined: -{name}")));
            };
            if self.flags[index].value.is_bool_flag() {
                match value {
                    Some(value) => {
                        if let Err(err) = self.flags[index].value.set(value) {
                            return Err(self.failf(output, format!("invalid boolean value {} for -{name}: {err}", quote(value))));
                        }
                    }
                    None => {
                        if let Err(err) = self.flags[index].value.set("true") {
                            return Err(self.failf(output, format!("invalid boolean flag {name}: {err}")));
                        }
                    }
                }
            } else {
                let value = match value {
                    Some(value) => value,
                    None if !rest.is_empty() => {
                        let next = rest[0].as_str();
                        rest = &rest[1..];
                        next
                    }
                    None => return Err(self.failf(output, format!("flag needs an argument: -{name}"))),
                };
                if let Err(err) = self.flags[index].value.set(value) {
                    return Err(self.failf(output, format!("invalid value {} for flag -{name}: {err}", quote(value))));
                }
            }
            if !self.actual.iter().any(|n| n == name) {
                self.actual.push(name.to_string());
            }
        }
        self.args = rest.to_vec();
        Ok(())
    }
}

/// Go `flag.UnquoteUsage`: a back-quoted name in the usage, else the
/// value's type name ("" for bool flags).
fn unquote_usage(flag: &Flag) -> (String, String) {
    let usage = flag.usage.as_str();
    if let Some(i) = usage.find('`') {
        if let Some(j) = usage[i + 1..].find('`').map(|j| j + i + 1) {
            let name = &usage[i + 1..j];
            return (name.to_string(), format!("{}{name}{}", &usage[..i], &usage[j + 1..]));
        }
    }
    let name = if flag.value.is_bool_flag() { "" } else { flag.value.type_name() };
    (name.to_string(), usage.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    const CHECK_USAGE: &str = "Usage of hot-restart check:
  -config string
    \tconfig of the daemon (default: <install-dir>/config.json)
  -install-dir string
    \tVeer install directory (default: directory of this binary)
  -json
    \tprint JSON
  -no-inherit-stats
    \tcheck a hot restart that does not keep the stats map
";

    fn check_flags() -> FlagSet {
        let mut flags = FlagSet::new("hot-restart check");
        flags.bool("json", false, "print JSON");
        flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
        flags.string("config", "", "config of the daemon (default: <install-dir>/config.json)");
        flags.bool("no-inherit-stats", false, "check a hot restart that does not keep the stats map");
        flags
    }

    #[test]
    fn parses_like_go() {
        let mut out = Vec::new();
        let mut flags = check_flags();
        flags.parse(&args(&["--json", "-install-dir", "/opt/veer", "--config=/etc/veer.json", "-no-inherit-stats=false", "rest", "-x"]), &mut out).unwrap();
        assert!(flags.get_bool("json") && !flags.get_bool("no-inherit-stats"));
        assert_eq!((flags.get_string("install-dir"), flags.get_string("config")), ("/opt/veer".to_string(), "/etc/veer.json".to_string()));
        assert_eq!(flags.args(), &args(&["rest", "-x"]));
        assert_eq!((flags.narg(), flags.arg(1), flags.arg(2)), (2, "-x".to_string(), String::new()));
        assert_eq!(flags.visit(), args(&["config", "install-dir", "json", "no-inherit-stats"]));
        assert!(out.is_empty());

        let mut flags = check_flags();
        flags.parse(&args(&["--", "--json"]), &mut out).unwrap();
        assert!(!flags.get_bool("json") && flags.args() == args(&["--json"]) && flags.visit().is_empty());

        let cases: &[(&[&str], &str)] = &[
            (&["--bogus"], "flag provided but not defined: -bogus"),
            (&["-config"], "flag needs an argument: -config"),
            (&["-json=maybe"], "invalid boolean value \"maybe\" for -json: parse error"),
            (&["---json"], "bad flag syntax: ---json"),
            (&["-=x"], "bad flag syntax: -=x"),
        ];
        for (input, want) in cases {
            let mut out = Vec::new();
            let err = check_flags().parse(&args(input), &mut out).unwrap_err();
            assert_eq!(err.to_string(), *want);
            assert_eq!(String::from_utf8(out).unwrap(), format!("{want}\n{CHECK_USAGE}"));
        }

        for help in ["-h", "--help", "-help"] {
            let mut out = Vec::new();
            let err = check_flags().parse(&args(&[help]), &mut out).unwrap_err();
            assert!(err.is_help());
            assert_eq!(err.to_string(), "flag: help requested");
            assert_eq!(String::from_utf8(out).unwrap(), CHECK_USAGE);
        }
    }

    /// A repeatable list like plugin_developer_cli.go's pluginCLIStringList.
    #[derive(Default)]
    struct List(Vec<String>);

    impl Value for List {
        fn string(&self) -> String {
            self.0.join(",")
        }
        fn set(&mut self, value: &str) -> Result<(), String> {
            if value.trim().is_empty() {
                return Err("value must not be empty".to_string());
            }
            self.0.push(value.trim().to_string());
            Ok(())
        }
    }

    #[test]
    fn defaults_values_and_custom_usage_follow_go() {
        let mut flags = FlagSet::new("plugin build");
        flags.string("output-dir", "build", "output directory relative to the plugin");
        flags.bool("v", false, "verbose");
        flags.bool("strict", true, "fail on `warnings` too");
        flags.var(Box::new(List::default()), "cflag", "additional clang argument; repeatable");
        let mut out = Vec::new();
        flags.print_defaults(&mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "  -cflag value
    \tadditional clang argument; repeatable
  -output-dir string
    \toutput directory relative to the plugin (default \"build\")
  -strict warnings
    \tfail on warnings too (default true)
  -v\tverbose
"
        );

        let mut out = Vec::new();
        flags.parse(&args(&["-cflag", " -O2 ", "--cflag=-g", "-v", "x"]), &mut out).unwrap();
        assert_eq!(flags.value::<List>("cflag").unwrap().0, args(&["-O2", "-g"]));
        assert!(flags.get_bool("v") && flags.get_bool("strict"));
        assert_eq!(flags.get_string("output-dir"), "build");
        assert_eq!(flags.visit(), args(&["cflag", "v"]));

        let mut flags = FlagSet::new("plugin build");
        flags.var(Box::new(List::default()), "cflag", "additional clang argument");
        flags.set_usage(|fs, w| {
            let _ = writeln!(w, "custom {}", fs.name());
        });
        let mut out = Vec::new();
        let err = flags.parse(&args(&["-cflag", " "]), &mut out).unwrap_err();
        assert_eq!(err, ParseError::Invalid("invalid value \" \" for flag -cflag: value must not be empty".to_string()));
        assert_eq!(String::from_utf8(out).unwrap(), "invalid value \" \" for flag -cflag: value must not be empty\ncustom plugin build\n");

        let mut flags = FlagSet::new("");
        flags.bool("h", false, "short help flag");
        let mut out = Vec::new();
        flags.parse(&args(&["-h"]), &mut out).unwrap();
        assert!(flags.get_bool("h") && out.is_empty());
        flags.default_usage(&mut out);
        assert_eq!(String::from_utf8(out).unwrap(), "Usage:\n  -h\tshort help flag\n");
    }
}
