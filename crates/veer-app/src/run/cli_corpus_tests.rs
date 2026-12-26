//! The CLI corpus: the argv lists of tests/fixtures/cli/cases.json (help,
//! usage, version, unknown commands, bad flags and their spellings, the
//! worker modes without a socket, daemon startup errors, the tls
//! subcommands on fixture install directories, and one or two cases of
//! each other CLI) run through `Main`, their stdout, stderr and exit code
//! compared with what the Go `veer` binary printed (results.jsonl).
//!
//! By default `Main` runs in the lib test binary's helper mode
//! (run/tests.rs `veer_main_helper`), with the corpus's build nonce and no
//! VCS data. `RIIR_CLI_BINARY=<veer binary>` runs a real binary instead
//! (a Rust one built with `VEER_BUILD_VCS=false VEER_BUILD_NONCE=<nonce>`
//! matches every case); `RIIR_CLI_GO_RESULTS=<file>` compares with that
//! file instead of the embedded results.jsonl; with
//! `RIIR_CLI_RECORD=<file>` the results are written there instead of
//! compared: that is how results.jsonl was made,
//! from a Go binary built from riir-go-baseline (`git archive`, no VCS
//! data, `GOTOOLCHAIN=go1.26.11`, `-ldflags -X main.buildNonce=<nonce>`)
//! on Linux.
//!
//! Normalized on both sides: the case's work directory (`{{dir}}`), log
//! timestamps (`<ts>`), the toolchain of the version line (`go:`/`rust:`,
//! docs/RIIR.md §5.1) and `go_version`, and in `mask_fingerprint` cases a
//! freshly generated certificate's fingerprint. The expectations follow the
//! build being tested where Go's recorded build differed only by build
//! inputs: the platform of the version output, and the kernel helper when
//! this is a `veer_kfuncs` build. `linux_only` cases print OS error texts
//! (or resolve a relative path) and are skipped elsewhere. `go_panics`
//! cases are a Go bug Rust fixes (`tls fingerprint -h`, `tls regenerate
//! -h`: Go prints the usage, then panics with exit 2): Go's trace is
//! recorded as `<go panic>`, and Rust must print the same usage and exit 0.
//! The top-level usage lists `veer token`, which Go did not have.

use std::collections::BTreeMap;
use std::process::Command;

use serde_json::Value;

use super::tests::run_main_helper;
use crate::db::test_support::TempDir;

const CASES: &str = include_str!("../../tests/fixtures/cli/cases.json");
const RESULTS: &str = include_str!("../../tests/fixtures/cli/results.jsonl");

/// What a case printed, normalized.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Outcome {
    code: i64,
    stdout: String,
    stderr: String,
}

fn json_escaped(s: &str) -> String {
    let quoted = serde_json::to_string(s).unwrap();
    quoted[1..quoted.len() - 1].to_string()
}

/// Writes every install of the corpus under `work` (`{{dir}}` in a file
/// becomes `work`, JSON-escaped: only config.json files hold it).
fn materialize(corpus: &Value, work: &str) {
    for (name, files) in corpus["installs"].as_object().unwrap() {
        let dir = format!("{work}/{name}");
        std::fs::create_dir_all(&dir).unwrap();
        for (path, content) in files.as_object().unwrap() {
            let file = format!("{dir}/{path}");
            if let Some(parent) = std::path::Path::new(&file).parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&file, content.as_str().unwrap().replace("{{dir}}", &json_escaped(work))).unwrap();
        }
    }
}

fn is_log_header(line: &str) -> bool {
    let b = line.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    digits(0..4) && b[4] == b'/' && digits(5..7) && b[7] == b'/' && digits(8..10) && b[10] == b' ' && digits(11..13) && b[13] == b':' && digits(14..16) && b[16] == b':' && digits(17..19) && b[19] == b' '
}

fn mask_fingerprints(text: &str) -> String {
    // 32 upper-case hex pairs joined by ':' (95 characters).
    let b = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let is_fp = i + 95 <= b.len()
            && (0..32).all(|k| {
                let at = i + k * 3;
                b[at..at + 2].iter().all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(c)) && (k == 31 || b[at + 2] == b':')
            });
        if is_fp {
            out.push_str("<fp>");
            i += 95;
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn normalize_text(text: &str, work: &str, case: &Value) -> String {
    let text = text.replace(&json_escaped(work), "{{dir}}").replace(work, "{{dir}}");
    let mut lines = Vec::new();
    for line in text.split_inclusive('\n') {
        let mut line = if is_log_header(line) { format!("<ts> {}", &line[20..]) } else { line.to_string() };
        if case["version"].as_bool() == Some(true) {
            for label in ["  go:             ", "  rust:           "] {
                if let Some(rest) = line.strip_prefix(label) {
                    let platform = rest.split_whitespace().nth(1).unwrap_or_default().to_string();
                    line = format!("  <toolchain>: {platform}\n");
                }
            }
            if line.trim_start().starts_with("\"go_version\": ") {
                line = "  \"go_version\": \"<toolchain>\",\n".to_string();
            }
        }
        lines.push(line);
    }
    let mut text = lines.concat();
    if case["go_panics"].as_bool() == Some(true) {
        // Go's goroutine trace holds addresses; what printed before it stays.
        if let Some(at) = text.find("panic: ").filter(|&at| at == 0 || text.as_bytes()[at - 1] == b'\n') {
            text = format!("{}<go panic>\n", &text[..at]);
        }
    }
    if case["mask_fingerprint"].as_bool() == Some(true) {
        return mask_fingerprints(&text);
    }
    text
}

/// Go's recorded expectation for the build under test: the platform and
/// the kernel helper are build inputs.
/// The top-level usage Go printed. `veer token` came after the Go daemon,
/// so wherever Go printed this, Rust prints crate::cli_main::VEER_USAGE.
/// Go's `veer kfuncs` usage.
const GO_KFUNCS_USAGE: &str = "Usage:
  veer kfuncs status [--json] [--install-dir DIR]
  veer kfuncs build [--kernel RELEASE] [--kdir DIR] [--vmlinux-btf FILE] [--install-dir DIR] [--force]

status shows whether a veer_kfuncs module is installed for the running kernel,
and whether the loaded module was built from the installed file's sources
(srcversion). Veer loads the file only when no module is loaded, and a hot
restart keeps the loaded module, so a newer file needs a full restart.
build compiles the module source embedded in this binary and installs it as
<install-dir>/kernel/<release>/veer_kfuncs.ko. It runs as root and needs make,
the kernel's compiler and headers, plus pahole and resolve_btfids when the
headers cannot emit module BTF. The install directory defaults to the
directory of this binary, which is where the daemon loads modules from.
";

const GO_VEER_USAGE: &str = r#"Usage:
  veer [--config FILE]     run the Veer daemon (the installed service does this)
  veer plugin <command>    plugin development, packaging, state backup and repositories
  veer kfuncs <command>    optional kernel helper module status and rebuild
  veer hot-restart check   tell whether the next hot restart keeps kernel NAT state
  veer tls <command>       panel certificate fingerprint and renewal
  veer version [--json]    show build information
  veer help                show this help

Run "veer plugin help", "veer kfuncs help", "veer hot-restart help" or
"veer tls help" for command details.
"#;

/// A worker's command line in an edition without that worker
/// (edition/tests.rs has its answer).
fn needs_a_missing_worker(want: &str) -> bool {
    !crate::edition::SITES && want.contains("shared-proxy mode requires") || !crate::edition::USERSPACE_FORWARD && want.contains("worker mode requires")
}

fn expected_for_this_build(case: &Value, mut want: Outcome) -> Outcome {
    for text in [&mut want.stdout, &mut want.stderr] {
        *text = text.replace(GO_VEER_USAGE, crate::cli_main::VEER_USAGE);
        // `veer plugin`'s usage now also lists the commands that go through
        // the daemon.
        *text = text.replace(crate::plugin_package_cli::PLUGIN_PACKAGE_CLI_USAGE, &crate::plugin_package_cli::plugin_cli_usage());
        // `veer kfuncs` also has `dkms` and `build --dkms-output`.
        *text = text.replace(GO_KFUNCS_USAGE, crate::kernel_module_cli::KERNEL_HELPER_CLI_USAGE);
    }
    // Without the network API `veer tls` only says why it is not there
    // (edition/tests.rs).
    if !crate::edition::NET_API && case["args"][0] == "tls" {
        return Outcome { code: 1, stdout: String::new(), stderr: format!("veer tls: {}\n", crate::edition::NO_NET_API) };
    }
    if case["go_panics"].as_bool() == Some(true) {
        // A Go bug fixed on purpose: `veer tls fingerprint -h` and `tls
        // regenerate -h` print the usage, then Go dereferences the nil
        // settings (exit 2). Rust prints the same usage and exits 0.
        want.code = 0;
        want.stderr = want.stderr.replace("<go panic>\n", "");
        return want;
    }
    if case["version"].as_bool() != Some(true) {
        return want;
    }
    let platform = format!("{}/{}", crate::cli_main::go_os(), crate::cli_main::go_arch());
    for text in [&mut want.stdout, &mut want.stderr] {
        *text = text.replace("linux/amd64", &platform);
        if crate::kernel_module_status::OPTIONAL_KERNEL_MODULE_COMPILED {
            *text = text.replace("  kernel helper:  no\n", "  kernel helper:  yes (veer kfuncs status)\n").replace("\"kernel_helper\": false", "\"kernel_helper\": true");
        }
        // A trimmed build says so in a last line (docs/EDITIONS.md).
        let edition = crate::edition::summary();
        if !edition.is_empty() {
            *text = text.replace("\n}\n", &format!(",\n  \"edition\": \"{edition}\"\n}}\n"));
            if text.contains("  kernel helper:") {
                text.push_str(&format!("  edition:        {edition}\n"));
            }
        }
    }
    want
}

fn run_case(corpus: &Value, case: &Value, binary: Option<&str>) -> Outcome {
    let tmp = TempDir::new();
    let work = format!("{}/work", tmp.0.to_string_lossy());
    std::fs::create_dir_all(&work).unwrap();
    materialize(corpus, &work);
    let args: Vec<String> = case["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            let mut a = a.as_str().unwrap().to_string();
            for name in corpus["installs"].as_object().unwrap().keys() {
                a = a.replace(&format!("{{{{install:{name}}}}}"), &format!("{work}/{name}"));
            }
            a
        })
        .collect();
    let nonce = corpus["nonce"].as_str().unwrap().to_string();
    let (code, stdout, stderr) = match binary {
        Some(binary) => {
            let out = Command::new(binary).args(&args).current_dir(&work).output().expect("run the binary");
            (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
        }
        None => run_main_helper(
            std::path::Path::new(&work),
            &[("VEER_TEST_MAIN_ARGV", serde_json::to_string(&args).unwrap()), ("VEER_TEST_MAIN_NONCE", nonce)],
        ),
    };
    Outcome { code: code as i64, stdout: normalize_text(&stdout, &work, case), stderr: normalize_text(&stderr, &work, case) }
}

#[test]
fn cli_corpus_matches_go() {
    let corpus: Value = serde_json::from_str(CASES).unwrap();
    let binary = std::env::var("RIIR_CLI_BINARY").ok().filter(|b| !b.is_empty());
    let record = std::env::var("RIIR_CLI_RECORD").ok().filter(|r| !r.is_empty());
    let mut results: BTreeMap<String, Outcome> = BTreeMap::new();
    let go_results = match std::env::var("RIIR_CLI_GO_RESULTS") {
        Ok(path) if !path.is_empty() => std::fs::read_to_string(&path).expect("RIIR_CLI_GO_RESULTS"),
        _ => RESULTS.to_string(),
    };
    if record.is_none() {
        for line in go_results.lines().filter(|l| !l.trim().is_empty()) {
            let v: Value = serde_json::from_str(line).unwrap();
            let outcome = Outcome { code: v["code"].as_i64().unwrap(), stdout: v["stdout"].as_str().unwrap().into(), stderr: v["stderr"].as_str().unwrap().into() };
            results.insert(v["name"].as_str().unwrap().to_string(), outcome);
        }
    }
    let (mut recorded, mut failures, mut identical, mut skipped) = (Vec::new(), Vec::new(), 0, 0);
    for case in corpus["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if case["linux_only"].as_bool() == Some(true) && !cfg!(target_os = "linux") {
            skipped += 1;
            continue;
        }
        if results.get(name).is_some_and(|want| needs_a_missing_worker(&want.stderr)) {
            skipped += 1;
            continue;
        }
        let got = run_case(&corpus, case, binary.as_deref());
        if record.is_some() {
            recorded.push(serde_json::json!({"name": name, "code": got.code, "stdout": got.stdout, "stderr": got.stderr}).to_string());
            continue;
        }
        let Some(want) = results.get(name) else {
            failures.push(format!("{name}: no Go result"));
            continue;
        };
        let want = expected_for_this_build(case, want.clone());
        if got == want {
            identical += 1;
        } else {
            failures.push(format!("{name}:\n  want {want:?}\n  got  {got:?}"));
        }
    }
    if let Some(path) = record {
        std::fs::write(&path, recorded.join("\n") + "\n").unwrap();
        eprintln!("cli corpus: recorded {} cases to {path}", recorded.len());
        return;
    }
    let total = corpus["cases"].as_array().unwrap().len();
    eprintln!(
        "cli corpus: {identical} of {total} cases identical to Go ({skipped} skipped; {})",
        binary.as_deref().unwrap_or("helper mode")
    );
    assert!(failures.is_empty(), "{} cases differ from Go:\n{}", failures.len(), failures.join("\n"));
}
