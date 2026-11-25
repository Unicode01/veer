//! Plugin path checks against the Go daemon: tests/fixtures/plugin_paths/
//! cases.json holds relative paths for normalizePluginRelativePath and
//! root/target pairs for pathWithinRoot; results.jsonl is what Go (on
//! Linux) makes of each (see tests/gocompat/plugin_paths_fixture_test.go.txt).
//! Every line must match byte for byte. Off Unix, drive-letter inputs are
//! absolute and paths compare case-insensitively (as for Go on Windows);
//! those cases are skipped there.

use std::path::Path;

use veer_app::plugin_paths::{normalize_plugin_relative_path, path_within_root};
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoSlice};

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["struct"] {
        op: String => "op",
        input: String => "input",
        root: String => "root",
        target: String => "target",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirPluginPathsResult"] {
        op: String => "op",
        input: String => "input" [omitempty],
        root: String => "root" [omitempty],
        target: String => "target" [omitempty],
        clean: String => "clean" [omitempty],
        error: String => "error" [omitempty],
        within: Option<Box<bool>> => "within" [omitempty],
    }
}

fn platform_specific(case: &Case) -> bool {
    let b = case.input.as_bytes();
    let drive = b.len() >= 2 && b[1] == b':';
    let case_only = case.root != case.target && case.root.eq_ignore_ascii_case(&case.target);
    !cfg!(unix) && (drive || case_only)
}

#[test]
fn plugin_paths_match_go() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/plugin_paths");
    let mut cases: GoSlice<Case> = GoSlice::nil();
    json::unmarshal(&std::fs::read(dir.join("cases.json")).unwrap(), &mut cases).unwrap();
    let want = std::fs::read_to_string(dir.join("results.jsonl")).unwrap();
    let want: Vec<&str> = want.lines().collect();
    assert_eq!(want.len(), cases.len());

    let mut failures = Vec::new();
    for (case, want) in cases.iter().zip(want) {
        if platform_specific(case) {
            continue;
        }
        let mut result = CaseResult { op: case.op.clone(), ..Default::default() };
        match case.op.as_str() {
            "normalize" => {
                result.input = case.input.clone();
                match normalize_plugin_relative_path(&case.input) {
                    Ok(clean) => result.clean = clean,
                    Err(err) => result.error = format!("{err:#}"),
                }
            }
            "within" => {
                result.root = case.root.clone();
                result.target = case.target.clone();
                result.within = Some(Box::new(path_within_root(&case.root, &case.target)));
            }
            other => panic!("unknown op {other:?}"),
        }
        let got = json::marshal_string(&result).unwrap();
        if got != want {
            failures.push(format!("  go:   {want}\n  rust: {got}"));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}
