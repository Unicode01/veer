//! The archive checks of plugin_package_archive.go (Go tested them through
//! the package manager's Stage; the stage tests come with it).

use std::io::Write;

use super::test_support::{damaged_tar, files_below, gunzip, gzip, header};
use super::*;
use crate::db::test_support::TempDir;
use veer_plugin::testing::fuzz;

/// A `.tar.gz` of (name, type, data) entries.
fn archive(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    {
        let mut builder = tar::Builder::new(&mut gz);
        for (name, kind, data) in entries {
            let mut header = tar::Header::new_gnu();
            // Raw names: set_path refuses the traversal and absolute ones.
            header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::new(*kind));
            header.set_size(data.len() as u64);
            if *kind == b'2' {
                header.set_link_name("elsewhere").unwrap();
            }
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        builder.finish().unwrap();
    }
    gz.finish().unwrap()
}

fn extract(data: &[u8]) -> (Result<String>, TempDir) {
    let dir = TempDir::new();
    let path = dir.join("package.tar.gz");
    std::fs::write(&path, data).unwrap();
    let result = extract_plugin_package_archive(&path, &dir.join("out"));
    (result, dir)
}

#[test]
fn extracts_one_plugin_directory() {
    let data = archive(&[("demo/", b'5', b""), ("demo/plugin.json", b'0', b"{}"), ("./demo/lib/a.js", b'0', b"x"), ("demo/empty", 0, b"")]);
    let (root, dir) = extract(&data);
    let root = root.unwrap();
    assert!(root.ends_with("demo"), "{root}");
    assert_eq!(std::fs::read(Path::new(&root).join("plugin.json")).unwrap(), b"{}");
    assert_eq!(std::fs::read(Path::new(&root).join("lib/a.js")).unwrap(), b"x");
    assert_eq!(std::fs::read(Path::new(&root).join("empty")).unwrap(), b"");
    drop(dir);
}

#[test]
fn refuses_unsafe_archives() {
    for (name, entries, want) in [
        ("two top levels", vec![("a/x", b'0', &b"1"[..]), ("b/y", b'0', &b"2"[..])], "exactly one top-level plugin directory"),
        ("duplicate", vec![("a/x", b'0', &b"1"[..]), ("a/x", b'0', &b"2"[..])], "duplicate entry"),
        ("traversal", vec![("a/../b", b'0', &b"1"[..])], "is not a canonical relative path"),
        ("absolute", vec![("/a/x", b'0', &b"1"[..])], "is absolute"),
        ("device name", vec![("a/CON.txt", b'0', &b"1"[..])], "invalid path component"),
        ("trailing dot", vec![("a/x.", b'0', &b"1"[..])], "invalid path component"),
        ("symlink", vec![("a/link", b'2', &b""[..])], "uses unsupported tar type 50"),
        ("top-level file", vec![("a", b'0', &b"1"[..])], "is not a directory"),
    ] {
        let (result, _dir) = extract(&archive(&entries));
        let err = result.unwrap_err();
        assert!(format!("{err:#}").contains(want), "{name}: {err:#}");
    }
    let (result, _dir) = extract(b"not gzip at all");
    assert_eq!(format!("{:#}", result.unwrap_err()), "open gzip stream: gzip: invalid header");
    let (result, _dir) = extract(b"");
    assert_eq!(format!("{:#}", result.unwrap_err()), "open gzip stream: EOF");
    let (result, _dir) = extract(&archive(&[]));
    assert_eq!(format!("{:#}", result.unwrap_err()), "plugin package must contain exactly one top-level plugin directory");
}

#[test]
fn limits_entries() {
    let names: Vec<String> = (0..=PLUGIN_PACKAGE_MAX_ENTRIES).map(|i| format!("a/f{i}")).collect();
    let entries: Vec<(&str, u8, &[u8])> = names.iter().map(|name| (name.as_str(), b'0', &b""[..])).collect();
    let (result, _dir) = extract(&archive(&entries));
    assert_eq!(format!("{:#}", result.unwrap_err()), "plugin package contains more than 2048 entries");
}

#[test]
fn entry_names_follow_go() {
    for (value, want) in [("./a/b/", Ok("a/b")), ("", Ok("")), (".", Ok("")), ("a\\b", Err("contains invalid characters")), ("a//b", Err("not a canonical")), ("a/./b", Err("not a canonical")), ("a/LPT1", Err("invalid path component")), ("a/LPT0", Ok("a/LPT0")), ("a/com9.x", Err("invalid path component")), ("a/abé.txt", Ok("a/abé.txt")), ("éé", Ok("éé")), ("a/😀", Ok("a/😀")), ("a/b<c", Err("invalid path component"))] {
        match (normalize_plugin_package_entry_name(value), want) {
            (Ok(got), Ok(want)) => assert_eq!(got, want, "{value:?}"),
            (Err(err), Err(want)) => assert!(format!("{err:#}").contains(want), "{value:?}: {err:#}"),
            (got, want) => panic!("{value:?}: {got:?}, want {want:?}"),
        }
    }
}

#[test]
fn bounded_writes_and_strict_copies() {
    let dir = TempDir::new();
    let (digest, size) = write_bounded_plugin_package_file(&mut &b"abc"[..], &dir.join("one"), 3, "upload").unwrap();
    assert_eq!((digest.as_str(), size), ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 3));
    assert_eq!(format!("{:#}", write_bounded_plugin_package_file(&mut &b"abcd"[..], &dir.join("two"), 3, "upload").unwrap_err()), "upload exceeds 3 bytes");
    assert_eq!(format!("{:#}", write_bounded_plugin_package_file(&mut &b""[..], &dir.join("three"), 3, "upload").unwrap_err()), "upload is empty");
    let source = dir.join("src");
    std::fs::create_dir_all(Path::new(&source).join("sub")).unwrap();
    std::fs::File::create(Path::new(&source).join("sub/f")).unwrap().write_all(b"data").unwrap();
    copy_plugin_directory_strict(&source, &dir.join("copy")).unwrap();
    assert_eq!(std::fs::read(Path::new(&dir.join("copy")).join("sub/f")).unwrap(), b"data");
    assert_eq!(format!("{:#}", copy_plugin_directory_strict(&source, &dir.join("copy")).unwrap_err()), "plugin copy destination already exists");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/hostname", Path::new(&source).join("link")).unwrap();
        assert_eq!(format!("{:#}", copy_plugin_directory_strict(&source, &dir.join("copy2")).unwrap_err()), "plugin path link is a symbolic link");
    }
}

/// The tar reader takes a long name or attributes into memory: they are
/// refused for their size before that.
#[test]
fn headers_are_read_up_to_a_limit() {
    for kind in *b"LKx" {
        // Says 4 GiB, and would have them.
        let tar = [&header("././@LongLink", kind, 4 << 30)[..], &vec![b'a'; 1 << 20]].concat();
        let err = extract(&gzip(&tar)).0.unwrap_err();
        assert_eq!(format!("{err:#}"), "read tar entry: tar headers are larger than 65536 bytes");
    }
    // Also between entries, and in front of a long one.
    let entry = |name: &str, kind: u8, data: &[u8]| [&header(name, kind, data.len() as u64)[..], data, &vec![0; data.len().next_multiple_of(512) - data.len()]].concat();
    let late = [&entry("a/x", b'0', &vec![b'x'; 300_000])[..], &header("././@LongLink", b'L', 1 << 30), &vec![b'a'; 1 << 20]].concat();
    assert!(format!("{:#}", extract(&gzip(&late)).0.unwrap_err()).contains("tar headers are larger"));
    let long = format!("a/{}/{}", "d".repeat(200), "f".repeat(90));
    let whole = [entry("a/x", b'0', &vec![b'x'; 300_000]), entry("././@LongLink", b'L', format!("{long}\0").as_bytes()), entry("a/short", b'0', b"long name"), vec![0; 1024]].concat();
    let (root, dir) = extract(&gzip(&whole));
    root.unwrap();
    assert_eq!(files_below(&dir.0.join("out")).iter().map(|(name, data)| (name.as_str(), data.len())).collect::<Vec<_>>(), [(long.as_str(), 9), ("a/x", 300_000)]);
}

/// What is unpacked only to be read past counts as what is written.
#[test]
fn entries_that_are_left_out_count_too() {
    for (name, kind) in [("./", b'5'), (".", b'0'), ("a/b", b'5')] {
        let tar = [&header(name, kind, 1 << 30)[..], &[0; 4096]].concat();
        let err = extract(&gzip(&tar)).0.unwrap_err();
        assert_eq!(format!("{err:#}"), "plugin package extracted content exceeds 134217728 bytes", "{name}");
    }
}

#[test]
fn a_damaged_package_is_refused_or_stays_in_its_directory() {
    let long = format!("demo/{}/{}", "d".repeat(100), "f".repeat(60));
    let names = ["demo/plugin.json", "demo", "./", "demo/lib/a.js", "demo/lib", "other/x"];
    let mut builder = tar::Builder::new(Vec::new());
    for (name, data) in [("demo/plugin.json", &b"{}"[..]), (&long, &[b'x'; 700]), ("demo/lib/a.js", b"a"), ("demo/empty", b"")] {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        builder.append_data(&mut header, name, data).unwrap();
    }
    let valid = builder.into_inner().unwrap();
    let mut taken = 0;
    fuzz::run("plugin packages", 300, |fuzz| {
        let tar = damaged_tar(fuzz, &valid, &names);
        let (data, most) = if fuzz.one_in(5) { (fuzz.damaged(&gzip(&valid)), valid.len()) } else { (gzip(&tar), tar.len()) };
        let (result, dir) = extract(&data);
        let mut beside: Vec<String> = std::fs::read_dir(&dir.0).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        beside.retain(|name| name != "out");
        assert_eq!(beside, ["package.tar.gz"]);
        let written: usize = files_below(&dir.0.join("out")).iter().map(|(_, data)| data.len()).sum();
        assert!(written <= most);
        if let Ok(root) = result {
            taken += 1;
            assert_eq!(Path::new(&root).parent().unwrap().file_name().unwrap(), "out");
            assert!(std::fs::read_dir(dir.0.join("out")).unwrap().count() == 1);
        }
    });
    assert!(taken > 15 || std::env::var("VEER_FUZZ_SEED").is_ok(), "{taken} packages were taken");
    assert_eq!(gunzip(&gzip(&valid)), valid);
}
