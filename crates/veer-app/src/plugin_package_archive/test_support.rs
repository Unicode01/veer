//! Tar archives with faults, for the tests of what reads them.

use std::io::{Read, Write};

use veer_plugin::testing::fuzz::Fuzz;

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(data).unwrap();
    gz.finish().unwrap()
}

pub fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(data).read_to_end(&mut out).unwrap();
    out
}

/// Writes the checksum of the header at `at`, so that its other fields count.
fn set_checksum(tar: &mut [u8], at: usize) {
    tar[at + 148..at + 156].fill(b' ');
    let sum: u32 = tar[at..at + 512].iter().map(|&byte| byte as u32).sum();
    tar[at + 148..at + 156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

/// A header (GNU) that says `size`, whatever follows it.
pub fn header(name: &str, kind: u8, size: u64) -> [u8; 512] {
    let mut header = tar::Header::new_gnu();
    header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
    header.set_entry_type(tar::EntryType::new(kind));
    header.set_mode(0o600);
    header.set_size(size);
    header.set_cksum();
    *header.as_bytes()
}

/// Whether [`damaged_tar`] takes `block` for a header.
fn is_header(block: &[u8]) -> bool {
    block.len() == 512 && &block[257..262] == b"ustar"
}

/// `tar` with fields of its headers changed (their checksums right again),
/// blocks doubled, moved or taken out, or bytes damaged anywhere.
pub fn damaged_tar(fuzz: &mut Fuzz, tar: &[u8], names: &[&str]) -> Vec<u8> {
    let mut out = tar.to_vec();
    for _ in 0..1 + fuzz.below(3) {
        let headers: Vec<usize> = (0..out.len() / 512).map(|block| block * 512).filter(|&at| is_header(&out[at..at + 512])).collect();
        if headers.is_empty() {
            break;
        }
        let at = headers[fuzz.below(headers.len())];
        match fuzz.below(9) {
            0 => {
                let name = fuzz.pick(names);
                let name = if fuzz.one_in(2) { fuzz.damaged_text(name, &["../", "/", "./", "é", "COM1", ".", "\\"]) } else { name.to_string() };
                let name = &name.as_bytes()[..name.len().min(100)];
                out[at..at + 100].fill(0);
                out[at..at + name.len()].copy_from_slice(name);
            }
            1 | 2 => {
                let size = [0, 1, 511, 512, 513, 70_000, 16 << 20, 200 << 20, 7 << 30][fuzz.below(9)];
                out[at + 124..at + 136].copy_from_slice(format!("{size:011o}\0").as_bytes());
            }
            // A size as a number of 11 bytes, not as octal digits.
            3 => {
                out[at + 124] = 0x80;
                let size = fuzz.bytes(8);
                out[at + 136 - size.len()..at + 136].copy_from_slice(&size);
            }
            4 | 5 => out[at + 156] = *fuzz.pick(&[b"0", b"5", b"L", b"K", b"x", b"g", b"S", b"2", b"\0"]).first().unwrap(),
            6 => {
                let from = headers[fuzz.below(headers.len())];
                let part = out[from..(from + 512 * (1 + fuzz.below(3))).min(out.len())].to_vec();
                out.splice(at..at, part);
            }
            7 => drop(out.drain(at..(at + 512 * (1 + fuzz.below(3))).min(out.len()))),
            _ => {
                let field = at + 100 + fuzz.below(412);
                out[field] = fuzz.number() as u8;
            }
        }
        if at + 512 <= out.len() {
            set_checksum(&mut out, at);
        }
    }
    if fuzz.one_in(4) {
        out = fuzz.damaged(&out);
    }
    out
}

/// The files below `dir`, their paths from it with `/`, in order.
pub fn files_below(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().unwrap().is_dir() {
            out.extend(files_below(&entry.path()).into_iter().map(|(below, data)| (format!("{name}/{below}"), data)));
        } else {
            out.push((name, std::fs::read(entry.path()).unwrap()));
        }
    }
    out.sort();
    out
}
