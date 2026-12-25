//! Random and damaged input for the tests of parsers, the same on every run
//! and every machine.
//!
//! ```ignore
//! fuzz::run("dns queries", 20_000, |fuzz| {
//!     let message = fuzz.damaged(&valid);
//!     let _ = parse_query(&message);
//! });
//! ```
//!
//! A round that panics, or takes longer than [`ROUND_LIMIT`], names its seed;
//! `VEER_FUZZ_SEED=<seed>` runs that round alone. `VEER_FUZZ_ROUNDS=<n>`
//! runs n times as many rounds, for a longer search by hand.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

/// Far more than any parser needs for one input on a busy machine.
pub const ROUND_LIMIT: Duration = Duration::from_secs(30);

/// Values that sit at the edges of lengths, counts and signs.
const EDGES: [u8; 12] = [0, 1, 2, 3, 4, 0x3f, 0x40, 0x7f, 0x80, 0xc0, 0xfe, 0xff];

/// The input of one round.
pub struct Fuzz(u64);

impl Fuzz {
    pub fn new(seed: u64) -> Fuzz {
        Fuzz(seed)
    }

    /// The next number (splitmix64: every seed gives a good sequence).
    pub fn number(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number from 0 to `end`, without `end`; 0 for an `end` of 0.
    pub fn below(&mut self, end: usize) -> usize {
        (self.number() % end.max(1) as u64) as usize
    }

    /// True once in `n` times.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    pub fn pick<'a, T: ?Sized>(&mut self, from: &[&'a T]) -> &'a T {
        from[self.below(from.len())]
    }

    fn byte(&mut self) -> u8 {
        if self.one_in(2) {
            EDGES[self.below(EDGES.len())]
        } else {
            self.number() as u8
        }
    }

    /// Up to `max` bytes, edge values more often than others.
    pub fn bytes(&mut self, max: usize) -> Vec<u8> {
        (0..self.below(max + 1)).map(|_| self.byte()).collect()
    }

    /// `valid` with one to four faults: bytes changed, cut out, repeated,
    /// put in, a length or count overwritten, the end missing. A part of
    /// what a parser checks still holds, so the input gets further in than
    /// random bytes do.
    pub fn damaged(&mut self, valid: &[u8]) -> Vec<u8> {
        let mut out = valid.to_vec();
        for _ in 0..1 + self.below(4) {
            let at = self.below(out.len() + 1);
            let end = at + self.below((out.len() - at).min(24) + 1);
            match self.below(8) {
                0 => out.truncate(at),
                1 => drop(out.drain(at..end)),
                2 => {
                    let part = out[at..end].to_vec();
                    for _ in 0..1 + self.below(4) {
                        out.splice(at..at, part.iter().copied());
                    }
                }
                3 => {
                    let part = self.bytes(16);
                    out.splice(at..at, part);
                }
                4 if out.len() - at >= 4 => {
                    // A big or little endian length of 2 or 4 bytes.
                    let width = 2 + 2 * self.below(2);
                    let value = [0, 1, 0x7fff, 0x8000, 0xffff, 0x7fff_ffff, 0xffff_ffff, self.number() as u32][self.below(8)];
                    let bytes = if self.one_in(2) { value.to_le_bytes() } else { value.to_be_bytes() };
                    let from = if width == 2 && bytes[0] == 0 { 2 } else { 0 };
                    out[at..at + width].copy_from_slice(&bytes[from..from + width]);
                }
                5 if at < out.len() => out[at] ^= 1 << self.below(8),
                _ if at < out.len() => out[at] = self.byte(),
                _ => out.push(self.byte()),
            }
        }
        out
    }

    /// `valid` damaged as text: pieces cut out, repeated, moved, and `tokens`
    /// of its syntax put in where they do not belong.
    pub fn damaged_text(&mut self, valid: &str, tokens: &[&str]) -> String {
        let mut out: Vec<char> = valid.chars().collect();
        for _ in 0..1 + self.below(4) {
            let at = self.below(out.len() + 1);
            let end = at + self.below((out.len() - at).min(40) + 1);
            match self.below(6) {
                0 => out.truncate(at),
                1 => drop(out.drain(at..end)),
                2 => {
                    let part = out[at..end].to_vec();
                    let to = self.below(out.len() + 1);
                    out.splice(to..to, part);
                }
                3 => {
                    let odd = ['\0', '\r', '\n', '\t', ' ', '"', '\\', '%', '\u{7f}', '\u{e9}', '\u{202e}', '\u{1f600}'];
                    out.insert(at, odd[self.below(odd.len())]);
                }
                _ if !tokens.is_empty() => {
                    let token = self.pick(tokens);
                    out.splice(at..at, token.chars());
                }
                _ => drop(out.drain(at..end)),
            }
        }
        out.into_iter().collect()
    }

    /// `input` in random pieces, as a stream may bring it.
    pub fn pieces<'a>(&mut self, mut input: &'a [u8]) -> Vec<&'a [u8]> {
        let mut out = Vec::new();
        while !input.is_empty() {
            let most = if self.one_in(4) { 3 } else { input.len() };
            let (piece, rest) = input.split_at(1 + self.below(most.min(input.len())));
            out.push(piece);
            input = rest;
        }
        out
    }
}

/// Names the round of a panic.
struct Named<'a>(&'a str, u64);

impl Drop for Named<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("fuzz {:?}: to run this round alone: VEER_FUZZ_SEED={}", self.0, self.1);
        }
    }
}

/// Runs `test` over `rounds` inputs. The seeds follow from `name`.
pub fn run(name: &str, rounds: u64, mut test: impl FnMut(&mut Fuzz)) {
    let setting = |key: &str| std::env::var(key).ok().and_then(|value| value.parse::<u64>().ok());
    // FNV-1a: tests get different inputs, each the same ones every time.
    let first = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| (hash ^ byte as u64).wrapping_mul(0x100_0000_01b3));
    let (first, rounds) = match setting("VEER_FUZZ_SEED") {
        Some(seed) => (seed, 1),
        None => (first, rounds * setting("VEER_FUZZ_ROUNDS").unwrap_or(1)),
    };
    // A parser that never ends would hang the whole suite without a word.
    let current = Arc::new(AtomicU64::new(first));
    let (done, running) = channel::<()>();
    let watch = {
        let (name, current) = (name.to_string(), current.clone());
        std::thread::spawn(move || {
            let mut last = None;
            while running.recv_timeout(ROUND_LIMIT) == Err(RecvTimeoutError::Timeout) {
                let seed = current.load(Ordering::Relaxed);
                if last == Some(seed) {
                    eprintln!("fuzz {name:?}: a round does not end: VEER_FUZZ_SEED={seed}");
                    std::process::abort();
                }
                last = Some(seed);
            }
        })
    };
    for round in 0..rounds {
        let seed = first.wrapping_add(round);
        current.store(seed, Ordering::Relaxed);
        let _named = Named(name, seed);
        test(&mut Fuzz::new(seed));
    }
    drop(done);
    let _ = watch.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_input_is_the_same_on_every_run_and_differs_between_rounds() {
        let collect = || {
            let mut inputs = Vec::new();
            run("repeats", 50, |fuzz| {
                let mut input = fuzz.damaged(b"a valid message");
                input.extend(fuzz.bytes(20));
                input.extend(fuzz.damaged_text("a: [b, {c: 1}]", &["{", "]"]).bytes());
                inputs.push(input);
            });
            inputs
        };
        let inputs = collect();
        assert_eq!(inputs, collect());
        let mut different = inputs.clone();
        different.sort();
        different.dedup();
        assert!(different.len() > 45, "{} different inputs", different.len());
    }

    #[test]
    fn pieces_are_the_input_in_order() {
        run("pieces", 200, |fuzz| {
            let input = fuzz.bytes(100);
            assert_eq!(fuzz.pieces(&input).concat(), input);
        });
    }
}
