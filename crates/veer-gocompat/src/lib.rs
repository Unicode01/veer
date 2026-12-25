//! Go standard-library behaviour the Rust rewrite reproduces (JSON, time,
//! log, fmt, hashes) and the port of internal/hostvalue.
//!
//! Every behaviour here is checked byte for byte against output of Go
//! 1.26.11 (the toolchain the daemon is built with): see tests/fixtures/.
//!
//! - [`json`]: encoding/json (Marshal, Unmarshal, Encoder, Decoder,
//!   RawMessage, Number, interface{} values, nil-aware slices and maps).
//! - [`time`]: time.Time / time.Duration with Go's JSON, RFC 3339 and
//!   `time.Local` rules.
//! - [`log`]: the standard logger's line format (`log::printf!`).
//! - [`fmt`]: strconv/fmt number and string formatting (`%v`, `%g`, `%q`).
//! - [`flag`]: the flag package's FlagSet (ContinueOnError) the CLIs use.
//! - [`os`]: `*os.PathError`/`LinkError`/`SyscallError` texts (Go's errno
//!   table) and `CreateTemp`/`MkdirTemp`/`MkdirAll`.
//! - [`filepath`]: path/filepath with Unix rules (Clean, Join, Dir, Base,
//!   Ext, Abs, Match, Glob); `path.Clean` is `filepath::clean`.
//! - [`syscall`]: `syscall.Errno.Error()` texts.
//! - [`strconv`]: ParseInt/ParseUint/ParseFloat/Atoi with Go's NumError texts.
//! - [`strings`]: Go's rune-wise `ToLower` and `EqualFold`.
//! - [`hash`]: FNV-1a and fmix64.
//! - [`hostvalue`]: port of internal/hostvalue.

pub mod base64;
pub mod filepath;
pub mod flag;
pub mod fmt;
pub mod hash;
pub mod hostvalue;
pub mod json;
pub mod log;
pub mod os;
pub mod strconv;
pub mod strings;
pub mod syscall;
mod tables;
pub mod time;
pub mod unicode;

#[cfg(test)]
mod fuzz_tests;
