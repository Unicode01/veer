//! Port of the subset of github.com/theupdateframework/go-tuf/v2 v2.4.2
//! the plugin repository code uses (`metadata`, `metadata/trustedmetadata`,
//! `metadata/updater`, `metadata/config`, `metadata/fetcher`), with
//! go-securesystemslib v0.11.0's canonical JSON (`cjson`).
//!
//! Both sides of a Veer repository run on it: the daemon's updater
//! (plugin_repository.rs) and the publisher CLI that creates and signs the
//! metadata (plugin_repository_cli.rs). The contracts are go-tuf's:
//! - metadata files are Go's `json.Marshal` of go-tuf's types (every object
//!   is a map, so keys are sorted; unrecognized fields survive a round
//!   trip; `expires` is RFC 3339 with nanoseconds), so a file written here
//!   is byte for byte the one go-tuf writes for the same content;
//! - signatures are Ed25519 over the canonical JSON (OLPC rules as
//!   securesystemslib implements them) of `signed`; key ids are the sha256
//!   of a key's canonical JSON;
//! - the client workflow (root chain, timestamp, snapshot, targets, their
//!   rollback, expiry, threshold and hash/length checks) and the local
//!   cache files the updater keeps (`<dir>/root.json`, `timestamp.json`,
//!   `snapshot.json`, `targets.json`) are go-tuf's, error texts included.
//!
//! Not ported (the repository code never reaches them): delegated targets
//! roles (the repository updater runs with `MaxDelegations = 0`, so only
//! top-level targets are searched; delegations in targets metadata are
//! parsed and kept but never followed), unsafe local mode, ECDSA and RSA
//! keys (Veer repositories are Ed25519 only: a key of another type is
//! refused with go-tuf's "unsupported public key type", where go-tuf would
//! verify it), and go-tuf's logger (it discards everything by default).

use std::fmt;

pub mod cjson;
pub mod metadata;
pub mod trusted;
pub mod updater;

#[cfg(test)]
mod tests;

pub use metadata::*;
pub use trusted::TrustedMetadata;
pub use updater::{Fetcher, Updater, UpdaterConfig};

/// go-tuf's error types (metadata/errors.go), with Go's texts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TufError {
    Repository(String),
    UnsignedMetadata(String),
    BadVersionNumber(String),
    EqualVersionNumber(String),
    ExpiredMetadata(String),
    LengthOrHashMismatch(String),
    Download(String),
    DownloadLengthMismatch(String),
    DownloadHttp { status_code: u16, url: String },
    Value(String),
    Type(String),
    Runtime(String),
}

impl TufError {
    /// Go `errors.Is(err, &metadata.ErrRepository{})`: the repository
    /// errors and their subsets.
    pub fn is_repository(&self) -> bool {
        matches!(
            self,
            TufError::Repository(_)
                | TufError::UnsignedMetadata(_)
                | TufError::BadVersionNumber(_)
                | TufError::EqualVersionNumber(_)
                | TufError::ExpiredMetadata(_)
                | TufError::LengthOrHashMismatch(_)
        )
    }
}

impl fmt::Display for TufError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TufError::Repository(msg) => write!(f, "repository error: {msg}"),
            TufError::UnsignedMetadata(msg) => write!(f, "unsigned metadata error: {msg}"),
            TufError::BadVersionNumber(msg) => write!(f, "bad version number error: {msg}"),
            TufError::EqualVersionNumber(msg) => write!(f, "equal version number error: {msg}"),
            TufError::ExpiredMetadata(msg) => write!(f, "expired metadata error: {msg}"),
            TufError::LengthOrHashMismatch(msg) => write!(f, "length/hash verification error: {msg}"),
            TufError::Download(msg) => write!(f, "download error: {msg}"),
            TufError::DownloadLengthMismatch(msg) => write!(f, "download length mismatch error: {msg}"),
            TufError::DownloadHttp { status_code, url } => write!(f, "failed to download {url}, http status code: {status_code}"),
            TufError::Value(msg) => write!(f, "value error: {msg}"),
            TufError::Type(msg) => write!(f, "type error: {msg}"),
            TufError::Runtime(msg) => write!(f, "runtime error: {msg}"),
        }
    }
}

impl std::error::Error for TufError {}

/// The go-tuf error in `err`'s chain, if any.
pub fn tuf_error(err: &anyhow::Error) -> Option<&TufError> {
    err.chain().find_map(|cause| cause.downcast_ref::<TufError>())
}

/// Go `errors.Is(err, &metadata.ErrRepository{})`.
pub fn is_repository_error(err: &anyhow::Error) -> bool {
    tuf_error(err).is_some_and(TufError::is_repository)
}

/// Go `errors.Is(err, &metadata.ErrEqualVersionNumber{})`.
pub fn is_equal_version_error(err: &anyhow::Error) -> bool {
    matches!(tuf_error(err), Some(TufError::EqualVersionNumber(_)))
}

/// `time.Now().UTC()`: the reference time of a trusted metadata set and of
/// the publisher's expiries and state times. Tests that replay metadata
/// generated earlier pin it with [`test_clock`].
pub fn now_utc() -> veer_gocompat::time::GoTime {
    #[cfg(test)]
    if let Some(now) = test_clock::next() {
        return now;
    }
    veer_gocompat::time::GoTime::now().utc()
}

/// The per-thread clock of the repository tests: a queue of instants the
/// next `now_utc` calls return in order (Go's successive `time.Now()`
/// calls), then the last one again.
#[cfg(test)]
pub mod test_clock {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use veer_gocompat::time::GoTime;

    thread_local! {
        static QUEUE: RefCell<(VecDeque<GoTime>, Option<GoTime>)> = const { RefCell::new((VecDeque::new(), None)) };
    }

    /// Pins the clock on this thread to `now` (`None` restores it).
    pub fn set(now: Option<GoTime>) {
        QUEUE.with(|cell| *cell.borrow_mut() = (VecDeque::new(), now));
    }

    /// The next calls return `instants` in order, then the last of them.
    pub fn set_sequence(instants: Vec<GoTime>) {
        QUEUE.with(|cell| {
            let last = instants.last().cloned();
            *cell.borrow_mut() = (instants.into(), last);
        });
    }

    pub fn next() -> Option<GoTime> {
        QUEUE.with(|cell| {
            let mut state = cell.borrow_mut();
            match state.0.pop_front() {
                Some(now) => Some(now),
                None => state.1.clone(),
            }
        })
    }
}
