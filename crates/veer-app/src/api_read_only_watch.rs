//! Notices changes of read-only mode as they happen (not in Go), for the
//! `readonly.changed` plugin event.
//!
//! `veer readonly` replaces `read-only.json` by a rename, and a pause
//! ends at a set time without any write. On Linux a thread waits on an
//! inotify watch of the file's directory and, while a pause runs, on a
//! timeout at its end; it rereads the file only after an event for that
//! name, so the daemon's other files in the directory cost a wake each
//! but no read. Off Linux there is no watch.

use std::sync::Arc;

use crate::api_read_only::{ReadOnlyMode, ReadOnlyStatus};

/// What a change is told by: whether the API refuses writes, and until
/// when a pause allows them (0: no pause).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReadOnlyState {
    pub read_only: bool,
    pub paused_until: i64,
}

impl ReadOnlyState {
    pub fn of(status: &ReadOnlyStatus) -> ReadOnlyState {
        let paused_until = match &status.record {
            Some(record) if record.enabled && !status.active && status.error.is_empty() => record.paused_until,
            _ => 0,
        };
        ReadOnlyState { read_only: status.active, paused_until }
    }
}

/// Called with the new state after each change.
pub type ReadOnlyChangeFn = Arc<dyn Fn(ReadOnlyState) + Send + Sync>;

pub use imp::ReadOnlyWatcher;

#[cfg(target_os = "linux")]
mod imp {
    use std::mem::MaybeUninit;
    use std::os::fd::{AsFd, OwnedFd};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use anyhow::{anyhow, Result};
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
    use rustix::io::Errno;
    use rustix::pipe::PipeFlags;

    use super::{ReadOnlyChangeFn, ReadOnlyState};
    use crate::api_read_only::{ReadOnlyMode, READ_ONLY_FILE_NAME};

    /// The watch: [`Self::close`] (or drop) stops the thread.
    pub struct ReadOnlyWatcher {
        stop: Option<OwnedFd>,
        thread: Option<JoinHandle<()>>,
    }

    impl ReadOnlyWatcher {
        /// Starts watching `mode`'s file; `on_change` runs on the watch
        /// thread after each change of [`ReadOnlyState`].
        pub fn start(mode: Arc<ReadOnlyMode>, on_change: ReadOnlyChangeFn) -> Result<ReadOnlyWatcher> {
            let dir = veer_gocompat::filepath::dir(mode.path());
            let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).map_err(|err| anyhow!("inotify_init1: {err}"))?;
            let mask = WatchFlags::CLOSE_WRITE
                | WatchFlags::ATTRIB
                | WatchFlags::CREATE
                | WatchFlags::DELETE
                | WatchFlags::MOVED_FROM
                | WatchFlags::MOVED_TO
                | WatchFlags::DELETE_SELF
                | WatchFlags::MOVE_SELF
                | WatchFlags::ONLYDIR;
            inotify::add_watch(fd.as_fd(), dir.as_str(), mask).map_err(|err| anyhow!("watch {dir}: {err}"))?;
            // The state the changes count from, read here and not in the
            // thread: a write between the watch and the thread's first
            // read would otherwise be the starting state and its event no
            // change.
            let last = ReadOnlyState::of(&mode.status());
            let (stop_read, stop_write) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC).map_err(|err| anyhow!("pipe: {err}"))?;
            let thread = std::thread::Builder::new()
                .name("veer-readonly-watch".into())
                .spawn(move || watch(fd, stop_read, mode, last, on_change))
                .map_err(|err| anyhow!("start read-only watch: {err}"))?;
            Ok(ReadOnlyWatcher { stop: Some(stop_write), thread: Some(thread) })
        }

        /// Stops the thread and waits for it (not from the thread itself,
        /// which then ends on its own).
        pub fn close(&mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = rustix::io::write(&stop, &[1]);
            }
            if let Some(thread) = self.thread.take() {
                if thread.thread().id() != std::thread::current().id() {
                    let _ = thread.join();
                }
            }
        }
    }

    impl Drop for ReadOnlyWatcher {
        fn drop(&mut self) {
            self.close();
        }
    }

    /// The end of a pause that runs now.
    fn pause_end(state: ReadOnlyState) -> Option<SystemTime> {
        (state.paused_until > 0).then(|| UNIX_EPOCH + Duration::from_secs(state.paused_until.max(0) as u64))
    }

    fn watch(fd: OwnedFd, stop: OwnedFd, mode: Arc<ReadOnlyMode>, mut last: ReadOnlyState, on_change: ReadOnlyChangeFn) {
        let mut buf = [MaybeUninit::<u8>::uninit(); 4096];
        loop {
            // Past the second the pause ends in (the mode compares whole
            // seconds), with a little slack.
            let timeout = pause_end(last).map(|end| {
                let left = end.duration_since(SystemTime::now()).unwrap_or_default() + Duration::from_millis(20);
                Timespec { tv_sec: left.as_secs() as _, tv_nsec: left.subsec_nanos() as _ }
            });
            let mut fds = [PollFd::new(&fd, PollFlags::IN), PollFd::new(&stop, PollFlags::IN)];
            match poll(&mut fds, timeout.as_ref()) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(err) => {
                    veer_gocompat::log::printf!("read-only watch stopped: poll: {err}");
                    return;
                }
            }
            if !fds[1].revents().is_empty() {
                return;
            }
            let mut changed = fds[0].revents().is_empty();
            let mut gone = false;
            if !fds[0].revents().is_empty() {
                let mut reader = inotify::Reader::new(fd.as_fd(), &mut buf);
                loop {
                    match reader.next() {
                        Ok(event) => {
                            let flags = event.events();
                            if flags.intersects(ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF | ReadFlags::IGNORED) {
                                gone = true;
                            }
                            let ours = event.file_name().is_some_and(|name| name.to_bytes() == READ_ONLY_FILE_NAME.as_bytes());
                            changed |= ours || flags.contains(ReadFlags::QUEUE_OVERFLOW);
                        }
                        Err(Errno::AGAIN) | Err(Errno::INTR) => break,
                        Err(err) => {
                            veer_gocompat::log::printf!("read-only watch stopped: inotify: {err}");
                            return;
                        }
                    }
                }
            }
            if changed || gone {
                mode.invalidate();
                let state = ReadOnlyState::of(&mode.status());
                if state != last {
                    last = state;
                    on_change(state);
                }
            }
            if gone {
                veer_gocompat::log::printf!("read-only watch stopped: the directory of {} went away", mode.path());
                return;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::sync::Arc;

    use anyhow::Result;

    use super::ReadOnlyChangeFn;
    use crate::api_read_only::ReadOnlyMode;

    /// No watch off Linux.
    pub struct ReadOnlyWatcher;

    impl ReadOnlyWatcher {
        pub fn start(_mode: Arc<ReadOnlyMode>, _on_change: ReadOnlyChangeFn) -> Result<ReadOnlyWatcher> {
            Ok(ReadOnlyWatcher)
        }

        pub fn close(&mut self) {}
    }
}

/// The current state of `mode` (none: not read-only).
pub fn read_only_state(mode: Option<&ReadOnlyMode>) -> ReadOnlyState {
    mode.map(|mode| ReadOnlyState::of(&mode.status())).unwrap_or_default()
}

#[cfg(test)]
mod tests;
