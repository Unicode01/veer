//! Port of internal/netservice/service_waker_linux.go.
//!
//! `ServiceWaker` lets `stop()` end a service's wait on its sockets without
//! touching the sockets. A socket belongs to the thread that reads it, and
//! only that thread closes it. Closing it from `stop()` instead frees the
//! descriptor number while the reader still holds it: the kernel can give
//! the number to the next file the process opens (a SQLite connection, a TCX
//! link, an HTTP connection), and the reader's own close then closes that
//! file.

use veer_sys::netlink::errno_is;
use crate::iface_events::{InterfaceWatch, INTERFACE_POLL_EVERY};
use crate::sys;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) struct ServiceWaker {
    /// The eventfd, or none: waits then end only by their timeout.
    fd: Mutex<Option<OwnedFd>>,
}

impl ServiceWaker {
    pub(crate) fn new() -> Self {
        ServiceWaker { fd: Mutex::new(sys::eventfd()) }
    }

    /// Ends every wait at once, the current one and all later ones: the
    /// eventfd stays readable since nothing reads it.
    pub(crate) fn wake(&self) {
        let guard = self.fd.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(fd) = guard.as_ref() {
            sys::eventfd_signal(fd.as_raw_fd());
        }
    }

    /// Whether `wake` can end a wait (its eventfd exists).
    fn can_wake(&self) -> bool {
        self.fd.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Releases the eventfd. Call it only after every thread that waits on
    /// it has returned.
    pub(crate) fn close(&self) {
        let mut guard = self.fd.lock().unwrap_or_else(|e| e.into_inner());
        guard.take();
    }

    /// Blocks until one of fds is readable, `wake` is called, or timeout
    /// passes. Returns how many of fds are ready, with their revents set,
    /// and whether the waker fired; a woken caller must stop using its
    /// sockets. A signal interrupting the wait resumes it for the time left.
    #[cfg(test)]
    pub(crate) fn wait(&self, fds: &mut [libc::pollfd], timeout: Duration) -> anyhow::Result<(usize, bool)> {
        self.wait_with(fds, None, timeout)
    }

    /// Like `wait`, but also ends when `watch` reports an interface change
    /// (the watch is drained). Zero ready sockets without the waker means
    /// the timeout passed or an interface changed: time to check the
    /// interfaces. Without either eventfd (the watch's or the waker's) the
    /// wait is capped at Go's 2 s, so that changes and `stop` are still seen
    /// in time.
    pub(crate) fn wait_or_interface_change(
        &self,
        fds: &mut [libc::pollfd],
        watch: &InterfaceWatch,
        timeout: Duration,
    ) -> anyhow::Result<(usize, bool)> {
        let timeout = if watch.raw_fd().is_some() && self.can_wake() { timeout } else { timeout.min(INTERFACE_POLL_EVERY) };
        let result = self.wait_with(fds, watch.raw_fd(), timeout);
        watch.drain();
        result
    }

    fn wait_with(&self, fds: &mut [libc::pollfd], watch_fd: Option<RawFd>, timeout: Duration) -> anyhow::Result<(usize, bool)> {
        for fd in fds.iter_mut() {
            fd.revents = 0;
        }
        let wake_fd: Option<RawFd> = {
            let guard = self.fd.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(|fd| fd.as_raw_fd())
        };
        let mut all: Vec<libc::pollfd> = fds.to_vec();
        if let Some(wake_fd) = wake_fd {
            all.push(libc::pollfd { fd: wake_fd, events: libc::POLLIN, revents: 0 });
        }
        if let Some(watch_fd) = watch_fd {
            all.push(libc::pollfd { fd: watch_fd, events: libc::POLLIN, revents: 0 });
        }
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match sys::poll(&mut all, poll_timeout_millis(left)) {
                Ok(_) => break,
                Err(err) => {
                    if !errno_is(&err, libc::EINTR) {
                        return Err(err);
                    }
                    if Instant::now() >= deadline {
                        for fd in all.iter_mut() {
                            fd.revents = 0;
                        }
                        break;
                    }
                }
            }
        }
        if wake_fd.is_some() && all[fds.len()].revents != 0 {
            return Ok((0, true));
        }
        let mut ready = 0;
        for (fd, polled) in fds.iter_mut().zip(all.iter()) {
            fd.revents = polled.revents;
            if fd.revents != 0 {
                ready += 1;
            }
        }
        Ok((ready, false))
    }

    /// Waits on a single socket; see `wait`.
    #[cfg(test)]
    pub(crate) fn wait_readable(&self, fd: RawFd, timeout: Duration) -> anyhow::Result<(bool, bool)> {
        let mut fds = [libc::pollfd { fd, events: libc::POLLIN, revents: 0 }];
        let (ready, woken) = self.wait(&mut fds, timeout)?;
        Ok((ready > 0, woken))
    }

    /// Waits on a single socket; see `wait_or_interface_change`.
    pub(crate) fn wait_readable_or_interface_change(
        &self,
        fd: RawFd,
        watch: &InterfaceWatch,
        timeout: Duration,
    ) -> anyhow::Result<(bool, bool)> {
        let mut fds = [libc::pollfd { fd, events: libc::POLLIN, revents: 0 }];
        let (ready, woken) = self.wait_or_interface_change(&mut fds, watch, timeout)?;
        Ok((ready > 0, woken))
    }
}

/// Go `pollTimeoutMillis`: whole milliseconds, rounded up.
pub(crate) fn poll_timeout_millis(timeout: Duration) -> i32 {
    if timeout.is_zero() {
        return 0;
    }
    let millis = timeout.as_nanos().div_ceil(1_000_000);
    millis.min(i32::MAX as u128) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;
    use std::sync::Arc;

    #[test]
    fn service_waker_ends_wait_without_touching_the_socket() {
        let (mut reader_end, mut writer_end) = UnixStream::pair().unwrap();
        let waker = Arc::new(ServiceWaker::new());
        let raw = reader_end.as_raw_fd();

        let begin = Instant::now();
        let (readable, woken) = waker.wait_readable(raw, Duration::from_millis(50)).unwrap();
        assert!(!readable && !woken, "idle wait = readable {readable} woken {woken}, want a plain timeout");
        assert!(begin.elapsed() >= Duration::from_millis(40), "idle wait returned before its timeout");

        writer_end.write_all(&[1]).unwrap();
        let (readable, woken) = waker.wait_readable(raw, Duration::from_secs(1)).unwrap();
        assert!(readable && !woken, "wait with data = readable {readable} woken {woken}, want readable");
        let mut buf = [0u8; 1];
        reader_end.read_exact(&mut buf).unwrap(); // drain, so only the waker can end the next wait

        let (tx, rx) = mpsc::channel();
        let thread_waker = waker.clone();
        let waiter = std::thread::spawn(move || {
            let (_, woken) = thread_waker.wait_readable(raw, Duration::from_secs(10)).unwrap();
            tx.send(woken).unwrap();
        });
        std::thread::sleep(Duration::from_millis(50));
        waker.wake();
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(true) => {}
            Ok(false) => panic!("wait ended without the waker"),
            Err(_) => panic!("wake did not end the wait"),
        }
        waiter.join().unwrap();
        // The socket is still open: the waker never closes what it waits on.
        writer_end.write_all(&[2]).unwrap();
        reader_end.read_exact(&mut buf).unwrap();
        assert_eq!(buf[0], 2, "waited-on descriptor after wake");
        // Later waits end at once too.
        let (_, woken) = waker.wait_readable(raw, Duration::from_secs(10)).unwrap();
        assert!(woken, "a wait after wake was not woken");
        waker.close();
    }

    #[test]
    fn poll_timeout_rounds_up() {
        assert_eq!(poll_timeout_millis(Duration::ZERO), 0);
        assert_eq!(poll_timeout_millis(Duration::from_nanos(1)), 1);
        assert_eq!(poll_timeout_millis(Duration::from_millis(2000)), 2000);
        assert_eq!(poll_timeout_millis(Duration::from_micros(2_000_001)), 2001);
    }
}
