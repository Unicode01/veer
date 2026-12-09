//! The thread side of a network service: Go's `stopCh`, `doneCh` and
//! `serviceWaker`. Each service runs its receive loop on a dedicated thread
//! (the loops block in poll(2)); `stop` ends every wait at once and joins.

use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::iface_events::{InterfaceWatch, INTERFACE_POLL_EVERY};
use crate::service_waker::ServiceWaker;
use crate::stop_signal::StopSignal;

pub(crate) struct Runner {
    pub(crate) stop: StopSignal,
    pub(crate) wake: ServiceWaker,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl Runner {
    pub(crate) fn new() -> Self {
        Runner { stop: StopSignal::new(), wake: ServiceWaker::new(), threads: Mutex::new(Vec::new()) }
    }

    /// Starts f on its own thread (Go `go f()`).
    pub(crate) fn spawn(&self, name: &str, f: impl FnOnce() + Send + 'static) {
        let handle = std::thread::Builder::new()
            .name(format!("veer-{name}"))
            .stack_size(256 * 1024)
            .spawn(f)
            .unwrap_or_else(|err| panic!("spawn {name} thread: {err}"));
        self.threads.lock().unwrap_or_else(|e| e.into_inner()).push(handle);
    }

    /// The wait before a service opens its sockets again after a failure:
    /// `delay`, ended early by `stop` or an interface change. True once
    /// stopped. (Go waited 2 s on stopCh.)
    pub(crate) fn wait_reopen(&self, watch: &InterfaceWatch, delay: Duration) -> bool {
        match self.wake.wait_or_interface_change(&mut [], watch, delay) {
            Ok((_, woken)) => woken || self.stop.is_stopped(),
            // Not in a busy loop: poll itself failed.
            Err(_) => self.stop.wait_timeout(INTERFACE_POLL_EVERY),
        }
    }

    /// Go `stop`: closes stopCh, wakes every wait, waits for the threads to
    /// return, then releases the waker. The sockets belong to the threads,
    /// which close them on their way out (see `ServiceWaker`).
    pub(crate) fn stop(&self) {
        self.stop.stop();
        self.wake.wake();
        let threads = std::mem::take(&mut *self.threads.lock().unwrap_or_else(|e| e.into_inner()));
        for handle in threads {
            let _ = handle.join();
        }
        self.wake.close();
    }
}
