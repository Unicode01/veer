//! A service thread owned by a plugin instance.
//!
//! A plugin that serves traffic itself (a DNS server, a UPnP responder) runs
//! its sockets on a thread of its own, so queries never wait for the
//! plugin's handlers or for the host. [`ServiceThread`] owns that thread:
//! it starts it, carries control messages to it, and stops and joins it
//! when the plugin deactivates or the instance is dropped.
//!
//! The thread blocks in its own event loop, so the plugin gives `spawn` a
//! `wake` function that interrupts that loop (a `mio::Waker`, an eventfd, a
//! condition variable). Every control message and the stop request call it.
//!
//! ```ignore
//! let poll = mio::Poll::new()?;
//! let waker = mio::Waker::new(poll.registry(), WAKE)?;
//! let service = ServiceThread::spawn("dns", host, move || { let _ = waker.wake(); }, move |inbox| {
//!     while !inbox.stopping() {
//!         poll.poll(&mut events, None).ok();
//!         while let Some(control) = inbox.try_recv() { /* apply it */ }
//!     }
//! })?;
//! service.send(Control::Configure(config))?;
//! let stats: Stats = service.request(Duration::from_secs(2), Control::Stats)?;
//! ```
//!
//! Host calls stay on the dispatch thread: the service thread may use
//! [`Host::log`], [`Host::post`] and [`Host::monotonic_ns`] only. When the
//! body panics or returns without being asked to stop, the instance gets a
//! wake message (`onWake`) with `{"service": name, "event": "panicked" |
//! "exited", "message": ...}` and can start the service again.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::json;

use crate::{Error, Host, Result};

/// How long [`ServiceThread::stop`] waits for the body to return.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// The service thread's end of the control channel.
pub struct Inbox<C> {
    control: Receiver<C>,
    stop: Arc<AtomicBool>,
}

impl<C> Inbox<C> {
    /// The plugin asked the service to stop: return from the body.
    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// The next queued control message, if any. Call it until it returns
    /// `None` after every wake.
    pub fn try_recv(&self) -> Option<C> {
        match self.control.try_recv() {
            Ok(control) => Some(control),
            Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => None,
        }
    }
}

/// Where the service thread puts the answer to one [`ServiceThread::request`].
pub struct Reply<R>(SyncSender<R>);

impl<R> Reply<R> {
    /// Answers the request. The plugin may have given up waiting; that is
    /// not an error for the service.
    pub fn send(self, value: R) {
        let _ = self.0.send(value);
    }
}

/// A running service thread. Dropping it stops the thread and waits for it.
pub struct ServiceThread<C: Send + 'static> {
    name: String,
    host: Host,
    control: Sender<C>,
    stop: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    wake: Arc<dyn Fn() + Send + Sync>,
    done: Receiver<()>,
    handle: Option<JoinHandle<()>>,
}

impl<C: Send + 'static> ServiceThread<C> {
    /// Starts `body` on a thread named `name`. `wake` must interrupt the
    /// body's event loop from any thread; it is called after every control
    /// message is queued and when the service is asked to stop.
    pub fn spawn<W, F>(name: &str, host: &Host, wake: W, body: F) -> Result<Self>
    where
        W: Fn() + Send + Sync + 'static,
        F: FnOnce(Inbox<C>) + Send + 'static,
    {
        let (control, control_rx) = mpsc::channel();
        let (done_tx, done) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let inbox = Inbox { control: control_rx, stop: stop.clone() };
        let thread_host = host.clone();
        let thread_name = name.to_string();
        let thread_stop = stop.clone();
        let thread_finished = finished.clone();
        let handle = std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(move || body(inbox)));
                thread_finished.store(true, Ordering::Release);
                let (event, message) = match &result {
                    Ok(()) => ("exited", String::new()),
                    Err(panic) => ("panicked", panic_text(panic.as_ref())),
                };
                if result.is_err() {
                    thread_host.error(&format!("service {thread_name} panicked: {message}"));
                }
                if !thread_stop.load(Ordering::Acquire) {
                    let _ = thread_host.post(&json!({"service": thread_name, "event": event, "message": message}));
                }
                drop(done_tx);
            })
            .map_err(|err| Error::msg(format!("start service {name}: {err}")))?;
        Ok(ServiceThread { name: name.to_string(), host: host.clone(), control, stop, finished, wake: Arc::new(wake), done, handle: Some(handle) })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// False once the body has returned or panicked.
    pub fn is_running(&self) -> bool {
        !self.finished.load(Ordering::Acquire)
    }

    /// Queues a control message and wakes the service.
    pub fn send(&self, control: C) -> Result<()> {
        if !self.is_running() {
            return Err(Error::msg(format!("service {} is not running", self.name)));
        }
        self.control.send(control).map_err(|_| Error::msg(format!("service {} is not running", self.name)))?;
        (self.wake)();
        Ok(())
    }

    /// Sends the message `make` builds around a [`Reply`] and waits up to
    /// `timeout` for the service to answer it.
    pub fn request<R, M>(&self, timeout: Duration, make: M) -> Result<R>
    where
        R: Send + 'static,
        M: FnOnce(Reply<R>) -> C,
    {
        let (reply, answer) = mpsc::sync_channel(1);
        self.send(make(Reply(reply)))?;
        match answer.recv_timeout(timeout) {
            Ok(value) => Ok(value),
            Err(RecvTimeoutError::Timeout) => Err(Error::msg(format!("service {} did not answer within {} ms", self.name, timeout.as_millis()))),
            Err(RecvTimeoutError::Disconnected) => Err(Error::msg(format!("service {} dropped the request", self.name))),
        }
    }

    /// Asks the body to return and waits for it. Returns false when the
    /// body is still running after [`STOP_TIMEOUT`]; the thread is then
    /// left behind.
    pub fn stop(mut self) -> bool {
        self.shutdown()
    }

    fn shutdown(&mut self) -> bool {
        let Some(handle) = self.handle.take() else {
            return true;
        };
        self.stop.store(true, Ordering::Release);
        (self.wake)();
        // The thread drops its end when it is done; a value never arrives.
        match self.done.recv_timeout(STOP_TIMEOUT) {
            Err(RecvTimeoutError::Timeout) => {
                self.host.error(&format!("service {} did not stop within {} ms", self.name, STOP_TIMEOUT.as_millis()));
                false
            }
            _ => {
                let _ = handle.join();
                true
            }
        }
    }
}

impl<C: Send + 'static> Drop for ServiceThread<C> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "unknown panic".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::MockHost;
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;

    enum Control {
        Add(u64),
        Total(Reply<u64>),
        Panic,
        Exit,
        Hang,
    }

    /// A condition variable standing in for the service's event loop.
    #[derive(Default)]
    struct Bell {
        rung: Mutex<bool>,
        changed: Condvar,
    }

    impl Bell {
        fn ring(&self) {
            *self.rung.lock().unwrap() = true;
            self.changed.notify_all();
        }

        fn wait(&self) {
            let mut rung = self.rung.lock().unwrap();
            while !*rung {
                rung = self.changed.wait(rung).unwrap();
            }
            *rung = false;
        }
    }

    fn adder(mock: &Arc<MockHost>) -> ServiceThread<Control> {
        let bell = Arc::new(Bell::default());
        let wake = bell.clone();
        ServiceThread::spawn("adder", &mock.host(), move || wake.ring(), move |inbox: Inbox<Control>| {
            let mut total = 0;
            while !inbox.stopping() {
                bell.wait();
                while let Some(control) = inbox.try_recv() {
                    match control {
                        Control::Add(n) => total += n,
                        Control::Total(reply) => reply.send(total),
                        Control::Panic => panic!("adder gave up"),
                        Control::Exit => return,
                        Control::Hang => std::thread::sleep(Duration::from_secs(60)),
                    }
                }
            }
        })
        .unwrap()
    }

    fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn control_messages_arrive_in_order_and_requests_are_answered() {
        let mock = MockHost::new();
        let service = adder(&mock);
        for n in 1..=100 {
            service.send(Control::Add(n)).unwrap();
        }
        assert_eq!(service.request(Duration::from_secs(10), Control::Total).unwrap(), 5050);
        assert!(service.is_running());
        assert!(service.stop());
        assert!(mock.posts().is_empty(), "a requested stop posts nothing: {:?}", mock.posts());
    }

    #[test]
    fn dropping_the_handle_stops_the_thread() {
        let mock = MockHost::new();
        let alive = Arc::new(AtomicBool::new(true));
        let bell = Arc::new(Bell::default());
        let wake = bell.clone();
        let flag = alive.clone();
        let service = ServiceThread::<()>::spawn("loop", &mock.host(), move || wake.ring(), move |inbox| {
            while !inbox.stopping() {
                bell.wait();
            }
            flag.store(false, Ordering::Release);
        })
        .unwrap();
        drop(service);
        assert!(!alive.load(Ordering::Acquire), "drop returns after the body has");
    }

    #[test]
    fn a_panic_is_posted_to_the_instance_and_later_sends_fail() {
        let mock = MockHost::new();
        let service = adder(&mock);
        service.send(Control::Panic).unwrap();
        wait_for("the panic", || !service.is_running());
        wait_for("the wake message", || !mock.posts().is_empty());
        assert_eq!(mock.posts(), vec![json!({"service": "adder", "event": "panicked", "message": "adder gave up"})]);
        let err = service.send(Control::Add(1)).unwrap_err();
        assert_eq!(err.to_string(), "service adder is not running");
        let err = service.request(Duration::from_secs(1), Control::Total).unwrap_err();
        assert_eq!(err.to_string(), "service adder is not running");
        assert!(service.stop());
    }

    #[test]
    fn a_body_that_returns_on_its_own_is_posted_as_exited() {
        let mock = MockHost::new();
        let service = adder(&mock);
        service.send(Control::Exit).unwrap();
        wait_for("the wake message", || !mock.posts().is_empty());
        assert_eq!(mock.posts(), vec![json!({"service": "adder", "event": "exited", "message": ""})]);
        assert!(!service.is_running());
    }

    #[test]
    fn a_request_the_service_does_not_answer_times_out() {
        let mock = MockHost::new();
        let service = adder(&mock);
        service.send(Control::Hang).unwrap();
        let started = Instant::now();
        let err = service.request(Duration::from_millis(100), Control::Total).unwrap_err();
        assert_eq!(err.to_string(), "service adder did not answer within 100 ms");
        assert!(started.elapsed() < Duration::from_secs(5));
        // The body is asleep: leave the thread behind instead of waiting
        // STOP_TIMEOUT for it.
        std::mem::forget(service);
    }
}
