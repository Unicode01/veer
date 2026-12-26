//! Port of internal/app/userspace_accept.go: the per-process TCP session
//! budget (Go `userspaceTCPBudget`) and the accept loop's retry of
//! temporary errors (Go `acceptUserspaceTCP`, net/http's contract), and the
//! budgeted listener the shared proxy's HTTP server accepts from (Go
//! `budgetTCPListener`/`budgetTCPConn`: here a [`TcpBudgetPermit`] the
//! connection holds until it ends).

use std::future::Future;
use std::io;
use std::sync::OnceLock;
use std::time::Duration;

use crate::gocontext::{ContextCanceled, Ctx};
use crate::listener_set::UdpNatEntryBudget;
use crate::userspace_limits::userspace_listener_limit;

/// Go `userspaceTCPBudget`: concurrent TCP sessions of this process (rule
/// and range relays, the shared proxy's HTTPS and HTTP connections).
/// Initialized on first use, after the worker raised its open file limit
/// (Go initializes it after the runtime did).
pub fn userspace_tcp_budget() -> &'static UdpNatEntryBudget {
    static BUDGET: OnceLock<UdpNatEntryBudget> = OnceLock::new();
    BUDGET.get_or_init(|| UdpNatEntryBudget::new(userspace_listener_limit()))
}

/// One acquired unit of [`userspace_tcp_budget`], released on drop (Go's
/// `defer userspaceTCPBudget.release()` / `budgetTCPConn.Close`).
#[derive(Debug)]
pub struct TcpBudgetPermit(&'static UdpNatEntryBudget);

impl TcpBudgetPermit {
    /// Go `userspaceTCPBudget.tryAcquire()`.
    pub fn try_acquire() -> Option<TcpBudgetPermit> {
        TcpBudgetPermit::of(userspace_tcp_budget())
    }

    pub(crate) fn of(budget: &'static UdpNatEntryBudget) -> Option<TcpBudgetPermit> {
        budget.try_acquire().then_some(TcpBudgetPermit(budget))
    }
}

impl Drop for TcpBudgetPermit {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// Why an accept loop ended: its context was cancelled (Go returns
/// `ctx.Err()`), or the listener failed (or was closed) with a
/// non-temporary error.
#[derive(Debug)]
pub enum AcceptError {
    Canceled(ContextCanceled),
    Failed(io::Error),
}

/// Go `Temporary()` of an accept error: `syscall.Errno.Temporary` (EINTR,
/// EMFILE, ENFILE, EAGAIN, ETIMEDOUT). ECONNABORTED never reaches Go's
/// caller (its poller retries it); here it counts as temporary too.
pub fn accept_error_is_temporary(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        const EINTR: i32 = 4;
        const EAGAIN: i32 = 11;
        const ENFILE: i32 = 23;
        const EMFILE: i32 = 24;
        const ECONNABORTED: i32 = 103;
        const ETIMEDOUT: i32 = 110;
        if let Some(code) = err.raw_os_error() {
            return matches!(code, EINTR | EAGAIN | ENFILE | EMFILE | ECONNABORTED | ETIMEDOUT);
        }
    }
    matches!(err.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionAborted)
}

/// Go `acceptUserspaceTCP(ctx, ln)`: `accept` until it succeeds; temporary
/// failures (descriptor exhaustion among them) are retried after 5 ms,
/// doubling up to 1 s; a cancelled context ends the wait.
pub async fn accept_userspace_tcp<T, F, Fut>(ctx: &Ctx, mut accept: F) -> Result<T, AcceptError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut delay = Duration::from_millis(5);
    loop {
        let result = tokio::select! {
            biased;
            _ = ctx.done() => return Err(AcceptError::Canceled(ContextCanceled)),
            result = accept() => result,
        };
        let err = match result {
            Ok(conn) => return Ok(conn),
            Err(err) => err,
        };
        if ctx.is_done() {
            return Err(AcceptError::Canceled(ContextCanceled));
        }
        if !accept_error_is_temporary(&err) {
            return Err(AcceptError::Failed(err));
        }
        tokio::select! {
            _ = ctx.done() => return Err(AcceptError::Canceled(ContextCanceled)),
            _ = tokio::time::sleep(delay) => {}
        }
        delay = (2 * delay).min(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    // userspace_binding_test.go TestUserspaceAcceptTemporaryFailureBacksOffAndCancels.
    #[tokio::test]
    async fn temporary_failure_backs_off_and_cancels() {
        let ctx = Ctx::background();
        let calls = Cell::new(0);
        let cancel = ctx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            cancel.cancel();
        });
        let result: Result<(), AcceptError> = accept_userspace_tcp(&ctx, || {
            calls.set(calls.get() + 1);
            async { Err(io::Error::from(io::ErrorKind::Interrupted)) }
        })
        .await;
        assert!(matches!(result, Err(AcceptError::Canceled(_))));
        assert!(calls.get() <= 6, "accept spun: calls={}", calls.get());
    }

    #[tokio::test]
    async fn permanent_failure_ends_the_loop() {
        let result: Result<(), AcceptError> =
            accept_userspace_tcp(&Ctx::background(), || async { Err(io::Error::from(io::ErrorKind::InvalidInput)) }).await;
        assert!(matches!(result, Err(AcceptError::Failed(_))));
    }
}
