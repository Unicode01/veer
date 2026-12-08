//! Go `context.Context` cancellation as the user-space workers use it
//! (`context.Background`, `context.WithCancel`, `signal.NotifyContext`,
//! `ctx.Done()`, `ctx.Err()`): a tree of cancel signals that tasks and
//! threads can wait on. No values and no deadlines (the workers use
//! neither).

use std::fmt;
use std::sync::{Arc, Weak};

use crate::gosync::Mutex;
use crate::procmgr::Latch;

/// Go `context.Canceled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextCanceled;

impl fmt::Display for ContextCanceled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("context canceled")
    }
}

impl std::error::Error for ContextCanceled {}

/// A cancellable context. Clones share the signal; [`Ctx::child`] is
/// `context.WithCancel(parent)`: cancelled with its parent or on its own.
#[derive(Clone)]
pub struct Ctx(Arc<CtxInner>);

struct CtxInner {
    done: Latch,
    children: Mutex<Vec<Weak<CtxInner>>>,
}

impl fmt::Debug for Ctx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ctx").field("done", &self.is_done()).finish()
    }
}

impl Default for Ctx {
    fn default() -> Ctx {
        Ctx::background()
    }
}

impl CtxInner {
    fn cancel(&self) {
        if !self.done.close() {
            return;
        }
        let children = std::mem::take(&mut *self.children.lock());
        for child in children {
            if let Some(child) = child.upgrade() {
                child.cancel();
            }
        }
    }
}

impl Ctx {
    /// Go `context.Background()` (here: a root that can be cancelled too,
    /// the `cancel` of `context.WithCancel(context.Background())`).
    pub fn background() -> Ctx {
        Ctx(Arc::new(CtxInner { done: Latch::new(), children: Mutex::new(Vec::new()) }))
    }

    /// Go `context.WithCancel(ctx)`.
    pub fn child(&self) -> Ctx {
        let child = Ctx::background();
        {
            let mut children = self.0.children.lock();
            children.retain(|c| c.strong_count() > 0);
            children.push(Arc::downgrade(&child.0));
        }
        if self.is_done() {
            child.cancel();
        }
        child
    }

    /// The `cancel` function: this context and its children are done.
    pub fn cancel(&self) {
        self.0.cancel();
    }

    /// `ctx.Err() != nil`.
    pub fn is_done(&self) -> bool {
        self.0.done.is_closed()
    }

    /// `ctx.Err()`.
    pub fn err(&self) -> Option<ContextCanceled> {
        self.is_done().then_some(ContextCanceled)
    }

    /// `<-ctx.Done()`.
    pub async fn done(&self) {
        self.0.done.wait().await
    }

    /// `<-ctx.Done()` on a blocking thread.
    pub fn wait_blocking(&self) {
        self.0.done.wait_blocking()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn children_follow_their_parent() {
        let root = Ctx::background();
        let a = root.child();
        let b = a.child();
        let other = Ctx::background().child();
        assert!(!b.is_done());
        b.cancel();
        assert!(b.is_done() && !a.is_done());
        let c = a.child();
        root.cancel();
        a.done().await;
        c.done().await;
        assert_eq!(c.err(), Some(ContextCanceled));
        assert_eq!(ContextCanceled.to_string(), "context canceled");
        assert!(!other.is_done());
        // A child of a cancelled context starts cancelled.
        assert!(root.child().is_done());
    }
}
