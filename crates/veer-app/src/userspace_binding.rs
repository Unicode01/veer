//! Port of internal/app/userspace_binding.go: a rule's or range's set of
//! user-space listeners (one endpoint per port and protocol), the
//! per-process listener budget, repair of endpoints whose serve loop ended,
//! and their health.
//!
//! Each endpoint's serve loop is a tokio task that owns its socket; Go's
//! `closer.Close()` is the endpoint's close signal, which ends the loop with
//! Go's "use of closed network connection" error (the socket closes when
//! the task ends). Call [`new_userspace_binding_group`] and
//! [`UserspaceBindingGroup::repair`] inside the worker's runtime.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use anyhow::{anyhow, Error, Result};

use crate::gocontext::{ContextCanceled, Ctx};
use crate::gosync::Mutex;
use crate::listener_set::UdpNatEntryBudget;
use crate::model::Rule;
use crate::procmgr::Latch;
use crate::userspace_limits::userspace_listener_limit;
use crate::worker::{listen_tcp, listen_udp, serve_tcp, serve_udp, RuleStats};

/// Go `userspaceListenerBudget`: listeners of this process. Initialized on
/// first use, after the worker raised its open file limit.
pub fn userspace_listener_budget() -> &'static UdpNatEntryBudget {
    listener_budget().1.as_ref()
}

/// Go `userspaceListenerBudget.limit`.
pub fn userspace_listener_budget_limit() -> i64 {
    listener_budget().0
}

fn listener_budget() -> &'static (i64, Box<UdpNatEntryBudget>) {
    static BUDGET: OnceLock<(i64, Box<UdpNatEntryBudget>)> = OnceLock::new();
    BUDGET.get_or_init(|| {
        let limit = userspace_listener_limit();
        (limit, Box::new(UdpNatEntryBudget::new(limit)))
    })
}

/// Go `userspaceEndpoint`: one listener of the group.
#[derive(Debug)]
pub struct UserspaceEndpoint {
    pub rule: Rule,
    /// Closes the endpoint's current listener (Go `closer.Close()`).
    closer: Option<Ctx>,
    /// Closed when the serve loop ended (Go `done`).
    done: Option<Arc<Latch>>,
    /// Go `err`: why the endpoint is not serving.
    err: Option<String>,
    /// Which listener this is (Go compares `closer` values): bumped on
    /// every (re)open.
    listener_id: u64,
}

impl UserspaceEndpoint {
    fn serving(&self) -> bool {
        self.done.as_ref().is_some_and(|done| !done.is_closed())
    }
}

/// Go `userspaceBindingGroup`.
#[derive(Debug)]
pub struct UserspaceBindingGroup {
    ctx: Ctx,
    endpoints: Mutex<Vec<UserspaceEndpoint>>,
    stats: Option<Arc<RuleStats>>,
    stopped: AtomicBool,
    me: Weak<UserspaceBindingGroup>,
}

static NEXT_LISTENER_ID: AtomicU64 = AtomicU64::new(1);

/// Go `newUserspaceBindingGroup(rules, stats)`: acquires one listener of
/// the budget per endpoint and opens them.
pub fn new_userspace_binding_group(rules: Vec<Rule>, stats: Option<Arc<RuleStats>>) -> Result<Arc<UserspaceBindingGroup>> {
    if rules.is_empty() || !userspace_listener_budget().try_acquire_n(rules.len() as i64) {
        return Err(anyhow!("userspace listener budget exceeded: requested {}, process limit {}", rules.len(), userspace_listener_budget_limit()));
    }
    let group = Arc::new_cyclic(|me| UserspaceBindingGroup {
        ctx: Ctx::background(),
        endpoints: Mutex::new(rules.into_iter().map(|rule| UserspaceEndpoint { rule, closer: None, done: None, err: None, listener_id: 0 }).collect()),
        stats,
        stopped: AtomicBool::new(false),
        me: me.clone(),
    });
    group.repair();
    Ok(group)
}

/// Go `(*userspaceBindingGroup).Status()` on a possibly nil group.
pub fn userspace_binding_status(group: Option<&UserspaceBindingGroup>) -> (i64, Option<Error>) {
    match group {
        None => (0, Some(anyhow!("listener binding unavailable"))),
        Some(group) => group.status(),
    }
}

impl UserspaceBindingGroup {
    /// Go `Repair`: reopens every endpoint whose serve loop ended (or that
    /// never opened); endpoints still serving are left alone.
    pub fn repair(&self) {
        let mut endpoints = self.endpoints.lock();
        if self.ctx.is_done() {
            return;
        }
        for (index, e) in endpoints.iter_mut().enumerate() {
            if e.done.as_ref().is_some_and(|done| !done.is_closed()) {
                continue;
            }
            let closer = self.ctx.child();
            let done = Arc::new(Latch::new());
            let rule = Arc::new(e.rule.clone());
            let ctx = self.ctx.clone();
            let stats = self.stats.clone();
            let serve: std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>> = match e.rule.protocol.as_str() {
                "tcp" => match listen_tcp(&e.rule) {
                    Ok(ln) => {
                        let closer = closer.clone();
                        Box::pin(async move { serve_tcp(&ctx, &closer, ln, rule, stats).await })
                    }
                    Err(err) => {
                        e.err = Some(format!("{err:#}"));
                        continue;
                    }
                },
                "udp" => {
                    if let Err(err) = crate::worker::resolve_udp_target(&e.rule) {
                        e.err = Some(err);
                        continue;
                    }
                    match listen_udp(&e.rule) {
                        Ok(pc) => {
                            let closer = closer.clone();
                            Box::pin(async move { serve_udp(&ctx, &closer, pc, rule, stats).await })
                        }
                        Err(err) => {
                            e.err = Some(format!("{err:#}"));
                            continue;
                        }
                    }
                }
                other => {
                    e.err = Some(format!("unsupported userspace protocol {}", veer_gocompat::fmt::quote(other)));
                    continue;
                }
            };
            e.err = None;
            e.closer = Some(closer.clone());
            e.done = Some(done.clone());
            e.listener_id = NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed);
            let me = self.me.clone();
            tokio::spawn(async move {
                let result = serve.await;
                closer.cancel();
                if let Some(group) = me.upgrade() {
                    let mut endpoints = group.endpoints.lock();
                    if let Some(e) = endpoints.get_mut(index) {
                        e.err = Some(match result {
                            Ok(()) => "listener stopped".to_string(),
                            Err(err) => err,
                        });
                    }
                }
                done.close();
            });
        }
    }

    /// Go `Status`: how many endpoints serve, and the degradation (the
    /// first failed endpoint's error) when any does not.
    pub fn status(&self) -> (i64, Option<Error>) {
        let endpoints = self.endpoints.lock();
        if self.ctx.is_done() {
            return (0, Some(Error::new(ContextCanceled)));
        }
        let (mut bound, mut failed) = (0i64, 0i64);
        let mut first_err: Option<&str> = None;
        for e in endpoints.iter() {
            if e.err.is_none() && e.done.is_some() {
                bound += 1;
                continue;
            }
            failed += 1;
            if first_err.is_none() {
                first_err = Some(e.err.as_deref().unwrap_or("%!w(<nil>)"));
            }
        }
        if failed > 0 {
            return (bound, Some(anyhow!("{failed}/{} listeners unavailable: {}", endpoints.len(), first_err.unwrap_or_default())));
        }
        (bound, None)
    }

    /// Go `Stop`: closes every listener, waits for the serve loops to end
    /// (their sockets are closed then) and returns the budget. Live TCP
    /// sessions are not touched.
    pub async fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let done: Vec<Arc<Latch>> = {
            let endpoints = self.endpoints.lock();
            self.ctx.cancel();
            for e in endpoints.iter() {
                if let Some(closer) = &e.closer {
                    closer.cancel();
                }
            }
            endpoints.iter().filter_map(|e| e.done.clone()).collect()
        };
        for done in done {
            done.wait().await;
        }
        let count = self.endpoints.lock().len() as i64;
        userspace_listener_budget().release_n(count);
    }

    /// Go's `g.cancel()` alone (tests).
    pub fn cancel(&self) {
        self.ctx.cancel();
    }

    /// The number of endpoints.
    pub fn endpoint_count(&self) -> usize {
        self.endpoints.lock().len()
    }

    /// Which listener endpoint `index` has now (Go's `closer` identity);
    /// 0 when it has none.
    pub fn endpoint_listener_id(&self, index: usize) -> u64 {
        self.endpoints.lock().get(index).map(|e| e.listener_id).unwrap_or(0)
    }

    /// Whether endpoint `index`'s serve loop runs.
    pub fn endpoint_serving(&self, index: usize) -> bool {
        self.endpoints.lock().get(index).is_some_and(UserspaceEndpoint::serving)
    }

    /// Closes endpoint `index`'s listener (Go `endpoints[i].closer.Close()`).
    pub fn close_endpoint(&self, index: usize) {
        if let Some(closer) = self.endpoints.lock().get(index).and_then(|e| e.closer.clone()) {
            closer.cancel();
        }
    }
}

impl Drop for UserspaceBindingGroup {
    fn drop(&mut self) {
        // A group dropped without Stop: its loops end (Go would leak them)
        // and the budget comes back.
        self.ctx.cancel();
        if !self.stopped.swap(true, Ordering::SeqCst) {
            userspace_listener_budget().release_n(self.endpoints.get_mut().len() as i64);
        }
    }
}

/// Go `userspaceRuleProtocols`: `tcp+udp` is one TCP and one UDP endpoint.
pub fn userspace_rule_protocols(rule: &Rule) -> Vec<Rule> {
    if rule.protocol == "tcp+udp" {
        let mut tcp = rule.clone();
        let mut udp = rule.clone();
        tcp.protocol = "tcp".into();
        udp.protocol = "udp".into();
        return vec![tcp, udp];
    }
    vec![rule.clone()]
}

#[cfg(test)]
pub(crate) mod tests;
