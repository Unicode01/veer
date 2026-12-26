//! Port of the shutdown of internal/app/procmgr.go: `stopAll` (the order
//! of docs/riir/dataplane.md §6.1 and config-cli.md §4.2, every step
//! logged as `shutdown: <step>` / `... complete (<dur>)` / `... failed
//! after <dur>: <err>`), the userspace worker hand-off or stop at its end,
//! `logShutdownStep`, `waitForStopChannel` and `waitForBackgroundLoops`.

use std::collections::BTreeSet;

use anyhow::Result;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::edition;
use crate::procmgr::pending::userspace_worker_preserve_on_close;
use crate::procmgr::{Latch, ProcessManager, WorkerInfo};
use crate::procmgr_workers::{detach_worker_info, kill_worker_info, unique_worker_infos_by_process};
use crate::runtime_support::cleanup_secure_ipc_listener;
use crate::userspace_hotrestart::{prepare_userspace_worker_handoff, remove_userspace_worker_handoff};

#[cfg(not(target_os = "linux"))]
use crate::plugin_control_process_other::{hand_off_plugin_processes, release_plugin_host_cgroup_controllers};
#[cfg(not(target_os = "linux"))]
use crate::plugin_map_handoff_other::hand_off_plugin_state_maps_for_hot_restart;
#[cfg(target_os = "linux")]
use crate::plugin_map_handoff_linux::hand_off_plugin_state_maps_for_hot_restart;
#[cfg(target_os = "linux")]
use crate::plugin_process_handoff_linux::{hand_off_plugin_processes, release_plugin_host_cgroup_controllers};

/// Go `time.Duration.Round(m)`.
pub fn round_duration(d: GoDuration, m: GoDuration) -> GoDuration {
    if m.0 <= 0 {
        return d;
    }
    let (ns, m) = (d.0, m.0);
    let mut r = ns % m;
    if ns < 0 {
        r = -r;
        if r + r < m {
            return GoDuration(ns + r);
        }
        return GoDuration(ns.checked_sub(m - r).unwrap_or(i64::MIN));
    }
    if r + r < m {
        return GoDuration(ns - r);
    }
    GoDuration(ns.checked_add(m - r).unwrap_or(i64::MAX))
}

/// `time.Since(start).Round(time.Millisecond)` as Go prints it.
pub fn elapsed_ms(start: &GoTime) -> String {
    round_duration(GoTime::since(start), GoDuration::MILLISECOND).go_string()
}

/// Go `logShutdownStep`.
pub fn log_shutdown_step(name: &str, f: impl FnOnce() -> Result<()>) {
    let start = GoTime::now();
    log::printf!("shutdown: {name}");
    match f() {
        Err(err) => log::printf!("shutdown: {name} failed after {}: {err:#}", elapsed_ms(&start)),
        Ok(()) => log::printf!("shutdown: {name} complete ({})", elapsed_ms(&start)),
    }
}

/// Go `waitForStopChannel`: true when the latch closed within `timeout`
/// (0: no limit). Blocks.
pub fn wait_for_stop_channel(latch: &Latch, timeout: GoDuration) -> bool {
    if timeout.0 <= 0 {
        latch.wait_blocking();
        return true;
    }
    latch.wait_blocking_timeout(timeout.to_std())
}

impl ProcessManager {
    /// Go `stopAll`: shuts the manager down in the order of the contract;
    /// on a hot restart the active userspace workers are written to
    /// userspace-workers.json and detached, otherwise every worker is
    /// stopped. Blocks (up to the runtimes' close times, 3 s per worker and
    /// 2 s per background loop).
    pub fn stop_all(&self) {
        self.begin_shutdown();
        if edition::PLUGIN_HOST {
            self.mark_plugin_package_probations_clean_shutdown();
        }
        self.stop_kernel_netlink_monitor();
        if self.device_table.as_ref().is_some_and(|table| table.enabled()) {
            // Before the kernel runtime closes: the counters are read from
            // its maps.
            log_shutdown_step("save device table", || self.save_device_table());
        }
        if let Some(rt) = &self.ipv6_runtime {
            log_shutdown_step("stop ipv6 assignment runtime", || rt.close());
        }
        if self.managed_network_runtime.is_some() && self.db.is_some() {
            // Before the managed network runtime closes: that stops the
            // DHCPv4 servers, which hold the leases.
            log_shutdown_step("save dhcpv4 leases", || self.save_dhcpv4_leases());
        }
        if let Some(rt) = &self.managed_network_runtime {
            log_shutdown_step("stop managed network runtime", || rt.close());
        }
        // Before any runtime closes its plugin objects: a hot restart keeps
        // their preserved state maps for the successor.
        log_shutdown_step("hand off plugin state maps", || {
            hand_off_plugin_state_maps_for_hot_restart(self.kernel_runtime.as_deref(), self.plugin_runtime().map(|rt| rt.as_ref()))
        });
        if let Some(rt) = self.plugin_runtime() {
            log_shutdown_step("stop plugin runtime", || rt.close());
        }
        let mut preserve_userspace_workers = userspace_worker_preserve_on_close();
        if let Some(control) = self.plugin_control_runtime() {
            // Closing the control runtime stops managed processes; a hot
            // restart hands them to the successor first.
            let handoff = if preserve_userspace_workers { hand_off_plugin_processes(control.as_ref()) } else { None };
            log_shutdown_step("stop plugin control runtime", || control.close());
            if let Some(handoff) = handoff {
                log_shutdown_step("release cgroups for handed-off plugin processes", || handoff.finalize());
            }
            if preserve_userspace_workers {
                if let Err(err) = release_plugin_host_cgroup_controllers() {
                    log::printf!("shutdown: plugin cgroup controllers stay enabled, stopping userspace workers: {err:#}");
                    preserve_userspace_workers = false;
                }
            }
        }
        if let Some(rt) = &self.kernel_runtime {
            log_shutdown_step("stop kernel runtime", || rt.close());
        }
        // A hot restart keeps the ports as they are: the successor finds
        // them in the record.
        if let Some(steering) = self.receive_steering.as_ref().filter(|steering| steering.enabled() && !userspace_worker_preserve_on_close()) {
            steering.release();
        }
        self.cleanup_plugin_catalog_snapshot();

        let listener = self.listener.lock().take();
        if let Some(listener) = listener {
            log_shutdown_step("close control listener", || {
                drop(listener);
                Ok(())
            });
        }
        cleanup_secure_ipc_listener(&self.sock_path);

        let (active_workers, draining_workers) = {
            let mut st = self.state.lock();
            let workers = &mut st.workers;
            let mut active: Vec<WorkerInfo> = std::mem::take(&mut workers.rule_workers).into_values().collect();
            active.extend(std::mem::take(&mut workers.range_workers).into_values());
            active.extend(workers.shared_proxy.take());
            (active, std::mem::take(&mut workers.draining_workers))
        };

        let mut workers_to_stop: Vec<WorkerInfo>;
        if preserve_userspace_workers {
            let refs: Vec<&WorkerInfo> = active_workers.iter().collect();
            match prepare_userspace_worker_handoff(&self.sock_path, &refs) {
                Err(err) => {
                    log::printf!("shutdown: userspace worker handoff unavailable, stopping workers: {err:#}");
                    remove_userspace_worker_handoff(&self.sock_path);
                    workers_to_stop = active_workers;
                    workers_to_stop.extend(draining_workers);
                }
                Ok(preserved_ids) => {
                    let preserved_set: BTreeSet<_> = preserved_ids.iter().copied().collect();
                    let (preserved, rest): (Vec<WorkerInfo>, Vec<WorkerInfo>) = active_workers.into_iter().partition(|wi| preserved_set.contains(&wi.id));
                    workers_to_stop = draining_workers;
                    workers_to_stop.extend(rest);
                    if !preserved.is_empty() {
                        let start = GoTime::now();
                        log::printf!("shutdown: detaching {} active userspace worker process(es) for hot restart", preserved.len());
                        for wi in &preserved {
                            detach_worker_info(wi);
                        }
                        log::printf!("shutdown: active userspace worker detach complete ({})", elapsed_ms(&start));
                    }
                }
            }
        } else {
            remove_userspace_worker_handoff(&self.sock_path);
            workers_to_stop = active_workers;
            workers_to_stop.extend(draining_workers);
        }

        let unique_workers = unique_worker_infos_by_process(workers_to_stop);
        if !unique_workers.is_empty() {
            let start = GoTime::now();
            log::printf!("shutdown: stopping {} worker process(es)", unique_workers.len());
            for wi in &unique_workers {
                kill_worker_info(wi);
            }
            log::printf!("shutdown: worker stop complete ({})", elapsed_ms(&start));
        }
        let start = GoTime::now();
        log::printf!("shutdown: waiting for background loops");
        self.wait_for_background_loops(GoDuration::from_secs(2));
        log::printf!("shutdown: background loop wait complete ({})", elapsed_ms(&start));
    }

    /// Go `waitForBackgroundLoops`: each loop gets `timeout` to end.
    pub fn wait_for_background_loops(&self, timeout: GoDuration) {
        let items: [(&str, &Latch); 4] = [
            ("monitor", &self.monitor_done),
            ("managed-network-reload", &self.managed_runtime_reload_done),
            ("redistribute", &self.redistribute_done),
            ("plugin-repository-refresh", &self.plugin_repository_refresh_done),
        ];
        for (name, latch) in items {
            if !wait_for_stop_channel(latch, timeout) {
                log::printf!("shutdown: background loop {name} did not exit within {}", timeout.go_string());
            }
        }
    }
}

#[cfg(test)]
mod tests;
