//! Port of internal/app/kernel_nat_port_window_linux.go: the port window
//! the kernel NAT allocates from, the configured pool less the host's
//! ephemeral range (net.ipv4.ip_local_port_range).
//!
//! Go's `readHostEphemeralPortRange` is a package variable tests replace;
//! here it is a process-wide override (`None` = read procfs).

use anyhow::{anyhow, Result};
use veer_gocompat::log;
use veer_sys::netutil;

use crate::gosync::RwLock;
use crate::ip_family::effective_kernel_nat_port_range;

pub const HOST_EPHEMERAL_PORT_RANGE_PATH: &str = "/proc/sys/net/ipv4/ip_local_port_range";

static READ_HOST_EPHEMERAL_PORT_RANGE_OVERRIDE: RwLock<Option<Box<dyn Fn() -> Result<(i64, i64)> + Send + Sync>>> = RwLock::new(None);

/// Go `readHostEphemeralPortRange`: the range the kernel picks local ports
/// of the host's own connections from.
pub fn read_host_ephemeral_port_range() -> Result<(i64, i64)> {
    if let Some(read) = READ_HOST_EPHEMERAL_PORT_RANGE_OVERRIDE.read().as_ref() {
        return read();
    }
    read_host_ephemeral_port_range_from_procfs()
}

fn read_host_ephemeral_port_range_from_procfs() -> Result<(i64, i64)> {
    let data = std::fs::read_to_string(HOST_EPHEMERAL_PORT_RANGE_PATH)
        .map_err(|err| anyhow!("{}", crate::goerr::path_error("open", HOST_EPHEMERAL_PORT_RANGE_PATH, &err)))?;
    parse_host_ephemeral_port_range(&data)
}

/// Go's `fmt.Sscan(strings.TrimSpace(data), &low, &high)`.
fn parse_host_ephemeral_port_range(data: &str) -> Result<(i64, i64)> {
    let mut fields = data.split_whitespace();
    let parse = |field: Option<&str>| -> Result<i64> {
        let field = field.ok_or_else(|| anyhow!("unexpected EOF"))?;
        field.parse::<i64>().map_err(|_| anyhow!("expected integer"))
    };
    let parsed = parse(fields.next()).and_then(|low| Ok((low, parse(fields.next())?)));
    parsed.map_err(|err| err.context(format!("parse {HOST_EPHEMERAL_PORT_RANGE_PATH}")))
}

/// Go `effectiveKernelNATPortWindow`: the configured pool less the host's
/// ephemeral range, so that a NAT mapping never takes the replies of a
/// connection the host itself opened from the same address (see
/// netutil.KernelNATPortWindow). Shared reservations that find no free port
/// in the window take one outside it, the client's own or another, which may
/// lie in the ephemeral range, after checking the host's sockets
/// (forward_common.h, reserve_nat_peer_outside).
pub fn effective_kernel_nat_port_window(engine: &str, configured_min: i64, configured_max: i64) -> (i64, i64) {
    let (pool_min, pool_max) = effective_kernel_nat_port_range(configured_min, configured_max);
    let (ephemeral_min, ephemeral_max) = match read_host_ephemeral_port_range() {
        Ok(range) => range,
        Err(err) => {
            log::printf!(
                "{engine} dataplane: kernel NAT uses ports {pool_min}-{pool_max}; the host's ephemeral port range is unknown ({err:#}), so they may collide with the host's own connections"
            );
            return (pool_min, pool_max);
        }
    };
    let (port_min, port_max, shared) = netutil::kernel_nat_port_window(pool_min, pool_max, ephemeral_min, ephemeral_max);
    if shared {
        log::printf!(
            "{engine} dataplane: kernel NAT ports {pool_min}-{pool_max} lie inside the host's ephemeral ports {ephemeral_min}-{ephemeral_max} (net.ipv4.ip_local_port_range); replies to the host's own connections from a NAT address can reach a guest instead, so move kernel_nat_port_min/kernel_nat_port_max outside that range"
        );
    } else if port_min != pool_min || port_max != pool_max {
        log::printf!(
            "{engine} dataplane: kernel NAT uses ports {port_min}-{port_max}: the pool {pool_min}-{pool_max} less the host's ephemeral ports {ephemeral_min}-{ephemeral_max}"
        );
    }
    (port_min, port_max)
}

/// Go `stubHostEphemeralPortRange`: runs `f` with the range replaced;
/// tests that replace it serialize on a lock.
#[cfg(test)]
pub fn with_host_ephemeral_port_range_for_test<R>(read: impl Fn() -> Result<(i64, i64)> + Send + Sync + 'static, f: impl FnOnce() -> R) -> R {
    static TEST_LOCK: crate::gosync::Mutex<()> = crate::gosync::Mutex::new(());
    let _serial = TEST_LOCK.lock();
    let previous = READ_HOST_EPHEMERAL_PORT_RANGE_OVERRIDE.write().replace(Box::new(read));
    struct Restore(Option<Box<dyn Fn() -> Result<(i64, i64)> + Send + Sync>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            *READ_HOST_EPHEMERAL_PORT_RANGE_OVERRIDE.write() = self.0.take();
        }
    }
    let _restore = Restore(previous);
    f()
}

#[cfg(test)]
mod tests {
    //! kernel_nat_port_window_linux_test.go.
    use super::*;
    use crate::model::Config;

    // TestTCKernelNATPortWindowAvoidsHostEphemeralPorts.
    #[test]
    fn tc_kernel_nat_port_window_avoids_host_ephemeral_ports() {
        let cfg = |min: i64, max: i64| Some(Config { kernel_nat_port_min: min, kernel_nat_port_max: max, ..Default::default() });
        for (name, cfg, low, high, fail, want) in [
            ("default pool", cfg(0, 0), 32768, 60999, false, (20000, 32767)),
            ("nil config", None, 32768, 60999, false, (20000, 32767)),
            ("pool above the range", cfg(61000, 65535), 32768, 60999, false, (61000, 65535)),
            ("upper part larger", cfg(30000, 65535), 32768, 40000, false, (40001, 65535)),
            ("pool inside the range stays", cfg(40000, 50000), 32768, 60999, false, (40000, 50000)),
            ("range unreadable", cfg(0, 0), 0, 0, true, (20000, 65535)),
        ] {
            let read = move || if fail { Err(anyhow!("no procfs")) } else { Ok((low, high)) };
            let rt = with_host_ephemeral_port_range_for_test(read, || crate::kernel_runtime_linux::new_tc_kernel_rule_runtime(cfg.as_ref()));
            assert_eq!((rt.conf.nat_port_min, rt.conf.nat_port_max), want, "{name}");
        }
    }

    #[test]
    fn parse_host_ephemeral_port_range_follows_sscan() {
        assert_eq!(parse_host_ephemeral_port_range("32768\t60999\n").unwrap(), (32768, 60999));
        let err = parse_host_ephemeral_port_range("32768").unwrap_err();
        assert!(format!("{err:#}").starts_with("parse /proc/sys/net/ipv4/ip_local_port_range: "), "{err:#}");
    }
}
