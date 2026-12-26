//! Port of internal/kernelcap: what the running kernel supports for the
//! kernel dataplanes (capabilities.go, detect_{linux,other}.go), the map
//! sizes (capacity.go, capacity_linux.go) and per-device XDP support
//! (xdp_native*.go). The JSON types are generated in
//! `veer_model::kernelcap`.

pub mod capacity;
mod xdp_native;

#[cfg(target_os = "linux")]
pub mod bpf;
pub mod btf;
#[cfg(target_os = "linux")]
mod detect;

use std::sync::OnceLock;

pub use veer_model::kernelcap::{CapabilityCheck, IPRouteCapabilities, KernelCapabilities, NetlinkCapabilities, XDPNativeDevice, XDPNativeReport};

pub use capacity::*;
pub use xdp_native::*;

/// An available check.
pub fn available() -> CapabilityCheck {
    CapabilityCheck { available: true, reason: String::new() }
}

/// An unavailable check with its reason.
pub fn unavailable(reason: impl Into<String>) -> CapabilityCheck {
    CapabilityCheck { available: false, reason: reason.into() }
}

static KERNEL_CAPABILITIES: OnceLock<KernelCapabilities> = OnceLock::new();

/// Go `DetectKernelCapabilities`: detected once per process. The probes
/// load programs, attach them briefly and open netlink sockets: blocking
/// work for `spawn_blocking`.
pub fn detect_kernel_capabilities() -> KernelCapabilities {
    KERNEL_CAPABILITIES.get_or_init(detect_kernel_capabilities_uncached).clone()
}

/// Go `runtime.GOOS`.
pub fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Go `runtime.GOARCH`.
pub fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "powerpc64" => "ppc64",
        "loongarch64" => "loong64",
        other => other,
    }
}

#[cfg(target_os = "linux")]
fn detect_kernel_capabilities_uncached() -> KernelCapabilities {
    detect::detect_kernel_capabilities()
}

/// Go `detectKernelCapabilities` off Linux: everything unavailable.
#[cfg(not(target_os = "linux"))]
fn detect_kernel_capabilities_uncached() -> KernelCapabilities {
    let reason = "kernel dataplane requires Linux";
    let check = unavailable(reason);
    KernelCapabilities {
        os: go_os().to_string(),
        arch: go_arch().to_string(),
        kernel_release: String::new(),
        bpf_map_array: check.clone(),
        bpf_map_hash: check.clone(),
        bpf_map_lru_hash: check.clone(),
        bpf_map_per_cpu_hash: check.clone(),
        bpf_map_per_cpu_array: check.clone(),
        bpf_map_prog_array: check.clone(),
        bpf_map_dev_map_hash: check.clone(),
        bpf_map_ring_buf: check.clone(),
        bpf_sched_cls: check.clone(),
        bpfxdp: check.clone(),
        bpf_netfilter: check.clone(),
        bpf_netfilter_dynptr: check.clone(),
        tc_attach: check.clone(),
        tcx_attach: check.clone(),
        xdp_generic_attach: check.clone(),
        netfilter_attach: check.clone(),
        tc: check.clone(),
        xdp_generic: check.clone(),
        netfilter: check.clone(),
        netlink: NetlinkCapabilities {
            route_socket: check.clone(),
            link_list: check.clone(),
            route_list: check.clone(),
            link_subscribe: check.clone(),
            address_subscribe: check.clone(),
            neighbor_subscribe: check.clone(),
            route_subscribe: check.clone(),
        },
        ip_route: IPRouteCapabilities { command: check.clone(), rule_show: check.clone(), route_show: check, path: String::new() },
        warnings: veer_gocompat::json::GoSlice(Some(vec![reason.to_string()])),
    }
}

/// Go `DetectAdaptiveMapTotalMemory`: the host's RAM (0 when unknown, and
/// off Linux).
pub fn detect_adaptive_map_total_memory() -> u64 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: an all-zero sysinfo is valid output storage.
        let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
        // SAFETY: sysinfo fills the struct.
        if unsafe { libc::sysinfo(&mut info) } < 0 {
            return 0;
        }
        let unit = if info.mem_unit == 0 { 1 } else { info.mem_unit as u64 };
        (info.totalram as u64).saturating_mul(unit)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// MemAvailable of /proc/meminfo in bytes: what the kernel can give
/// without swapping (3.14+). 0 when it cannot be read (not in Go).
pub fn detect_available_memory() -> u64 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/meminfo").ok().and_then(|text| parse_meminfo_available(&text)).unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// The MemAvailable line of /proc/meminfo in bytes ("MemAvailable:  123 kB").
pub fn parse_meminfo_available(text: &str) -> Option<u64> {
    let rest = text.lines().find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let mut fields = rest.split_whitespace();
    let value: u64 = fields.next()?.parse().ok()?;
    match fields.next() {
        Some("kB") => value.checked_mul(1024),
        _ => None,
    }
}

/// Go `combineCapability`: available when every check is, else one reason
/// listing what is missing.
pub fn combine_capability(label: &str, checks: &[&CapabilityCheck]) -> CapabilityCheck {
    let reasons: Vec<String> = checks
        .iter()
        .filter(|c| !c.available)
        .map(|c| {
            let reason = c.reason.trim();
            if reason.is_empty() {
                "required capability is unavailable".to_string()
            } else {
                reason.to_string()
            }
        })
        .collect();
    if reasons.is_empty() {
        return available();
    }
    unavailable(format!("{label} unavailable: {}", reasons.join("; ")))
}

/// Go `xdpDataplaneChecks`: what the XDP dataplane needs in either attach
/// mode. Whether a device runs XDP in driver mode is up to its driver; see
/// [`detect_xdp_native_devices`].
fn xdp_dataplane_checks(caps: &KernelCapabilities) -> Vec<&CapabilityCheck> {
    vec![
        &caps.bpf_map_array,
        &caps.bpf_map_hash,
        &caps.bpf_map_per_cpu_hash,
        &caps.bpf_map_per_cpu_array,
        &caps.bpf_map_prog_array,
        &caps.bpf_map_dev_map_hash,
        &caps.bpfxdp,
        &caps.netlink.route_socket,
        &caps.netlink.link_list,
        &caps.netlink.route_list,
    ]
}

/// Go `KernelCapabilities.XDPDriverDataplane`: the XDP dataplane for a
/// runtime that attaches in driver mode only; the generic attach probe on lo
/// says nothing about it.
pub fn xdp_driver_dataplane(caps: &KernelCapabilities) -> CapabilityCheck {
    combine_capability("XDP driver dataplane", &xdp_dataplane_checks(caps))
}

/// Go `kernelCapabilityWarnings`.
pub fn kernel_capability_warnings(caps: &KernelCapabilities) -> Vec<String> {
    let mut warnings = Vec::new();
    if !caps.tc.available {
        warnings.push(format!("tc kernel dataplane unavailable: {}", caps.tc.reason));
    }
    if !caps.tc_attach.available && !caps.tc_attach.reason.is_empty() {
        warnings.push(format!("tc attach probe unavailable: {}", caps.tc_attach.reason));
    }
    if !caps.xdp_generic.available {
        warnings.push(format!("xdp kernel dataplane unavailable: {}", caps.xdp_generic.reason));
    }
    if !caps.xdp_generic_attach.available && !caps.xdp_generic_attach.reason.is_empty() {
        warnings.push(format!("xdp generic attach probe unavailable: {}", caps.xdp_generic_attach.reason));
    }
    if !caps.netfilter.available {
        warnings.push(format!("netfilter plugin dataplane unavailable: {}", caps.netfilter.reason));
    }
    let nl = &caps.netlink;
    if !nl.route_socket.available {
        warnings.push(format!("netlink route socket unavailable: {}", nl.route_socket.reason));
    }
    if !nl.link_list.available || !nl.route_list.available {
        warnings.push("netlink inventory is incomplete; interface and route detection may fail".to_string());
    }
    if !nl.link_subscribe.available || !nl.address_subscribe.available || !nl.neighbor_subscribe.available {
        warnings.push("netlink subscriptions are incomplete; hotplug/self-heal may need manual refresh".to_string());
    }
    if !caps.ip_route.command.available {
        warnings.push(format!("ip command unavailable: {}", caps.ip_route.command.reason));
    } else if !caps.ip_route.rule_show.available || !caps.ip_route.route_show.available {
        warnings.push("ip route command support is incomplete; transparent routing setup may fail".to_string());
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meminfo_available_in_bytes() {
        let text = "MemTotal:        3922000 kB\nMemFree:          100000 kB\nMemAvailable:    2048000 kB\nBuffers: 1 kB\n";
        assert_eq!(parse_meminfo_available(text), Some(2048000 * 1024));
        assert_eq!(parse_meminfo_available("MemTotal: 1 kB\n"), None, "kernels before 3.14");
        assert_eq!(parse_meminfo_available("MemAvailable: x kB\n"), None);
        assert_eq!(parse_meminfo_available("MemAvailable: 12\n"), None, "no unit");
    }

    #[test]
    fn combine_capability_reports_all_missing_reasons() {
        let got = combine_capability("TC dataplane", &[&available(), &unavailable("missing sched_cls"), &CapabilityCheck::default()]);
        assert!(!got.available, "combined capability = available, want unavailable");
        assert!(got.reason.contains("TC dataplane unavailable"), "reason = {:?}", got.reason);
        assert!(got.reason.contains("missing sched_cls") && got.reason.contains("required capability is unavailable"), "reason = {:?}", got.reason);
        assert_eq!(got.reason, "TC dataplane unavailable: missing sched_cls; required capability is unavailable");
    }

    #[test]
    fn kernel_capability_warnings_summarize_critical_failures() {
        let caps = KernelCapabilities {
            tc: unavailable("tc missing"),
            xdp_generic: unavailable("xdp missing"),
            netlink: NetlinkCapabilities {
                route_socket: available(),
                link_list: available(),
                route_list: unavailable("route list failed"),
                link_subscribe: available(),
                address_subscribe: available(),
                neighbor_subscribe: unavailable("neighbor subscribe failed"),
                ..Default::default()
            },
            ..Default::default()
        };
        let warnings = kernel_capability_warnings(&caps).join("\n");
        for want in ["tc kernel dataplane unavailable", "xdp kernel dataplane unavailable", "netlink inventory is incomplete", "netlink subscriptions are incomplete"] {
            assert!(warnings.contains(want), "warnings = {warnings:?}, missing {want:?}");
        }
    }

    #[test]
    fn xdp_driver_dataplane_ignores_the_generic_attach_probe() {
        let ok = available();
        let mut caps = KernelCapabilities {
            bpf_map_array: ok.clone(),
            bpf_map_hash: ok.clone(),
            bpf_map_per_cpu_hash: ok.clone(),
            bpf_map_per_cpu_array: ok.clone(),
            bpf_map_prog_array: ok.clone(),
            bpf_map_dev_map_hash: ok.clone(),
            bpfxdp: ok.clone(),
            xdp_generic_attach: unavailable("XDP generic attach unavailable: operation not permitted"),
            netlink: NetlinkCapabilities { route_socket: ok.clone(), link_list: ok.clone(), route_list: ok, ..Default::default() },
            ..Default::default()
        };
        assert!(xdp_driver_dataplane(&caps).available, "want available without the generic attach probe");
        caps.bpf_map_dev_map_hash = unavailable("missing devmap hash");
        let got = xdp_driver_dataplane(&caps);
        assert!(!got.available && got.reason.contains("missing devmap hash"), "{got:?}");
    }

    /// Off Linux detection is a fixed report; on Linux it probes the kernel
    /// (`detect::tests::detection_reads_the_host`, run on the test box).
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn detection_reports_the_platform() {
        let caps = detect_kernel_capabilities();
        assert_eq!(caps.os, go_os());
        assert_eq!(caps.arch, go_arch());
        assert!(!caps.tc.available);
        assert_eq!(caps.warnings.0.as_deref(), Some(&["kernel dataplane requires Linux".to_string()][..]));
    }
}
