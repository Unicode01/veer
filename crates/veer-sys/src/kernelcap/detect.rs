//! Port of internal/kernelcap/detect_linux.go: probes for the BPF map and
//! program types, attach points, netlink and iproute2 the dataplanes need.
//! Linux only.

use std::os::fd::AsRawFd;

use veer_gocompat::json::GoSlice;

use super::bpf::{self, Insn};
use super::btf::{self, FuncLookup};
use super::{available, combine_capability, kernel_capability_warnings, unavailable, xdp_dataplane_checks, CapabilityCheck, IPRouteCapabilities, KernelCapabilities, NetlinkCapabilities};
use crate::ipcmd;
use crate::netlink::{self, link, nl, socket::NetlinkSocket, Handle, Route};

/// Why a probe failed: Go's error, as far as the reason text needs it.
struct ProbeError {
    /// `errors.Is(err, ebpf.ErrNotSupported)`.
    not_supported: bool,
    text: String,
}

impl ProbeError {
    #[cfg(test)]
    fn errno(err: &std::io::Error) -> ProbeError {
        ProbeError { not_supported: false, text: crate::cmdexec::io_text(err) }
    }

    fn not_supported(text: impl Into<String>) -> ProbeError {
        ProbeError { not_supported: true, text: text.into() }
    }

    fn text(text: impl Into<String>) -> ProbeError {
        ProbeError { not_supported: false, text: text.into() }
    }
}

/// Go `unavailableCapability(label, err)` with `normalizeCapabilityError`.
fn unavailable_capability(label: &str, err: &ProbeError) -> CapabilityCheck {
    let text = err.text.trim();
    let lower = text.to_lowercase();
    let reason = if err.not_supported {
        format!("{label} is not supported by this kernel")
    } else if lower.contains("operation not permitted") || lower.contains("permission denied") || lower.contains("prohibited for !root") {
        format!("{label} probe needs root/CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON privileges")
    } else if lower.contains("function not implemented") || lower.contains("not implemented") {
        format!("{label} syscall support is missing from this kernel")
    } else if lower.contains("invalid argument") {
        format!("{label} probe was rejected by the kernel")
    } else if text.is_empty() {
        format!("{label} probe failed")
    } else {
        format!("{label} probe failed: {text}")
    };
    unavailable(reason)
}

/// Go `normalizeNetlinkError`.
fn normalize_netlink_error(label: &str, err: &anyhow::Error) -> String {
    let text = format!("{err:#}");
    let text = text.trim();
    let lower = text.to_lowercase();
    if lower.contains("operation not permitted") || lower.contains("permission denied") {
        format!("{label} needs CAP_NET_ADMIN or sufficient netlink privileges")
    } else if lower.contains("protocol not supported") || lower.contains("address family not supported") {
        format!("{label} is not supported by this kernel")
    } else if text.is_empty() {
        format!("{label} probe failed")
    } else {
        format!("{label} probe failed: {text}")
    }
}

fn probe_netlink(label: &str, result: anyhow::Result<()>) -> CapabilityCheck {
    match result {
        Ok(()) => available(),
        Err(err) => unavailable(normalize_netlink_error(label, &err)),
    }
}

pub(super) fn detect_kernel_capabilities() -> KernelCapabilities {
    let mut caps = KernelCapabilities {
        os: super::go_os().to_string(),
        arch: super::go_arch().to_string(),
        kernel_release: detect_kernel_release(),
        ..Default::default()
    };
    caps.bpf_map_array = detect_map_type("BPF array map", "Array", bpf::BPF_MAP_TYPE_ARRAY, 4, 4, 1);
    caps.bpf_map_hash = detect_map_type("BPF hash map", "Hash", bpf::BPF_MAP_TYPE_HASH, 4, 4, 1);
    caps.bpf_map_lru_hash = detect_map_type("BPF LRU hash map", "LRUHash", bpf::BPF_MAP_TYPE_LRU_HASH, 4, 4, 1);
    caps.bpf_map_per_cpu_hash = detect_map_type("BPF per-CPU hash map", "PerCPUHash", bpf::BPF_MAP_TYPE_PERCPU_HASH, 4, 4, 1);
    caps.bpf_map_per_cpu_array = detect_map_type("BPF per-CPU array map", "PerCPUArray", bpf::BPF_MAP_TYPE_PERCPU_ARRAY, 4, 4, 1);
    caps.bpf_map_prog_array = detect_map_type("BPF program array map", "ProgramArray", bpf::BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1);
    caps.bpf_map_dev_map_hash = detect_map_type("BPF devmap hash map", "DevMapHash", bpf::BPF_MAP_TYPE_DEVMAP_HASH, 4, 4, 1);
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u32;
    caps.bpf_map_ring_buf = detect_map_type("BPF ring buffer map", "RingBuf", bpf::BPF_MAP_TYPE_RINGBUF, 0, 0, page);
    caps.bpf_sched_cls = detect_program_type("TC sched_cls eBPF program", "SchedCLS", bpf::BPF_PROG_TYPE_SCHED_CLS, 0);
    caps.bpfxdp = detect_program_type("XDP eBPF program", "XDP", bpf::BPF_PROG_TYPE_XDP, 0);
    caps.bpf_netfilter = detect_program_type("Netfilter eBPF program", "Netfilter", bpf::BPF_PROG_TYPE_NETFILTER, bpf::BPF_NETFILTER);
    caps.bpf_netfilter_dynptr = detect_kernel_btf_function("Netfilter skb dynptr kfunc", "bpf_dynptr_from_skb");
    caps.netlink = detect_netlink_capabilities();
    caps.ip_route = detect_ip_route_capabilities();
    caps.tc_attach = detect_tc_attach_capability(&caps.bpf_sched_cls, &caps.netlink.link_list);
    caps.tcx_attach = detect_tcx_attach_capability(&caps.bpf_sched_cls);
    caps.xdp_generic_attach = detect_xdp_generic_attach_capability(&caps.bpfxdp, &caps.netlink.link_list);
    caps.netfilter_attach = detect_netfilter_attach_capability(&caps.bpf_netfilter);
    caps.tc = combine_capability(
        "TC dataplane",
        &[
            &caps.bpf_map_array,
            &caps.bpf_map_hash,
            &caps.bpf_map_lru_hash,
            &caps.bpf_map_per_cpu_hash,
            &caps.bpf_map_per_cpu_array,
            &caps.bpf_map_prog_array,
            &caps.bpf_sched_cls,
            &caps.tc_attach,
            &caps.netlink.route_socket,
            &caps.netlink.link_list,
            &caps.netlink.route_list,
        ],
    );
    let mut xdp = xdp_dataplane_checks(&caps);
    xdp.push(&caps.xdp_generic_attach);
    caps.xdp_generic = combine_capability("XDP generic dataplane", &xdp);
    caps.netfilter = combine_capability("Netfilter plugin dataplane", &[&caps.bpf_netfilter, &caps.netfilter_attach]);
    let warnings = kernel_capability_warnings(&caps);
    caps.warnings = if warnings.is_empty() { GoSlice(None) } else { GoSlice(Some(warnings)) };
    caps
}

/// cilium `features.HaveMapType`: create a small map; EINVAL/E2BIG mean
/// the kernel lacks the type.
fn detect_map_type(label: &str, type_name: &str, map_type: u32, key: u32, value: u32, max_entries: u32) -> CapabilityCheck {
    match bpf::map_create(map_type, key, value, max_entries) {
        Ok(_) => available(),
        Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL) | Some(libc::E2BIG)) => {
            unavailable_capability(label, &ProbeError::not_supported(format!("{type_name} not supported")))
        }
        Err(err) => unavailable_capability(label, &ProbeError::text(format!("detect support for {type_name}: {}", crate::cmdexec::io_text(&err)))),
    }
}

/// cilium `features.HaveProgramType`: load `r0 = 0; exit`; EINVAL/E2BIG
/// mean the kernel lacks the type.
fn detect_program_type(label: &str, type_name: &str, prog_type: u32, expected_attach_type: u32) -> CapabilityCheck {
    let lddw = bpf::load_imm64_r0_zero();
    let insns = [lddw[0], lddw[1], bpf::exit()];
    match bpf::prog_load(prog_type, expected_attach_type, &insns, "", "") {
        Ok(_) => available(),
        Err(err) if matches!(err.raw_os_error(), Some(libc::EINVAL) | Some(libc::E2BIG)) => {
            unavailable_capability(label, &ProbeError::not_supported(format!("{type_name} not supported")))
        }
        Err(err) => unavailable_capability(label, &ProbeError::text(format!("detect support for {type_name}: load program: {}", crate::cmdexec::io_text(&err)))),
    }
}

fn load_probe(prog_type: u32, expected_attach_type: u32, insns: &[Insn], license: &str, name: &str) -> Result<std::os::fd::OwnedFd, ProbeError> {
    bpf::prog_load(prog_type, expected_attach_type, insns, license, name).map_err(|err| ProbeError::text(format!("load program: {}", crate::cmdexec::io_text(&err))))
}

/// Go `detectKernelBTFFunction`: the kfunc in the kernel's BTF.
fn detect_kernel_btf_function(label: &str, name: &str) -> CapabilityCheck {
    let raw = match std::fs::read("/sys/kernel/btf/vmlinux") {
        Ok(raw) => raw,
        Err(_) => {
            // Go also searches vmlinux images under /boot and
            // /usr/lib/debug; kernels without /sys/kernel/btf/vmlinux have
            // no usable kfunc BTF for Veer either.
            return unavailable_capability(&format!("{label} BTF"), &ProbeError::not_supported("no BTF found"));
        }
    };
    match btf::find_func(&raw, name) {
        Ok(FuncLookup::Found) => available(),
        Ok(FuncLookup::NoSuchName) => unavailable_capability(label, &ProbeError::text("not found")),
        Ok(FuncLookup::NotAFunc) => unavailable_capability(label, &ProbeError::text(format!("*btf.Func {name}: not found"))),
        Ok(FuncLookup::Multiple) => unavailable_capability(label, &ProbeError::text(format!("type {name}(*btf.Func): multiple matching types"))),
        Err(err) => unavailable_capability(&format!("{label} BTF"), &ProbeError::text(format!("{err:#}"))),
    }
}

/// Go `detectNetfilterAttachCapability`: a netfilter link on IPv4
/// LOCAL_OUT; EBUSY (taken) counts as available.
fn detect_netfilter_attach_capability(program_check: &CapabilityCheck) -> CapabilityCheck {
    if !program_check.available {
        return combine_capability("Netfilter attach probe", &[program_check]);
    }
    let prog = match load_probe(bpf::BPF_PROG_TYPE_NETFILTER, bpf::BPF_NETFILTER, &[bpf::mov_r0(1), bpf::exit()], "GPL", "veer_nf_probe") {
        Ok(prog) => prog,
        Err(err) => return unavailable_capability("Netfilter attach program", &err),
    };
    const NFPROTO_IPV4: u32 = 2;
    const NF_INET_LOCAL_OUT: u32 = 3;
    match bpf::link_create_netfilter(prog.as_raw_fd(), NFPROTO_IPV4, NF_INET_LOCAL_OUT, -12345) {
        Ok(_link) => available(),
        Err(err) if err.raw_os_error() == Some(libc::EBUSY) => available(),
        Err(err) => unavailable_capability("Netfilter link attach", &ProbeError::text(format!("attach netfilter link: {}", crate::cmdexec::io_text(&err)))),
    }
}

/// Go `detectXDPGenericAttachCapability`: attach `XDP_PASS` to lo in
/// generic mode and detach it again.
fn detect_xdp_generic_attach_capability(program_check: &CapabilityCheck, link_list_check: &CapabilityCheck) -> CapabilityCheck {
    if !program_check.available || !link_list_check.available {
        return combine_capability("XDP generic attach probe", &[program_check, link_list_check]);
    }
    let lo = match netlink::link_by_name("lo") {
        Ok(lo) => lo,
        Err(err) => return unavailable_capability("XDP generic attach", &ProbeError::text(format!("{err:#}"))),
    };
    if lo.attrs.index <= 0 {
        return unavailable("XDP generic attach probe failed: loopback interface is invalid");
    }
    let prog = match load_probe(bpf::BPF_PROG_TYPE_XDP, 0, &[bpf::mov_r0(2), bpf::exit()], "MIT", "forward_xdp_probe") {
        Ok(prog) => prog,
        Err(err) => return unavailable_capability("XDP generic attach program", &err),
    };
    let flags = link::XDP_FLAGS_UPDATE_IF_NOEXIST | link::XDP_FLAGS_SKB_MODE;
    if let Err(err) = netlink::link_set_xdp_fd_with_flags(&lo, prog.as_raw_fd(), flags) {
        if netlink::errno_is(&err, libc::EBUSY) {
            return available();
        }
        return unavailable_capability("XDP generic attach", &ProbeError::text(format!("{err:#}")));
    }
    if let Err(err) = netlink::link_set_xdp_fd_with_flags(&lo, -1, link::XDP_FLAGS_SKB_MODE) {
        return unavailable_capability("XDP generic detach", &ProbeError::text(format!("{err:#}")));
    }
    available()
}

/// Go `detectTCXAttachCapability`: whether TC programs can attach through
/// tcx (Linux 6.6+) instead of cls_bpf. It attaches to a device index
/// nothing has: a kernel with tcx accepts the attach type and then fails to
/// find the device.
fn detect_tcx_attach_capability(program_check: &CapabilityCheck) -> CapabilityCheck {
    if !program_check.available {
        return combine_capability("TCX attach probe", &[program_check]);
    }
    let prog = match load_probe(bpf::BPF_PROG_TYPE_SCHED_CLS, 0, &[bpf::mov_r0(-1), bpf::exit()], "GPL", "forward_tcx_probe") {
        Ok(prog) => prog,
        Err(err) => return unavailable_capability("TCX attach program", &err),
    };
    match bpf::link_create_tcx(prog.as_raw_fd(), i32::MAX as u32, bpf::BPF_TCX_INGRESS) {
        Ok(_link) => unavailable("TCX attach probe attached to a device that does not exist"),
        Err(err) if err.raw_os_error() == Some(libc::ENODEV) => available(),
        Err(err) => {
            // cilium's haveTCX: an attach to ifindex 0xffffffff that fails
            // with ENODEV proves tcx; anything else means no tcx.
            match bpf::link_create_tcx(prog.as_raw_fd(), u32::MAX, bpf::BPF_TCX_INGRESS) {
                Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {
                    unavailable_capability("TCX attach", &ProbeError::text(format!("attach tcx link: {}", crate::cmdexec::io_text(&err))))
                }
                _ => unavailable_capability("TCX attach", &ProbeError::not_supported("tcx not supported (requires >= 6.6)")),
            }
        }
    }
}

// ---- the TC (cls_bpf) attach probe: qdisc and filter messages ----

const RTM_NEWQDISC: u16 = 36;
const RTM_DELQDISC: u16 = 37;
const RTM_GETQDISC: u16 = 38;
const RTM_NEWTFILTER: u16 = 44;
const RTM_DELTFILTER: u16 = 45;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_BPF_FD: u16 = 6;
const TCA_BPF_NAME: u16 = 7;
const TCA_BPF_FLAGS: u16 = 8;
const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1;
const HANDLE_CLSACT: u32 = 0xffff_fff1;
const HANDLE_MIN_INGRESS: u32 = 0xffff_fff2;
const ETH_P_ALL: u16 = 0x0003;
const PROBE_PRIO: u16 = 0x7ffe;

fn tcmsg(ifindex: i32, handle: u32, parent: u32, info: u32) -> nl::RequestData {
    let mut b = vec![0u8; 20];
    b[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    b[8..12].copy_from_slice(&handle.to_ne_bytes());
    b[12..16].copy_from_slice(&parent.to_ne_bytes());
    b[16..20].copy_from_slice(&info.to_ne_bytes());
    nl::RequestData::Raw(b)
}

fn tc_execute(mut req: nl::NetlinkRequest, res_type: u16) -> anyhow::Result<Vec<Vec<u8>>> {
    Handle::pkg().execute(&mut req, nl::NETLINK_ROUTE, res_type)
}

/// Go `linkHasClsactQdisc` (`netlink.QdiscList(link)`).
fn link_has_clsact_qdisc(ifindex: i32) -> anyhow::Result<bool> {
    let mut req = nl::NetlinkRequest::new(RTM_GETQDISC, nl::NLM_F_DUMP);
    req.add_data(tcmsg(ifindex, 0, 0, 0));
    for m in tc_execute(req, RTM_NEWQDISC)? {
        if m.len() < 20 || nl::native_u32(&m[4..8]) as i32 != ifindex {
            continue;
        }
        let attrs = nl::parse_route_attr(&m[20..]).map_err(|_| anyhow::Error::new(netlink::Errno(libc::EINVAL)))?;
        if attrs.iter().any(|a| a.ty == TCA_KIND && nl::bytes_to_string(&a.value).trim().eq_ignore_ascii_case("clsact")) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn clsact_request(ty: u16, flags: u16, ifindex: i32) -> nl::NetlinkRequest {
    let mut req = nl::NetlinkRequest::new(ty, flags | nl::NLM_F_ACK);
    req.add_data(tcmsg(ifindex, 0xffff_0000, HANDLE_CLSACT, 0));
    req.add_attr(nl::RtAttr::new(TCA_KIND, nl::zero_terminated("clsact")));
    req
}

fn probe_filter_request(ty: u16, flags: u16, ifindex: i32, prog_fd: Option<i32>) -> nl::NetlinkRequest {
    let mut req = nl::NetlinkRequest::new(ty, flags | nl::NLM_F_ACK);
    let info = (PROBE_PRIO as u32) << 16 | ETH_P_ALL.to_be() as u32;
    req.add_data(tcmsg(ifindex, PROBE_PRIO as u32, HANDLE_MIN_INGRESS, info));
    req.add_attr(nl::RtAttr::new(TCA_KIND, nl::zero_terminated("bpf")));
    if let Some(fd) = prog_fd {
        let mut options = nl::RtAttr::new(TCA_OPTIONS, Vec::new());
        options.add_rt_attr(TCA_BPF_FD, nl::put_u32(fd as u32));
        options.add_rt_attr(TCA_BPF_NAME, nl::zero_terminated("forward_tc_probe"));
        options.add_rt_attr(TCA_BPF_FLAGS, nl::put_u32(TCA_BPF_FLAG_ACT_DIRECT));
        req.add_attr(options);
    }
    req
}

/// Go `detectTCAttachCapability`: a direct-action cls_bpf filter on lo's
/// clsact ingress, removed again (with the clsact qdisc when the probe
/// added it).
fn detect_tc_attach_capability(program_check: &CapabilityCheck, link_list_check: &CapabilityCheck) -> CapabilityCheck {
    if !program_check.available || !link_list_check.available {
        return combine_capability("TC clsact attach probe", &[program_check, link_list_check]);
    }
    let lo = match netlink::link_by_name("lo") {
        Ok(lo) => lo,
        Err(err) => return unavailable_capability("TC clsact attach", &ProbeError::text(format!("{err:#}"))),
    };
    let index = lo.attrs.index;
    if index <= 0 {
        return unavailable("TC clsact attach probe failed: loopback interface is invalid");
    }
    let had_clsact = match link_has_clsact_qdisc(index) {
        Ok(had) => had,
        Err(err) => return unavailable_capability("TC clsact qdisc inventory", &ProbeError::text(format!("{err:#}"))),
    };
    let prog = match load_probe(bpf::BPF_PROG_TYPE_SCHED_CLS, 0, &[bpf::mov_r0(0), bpf::exit()], "MIT", "forward_tc_probe") {
        Ok(prog) => prog,
        Err(err) => return unavailable_capability("TC clsact attach program", &err),
    };
    if let Err(err) = tc_execute(clsact_request(RTM_NEWQDISC, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, index), 0) {
        return unavailable_capability("TC clsact qdisc attach", &ProbeError::text(format!("{err:#}")));
    }
    let result = (|| {
        if let Err(err) = tc_execute(probe_filter_request(RTM_NEWTFILTER, nl::NLM_F_CREATE, index, Some(prog.as_raw_fd())), 0) {
            return unavailable_capability("TC BPF filter attach", &ProbeError::text(format!("{err:#}")));
        }
        if let Err(err) = tc_execute(probe_filter_request(RTM_DELTFILTER, 0, index, None), 0) {
            return unavailable_capability("TC BPF filter cleanup", &ProbeError::text(format!("{err:#}")));
        }
        available()
    })();
    if !had_clsact {
        let _ = tc_execute(clsact_request(RTM_DELQDISC, 0, index), 0);
    }
    result
}

/// Go `detectNetlinkCapabilities`: a route socket, the link and route
/// dumps, and the four subscriptions (opened and closed again).
fn detect_netlink_capabilities() -> NetlinkCapabilities {
    let subscribe = |groups: &[u32]| NetlinkSocket::subscribe(nl::NETLINK_ROUTE, groups).map(|_| ());
    NetlinkCapabilities {
        route_socket: probe_netlink("NETLINK_ROUTE socket", NetlinkSocket::new(nl::NETLINK_ROUTE).map(|_| ())),
        link_list: probe_netlink("netlink link list", netlink::link_list().map(|_| ())),
        route_list: probe_netlink("netlink route list", netlink::route_list_filtered(netlink::AF_UNSPEC, Some(&Route::default()), 0).map(|_| ())),
        link_subscribe: probe_netlink("netlink link subscription", subscribe(&[nl::RTNLGRP_LINK])),
        address_subscribe: probe_netlink("netlink address subscription", subscribe(&[nl::RTNLGRP_IPV4_IFADDR, nl::RTNLGRP_IPV6_IFADDR])),
        neighbor_subscribe: probe_netlink("netlink neighbor subscription", subscribe(&[nl::RTNLGRP_NEIGH])),
        route_subscribe: probe_netlink("netlink route subscription", subscribe(&[nl::RTNLGRP_IPV4_ROUTE, nl::RTNLGRP_IPV6_ROUTE])),
    }
}

/// Go `detectIPRouteCapabilities`.
fn detect_ip_route_capabilities() -> IPRouteCapabilities {
    let probe = ipcmd::probe();
    let check = |c: &ipcmd::Check| CapabilityCheck { available: c.available, reason: c.reason.clone() };
    IPRouteCapabilities { command: check(&probe.command), rule_show: check(&probe.rule_show), route_show: check(&probe.route_show), path: probe.path }
}

/// Go `detectKernelRelease`: uname's release.
fn detect_kernel_release() -> String {
    // SAFETY: an all-zero utsname is valid output storage.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: uname fills the struct.
    if unsafe { libc::uname(&mut uts) } < 0 {
        return String::new();
    }
    let bytes: Vec<u8> = uts.release.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_errors_normalize_like_go() {
        let reason = |e: ProbeError| unavailable_capability("BPF array map", &e).reason;
        assert_eq!(reason(ProbeError::not_supported("x")), "BPF array map is not supported by this kernel");
        assert_eq!(reason(ProbeError::text("detect support for Array: operation not permitted")), "BPF array map probe needs root/CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON privileges");
        assert_eq!(reason(ProbeError::text("function not implemented")), "BPF array map syscall support is missing from this kernel");
        assert_eq!(reason(ProbeError::text("invalid argument")), "BPF array map probe was rejected by the kernel");
        assert_eq!(reason(ProbeError::text("")), "BPF array map probe failed");
        assert_eq!(reason(ProbeError::text("not found")), "BPF array map probe failed: not found");
        assert_eq!(reason(ProbeError::errno(&std::io::Error::from_raw_os_error(libc::ENOMEM))), "BPF array map probe failed: cannot allocate memory");
        let err = anyhow::Error::new(netlink::Errno(libc::EPERM));
        assert_eq!(normalize_netlink_error("netlink link list", &err), "netlink link list needs CAP_NET_ADMIN or sufficient netlink privileges");
        let err = anyhow::Error::new(netlink::Errno(libc::EPROTONOSUPPORT));
        assert_eq!(normalize_netlink_error("x", &err), "x is not supported by this kernel");
    }

    #[test]
    fn tc_probe_messages_are_well_formed() {
        let mut req = probe_filter_request(RTM_NEWTFILTER, nl::NLM_F_CREATE, 1, Some(7));
        req.seq = 0;
        let b = req.serialize();
        assert_eq!(nl::native_u16(&b[6..]), nl::NLM_F_REQUEST | nl::NLM_F_CREATE | nl::NLM_F_ACK);
        let info = nl::native_u32(&b[32..36]);
        assert_eq!(info >> 16, PROBE_PRIO as u32);
        assert_eq!((info & 0xffff) as u16, ETH_P_ALL.to_be());
        let attrs = nl::parse_route_attr(&b[36..]).unwrap();
        assert_eq!(attrs[0].value, b"bpf\0");
        let options = nl::parse_route_attr(&attrs[1].value).unwrap();
        assert_eq!(options.iter().map(|a| a.ty).collect::<Vec<_>>(), vec![TCA_BPF_FD, TCA_BPF_NAME, TCA_BPF_FLAGS]);
    }

    #[test]
    #[ignore = "probes the kernel; as root it briefly attaches to lo (run on the test box under the flock)"]
    fn detection_reads_the_host() {
        let caps = detect_kernel_capabilities();
        println!("{caps:#?}");
        assert!(!caps.kernel_release.is_empty());
        assert!(caps.netlink.link_list.available, "{:?}", caps.netlink.link_list);
        if crate::netlink::netns::get().is_ok() && unsafe { libc::geteuid() } == 0 {
            assert!(caps.tc.available, "{:?}", caps.tc);
            assert!(caps.xdp_generic.available, "{:?}", caps.xdp_generic);
        }
    }
}
