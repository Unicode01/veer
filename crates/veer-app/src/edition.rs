//! What this binary was built with (the cargo features of crates/veer, see
//! docs/EDITIONS.md): the full edition has everything, an embedded one
//! leaves parts out.
//!
//! A part is left out where it is entered (a route, a command, a loop), by
//! an `if` on one of these constants: the code behind it keeps compiling in
//! every edition, and link-time optimisation drops what nothing calls any
//! more. Only the programs of the user-space processes (worker.rs and the
//! shared_proxy files) are modules of their own feature, which an edition
//! without them does not compile.

/// The `webui` feature: the panel's files are embedded and served.
pub const WEB_UI: bool = cfg!(feature = "webui");

/// The `net-api` feature: the management API over TCP, with HTTPS, sign-in
/// and sessions. Without it the routes are served on the local socket
/// only, where the peer is root on the host.
pub const NET_API: bool = cfg!(feature = "net-api");

/// Plugin pages are registered. They are files of the plugins, shown by the
/// panel only. (The tests check the registration in every edition.)
pub const PLUGIN_PAGES: bool = cfg!(any(feature = "webui", test));

/// The `plugin-host` feature: plugins are installed, updated and loaded
/// from the plugins directory, in worker processes. Without it the only
/// plugins are the linked ones. (The tests keep the host in every edition.)
pub const PLUGIN_HOST: bool = cfg!(any(feature = "plugin-host", test));

/// The `userspace-forward` feature: rules and ranges the kernel dataplane
/// does not carry are forwarded by worker processes. Without it the kernel
/// carries them or nothing does: what it can never carry is refused, the
/// rest is an error in the rule's status.
pub const USERSPACE_FORWARD: bool = cfg!(feature = "userspace-forward");

/// The `sites` feature: the shared HTTP, TLS and QUIC entry of the sites.
/// Without it the sites of the database stay there and are not looked at.
pub const SITES: bool = cfg!(feature = "sites");

/// The `xdp` feature: the XDP engine of the kernel dataplane and the plugin
/// hooks at XDP, with their eBPF objects. Without it `kernel_engine_order`
/// is TC alone, and a plugin with XDP hooks is refused.
pub const XDP: bool = cfg!(feature = "xdp");

/// The `managed-net` feature: managed networks, their reservations and the
/// IPv6 assignments, with the DHCPv4, DHCPv6 and router advertisement
/// servers behind them. Without it what the database holds of them stays
/// there and is not looked at, and a plugin with DHCPv4 or IPv6 assignment
/// plans is refused.
pub const MANAGED_NET: bool = cfg!(feature = "managed-net");

/// Plugins are linked into this binary (the `plugin-<id>` features).
pub const LINKED_PLUGINS: bool = cfg!(feature = "linked-plugins");

/// The `plugins_enabled` and `plugins_dataplane_enabled` settings when the
/// configuration leaves them out. Loading code from a directory is
/// something to turn on; the plugins a binary was built with are not.
pub const PLUGINS_DEFAULT: bool = LINKED_PLUGINS && !PLUGIN_HOST;

/// The answer where a request needs the part `PLUGIN_HOST` names.
pub const NO_PLUGIN_HOST: &str = "this build of veer has no plugin host: its plugins are compiled in, and others cannot be installed";

/// Why a rule or a range cannot be forwarded in user space, and what
/// `--worker` and `--range-worker` answer, without `USERSPACE_FORWARD`.
pub const NO_USERSPACE_FORWARD: &str = "this build of veer has no userspace forwarding: rules and ranges are forwarded by the kernel dataplane or not at all";

/// The answer where a request or a command needs `NET_API`.
pub const NO_NET_API: &str = "this build of veer has no network API: it is managed through the local socket api.sock, with the veer commands";

/// The answer where a request or a process needs `SITES`.
pub const NO_SITES: &str = "this build of veer has no sites: the HTTP and TLS proxy behind them was left out";

/// Why the XDP engine or an XDP hook is not used without `XDP`.
pub const NO_XDP: &str = "this build of veer has no XDP dataplane: the kernel dataplane runs at TC";

/// The answer where a request or a plugin needs `MANAGED_NET`.
pub const NO_MANAGED_NET: &str = "this build of veer has no managed networks: the DHCP and router advertisement servers of the LANs were left out";

/// The parts the panel has pages or choices for and this build lacks; its
/// session view names them, and the panel does not offer them.
pub fn missing_panel_parts() -> Vec<String> {
    [(USERSPACE_FORWARD, "userspace-forward"), (SITES, "sites"), (MANAGED_NET, "managed-networks"), (MANAGED_NET, "ipv6-assignments")]
        .iter()
        .filter(|(built, _)| !built)
        .map(|(_, part)| part.to_string())
        .collect()
}

/// How this build differs from the full edition; empty for that one
/// (`veer version`).
pub fn summary() -> String {
    let mut parts: Vec<String> = Vec::new();
    if !WEB_UI {
        parts.push("no webui".to_string());
    }
    if !NET_API {
        parts.push("no network API".to_string());
    }
    if !cfg!(feature = "plugin-host") {
        parts.push("no plugin host".to_string());
    }
    if !USERSPACE_FORWARD {
        parts.push("no userspace forwarding".to_string());
    }
    if !SITES {
        parts.push("no sites".to_string());
    }
    if !XDP {
        parts.push("no XDP".to_string());
    }
    if !MANAGED_NET {
        parts.push("no managed networks".to_string());
    }
    if !cfg!(feature = "store-sqlite") {
        parts.push("file store".to_string());
    }
    let linked: Vec<&str> = veer_builtin_plugins::PLUGINS.iter().map(|plugin| plugin.id).collect();
    if !linked.is_empty() {
        parts.push(format!("plugins {}", linked.join(" ")));
    }
    parts.join(", ")
}

#[cfg(test)]
mod tests;
