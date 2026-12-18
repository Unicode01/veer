//! The bundled plugins compiled into the veer binary, chosen by its
//! `plugin-<id>` features: their code (linked, not loaded from a `.so`) and
//! the files they ship (manifest, eBPF objects, page), which the daemon
//! writes into its private copy of the plugins directory at start
//! (crates/veer-app/src/plugin_builtin.rs).
//!
//! Without such a feature both lists are empty and nothing is linked.

/// What a plugin of this binary ships besides its code.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinPlugin {
    pub id: &'static str,
    pub version: &'static str,
    /// Paths relative to the plugin's directory, the manifest first.
    pub files: &'static [(&'static str, &'static [u8])],
}

impl BuiltinPlugin {
    /// The manifest (plugin.json) as it is embedded.
    pub fn manifest(&self) -> &'static [u8] {
        self.files.first().map(|(_, data)| *data).unwrap_or_default()
    }
}

include!(concat!(env!("OUT_DIR"), "/builtin_files.rs"));

#[cfg(feature = "linked")]
static LINKED: &[veer_plugin_worker::LinkedPlugin] = &[
    #[cfg(feature = "plugin-ddns")]
    veer_plugin_worker::LinkedPlugin { name: "ddns", entry: ddns::veer_plugin_entry },
    #[cfg(feature = "plugin-dns-core")]
    veer_plugin_worker::LinkedPlugin { name: "dns_core", entry: dns_core::veer_plugin_entry },
    #[cfg(feature = "plugin-firewall")]
    veer_plugin_worker::LinkedPlugin { name: "firewall", entry: firewall::veer_plugin_entry },
    #[cfg(feature = "plugin-lan-core")]
    veer_plugin_worker::LinkedPlugin { name: "lan_core", entry: lan_core::veer_plugin_entry },
    #[cfg(feature = "plugin-multiwan")]
    veer_plugin_worker::LinkedPlugin { name: "multiwan", entry: multiwan::veer_plugin_entry },
    #[cfg(feature = "plugin-packet-observer")]
    veer_plugin_worker::LinkedPlugin { name: "packet_observer", entry: packet_observer::veer_plugin_entry },
    #[cfg(feature = "plugin-pppoe-client")]
    veer_plugin_worker::LinkedPlugin { name: "pppoe_client", entry: pppoe_client::veer_plugin_entry },
    #[cfg(feature = "plugin-qos")]
    veer_plugin_worker::LinkedPlugin { name: "qos", entry: qos::veer_plugin_entry },
    #[cfg(feature = "plugin-router-wizard")]
    veer_plugin_worker::LinkedPlugin { name: "router_wizard", entry: router_wizard::veer_plugin_entry },
    #[cfg(feature = "plugin-upnp")]
    veer_plugin_worker::LinkedPlugin { name: "upnp", entry: upnp::veer_plugin_entry },
    #[cfg(feature = "plugin-vpn-core")]
    veer_plugin_worker::LinkedPlugin { name: "vpn_core", entry: vpn_core::veer_plugin_entry },
    #[cfg(feature = "plugin-vtolocal")]
    veer_plugin_worker::LinkedPlugin { name: "vtolocal", entry: vtolocal::veer_plugin_entry },
    #[cfg(feature = "plugin-wan-core")]
    veer_plugin_worker::LinkedPlugin { name: "wan_core", entry: wan_core::veer_plugin_entry },
];

/// Serves the plugins of this binary on `stream` until the host closes it
/// (see `veer_plugin_worker::serve_linked`); the status of the worker.
#[cfg(target_os = "linux")]
pub fn serve(stream: std::os::unix::net::UnixStream) -> i32 {
    #[cfg(feature = "linked")]
    {
        veer_plugin_worker::serve_linked(stream, LINKED)
    }
    #[cfg(not(feature = "linked"))]
    {
        drop(stream);
        1
    }
}

/// Becomes the process keeper, and does not return, when this process was
/// started as one (a program that a plugin of this binary runs).
pub fn run_keeper_if_invoked() {
    #[cfg(feature = "linked")]
    veer_plugin_worker::run_keeper_if_invoked();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_plugin_has_its_code_and_files() {
        #[cfg(feature = "linked")]
        {
            let linked: Vec<&str> = LINKED.iter().map(|plugin| plugin.name).collect();
            let shipped: Vec<&str> = PLUGINS.iter().map(|plugin| plugin.id).collect();
            assert_eq!(linked, shipped);
        }
        for plugin in PLUGINS {
            assert_eq!(plugin.files[0].0, "plugin.json", "{}", plugin.id);
            assert!(!plugin.manifest().is_empty() && !plugin.version.is_empty(), "{}", plugin.id);
            let page = plugin.files.iter().any(|(path, _)| path.ends_with(".html"));
            assert!(cfg!(feature = "webui") || !page, "{} ships a page", plugin.id);
        }
    }
}
