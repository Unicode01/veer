//! The addresses that belong behind the exit although a direct rule set
//! holds them (DESIGN-V2.md §4.12): a domain outside the country served
//! from an address inside it. dns_core knows them, as it resolves the
//! clients' names, and writes them into two maps of vpn_steer itself,
//! before it answers. vpn_core only lets it: it shares the maps while the
//! plan has direct rule sets, and tells it which maps they are.
//!
//! The event is what makes dns_core open them again after the object was
//! loaded anew with empty maps; one that starts later finds them by itself.

use veer_plugin::js::get as g;
use veer_plugin::{json, Result};

use crate::direct::Direct;
use crate::steer::OBJECT;
use crate::Ctx;

pub(crate) const FEATURE: &str = "ebpf.map_share.v1";
const MAPS: [&str; 2] = ["steer_proxy_v4", "steer_proxy_v6"];
/// The plugin that fills the tables.
const WRITER: &str = "dns_core";
/// `{shared, v4, v6}`: whether they are there, and the maps' kernel IDs.
const TOPIC: &str = "plugin.vpn_core.proxy_addresses";

impl Ctx<'_> {
    /// Shares the tables while the plan has direct rule sets and a steered
    /// client, and tells dns_core when that or the maps changed.
    pub(crate) fn proxy_share(&mut self, active: bool, want: &Direct) {
        let wanted = self.map_share && active && !want.sets.is_empty();
        // Nothing was shared, and nothing is to be.
        if !wanted && self.st.proxy_shared.is_none() {
            return;
        }
        let outcome = (|| -> Result<Option<(u64, u64)>> {
            let writers: &[&str] = if wanted { &[WRITER] } else { &[] };
            let mut ids = [0; 2];
            for (map, id) in MAPS.iter().zip(&mut ids) {
                *id = g(&self.host.ebpf_map_share(OBJECT, map, writers)?, "id").as_u64().unwrap_or(0);
            }
            Ok(wanted.then_some((ids[0], ids[1])))
        })();
        let shared = match outcome {
            Ok(shared) => shared,
            // The object is gone, and the maps with it.
            Err(err) if !wanted && crate::steer::not_loaded(&err) => None,
            Err(err) => {
                self.host.warn(&format!("The proxied addresses cannot be shared with {WRITER}: {err}"));
                return;
            }
        };
        if shared == self.st.proxy_shared {
            return;
        }
        let (v4, v6) = shared.unwrap_or_default();
        match self.host.call("events.publish", json!([TOPIC, {"shared": shared.is_some(), "v4": v4, "v6": v6}])) {
            Ok(_) => self.st.proxy_shared = shared,
            // Tried again at the next sync.
            Err(err) => self.host.warn(&format!("{WRITER} was not told of the proxied addresses: {err}")),
        }
    }
}
