//! What this binary was built with (the cargo features of crates/veer, see
//! docs/EDITIONS.md): the full edition has everything, an embedded one
//! leaves parts out.
//!
//! A part is left out where it is entered (a route, a command, a loop), by
//! an `if` on one of these constants: the code behind it keeps compiling in
//! every edition, and link-time optimisation drops what nothing calls any
//! more.

/// The `webui` feature: the panel's files are embedded and served.
pub const WEB_UI: bool = cfg!(feature = "webui");

/// Plugin pages are registered. They are files of the plugins, shown by the
/// panel only. (The tests check the registration in every edition.)
pub const PLUGIN_PAGES: bool = cfg!(any(feature = "webui", test));

/// The `plugin-host` feature: plugins are installed, updated and loaded
/// from the plugins directory, in worker processes. Without it the only
/// plugins are the linked ones. (The tests keep the host in every edition.)
pub const PLUGIN_HOST: bool = cfg!(any(feature = "plugin-host", test));

/// Plugins are linked into this binary (the `plugin-<id>` features).
pub const LINKED_PLUGINS: bool = cfg!(feature = "linked-plugins");

/// The `plugins_enabled` and `plugins_dataplane_enabled` settings when the
/// configuration leaves them out. Loading code from a directory is
/// something to turn on; the plugins a binary was built with are not.
pub const PLUGINS_DEFAULT: bool = LINKED_PLUGINS && !PLUGIN_HOST;

/// The answer where a request needs the part `PLUGIN_HOST` names.
pub const NO_PLUGIN_HOST: &str = "this build of veer has no plugin host: its plugins are compiled in, and others cannot be installed";

/// How this build differs from the full edition; empty for that one
/// (`veer version`).
pub fn summary() -> String {
    let mut parts: Vec<String> = Vec::new();
    if !WEB_UI {
        parts.push("no webui".to_string());
    }
    if !cfg!(feature = "plugin-host") {
        parts.push("no plugin host".to_string());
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
