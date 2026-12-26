//! WireGuard server profiles (DESIGN-V2.md §2.3.5): `driver: "wireguard",
//! role: "server"`. The interface vwg<key> is a plain routed interface
//! with the server's subnets; it is no WAN, has no slot and no tunnel
//! adapter. Clients reach the router and, through the kernel's forwarding,
//! whatever the host routes them to; `masquerade` adds the plugin's own nft
//! table `inet veer_vpn_<key>` (owned by its table comment) that rewrites
//! their source on the way out.
//!
//! Peers are kept in the profile. wg_peer_add can generate a client key
//! pair: the private key goes to Secret `wgc_<key>_<n>` so the page can show
//! the client configuration (and its QR code) through wg_peer_config, an
//! explicit credential read like core_logs. wg_peer_forget_key deletes it.

use std::collections::BTreeSet;

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{json, Result, Value};

use crate::{address, address_text, covers, eq, fail, flag, integer, is_up, kind, list, prefix, share, text, token, wg_key, Ctx, NFT, WG};

pub const MAX_PEERS: usize = 64;

pub fn is_server(p: &Value) -> bool {
    text(p, "role") == "server"
}

fn peer_secret(key: &str, n: usize) -> String {
    format!("wgc_{key}_{n}")
}

/// Every Secret name a server's generated client keys may use.
pub fn peer_secrets(key: &str) -> Vec<String> {
    (0..MAX_PEERS).map(|n| peer_secret(key, n)).collect()
}

fn name(value: &Value, fallback: String) -> Result<String> {
    let text = js::string(js::or(value, &json!(""))).trim().to_string();
    if text.chars().count() > 32 || text.chars().any(|c| c.is_control()) {
        return Err(fail("peer_invalid", "Peer names are at most 32 characters"));
    }
    Ok(if text.is_empty() { fallback } else { text })
}

fn as_u128(bytes: &[u8]) -> u128 {
    bytes.iter().fold(0u128, |n, b| (n << 8) | *b as u128)
}

fn from_u128(n: u128, len: usize) -> Vec<u8> {
    (0..len).rev().map(|i| (n >> (i * 8)) as u8).collect()
}

fn endpoint_text(host: &str, port: &Value) -> String {
    if host.contains(':') {
        format!("[{host}]:{}", js::string(port))
    } else {
        format!("{host}:{}", js::string(port))
    }
}

impl Ctx<'_> {
    pub(crate) fn normalize_server(&self, key: &str, raw: &Value) -> Result<Value> {
        let listen_port = integer(g(raw, "listen_port"), 1.0, 65535.0, None).map_err(|_| fail("listen_port_required", "A WireGuard server needs a UDP listen port"))? as i64;
        let mtu = integer(g(raw, "mtu"), 1280.0, 9000.0, Some(1420.0))? as i64;
        let mut subnets = Vec::new();
        let mut addresses = Vec::new();
        for v in list(g(raw, "addresses"), 1, 4)? {
            let host = prefix(&v, true)?;
            let max = if host.family == '4' { 30 } else { 126 };
            if host.bits > max {
                return Err(fail("wg_address_invalid", "Server addresses need a subnet for the clients, such as 10.66.0.1/24"));
            }
            addresses.push(host.text.clone());
            subnets.push((prefix(&v, false)?, host.text.split('/').next().unwrap_or("").to_string()));
        }
        let mut peers = Vec::new();
        let mut keys = BTreeSet::new();
        let mut taken: Vec<crate::Prefix> = Vec::new();
        for (i, peer) in list(js::or(g(raw, "peers"), &json!([])), 0, MAX_PEERS)?.iter().enumerate() {
            let public_key = wg_key(g(peer, "public_key"))?;
            if !keys.insert(public_key.clone()) {
                return Err(fail("peer_invalid", "Duplicate peer public key"));
            }
            let mut allowed = Vec::new();
            for v in list(g(peer, "allowed_ips"), 1, 8)? {
                let c = prefix(&v, false)?;
                let inside = subnets.iter().any(|(s, server)| covers(s, &c) && !(c.bits == s.bytes.len() as u32 * 8 && address_text(&c.bytes) == *server));
                if !inside {
                    return Err(fail("peer_invalid", "Client addresses must lie in the server's subnets and differ from its own address"));
                }
                if taken.iter().any(|t| covers(t, &c) || covers(&c, t)) {
                    return Err(fail("peer_invalid", "Client addresses must not overlap"));
                }
                taken.push(prefix(&v, false)?);
                allowed.push(c.text);
            }
            let keepalive = integer(g(peer, "keepalive"), 0.0, 65535.0, Some(0.0))? as i64;
            let preshared = if truthy(g(peer, "preshared_key_secret")) { token(g(peer, "preshared_key_secret"))? } else { String::new() };
            let key_secret = if truthy(g(peer, "key_secret")) { token(g(peer, "key_secret"))? } else { String::new() };
            if !key_secret.is_empty() && !peer_secrets(key).contains(&key_secret) {
                return Err(fail("peer_invalid", "Unknown client key Secret"));
            }
            peers.push(json!({"name": name(g(peer, "name"), format!("peer{}", i + 1))?, "public_key": public_key, "allowed_ips": allowed,
                "keepalive": keepalive, "preshared_key_secret": preshared, "key_secret": key_secret}));
        }
        let endpoint_host = js::string(js::or(g(raw, "endpoint_host"), &json!(""))).trim().to_string();
        if !endpoint_host.is_empty() && !share::ip(&endpoint_host) && share::hostname(&endpoint_host).is_err() {
            return Err(fail("endpoint_invalid", "The address clients connect to must be a host name or IP address"));
        }
        let mut client_dns = Vec::new();
        for v in list(js::or(g(raw, "client_dns"), &json!([])), 0, 4)? {
            client_dns.push(address_text(&address(&v)?));
        }
        let mut client_allowed = Vec::new();
        for v in list(js::or(g(raw, "client_allowed_ips"), &json!(["0.0.0.0/0", "::/0"])), 1, 16)? {
            client_allowed.push(prefix(&v, false)?.text);
        }
        let masquerade = js::is_true(g(raw, "masquerade"));
        let settings = json!({"driver": "wireguard", "role": "server", "listen_port": listen_port, "mtu": mtu, "addresses": addresses, "peers": peers,
            "endpoint_host": endpoint_host, "client_dns": client_dns, "client_allowed_ips": client_allowed, "masquerade": masquerade});
        let mut p = settings.clone();
        p["key"] = json!(key);
        p["interface"] = json!(format!("vwg{key}"));
        p["owner"] = json!(format!("veer:vpn_core:{key}"));
        p["nft"] = json!(format!("veer_vpn_{key}"));
        p["settings"] = settings;
        Ok(p)
    }

    fn server_config(&self, p: &Value, private: &str) -> Result<String> {
        let mut lines = vec!["[Interface]".to_string(), format!("PrivateKey = {}", wg_key(&json!(private))?), format!("ListenPort = {}", js::string(&p["listen_port"]))];
        for peer in js::array(g(p, "peers")) {
            let allowed: Vec<String> = js::array(&peer["allowed_ips"]).iter().map(js::string).collect();
            lines.push("[Peer]".to_string());
            lines.push(format!("PublicKey = {}", js::string(&peer["public_key"])));
            lines.push(format!("AllowedIPs = {}", allowed.join(", ")));
            if js::number(&peer["keepalive"]) > 0.0 {
                lines.push(format!("PersistentKeepalive = {}", js::string(&peer["keepalive"])));
            }
            if !text(&peer, "preshared_key_secret").is_empty() {
                let psk = self.secret_get(text(&peer, "preshared_key_secret"))?;
                lines.push(format!("PresharedKey = {}", wg_key(&psk.map(Value::String).unwrap_or(Value::Null))?));
            }
        }
        Ok(lines.join("\n") + "\n")
    }

    /// The server's own key, generated on the first explicit apply.
    fn server_key(&self, key: &str, explicit: bool) -> Result<String> {
        if let Some(private) = self.secret_get(&format!("private_{key}"))?.filter(|s| !s.is_empty()) {
            return Ok(private);
        }
        if !explicit {
            return Err(fail("private_key_missing", "Apply the server once to create its key"));
        }
        let private = wg_key(&json!(self.command(WG, &["genkey"], "")?.trim()))?;
        self.secret_set(&format!("private_{key}"), &private)?;
        Ok(private)
    }

    fn masquerade(&self, p: &Value) -> Result<()> {
        self.table(p)?;
        let name = text(p, "nft");
        let interface = text(p, "interface");
        let mut rules = Vec::new();
        for a in js::array(&p["addresses"]) {
            let c = prefix(&a, false)?;
            let family = if c.family == '4' { "ip" } else { "ip6" };
            rules.push(format!("    {family} saddr {} oifname != \"{interface}\" masquerade", c.text));
        }
        let script = format!(
            "table inet {name} {{}}\ndelete table inet {name}\ntable inet {name} {{\n  comment \"{}\"\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n{}\n  }}\n}}\n",
            text(p, "owner"),
            rules.join("\n")
        );
        self.command(NFT, &["-f", "/dev/stdin"], &script)?;
        Ok(())
    }

    fn drop_masquerade(&self, p: &Value) -> Result<()> {
        if self.table(p)?.is_some() {
            self.command(NFT, &["delete", "table", "inet", text(p, "nft")], "")?;
        }
        Ok(())
    }

    /// Puts the server's addresses on its interface and removes others.
    fn server_addresses(&self, p: &Value) -> Result<()> {
        let interface = text(p, "interface");
        let info = self.host.call("net.link.get", json!([interface]))?;
        let current: Vec<String> = js::array(g(&info, "addresses"))
            .iter()
            .filter_map(|a| prefix(a, true).ok().map(|c| c.text))
            .filter(|a| !a.to_lowercase().starts_with("fe80:"))
            .collect();
        let wanted: Vec<String> = js::array(&p["addresses"]).iter().map(js::string).collect();
        for a in &wanted {
            if !current.contains(a) {
                self.ip(&["addr", "replace", a, "dev", interface])?;
            }
        }
        for a in &current {
            if !wanted.contains(a) {
                self.ip(&["addr", "del", a, "dev", interface])?;
            }
        }
        Ok(())
    }

    pub(crate) fn apply_server(&mut self, key: &str, raw: &Value, explicit: bool) -> Result<Value> {
        let p = self.normalize_server(key, raw)?;
        let leases = self.all_leases()?;
        let old = leases.get(key).cloned().unwrap_or(Value::Null);
        if truthy(&old) && !is_server(g(&old, "plan")) {
            return Err(fail("teardown_required", "Teardown before changing the role or driver"));
        }
        for (k, lease) in &leases {
            if k != key && flag(lease, "active") && eq(g(g(lease, "plan"), "listen_port"), &p["listen_port"]) {
                return Err(fail("listen_port_reserved", "Another WireGuard profile uses this listen port"));
            }
        }
        let interface = text(&p, "interface").to_string();
        let mut wg = self.owned_link(&p, None)?;
        // Recovery of a healthy server reads one link and runs nothing.
        if !explicit && truthy(&old) && !flag(&old, "pending") && self.applied(key)? {
            if let Some(cur) = &wg {
                if eq(g(cur, "ifindex"), g(&old, "tunnel_ifindex")) && eq(g(cur, "mtu"), &p["mtu"]) && is_up(cur) {
                    return Ok(self.status_record(key)?.map(|r| r["data"].clone()).unwrap_or(Value::Null));
                }
            }
        }
        let private = self.server_key(key, explicit)?;
        let config = self.server_config(&p, &private)?;
        let mut lease = json!({"active": true, "pending": true, "settings": p["settings"], "plan": p,
            "created_ifindex": g(&old, "created_ifindex"), "tunnel_ifindex": g(&old, "tunnel_ifindex"), "nft": flag(&old, "nft")});
        self.set_lease(key, &lease)?;
        let outcome = (|| -> Result<Value> {
            if wg.is_none() {
                self.ip(&["link", "add", "name", &interface, "alias", text(&p, "owner"), "type", "wireguard"])?;
                let created = self.link(&interface)?;
                let Some(created) = created.filter(|c| truthy(g(c, "linkinfo")) && kind(c) == "wireguard") else {
                    return Err(fail("wireguard_unavailable", "WireGuard creation did not return the expected link"));
                };
                lease["created_ifindex"] = created["ifindex"].clone();
                self.set_lease(key, &lease)?;
            }
            self.ip(&["link", "set", "dev", &interface, "alias", text(&p, "owner")])?;
            self.command(WG, &["syncconf", &interface, "/dev/stdin"], &config)?;
            self.server_addresses(&p)?;
            self.ip(&["link", "set", "dev", &interface, "mtu", &js::string(&p["mtu"]), "up"])?;
            if js::is_true(&p["masquerade"]) {
                self.masquerade(&p)?;
            } else if flag(&lease, "nft") || explicit {
                self.drop_masquerade(&p)?;
            }
            wg = self.owned_link(&p, None)?;
            let Some(cur) = wg.clone().filter(is_up) else {
                return Err(fail("tun_not_ready", "WireGuard interface is not ready"));
            };
            let status = json!({"phase": "applied", "role": "server", "driver": "wireguard", "interface": interface, "listen_port": p["listen_port"],
                "addresses": p["addresses"], "peers": js::array(&p["peers"]).len(), "masquerade": p["masquerade"]});
            self.set_status(key, &status, true)?;
            // Last: whatever fails before it leaves a pending lease, and with
            // it a retry.
            lease = json!({"active": true, "settings": p["settings"], "plan": p, "tunnel_ifindex": cur["ifindex"], "nft": js::is_true(&p["masquerade"])});
            self.set_lease(key, &lease)?;
            Ok(status)
        })();
        let result = match outcome {
            Ok(v) => Ok(v),
            Err(err) => {
                self.note_failure_with(key, &p, &err, json!({"role": "server"}));
                Err(err)
            }
        };
        self.arm_after_apply();
        result
    }

    pub(crate) fn repair_server(&mut self, key: &str, lease: &Value) -> Result<bool> {
        let p = g(lease, "plan").clone();
        let healthy = !flag(lease, "pending")
            && matches!(self.owned_link(&p, Some(lease)), Ok(Some(cur)) if eq(g(&cur, "ifindex"), g(lease, "tunnel_ifindex")) && eq(g(&cur, "mtu"), &p["mtu"]) && is_up(&cur))
            && self.applied(key)?;
        if healthy {
            return Ok(true);
        }
        Ok(self.apply(key, g(lease, "settings"), false, &Value::Null).is_ok())
    }

    pub(crate) fn teardown_server(&mut self, key: &str, lease: &Value) -> Result<()> {
        let p = g(lease, "plan").clone();
        if flag(lease, "nft") || js::is_true(&p["masquerade"]) {
            self.drop_masquerade(&p)?;
        }
        if self.owned_link(&p, None)?.is_some() {
            self.ip(&["link", "del", "dev", text(&p, "interface")])?;
        }
        self.host.kv_delete(&format!("lease_{key}"))?;
        self.host.kv_delete(&format!("applied_{key}"))?;
        self.set_status(key, &json!({"phase": "down", "role": "server", "driver": "wireguard"}), false)?;
        self.arm_repair()
    }

    pub(crate) fn inspect_server(&mut self, key: &str, lease: &Value) -> Result<Value> {
        let p = g(lease, "plan").clone();
        let mut out = json!({"role": "server", "driver": "wireguard", "interface": p["interface"], "listen_port": p["listen_port"],
            "addresses": p["addresses"], "masquerade": p["masquerade"], "endpoint_host": p["endpoint_host"], "traffic": self.traffic(text(&p, "interface"))});
        if self.owned_link(&p, Some(lease))?.is_none() {
            out["phase"] = json!("missing");
            return Ok(out);
        }
        let status = self.status_record(key)?;
        out["phase"] = status.as_ref().filter(|s| truthy(g(s, "data"))).map(|s| s["data"]["phase"].clone()).unwrap_or(json!("configured"));
        out["public_key"] = json!(self.command(WG, &["show", text(&p, "interface"), "public-key"], "")?.trim());
        let mut peers = js::array(&self.wg_peers(&p)?);
        let configured = js::array(&p["peers"]);
        for peer in peers.iter_mut() {
            if let Some(c) = configured.iter().find(|c| c["public_key"] == peer["public_key"]) {
                peer["name"] = c["name"].clone();
                peer["allowed_ips"] = c["allowed_ips"].clone();
                peer["has_key"] = json!(!text(c, "key_secret").is_empty());
            }
        }
        out["peers"] = Value::Array(peers);
        Ok(out)
    }

    /// The saved server profile and its revision, for the peer actions.
    fn server_record(&self, key: &str) -> Result<(Value, bool)> {
        let Some(record) = self.host.resources_get("profiles", key)? else {
            return Err(fail("profile_not_saved", "Save the server profile first"));
        };
        if !is_server(g(&record, "data")) {
            return Err(fail("role_invalid", "Peers belong to a WireGuard server profile"));
        }
        Ok((record["data"].clone(), !js::is_false(g(&record, "enabled"))))
    }

    /// Saves the peers and applies the server when it is running.
    fn save_server(&mut self, key: &str, data: &Value, enabled: bool) -> Result<bool> {
        self.host.call("resources.set", json!(["profiles", key, data, enabled]))?;
        let active = self.all_leases()?.get(key).map(|l| flag(l, "active")).unwrap_or(false);
        if !active || !enabled {
            return Ok(false);
        }
        let revision = self.host.resources_get("profiles", key)?.map(|r| r["revision"].clone()).unwrap_or(Value::Null);
        self.apply(key, data, true, &revision)?;
        Ok(true)
    }

    /// The next host address of each server subnet no one uses.
    fn free_addresses(&self, p: &Value) -> Result<Vec<String>> {
        let mut used = Vec::new();
        for peer in js::array(&p["peers"]) {
            for a in js::array(&peer["allowed_ips"]) {
                used.push(prefix(&a, false)?);
            }
        }
        let mut out = Vec::new();
        for a in js::array(&p["addresses"]) {
            let net = prefix(&a, false)?;
            let server = as_u128(&address(&json!(js::string(&a).split('/').next().unwrap_or("")))?);
            let width = net.bytes.len() as u32 * 8;
            let base = as_u128(&net.bytes);
            let size: u128 = 1u128 << (width - net.bits).min(127);
            let last = if net.family == '4' { size - 1 } else { size };
            let found = (1..last.min(4096)).map(|i| base + i).find(|n| {
                if *n == server {
                    return false;
                }
                let c = prefix(&json!(format!("{}/{}", address_text(&from_u128(*n, net.bytes.len())), width)), false).unwrap();
                !used.iter().any(|u| covers(u, &c))
            });
            match found {
                Some(n) => out.push(format!("{}/{}", address_text(&from_u128(n, net.bytes.len())), width)),
                None => return Err(fail("peer_invalid", "The server's subnet has no free client address")),
            }
        }
        Ok(out)
    }

    pub(crate) fn wg_peer_add(&mut self, key: &str, payload: &Value) -> Result<Value> {
        let (mut data, enabled) = self.server_record(key)?;
        let p = self.normalize_server(key, &data)?;
        let mut peers = js::array(&p["peers"]);
        if peers.len() >= MAX_PEERS {
            return Err(fail("peer_invalid", "A server has at most 64 peers"));
        }
        let peer_name = name(g(payload, "name"), format!("peer{}", peers.len() + 1))?;
        let allowed = if truthy(g(payload, "allowed_ips")) { js::array(&json!(list(g(payload, "allowed_ips"), 1, 8)?)) } else { js::array(&json!(self.free_addresses(&p)?)) };
        let mut generated = None;
        let public_key = if truthy(g(payload, "public_key")) {
            wg_key(g(payload, "public_key"))?
        } else {
            let used: Vec<String> = peers.iter().map(|peer| js::string(&peer["key_secret"])).collect();
            let slot = peer_secrets(key).into_iter().find(|s| !used.contains(s)).ok_or_else(|| fail("peer_invalid", "No free client key slot"))?;
            let private = wg_key(&json!(self.command(WG, &["genkey"], "")?.trim()))?;
            let public = wg_key(&json!(self.command(WG, &["pubkey"], &format!("{private}\n"))?.trim()))?;
            generated = Some((slot, private));
            public
        };
        let mut peer = json!({"name": peer_name, "public_key": public_key, "allowed_ips": allowed, "keepalive": 0});
        if let Some((slot, _)) = &generated {
            peer["key_secret"] = json!(slot);
        }
        peers.push(peer.clone());
        data["peers"] = Value::Array(peers);
        // The whole profile must stay valid before anything is stored.
        self.normalize_server(key, &data)?;
        if let Some((slot, private)) = &generated {
            self.secret_set(slot, private)?;
        }
        let applied = self.save_server(key, &data, enabled)?;
        Ok(json!({"peer": {"name": peer["name"], "public_key": public_key, "allowed_ips": peer["allowed_ips"], "has_key": generated.is_some()}, "applied": applied}))
    }

    fn find_peer(p: &Value, payload: &Value) -> Result<(usize, Value)> {
        let public_key = wg_key(g(payload, "public_key"))?;
        js::array(&p["peers"]).into_iter().enumerate().find(|(_, peer)| text(peer, "public_key") == public_key).ok_or_else(|| fail("peer_not_found", "No such peer"))
    }

    pub(crate) fn wg_peer_remove(&mut self, key: &str, payload: &Value) -> Result<Value> {
        let (mut data, enabled) = self.server_record(key)?;
        let p = self.normalize_server(key, &data)?;
        let (index, peer) = Self::find_peer(&p, payload)?;
        let mut peers = js::array(&p["peers"]);
        peers.remove(index);
        data["peers"] = Value::Array(peers);
        let applied = self.save_server(key, &data, enabled)?;
        if !text(&peer, "key_secret").is_empty() {
            self.secret_delete(text(&peer, "key_secret"))?;
        }
        Ok(json!({"removed": peer["public_key"], "applied": applied}))
    }

    pub(crate) fn wg_peer_forget_key(&mut self, key: &str, payload: &Value) -> Result<Value> {
        let (mut data, enabled) = self.server_record(key)?;
        let p = self.normalize_server(key, &data)?;
        let (index, peer) = Self::find_peer(&p, payload)?;
        if text(&peer, "key_secret").is_empty() {
            return Ok(json!({"forgotten": false}));
        }
        self.secret_delete(text(&peer, "key_secret"))?;
        let mut peers = js::array(&p["peers"]);
        peers[index]["key_secret"] = json!("");
        data["peers"] = Value::Array(peers);
        let applied = self.save_server(key, &data, enabled)?;
        Ok(json!({"forgotten": true, "applied": applied}))
    }

    /// The client's configuration file, with its private key when the
    /// plugin generated and still keeps it.
    pub(crate) fn wg_peer_config(&mut self, key: &str, payload: &Value) -> Result<Value> {
        let (data, _) = self.server_record(key)?;
        let p = self.normalize_server(key, &data)?;
        let (_, peer) = Self::find_peer(&p, payload)?;
        let Some(server_private) = self.secret_get(&format!("private_{key}"))?.filter(|s| !s.is_empty()) else {
            return Err(fail("private_key_missing", "Apply the server once to create its key"));
        };
        let server_public = self.command(WG, &["pubkey"], &format!("{}\n", wg_key(&json!(server_private))?))?.trim().to_string();
        let private = if text(&peer, "key_secret").is_empty() { None } else { self.secret_get(text(&peer, "key_secret"))?.filter(|s| !s.is_empty()) };
        let join = |v: &Value| js::array(v).iter().map(js::string).collect::<Vec<_>>().join(", ");
        let mut lines = vec!["[Interface]".to_string()];
        match &private {
            Some(k) => lines.push(format!("PrivateKey = {}", wg_key(&json!(k))?)),
            None => lines.push("# PrivateKey = (kept on the client)".to_string()),
        }
        lines.push(format!("Address = {}", join(&peer["allowed_ips"])));
        if !js::array(&p["client_dns"]).is_empty() {
            lines.push(format!("DNS = {}", join(&p["client_dns"])));
        }
        lines.push(format!("MTU = {}", js::string(&p["mtu"])));
        lines.push(String::new());
        lines.push("[Peer]".to_string());
        lines.push(format!("PublicKey = {server_public}"));
        if !text(&peer, "preshared_key_secret").is_empty() {
            let psk = self.secret_get(text(&peer, "preshared_key_secret"))?;
            lines.push(format!("PresharedKey = {}", wg_key(&psk.map(Value::String).unwrap_or(Value::Null))?));
        }
        lines.push(format!("AllowedIPs = {}", join(&p["client_allowed_ips"])));
        let host = text(&p, "endpoint_host");
        if host.is_empty() {
            lines.push("# Endpoint = (set the server's public address in the profile)".to_string());
        } else {
            lines.push(format!("Endpoint = {}", endpoint_text(host, &p["listen_port"])));
        }
        lines.push("PersistentKeepalive = 25".to_string());
        Ok(json!({"name": peer["name"], "config": lines.join("\n") + "\n", "has_private_key": private.is_some(), "complete": private.is_some() && !host.is_empty()}))
    }
}
