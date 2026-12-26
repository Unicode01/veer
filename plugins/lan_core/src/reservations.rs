//! DHCPv4 reservations: which address each device of a LAN always gets.
//!
//! One `reservations` record per LAN, beside its profile: the LAN page saves
//! whole profiles, and the Devices page adds reservations at any time, so one
//! record for both would lose one of the writes. Only the actions here write
//! it. A reservation that no longer fits the LAN's addressing (the subnet
//! changed) stays stored and is left out of the DHCPv4 plan, because the host
//! refuses a plan with such an entry, and the LAN would lose its DHCP server.

use std::net::Ipv4Addr;

use veer_plugin::js::{self, get as g};
use veer_plugin::{bail, json, Host, Result, Value};

use super::{first_text, set_record_if_changed_apply};

pub(crate) const RESOURCE: &str = "reservations";
pub(crate) const MAX_RESERVATIONS: usize = 200;
const MAX_REMARK_CHARS: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Reservation {
    mac: String,
    address: Ipv4Addr,
    remark: String,
}

impl Reservation {
    /// The form the host's `dhcpv4_plans` takes, stored as it is.
    fn to_value(&self) -> Value {
        json!({"mac_address": self.mac, "ipv4_address": self.address.to_string(), "remark": self.remark})
    }

    fn from_value(value: &Value) -> Option<Self> {
        Some(Reservation {
            mac: parse_mac(&js::text(g(value, "mac_address")))?,
            address: js::text(g(value, "ipv4_address")).trim().parse().ok()?,
            remark: js::text(g(value, "remark")),
        })
    }
}

/// The LAN's reservations, by address.
pub(crate) fn stored(host: &Host, key: &str) -> Result<Vec<Reservation>> {
    Ok(js::array(g(&host.resources_data(RESOURCE, key)?, "items")).iter().filter_map(Reservation::from_value).collect())
}

fn store(host: &Host, key: &str, items: &[Reservation]) -> Result<()> {
    let data = json!({"lan_id": key, "items": items.iter().map(Reservation::to_value).collect::<Vec<_>>()});
    set_record_if_changed_apply(host, RESOURCE, key, &data, true, false)
}

/// The LAN's IPv4 subnet as DHCPv4 serves it.
struct Subnet {
    network: u32,
    mask: u32,
    /// Addresses no device can have: this router's and the gateway's.
    taken: Vec<Ipv4Addr>,
}

impl Subnet {
    fn of(profile: &Value) -> Option<Self> {
        let cidr = js::text(&profile["dhcpv4_cidr"]);
        let (address, bits) = cidr.split_once('/')?;
        let (address, bits) = (address.trim().parse::<Ipv4Addr>().ok()?, bits.trim().parse::<u32>().ok().filter(|bits| (1..=32).contains(bits))?);
        let mask = u32::MAX << (32 - bits);
        let mut taken = vec![address];
        taken.extend(js::text(&profile["dhcpv4_gateway"]).trim().parse::<Ipv4Addr>().ok());
        Some(Subnet { network: u32::from(address) & mask, mask, taken })
    }

    /// Why a device cannot have this address, or None.
    fn refuses(&self, address: Ipv4Addr) -> Option<String> {
        let value = u32::from(address);
        if value & self.mask != self.network {
            return Some(format!("{address} is outside the LAN's subnet {}/{}", Ipv4Addr::from(self.network), self.mask.count_ones()));
        }
        // The network's own address and the broadcast address.
        if value == self.network || value == self.network | !self.mask {
            return Some(format!("{address} is not a host address of the LAN"));
        }
        self.taken.contains(&address).then(|| format!("{address} is the router's own address"))
    }
}

/// Whether the host takes this DHCPv4 range for a router at this address. An
/// end that is not set is the host's own choice: the range above the router,
/// or below one that has the last address.
pub(crate) fn pool_fits(cidr: &str, start: &str, end: &str) -> bool {
    let Some(subnet) = Subnet::of(&json!({ "dhcpv4_cidr": cidr })).filter(|subnet| !subnet.mask >= 3) else {
        return false;
    };
    let (router, last) = (u32::from(subnet.taken[0]), (subnet.network | !subnet.mask) - 1);
    let (default_start, default_end) = if router == last { (subnet.network + 1, last - 1) } else { (router + 1, last) };
    let bound = |text: &str, default: u32| match text.trim() {
        "" => Some(default),
        text => text.parse::<Ipv4Addr>().ok().filter(|address| subnet.refuses(*address).is_none()).map(u32::from),
    };
    let (Some(start), Some(end)) = (bound(start, default_start), bound(end, default_end)) else {
        return false;
    };
    start <= end && !(start..=end).contains(&router)
}

/// The reservations the plan carries: those that fit the LAN's addressing.
pub(crate) fn for_plan(profile: &Value, items: &[Reservation]) -> Vec<Value> {
    let Some(subnet) = Subnet::of(profile) else {
        return Vec::new();
    };
    items.iter().filter(|item| subnet.refuses(item.address).is_none()).map(Reservation::to_value).collect()
}

/// `set_reservation`: gives a device (by MAC) an address, in place of the one
/// it had. The stored record is put back when the host refuses the plan.
pub(crate) fn set_action(host: &Host, payload: &Value) -> Result<()> {
    let (key, profile) = lan(host, payload)?;
    let mac = mac_of(payload)?;
    let text = first_text(&[g(payload, "ipv4_address"), g(payload, "address")]);
    let Ok(address) = text.trim().parse::<Ipv4Addr>() else {
        bail!("ipv4_address must be an IPv4 address: {text:?}");
    };
    let remark = js::text(g(payload, "remark")).trim().to_string();
    if remark.chars().count() > MAX_REMARK_CHARS || remark.chars().any(char::is_control) {
        bail!("remark must be at most {MAX_REMARK_CHARS} characters, on one line");
    }
    let Some(subnet) = Subnet::of(&profile) else {
        bail!("LAN {key} has no IPv4 subnet for DHCPv4");
    };
    if let Some(reason) = subnet.refuses(address) {
        bail!("{reason}");
    }
    let previous = stored(host, &key)?;
    if let Some(other) = previous.iter().find(|item| item.address == address && item.mac != mac) {
        bail!("{address} is already reserved for {}", other.mac);
    }
    let mut items: Vec<Reservation> = previous.iter().filter(|item| item.mac != mac).cloned().collect();
    if items.len() >= MAX_RESERVATIONS {
        bail!("at most {MAX_RESERVATIONS} reservations per LAN");
    }
    items.push(Reservation { mac, address, remark });
    items.sort_by_key(|item| item.address);
    write(host, &key, &profile, &previous, &items)
}

/// `delete_reservation`: the device gets an address from the pool again. One
/// that has no reservation is left as it is.
pub(crate) fn delete_action(host: &Host, payload: &Value) -> Result<()> {
    let (key, profile) = lan(host, payload)?;
    let mac = mac_of(payload)?;
    let previous = stored(host, &key)?;
    let items: Vec<Reservation> = previous.iter().filter(|item| item.mac != mac).cloned().collect();
    write(host, &key, &profile, &previous, &items)
}

fn write(host: &Host, key: &str, profile: &Value, previous: &[Reservation], items: &[Reservation]) -> Result<()> {
    if previous == items {
        return Ok(());
    }
    store(host, key, items)?;
    let Err(err) = update_plan(host, key, profile, items) else {
        return Ok(());
    };
    let restored = store(host, key, previous).and_then(|()| update_plan(host, key, profile, previous));
    match restored {
        Ok(()) => Err(err),
        Err(restore) => bail!("{err}; restore the previous reservations: {restore}"),
    }
}

/// Puts the reservations into the LAN's DHCPv4 plan as it stands. Links,
/// addresses and the other plans do not depend on them. A LAN that serves no
/// DHCPv4 takes them from the record when it does.
fn update_plan(host: &Host, key: &str, profile: &Value, items: &[Reservation]) -> Result<()> {
    let Some(record) = host.resources_get("dhcpv4_plans", key)? else {
        return Ok(());
    };
    let mut plan = g(&record, "data").clone();
    if js::is_false(g(&record, "enabled")) || !js::is_true(g(&plan, "enabled")) {
        return Ok(());
    }
    set_in_plan(&mut plan, for_plan(profile, items));
    set_record_if_changed_apply(host, "dhcpv4_plans", key, &plan, true, true)
}

/// A plan without reservations has no such field, as before there were any.
pub(crate) fn set_in_plan(plan: &mut Value, reservations: Vec<Value>) {
    let Some(fields) = plan.as_object_mut() else { return };
    if reservations.is_empty() {
        fields.remove("reservations");
    } else {
        fields.insert("reservations".to_string(), Value::Array(reservations));
    }
}

fn lan(host: &Host, payload: &Value) -> Result<(String, Value)> {
    let name = first_text(&[g(payload, "lan_id"), g(payload, "profile_key"), g(payload, "key")]);
    if name.trim().is_empty() {
        bail!("lan_id is required");
    }
    let key = js::token(&json!(name));
    let Some(record) = host.resources_get("profiles", &key)? else {
        bail!("there is no LAN {key}");
    };
    Ok((key.clone(), super::normalize_profile(&key, js::or(g(&record, "data"), &json!({})))?))
}

fn mac_of(payload: &Value) -> Result<String> {
    let text = first_text(&[g(payload, "mac_address"), g(payload, "mac")]);
    match parse_mac(&text) {
        Some(mac) => Ok(mac),
        None => bail!("mac_address must be the MAC address of one device: {text:?}"),
    }
}

/// A unicast MAC in any usual notation, as lower case with colons.
fn parse_mac(text: &str) -> Option<String> {
    let hex: String = text.trim().chars().filter(|ch| !matches!(ch, ':' | '-' | '.')).collect();
    if hex.len() != 12 || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return None;
    }
    let octets: Vec<u8> = (0..6).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)).collect::<std::result::Result<_, _>>().ok()?;
    if octets[0] & 1 != 0 || octets.iter().all(|octet| *octet == 0) {
        return None;
    }
    Some(octets.iter().map(|octet| format!("{octet:02x}")).collect::<Vec<_>>().join(":"))
}
