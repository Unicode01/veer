//! Who asks: the clients a rule set is limited to, and the VPN exit whose
//! DNS servers a client's names go to.
//!
//! What a client gets differs only by its [`View`]: which limited rule sets
//! apply to it, and the upstream group of the names no rule set forwards.
//! The view is part of the cache key, so clients of one view share their
//! answers and never see those of another.
//!
//! A client is known by its address. Its MAC, and its addresses of the other
//! IP family, come from the kernel's neighbour table, which is read only when
//! they matter, by a query that needs it: nothing here runs on a timer. Until
//! it could be read for a client that may be steered, that client's names
//! fail ([`UNDECIDED`]) and do not leave by the default uplink.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use crate::config::{canonical_ip, Listen};
use crate::rules::Rules;

pub type Mac = [u8; 6];

/// The neighbour table is read again when it is this old and a query needs
/// it, for an address that has changed hands.
const TABLE_AGE: Duration = Duration::from_secs(10);
/// A client that is not in it is looked for at once: a device says who it is
/// when it looks for the router, right before its first query. The same one
/// is looked for again after this long.
const UNKNOWN_AGE: Duration = Duration::from_millis(100);
/// Reading takes at most one part in this many of the time, once it took
/// this long in a row: devices that come one right after the other are all
/// looked for.
const READ_SHARE: u32 = 10;
const READ_BURST: Duration = Duration::from_millis(50);
/// The most clients whose view is remembered, and the most neighbours.
const MAX_KNOWN: usize = 4096;
const MAX_NEIGHBOURS: usize = 16_384;
/// The most addresses of one IP family that a device keeps once the kernel
/// has forgotten them, and for how long an IPv4 address while the kernel has
/// another one: the device has moved to that one, then. Over IPv6 it has
/// several at once.
const MAX_ADDRESSES: usize = 16;
const ADDRESS_AGE: Duration = Duration::from_secs(3600);

/// A network: an address is one of 32 or 128 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    network: IpAddr,
    bits: u8,
}

fn masked(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => Ipv4Addr::from_bits(v4.to_bits() & u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0)).into(),
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & u128::MAX.checked_shl(128 - bits as u32).unwrap_or(0)).into(),
    }
}

impl Prefix {
    /// An address or a network in CIDR form; bits past the length are
    /// dropped. An IPv4 address written as an IPv6 one is that IPv4 address.
    pub fn parse(text: &str) -> Option<Prefix> {
        let (address, length) = match text.split_once('/') {
            Some((address, length)) => (address, Some(length)),
            None => (text, None),
        };
        let written: IpAddr = address.parse().ok()?;
        let ip = canonical_ip(written);
        let widest = if written.is_ipv4() { 32 } else { 128 };
        let bits = match length {
            Some(length) if length.len() <= 3 && length.bytes().all(|b| b.is_ascii_digit()) => length.parse::<u8>().ok().filter(|bits| *bits <= widest)?,
            Some(_) => return None,
            None => widest,
        };
        let bits = if ip.is_ipv4() && written.is_ipv6() { bits.checked_sub(96)? } else { bits };
        Some(Prefix { network: masked(ip, bits), bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        ip.is_ipv4() == self.network.is_ipv4() && masked(ip, self.bits) == self.network
    }

    pub fn is_ipv4(&self) -> bool {
        self.network.is_ipv4()
    }

    pub fn bits(&self) -> u8 {
        self.bits
    }
}

/// `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`, of one device.
pub fn parse_mac(text: &str) -> Option<Mac> {
    let separator = if text.contains('-') { '-' } else { ':' };
    let mut mac = [0u8; 6];
    let mut parts = text.split(separator);
    for byte in &mut mac {
        let part = parts.next().filter(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))?;
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    (parts.next().is_none() && mac[0] & 1 == 0 && mac != [0; 6]).then_some(mac)
}

/// A client as its queries show it.
#[derive(Debug)]
struct Client<'a> {
    interface: &'a str,
    address: IpAddr,
    mac: Option<Mac>,
    /// The addresses the same device has of the other IP family. Its names
    /// are for its connections over that one, too.
    others: &'a [Seen],
}

/// An address of a device, and when the kernel had it last.
type Seen = (IpAddr, Instant);

impl Client<'_> {
    fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        std::iter::once(self.address).chain(self.others.iter().map(|(address, _)| *address))
    }
}

/// The clients a rule set is for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientSet {
    prefixes: Vec<Prefix>,
    macs: Vec<Mac>,
}

impl ClientSet {
    /// Adds an address, a network or a MAC. False when it is none.
    pub fn add(&mut self, text: &str) -> bool {
        if let Some(prefix) = Prefix::parse(text) {
            self.prefixes.push(prefix);
        } else if let Some(mac) = parse_mac(text) {
            self.macs.push(mac);
        } else {
            return false;
        }
        true
    }

    pub fn len(&self) -> usize {
        self.prefixes.len() + self.macs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn has(&self, client: &Client) -> bool {
        client.mac.is_some_and(|mac| self.macs.contains(&mac)) || client.addresses().any(|ip| self.prefixes.iter().any(|prefix| prefix.contains(ip)))
    }
}

/// The upstream group every steered client's names go to, as vpn_core
/// steers its traffic: on `interfaces`, by its MAC, else by the longest
/// prefix its address is in, else by the interface it is on. Group 0 is for
/// clients that keep the default uplink.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Follow {
    pub interfaces: Vec<String>,
    pub macs: HashMap<Mac, u16>,
    pub prefixes: Vec<(Prefix, u16)>,
    pub places: HashMap<String, u16>,
    /// It could not be read whom vpn_core steers there.
    pub unread: bool,
}

impl Follow {
    pub fn is_empty(&self) -> bool {
        self.macs.is_empty() && self.prefixes.is_empty() && self.places.is_empty() && !self.unread
    }

    fn acts_on(&self, interface: &str) -> bool {
        self.interfaces.iter().any(|name| name == interface)
    }

    fn group(&self, client: &Client) -> u16 {
        if !self.acts_on(client.interface) {
            return 0;
        }
        if self.unread {
            return UNDECIDED;
        }
        if let Some(group) = client.mac.and_then(|mac| self.macs.get(&mac)) {
            return *group;
        }
        let longest = |ip: IpAddr| self.prefixes.iter().filter(|(prefix, _)| prefix.contains(ip)).max_by_key(|(prefix, _)| prefix.bits()).map(|(_, group)| *group);
        // The address it asks from first: vpn_core steers it by that.
        if let Some(group) = longest(client.address) {
            return group;
        }
        let place = self.places.get(client.interface).copied();
        // Of several addresses the first that is steered decides.
        let steered = || client.others.iter().filter_map(|(ip, _)| longest(*ip)).find(|group| *group != 0);
        if client.address.is_ipv4() {
            // A rule for its IPv6 address says nothing about the IPv4
            // traffic the interface has a rule for.
            return place.or_else(steered).unwrap_or(0);
        }
        // Over IPv6 its IPv4 addresses go first, as IPv4 is what an exit
        // always takes. A direct rule for one of them keeps the device from
        // the interface's exit only when there is no other one of those the
        // kernel had last.
        steered().unwrap_or_else(|| {
            let direct = client.others.first().is_some_and(|(_, last)| client.others.iter().take_while(|(_, seen)| seen == last).all(|(ip, _)| longest(*ip).is_some()));
            if direct { 0 } else { place.unwrap_or(0) }
        })
    }
}

/// The group of a client that may be steered, as long as that cannot be
/// told. There is no such group, so its names fail.
pub const UNDECIDED: u16 = u16::MAX;

/// What a client's answers depend on besides the question.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct View {
    /// A bit for every limited rule set that applies, by its place.
    pub sets: u32,
    /// The upstream group of names no rule set forwards.
    pub group: u16,
}

impl View {
    pub const BYTES: usize = 6;

    pub fn to_bytes(self) -> [u8; View::BYTES] {
        let (sets, group) = (self.sets.to_be_bytes(), self.group.to_be_bytes());
        [sets[0], sets[1], sets[2], sets[3], group[0], group[1]]
    }

    /// Whether the rule set in this place applies, given that it is limited.
    pub fn has(&self, set: usize) -> bool {
        set < 32 && self.sets & (1 << set) != 0
    }
}

/// One line of the neighbour table: the interface, the address, the MAC.
pub type Neighbour = (u32, IpAddr, Mac);

#[derive(Default)]
struct Neighbours {
    macs: HashMap<(u32, IpAddr), Mac>,
    /// The addresses of a device, the latest first: by its interface, its
    /// MAC, and whether they are IPv4 ones. The kernel forgets one that was
    /// not used for a while, or did not answer once. Here it stays until
    /// another device has it, or ADDRESS_AGE is over.
    devices: HashMap<(u32, Mac, bool), Vec<Seen>>,
    /// Whose the addresses were that only `devices` has.
    forgotten: HashMap<(u32, IpAddr), Mac>,
    /// When the table was last read, or could not be.
    read: Option<Instant>,
    /// The time spent reading that was not made up for by then.
    debt: Duration,
    error: String,
}

impl Neighbours {
    fn is_old(&self, now: Instant) -> bool {
        self.read.is_none_or(|at| now.saturating_duration_since(at) >= TABLE_AGE)
    }

    fn debt(&self, now: Instant) -> Duration {
        self.read.map_or(Duration::ZERO, |at| self.debt.saturating_sub(now.saturating_duration_since(at) / READ_SHARE))
    }

    fn may_be_read(&self, now: Instant) -> bool {
        self.debt(now) < READ_BURST
    }

    /// The MAC of the device that has an address, or had it last. A device
    /// that has the router's MAC still asks at once, though the kernel has
    /// forgotten it.
    fn mac(&self, key: (u32, IpAddr)) -> Option<Mac> {
        self.macs.get(&key).or_else(|| self.forgotten.get(&key)).copied()
    }

    /// The addresses of the other IP family of the device with this address.
    fn others(&self, (index, address): (u32, IpAddr)) -> &[Seen] {
        let device = self.mac((index, address)).and_then(|mac| self.devices.get(&(index, mac, address.is_ipv6())));
        device.map_or(&[], Vec::as_slice)
    }

    fn fill(&mut self, table: Vec<Neighbour>, now: Instant) {
        self.macs.clear();
        self.forgotten.clear();
        let mut devices: HashMap<(u32, Mac, bool), Vec<Seen>> = HashMap::new();
        for (interface, address, mac) in table.into_iter().take(MAX_NEIGHBOURS) {
            self.macs.insert((interface, address), mac);
            devices.entry((interface, mac, address.is_ipv4())).or_default().push((address, now));
        }
        let mut room = MAX_NEIGHBOURS - self.macs.len();
        for (key, mut old) in std::mem::take(&mut self.devices) {
            let has = devices.get(&key).map_or(0, Vec::len);
            let ages = key.2 && has > 0;
            old.retain(|(address, seen)| !self.macs.contains_key(&(key.0, *address)) && !(ages && now.saturating_duration_since(*seen) >= ADDRESS_AGE));
            old.truncate(MAX_ADDRESSES.saturating_sub(has).min(room));
            if !old.is_empty() {
                room -= old.len();
                self.forgotten.extend(old.iter().map(|(address, _)| ((key.0, *address), key.1)));
                devices.entry(key).or_default().append(&mut old);
            }
        }
        self.devices = devices;
    }
}

/// What is asked about a client besides its address.
#[derive(Clone, Copy, Default)]
struct Wants {
    /// Its MAC.
    mac: bool,
    /// Its address, of either IP family.
    v4: bool,
    v6: bool,
}

impl Wants {
    fn new<'a>(mac: bool, prefixes: impl Iterator<Item = &'a Prefix> + Clone) -> Wants {
        Wants { mac, v4: prefixes.clone().any(Prefix::is_ipv4), v6: prefixes.clone().any(|prefix| !prefix.is_ipv4()) }
    }

    /// Whether the neighbour table is needed for a client with this address.
    fn neighbours(&self, address: IpAddr) -> bool {
        self.mac || if address.is_ipv4() { self.v6 } else { self.v4 }
    }
}

/// The view of every client that asked lately.
#[derive(Default)]
pub struct Views {
    /// Whether clients differ at all.
    any: bool,
    /// What the limited rule sets ask, and what following does.
    limits: Wants,
    follow: Wants,
    known: HashMap<(u32, IpAddr), View>,
    neighbours: Neighbours,
    /// When the table was last read for a client that was not in it.
    sought: HashMap<(u32, IpAddr), Instant>,
    /// Why the neighbour table could not be read, until someone is told.
    pub trouble: Option<String>,
}

impl Views {
    /// Starts over for other rules, followed exits or interfaces.
    pub fn configure(&mut self, rules: &Rules, follow: &Follow) {
        let limits = || rules.sets.iter().filter_map(|set| set.clients.as_ref());
        self.any = limits().next().is_some() || !follow.is_empty();
        self.limits = Wants::new(limits().any(|set| !set.macs.is_empty()), limits().flat_map(|set| &set.prefixes));
        self.follow = Wants::new(!follow.macs.is_empty(), follow.prefixes.iter().map(|(prefix, _)| prefix));
        self.known.clear();
        self.sought.clear();
        self.neighbours.read = None;
        if ![self.limits, self.follow].iter().any(|wants| wants.mac || wants.v4 || wants.v6) {
            self.neighbours.error.clear();
        }
    }

    /// Why the neighbour table cannot be read, as long as that is so.
    pub fn error(&self) -> &str {
        &self.neighbours.error
    }

    /// The view of a client: the index of the interface it asks on, and its
    /// address. `read` gets the neighbour table.
    pub fn of(&mut self, rules: &Rules, follow: &Follow, listen: &[Listen], (index, address): (u32, IpAddr), now: Instant, read: &dyn Fn(&[Listen]) -> io::Result<Vec<Neighbour>>) -> View {
        if !self.any {
            return View::default();
        }
        let address = canonical_ip(address);
        let key = (index, address);
        let by_mac = self.limits.neighbours(address) || self.follow.neighbours(address);
        // `now` is when this round of events began, and the table may have
        // been read since, but before the device was in it.
        let now = if by_mac { now.max(Instant::now()) } else { now };
        let refresh = by_mac && self.neighbours.is_old(now) && self.neighbours.may_be_read(now);
        let mut looked = refresh && self.read(listen, now, read);
        if let Some(view) = self.known.get(&key) {
            return *view;
        }
        let (mut unknown, mut sought) = (by_mac && !self.recognized(key), false);
        if unknown {
            let last = self.sought.get(&key).copied();
            if !refresh && last.is_none_or(|at| now.saturating_duration_since(at) >= UNKNOWN_AGE) && self.neighbours.may_be_read(now) {
                looked = self.read(listen, now, read);
            }
            if looked {
                if self.sought.len() >= MAX_KNOWN {
                    self.sought.clear();
                }
                self.sought.insert(key, now);
            }
            // A table without the client in it is an answer, too.
            sought = looked || last.is_some_and(|at| now.saturating_duration_since(at) < TABLE_AGE);
            unknown = !self.recognized(key);
        }
        let place = listen.iter().find(|listen| listen.ifindex == index);
        let client = Client {
            interface: place.map_or("", |listen| listen.interface.as_str()),
            address,
            mac: self.neighbours.mac(key).filter(|_| by_mac),
            others: if by_mac { self.neighbours.others(key) } else { &[] },
        };
        // An interface no longer listened on has no name to go by.
        let undecided = !follow.is_empty() && (place.is_none() || unknown && !sought && self.follow.neighbours(address) && follow.acts_on(client.interface));
        let mut view = View { sets: 0, group: if undecided { UNDECIDED } else { follow.group(&client) } };
        for (place, set) in rules.sets.iter().enumerate().take(32) {
            if set.clients.as_ref().is_some_and(|clients| clients.has(&client)) {
                view.sets |= 1 << place;
            }
        }
        if !unknown && !undecided {
            if self.known.len() >= MAX_KNOWN {
                self.known.clear();
            }
            self.known.insert(key, view);
        }
        view
    }

    /// Whether the table has what there is to know about a client: its MAC
    /// and, for one that asks over IPv6 when that matters, its IPv4 address.
    /// Many a device has no IPv6 address, so that one is not waited for.
    fn recognized(&self, key: (u32, IpAddr)) -> bool {
        let v4 = self.limits.v4 || self.follow.v4;
        self.neighbours.macs.contains_key(&key) && (!v4 || key.1.is_ipv4() || !self.neighbours.others(key).is_empty())
    }

    /// Reads the neighbour table. False when that failed: what was read
    /// before still holds more often than not.
    fn read(&mut self, listen: &[Listen], now: Instant, read: &dyn Fn(&[Listen]) -> io::Result<Vec<Neighbour>>) -> bool {
        let started = Instant::now();
        let debt = self.neighbours.debt(now);
        let error = match read(listen) {
            Ok(table) => {
                self.neighbours.fill(table, now);
                self.known.clear();
                String::new()
            }
            Err(err) => err.to_string(),
        };
        self.neighbours.debt = debt + started.elapsed();
        self.neighbours.read = Some(now);
        let done = error.is_empty();
        if error != self.neighbours.error {
            self.trouble = (!done).then(|| error.clone());
            self.neighbours.error = error;
        }
        done
    }
}

/// The neighbours on the interfaces listened on, from the kernel.
#[cfg(target_os = "linux")]
pub fn neighbours(listen: &[Listen]) -> io::Result<Vec<Neighbour>> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io::Read;

    const AF_NETLINK: i32 = 16;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    // NETLINK_ROUTE is 0.
    let mut socket = Socket::new(Domain::from(AF_NETLINK), Type::RAW, Some(Protocol::from(0)))?;
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    socket.send(&netlink::request())?;
    let mut found = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let len = socket.read(&mut buffer)?;
        for (kind, payload) in netlink::messages(&buffer[..len]) {
            match kind {
                NLMSG_DONE => return Ok(found),
                NLMSG_ERROR => {
                    let code = payload.get(..4).map_or(0, |code| i32::from_ne_bytes([code[0], code[1], code[2], code[3]]));
                    return Err(io::Error::from_raw_os_error(-code));
                }
                netlink::RTM_NEWNEIGH if found.len() < MAX_NEIGHBOURS => {
                    found.extend(netlink::neighbour(payload).filter(|(index, _, _)| listen.iter().any(|listen| listen.ifindex == *index)));
                }
                _ => {}
            }
        }
        if len == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn neighbours(_listen: &[Listen]) -> io::Result<Vec<Neighbour>> {
    Ok(Vec::new())
}

/// The few parts of rtnetlink a dump of the neighbour table takes.
#[cfg(any(target_os = "linux", test))]
mod netlink {
    use super::{Mac, Neighbour};
    use crate::config::canonical_ip;
    use std::net::IpAddr;

    pub const RTM_NEWNEIGH: u16 = 28;
    const RTM_GETNEIGH: u16 = 30;
    const NLM_F_REQUEST: u16 = 0x1;
    const NLM_F_DUMP: u16 = 0x300;
    const HEADER: usize = 16;
    /// `struct ndmsg`.
    const NDMSG: usize = 12;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    /// NUD_INCOMPLETE, NUD_FAILED and NUD_NOARP: no MAC, or none of a client.
    const NO_CLIENT: u16 = 0x01 | 0x20 | 0x40;

    fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
    }

    fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    }

    pub fn request() -> [u8; HEADER + NDMSG] {
        let mut message = [0u8; HEADER + NDMSG];
        message[..4].copy_from_slice(&((HEADER + NDMSG) as u32).to_ne_bytes());
        message[4..6].copy_from_slice(&RTM_GETNEIGH.to_ne_bytes());
        message[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        message[8..12].copy_from_slice(&1u32.to_ne_bytes());
        message
    }

    /// The parts of `bytes`, each with a length (of `prefix` bytes, itself
    /// included) and a type, padded to four bytes.
    fn parts(bytes: &[u8], wide: bool) -> impl Iterator<Item = (u16, &[u8])> {
        let mut at = 0;
        std::iter::from_fn(move || {
            let (len, kind, header) = if wide { (u32_at(bytes, at)? as usize, u16_at(bytes, at + 4)?, HEADER) } else { (u16_at(bytes, at)? as usize, u16_at(bytes, at + 2)?, 4) };
            let payload = bytes.get(at..at.checked_add(len)?)?.get(header..)?;
            at += len.next_multiple_of(4);
            Some((kind, payload))
        })
    }

    pub fn messages(bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
        parts(bytes, true)
    }

    pub fn neighbour(payload: &[u8]) -> Option<Neighbour> {
        let (index, state) = (u32_at(payload, 4)?, u16_at(payload, 8)?);
        if state & NO_CLIENT != 0 {
            return None;
        }
        let (mut address, mut mac) = (None, None);
        for (kind, value) in parts(payload.get(NDMSG..)?, false) {
            match kind {
                NDA_DST => address = <[u8; 4]>::try_from(value).map(IpAddr::from).or_else(|_| <[u8; 16]>::try_from(value).map(IpAddr::from)).ok(),
                NDA_LLADDR => mac = Mac::try_from(value).ok(),
                _ => {}
            }
        }
        Some((index, canonical_ip(address?), mac?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Action, RuleSet, Table};
    use std::cell::{Cell, RefCell};

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn mac(last: u8) -> Mac {
        [2, 0, 0, 0, 0, last]
    }

    fn clients(entries: &[&str]) -> ClientSet {
        let mut set = ClientSet::default();
        for entry in entries {
            assert!(set.add(entry), "{entry}");
        }
        set
    }

    fn limited(key: &str, entries: &[&str]) -> RuleSet {
        RuleSet { key: key.into(), action: Action::Block, group: 0, inline: Table::default(), list: None, clients: Some(clients(entries)), any: true }
    }

    fn listen(interface: &str, ifindex: u32) -> Listen {
        Listen { interface: interface.into(), ifindex, address: "192.0.2.1:53".parse().unwrap() }
    }

    #[test]
    fn a_client_is_written_as_an_address_a_network_or_a_mac() {
        for text in ["192.168.1.9", "192.168.1.0/24", "0.0.0.0/0", "2001:db8::1", "2001:db8::/32", "::/0", "02:00:00:00:00:01", "02-00-00-0A-0b-01"] {
            assert!(ClientSet::default().add(text), "{text}");
        }
        for text in ["", "tv", "192.168.1", "192.168.1.0/33", "192.168.1.0/", "192.168.1.0/+8", "2001:db8::/129", "02:00:00:00:00", "02:00:00:00:00:01:02", "2:0:0:0:0:1", "02:00:00-00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"] {
            assert!(!ClientSet::default().add(text), "{text}");
        }
        // The way some logs write an IPv4 address.
        assert_eq!(Prefix::parse("::ffff:192.168.1.20"), Prefix::parse("192.168.1.20"));
        assert_eq!(Prefix::parse("::ffff:192.168.1.20/120"), Prefix::parse("192.168.1.0/24"));
        assert_eq!(Prefix::parse("::ffff:0:0/96"), Prefix::parse("0.0.0.0/0"));
        assert_eq!(Prefix::parse("::ffff:192.168.1.20/95"), None);
        // A network may be written with an address in it.
        assert_eq!(Prefix::parse("192.168.1.70/27"), Prefix::parse("192.168.1.64/27"));
        let network = Prefix::parse("192.168.1.64/27").unwrap();
        assert!(network.contains(ip("192.168.1.95")) && !network.contains(ip("192.168.1.96")) && !network.contains(ip("::ffff:c0a8:15f")));
        assert!(Prefix::parse("::/0").unwrap().contains(ip("fe80::1")) && !Prefix::parse("::/0").unwrap().contains(ip("10.0.0.1")));
        assert!(Prefix::parse("0.0.0.0/0").unwrap().contains(ip("10.0.0.1")));
    }

    /// The order vpn_core's hook decides in.
    #[test]
    fn a_followed_client_gets_the_group_of_its_mac_then_its_longest_prefix_then_its_interface() {
        let follow = Follow {
            interfaces: vec!["br-lan".into(), "br-guest".into()],
            macs: HashMap::from([(mac(1), 1), (mac(2), 0)]),
            prefixes: [("192.168.1.0/24", 2), ("192.168.1.9", 0), ("2001:db8::/32", 3)].map(|(prefix, group)| (Prefix::parse(prefix).unwrap(), group)).to_vec(),
            places: HashMap::from([("br-guest".to_string(), 4)]),
            unread: false,
        };
        let seen = Instant::now();
        // The first `last` of its other addresses are those it had last.
        let group_of = |interface: &str, address: &str, mac: Option<Mac>, others: &[IpAddr], last: usize| {
            let others: Vec<_> = others.iter().enumerate().map(|(i, address)| (*address, if i < last { seen + TABLE_AGE } else { seen })).collect();
            follow.group(&Client { interface, address: ip(address), mac, others: &others })
        };
        let group = |interface: &str, address: &str, mac: Option<Mac>, others: &[IpAddr]| group_of(interface, address, mac, others, others.len());
        assert_eq!(group("br-lan", "192.168.1.9", Some(mac(1)), &[]), 1);
        assert_eq!(group("br-lan", "192.168.1.8", Some(mac(2)), &[]), 0, "a direct rule ends the search");
        assert_eq!(group("br-lan", "192.168.1.8", Some(mac(3)), &[]), 2);
        assert_eq!(group("br-lan", "192.168.1.9", None, &[]), 0, "the longer prefix is a direct one");
        assert_eq!(group("br-lan", "10.0.0.1", None, &[]), 0);
        assert_eq!(group("br-guest", "10.0.0.1", None, &[]), 4);
        assert_eq!(group("br-guest", "192.168.1.8", None, &[]), 2);
        assert_eq!(group("br-iot", "192.168.1.8", Some(mac(1)), &[]), 0, "nobody is steered there");
        // Over IPv6 a device is also known by its IPv4 address, after its own.
        assert_eq!(group("br-lan", "fd00::8", Some(mac(3)), &[ip("192.168.1.8")]), 2);
        assert_eq!(group("br-lan", "2001:db8::8", Some(mac(3)), &[ip("192.168.1.8")]), 3);
        assert_eq!(group("br-guest", "fd00::8", Some(mac(3)), &[ip("192.168.1.8")]), 2);
        assert_eq!(group("br-lan", "fd00::8", Some(mac(3)), &[ip("192.168.1.9"), ip("192.168.1.8"), ip("192.168.1.9")]), 2, "one of its addresses is steered");
        // As the hook takes the IPv4 connections of each: the direct rule is
        // for .9 alone, and 10.0.0.1 goes by the interface.
        assert_eq!(group("br-guest", "fd00::8", Some(mac(3)), &[ip("192.168.1.9")]), 0);
        assert_eq!(group("br-guest", "fd00::8", Some(mac(3)), &[ip("192.168.1.9"), ip("10.0.0.1")]), 4);
        assert_eq!(group_of("br-guest", "fd00::8", Some(mac(3)), &[ip("10.0.0.1"), ip("192.168.1.9")], 1), 4, "it had .9 before");
        assert_eq!(group_of("br-guest", "fd00::8", Some(mac(3)), &[ip("192.168.1.9"), ip("10.0.0.1")], 1), 0, "it has moved to .9");
        assert_eq!(group("br-guest", "fd00::8", Some(mac(3)), &[]), 4);
        // Over IPv4 by its IPv6 address, after its interface: that one has a
        // say about its IPv4 traffic.
        assert_eq!(group("br-lan", "10.0.0.1", Some(mac(3)), &[ip("fd00::8"), ip("2001:db8::8")]), 3);
        assert_eq!(group("br-guest", "10.0.0.1", Some(mac(3)), &[ip("2001:db8::8")]), 4);
    }

    #[test]
    fn the_view_says_which_limited_rule_sets_apply() {
        let open = RuleSet { clients: None, ..limited("all", &["10.0.0.0/8"]) };
        let rules = Rules::new(vec![limited("a", &["192.168.1.0/24"]), open, limited("b", &["02:00:00:00:00:08"]), limited("c", &["192.168.1.8", "fd00::/8"])]);
        // By key: a, all, b, c.
        let (follow, places) = (Follow::default(), [listen("br-lan", 3)]);
        let reads = Cell::new(0);
        let table = RefCell::new(vec![(3, ip("192.168.1.8"), mac(8)), (3, ip("2001:db8::8"), mac(8)), (4, ip("192.168.1.7"), mac(8))]);
        let read = |_: &[Listen]| {
            reads.set(reads.get() + 1);
            Ok(table.borrow().clone())
        };
        let start = Instant::now();
        let mut views = Views::default();
        assert_eq!(views.of(&rules, &follow, &places, (3, ip("192.168.1.8")), start, &read), View::default(), "not configured for any");
        views.configure(&rules, &follow);
        let mut sets = |address: &str, after: u64| views.of(&rules, &follow, &places, (3, ip(address)), start + Duration::from_millis(after), &read).sets;
        assert_eq!(sets("192.168.1.8", 0), 0b1101);
        assert_eq!(sets("::ffff:192.168.1.8", 0), 0b1101);
        assert_eq!(sets("2001:db8::8", 0), 0b1101, "the same device over IPv6");
        assert_eq!(reads.get(), 1, "one table for all of them");
        assert_eq!(sets("192.168.1.7", 10), 0b0001, "that MAC is on another interface");
        assert_eq!(sets("10.0.0.1", 20), 0);
        assert_eq!(reads.get(), 3, "each might have come since");

        // One that was not in the table is looked for again soon, one that
        // was only when the table is old.
        table.borrow_mut().push((3, ip("192.168.1.7"), mac(8)));
        assert_eq!(sets("192.168.1.7", 100), 0b0001);
        assert_eq!(sets("192.168.1.8", 5000), 0b1101);
        assert_eq!(reads.get(), 3);
        assert_eq!(sets("192.168.1.7", 5000), 0b0101);
        assert_eq!(reads.get(), 4);
        table.borrow_mut().clear();
        assert_eq!(sets("192.168.1.7", 14_000), 0b0101);
        assert_eq!(sets("192.168.1.7", 15_000), 0b0101, "the kernel has forgotten it, and nobody else has it");
        assert_eq!(reads.get(), 5);
        table.borrow_mut().push((3, ip("192.168.1.7"), mac(9)));
        assert_eq!(sets("192.168.1.7", 25_000), 0b0001, "the address has changed hands");
        assert_eq!(reads.get(), 6);
    }

    /// Nothing is known of whom vpn_core steers.
    #[test]
    fn nobody_is_answered_by_the_default_uplink_while_the_steering_is_unread() {
        let rules = Rules::new(vec![limited("a", &["192.168.1.8"])]);
        let follow = Follow { interfaces: vec!["br-lan".into()], unread: true, ..Follow::default() };
        let places = [listen("br-lan", 3), listen("br-iot", 4)];
        let mut views = Views::default();
        views.configure(&rules, &follow);
        let mut view = |index: u32, address: &str| views.of(&rules, &follow, &places, (index, ip(address)), Instant::now(), &|_: &[Listen]| Ok(Vec::new()));
        assert_eq!(view(3, "192.168.1.8"), View { sets: 1, group: UNDECIDED });
        assert_eq!(view(3, "192.168.1.9"), View { sets: 0, group: UNDECIDED });
        assert_eq!(view(4, "192.168.1.9"), View::default(), "not listened on for it");
    }

    /// A device that joins asks from one new address after the other.
    #[test]
    fn a_client_that_has_just_come_is_known_by_its_first_query() {
        let rules = Rules::new(vec![limited("a", &["02:00:00:00:00:08"]), limited("b", &["192.168.1.8"])]);
        let (follow, places) = (Follow::default(), [listen("br-lan", 3)]);
        let table = RefCell::new(vec![(3, ip("fe80::8"), mac(8))]);
        let reads = Cell::new(0);
        let read = |_: &[Listen]| {
            reads.set(reads.get() + 1);
            Ok(table.borrow().clone())
        };
        let start = Instant::now();
        let mut views = Views::default();
        views.configure(&rules, &follow);
        let mut sets = |address: &str, after: u64| views.of(&rules, &follow, &places, (3, ip(address)), start + Duration::from_millis(after), &read).sets;
        assert_eq!(sets("fe80::8", 0), 0b01);
        table.borrow_mut().push((3, ip("2001:db8::8"), mac(8)));
        assert_eq!(sets("2001:db8::8", 20), 0b01);
        // Its IPv4 address comes last, and its IPv6 queries are known by it.
        table.borrow_mut().push((3, ip("192.168.1.8"), mac(8)));
        assert_eq!(sets("192.168.1.8", 40), 0b11);
        assert_eq!(sets("2001:db8::8", 40), 0b11);
        assert_eq!(reads.get(), 3);
        assert_eq!((sets("192.168.1.8", 9000), sets("2001:db8::8", 9000), sets("fe80::8", 9000), reads.get()), (0b11, 0b11, 0b11, 3));
    }

    #[test]
    fn the_neighbour_table_is_read_only_for_a_mac() {
        let follow = Follow::default();
        let places = [listen("br-lan", 3)];
        let reads = Cell::new(0);
        let read = |_: &[Listen]| {
            reads.set(reads.get() + 1);
            Err(io::Error::other("no table"))
        };
        let mut views = Views::default();
        let by_address = Rules::new(vec![limited("a", &["192.168.1.0/24"])]);
        views.configure(&by_address, &follow);
        assert_eq!(views.of(&by_address, &follow, &places, (3, ip("192.168.1.8")), Instant::now(), &read).sets, 1);
        assert_eq!(reads.get(), 0);
        // An IPv6 client may be the one with that address.
        assert_eq!(views.of(&by_address, &follow, &places, (3, ip("fd00::8")), Instant::now(), &read).sets, 0);
        assert_eq!(reads.get(), 1);
        assert_eq!(views.trouble.take().as_deref(), Some("no table"));
        // The same trouble is told once.
        views.configure(&by_address, &follow);
        views.of(&by_address, &follow, &places, (3, ip("fd00::8")), Instant::now(), &read);
        assert_eq!((reads.get(), views.trouble.take()), (2, None));
    }

    #[test]
    fn a_table_that_takes_long_to_read_is_read_less_often() {
        let start = Instant::now();
        let after = |ms: u64| start + Duration::from_millis(ms);
        let table = |debt: u64| Neighbours { read: Some(start), debt: Duration::from_millis(debt), ..Neighbours::default() };
        assert!(table(49).may_be_read(start), "a few at once are no trouble");
        assert!(!table(70).may_be_read(after(200)));
        assert!(table(70).may_be_read(after(210)));
        assert_eq!(table(70).debt(after(200)), READ_BURST);
        assert!(!table(0).is_old(after(9_999)) && table(0).is_old(after(10_000)));
        assert!(Neighbours::default().is_old(start) && Neighbours::default().may_be_read(start));
    }

    fn followed(prefixes: &[(&str, u16)], macs: &[(Mac, u16)]) -> Follow {
        Follow {
            interfaces: vec!["br-lan".into()],
            macs: macs.iter().copied().collect(),
            prefixes: prefixes.iter().map(|(prefix, group)| (Prefix::parse(prefix).unwrap(), *group)).collect(),
            places: HashMap::new(),
            ..Follow::default()
        }
    }

    /// Not to know a client is not to know that it is not steered.
    #[test]
    fn a_client_that_cannot_be_told_from_a_steered_one_gets_no_group() {
        let (rules, follow) = (Rules::new(vec![limited("a", &["192.168.1.0/24"])]), followed(&[("192.168.1.20", 2)], &[(mac(8), 1)]));
        let places = [listen("br-lan", 3), listen("br-iot", 4)];
        let table: RefCell<Option<Vec<Neighbour>>> = RefCell::new(None);
        let read = |_: &[Listen]| table.borrow().clone().ok_or_else(|| io::Error::other("no table"));
        let start = Instant::now();
        let mut views = Views::default();
        views.configure(&rules, &follow);
        let mut view = |index: u32, address: &str, after: u64| views.of(&rules, &follow, &places, (index, ip(address)), start + Duration::from_millis(after), &read);
        assert_eq!(view(3, "192.168.1.8", 0), View { sets: 1, group: UNDECIDED }, "what goes by its address holds");
        assert_eq!(view(4, "192.168.1.8", 0).group, 0, "nobody is steered there");
        assert_eq!(view(5, "192.168.1.8", 0).group, UNDECIDED, "an interface no longer listened on");
        // The next query looks again, and then an unknown one is not steered.
        *table.borrow_mut() = Some(vec![(3, ip("192.168.1.8"), mac(8))]);
        assert_eq!((view(3, "192.168.1.8", 1).group, view(3, "192.168.1.9", 1).group), (1, 0));
        // Who was looked for lately stays what it was found to be.
        *table.borrow_mut() = None;
        assert_eq!((view(3, "192.168.1.8", 5000).group, view(3, "192.168.1.9", 5000).group), (1, 0));
        assert_eq!(view(3, "192.168.1.9", 20_000).group, UNDECIDED);
        assert_eq!(view(3, "192.168.1.8", 20_000).group, 1, "the table read last still has it");
        assert_eq!(views.error(), "no table");
        views.configure(&Rules::default(), &Follow::default());
        assert_eq!(views.error(), "", "nobody asks for it any more");
    }

    #[test]
    fn devices_that_come_one_right_after_the_other_are_all_looked_for() {
        let (rules, follow) = (Rules::default(), followed(&[], &[(mac(1), 1), (mac(2), 1), (mac(3), 1)]));
        let places = [listen("br-lan", 3)];
        let table = RefCell::new(Vec::new());
        let read = |_: &[Listen]| Ok(table.borrow().clone());
        let now = Instant::now();
        let mut views = Views::default();
        views.configure(&rules, &follow);
        for last in 1..=3 {
            // Each has the router's MAC address before it asks.
            let address = ip(&format!("192.168.1.{last}"));
            table.borrow_mut().push((3, address, mac(last)));
            assert_eq!(views.of(&rules, &follow, &places, (3, address), now, &read).group, 1, "{address}");
        }
    }

    /// A phone that slept: the kernel has its IPv6 address and not yet its
    /// IPv4 one again.
    #[test]
    fn a_device_keeps_the_address_the_kernel_forgot_until_another_device_has_it() {
        let (rules, follow) = (Rules::default(), followed(&[("192.168.1.20", 1), ("192.168.1.21", 2), ("2001:db8:1::/64", 3)], &[]));
        let places = [listen("br-lan", 3)];
        let table = RefCell::new(Vec::new());
        let read = |_: &[Listen]| Ok(table.borrow().clone());
        let start = Instant::now();
        let mut views = Views::default();
        views.configure(&rules, &follow);
        // Every step at a time when the table is read anew.
        let mut step = 0;
        let mut group = |entries: &[(&str, u8)], address: &str| {
            step += 1;
            *table.borrow_mut() = entries.iter().map(|(address, last)| (3, ip(address), mac(*last))).collect();
            views.of(&rules, &follow, &places, (3, ip(address)), start + TABLE_AGE * step, &read).group
        };
        assert_eq!(group(&[("fe80::8", 8)], "fe80::8"), 0);
        assert_eq!(group(&[("fe80::8", 8), ("192.168.1.20", 8)], "fe80::8"), 1);
        assert_eq!(group(&[("fe80::8", 8)], "fe80::8"), 1, "forgotten by the kernel");
        assert_eq!(group(&[("fe80::8", 8), ("192.168.1.99", 8)], "fe80::8"), 1, "it has another one as well");
        assert_eq!(group(&[("fe80::8", 8), ("192.168.1.21", 8)], "fe80::8"), 2, "what the kernel has goes first");
        assert_eq!(group(&[("fe80::8", 8), ("192.168.1.20", 9), ("192.168.1.21", 9)], "fe80::8"), 0, "another device has them");
        // The other way round, for a rule about its IPv6 address, while its
        // temporary addresses come and go.
        assert_eq!(group(&[("192.168.1.8", 8), ("2001:db8:1::8", 8)], "192.168.1.8"), 3);
        assert_eq!(group(&[("192.168.1.8", 8)], "192.168.1.8"), 3);
        for last in 1..MAX_ADDRESSES {
            assert_eq!(group(&[("192.168.1.8", 8), (&format!("2001:db8:2::{last}"), 8)], "192.168.1.8"), 3, "{last}");
        }
        assert_eq!(group(&[("192.168.1.8", 8), ("2001:db8:2::ff", 8)], "192.168.1.8"), 0, "only the latest are kept");
    }

    #[test]
    fn a_device_that_moved_to_another_address_loses_the_old_one_in_the_end() {
        let (rules, follow) = (Rules::default(), followed(&[("192.168.1.20", 1)], &[(mac(9), 2)]));
        let places = [listen("br-lan", 3)];
        let table = RefCell::new(Vec::new());
        let read = |_: &[Listen]| Ok(table.borrow().clone());
        let start = Instant::now();
        let mut views = Views::default();
        views.configure(&rules, &follow);
        let mut group = |entries: &[(&str, u8)], address: &str, minutes: u64| {
            *table.borrow_mut() = entries.iter().map(|(address, last)| (3, ip(address), mac(*last))).collect();
            views.of(&rules, &follow, &places, (3, ip(address)), start + Duration::from_secs(minutes * 60), &read).group
        };
        assert_eq!(group(&[("fe80::8", 8), ("192.168.1.20", 8)], "fe80::8", 0), 1);
        assert_eq!(group(&[("fe80::8", 8), ("192.168.1.30", 8)], "fe80::8", 30), 1);
        assert_eq!(group(&[("fe80::8", 8), ("192.168.1.30", 8)], "fe80::8", 61), 0);
        // Without another one it stays: it is the best there is to know.
        assert_eq!(group(&[("fe80::8", 8), ("192.168.1.20", 8)], "fe80::8", 70), 1);
        assert_eq!(group(&[("fe80::8", 8)], "fe80::8", 2000), 1);
        // The device's own address: known by its MAC when it asks again.
        assert_eq!(group(&[("192.168.1.9", 9)], "192.168.1.9", 2010), 2);
        assert_eq!(group(&[], "192.168.1.9", 4000), 2, "at its first query");
        assert_eq!(group(&[("192.168.1.9", 8)], "192.168.1.9", 4010), 0, "another device has it");
    }

    /// Its link-local address says nothing about the others.
    #[test]
    fn a_device_keeps_its_ipv6_addresses() {
        let (rules, follow) = (Rules::default(), followed(&[("2001:db8::8", 1)], &[]));
        let places = [listen("br-lan", 3)];
        let table = RefCell::new(Vec::new());
        let read = |_: &[Listen]| Ok(table.borrow().clone());
        let start = Instant::now();
        let mut views = Views::default();
        views.configure(&rules, &follow);
        let mut group = |addresses: &[&str], hours: u64| {
            *table.borrow_mut() = addresses.iter().map(|address| (3, ip(address), mac(8))).collect();
            views.of(&rules, &follow, &places, (3, ip("192.168.1.8")), start + Duration::from_secs(hours * 3600), &read).group
        };
        assert_eq!(group(&["192.168.1.8", "fe80::8", "2001:db8::8"], 0), 1);
        assert_eq!(group(&["192.168.1.8", "fe80::8"], 12), 1);
    }

    #[test]
    fn the_addresses_kept_are_bounded() {
        let mut neighbours = Neighbours::default();
        let table = |net: u8| (0..MAX_NEIGHBOURS as u32 + 5).map(|n| (3, IpAddr::from(Ipv4Addr::from_bits(u32::from(net) << 24 | n)), [2, 0, 0, 0, (n >> 8) as u8, n as u8])).collect::<Vec<_>>();
        let now = Instant::now();
        let kept = |neighbours: &Neighbours| (neighbours.devices.values().map(Vec::len).sum::<usize>(), neighbours.macs.len() + neighbours.forgotten.len());
        neighbours.fill(table(10), now);
        neighbours.fill(table(11), now);
        neighbours.fill(table(12)[..10].to_vec(), now);
        assert_eq!(kept(&neighbours), (MAX_NEIGHBOURS, MAX_NEIGHBOURS));
        neighbours.fill(Vec::new(), now);
        assert_eq!(kept(&neighbours), (MAX_NEIGHBOURS, MAX_NEIGHBOURS));
    }

    #[test]
    fn neighbours_are_read_from_netlink_messages() {
        fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
            let mut out = [((value.len() + 4) as u16).to_ne_bytes(), kind.to_ne_bytes()].concat();
            out.extend_from_slice(value);
            out.resize(out.len().next_multiple_of(4), 0);
            out
        }
        fn message(kind: u16, payload: &[u8]) -> Vec<u8> {
            let mut out = ((payload.len() + 16) as u32).to_ne_bytes().to_vec();
            out.extend_from_slice(&kind.to_ne_bytes());
            out.resize(16, 0);
            out.extend_from_slice(payload);
            out
        }
        let entry = |index: u32, state: u16, attributes: &[Vec<u8>]| {
            let mut payload = vec![2, 0, 0, 0];
            payload.extend_from_slice(&index.to_ne_bytes());
            payload.extend_from_slice(&state.to_ne_bytes());
            payload.extend_from_slice(&[0, 1]);
            payload.extend(attributes.concat());
            message(netlink::RTM_NEWNEIGH, &payload)
        };
        let v4 = attribute(1, &[192, 168, 1, 8]);
        let v6 = attribute(1, &"2001:db8::8".parse::<Ipv6Addr>().unwrap().octets());
        let lladdr = attribute(2, &mac(8));
        let bytes = [
            entry(3, 0x04, &[v4.clone(), lladdr.clone(), attribute(3, &[0; 16])]),
            entry(4, 0x02, &[lladdr.clone(), v6]),
            // Not resolved, a multicast address, without a MAC, not Ethernet.
            entry(3, 0x20, &[v4.clone(), lladdr.clone()]),
            entry(3, 0x40, &[v4.clone(), lladdr]),
            entry(3, 0x04, std::slice::from_ref(&v4)),
            entry(3, 0x04, &[v4, attribute(2, &[1, 2, 3, 4])]),
            message(3, &[0; 4]),
        ]
        .concat();
        let messages: Vec<(u16, &[u8])> = netlink::messages(&bytes).collect();
        assert_eq!(messages.len(), 7);
        assert_eq!(messages[6].0, 3);
        let found: Vec<Neighbour> = messages.iter().filter(|(kind, _)| *kind == netlink::RTM_NEWNEIGH).filter_map(|(_, payload)| netlink::neighbour(payload)).collect();
        assert_eq!(found, [(3, ip("192.168.1.8"), mac(8)), (4, ip("2001:db8::8"), mac(8))]);
        // A cut or nonsensical message ends the walk.
        assert_eq!(netlink::messages(&bytes[..40]).count(), 0);
        assert_eq!(netlink::messages(&[0; 32]).count(), 0);
        assert_eq!(netlink::request().len(), 28);
    }

    /// The real table, which every Linux host lets anyone read.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernels_neighbour_table_can_be_read() {
        neighbours(&[listen("lo", 1)]).unwrap();
    }
}
