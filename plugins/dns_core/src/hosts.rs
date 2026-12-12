//! Local names: the answers this server gives itself.
//!
//! A name in the table is never forwarded. A query for a type the name has
//! nothing of gets an empty answer, so local names do not leak upstream.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::wire::{self, LocalData, TYPE_A, TYPE_AAAA, TYPE_PTR};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Addresses {
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
}

impl Addresses {
    fn add(&mut self, address: IpAddr) {
        match address {
            IpAddr::V4(v4) if !self.v4.contains(&v4) => self.v4.push(v4),
            IpAddr::V6(v6) if !self.v6.contains(&v6) => self.v6.push(v6),
            _ => {}
        }
    }
}

/// Names are in lowercase wire form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hosts {
    exact: HashMap<Vec<u8>, Addresses>,
    /// By the suffix after `*.`: every name under the suffix, not the
    /// suffix itself.
    wildcard: HashMap<Vec<u8>, Addresses>,
    reverse: HashMap<IpAddr, Vec<u8>>,
}

impl Hosts {
    /// Names and wildcards in the table.
    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcard.len()
    }

    /// Adds `name` (`nas.lan`, or `*.dev.lan` for every name under
    /// `dev.lan`) with its addresses. Several entries for one name add up.
    pub fn add(&mut self, name: &str, addresses: &[IpAddr]) -> Result<(), String> {
        let name = name.trim();
        if addresses.is_empty() {
            return Err(format!("{name}: no address"));
        }
        if let Some(suffix) = name.strip_prefix("*.") {
            let suffix = wire::name_from_text(suffix).filter(|suffix| suffix.len() > 1).ok_or_else(|| format!("{name}: not a valid wildcard name"))?;
            let entry = self.wildcard.entry(suffix).or_default();
            addresses.iter().for_each(|address| entry.add(*address));
            return Ok(());
        }
        let wire_name = wire::name_from_text(name).filter(|wire_name| wire_name.len() > 1).ok_or_else(|| format!("{name}: not a valid host name"))?;
        for address in addresses {
            // The first name given for an address is the one its reverse
            // lookup answers with.
            self.reverse.entry(*address).or_insert_with(|| wire_name.clone());
        }
        let entry = self.exact.entry(wire_name).or_default();
        addresses.iter().for_each(|address| entry.add(*address));
        Ok(())
    }

    fn addresses(&self, name: &[u8]) -> Option<&Addresses> {
        if let Some(found) = self.exact.get(name) {
            return Some(found);
        }
        if self.wildcard.is_empty() {
            return None;
        }
        // The longest suffix wins: walk from the name's first label on.
        let mut at = 0;
        while let Some(&len) = name.get(at) {
            if len == 0 {
                break;
            }
            at += 1 + len as usize;
            if let Some(found) = self.wildcard.get(name.get(at..)?) {
                return Some(found);
            }
        }
        None
    }

    /// What the table answers a class IN query for `name` with; `None`
    /// when the query is not about a local name.
    pub fn answer(&self, name: &[u8], qtype: u16) -> Option<LocalData<'_>> {
        if qtype == TYPE_PTR && !self.reverse.is_empty() {
            if let Some(found) = wire::reverse_address(name).and_then(|address| self.reverse.get(&address)) {
                return Some(LocalData::Ptr(found));
            }
        }
        let found = self.addresses(name)?;
        Some(match qtype {
            TYPE_A if !found.v4.is_empty() => LocalData::A(&found.v4),
            TYPE_AAAA if !found.v6.is_empty() => LocalData::Aaaa(&found.v6),
            _ => LocalData::Empty,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::name_from_text;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn name(text: &str) -> Vec<u8> {
        name_from_text(text).unwrap()
    }

    fn describe(data: Option<LocalData>) -> String {
        match data {
            None => "forward".to_string(),
            Some(LocalData::Empty) => "empty".to_string(),
            Some(LocalData::A(addresses)) => format!("{addresses:?}"),
            Some(LocalData::Aaaa(addresses)) => format!("{addresses:?}"),
            Some(LocalData::Ptr(target)) => wire::name_text(target, 0).unwrap(),
        }
    }

    fn table() -> Hosts {
        let mut hosts = Hosts::default();
        hosts.add("NAS.lan", &[ip("192.168.1.10"), ip("fd00::10")]).unwrap();
        hosts.add("nas.lan.", &[ip("192.168.1.11"), ip("192.168.1.10")]).unwrap();
        hosts.add("printer.lan", &[ip("192.168.1.20")]).unwrap();
        hosts.add("alias.lan", &[ip("192.168.1.10")]).unwrap();
        hosts.add("*.dev.lan", &[ip("192.168.1.30")]).unwrap();
        hosts.add("*.api.dev.lan", &[ip("192.168.1.31")]).unwrap();
        hosts
    }

    #[test]
    fn names_answer_with_their_addresses_whatever_the_case() {
        let hosts = table();
        assert_eq!(hosts.len(), 5);
        assert_eq!(describe(hosts.answer(&name("nas.lan"), TYPE_A)), "[192.168.1.10, 192.168.1.11]");
        assert_eq!(describe(hosts.answer(&name("nas.lan"), TYPE_AAAA)), "[fd00::10]");
        assert_eq!(describe(hosts.answer(&name("printer.lan"), TYPE_A)), "[192.168.1.20]");
    }

    #[test]
    fn a_local_name_is_never_forwarded() {
        let hosts = table();
        assert_eq!(describe(hosts.answer(&name("printer.lan"), TYPE_AAAA)), "empty", "no address of that family");
        assert_eq!(describe(hosts.answer(&name("nas.lan"), wire::TYPE_MX)), "empty");
        assert_eq!(describe(hosts.answer(&name("other.lan"), TYPE_A)), "forward");
        assert_eq!(describe(hosts.answer(&name("lan"), TYPE_A)), "forward");
        assert_eq!(describe(Hosts::default().answer(&name("nas.lan"), TYPE_A)), "forward");
    }

    #[test]
    fn a_wildcard_covers_the_names_under_it_and_the_longest_wins() {
        let hosts = table();
        assert_eq!(describe(hosts.answer(&name("a.dev.lan"), TYPE_A)), "[192.168.1.30]");
        assert_eq!(describe(hosts.answer(&name("x.y.dev.lan"), TYPE_A)), "[192.168.1.30]");
        assert_eq!(describe(hosts.answer(&name("v1.api.dev.lan"), TYPE_A)), "[192.168.1.31]");
        assert_eq!(describe(hosts.answer(&name("api.dev.lan"), TYPE_A)), "[192.168.1.30]", "under dev.lan, not under api.dev.lan");
        assert_eq!(describe(hosts.answer(&name("dev.lan"), TYPE_A)), "forward", "the suffix itself is not covered");
        assert_eq!(describe(hosts.answer(&name("a.dev.lan"), TYPE_AAAA)), "empty");
    }

    #[test]
    fn reverse_lookups_answer_with_the_first_name_of_an_address() {
        let hosts = table();
        assert_eq!(describe(hosts.answer(&name("10.1.168.192.in-addr.arpa"), TYPE_PTR)), "nas.lan");
        assert_eq!(describe(hosts.answer(&name("20.1.168.192.in-addr.arpa"), TYPE_PTR)), "printer.lan");
        assert_eq!(describe(hosts.answer(&name("30.1.168.192.in-addr.arpa"), TYPE_PTR)), "forward", "wildcards have no reverse name");
        assert_eq!(describe(hosts.answer(&name("99.1.168.192.in-addr.arpa"), TYPE_PTR)), "forward");
        assert_eq!(describe(hosts.answer(&name("10.1.168.192.in-addr.arpa"), TYPE_A)), "forward");
    }

    #[test]
    fn entries_that_make_no_sense_are_refused() {
        let mut hosts = Hosts::default();
        for bad in ["", ".", "*", "*.", "a b.lan", "*.*.lan", "nas..lan"] {
            assert!(hosts.add(bad, &[ip("192.168.1.1")]).is_err(), "{bad:?}");
        }
        assert_eq!(hosts.add("nas.lan", &[]).unwrap_err(), "nas.lan: no address");
        assert_eq!(hosts.len(), 0);
    }
}
