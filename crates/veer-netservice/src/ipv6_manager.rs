//! Port of internal/netservice/ipv6_manager_linux.go: the router
//! advertisers and DHCPv6 servers of the IPv6 assignments, one each per
//! target interface.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use crate::dhcpv6::IPv6DHCPv6Server;
use crate::router_advertisement::{IPv6RouterAdvertiser, Stale};
use crate::types::{DHCPv6Config, IPv6RuntimeCounter, RAConfig};

#[derive(Default)]
struct Services {
    advertisers: HashMap<String, Arc<IPv6RouterAdvertiser>>,
    /// Per interface, what a stopped advertiser advertised. While a PPPoE WAN
    /// redials, the LAN assignment and its advertiser go away; the new
    /// delegated prefix comes back as a new advertiser, which must deprecate
    /// the old one for the hosts that did not hear the last word of the
    /// stopped one.
    stale: HashMap<String, Stale>,
    dhcpv6: HashMap<String, Arc<IPv6DHCPv6Server>>,
}

/// Go `IPv6Manager`.
#[derive(Default)]
pub struct IPv6Manager {
    services: Mutex<Services>,
}

fn ra_log_suffix(config: &RAConfig) -> String {
    format!(
        "(managed={} prefixes=[{}] routes=[{}] dns=[{}])",
        config.managed,
        config.prefixes.join(" "),
        config.routes.join(" "),
        config.dns_servers.join(" ")
    )
}

impl IPv6Manager {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Services> {
        self.services.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts the interface's advertiser, or applies config to it.
    pub fn ensure_ra(&self, config: &RAConfig) -> anyhow::Result<()> {
        let mut services = self.lock();
        if let Some(advertiser) = services.advertisers.get(&config.target_interface).cloned() {
            drop(services);
            if advertiser.update(config) {
                veer_gocompat::log::printf!(
                    "network service: router advertisement updated on {} {}",
                    config.target_interface,
                    ra_log_suffix(config)
                );
            }
            return Ok(());
        }
        let advertiser = Arc::new(IPv6RouterAdvertiser::new(config));
        if let Some(stale) = services.stale.remove(&config.target_interface) {
            advertiser.adopt_stale(&stale, Instant::now());
        }
        services.advertisers.insert(config.target_interface.clone(), advertiser.clone());
        advertiser.start();
        drop(services);
        veer_gocompat::log::printf!(
            "network service: router advertisement enabled on {} {}",
            config.target_interface,
            ra_log_suffix(config)
        );
        Ok(())
    }

    /// Stops the interface's advertiser for good: it takes back what it
    /// advertised, and so does the next advertiser on the interface.
    pub fn delete_ra(&self, target_interface: &str) -> anyhow::Result<()> {
        let advertiser = {
            let mut services = self.lock();
            let advertiser = services.advertisers.remove(target_interface);
            let now = Instant::now();
            let nothing = RAConfig::default();
            services.stale.retain(|_, stale| {
                *stale = stale.retire(&nothing, &nothing, now);
                !stale.is_empty()
            });
            if let Some(advertiser) = &advertiser {
                let stale = advertiser.stale_on_stop(now);
                if !stale.is_empty() {
                    services.stale.insert(target_interface.to_string(), stale);
                }
            }
            advertiser
        };
        if let Some(advertiser) = advertiser {
            advertiser.stop(true);
        }
        Ok(())
    }

    /// Starts the interface's DHCPv6 server, or applies config to it.
    pub fn ensure_dhcpv6(&self, config: &DHCPv6Config) -> anyhow::Result<()> {
        let mut services = self.lock();
        let log_suffix =
            || format!("(addresses=[{}] dns=[{}])", config.addresses.join(" "), config.dns_servers.join(" "));
        if let Some(server) = services.dhcpv6.get(&config.target_interface).cloned() {
            drop(services);
            if server.update(config) {
                veer_gocompat::log::printf!("network service: dhcpv6 updated on {} {}", config.target_interface, log_suffix());
            }
            return Ok(());
        }
        let server = Arc::new(IPv6DHCPv6Server::new(config));
        services.dhcpv6.insert(config.target_interface.clone(), server.clone());
        server.start();
        drop(services);
        veer_gocompat::log::printf!("network service: dhcpv6 enabled on {} {}", config.target_interface, log_suffix());
        Ok(())
    }

    pub fn delete_dhcpv6(&self, target_interface: &str) -> anyhow::Result<()> {
        let server = self.lock().dhcpv6.remove(target_interface);
        if let Some(server) = server {
            server.stop();
        }
        Ok(())
    }

    /// Each target interface's counters and statuses.
    pub fn snapshot(&self) -> HashMap<String, IPv6RuntimeCounter> {
        let (advertisers, servers): (Vec<_>, Vec<_>) = {
            let services = self.lock();
            (
                services.advertisers.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                services.dhcpv6.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            )
        };
        let mut counters: HashMap<String, IPv6RuntimeCounter> = HashMap::new();
        for (target, advertiser) in advertisers {
            let status = advertiser.snapshot_status();
            let counter = counters.entry(target).or_default();
            counter.ra_advertisement_count = status.send_count;
            counter.ra_status = status.status;
            counter.ra_status_detail = status.detail;
        }
        for (target, server) in servers {
            let status = server.snapshot_status();
            let counter = counters.entry(target).or_default();
            counter.dhcpv6_reply_count = status.reply_count;
            counter.dhcpv6_status = status.status;
            counter.dhcpv6_status_detail = status.detail;
        }
        counters
    }

    /// Stops the servers without a word to the hosts: another process may
    /// carry on.
    pub fn close(&self) -> anyhow::Result<()> {
        let services = std::mem::take(&mut *self.lock());
        for advertiser in services.advertisers.into_values() {
            advertiser.stop(false);
        }
        for server in services.dhcpv6.into_values() {
            server.stop();
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn advertiser(&self, target: &str) -> Option<Arc<IPv6RouterAdvertiser>> {
        self.lock().advertisers.get(target).cloned()
    }

    #[cfg(test)]
    pub(crate) fn dhcpv6_server(&self, target: &str) -> Option<Arc<IPv6DHCPv6Server>> {
        self.lock().dhcpv6.get(target).cloned()
    }

    #[cfg(test)]
    pub(crate) fn insert_for_test(&self, advertiser: Option<Arc<IPv6RouterAdvertiser>>, server: Option<Arc<IPv6DHCPv6Server>>) {
        let mut services = self.lock();
        if let Some(advertiser) = advertiser {
            let target = advertiser.snapshot().target_interface;
            services.advertisers.insert(target, advertiser);
        }
        if let Some(server) = server {
            let target = server.snapshot().target_interface;
            services.dhcpv6.insert(target, server);
        }
    }
}
