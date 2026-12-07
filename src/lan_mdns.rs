//! LAN discovery over mDNS / DNS-SD (RFC 6762 / RFC 6763).
//!
//! This complements the UDP broadcast discovery in `lan.rs`. Broadcast does not
//! cross networks that filter `255.255.255.255` (many Wi-Fi access points with
//! client isolation, some VPN/virtual adapters, routed segments with an mDNS
//! reflector), while mDNS multicast is widely supported and can be inspected with
//! standard tools (`dns-sd -B _rustdesk._tcp`, `avahi-browse _rustdesk._tcp`).
//!
//! Every installed instance advertises a `_rustdesk._tcp.local.` service whose
//! instance name is the RustDesk ID. The TXT record carries:
//!
//! * `id`       RustDesk ID
//! * `hostname` machine host name
//! * `username` active user name
//! * `platform` OS platform
//! * `ip_mac`   `ip=mac` pairs separated by `;`, used for Wake-on-LAN
//!
//! Advertising follows the existing `enable-lan-discovery` option, so turning
//! LAN discovery off in the settings stops both broadcast replies and mDNS.

use hbb_common::{
    allow_err,
    config::{self, Config},
    log, throttled_log,
    tokio::sync::mpsc::UnboundedSender,
    ResultType,
};
use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub const SERVICE_TYPE: &str = "_rustdesk._tcp.local.";

/// How long a `discover()` call listens for mDNS answers. Matches the
/// 3-second window of the broadcast discovery.
const BROWSE_DURATION: Duration = Duration::from_secs(3);
/// How often the advertiser checks whether the option or its data changed.
const ADVERTISE_CHECK_INTERVAL: Duration = Duration::from_secs(10);
/// A single TXT entry is limited to 255 bytes on the wire (key included).
const MAX_TXT_VALUE_LEN: usize = 240;
/// Upper bound for strings coming from untrusted peers.
const MAX_PEER_FIELD_LEN: usize = 128;

fn is_lan_discovery_enabled() -> bool {
    config::option2bool(
        "enable-lan-discovery",
        &Config::get_option("enable-lan-discovery"),
    )
}

/// The data that, when changed, requires the service to be re-registered.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Advertisement {
    id: String,
    hostname: String,
    username: String,
    platform: String,
    ip_mac: String,
    port: u16,
}

impl Advertisement {
    fn current() -> Self {
        let mut hostname = crate::whoami_hostname();
        // The default hostname is "localhost" which is a bit confusing
        if hostname == "localhost" {
            hostname = "unknown".to_owned();
        }
        Self {
            id: Config::get_id(),
            hostname,
            username: crate::platform::get_active_username(),
            platform: hbb_common::whoami::platform().to_string(),
            ip_mac: local_ip_mac(),
            port: u16::try_from(crate::rendezvous_mediator::get_direct_port()).unwrap_or(0),
        }
    }

    fn to_service_info(&self) -> ResultType<ServiceInfo> {
        // Use a dedicated host name instead of the OS one, so we never fight with
        // the system mDNS responder (Bonjour, Avahi, Windows) over `<host>.local.`.
        let host_name = format!("rustdesk-{}.local.", sanitize_label(&self.id));
        let properties = [
            ("id", self.id.as_str()),
            ("hostname", truncate(&self.hostname, MAX_TXT_VALUE_LEN)),
            ("username", truncate(&self.username, MAX_TXT_VALUE_LEN)),
            ("platform", truncate(&self.platform, MAX_TXT_VALUE_LEN)),
            ("ip_mac", truncate(&self.ip_mac, MAX_TXT_VALUE_LEN)),
        ];
        let info = ServiceInfo::new(
            SERVICE_TYPE,
            &self.id,
            &host_name,
            "",
            self.port,
            &properties[..],
        )?
        .enable_addr_auto();
        Ok(info)
    }
}

/// Keeps a `_rustdesk._tcp` service registered while LAN discovery is enabled.
/// Runs forever; call it from a dedicated thread.
pub(crate) fn start_advertising() -> ResultType<()> {
    let daemon = ServiceDaemon::new()?;
    log::info!("mDNS LAN discovery advertiser started");
    // What we last tried to publish, and the fullname if it was registered.
    let mut published: Option<Advertisement> = None;
    let mut registered_fullname: Option<String> = None;
    loop {
        let desired = is_lan_discovery_enabled().then(Advertisement::current);
        if desired != published {
            if let Some(fullname) = registered_fullname.take() {
                allow_err!(daemon.unregister(&fullname));
                log::info!("mDNS service unregistered: {fullname}");
            }
            if let Some(adv) = desired.as_ref() {
                if adv.id.is_empty() {
                    throttled_log!(
                        Duration::from_secs(300),
                        debug,
                        "mDNS advertising postponed: no RustDesk ID yet"
                    );
                    std::thread::sleep(ADVERTISE_CHECK_INTERVAL);
                    continue;
                }
                match adv.to_service_info().and_then(|info| {
                    let fullname = info.get_fullname().to_owned();
                    daemon.register(info)?;
                    Ok(fullname)
                }) {
                    Ok(fullname) => {
                        log::info!("mDNS service registered: {fullname}");
                        registered_fullname = Some(fullname);
                    }
                    // Not retried until the advertisement changes, so this logs once per change.
                    Err(err) => log::error!("Failed to register mDNS service: {err}"),
                }
            }
            published = desired;
        }
        std::thread::sleep(ADVERTISE_CHECK_INTERVAL);
    }
}

/// Browses `_rustdesk._tcp` for [`BROWSE_DURATION`] and forwards every resolved
/// peer to `tx`. Blocking; call it from a dedicated thread.
pub(crate) fn browse(tx: UnboundedSender<config::DiscoveryPeer>) -> ResultType<()> {
    let daemon = ServiceDaemon::new()?;
    let receiver = daemon.browse(SERVICE_TYPE)?;
    let self_id = Config::get_id();
    let deadline = Instant::now() + BROWSE_DURATION;
    let mut found = 0usize;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        match receiver.recv_timeout(remaining) {
            Ok(ServiceEvent::ServiceResolved(service)) => {
                if let Some(peer) = to_discovery_peer(&service, &self_id) {
                    found += 1;
                    if tx.send(peer).is_err() {
                        break;
                    }
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    allow_err!(daemon.stop_browse(SERVICE_TYPE));
    allow_err!(daemon.shutdown());
    log::info!("mDNS discovery done, {found} peer(s) resolved");
    Ok(())
}

fn to_discovery_peer(service: &ResolvedService, self_id: &str) -> Option<config::DiscoveryPeer> {
    let id = service.get_property_val_str("id")?;
    if id == self_id || !crate::common::is_valid_untrusted_peer_id(id) {
        return None;
    }
    let macs = parse_ip_mac(service.get_property_val_str("ip_mac").unwrap_or_default());
    let ip_mac: HashMap<String, String> = service
        .get_addresses_v4()
        .into_iter()
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| {
            let ip = ip.to_string();
            let mac = macs
                .get(ip.as_str())
                .map(|m| m.to_string())
                .unwrap_or_default();
            (ip, mac)
        })
        .collect();
    if ip_mac.is_empty() {
        return None;
    }
    let field = |key: &str| {
        truncate(
            service.get_property_val_str(key).unwrap_or_default(),
            MAX_PEER_FIELD_LEN,
        )
        .to_owned()
    };
    Some(config::DiscoveryPeer {
        id: id.to_owned(),
        username: field("username"),
        hostname: field("hostname"),
        platform: field("platform"),
        online: true,
        ip_mac,
    })
}

/// `ip=mac;ip=mac` for every local IPv4 interface that has a MAC address.
fn local_ip_mac() -> String {
    let mut pairs = Vec::new();
    for interface in default_net::get_interfaces() {
        let Some(mac) = interface.mac_addr else {
            continue;
        };
        let mac = mac.address();
        for ipv4 in &interface.ipv4 {
            if ipv4.addr.is_loopback() {
                continue;
            }
            pairs.push(format!("{}={}", ipv4.addr, mac));
        }
    }
    // Keep whole pairs only, so a truncated TXT value never yields a bogus MAC.
    let mut out = String::new();
    for pair in pairs {
        let extra = if out.is_empty() { 0 } else { 1 };
        if out.len() + extra + pair.len() > MAX_TXT_VALUE_LEN {
            break;
        }
        if extra == 1 {
            out.push(';');
        }
        out.push_str(&pair);
    }
    out
}

fn parse_ip_mac(value: &str) -> HashMap<&str, &str> {
    value
        .split(';')
        .filter_map(|pair| pair.split_once('='))
        .filter(|(ip, mac)| !ip.is_empty() && !mac.is_empty())
        .collect()
}

/// Keeps only characters valid in a DNS label.
fn sanitize_label(s: &str) -> String {
    let label: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(50)
        .collect();
    if label.is_empty() {
        "unknown".to_owned()
    } else {
        label
    }
}

/// Truncates to at most `max` bytes on a char boundary.
fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ip_mac_pairs() {
        let m = parse_ip_mac("192.168.1.2=aa:bb:cc:dd:ee:ff;10.0.0.3=11:22:33:44:55:66;bad;=x");
        assert_eq!(m.len(), 2);
        assert_eq!(m.get("192.168.1.2"), Some(&"aa:bb:cc:dd:ee:ff"));
        assert_eq!(m.get("10.0.0.3"), Some(&"11:22:33:44:55:66"));
    }

    #[test]
    fn truncate_on_char_boundary() {
        assert_eq!(truncate("abc", 10), "abc");
        assert_eq!(truncate("ñandú", 2), "ñ");
        assert_eq!(truncate("ñandú", 3), "ña");
    }

    #[test]
    fn sanitize() {
        assert_eq!(sanitize_label("123 456"), "123-456");
        assert_eq!(sanitize_label(""), "unknown");
    }
}
