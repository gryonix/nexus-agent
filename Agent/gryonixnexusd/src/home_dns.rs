//! AdGuard Home as DNS for the home network.
//!
//! Port 53 opens on private addresses only, for private sources.
//! A server with a public address never becomes an open resolver.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::install::firewall;
use crate::vpn_dns_relay::{self, Resolvers};

/// The switch in the app
pub const KEY: &str = "adguard_home_dns";

/// The drop-in's label: `gryonixnexus-svc-home-dns.nft`
pub const LABEL: &str = "home-dns";

const PORT: u16 = 53;
const RECHECK: Duration = Duration::from_secs(60);
const HOME_V4: &str = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }";
const HOME_V6: &str = "{ fc00::/7, fe80::/10 }";

static WAKE: OnceLock<Notify> = OnceLock::new();

fn wake_signal() -> &'static Notify {
    WAKE.get_or_init(Notify::new)
}

/// Checks again now, after a setting changed
pub fn wake() {
    wake_signal().notify_one();
}

/// The interface named after `dev`
fn device_from_route(text: &str) -> Option<String> {
    let mut words = text.split_whitespace();
    while let Some(word) = words.next() {
        if word == "dev" {
            return words.next().map(str::to_string);
        }
    }
    None
}

/// Unique local IPv6 addresses from `ip -o -6 addr show`
pub fn unique_local_v6(text: &str) -> Vec<Ipv6Addr> {
    let mut found: Vec<Ipv6Addr> = text
        .split_whitespace()
        .filter_map(|word| word.split('/').next()?.parse::<Ipv6Addr>().ok())
        .filter(|address| (address.segments()[0] & 0xfe00) == 0xfc00)
        .collect();
    found.sort();
    found.dedup();
    found
}

async fn output(program: &str, args: &[&str]) -> String {
    match tokio::process::Command::new(program).args(args).stderr(std::process::Stdio::null()).output().await {
        Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
        Err(_) => String::new(),
    }
}

/// The interface of the main table's default route
fn default_device(text: &str) -> Option<String> {
    text.lines().find(|line| line.starts_with("default")).and_then(device_from_route)
}

/// The first private IPv4 in `ip -o -4 addr show`
pub fn private_v4_from_addr(text: &str) -> Option<Ipv4Addr> {
    text.split_whitespace()
        .filter_map(|word| word.split('/').next()?.parse::<Ipv4Addr>().ok())
        .find(Ipv4Addr::is_private)
}

/// The home interface and the server's address on it
async fn home_link() -> Option<(String, Ipv4Addr)> {
    let device = default_device(&output("ip", &["-4", "route", "show", "table", "main", "default"]).await)?;
    let text = output("ip", &["-o", "-4", "addr", "show", "dev", &device, "scope", "global"]).await;
    private_v4_from_addr(&text).map(|address| (device, address))
}

/// The server's private IPv4 on the home network
pub async fn home_v4() -> Option<Ipv4Addr> {
    home_link().await.map(|(_, address)| address)
}

/// The private addresses devices at home can ask
pub async fn home_addresses() -> Vec<IpAddr> {
    let Some((device, v4)) = home_link().await else {
        return Vec::new();
    };
    let text = output("ip", &["-o", "-6", "addr", "show", "dev", &device, "scope", "global"]).await;
    let mut found = vec![IpAddr::V4(v4)];
    found.extend(unique_local_v6(&text).into_iter().map(IpAddr::V6));
    found
}

/// The drop-in text; empty when nothing listens
pub fn drop_in_for(addresses: &[IpAddr]) -> String {
    if addresses.is_empty() {
        return String::new();
    }
    let table = firewall::TABLE;
    let chain = firewall::CHAIN;
    let mut out = String::from("# Managed by gryonixNexus: DNS for the home network.\n");
    for address in addresses {
        let (family, sources) = if address.is_ipv4() { ("ip", HOME_V4) } else { ("ip6", HOME_V6) };
        for proto in ["udp", "tcp"] {
            out.push_str(&format!(
                "add rule {table} {chain} {family} daddr {address} {family} saddr {sources} {proto} dport {PORT} accept comment \"{LABEL}\"\n"
            ));
        }
    }
    out
}

/// Whether the switch is on
fn wanted() -> bool {
    crate::app_settings_store::stored(KEY).as_deref() == Some("true")
}

struct Listening {
    addresses: Vec<IpAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl Listening {
    fn stop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        self.addresses.clear();
    }
}

async fn listen(address: IpAddr, resolvers: &std::sync::Arc<Resolvers>) -> Result<Vec<JoinHandle<()>>, String> {
    let at = SocketAddr::new(address, PORT);
    let udp = UdpSocket::bind(at).await.map_err(|err| format!("{at} udp: {err}"))?;
    let tcp = TcpListener::bind(at).await.map_err(|err| format!("{at} tcp: {err}"))?;
    Ok(vec![
        tokio::spawn(vpn_dns_relay::serve_udp(std::sync::Arc::new(udp), resolvers.clone())),
        tokio::spawn(vpn_dns_relay::serve_tcp(tcp, resolvers.clone())),
    ])
}

async fn reconcile(state: &mut Listening, resolvers: &std::sync::Arc<Resolvers>) {
    let addresses = if wanted() { home_addresses().await } else { Vec::new() };
    if addresses == state.addresses {
        return;
    }
    state.stop();
    let mut bound = Vec::new();
    for address in &addresses {
        match listen(*address, resolvers).await {
            Ok(tasks) => {
                state.tasks.extend(tasks);
                bound.push(*address);
            }
            Err(why) => tracing::warn!(%why, "home DNS could not listen"),
        }
    }
    if let Err(why) = firewall::apply_rules(LABEL, &drop_in_for(&bound)).await {
        tracing::warn!(%why, "could not apply the home DNS firewall rules");
    }
    if !bound.is_empty() {
        tracing::info!(?bound, "home DNS answers on the home network");
    }
    state.addresses = addresses;
}

/// Starts and keeps up the home listener
pub fn spawn() {
    tokio::spawn(async {
        let resolvers = Resolvers::new(vec![vpn_dns_relay::LOOPBACK_RESOLVER]);
        let mut state = Listening { addresses: Vec::new(), tasks: Vec::new() };
        loop {
            reconcile(&mut state, &resolvers).await;
            tokio::select! {
                _ = tokio::time::sleep(RECHECK) => {}
                _ = wake_signal().notified() => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_home_address_comes_from_the_main_default_route() {
        let routes = "default via 192.168.178.1 dev enp3s0 proto dhcp src 192.168.178.100 metric 100\n";
        assert_eq!(default_device(routes).as_deref(), Some("enp3s0"));
        assert_eq!(default_device("10.8.0.0/24 dev wg0 scope link\n"), None);
        let addr = "2: enp3s0    inet 192.168.178.100/24 brd 192.168.178.255 scope global dynamic enp3s0\n";
        assert_eq!(private_v4_from_addr(addr), Some(Ipv4Addr::new(192, 168, 178, 100)));
        let vps = "2: eth0    inet 203.0.113.7/24 brd 203.0.113.255 scope global eth0\n";
        assert_eq!(private_v4_from_addr(vps), None);
    }

    #[test]
    fn only_unique_local_v6_is_taken() {
        let text = "2: enp3s0    inet6 fd12:3456:789a:0:1::100/64 scope global dynamic\n\
                    2: enp3s0    inet6 2a02:8070:1:2::100/64 scope global dynamic\n";
        assert_eq!(unique_local_v6(text), vec!["fd12:3456:789a:0:1::100".parse::<Ipv6Addr>().unwrap()]);
    }

    #[test]
    fn the_drop_in_admits_home_sources_to_the_home_address_only() {
        assert_eq!(drop_in_for(&[]), "");
        let text = drop_in_for(&["192.168.178.100".parse().unwrap(), "fda5::1".parse().unwrap()]);
        assert!(text.contains("ip daddr 192.168.178.100 ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } udp dport 53 accept"), "{text}");
        assert!(text.contains("ip6 daddr fda5::1 ip6 saddr { fc00::/7, fe80::/10 } tcp dport 53 accept"), "{text}");
        assert!(!text.contains("0.0.0.0/0"));
    }
}
