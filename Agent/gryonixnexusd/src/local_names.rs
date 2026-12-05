//! Announces each site's .local name on the home network over mDNS.
//!
//! Caddy answers for the name, but devices find it only when
//! something announces it. One avahi-publish per name does that.

use std::net::Ipv4Addr;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::process::Child;
use tokio::sync::Notify;

use crate::install::local_alias;

const RECHECK: Duration = Duration::from_secs(300);

static WAKE: OnceLock<Notify> = OnceLock::new();

fn wake_signal() -> &'static Notify {
    WAKE.get_or_init(Notify::new)
}

/// Checks again now, after the sites changed
pub fn wake() {
    wake_signal().notify_one();
}

/// Each .local name with the home address
pub fn names_for(caddyfile: &str, address: Ipv4Addr) -> Vec<(String, Ipv4Addr)> {
    let mut names: Vec<String> = local_alias::local_aliases(caddyfile).into_iter().map(|(_, alias)| alias).collect();
    names.sort();
    names.dedup();
    names.into_iter().map(|name| (name, address)).collect()
}

async fn quiet(program: &str, args: &[&str]) -> bool {
    tokio::process::Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
}

async fn ensure_publisher() -> bool {
    if quiet("sh", &["-c", "command -v avahi-publish"]).await {
        return true;
    }
    let apt = "DEBIAN_FRONTEND=noninteractive apt-get install -yq avahi-utils avahi-daemon";
    quiet("sh", &["-c", apt]).await
}

struct Announcing {
    names: Vec<(String, Ipv4Addr)>,
    children: Vec<Child>,
}

impl Announcing {
    fn stop(&mut self) {
        for child in &mut self.children {
            let _ = child.start_kill();
        }
        self.children.clear();
        self.names.clear();
    }

    fn all_alive(&mut self) -> bool {
        self.children.iter_mut().all(|child| matches!(child.try_wait(), Ok(None)))
    }
}

fn announce(name: &str, address: Ipv4Addr) -> std::io::Result<Child> {
    tokio::process::Command::new("avahi-publish")
        .args(["-a", "-R", name, &address.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
}

async fn reconcile(state: &mut Announcing) -> Result<(), String> {
    let caddyfile = crate::install::execute::current_caddyfile();
    let wanted = match crate::home_dns::home_v4().await {
        Some(address) => names_for(&caddyfile, address),
        None => Vec::new(),
    };
    if wanted == state.names && state.all_alive() {
        return Ok(());
    }
    state.stop();
    if wanted.is_empty() {
        return Ok(());
    }
    if !ensure_publisher().await {
        return Err("avahi-publish is missing and could not be installed".to_string());
    }
    for (name, address) in &wanted {
        match announce(name, *address) {
            Ok(child) => state.children.push(child),
            Err(err) => tracing::warn!(%err, name, "could not announce the .local name"),
        }
    }
    state.names = wanted;
    Ok(())
}

/// Starts and keeps up the announcements
pub fn spawn() {
    tokio::spawn(async {
        let mut state = Announcing { names: Vec::new(), children: Vec::new() };
        loop {
            crate::access::heal_local_names().await;
            if let Err(why) = reconcile(&mut state).await {
                tracing::warn!(%why, "could not announce the .local site names");
            }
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
    fn every_local_name_is_listed_once_on_the_home_address() {
        let caddy = "{\n    email a@b.c\n}\n\nhome.example.com, home.local {\n    reverse_proxy 127.0.0.1:8123\n}\n\n\
                     dns.example.com, dns.example.org, dns.local {\n    reverse_proxy 127.0.0.1:8087\n}\n\n\
                     open.example.com {\n    reverse_proxy 127.0.0.1:1\n}\n";
        let home = Ipv4Addr::new(192, 168, 178, 100);
        let names = names_for(caddy, home);
        assert_eq!(names, vec![("dns.local".to_string(), home), ("home.local".to_string(), home)]);
        assert!(names_for("", home).is_empty());
    }
}
