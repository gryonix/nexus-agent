//! A site's second name, `<first label>.local`, for the home network.

use super::caddy;

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// This machine's name as one label, if it makes one
fn machine() -> Option<String> {
    if cfg!(test) {
        return None;
    }
    let text = std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    let label = text.trim().split('.').next()?.to_ascii_lowercase();
    valid_label(&label).then_some(label)
}

/// The .local name on a given machine, `<label>.<machine>.local`
pub fn alias_on(host: &str, machine: Option<&str>) -> Option<String> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    let label = lower.split('.').next()?;
    if !valid_label(label) || (lower.ends_with(".local") && lower.split('.').count() == 2) {
        return None;
    }
    let alias = match machine {
        Some(machine) => format!("{label}.{machine}.local"),
        None => format!("{label}.local"),
    };
    (lower != alias).then_some(alias)
}

/// The .local name a site gets beside its own
pub fn alias_for(host: &str) -> Option<String> {
    alias_on(host, machine().as_deref())
}

/// The name without the machine, which gets removed
fn short_alias(host: &str) -> Option<String> {
    alias_on(host, None)
}

/// Whether a listed name is the .local name of another
pub fn is_alias_among(name: &str, listed: &[String]) -> bool {
    listed.iter().any(|host| host != name && alias_for(host).as_deref() == Some(name))
}

/// Gives every listed site its free .local name
pub fn with_home_names(caddyfile: &str, hosts: &[String]) -> String {
    hosts.iter().fold(caddyfile.to_string(), |file, host| with_local_alias(&file, host, true).unwrap_or(file))
}

fn header_names(block: &str) -> Option<Vec<String>> {
    let header = block.trim().lines().next()?;
    let names = header.trim().strip_suffix('{')?;
    Some(names.split(',').map(|name| name.trim().to_string()).filter(|name| !name.is_empty()).collect())
}

/// The first public name of each site the agent installed
pub fn managed_sites(caddyfile: &str) -> Vec<String> {
    caddy::top_level_blocks(caddyfile)
        .into_iter()
        .filter(|block| block.contains("# gryonixnexus:"))
        .filter_map(header_names)
        .filter_map(|names| names.into_iter().find(|name| !name.to_ascii_lowercase().ends_with(".local")))
        .collect()
}

/// Each installed service with the names its sites answer to
pub fn sites_by_service(caddyfile: &str) -> Vec<(String, Vec<String>)> {
    let mut found: Vec<(String, Vec<String>)> = Vec::new();
    for block in caddy::top_level_blocks(caddyfile) {
        let Some(owner) = block.lines().find_map(|line| line.trim().strip_prefix("# gryonixnexus:")) else { continue };
        let owner = owner.trim().to_string();
        let names = header_names(block).unwrap_or_default();
        match found.iter_mut().find(|(id, _)| *id == owner) {
            Some((_, hosts)) => hosts.extend(names),
            None => found.push((owner, names)),
        }
    }
    found
}

/// Public sites paired with their .local names
pub fn local_aliases(caddyfile: &str) -> Vec<(String, String)> {
    caddy::top_level_blocks(caddyfile)
        .into_iter()
        .filter_map(header_names)
        .flat_map(|names| {
            names
                .iter()
                .filter_map(|host| alias_for(host).filter(|alias| names.contains(alias)).map(|alias| (host.clone(), alias)))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The Caddyfile with the site's .local name added or removed
pub fn with_local_alias(caddyfile: &str, host: &str, on: bool) -> Result<String, String> {
    let alias = alias_for(host).ok_or_else(|| format!("{host} has no usable first label"))?;
    let blocks = caddy::top_level_blocks(caddyfile);
    let Some(block) = blocks.iter().find(|block| header_names(block).is_some_and(|names| names.iter().any(|n| n == host)))
    else {
        return Err(format!("no site answers at {host}"));
    };
    let taken = blocks.iter().any(|other| {
        !std::ptr::eq(*other, *block) && header_names(other).is_some_and(|names| names.contains(&alias))
    });
    if on && taken {
        return Err(format!("{alias} is already used by another site"));
    }
    let mut names = header_names(block).unwrap_or_default();
    let short = short_alias(host);
    names.retain(|name| name != &alias && Some(name) != short.as_ref());
    if on {
        names.push(alias);
    }
    let old_header = block.trim_start().lines().next().unwrap_or_default();
    let new_header = format!("{} {{", names.join(", "));
    let start = block.as_ptr() as usize - caddyfile.as_ptr() as usize;
    let rewritten = block.replacen(old_header, &new_header, 1);
    Ok(format!("{}{}{}", &caddyfile[..start], rewritten, &caddyfile[start + block.len()..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "{\n    email a@b.c\n}\n\nvault.example.com {\n    # gryonixnexus: vaultwarden\n    reverse_proxy 127.0.0.1:8082\n}\n\nphotos.example.com {\n    reverse_proxy 127.0.0.1:2283\n}\n";

    #[test]
    fn the_alias_is_added_once_and_removed_again() {
        let on = with_local_alias(FILE, "vault.example.com", true).unwrap();
        assert!(on.contains("vault.example.com, vault.local {\n    # gryonixnexus: vaultwarden"), "{on}");
        assert_eq!(with_local_alias(&on, "vault.example.com", true).unwrap(), on);
        assert_eq!(local_aliases(&on), vec![("vault.example.com".to_string(), "vault.local".to_string())]);
        assert_eq!(with_local_alias(&on, "vault.example.com", false).unwrap(), FILE);
    }

    #[test]
    fn reinstalling_a_site_keeps_its_local_name_and_no_duplicate() {
        let on = with_local_alias(FILE, "vault.example.com", true).unwrap();
        let fresh = "vault.example.com {\n    # gryonixnexus: vaultwarden\n    reverse_proxy 127.0.0.1:9999\n}";
        let merged = caddy::merge_site(&on, &["vault.example.com".to_string()], fresh);
        assert_eq!(merged.matches("vault.example.com").count(), 1, "{merged}");
        assert!(merged.contains("vault.example.com, vault.local {\n    # gryonixnexus: vaultwarden\n    reverse_proxy 127.0.0.1:9999"), "{merged}");
    }

    #[test]
    fn unknown_sites_and_taken_names_are_refused() {
        assert!(with_local_alias(FILE, "mail.example.com", true).is_err());
        let clash = format!("{FILE}\nvault.local {{\n    respond 200\n}}\n");
        assert!(with_local_alias(&clash, "vault.example.com", true).is_err());
        assert_eq!(alias_for("Photos.example.com").as_deref(), Some("photos.local"));
        assert_eq!(alias_for("photos.home.local").as_deref(), Some("photos.local"));
        assert_eq!(alias_for("odio.local"), None);
        assert_eq!(alias_for("192.168.1.5"), None);
    }

    #[test]
    fn sites_are_grouped_by_the_service_that_owns_them() {
        let on = with_local_alias(FILE, "vault.example.com", true).unwrap();
        let grouped = sites_by_service(&on);
        assert_eq!(grouped, vec![("vaultwarden".to_string(), vec!["vault.example.com".to_string(), "vault.local".to_string()])]);
    }

    #[test]
    fn only_sites_the_agent_installed_are_named() {
        assert_eq!(managed_sites(FILE), ["vault.example.com"]);
        assert_eq!(managed_sites(HOME), ["vault.home.lan"]);
    }

    #[test]
    fn the_machine_name_keeps_two_servers_apart() {
        assert_eq!(alias_on("files.example.com", Some("alpha")).as_deref(), Some("files.alpha.local"));
        assert_eq!(alias_on("files.example.com", Some("beta")).as_deref(), Some("files.beta.local"));
        assert_eq!(alias_on("odio.local", Some("alpha")), None);
        assert_eq!(alias_on("files.alpha.local", Some("alpha")), None);
    }

    #[test]
    fn the_name_without_the_machine_is_replaced() {
        let old = FILE.replace("vault.example.com {", "vault.example.com, vault.local {");
        let header = |file: &str| file.lines().find(|line| line.starts_with("vault.example.com")).unwrap().to_string();
        assert_eq!(header(&with_local_alias(&old, "vault.example.com", true).unwrap()), "vault.example.com, vault.local {");
        assert_eq!(header(&with_local_alias(&old, "vault.example.com", false).unwrap()), "vault.example.com {");
    }

    const HOME: &str = "{\n    email a@b.c\n}\n\nvault.home.lan {\n    # gryonixnexus: vaultwarden\n    tls internal\n    reverse_proxy 127.0.0.1:8082\n}\n\ncloud.home.local {\n    # gryonixnexus: nextcloud\n    tls internal\n    reverse_proxy 127.0.0.1:8080\n}\n\nodio.local {\n    tls internal\n}\n";

    #[test]
    fn home_sites_get_their_short_names_once() {
        let hosts = ["vault.home.lan".to_string(), "cloud.home.local".to_string(), "odio.local".to_string()];
        let named = with_home_names(HOME, &hosts);
        assert!(named.contains("vault.home.lan, vault.local {"), "{named}");
        assert!(named.contains("cloud.home.local, cloud.local {"), "{named}");
        assert!(named.contains("\nodio.local {"), "{named}");
        assert_eq!(with_home_names(&named, &hosts), named);
    }

    #[test]
    fn a_short_name_another_site_holds_is_left_alone() {
        let taken = HOME.replace("odio.local {", "vault.local {");
        let named = with_home_names(&taken, &["vault.home.lan".to_string()]);
        assert!(named.contains("vault.home.lan {"), "{named}");
    }

    #[test]
    fn installing_again_keeps_one_block_with_its_short_name() {
        let hosts = ["cloud.home.local".to_string()];
        let named = with_home_names(HOME, &hosts);
        let fresh = "cloud.home.local {\n    # gryonixnexus: nextcloud\n    tls internal\n    reverse_proxy 127.0.0.1:8081\n}";
        let again = with_home_names(&caddy::merge_site(&named, &hosts, fresh), &hosts);
        assert_eq!(again.matches("cloud.home.local").count(), 1, "{again}");
        assert!(again.contains("cloud.home.local, cloud.local {\n    # gryonixnexus: nextcloud\n    tls internal\n    reverse_proxy 127.0.0.1:8081"), "{again}");
    }
}
