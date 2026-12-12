//! Stalwart's install artifacts: compose file, JMAP requests, cert-sync and DKIM scripts.
//! One container; state lives in two bind-mounted directories.
//! The setup wizard is answered through JMAP with a temporary recovery admin.

use super::FirewallPort;
use crate::install::caddy::{self, WebIngress};
use crate::install::context::Input;

pub const SERVICE_ID: &str = "stalwart";
/// An exact tag, never the floating v1
pub const IMAGE: &str = "stalwartlabs/stalwart:v1.2.4";
pub const COMPOSE_PROJECT: &str = "stalwart";
pub const SERVICE_NAME: &str = "stalwart";
/// Loopback port Caddy proxies to
pub const WEB_UI_PORT: u16 = 8105;
/// uid and gid of the image's stalwart user
pub const DATA_OWNER: u32 = 2000;
pub const CERT_SYNC_SCRIPT_PATH: &str = "/opt/gryonixnexus-stalwart-cert-sync.sh";
pub const CERT_SYNC_UNIT: &str = "gryonixnexus-stalwart-cert-sync";
pub const DKIM_DUMP_SCRIPT_PATH: &str = "/opt/gryonixnexus-stalwart-dkim.sh";
pub const DKIM_DUMP_DONE_MARKER: &str = "GRYONIXNEXUS_DKIM_DONE";
/// File names inside the install directory
pub const ADMIN_FILE: &str = ".admin";
pub const BOOTSTRAP_ENV_FILE: &str = ".bootstrap.env";
pub const CERT_HASH_FILE: &str = "last.sha256";
pub const CERT_ID_FILE: &str = "last.id";

const JMAP_URL: &str = "http://127.0.0.1:8105/jmap/";

pub fn hostname(input: &Input) -> String {
    format!("mail.{}", input.domain)
}

pub fn mail_domains(input: &Input) -> Vec<String> {
    let mut domains = vec![input.domain.clone()];
    domains.extend(input.additional_domains.iter().cloned());
    domains
}

pub fn admin_file_path(input: &Input) -> String {
    format!("{}/{ADMIN_FILE}", input.stalwart_path)
}

pub fn bootstrap_env_path(input: &Input) -> String {
    format!("{}/{BOOTSTRAP_ENV_FILE}", input.stalwart_path)
}

/// Directories the container writes into
pub fn owned_directories(input: &Input) -> Vec<String> {
    ["etc", "data"].iter().map(|name| format!("{}/{name}", input.stalwart_path)).collect()
}

/// Root-only: the synced certificate's bookkeeping
pub fn private_directories(input: &Input) -> Vec<String> {
    vec![format!("{}/certs", input.stalwart_path)]
}

pub const STAGING_IMAP_PORT: u16 = 8993;
/// The trial install's saved plan for going live
pub const STAGING_FILE: &str = ".staging.json";

/// The recovery admin file is added only during setup
pub fn compose_contents(input: &Input, with_bootstrap_admin: bool) -> String {
    compose_with_ports(input, with_bootstrap_admin, false)
}

/// The trial install: every port stays on this host
pub fn staging_compose_contents(input: &Input, with_bootstrap_admin: bool) -> String {
    compose_with_ports(input, with_bootstrap_admin, true)
}

fn compose_with_ports(input: &Input, with_bootstrap_admin: bool, staging: bool) -> String {
    let path = &input.stalwart_path;
    let host = hostname(input);
    let mut lines = vec![
        "services:".to_string(),
        format!("  {SERVICE_NAME}:"),
        format!("    image: {IMAGE}"),
        "    init: true".to_string(),
        "    restart: unless-stopped".to_string(),
        format!("    hostname: {host}"),
        "    ports:".to_string(),
    ];
    if staging {
        lines.push(format!("      - \"127.0.0.1:{STAGING_IMAP_PORT}:993\""));
    } else {
        for port in firewall_ports() {
            lines.push(format!("      - \"{0}:{0}\"", port.port));
        }
    }
    lines.push(format!("      - \"127.0.0.1:{WEB_UI_PORT}:8080\""));
    lines.push("    volumes:".to_string());
    lines.push(format!("      - {path}/etc:/etc/stalwart"));
    lines.push(format!("      - {path}/data:/var/lib/stalwart"));
    if with_bootstrap_admin {
        lines.push("    env_file:".to_string());
        lines.push(format!("      - {BOOTSTRAP_ENV_FILE}"));
    }
    lines.join("\n") + "\n"
}

/// A file written when the trial goes live
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PlanFile {
    pub path: String,
    pub contents: String,
    pub mode: Option<u32>,
}

/// What going live needs, saved at the trial install
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagingPlan {
    pub directory: String,
    pub staging_compose: String,
    pub final_compose: String,
    pub caddy_names: Vec<String>,
    pub caddy_site: String,
    pub domains: Vec<String>,
    pub files: Vec<PlanFile>,
}

pub fn staging_plan(input: &Input) -> StagingPlan {
    StagingPlan {
        directory: input.stalwart_path.clone(),
        staging_compose: staging_compose_contents(input, false),
        final_compose: compose_contents(input, false),
        caddy_names: caddy_site_names(input),
        caddy_site: caddy_site(input),
        domains: mail_domains(input),
        files: Vec::new(),
    }
}

/// The recovery admin the setup wizard is driven with
pub fn bootstrap_env_contents(password: &str) -> String {
    format!("STALWART_RECOVERY_ADMIN=admin:{password}\n")
}

/// SMTP, SMTPS, submission, IMAPS and ManageSieve
pub fn firewall_ports() -> Vec<FirewallPort> {
    vec![
        FirewallPort::tcp(25, "SMTP"),
        FirewallPort::tcp(465, "SMTPS (implicit TLS)"),
        FirewallPort::tcp(587, "Submission (STARTTLS)"),
        FirewallPort::tcp(993, "IMAPS (implicit TLS)"),
        FirewallPort::tcp(4190, "Sieve"),
    ]
}

/// Paths apps call, open outside the VPN
pub const SYNC_PATHS: &[&str] = &[
    "/jmap",
    "/jmap/*",
    "/.well-known/jmap",
    "/dav",
    "/dav/*",
    "/.well-known/caldav",
    "/.well-known/carddav",
    "/login",
    "/device",
    "/auth/*",
    "/api/auth",
    "/api/auth/client",
    "/.well-known/oauth-authorization-server",
    "/.well-known/openid-configuration",
    "/.well-known/oauth-protected-resource",
    "/.well-known/user-agent-configuration.json",
];

pub fn web_ingress(input: &Input) -> WebIngress {
    let public_paths = SYNC_PATHS.iter().map(|path| path.to_string()).collect();
    WebIngress { hostname: hostname(input), upstream_port: WEB_UI_PORT, admin_guard: true, upstream_https: false, public_paths }
}

pub fn caddy_site_names(input: &Input) -> Vec<String> {
    let ingress = web_ingress(input);
    let mut names = vec![ingress.hostname.clone()];
    names.extend(input.mirrored_hostnames(&ingress.hostname));
    names
}

/// Names mail apps ask for their settings on
pub fn autoconfig_site_names(domains: &[String]) -> Vec<String> {
    domains.iter().flat_map(|d| ["autodiscover", "autoconfig"].map(|label| format!("{label}.{d}"))).collect()
}

/// The autoconfig site, or none when no name is ready
pub fn autoconfig_site(names: &[String]) -> Option<String> {
    (!names.is_empty()).then(|| caddy::autoconfig_site_over(SERVICE_ID, names, WEB_UI_PORT, false))
}

pub fn caddy_site(input: &Input) -> String {
    let ingress = web_ingress(input);
    let joined = caddy_site_names(input).join(", ");
    if input.local_only {
        return caddy::site(SERVICE_ID, &joined, ingress.upstream_port, ingress.admin_guard, ingress.upstream_https, true);
    }
    caddy::site_with_public_paths(
        SERVICE_ID,
        &joined,
        ingress.upstream_port,
        ingress.admin_guard,
        ingress.upstream_https,
        false,
        false,
        &ingress.public_paths,
        false,
    )
}

// ───────────────────────────── JMAP requests ─────────────────────────────

const JMAP_USING: &str = r#""using":["urn:ietf:params:jmap:core","urn:stalwart:jmap"]"#;

fn json_string(value: &str) -> String {
    serde_json::Value::String(value.to_string()).to_string()
}

pub fn request(calls: &str) -> String {
    format!("{{{JMAP_USING},\"methodCalls\":[{calls}]}}")
}

/// The setup wizard, answered without hands
pub fn bootstrap_request(input: &Input) -> String {
    request(&format!(
        "[\"x:Bootstrap/set\",{{\"update\":{{\"singleton\":{{\"defaultHostname\":{host},\"defaultDomain\":{domain},\
\"requestTlsCertificate\":false,\"generateDkimKeys\":true}}}}}},\"0\"]",
        host = json_string(&hostname(input)),
        domain = json_string(&input.domain),
    ))
}

/// Submission listener on 587; applied at the next start
pub fn submission_listener_request() -> String {
    request(
        "[\"x:NetworkListener/set\",{\"create\":{\"submission\":{\"name\":\"submission\",\"protocol\":\"smtp\",\
\"bind\":{\"[::]:587\":true},\"implicitTls\":false}}},\"0\"]",
    )
}

/// Creates the extra domains; None when there are none
pub fn additional_domains_request(input: &Input) -> Option<String> {
    if input.additional_domains.is_empty() {
        return None;
    }
    let creates: Vec<String> = input
        .additional_domains
        .iter()
        .enumerate()
        .map(|(index, domain)| format!("\"d{index}\":{{\"name\":{}}}", json_string(domain)))
        .collect();
    Some(request(&format!("[\"x:Domain/set\",{{\"create\":{{{}}}}},\"0\"]", creates.join(","))))
}

/// Services whose host names count as first party
const TRUSTED_SERVICES: [&str; 4] = ["webdav", "caldav", "carddav", "jmap"];

/// Site names other than the default host
pub fn trusted_extra_names(site_names: &[String], default_host: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in site_names {
        if name != default_host && !names.contains(name) {
            names.push(name.clone());
        }
    }
    names.truncate(TRUSTED_SERVICES.len());
    names
}

/// Makes the site's other names first-party hosts
pub fn trusted_names_request(site_names: &[String], default_host: &str) -> Option<String> {
    let names = trusted_extra_names(site_names, default_host);
    if names.is_empty() {
        return None;
    }
    let patch: Vec<String> = names
        .iter()
        .zip(TRUSTED_SERVICES)
        .map(|(name, service)| format!("\"services/{service}/hostname\":{}", json_string(name)))
        .collect();
    Some(request(&format!(
        "[\"x:SystemSettings/set\",{{\"update\":{{\"singleton\":{{{}}}}}}},\"0\"]",
        patch.join(",")
    )))
}

/// Every domain with its zone file
pub fn zone_request() -> String {
    request(
        "[\"x:Domain/query\",{},\"0\"],[\"x:Domain/get\",{\"#ids\":{\"resultOf\":\"0\",\"name\":\"x:Domain/query\",\
\"path\":\"/ids\"},\"properties\":[\"name\",\"dnsZoneFile\"]},\"1\"]",
    )
}

/// What `x:Bootstrap/set` answers: the real administrator's login, shown exactly once
pub fn parse_bootstrap_response(body: &str) -> Result<(String, String), String> {
    let value: serde_json::Value = serde_json::from_str(body).map_err(|err| format!("not JSON: {err}"))?;
    let call = value["methodResponses"].get(0).ok_or("no method response")?;
    if call[0] == "error" {
        return Err(format!("the server refused the setup: {}", call[1]));
    }
    let updated = &call[1]["updated"]["singleton"];
    let user = updated["username"].as_str().ok_or("the setup did not return an administrator")?;
    let secret = updated["secret"].as_str().ok_or("the setup did not return a password")?;
    Ok((user.to_string(), secret.to_string()))
}

/// User on the first line, password on the second
pub fn admin_file_contents(user: &str, password: &str) -> String {
    format!("{user}\n{password}\n")
}

/// A curl config read from stdin, never argv
pub fn curl_config(user: &str, password: &str, body: &str) -> String {
    format!(
        "url = {}\nuser = {}\nheader = \"Content-Type: application/json\"\ndata = {}\n",
        config_quote(JMAP_URL),
        config_quote(&format!("{user}:{password}")),
        config_quote(body),
    )
}

fn config_quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r");
    format!("\"{escaped}\"")
}

pub const READY_URL: &str = "http://127.0.0.1:8105/healthz/live";

// ───────────────────────────── host scripts ─────────────────────────────

/// Prints one DKIM line per zone record
pub const ZONE_TO_DKIM_PY: &str = r##"import json, re, sys
try:
    data = json.load(sys.stdin)
except Exception:
    raise SystemExit(0)
zone = ""
for call in data.get("methodResponses", []):
    if call[0] == "x:Domain/get":
        for domain in call[1].get("list", []):
            zone += (domain.get("dnsZoneFile") or "") + "\n"
# a long TXT record is written "name IN TXT ( "part" "part" )" over several lines
zone = re.sub(r"\(\s*(.*?)\s*\)", lambda m: " ".join(m.group(1).split()), zone, flags=re.S)
for line in zone.splitlines():
    m = re.match(r'^(\S+_domainkey\.\S+?)\.?\s+(?:\d+\s+)?IN\s+TXT\s+(.*)$', line.strip())
    if not m:
        continue
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(2))
    print("GRYONIXNEXUS_DKIM " + m.group(1) + " " + "".join(parts))
"##;

const JMAP_FETCH_PY: &str = r##"import base64, sys, urllib.request
user, password = open(sys.argv[1]).read().split("\n")[:2]
body = b'''@BODY@'''
req = urllib.request.Request("@URL@", body, {
    "Content-Type": "application/json",
    "Authorization": "Basic " + base64.b64encode((user + ":" + password).encode()).decode(),
})
sys.stdout.write(urllib.request.urlopen(req, timeout=30).read().decode())
"##;

pub fn dkim_dump_script(input: &Input) -> String {
    let fetch = JMAP_FETCH_PY.replace("@BODY@", &zone_request()).replace("@URL@", JMAP_URL);
    format!(
        r##"#!/bin/bash
set -euo pipefail
ADMIN="{admin}"
[ -r "$ADMIN" ] || {{ echo "{DKIM_DUMP_DONE_MARKER}"; exit 0; }}
# The zone files carry only public keys; the private ones never leave the server.
timeout 60 python3 -c '{fetch}' "$ADMIN" 2>/dev/null | python3 -c '{parse}' 2>/dev/null || true
echo "{DKIM_DUMP_DONE_MARKER}"
"##,
        admin = admin_file_path(input),
        fetch = fetch.replace('\'', "'\\''"),
        parse = ZONE_TO_DKIM_PY.replace('\'', "'\\''"),
    )
}

const CERT_PUSH_PY: &str = r##"import base64, json, sys, urllib.request
admin, crt_path, key_path, id_path = sys.argv[1:5]
user, password = open(admin).read().split("\n")[:2]
auth = "Basic " + base64.b64encode((user + ":" + password).encode()).decode()

def call(calls):
    body = json.dumps({"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"], "methodCalls": calls}).encode()
    req = urllib.request.Request("@URL@", body, {"Content-Type": "application/json", "Authorization": auth})
    return json.load(urllib.request.urlopen(req, timeout=30))["methodResponses"]

created = call([["x:Certificate/set", {"create": {"c": {
    "certificate": {"@type": "Text", "value": open(crt_path).read()},
    "privateKey": {"@type": "Text", "secret": open(key_path).read()}}}}, "0"]])[0][1]
new_id = created["created"]["c"]["id"]
try:
    old_id = open(id_path).read().strip()
except OSError:
    old_id = ""
if old_id and old_id != new_id:
    call([["x:Certificate/set", {"destroy": [old_id]}, "0"]])
print(new_id)
"##;

/// Pushes Caddy's certificate into Stalwart, restarting on change
pub fn cert_sync_script(input: &Input) -> String {
    let host = hostname(input);
    let path = &input.stalwart_path;
    let push = CERT_PUSH_PY.replace("@URL@", JMAP_URL);
    format!(
        r##"#!/bin/bash
set -eu
DOMAIN="{host}"
STALWART="{path}"
STATE="$STALWART/certs"
CADDY_DATA="/var/lib/caddy/.local/share/caddy/certificates"
SRC_CRT="$(find "$CADDY_DATA" -type f -name "${{DOMAIN}}.crt" 2>/dev/null | head -n1)"
SRC_KEY="$(find "$CADDY_DATA" -type f -name "${{DOMAIN}}.key" 2>/dev/null | head -n1)"
# No certificate yet (ACME still pending) is not an error: the timer comes back every hour.
if [ -z "$SRC_CRT" ] || [ -z "$SRC_KEY" ]; then exit 0; fi
# The wizard has not finished, so there is no administrator to push with yet.
[ -r "$STALWART/{ADMIN_FILE}" ] || exit 0
SUM="$(cat "$SRC_CRT" "$SRC_KEY" | sha256sum | cut -d' ' -f1)"
if [ -r "$STATE/{CERT_HASH_FILE}" ] && [ "$(cat "$STATE/{CERT_HASH_FILE}")" = "$SUM" ]; then exit 0; fi
NEW_ID="$(python3 -c '{push}' "$STALWART/{ADMIN_FILE}" "$SRC_CRT" "$SRC_KEY" "$STATE/{CERT_ID_FILE}")" || exit 0
umask 077
printf '%s' "$NEW_ID" > "$STATE/{CERT_ID_FILE}"
printf '%s' "$SUM" > "$STATE/{CERT_HASH_FILE}"
cd "$STALWART"
docker compose -p {COMPOSE_PROJECT} restart {SERVICE_NAME} >/dev/null 2>&1 || true
"##,
        push = push.replace('\'', "'\\''"),
    )
}

pub fn cert_sync_service_unit() -> String {
    format!(
        "[Unit]\nDescription=Sync Caddy TLS certificate into Stalwart (SMTP/IMAPS)\nAfter=docker.service\n[Service]\nType=oneshot\nExecStart={CERT_SYNC_SCRIPT_PATH}\n"
    )
}

pub fn cert_sync_timer_unit() -> String {
    "[Unit]\nDescription=Periodic Caddy to Stalwart TLS certificate sync\n[Timer]\nOnActiveSec=5min\nOnUnitActiveSec=1h\nPersistent=true\n[Install]\nWantedBy=timers.target\n"
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    fn base(domain: &str) -> Input {
        Input { domain: domain.to_string(), ..Input::default() }
    }

    /// A real `x:Domain/get` answer from `stalwartlabs/stalwart:v1.2.4`, public keys only
    const ZONE_RESPONSE: &str = r#"{"methodResponses":[["x:Domain/query",{"ids":["b"]},"0"],["x:Domain/get",{"list":[{"name":"gxlab.test","dnsZoneFile":"v1-ed25519-20261211._domainkey.gxlab.test. IN TXT \"v=DKIM1; k=ed25519; h=sha256; p=+S6xf6lMwVDJxX4jeBhgHNpUT51cRyhaohZqBq9EIa0=\"\nv1-rsa-20261211._domainkey.gxlab.test. IN TXT (\n    \"v=DKIM1; k=rsa; h=sha256; p=MIIBIjANBgkq\"\n    \"hkiG9w0BAQEFAAOCAQ8A\"\n)\nmail.gxlab.test. IN TXT \"v=spf1 a -all\"\ngxlab.test. IN MX 10 mail.gxlab.test.\n_dmarc.gxlab.test. IN TXT \"v=DMARC1; p=reject\"\n"}]},"1"]]}"#;

    #[test]
    fn hostname_is_always_a_mail_subdomain() {
        assert_eq!(hostname(&base("example.com")), "mail.example.com");
    }

    #[test]
    fn the_image_is_pinned_to_an_exact_tag() {
        assert!(IMAGE.ends_with(":v1.2.4"), "{IMAGE}");
        assert!(!IMAGE.ends_with(":latest") && !IMAGE.ends_with(":v1"));
    }

    #[test]
    fn firewall_ports_are_the_five_the_engine_answers_on() {
        let ports: Vec<u16> = firewall_ports().iter().map(|p| p.port).collect();
        assert_eq!(ports, [25, 465, 587, 993, 4190]);
    }

    #[test]
    fn compose_publishes_the_mail_ports_and_keeps_the_web_port_on_loopback() {
        let compose = compose_contents(&base("example.com"), false);
        for port in [25, 465, 587, 993, 4190] {
            assert!(compose.contains(&format!("- \"{port}:{port}\"")), "{compose}");
        }
        assert!(compose.contains("- \"127.0.0.1:8105:8080\""), "{compose}");
        // Caddy owns 443; only IMAPS is offered
        for port in ["443", "143", "995"] {
            assert!(!compose.contains(&format!("\"{port}:")), "{port} must not be published:\n{compose}");
        }
        assert!(compose.contains(&format!("image: {IMAGE}")));
        assert!(compose.contains("hostname: mail.example.com"));
        assert!(compose.contains("- /opt/stalwart/etc:/etc/stalwart"));
        assert!(compose.contains("- /opt/stalwart/data:/var/lib/stalwart"));
    }

    #[test]
    fn the_recovery_admin_is_in_the_compose_only_while_the_wizard_runs() {
        let input = base("example.com");
        assert!(compose_contents(&input, true).contains("env_file:"));
        assert!(compose_contents(&input, true).contains(BOOTSTRAP_ENV_FILE));
        let after = compose_contents(&input, false);
        assert!(!after.contains("env_file") && !after.contains("RECOVERY"), "{after}");
    }

    #[test]
    fn a_custom_install_path_reaches_the_compose_and_the_directories() {
        let mut input = base("example.com");
        input.stalwart_path = "/srv/mail".to_string();
        assert!(compose_contents(&input, false).contains("- /srv/mail/etc:/etc/stalwart"));
        assert_eq!(owned_directories(&input), ["/srv/mail/etc", "/srv/mail/data"]);
        assert_eq!(private_directories(&input), ["/srv/mail/certs"]);
        assert_eq!(admin_file_path(&input), "/srv/mail/.admin");
    }

    #[test]
    fn caddy_site_mirrors_the_hostname_onto_additional_domains() {
        let mut input = base("example.com");
        input.additional_domains = vec!["example.org".to_string()];
        assert_eq!(caddy_site_names(&input), ["mail.example.com", "mail.example.org"]);
        assert!(caddy_site(&input).contains("8105"));
        assert!(web_ingress(&input).admin_guard);
    }

    #[test]
    fn every_request_is_valid_json_with_the_stalwart_capability() {
        let mut input = base("example.com");
        input.additional_domains = vec!["example.org".to_string(), "example.net".to_string()];
        for body in [
            bootstrap_request(&input),
            submission_listener_request(),
            additional_domains_request(&input).unwrap(),
            zone_request(),
        ] {
            let value: serde_json::Value = serde_json::from_str(&body).unwrap_or_else(|e| panic!("{e}: {body}"));
            assert_eq!(value["using"][1], "urn:stalwart:jmap", "{body}");
            assert!(value["methodCalls"].as_array().is_some_and(|calls| !calls.is_empty()), "{body}");
        }
    }

    #[test]
    fn the_bootstrap_request_asks_for_dkim_and_no_acme() {
        let value: serde_json::Value = serde_json::from_str(&bootstrap_request(&base("example.com"))).unwrap();
        let patch = &value["methodCalls"][0][1]["update"]["singleton"];
        assert_eq!(patch["defaultHostname"], "mail.example.com");
        assert_eq!(patch["defaultDomain"], "example.com");
        assert_eq!(patch["requestTlsCertificate"], false);
        assert_eq!(patch["generateDkimKeys"], true);
    }

    #[test]
    fn a_hostile_domain_cannot_break_out_of_the_json() {
        let value: serde_json::Value = serde_json::from_str(&bootstrap_request(&base("a\",\"x\":\"b"))).unwrap();
        assert_eq!(value["methodCalls"][0][1]["update"]["singleton"]["defaultDomain"], "a\",\"x\":\"b");
    }

    #[test]
    fn other_web_addresses_become_trusted_service_hosts() {
        let names: Vec<String> = ["mail.example.com", "mail.example.net", "mail.box.local"].map(String::from).to_vec();
        let value: serde_json::Value = serde_json::from_str(&trusted_names_request(&names, "mail.example.com").unwrap()).unwrap();
        let patch = &value["methodCalls"][0][1]["update"]["singleton"];
        assert_eq!(value["methodCalls"][0][0], "x:SystemSettings/set");
        assert_eq!(patch["services/webdav/hostname"], "mail.example.net");
        assert_eq!(patch["services/caldav/hostname"], "mail.box.local");
        assert!(patch.get("services/carddav/hostname").is_none());
    }

    #[test]
    fn the_stalwart_site_opens_the_app_paths_and_guards_the_web_pages() {
        let input = Input::default();
        let site = caddy_site(&input);
        assert!(site.contains("path /jmap /jmap/* /.well-known/jmap /dav /dav/*"), "{site}");
        assert!(!site.contains("/admin") && !site.contains("/account"), "{site}");
        let open = site.split("handle {").nth(1).unwrap();
        assert!(open.contains("import /etc/caddy/gryonixnexus-admin-guard"), "{site}");
    }

    #[test]
    fn the_app_can_close_and_open_the_stalwart_paths() {
        let site = caddy_site(&Input::default());
        let sites = crate::install::open_sites::open_sites(&site);
        assert!(sites[0].editable && sites[0].paths.len() == SYNC_PATHS.len(), "{sites:?}");
        let closed = crate::install::open_sites::with_open_paths(&site, SERVICE_ID, &[]).unwrap();
        assert!(!closed.contains("@gryonixnexus_open"), "{closed}");
        let again: Vec<String> = SYNC_PATHS.iter().map(|p| p.to_string()).collect();
        assert_eq!(crate::install::open_sites::with_open_paths(&closed, SERVICE_ID, &again).unwrap(), site);
    }

    #[test]
    fn the_autoconfig_site_is_stalwarts_own_and_answers_only_the_config_paths() {
        let names = autoconfig_site_names(&["example.com".to_string(), "example.net".to_string()]);
        assert_eq!(names, ["autodiscover.example.com", "autoconfig.example.com", "autodiscover.example.net", "autoconfig.example.net"]);
        let site = autoconfig_site(&names).unwrap();
        assert!(site.starts_with("autodiscover.example.com, autoconfig.example.com, "), "{site}");
        assert!(site.contains("# gryonixnexus: stalwart"), "{site}");
        assert!(site.contains("reverse_proxy 127.0.0.1:8105") && !site.contains("https://127.0.0.1"), "{site}");
        assert!(site.contains("/.well-known/autoconfig/*") && site.contains("respond 404"), "{site}");
        assert!(autoconfig_site(&[]).is_none());
    }

    #[test]
    fn the_default_host_alone_needs_no_trusted_names() {
        let names = vec!["mail.example.com".to_string(), "mail.example.com".to_string()];
        assert!(trusted_names_request(&names, "mail.example.com").is_none());
    }

    #[test]
    fn at_most_four_extra_names_are_trusted_and_none_twice() {
        let names: Vec<String> = ["a", "b", "b", "c", "d", "e", "f"].iter().map(|n| format!("{n}.local")).collect();
        assert_eq!(trusted_extra_names(&names, "x.local"), ["a.local", "b.local", "c.local", "d.local"]);
    }

    #[test]
    fn there_is_no_domains_request_without_additional_domains() {
        assert!(additional_domains_request(&base("example.com")).is_none());
    }

    #[test]
    fn the_wizard_answer_yields_the_login() {
        let body = r#"{"methodResponses":[["x:Bootstrap/set",{"accountId":"d333333","updated":{"singleton":{"username":"admin@example.com","secret":"s3cr3t"}}},"0"]]}"#;
        assert_eq!(parse_bootstrap_response(body), Ok(("admin@example.com".to_string(), "s3cr3t".to_string())));
    }

    #[test]
    fn a_refused_or_empty_wizard_answer_is_an_error_not_a_login() {
        assert!(parse_bootstrap_response("not json").is_err());
        assert!(parse_bootstrap_response(r#"{"methodResponses":[["error",{"type":"forbidden"},"0"]]}"#).is_err());
        assert!(parse_bootstrap_response(r#"{"methodResponses":[["x:Bootstrap/set",{"updated":{"singleton":null}},"0"]]}"#).is_err());
    }

    #[test]
    fn the_login_never_reaches_a_command_line() {
        let config = curl_config("admin@example.com", "pw\"with\\quotes", "{\"a\":\"b\"}");
        assert!(config.contains("user = \"admin@example.com:pw\\\"with\\\\quotes\""), "{config}");
        assert!(config.contains("url = \"http://127.0.0.1:8105/jmap/\""));
        assert!(config.contains("data = \"{\\\"a\\\":\\\"b\\\"}\""), "{config}");
    }

    #[test]
    fn the_admin_file_is_user_then_password() {
        assert_eq!(admin_file_contents("admin@example.com", "pw"), "admin@example.com\npw\n");
    }

    #[test]
    fn the_scripts_are_the_files_the_units_and_installer_point_at() {
        assert!(cert_sync_service_unit().contains(&format!("ExecStart={CERT_SYNC_SCRIPT_PATH}")));
        assert!(cert_sync_timer_unit().contains("OnUnitActiveSec=1h"));
        let sync = cert_sync_script(&base("example.com"));
        assert!(sync.contains("DOMAIN=\"mail.example.com\""));
        assert!(sync.contains("docker compose -p stalwart restart stalwart"));
        assert!(sync.contains("STALWART=\"/opt/stalwart\"") && sync.contains("$STALWART/.admin"), "{sync}");
        let dump = dkim_dump_script(&base("example.com"));
        assert!(dump.contains("/opt/stalwart/.admin") && dump.contains(DKIM_DUMP_DONE_MARKER));
        assert!(dump.contains("x:Domain/get") && dump.contains("dnsZoneFile"));
    }

    #[test]
    fn neither_script_carries_a_secret() {
        let input = base("example.com");
        for text in [cert_sync_script(&input), dkim_dump_script(&input)] {
            assert!(!text.contains("RECOVERY") && !text.contains("password="), "{text}");
        }
    }

    fn python3() -> Option<&'static str> {
        Command::new("python3").arg("--version").output().ok().filter(|o| o.status.success()).map(|_| "python3")
    }

    fn run_python(code: &str, args: &[&str], stdin: &str) -> String {
        let mut child = Command::new("python3")
            .arg("-c")
            .arg(code)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
    }

    #[test]
    fn the_zone_parser_joins_a_multi_line_record_and_keeps_only_dkim() {
        if python3().is_none() {
            return;
        }
        let out = run_python(ZONE_TO_DKIM_PY, &[], ZONE_RESPONSE);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        assert_eq!(
            lines[0],
            "GRYONIXNEXUS_DKIM v1-ed25519-20261211._domainkey.gxlab.test v=DKIM1; k=ed25519; h=sha256; p=+S6xf6lMwVDJxX4jeBhgHNpUT51cRyhaohZqBq9EIa0="
        );
        assert_eq!(
            lines[1],
            "GRYONIXNEXUS_DKIM v1-rsa-20261211._domainkey.gxlab.test v=DKIM1; k=rsa; h=sha256; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
        );
    }

    #[test]
    fn the_zone_parser_prints_nothing_for_an_error_or_garbage() {
        if python3().is_none() {
            return;
        }
        assert_eq!(run_python(ZONE_TO_DKIM_PY, &[], "not json"), "");
        assert_eq!(run_python(ZONE_TO_DKIM_PY, &[], r#"{"methodResponses":[["error",{},"0"]]}"#), "");
    }

    #[test]
    fn the_embedded_python_compiles_in_the_scripts_as_written() {
        if python3().is_none() {
            return;
        }
        // Syntax-check the scripts as written
        for script in [cert_sync_script(&base("example.com")), dkim_dump_script(&base("example.com"))] {
            let mut child = Command::new("bash").arg("-n").stdin(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        }
        for code in [ZONE_TO_DKIM_PY.to_string(), JMAP_FETCH_PY.replace("@BODY@", &zone_request()).replace("@URL@", JMAP_URL), CERT_PUSH_PY.replace("@URL@", JMAP_URL)] {
            let check = run_python("import sys; compile(sys.stdin.read(), 'script', 'exec'); print('ok')", &[], &code);
            assert_eq!(check.trim(), "ok", "{code}");
        }
    }
}

#[cfg(test)]
mod fixture_parity {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = format!("{}/tests/fixtures/install/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("missing fixture {path}: {err}"))
    }

    fn base(domain: &str) -> Input {
        Input { domain: domain.to_string(), ..Input::default() }
    }

    fn assert_parity(input: &Input, scenario: &str) {
        assert_eq!(
            compose_contents(input, false),
            fixture(&format!("{scenario}__docker-compose.yml")),
            "{scenario}: docker-compose.yml"
        );
        assert_eq!(hostname(input), fixture(&format!("{scenario}__hostname.txt")), "{scenario}: hostname.txt");
        let ports: Vec<String> =
            firewall_ports().iter().map(|p| format!("{}/{} {}", p.port, p.proto.as_str(), p.comment)).collect();
        assert_eq!(ports.join("\n"), fixture(&format!("{scenario}__firewall-ports.txt")), "{scenario}: firewall-ports.txt");
        let ingress = web_ingress(input);
        assert_eq!(
            format!(
                "hostname={}\nupstreamPort={}\nadminGuard={}\nupstreamHTTPS={}",
                ingress.hostname, ingress.upstream_port, ingress.admin_guard, ingress.upstream_https
            ),
            fixture(&format!("{scenario}__ingress.txt")),
            "{scenario}: ingress.txt"
        );
        assert_eq!(fixture(&format!("{scenario}__dns-hostnames.txt")), "", "{scenario}: dns-hostnames.txt");
    }

    #[test]
    fn default_en() {
        assert_parity(&base("example.com"), "mail-stalwart-default-en");
    }

    #[test]
    fn mirrored_en() {
        let mut input = base("example.com");
        input.additional_domains = vec!["example.org".to_string(), "example.net".to_string()];
        assert_parity(&input, "mail-stalwart-mirrored-en");
    }

    #[test]
    fn custom_en() {
        let mut input = base("example.com");
        input.stalwart_path = "/srv/stalwart".to_string();
        assert_parity(&input, "mail-stalwart-custom-en");
    }

    #[test]
    fn the_trial_publishes_nothing_public() {
        let input = Input { domain: "example.com".to_string(), ..Input::default() };
        let compose = staging_compose_contents(&input, false);
        assert!(compose.contains("\"127.0.0.1:8993:993\""));
        assert!(compose.contains("\"127.0.0.1:8105:8080\""));
        for port in ["25", "465", "587", "4190"] {
            assert!(!compose.contains(&format!("\"{port}:{port}\"")), "{port} must stay closed");
        }
        assert!(!compose.contains("\"993:993\""));
    }

    #[test]
    fn the_live_compose_is_the_installed_one() {
        let input = Input { domain: "example.com".to_string(), ..Input::default() };
        assert_eq!(compose_contents(&input, false), staging_plan(&input).final_compose);
        assert!(compose_contents(&input, false).contains("\"993:993\""));
    }

    #[test]
    fn the_plan_for_going_live_survives_the_disk() {
        let mut input = Input { domain: "example.com".to_string(), ..Input::default() };
        input.additional_domains = vec!["example.org".to_string()];
        let plan = staging_plan(&input);
        let text = serde_json::to_string(&plan).unwrap();
        assert_eq!(serde_json::from_str::<StagingPlan>(&text).unwrap(), plan);
        assert_eq!(plan.domains, vec!["example.com".to_string(), "example.org".to_string()]);
        assert!(plan.caddy_site.contains("mail.example.com"));
    }

    #[test]
    fn the_trial_keeps_the_recovery_login_only_while_setting_up() {
        let input = Input { domain: "example.com".to_string(), ..Input::default() };
        assert!(staging_compose_contents(&input, true).contains("env_file"));
        assert!(!staging_compose_contents(&input, false).contains("env_file"));
    }
}
