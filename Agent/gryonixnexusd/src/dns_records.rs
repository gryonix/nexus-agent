//! A service's A records, written by the host with its own token

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use hyper::StatusCode;
use serde_json::{json, Value};

use crate::api::{connect_error, Codec, Resp};
use crate::ddns::{checked_name, existing_token, write_root_only};
use crate::install::runtime_apply_cmds::adguard_request;
use crate::install::runtime_apply_run::adguard_header;
use crate::install::{adguard, pihole};
use crate::pb;
use crate::service_users::http::{self, Request};
use crate::state::Store;

/// The kept Cloudflare token: 0600, root-only
pub const TOKEN_PATH: &str = "/etc/gryonixnexus/dns-records.conf";
const TOKEN_KEY: &str = "DNS_TOKEN";
const API: &str = "https://api.cloudflare.com/client/v4";
const ADGUARD_DEFAULT_DIR: &str = "/opt/adguardhome";

pub async fn publish(codec: Codec, store: Arc<Mutex<Store>>, req: pb::PublishServiceRecordsRequest) -> Resp {
    let job = match Job::checked(&req) {
        Ok(job) => job,
        Err(why) => return connect_error(StatusCode::BAD_REQUEST, "invalid_argument", &why),
    };
    if let Some(token) = &job.new_token {
        let text = format!("{TOKEN_KEY}='{token}'\n");
        if let Err(why) = write_root_only(Path::new(TOKEN_PATH), &text, 0o600) {
            return connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &why);
        }
    }
    let Some(token) = job.new_token.clone().or_else(host_token) else {
        return encode(codec, &pb::PublishServiceRecordsResult::default());
    };
    let mut result = pb::PublishServiceRecordsResult { has_token: true, ..Default::default() };
    for (zone, names) in grouped(&job.zones, &job.names) {
        let (outcome, elsewhere) = apply_zone(&token, &zone, &names, &job).await;
        result.zones.push(outcome);
        result.elsewhere.extend(elsewhere);
    }
    if result.zones.iter().any(|zone| zone.changed > 0) {
        result.cache_cleared = clear_cache(&store).await;
    }
    encode(codec, &result)
}

pub async fn clear(codec: Codec, store: Arc<Mutex<Store>>) -> Resp {
    let cleared = clear_cache(&store).await;
    encode(codec, &pb::ClearResolverCacheResult { cleared })
}

fn encode<M: prost::Message + serde::Serialize>(codec: Codec, message: &M) -> Resp {
    codec
        .encode(message)
        .unwrap_or_else(|err| connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &err.to_string()))
}

/// A request with every field checked
#[derive(Debug, PartialEq, Eq)]
struct Job {
    zones: Vec<String>,
    names: Vec<String>,
    address: String,
    new_token: Option<String>,
    remove: bool,
}

impl Job {
    fn checked(req: &pb::PublishServiceRecordsRequest) -> Result<Job, String> {
        let address = req.address.trim();
        if address.parse::<Ipv4Addr>().is_err() {
            return Err(format!("{address} is not an IPv4 address"));
        }
        let names = req.names.iter().map(|raw| checked_name(raw).map_err(|r| r.to_string())).collect::<Result<_, _>>()?;
        let zones = req.zones.iter().map(|raw| checked_name(raw).map_err(|r| r.to_string())).collect::<Result<_, _>>()?;
        let new_token = match req.token.trim() {
            "" => None,
            token => Some(checked_token(token)?),
        };
        Ok(Job { zones, names, address: address.to_string(), new_token, remove: req.remove })
    }
}

/// A Cloudflare token: letters, digits, `-` and `_`
fn checked_token(raw: &str) -> Result<String, String> {
    let fits = (20..=200).contains(&raw.len()) && raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if fits {
        Ok(raw.to_string())
    } else {
        Err("the token does not look like a Cloudflare API token".to_string())
    }
}

fn host_token() -> Option<String> {
    saved_token(&std::fs::read_to_string(TOKEN_PATH).unwrap_or_default()).or_else(existing_token)
}

fn saved_token(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix(&format!("{TOKEN_KEY}=")))
        .map(|value| value.trim().trim_matches('\'').to_string())
        .filter(|token| !token.is_empty())
}

/// Each name under the longest zone it belongs to
fn grouped(zones: &[String], names: &[String]) -> Vec<(String, Vec<String>)> {
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for name in names {
        let zone = zones
            .iter()
            .filter(|zone| name == *zone || name.ends_with(&format!(".{zone}")))
            .max_by_key(|zone| zone.len())
            .cloned()
            .unwrap_or_default();
        match groups.iter_mut().find(|(known, _)| *known == zone) {
            Some((_, list)) => list.push(name.clone()),
            None => groups.push((zone, vec![name.clone()])),
        }
    }
    groups
}

/// What to do with a name, given its A records
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Keep,
    Create,
    Elsewhere,
}

fn plan(contents: &[String], address: &str) -> Plan {
    if contents.iter().any(|content| content == address) {
        Plan::Keep
    } else if contents.is_empty() {
        Plan::Create
    } else {
        Plan::Elsewhere
    }
}

async fn apply_zone(token: &str, zone: &str, names: &[String], job: &Job) -> (pb::ZoneRecordsOutcome, Vec<String>) {
    let mut outcome = pb::ZoneRecordsOutcome { zone: zone.to_string(), ..Default::default() };
    let failed_all = |mut outcome: pb::ZoneRecordsOutcome, why: String| {
        outcome.failed = names.len() as u32;
        outcome.error = why;
        (outcome, Vec::new())
    };
    if zone.is_empty() {
        return failed_all(outcome, "not under any of the server's domains".to_string());
    }
    let id = match zone_id(token, zone).await {
        Ok(id) => id,
        Err(why) => return failed_all(outcome, why),
    };
    let mut elsewhere = Vec::new();
    for name in names {
        match apply_name(token, &id, name, job).await {
            Ok(Some(Plan::Elsewhere)) => elsewhere.push(name.clone()),
            Ok(Some(_)) => outcome.changed += 1,
            Ok(None) => {}
            Err(_) => outcome.failed += 1,
        }
    }
    (outcome, elsewhere)
}

/// `Some` when changed or deliberately left alone
async fn apply_name(token: &str, zone_id: &str, name: &str, job: &Job) -> Result<Option<Plan>, String> {
    let records = a_records(token, zone_id, name).await?;
    if job.remove {
        let mut removed = false;
        for (id, _) in records.iter().filter(|(_, content)| *content == job.address) {
            call(token, "DELETE", &format!("/zones/{zone_id}/dns_records/{id}"), None).await?;
            removed = true;
        }
        return Ok(removed.then_some(Plan::Create));
    }
    let contents: Vec<String> = records.into_iter().map(|(_, content)| content).collect();
    match plan(&contents, &job.address) {
        Plan::Keep => Ok(None),
        Plan::Elsewhere => Ok(Some(Plan::Elsewhere)),
        Plan::Create => {
            call(token, "POST", &format!("/zones/{zone_id}/dns_records"), Some(record_body(name, &job.address))).await?;
            Ok(Some(Plan::Create))
        }
    }
}

/// A record answered straight, never through Cloudflare's proxy
fn record_body(name: &str, address: &str) -> Value {
    json!({ "type": "A", "name": name, "content": address, "ttl": 1, "proxied": false })
}

async fn zone_id(token: &str, zone: &str) -> Result<String, String> {
    let answer = call(token, "GET", &format!("/zones?name={zone}"), None).await?;
    answer["result"][0]["id"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("no zone named {zone} in this token's account"))
}

async fn a_records(token: &str, zone_id: &str, name: &str) -> Result<Vec<(String, String)>, String> {
    let answer = call(token, "GET", &format!("/zones/{zone_id}/dns_records?type=A&name={name}"), None).await?;
    Ok(records_of(&answer))
}

fn records_of(answer: &Value) -> Vec<(String, String)> {
    answer["result"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|item| Some((item["id"].as_str()?.to_string(), item["content"].as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

async fn call(token: &str, method: &'static str, path: &str, body: Option<Value>) -> Result<Value, String> {
    let request = Request {
        method,
        url: format!("{API}{path}"),
        headers: vec![
            ("Authorization".into(), format!("Bearer {token}")),
            ("Content-Type".into(), "application/json".into()),
        ],
        body: body.map(|value| value.to_string()),
    };
    let answer = http::send(&request).await.map_err(|_| "Cloudflare could not be reached".to_string())?;
    parse_answer(&answer.body)
}

/// Cloudflare's own words when it refuses
fn parse_answer(body: &str) -> Result<Value, String> {
    let value: Value = serde_json::from_str(body.trim()).map_err(|_| "unreadable answer from Cloudflare".to_string())?;
    if value["success"].as_bool() == Some(true) {
        return Ok(value);
    }
    let message = value["errors"][0]["message"].as_str().unwrap_or("Cloudflare refused the request");
    Err(message.to_string())
}

/// AdGuard Home and Pi-hole here forget cached answers
pub async fn clear_cache(store: &Arc<Mutex<Store>>) -> bool {
    let adguard = clear_adguard(store).await;
    let pihole = clear_pihole().await;
    adguard || pihole
}

async fn clear_adguard(store: &Arc<Mutex<Store>>) -> bool {
    if !running(adguard::CONTAINER).await {
        return false;
    }
    let dir = adguard_dir().await.unwrap_or_else(|| ADGUARD_DEFAULT_DIR.to_string());
    let Some(auth) = adguard_header(&dir, store) else { return false };
    let request = adguard_request(&auth, "POST", adguard::WEB_UI_PORT, "/control/cache_clear", None);
    matches!(http::send(&request).await, Ok(answer) if answer.ok())
}

async fn clear_pihole() -> bool {
    running(pihole::CONTAINER).await && docker(&["exec", pihole::CONTAINER, "pihole", "reloaddns"]).await.is_some()
}

/// The folder AdGuard keeps its `conf/` in
async fn adguard_dir() -> Option<String> {
    let mounts = docker(&["inspect", "-f", "{{range .Mounts}}{{.Source}}\n{{end}}", adguard::CONTAINER]).await?;
    config_dir(&mounts)
}

fn config_dir(mounts: &str) -> Option<String> {
    mounts.lines().find_map(|line| line.trim().strip_suffix("/conf")).map(str::to_string)
}

async fn running(container: &str) -> bool {
    docker(&["inspect", "-f", "{{.State.Running}}", container]).await.is_some_and(|out| out.trim() == "true")
}

async fn docker(args: &[&str]) -> Option<String> {
    let output = tokio::process::Command::new("docker").args(args).output().await.ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(address: &str, token: &str) -> pb::PublishServiceRecordsRequest {
        pb::PublishServiceRecordsRequest {
            zones: vec!["example.net".into(), "example.org".into()],
            names: vec!["Home.Example.NET".into()],
            address: address.into(),
            token: token.into(),
            remove: false,
        }
    }

    #[test]
    fn a_request_is_checked_and_normalised() {
        let job = Job::checked(&request("203.0.113.40", "")).unwrap();
        assert_eq!(job.names, vec!["home.example.net"]);
        assert_eq!(job.new_token, None);
        assert!(Job::checked(&request("2001:db8::1", "")).is_err(), "an A record holds IPv4 only");
        assert!(Job::checked(&request("203.0.113.40", "short")).is_err());
        assert!(Job::checked(&request("203.0.113.40", "abc'; rm -rf /; echo 'abcdefgh")).is_err());
    }

    #[test]
    fn each_name_goes_to_the_longest_zone_it_is_under() {
        let zones = vec!["example.net".to_string(), "lab.example.net".to_string(), "example.org".to_string()];
        let names: Vec<String> =
            ["home.example.net", "box.lab.example.net", "home.example.org", "stray.example.com"].map(String::from).into();
        let groups = grouped(&zones, &names);
        assert_eq!(groups[0], ("example.net".to_string(), vec!["home.example.net".to_string()]));
        assert_eq!(groups[1], ("lab.example.net".to_string(), vec!["box.lab.example.net".to_string()]));
        assert_eq!(groups[2], ("example.org".to_string(), vec!["home.example.org".to_string()]));
        assert_eq!(groups[3], (String::new(), vec!["stray.example.com".to_string()]));
    }

    #[test]
    fn a_name_pointing_elsewhere_is_left_alone() {
        assert_eq!(plan(&[], "203.0.113.40"), Plan::Create);
        assert_eq!(plan(&["203.0.113.40".into()], "203.0.113.40"), Plan::Keep);
        assert_eq!(plan(&["198.51.100.7".into()], "203.0.113.40"), Plan::Elsewhere);
    }

    #[test]
    fn the_record_is_never_proxied() {
        let body = record_body("home.example.net", "203.0.113.40");
        assert_eq!(body["proxied"], json!(false));
        assert_eq!(body["type"], json!("A"));
    }

    #[test]
    fn cloudflare_refusals_carry_its_message() {
        let ok = parse_answer(r#"{"success":true,"result":[{"id":"r1","content":"203.0.113.40"}]}"#).unwrap();
        assert_eq!(records_of(&ok), vec![("r1".to_string(), "203.0.113.40".to_string())]);
        let refused = parse_answer(r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#);
        assert_eq!(refused.unwrap_err(), "Authentication error");
        assert!(parse_answer("<html>").is_err());
    }

    #[test]
    fn the_kept_token_is_read_back() {
        assert_eq!(saved_token("DNS_TOKEN='abcdefghijklmnopqrstuv'\n").as_deref(), Some("abcdefghijklmnopqrstuv"));
        assert_eq!(saved_token("DNS_TOKEN=''\n"), None);
    }

    #[test]
    fn the_adguard_folder_comes_from_its_conf_mount() {
        let mounts = "/srv/adguard/work\n/srv/adguard/conf\n";
        assert_eq!(config_dir(mounts).as_deref(), Some("/srv/adguard"));
        assert_eq!(config_dir("/elsewhere\n"), None);
    }
}
