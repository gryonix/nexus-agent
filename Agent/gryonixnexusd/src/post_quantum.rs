//! Quantum-safe key exchange on this server's own channels: the web server and OpenVPN

use std::path::{Path, PathBuf};

use hyper::StatusCode;

use crate::api::{connect_error, Codec, Resp};
use crate::pb;

pub const SNIPPET_PATH: &str = "/etc/caddy/gryonixnexus-quantum.caddy";
const OFF_PATH: &str = "/etc/gryonixnexus/post-quantum-off";
const CLASSICAL_CURVES: &str = "x25519 secp256r1 secp384r1";
const OPENVPN_QUANTUM: &str = "X25519MLKEM768:X25519:prime256v1";
const OPENVPN_CLASSICAL: &str = "X25519:prime256v1";
const OPENVPN_CONTAINER: &str = "openvpn";
const CHANNELS: [&str; 2] = ["https", "openvpn"];

fn off_path() -> PathBuf {
    PathBuf::from(std::env::var("GRYONIXNEXUSD_POST_QUANTUM_OFF").unwrap_or_else(|_| OFF_PATH.to_string()))
}

fn snippet_path() -> PathBuf {
    PathBuf::from(std::env::var("GRYONIXNEXUSD_QUANTUM_SNIPPET").unwrap_or_else(|_| SNIPPET_PATH.to_string()))
}

fn off_channels() -> Vec<String> {
    let text = std::fs::read_to_string(off_path()).unwrap_or_default();
    text.lines().map(str::trim).filter(|l| CHANNELS.contains(l)).map(str::to_string).collect()
}

pub fn is_on(channel: &str) -> bool {
    !off_channels().iter().any(|c| c == channel)
}

fn remember(channel: &str, on: bool) -> Result<(), String> {
    let mut off: Vec<String> = off_channels().into_iter().filter(|c| c != channel).collect();
    if !on {
        off.push(channel.to_string());
    }
    let path = off_path();
    if off.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(format!("could not remove {}: {err}", path.display())),
            _ => Ok(()),
        };
    }
    std::fs::write(&path, off.join("\n") + "\n").map_err(|err| format!("could not write {}: {err}", path.display()))
}

/// What every HTTPS site imports; empty keeps Caddy's hybrid default
pub fn snippet(on: bool) -> String {
    let head = "# Managed by gryonixNexus: quantum-safe key exchange for HTTPS.\n";
    if on {
        return format!("{head}# On: Caddy offers X25519MLKEM768 first.\n");
    }
    format!("{head}tls {{\n\tcurves {CLASSICAL_CURVES}\n}}\n")
}

fn import_line() -> String {
    format!("import {}", snippet_path().display())
}

/// Whether a top-level block is an HTTPS site
fn is_https_site(block: &str) -> bool {
    let header = block.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("");
    let Some(names) = header.strip_suffix('{').map(str::trim) else { return false };
    let names: Vec<&str> = names.split([',', ' ']).filter(|n| !n.is_empty()).collect();
    !names.is_empty()
        && names.iter().all(|n| !n.starts_with('(') && !n.starts_with(':') && !n.starts_with("http://") && *n != "import")
}

/// One site with the import right under its header
fn with_site_import(block: &str, line: &str) -> String {
    if block.lines().any(|l| l.trim() == line) {
        return block.to_string();
    }
    let mut out = Vec::new();
    let mut done = false;
    for l in block.lines() {
        out.push(l.to_string());
        if !done && l.trim_end().ends_with('{') && !l.trim_start().starts_with('#') {
            out.push(format!("    {line}"));
            done = true;
        }
    }
    out.join("\n")
}

/// The Caddyfile with every HTTPS site importing the snippet
pub fn with_imports(caddyfile: &str) -> String {
    let line = import_line();
    let blocks = crate::install::caddy::top_level_blocks(caddyfile);
    let mut changed = false;
    let rebuilt: Vec<String> = blocks
        .iter()
        .map(|block| {
            if !is_https_site(block) {
                return block.to_string();
            }
            let new = with_site_import(block, &line);
            changed |= new != *block;
            new
        })
        .collect();
    if changed { rebuilt.join("\n\n") } else { caddyfile.to_string() }
}

/// Matches the snippet and imports; true if Caddy must reload
pub fn write_files(caddyfile_path: &str) -> Result<bool, String> {
    let wanted = snippet(is_on("https"));
    let path = snippet_path();
    let mut changed = false;
    if std::fs::read_to_string(&path).ok().as_deref() != Some(wanted.as_str()) {
        std::fs::write(&path, &wanted).map_err(|err| format!("could not write {}: {err}", path.display()))?;
        changed = true;
    }
    let caddyfile = std::fs::read_to_string(caddyfile_path).unwrap_or_default();
    let imported = with_imports(&caddyfile);
    if !caddyfile.is_empty() && imported != caddyfile {
        std::fs::write(caddyfile_path, imported).map_err(|err| format!("could not write {caddyfile_path}: {err}"))?;
        changed = true;
    }
    Ok(changed)
}

/// The OpenVPN `tls-groups` value for this setting
pub fn openvpn_groups(on: bool) -> &'static str {
    if on { OPENVPN_QUANTUM } else { OPENVPN_CLASSICAL }
}

/// The server config with its key-exchange groups set
pub fn openvpn_conf_with(conf: &str, on: bool) -> String {
    let wanted = format!("tls-groups {}", openvpn_groups(on));
    let mut out = Vec::new();
    let mut placed = false;
    for line in conf.lines() {
        let word = line.split_whitespace().next().unwrap_or("");
        if word == "tls-groups" || word == "ecdh-curve" {
            if !placed {
                out.push(wanted.clone());
                placed = true;
            }
            continue;
        }
        out.push(line.to_string());
    }
    if !placed {
        out.push(wanted);
    }
    out.join("\n") + "\n"
}

/// Whether the config offers the hybrid group
fn openvpn_conf_is_quantum(conf: &str) -> bool {
    conf.lines().any(|l| l.split_whitespace().next() == Some("tls-groups") && l.contains("MLKEM"))
}

#[derive(serde::Deserialize)]
struct Mount {
    #[serde(rename = "Source", default)]
    source: String,
    #[serde(rename = "Destination", default)]
    destination: String,
}

async fn openvpn_conf_path() -> Option<PathBuf> {
    let output = tokio::process::Command::new("docker")
        .args(["inspect", "--format", "{{json .Mounts}}", OPENVPN_CONTAINER])
        .output()
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mounts: Vec<Mount> = serde_json::from_slice(&output.stdout).ok()?;
    let dir = mounts.into_iter().find(|m| m.destination == "/etc/openvpn" && !m.source.is_empty())?.source;
    Some(Path::new(&dir).join("server.conf")).filter(|p| p.is_file())
}

async fn set_openvpn(on: bool) -> Result<(), String> {
    let Some(path) = openvpn_conf_path().await else {
        return Ok(());
    };
    let conf = std::fs::read_to_string(&path).map_err(|err| format!("could not read {}: {err}", path.display()))?;
    let changed = openvpn_conf_with(&conf, on);
    if changed == conf {
        return Ok(());
    }
    std::fs::write(&path, changed).map_err(|err| format!("could not write {}: {err}", path.display()))?;
    let restarted = tokio::process::Command::new("docker").args(["restart", OPENVPN_CONTAINER]).output().await;
    match restarted {
        Ok(out) if out.status.success() => Ok(()),
        _ => {
            let _ = std::fs::write(&path, conf);
            let _ = tokio::process::Command::new("docker").args(["restart", OPENVPN_CONTAINER]).output().await;
            Err("OpenVPN did not restart with the new key exchange, so the old one stays".to_string())
        }
    }
}

async fn set_https(on: bool) -> Result<(), String> {
    let caddyfile = crate::install::execute::CADDYFILE_PATH;
    if !Path::new(caddyfile).exists() {
        return Ok(());
    }
    let path = snippet_path();
    let before = std::fs::read_to_string(&path).ok();
    std::fs::write(&path, snippet(on)).map_err(|err| format!("could not write {}: {err}", path.display()))?;
    let done = crate::install::execute::apply_caddyfile_edit(|text| Ok(with_imports(text))).await;
    if done.is_err() {
        match before {
            Some(text) => drop(std::fs::write(&path, text)),
            None => drop(std::fs::remove_file(&path)),
        }
    }
    done
}

pub async fn state() -> pb::PostQuantumState {
    let conf = match openvpn_conf_path().await {
        Some(path) => std::fs::read_to_string(path).ok(),
        None => None,
    };
    pb::PostQuantumState {
        https: is_on("https"),
        openvpn: conf.as_deref().is_some_and(openvpn_conf_is_quantum),
        openvpn_installed: conf.is_some(),
    }
}

async fn apply(req: &pb::SetPostQuantumRequest) -> Result<(), String> {
    let channel = req.channel.trim();
    if !CHANNELS.contains(&channel) {
        return Err(format!("unknown channel '{channel}'"));
    }
    let was = is_on(channel);
    remember(channel, req.on)?;
    let done = if channel == "https" { set_https(req.on).await } else { set_openvpn(req.on).await };
    if done.is_err() {
        let _ = remember(channel, was);
    }
    done
}

pub async fn get_post_quantum(codec: Codec, _req: pb::GetPostQuantumRequest) -> Resp {
    reply(codec, &state().await)
}

pub async fn set_post_quantum(codec: Codec, req: pb::SetPostQuantumRequest) -> Resp {
    if !CHANNELS.contains(&req.channel.trim()) {
        return connect_error(StatusCode::BAD_REQUEST, "invalid_argument", &format!("unknown channel '{}'", req.channel));
    }
    match apply(&req).await {
        Ok(()) => reply(codec, &state().await),
        Err(why) => connect_error(StatusCode::BAD_REQUEST, "failed_precondition", &why),
    }
}

fn reply<M: prost::Message + serde::Serialize>(codec: Codec, message: &M) -> Resp {
    codec
        .encode(message)
        .unwrap_or_else(|err| connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_https_site_imports_the_snippet_once() {
        let file = "{\n\torder respond before forward_auth\n}\n\n(guard) {\n    respond 403\n}\n\nvault.example.com {\n    reverse_proxy 127.0.0.1:8082\n}\n\nhttp://plain.example.com {\n    respond ok\n}\n\nvault.local, cloud.local {\n    tls internal\n    respond ok\n}";
        let once = with_imports(file);
        let line = import_line();
        assert_eq!(once.matches(&line).count(), 2, "{once}");
        assert!(once.contains(&format!("vault.example.com {{\n    {line}\n")));
        assert!(!once.contains(&format!("plain.example.com {{\n    {line}")));
        assert!(!once.contains(&format!("(guard) {{\n    {line}")));
        assert_eq!(with_imports(&once), once);
    }

    #[test]
    fn the_snippet_names_classical_curves_only_when_off() {
        assert!(!snippet(true).contains("curves"));
        assert!(snippet(false).contains(&format!("curves {CLASSICAL_CURVES}")));
    }

    #[test]
    fn openvpn_groups_replace_the_old_curve_line() {
        let conf = "port 1194\ndh none\necdh-curve prime256v1\ntls-crypt /etc/openvpn/tc.key\n";
        let on = openvpn_conf_with(conf, true);
        assert!(on.contains("tls-groups X25519MLKEM768:X25519:prime256v1\ntls-crypt"), "{on}");
        assert!(!on.contains("ecdh-curve"));
        assert!(openvpn_conf_is_quantum(&on));
        let off = openvpn_conf_with(&on, false);
        assert!(off.contains("tls-groups X25519:prime256v1"));
        assert!(!openvpn_conf_is_quantum(&off));
        assert_eq!(openvpn_conf_with(&on, true), on);
    }

    #[test]
    fn a_channel_turned_off_is_remembered_and_cleared() {
        let dir = std::env::temp_dir().join(format!("pq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("GRYONIXNEXUSD_POST_QUANTUM_OFF", dir.join("off"));
        assert!(is_on("https"));
        remember("https", false).unwrap();
        assert!(!is_on("https") && is_on("openvpn"));
        remember("https", true).unwrap();
        assert!(is_on("https") && !dir.join("off").exists());
        std::env::remove_var("GRYONIXNEXUSD_POST_QUANTUM_OFF");
        let _ = std::fs::remove_dir_all(dir);
    }
}
