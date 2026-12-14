//! Copying the mail of every mailbox: out of the old engine, into the new one

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

use super::state::{self, Stage, State};
use super::Sink;
use crate::install::execute::mail_trial;
use crate::install::firewall;
use crate::{discover, mailbox, pb};

const IMPORTER: &str = include_str!("importer.py");
const EXPORTER: &str = include_str!("exporter.py");
const STALWART_IMAPS_PORT: u16 = 993;
const IMPORTER_IMAGE: &str = "python:3.13-alpine";
const IMAP_HOST: &str = "127.0.0.1";
const EXPORT_ROOT: &str = "/tmp/gxmig";
const EXPORT_TIMEOUT_SECS: u64 = 7200;
const IMPORT_TIMEOUT_SECS: u64 = 21600;
const QUICK_TIMEOUT_SECS: u64 = 120;

// ─────────────────────────── The old engine ───────────────────────────

/// The container that runs Dovecot
async fn dovecot_container(from: &str) -> Result<String, String> {
    let service = discover::service_snapshot(from)
        .await
        .map_err(|err| err.to_string())?
        .ok_or_else(|| format!("{from} is not installed on this server"))?;
    pick_container(from, &service.containers, Role::Dovecot).ok_or_else(|| format!("{from} has no running mail store container"))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Dovecot,
    Intake,
}

/// The container that plays one role in an engine
pub fn pick_container(from: &str, containers: &[pb::Container], role: Role) -> Option<String> {
    let named = |needle: &str| containers.iter().find(|c| c.name.contains(needle) || c.image.to_lowercase().contains(needle));
    let found = match (from, role) {
        ("docker-mailserver", _) => containers.iter().find(|c| c.image.to_lowercase().contains("docker-mailserver")).or_else(|| named("mailserver")),
        ("mailcow", Role::Dovecot) => named("dovecot-mailcow"),
        ("mailcow", Role::Intake) => named("postfix-mailcow"),
        ("mailu", Role::Dovecot) => containers
            .iter()
            .find(|c| c.image.to_lowercase().contains("mailu/dovecot"))
            .or_else(|| containers.iter().find(|c| c.name.contains("imap"))),
        ("mailu", Role::Intake) => containers
            .iter()
            .find(|c| c.image.to_lowercase().contains("mailu/nginx"))
            .or_else(|| containers.iter().find(|c| c.name.contains("front"))),
        _ => None,
    };
    found.map(|c| c.name.clone())
}

/// Where the old engine's mail is read from
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// The container that runs Dovecot; `doveadm backup` writes a Maildir
    Dovecot(String),
    Stalwart,
}

async fn source_of(from: &str) -> Result<Source, String> {
    if from == "stalwart" {
        return Ok(Source::Stalwart);
    }
    Ok(Source::Dovecot(dovecot_container(from).await?))
}

/// Stops the old engine taking in new mail from outside
pub async fn quiesce(from: &str) -> Result<(), String> {
    intake(from, false).await
}

pub async fn unquiesce(from: &str) -> Result<(), String> {
    intake(from, true).await
}

async fn intake(from: &str, open: bool) -> Result<(), String> {
    if from == "stalwart" {
        let label = discover::known_service_id(from).ok_or("the old engine is unknown")?;
        let ports: Vec<firewall::Port> =
            crate::install::execute::mail_engine_ports(label).into_iter().filter(|port| open || port.port != 25).collect();
        return firewall::apply_service_ports(label, &ports).await.map(|_| ());
    }
    let service = discover::service_snapshot(from)
        .await
        .map_err(|err| err.to_string())?
        .ok_or_else(|| format!("{from} is not installed on this server"))?;
    let container = pick_container(from, &service.containers, Role::Intake)
        .ok_or_else(|| format!("{from} has no container that takes in mail"))?;
    let args: Vec<&str> = if from == "docker-mailserver" {
        vec!["exec", &container, "supervisorctl", if open { "start" } else { "stop" }, "postfix"]
    } else {
        vec![if open { "start" } else { "stop" }, &container]
    };
    docker(&args, QUICK_TIMEOUT_SECS).await.map(|_| ())
}

// ─────────────────────────── Copying ───────────────────────────

/// What copying one mailbox found
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub source: u64,
    pub present: u64,
    pub failed: u64,
    pub detail: String,
    pub summary_seen: bool,
    pub short_folders: Vec<String>,
}

impl Outcome {
    pub fn verified(&self) -> bool {
        self.summary_seen && self.failed == 0 && self.short_folders.is_empty()
    }
}

/// Copies every mailbox and records what matched
pub async fn copy_all(sink: &Sink, saved: &mut State) -> Result<(), String> {
    let source = source_of(&saved.from).await?;
    let port = mail_trial::imap_port(&saved.to).ok_or_else(|| format!("{} cannot receive mail from another engine", saved.to))?;
    let work = state::work_dir();
    prepare_work(&work)?;
    sink.step("preparing the copy tool").await;
    docker(&["pull", "-q", IMPORTER_IMAGE], IMPORT_TIMEOUT_SECS).await?;
    if let Source::Dovecot(container) = &source {
        docker(&["exec", "-u", "root", container, "sh", "-c", &format!("mkdir -p {EXPORT_ROOT} && chmod 1777 {EXPORT_ROOT}")], QUICK_TIMEOUT_SECS)
            .await?;
    }

    let total = saved.mailboxes.len();
    for index in 0..total {
        let address = saved.mailboxes[index].address.clone();
        let Some(password) = saved.passwords.iter().find(|entry| entry.address == address).map(|entry| entry.password.clone()) else {
            saved.mailboxes[index].detail = "no password is kept for this mailbox".to_string();
            saved.mailboxes[index].verified = false;
            continue;
        };
        sink.step(format!("copying {address} ({} of {total})", index + 1)).await;
        let outcome = copy_one(sink, &source, &work, &address, &password, port).await;
        let entry = &mut saved.mailboxes[index];
        match outcome {
            Ok(outcome) => {
                entry.source = outcome.source;
                entry.copied = outcome.present;
                entry.verified = outcome.verified();
                entry.detail = outcome.detail;
            }
            Err(why) => {
                entry.verified = false;
                entry.detail = why;
            }
        }
        state::save(saved)?;
    }
    if let Source::Dovecot(container) = &source {
        let _ = docker(&["exec", "-u", "root", container, "rm", "-rf", EXPORT_ROOT], QUICK_TIMEOUT_SECS).await;
    }
    let _ = std::fs::remove_dir_all(&work);

    let all_verified = saved.mailboxes.iter().all(|entry| entry.verified);
    saved.stage = if all_verified { Stage::Copied } else { Stage::Started };
    state::save(saved)?;
    let wrong: Vec<&str> = saved.mailboxes.iter().filter(|entry| !entry.verified).map(|entry| entry.address.as_str()).collect();
    if wrong.is_empty() {
        sink.step("every mailbox matches the old engine").await;
        Ok(())
    } else {
        Err(format!("{} of {total} mailboxes did not match: {}", wrong.len(), wrong.join(", ")))
    }
}

fn prepare_work(work: &Path) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work.join("export")).map_err(|err| format!("could not create {}: {err}", work.display()))?;
    crate::util::write_file_atomic(&work.join("importer.py"), IMPORTER.as_bytes(), 0o644)
        .map_err(|err| format!("could not write the copy tool: {err}"))?;
    crate::util::write_file_atomic(&work.join("exporter.py"), EXPORTER.as_bytes(), 0o644)
        .map_err(|err| format!("could not write the copy tool: {err}"))
}

/// The export, written plain
fn backup_args(container: &str, address: &str, inside: &str) -> Vec<String> {
    let words = [
        "exec", container, "doveadm", "-o", "plugin/zlib_save=", "-o", "plugin/mail_crypt_save_version=0", "-o", "mail_attachment_dir=",
        "backup", "-u", address,
    ];
    let mut args: Vec<String> = words.iter().map(|word| word.to_string()).collect();
    args.push(format!("maildir:{inside}"));
    args
}

async fn copy_one(sink: &Sink, source: &Source, work: &Path, address: &str, password: &str, port: u16) -> Result<Outcome, String> {
    let container = match source {
        Source::Dovecot(container) => container.as_str(),
        Source::Stalwart => {
            let outside = work.join("export").join(address);
            let _ = std::fs::remove_dir_all(&outside);
            export_stalwart(work, address).await?;
            let outcome = import(sink, work, address, password, port).await;
            let _ = std::fs::remove_dir_all(&outside);
            return outcome;
        }
    };
    let inside = format!("{EXPORT_ROOT}/{address}");
    let outside = work.join("export").join(address);
    let _ = docker(&["exec", "-u", "root", container, "rm", "-rf", &inside], QUICK_TIMEOUT_SECS).await;
    let _ = std::fs::remove_dir_all(&outside);

    let backup = backup_args(container, address, &inside);
    docker(&backup.iter().map(String::as_str).collect::<Vec<_>>(), EXPORT_TIMEOUT_SECS)
        .await
        .map_err(|why| format!("the old engine could not read the mailbox: {why}"))?;
    let carried = docker(&["cp", &format!("{container}:{inside}"), &outside.to_string_lossy()], EXPORT_TIMEOUT_SECS).await;
    let _ = docker(&["exec", "-u", "root", container, "rm", "-rf", &inside], QUICK_TIMEOUT_SECS).await;
    carried.map_err(|why| format!("could not carry the mailbox out of the old engine: {why}"))?;

    let outcome = import(sink, work, address, password, port).await;
    let _ = std::fs::remove_dir_all(&outside);
    outcome
}

async fn export_stalwart(work: &Path, address: &str) -> Result<(), String> {
    let (admin, admin_password) =
        mailbox::stalwart_admin_login().await.ok_or("Stalwart has no saved administrator login, so its mail cannot be read")?;
    let config = serde_json::json!({
        "host": IMAP_HOST,
        "port": STALWART_IMAPS_PORT,
        "root": "/export",
        "accounts": [{"user": address, "login": format!("{address}%{admin}"), "password": admin_password, "dir": address}],
    })
    .to_string();
    let export = work.join("export");
    let script = work.join("exporter.py");
    let mut child = tokio::process::Command::new("docker")
        .args(["run", "--rm", "-i", "--network", "host"])
        .arg("-v")
        .arg(format!("{}:/export", export.display()))
        .arg("-v")
        .arg(format!("{}:/exporter.py:ro", script.display()))
        .args([IMPORTER_IMAGE, "python", "/exporter.py"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| format!("could not run the export tool: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(config.as_bytes()).await.map_err(|err| format!("could not start the export tool: {err}"))?;
        stdin.shutdown().await.map_err(|err| format!("could not start the export tool: {err}"))?;
    }
    let output = tokio::time::timeout(Duration::from_secs(EXPORT_TIMEOUT_SECS), child.wait_with_output())
        .await
        .map_err(|_| "reading the mailbox took too long and was stopped".to_string())?
        .map_err(|err| format!("the export tool did not finish: {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let detail = text.lines().rev().find_map(|line| serde_json::from_str::<Value>(line).ok().and_then(|v| v["detail"].as_str().map(str::to_string)));
    let tail = detail.unwrap_or_else(|| String::from_utf8_lossy(&output.stderr).trim().chars().take(200).collect());
    Err(format!("Stalwart could not give the mailbox: {tail}"))
}

async fn import(sink: &Sink, work: &Path, address: &str, password: &str, port: u16) -> Result<Outcome, String> {
    let export = work.join("export");
    let script = work.join("importer.py");
    let config = serde_json::json!({
        "host": IMAP_HOST,
        "port": port,
        "root": "/export",
        "accounts": [{"user": address, "password": password, "dir": address}],
    })
    .to_string();
    let mut child = tokio::process::Command::new("docker")
        .args(["run", "--rm", "-i", "--network", "host"])
        .arg("-v")
        .arg(format!("{}:/export:ro", export.display()))
        .arg("-v")
        .arg(format!("{}:/importer.py:ro", script.display()))
        .args([IMPORTER_IMAGE, "python", "/importer.py"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| format!("could not run the copy tool: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(config.as_bytes()).await.map_err(|err| format!("could not start the copy tool: {err}"))?;
        stdin.shutdown().await.map_err(|err| format!("could not start the copy tool: {err}"))?;
    }
    let mut lines = tokio::io::BufReader::new(child.stdout.take().ok_or("the copy tool has no output")?).lines();
    let mut stderr = child.stderr.take().map(tokio::io::BufReader::new);

    let mut outcome = Outcome::default();
    let reading = async {
        while let Ok(Some(line)) = lines.next_line().await {
            match parse_line(&line) {
                Some(Line::Progress { done, total }) => sink.progress(address, done, total).await,
                Some(other) => absorb(&mut outcome, other),
                None => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(IMPORT_TIMEOUT_SECS), reading)
        .await
        .map_err(|_| "the copy took too long and was stopped".to_string())?;
    let status = child.wait().await.map_err(|err| format!("the copy tool did not finish: {err}"))?;
    if !status.success() || !outcome.summary_seen {
        let mut tail = String::new();
        if let Some(reader) = stderr.as_mut() {
            let mut rest = reader.lines();
            while let Ok(Some(line)) = rest.next_line().await {
                tail = line;
            }
        }
        return Err(format!("the copy tool stopped: {}", tail.chars().take(200).collect::<String>()));
    }
    Ok(outcome)
}

// ─────────────────────────── The copy tool's output ───────────────────────────

#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    Progress { done: u64, total: u64 },
    Folder { folder: String, messages: u64, present: u64 },
    Failure { detail: String },
    Summary { failed: i64 },
}

pub fn parse_line(line: &str) -> Option<Line> {
    let value: Value = serde_json::from_str(line.trim()).ok()?;
    let number = |key: &str| value[key].as_u64().unwrap_or(0);
    Some(match value["kind"].as_str()? {
        "progress" => Line::Progress { done: number("done"), total: number("total") },
        "folder" => Line::Folder {
            folder: value["folder"].as_str().unwrap_or("").to_string(),
            messages: number("messages"),
            present: number("present"),
        },
        "failure" => Line::Failure { detail: value["detail"].as_str().unwrap_or("").to_string() },
        "summary" => {
            let failed = value["accounts"].as_object().map(|accounts| accounts.values().map(|a| a["failed"].as_i64().unwrap_or(0)).sum()).unwrap_or(0);
            Line::Summary { failed }
        }
        _ => return None,
    })
}

pub fn absorb(outcome: &mut Outcome, line: Line) {
    match line {
        Line::Folder { folder, messages, present } => {
            outcome.source += messages;
            outcome.present += present;
            if present < messages {
                outcome.short_folders.push(folder);
            }
        }
        Line::Failure { detail } => {
            if outcome.detail.is_empty() {
                outcome.detail = detail;
            }
        }
        Line::Summary { failed } => {
            outcome.summary_seen = true;
            outcome.failed = failed.unsigned_abs();
        }
        Line::Progress { .. } => {}
    }
    if !outcome.short_folders.is_empty() && outcome.detail.is_empty() {
        outcome.detail = format!("not every message reached: {}", outcome.short_folders.join(", "));
    }
}

// ─────────────────────────── docker ───────────────────────────

/// Runs one docker command and returns its output
async fn docker(args: &[&str], timeout_secs: u64) -> Result<String, String> {
    let run = tokio::process::Command::new("docker").args(args).stdin(Stdio::null()).output();
    let output = tokio::time::timeout(Duration::from_secs(timeout_secs), run)
        .await
        .map_err(|_| format!("docker {} timed out", args.first().copied().unwrap_or("")))?
        .map_err(|err| format!("could not run docker: {err}"))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr.trim();
    let tail: String = detail.chars().rev().take(300).collect::<Vec<_>>().into_iter().rev().collect();
    Err(if tail.is_empty() { "docker failed".to_string() } else { tail })
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_copy_is_written_out_plain() {
        let args = backup_args("dovecot", "a@example.com", "/tmp/gxmig/a@example.com");
        let line = args.join(" ");
        assert!(line.contains("-o plugin/zlib_save= -o plugin/mail_crypt_save_version=0 -o mail_attachment_dir= backup -u a@example.com"), "{line}");
        assert_eq!(args.last().unwrap(), "maildir:/tmp/gxmig/a@example.com");
    }

    use super::*;

    fn container(name: &str, image: &str) -> pb::Container {
        pb::Container { name: name.to_string(), image: image.to_string(), ..Default::default() }
    }

    #[test]
    fn mailcow_roles_are_found_by_name() {
        let all = vec![
            container("mailcowdockerized-postfix-mailcow-1", "ghcr.io/mailcow/postfix:1"),
            container("mailcowdockerized-dovecot-mailcow-1", "ghcr.io/mailcow/dovecot:2"),
            container("mailcowdockerized-nginx-mailcow-1", "nginx"),
        ];
        assert_eq!(pick_container("mailcow", &all, Role::Dovecot).as_deref(), Some("mailcowdockerized-dovecot-mailcow-1"));
        assert_eq!(pick_container("mailcow", &all, Role::Intake).as_deref(), Some("mailcowdockerized-postfix-mailcow-1"));
    }

    #[test]
    fn docker_mailserver_is_one_container_for_both_roles() {
        let all = vec![container("mailserver", "ghcr.io/docker-mailserver/docker-mailserver:15"), container("mailserver-webmail", "roundcube")];
        assert_eq!(pick_container("docker-mailserver", &all, Role::Dovecot).as_deref(), Some("mailserver"));
        assert_eq!(pick_container("docker-mailserver", &all, Role::Intake).as_deref(), Some("mailserver"));
    }

    #[test]
    fn mailu_roles_are_found_by_image_or_name() {
        let all = vec![
            container("mailu-imap-1", "ghcr.io/mailu/dovecot:2024.06"),
            container("mailu-front-1", "ghcr.io/mailu/nginx:2024.06"),
            container("mailu-admin-1", "ghcr.io/mailu/admin:2024.06"),
        ];
        assert_eq!(pick_container("mailu", &all, Role::Dovecot).as_deref(), Some("mailu-imap-1"));
        assert_eq!(pick_container("mailu", &all, Role::Intake).as_deref(), Some("mailu-front-1"));
    }

    #[test]
    fn an_unknown_engine_has_no_container() {
        assert_eq!(pick_container("stalwart", &[container("stalwart", "x")], Role::Dovecot), None);
    }

    #[test]
    fn the_tools_lines_parse() {
        assert_eq!(parse_line(r#"{"kind":"progress","done":3,"total":9}"#), Some(Line::Progress { done: 3, total: 9 }));
        assert_eq!(
            parse_line(r#"{"kind":"folder","folder":"INBOX","messages":4,"present":4}"#),
            Some(Line::Folder { folder: "INBOX".to_string(), messages: 4, present: 4 })
        );
        assert_eq!(parse_line("not json"), None);
        assert_eq!(parse_line(r#"{"kind":"other"}"#), None);
    }

    #[test]
    fn a_complete_copy_is_verified() {
        let mut outcome = Outcome::default();
        absorb(&mut outcome, Line::Folder { folder: "INBOX".to_string(), messages: 5, present: 5 });
        absorb(&mut outcome, Line::Folder { folder: "Sent".to_string(), messages: 2, present: 2 });
        absorb(&mut outcome, Line::Summary { failed: 0 });
        assert!(outcome.verified());
        assert_eq!((outcome.source, outcome.present), (7, 7));
    }

    #[test]
    fn a_short_folder_blocks_the_verdict() {
        let mut outcome = Outcome::default();
        absorb(&mut outcome, Line::Folder { folder: "INBOX".to_string(), messages: 5, present: 4 });
        absorb(&mut outcome, Line::Summary { failed: 0 });
        assert!(!outcome.verified());
        assert!(outcome.detail.contains("INBOX"));
    }

    #[test]
    fn a_failed_message_blocks_the_verdict() {
        let mut outcome = Outcome::default();
        absorb(&mut outcome, Line::Failure { detail: "NO quota".to_string() });
        absorb(&mut outcome, Line::Summary { failed: 1 });
        assert!(!outcome.verified());
        assert_eq!(outcome.detail, "NO quota");
    }

    #[test]
    fn no_summary_means_no_verdict() {
        let mut outcome = Outcome::default();
        absorb(&mut outcome, Line::Folder { folder: "INBOX".to_string(), messages: 1, present: 1 });
        assert!(!outcome.verified());
    }
}
