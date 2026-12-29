//! What a mail migration has done so far, kept on disk between calls

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

const STATE_FILE: &str = "mail-migration.json";
const SITES_FILE: &str = "mail-migration-sites.json";
const WORK_DIR: &str = "mail-migration";

const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
const GROUPS: usize = 4;
const GROUP_LEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Started,
    Copied,
    Finalized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mailbox {
    pub address: String,
    pub source: u64,
    pub copied: u64,
    pub verified: bool,
    pub detail: String,
}

impl Mailbox {
    pub fn new(address: &str) -> Mailbox {
        Mailbox { address: address.to_string(), source: 0, copied: 0, verified: false, detail: String::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Password {
    pub address: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub stage: Stage,
    pub from: String,
    pub to: String,
    pub mailboxes: Vec<Mailbox>,
    pub passwords: Vec<Password>,
    pub passwords_seen: bool,
    pub updated: i64,
    /// The old engine's mail intake is closed
    pub quiesced: bool,
}

fn state_path() -> PathBuf {
    crate::jobs::state_dir().join(STATE_FILE)
}

fn sites_path() -> PathBuf {
    crate::jobs::state_dir().join(SITES_FILE)
}

pub fn work_dir() -> PathBuf {
    crate::jobs::state_dir().join(WORK_DIR)
}

pub fn load() -> Option<State> {
    let text = std::fs::read_to_string(state_path()).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save(state: &mut State) -> Result<(), String> {
    state.updated = now();
    let text = serde_json::to_string_pretty(state).map_err(|err| format!("could not write the migration's state: {err}"))?;
    let path = state_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| format!("could not create {}: {err}", parent.display()))?;
    }
    crate::util::write_file_atomic(&path, text.as_bytes(), 0o600)
        .map_err(|err| format!("could not write {}: {err}", path.display()))
}

pub fn clear() {
    let _ = std::fs::remove_file(state_path());
    let _ = std::fs::remove_file(sites_path());
    let _ = std::fs::remove_dir_all(work_dir());
}

pub fn save_sites(blocks: &[String]) -> Result<(), String> {
    let text = serde_json::to_string(blocks).map_err(|err| err.to_string())?;
    crate::util::write_file_atomic(&sites_path(), text.as_bytes(), 0o600)
        .map_err(|err| format!("could not write {}: {err}", sites_path().display()))
}

pub fn load_sites() -> Vec<String> {
    std::fs::read_to_string(sites_path()).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
}

pub fn serving_engine() -> Option<String> {
    let state = load()?;
    Some(match state.stage {
        Stage::Finalized => state.to,
        Stage::Started | Stage::Copied => state.from,
    })
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// A fresh password like `kd7f-p2xq-m9ta-w4hc`
pub fn new_password() -> Result<String, String> {
    use std::io::Read;
    let mut random = [0u8; GROUPS * GROUP_LEN];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(|err| format!("could not get random bytes for a password: {err}"))?;
    Ok(password_from(&random))
}

fn password_from(random: &[u8]) -> String {
    random
        .chunks(GROUP_LEN)
        .map(|chunk| chunk.iter().map(|byte| ALPHABET[usize::from(*byte) % ALPHABET.len()] as char).collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_is_four_groups_of_four() {
        let password = password_from(&[0u8; GROUPS * GROUP_LEN]);
        assert_eq!(password, "aaaa-aaaa-aaaa-aaaa");
        assert_eq!(password.len(), GROUPS * GROUP_LEN + GROUPS - 1);
    }

    #[test]
    fn a_password_never_holds_a_look_alike() {
        let every: Vec<u8> = (0..=255u8).collect();
        let text = password_from(&every[..GROUPS * GROUP_LEN]);
        assert!(!text.contains(['l', 'o', 'i', '0', '1']));
    }

    #[test]
    fn two_fresh_passwords_differ() {
        assert_ne!(new_password().unwrap(), new_password().unwrap());
    }

    #[test]
    fn the_state_survives_a_round_trip() {
        let state = State {
            stage: Stage::Copied,
            from: "mailcow".to_string(),
            to: "stalwart".to_string(),
            mailboxes: vec![Mailbox::new("a@example.com")],
            passwords: vec![Password { address: "a@example.com".to_string(), password: "x".to_string() }],
            passwords_seen: true,
            updated: 5,
            quiesced: false,
        };
        let text = serde_json::to_string(&state).unwrap();
        assert!(text.contains("\"copied\""));
        assert_eq!(serde_json::from_str::<State>(&text).unwrap(), state);
    }
}
