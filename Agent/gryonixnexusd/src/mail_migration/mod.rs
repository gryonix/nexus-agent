//! Moving the mail of one engine to another on this host

mod copy;
mod state;

use std::time::Duration;

use bytes::Bytes;
use hyper::StatusCode;
use tokio::sync::mpsc::Sender;

use crate::api::{connect_error, envelope, error_trailer, stream_response, Codec, Resp};
use crate::install::execute::mail_trial;
use crate::install::{execute, firewall};
use crate::{discover, mailbox, pb};
use state::{Mailbox, Stage, State};

pub use state::serving_engine;

const ENGINES: [&str; 4] = ["mailcow", "mailu", "docker-mailserver", "stalwart"];

/// One compose project's stop or start
const PROJECT_TIMEOUT_SECS: u64 = 300;
const SETTLE_SECS: u64 = 15;

#[derive(Debug, PartialEq, Eq)]
pub struct Refusal(pub String);

impl Refusal {
    fn response(&self) -> Resp {
        connect_error(StatusCode::UNPROCESSABLE_ENTITY, "failed_precondition", &self.0)
    }
}

// ─────────────────────────── Reading ───────────────────────────

pub async fn get(codec: Codec, _req: pb::GetMailMigrationRequest) -> Resp {
    let state = reconciled().await;
    let message = to_pb(state.as_ref());
    codec
        .encode(&message)
        .unwrap_or_else(|err| connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &err.to_string()))
}

async fn reconciled() -> Option<State> {
    let state = state::load()?;
    let installed = |id: String| async move { matches!(discover::service_snapshot(&id).await, Ok(Some(_))) };
    let gone = match state.stage {
        Stage::Finalized => !installed(state.from.clone()).await,
        _ => !installed(state.to.clone()).await,
    };
    if gone {
        state::clear();
        return None;
    }
    Some(state)
}

pub async fn take_passwords(codec: Codec, _req: pb::TakeMailMigrationPasswordsRequest) -> Resp {
    let Some(mut state) = state::load() else {
        return Refusal("there is no mail migration to take passwords from".to_string()).response();
    };
    if state.stage == Stage::Finalized || state.passwords.is_empty() {
        return Refusal("the new passwords are no longer kept on this server".to_string()).response();
    }
    state.passwords_seen = true;
    if let Err(why) = state::save(&mut state) {
        return connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &why);
    }
    let passwords = state
        .passwords
        .iter()
        .map(|saved| pb::MailMigrationPassword { address: saved.address.clone(), password: saved.password.clone() })
        .collect();
    codec
        .encode(&pb::MailMigrationPasswords { passwords })
        .unwrap_or_else(|err| connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &err.to_string()))
}

/// The engine's web admin login
pub async fn engine_admin(codec: Codec, req: pb::GetMailEngineAdminRequest) -> Resp {
    if req.service_id != "stalwart" {
        return Refusal(format!("'{}' has no saved administrator login", truncate(&req.service_id))).response();
    }
    let Some((username, password)) = mailbox::stalwart_admin_login().await else {
        return Refusal("this server has no saved administrator login for Stalwart".to_string()).response();
    };
    codec
        .encode(&pb::MailEngineAdmin { service_id: req.service_id, username, password })
        .unwrap_or_else(|err| connect_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &err.to_string()))
}

fn to_pb(state: Option<&State>) -> pb::MailMigrationState {
    let Some(state) = state else {
        return pb::MailMigrationState { stage: pb::MailMigrationStage::Idle as i32, ..Default::default() };
    };
    pb::MailMigrationState {
        stage: match state.stage {
            Stage::Started => pb::MailMigrationStage::Started,
            Stage::Copied => pb::MailMigrationStage::Copied,
            Stage::Finalized => pb::MailMigrationStage::Finalized,
        } as i32,
        from_service_id: state.from.clone(),
        to_service_id: state.to.clone(),
        mailboxes: state
            .mailboxes
            .iter()
            .map(|mailbox| pb::MailMigrationMailbox {
                address: mailbox.address.clone(),
                source_messages: mailbox.source,
                copied_messages: mailbox.copied,
                verified: mailbox.verified,
                detail: mailbox.detail.clone(),
            })
            .collect(),
        passwords_seen: state.passwords_seen,
        updated_unix: state.updated,
        can_roll_back: state.stage == Stage::Finalized,
    }
}

// ─────────────────────────── Checking a request ───────────────────────────

/// Whether a step may run now
pub fn check_step(step: pb::MailMigrationStep, state: Option<&State>, from: &str, to: &str) -> Result<(), Refusal> {
    use pb::MailMigrationStep as Step;
    let stage = state.map(|state| state.stage);
    match (step, stage) {
        (Step::Unspecified, _) => Err(Refusal("the step is required".to_string())),
        (Step::Start, Some(_)) => Err(Refusal("a mail migration is already under way".to_string())),
        (Step::Start, None) if !ENGINES.contains(&from) => {
            Err(Refusal(format!("mail cannot be moved away from '{}'", truncate(from))))
        }
        (Step::Start, None) if !ENGINES.contains(&to) => {
            Err(Refusal(format!("mail cannot be moved to '{}'", truncate(to))))
        }
        (Step::Start, None) if from == to => Err(Refusal("the old and the new engine are the same".to_string())),
        (Step::Start, None) => Ok(()),
        (_, None) => Err(Refusal("no mail migration has been started".to_string())),
        (Step::Copy, Some(Stage::Started | Stage::Copied)) => Ok(()),
        (Step::Copy, Some(Stage::Finalized)) => Err(Refusal("the migration is already finalized".to_string())),
        (Step::Finalize, Some(Stage::Copied)) => match state {
            Some(state) if !state.passwords_seen => {
                Err(Refusal("show the new passwords to the owner before finalizing".to_string()))
            }
            _ => Ok(()),
        },
        (Step::Finalize, Some(Stage::Started)) => Err(Refusal("copy the mail and check it before finalizing".to_string())),
        (Step::Finalize, Some(Stage::Finalized)) => Err(Refusal("the migration is already finalized".to_string())),
        (Step::Rollback, Some(Stage::Finalized)) => Ok(()),
        (Step::Rollback, Some(_)) => Err(Refusal("the old engine was never switched off".to_string())),
        (Step::Abandon, Some(Stage::Started | Stage::Copied)) => Ok(()),
        (Step::Abandon, Some(Stage::Finalized)) => Err(Refusal("roll back before dropping a finalized migration".to_string())),
    }
}

fn truncate(value: &str) -> String {
    value.chars().take(64).collect()
}

// ─────────────────────────── Running ───────────────────────────

pub async fn run(codec: Codec, req: pb::RunMailMigrationRequest) -> Resp {
    let claim = match crate::jobs::OperationClaim::acquire("mail-migration", "host") {
        Ok(claim) => claim,
        Err(response) => return response,
    };
    let step = pb::MailMigrationStep::try_from(req.step).unwrap_or(pb::MailMigrationStep::Unspecified);
    let current = reconciled().await;
    if let Err(refusal) = check_step(step, current.as_ref(), &req.from_service_id, &req.to_service_id) {
        return refusal.response();
    }

    let json = matches!(codec, Codec::Json);
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(64);
    let subject = match &current {
        Some(state) => state.to.clone(),
        None => req.to_service_id.clone(),
    };
    tokio::spawn(async move {
        let _claim = claim;
        let sink = Sink { tx, codec, journal: crate::jobs::Journal::open(pb::JobKind::Move, &subject) };
        let _ = sink.send(sink.event(pb::ServiceOperationPhase::Started)).await;
        let outcome = match step {
            pb::MailMigrationStep::Start => start(&sink, &req.from_service_id, &req.to_service_id).await,
            pb::MailMigrationStep::Copy => copy_step(&sink).await,
            pb::MailMigrationStep::Finalize => finalize(&sink).await,
            pb::MailMigrationStep::Rollback => rollback(&sink).await,
            pb::MailMigrationStep::Abandon => abandon(&sink).await,
            pb::MailMigrationStep::Unspecified => Err("the step is required".to_string()),
        };
        let mut done = sink.event(pb::ServiceOperationPhase::Completed);
        done.state = Some(to_pb(state::load().as_ref()));
        let _ = sink.send(done).await;
        if let Err(why) = outcome {
            let _ = sink.fail(&why).await;
        }
    });
    stream_response(json, rx)
}

struct Sink {
    tx: Sender<Bytes>,
    codec: Codec,
    journal: Option<crate::jobs::Journal>,
}

impl Sink {
    fn event(&self, phase: pb::ServiceOperationPhase) -> pb::MailMigrationEvent {
        pb::MailMigrationEvent {
            job_id: crate::jobs::id_of(&self.journal),
            phase: phase as i32,
            stream: String::new(),
            text: String::new(),
            mailbox: String::new(),
            done: 0,
            total: 0,
            state: None,
        }
    }

    async fn send(&self, event: pb::MailMigrationEvent) -> Result<(), ()> {
        crate::jobs::tee(&self.journal, event.phase, &event.stream, &event.text);
        let payload = self.codec.encode_payload(&event);
        self.tx.send(envelope(0x00, &payload)).await.map_err(|_| ())
    }

    async fn step(&self, text: impl Into<String>) {
        let mut event = self.event(pb::ServiceOperationPhase::Progress);
        event.stream = "agent".to_string();
        event.text = text.into();
        let _ = self.send(event).await;
    }

    async fn progress(&self, mailbox: &str, done: u64, total: u64) {
        let mut event = self.event(pb::ServiceOperationPhase::Progress);
        event.stream = "copy".to_string();
        event.mailbox = mailbox.to_string();
        event.done = done;
        event.total = total;
        let _ = self.send(event).await;
    }

    async fn fail(&self, message: &str) -> Result<(), ()> {
        crate::jobs::finish(&self.journal, Some(message));
        self.tx.send(error_trailer("internal", message)).await.map_err(|_| ())
    }
}

// ─────────────────────────── START ───────────────────────────

async fn start(sink: &Sink, from: &str, to: &str) -> Result<(), String> {
    let old = mailbox::engine_for(from)
        .await
        .map_err(|failure| failure.describe())?
        .ok_or_else(|| format!("{from} is not installed on this server"))?;
    let new = mailbox::engine_for(to)
        .await
        .map_err(|failure| failure.describe())?
        .ok_or_else(|| format!("{to} is not installed on this server"))?;
    let directory = discover::directory_of_service(to)
        .await
        .map_err(|err| err.to_string())?
        .ok_or_else(|| format!("{to} has no directory on this server"))?;
    if !mail_trial::is_trial(to, &directory) {
        return Err(format!("{to} was not installed as a trial for a migration"));
    }

    sink.step("reading the mailboxes of the old engine").await;
    let found = old.list().await.map_err(|failure| failure.describe())?;
    let mut addresses: Vec<String> = found
        .into_iter()
        .filter(|mailbox| mailbox.manageable)
        .map(|mailbox| mailbox.address.to_lowercase())
        .collect();
    addresses.sort();
    addresses.dedup();
    if addresses.is_empty() {
        return Err("the old engine has no mailboxes to move".to_string());
    }

    let mut domains: Vec<&str> = addresses.iter().filter_map(|address| address.split_once('@').map(|(_, domain)| domain)).collect();
    domains.sort();
    domains.dedup();
    for domain in domains {
        sink.step(format!("adding the domain {domain}")).await;
        new.ensure_domain(domain).await.map_err(|failure| failure.describe())?;
    }

    let existing: Vec<String> = new
        .list()
        .await
        .map_err(|failure| failure.describe())?
        .into_iter()
        .map(|mailbox| mailbox.address.to_lowercase())
        .collect();
    let admin = engine_admin_login(to).await;
    let mut passwords = Vec::new();
    for address in &addresses {
        if let Some(password) = admin_password_for(&admin, address) {
            sink.step(format!("{address} is the new engine's administrator: its password stays")).await;
            passwords.push(state::Password { address: address.clone(), password });
            continue;
        }
        let password = state::new_password()?;
        sink.step(format!("creating the mailbox {address}")).await;
        let outcome = if existing.contains(address) {
            new.set_password(address, &password).await
        } else {
            new.create(address, &password).await
        };
        outcome.map_err(|failure| format!("{address}: {}", failure.describe()))?;
        passwords.push(state::Password { address: address.clone(), password });
    }

    let mut saved = State {
        stage: Stage::Started,
        from: from.to_string(),
        to: to.to_string(),
        mailboxes: addresses.iter().map(|address| Mailbox::new(address)).collect(),
        passwords,
        passwords_seen: false,
        updated: 0,
        quiesced: false,
    };
    state::save(&mut saved)?;
    sink.step(format!("{} mailboxes are ready in the new engine", addresses.len())).await;
    Ok(())
}

// ─────────────────────────── COPY ───────────────────────────

async fn copy_step(sink: &Sink) -> Result<(), String> {
    let mut saved = state::load().ok_or("no mail migration has been started")?;
    if saved.passwords.is_empty() {
        sink.step("choosing new passwords for the mailboxes").await;
        renew_passwords(&mut saved).await?;
    }
    copy::copy_all(sink, &mut saved).await
}

async fn engine_admin_login(engine: &str) -> Option<(String, String)> {
    if engine != "stalwart" {
        return None;
    }
    mailbox::stalwart_admin_login().await
}

fn admin_password_for(admin: &Option<(String, String)>, address: &str) -> Option<String> {
    admin.as_ref().filter(|(user, _)| user.eq_ignore_ascii_case(address)).map(|(_, password)| password.clone())
}

async fn renew_passwords(saved: &mut State) -> Result<(), String> {
    let new = mailbox::engine_for(&saved.to)
        .await
        .map_err(|failure| failure.describe())?
        .ok_or("the new engine is not installed")?;
    let admin = engine_admin_login(&saved.to).await;
    let mut passwords = Vec::new();
    for entry in &saved.mailboxes {
        if let Some(password) = admin_password_for(&admin, &entry.address) {
            passwords.push(state::Password { address: entry.address.clone(), password });
            continue;
        }
        let password = state::new_password()?;
        new.set_password(&entry.address, &password)
            .await
            .map_err(|failure| format!("{}: {}", entry.address, failure.describe()))?;
        passwords.push(state::Password { address: entry.address.clone(), password });
    }
    saved.passwords = passwords;
    saved.passwords_seen = false;
    state::save(saved)
}

// ─────────────────────────── FINALIZE ───────────────────────────

async fn finalize(sink: &Sink) -> Result<(), String> {
    let mut saved = state::load().ok_or("no mail migration has been started")?;
    let directory = discover::directory_of_service(&saved.to)
        .await
        .map_err(|err| err.to_string())?
        .ok_or("the new engine has no directory on this server")?;
    if !mail_trial::is_trial(&saved.to, &directory) {
        return Err("the new engine's plan for going live is missing".to_string());
    }

    sink.step("closing the old engine's mail intake").await;
    copy::quiesce(&saved.from).await?;
    saved.quiesced = true;
    state::save(&mut saved)?;
    let outcome = switch_over(sink, &mut saved, &directory).await;
    match outcome {
        Ok(()) => Ok(()),
        Err(why) => {
            sink.step(format!("the switch failed ({why}); going back to the old engine")).await;
            if let Err(second) = put_back(sink, &mut saved, &directory, false).await {
                return Err(format!("{why}; going back also failed: {second}"));
            }
            Err(format!("{why}. The old engine is serving mail again."))
        }
    }
}

async fn switch_over(sink: &Sink, saved: &mut State, directory: &std::path::Path) -> Result<(), String> {
    sink.step("copying the last mail").await;
    copy::copy_all(sink, saved).await?;
    if saved.stage != Stage::Copied {
        return Err("some mail did not match after the last copy".to_string());
    }

    for service in [saved.from.clone(), saved.to.clone()] {
        sink.step(format!("backing up {service}")).await;
        crate::backup::backup_and_wait(&service).await.map_err(|why| format!("the backup of {service} failed: {why}"))?;
    }

    let blocks = execute::caddy_blocks_of(&saved.from);
    state::save_sites(&blocks)?;

    sink.step("stopping the old engine").await;
    mail_trial::set_cert_sync(&saved.from, false).await;
    set_projects(&saved.from, "stop").await?;
    let label = discover::known_service_id(&saved.from).ok_or("the old engine is unknown")?;
    firewall::apply_service_ports(label, &[]).await?;
    execute::forget_service_sites(&saved.from).await?;

    sink.step("opening the mail ports and the web address of the new engine").await;
    mail_trial::go_live_of(&saved.to, directory).await?;

    saved.stage = Stage::Finalized;
    saved.passwords.clear();
    saved.quiesced = false;
    state::save(saved)?;
    sink.step("the new engine serves mail now; the old one is stopped and kept").await;
    Ok(())
}

// ─────────────────────────── ROLLBACK ───────────────────────────

async fn rollback(sink: &Sink) -> Result<(), String> {
    let mut saved = state::load().ok_or("no mail migration has been started")?;
    let directory = discover::directory_of_service(&saved.to)
        .await
        .map_err(|err| err.to_string())?
        .ok_or("the new engine has no directory on this server")?;
    put_back(sink, &mut saved, &directory, true).await?;
    sink.step("the old engine serves mail again; mail that reached the new one stays there").await;
    Ok(())
}

async fn put_back(
    sink: &Sink,
    saved: &mut State,
    directory: &std::path::Path,
    was_finalized: bool,
) -> Result<(), String> {
    let mut failures: Vec<String> = Vec::new();
    sink.step("taking the new engine off the public ports").await;
    if let Err(why) = mail_trial::back_to_trial_of(&saved.to, directory).await {
        failures.push(why);
    }
    sink.step("starting the old engine").await;
    if let Err(why) = set_projects(&saved.from, "start").await {
        failures.push(why);
    }
    tokio::time::sleep(Duration::from_secs(SETTLE_SECS)).await;
    if let Err(why) = copy::unquiesce(&saved.from).await {
        failures.push(why);
    }
    mail_trial::set_cert_sync(&saved.from, true).await;
    if let Some(label) = discover::known_service_id(&saved.from) {
        if let Err(why) = firewall::apply_service_ports(label, &execute::mail_engine_ports(label)).await {
            failures.push(why);
        }
    }
    if let Err(why) = execute::restore_caddy_blocks(&state::load_sites()).await {
        failures.push(why);
    }
    saved.quiesced = false;
    if was_finalized {
        saved.stage = Stage::Started;
        saved.passwords.clear();
        saved.passwords_seen = false;
    }
    state::save(saved)?;
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

async fn set_projects(service_id: &str, verb: &str) -> Result<(), String> {
    let projects = discover::projects_of_service(service_id).await.map_err(|err| err.to_string())?;
    if projects.is_empty() {
        return Err(format!("{service_id} has no running containers to {verb}"));
    }
    for project in projects {
        let run = tokio::process::Command::new("docker")
            .args(["compose", "-p", &project, verb])
            .stdin(std::process::Stdio::null())
            .output();
        let output = tokio::time::timeout(Duration::from_secs(PROJECT_TIMEOUT_SECS), run)
            .await
            .map_err(|_| format!("docker compose {verb} for {project} timed out"))?
            .map_err(|err| format!("could not run docker: {err}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("docker compose {verb} for {project} failed: {}", stderr.trim().chars().take(300).collect::<String>()));
        }
    }
    Ok(())
}

// ─────────────────────────── ABANDON ───────────────────────────

async fn abandon(sink: &Sink) -> Result<(), String> {
    let saved = state::load().ok_or("no mail migration has been started")?;
    if saved.quiesced {
        sink.step("starting the old engine's mail intake again").await;
        copy::unquiesce(&saved.from).await?;
    }
    state::clear();
    sink.step("the migration was dropped; the new engine can be removed").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_new_engine_has_an_admin_login_to_read() {
        let req = pb::GetMailEngineAdminRequest { service_id: "mailcow".to_string() };
        let response = engine_admin(Codec::Json, req).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    fn at(stage: Stage, seen: bool) -> State {
        State {
            stage,
            from: "mailcow".to_string(),
            to: "stalwart".to_string(),
            mailboxes: Vec::new(),
            passwords: Vec::new(),
            passwords_seen: seen,
            updated: 0,
            quiesced: false,
        }
    }

    #[test]
    fn a_start_needs_a_known_source_and_the_target() {
        use pb::MailMigrationStep::Start;
        assert!(check_step(Start, None, "mailcow", "stalwart").is_ok());
        assert!(check_step(Start, None, "mailu", "stalwart").is_ok());
        assert!(check_step(Start, None, "docker-mailserver", "stalwart").is_ok());
        assert!(check_step(Start, None, "vaultwarden", "stalwart").is_err());
        assert!(check_step(Start, None, "stalwart", "vaultwarden").is_err());
    }

    #[test]
    fn any_two_different_engines_can_be_moved_between() {
        use pb::MailMigrationStep::Start;
        for from in ENGINES {
            for to in ENGINES {
                let outcome = check_step(Start, None, from, to);
                assert_eq!(outcome.is_ok(), from != to, "{from} -> {to}: {outcome:?}");
            }
        }
    }

    #[test]
    fn the_administrators_mailbox_keeps_its_password() {
        let admin = Some(("Admin@Example.com".to_string(), "secret".to_string()));
        assert_eq!(admin_password_for(&admin, "admin@example.com").as_deref(), Some("secret"));
        assert_eq!(admin_password_for(&admin, "u1@example.com"), None);
        assert_eq!(admin_password_for(&None, "admin@example.com"), None);
    }

    #[test]
    fn a_second_start_is_refused() {
        let running = at(Stage::Started, false);
        assert!(check_step(pb::MailMigrationStep::Start, Some(&running), "mailcow", "stalwart").is_err());
    }

    #[test]
    fn finalizing_needs_a_verified_copy_and_seen_passwords() {
        use pb::MailMigrationStep::Finalize;
        assert!(check_step(Finalize, Some(&at(Stage::Started, true)), "", "").is_err());
        assert!(check_step(Finalize, Some(&at(Stage::Copied, false)), "", "").is_err());
        assert!(check_step(Finalize, Some(&at(Stage::Copied, true)), "", "").is_ok());
        assert!(check_step(Finalize, Some(&at(Stage::Finalized, true)), "", "").is_err());
    }

    #[test]
    fn rollback_only_follows_a_finalize() {
        use pb::MailMigrationStep::Rollback;
        assert!(check_step(Rollback, Some(&at(Stage::Finalized, true)), "", "").is_ok());
        assert!(check_step(Rollback, Some(&at(Stage::Copied, true)), "", "").is_err());
        assert!(check_step(Rollback, None, "", "").is_err());
    }

    #[test]
    fn abandoning_is_only_before_the_switch() {
        use pb::MailMigrationStep::Abandon;
        assert!(check_step(Abandon, Some(&at(Stage::Started, false)), "", "").is_ok());
        assert!(check_step(Abandon, Some(&at(Stage::Copied, false)), "", "").is_ok());
        assert!(check_step(Abandon, Some(&at(Stage::Finalized, true)), "", "").is_err());
    }

    #[test]
    fn copying_works_again_and_again_until_the_switch() {
        use pb::MailMigrationStep::Copy;
        assert!(check_step(Copy, Some(&at(Stage::Started, false)), "", "").is_ok());
        assert!(check_step(Copy, Some(&at(Stage::Copied, true)), "", "").is_ok());
        assert!(check_step(Copy, Some(&at(Stage::Finalized, true)), "", "").is_err());
        assert!(check_step(Copy, None, "", "").is_err());
    }

    #[test]
    fn an_idle_host_reports_idle() {
        let message = to_pb(None);
        assert_eq!(message.stage, pb::MailMigrationStage::Idle as i32);
        assert!(!message.can_roll_back);
    }

    #[test]
    fn only_a_finalized_migration_can_roll_back() {
        assert!(to_pb(Some(&at(Stage::Finalized, true))).can_roll_back);
        assert!(!to_pb(Some(&at(Stage::Copied, true))).can_roll_back);
    }
}
