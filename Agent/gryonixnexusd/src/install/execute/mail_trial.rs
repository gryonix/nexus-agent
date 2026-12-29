//! The trial install of docker-mailserver, Mailu and mailcow, and the move onto the public ports and back

use super::*;
use crate::install::mail::stalwart::PlanFile;

/// The plan's file inside the service directory
pub const FILE: &str = ".staging.json";

/// What going live needs, saved when the trial is installed
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TrialPlan {
    pub label: String,
    pub directory: String,
    pub trial_compose: String,
    pub final_compose: String,
    pub trial_settings: Vec<(String, String)>,
    pub final_settings: Vec<(String, String)>,
    pub conf_path: String,
    pub caddy_names: Vec<String>,
    pub caddy_site: String,
    pub domains: Vec<String>,
    pub files: Vec<PlanFile>,
    pub cert_sync_script: String,
    pub cert_sync_unit: String,
}

pub fn imap_port(label: &str) -> Option<u16> {
    match label {
        "stalwart" => Some(stalwart::STAGING_IMAP_PORT),
        "docker-mailserver" => Some(dms::STAGING_IMAP_PORT),
        "mailu" => Some(mailu::STAGING_IMAP_PORT),
        "mailcow" => Some(mailcow::STAGING_IMAP_PORT),
        _ => None,
    }
}

fn plan_files(files: Vec<ManagedFile>) -> Vec<PlanFile> {
    files
        .into_iter()
        .map(|file| PlanFile { path: file.path.to_string_lossy().into_owned(), contents: file.contents, mode: file.mode })
        .collect()
}

pub fn plan_for(label: &str, input: &Input) -> Option<TrialPlan> {
    let empty = TrialPlan {
        label: label.to_string(),
        directory: String::new(),
        trial_compose: String::new(),
        final_compose: String::new(),
        trial_settings: Vec::new(),
        final_settings: Vec::new(),
        conf_path: String::new(),
        caddy_names: Vec::new(),
        caddy_site: String::new(),
        domains: Vec::new(),
        files: Vec::new(),
        cert_sync_script: String::new(),
        cert_sync_unit: String::new(),
    };
    Some(match label {
        "docker-mailserver" => TrialPlan {
            directory: input.docker_mailserver_path.clone(),
            trial_compose: dms::staging_compose_contents(input),
            final_compose: dms::compose_contents(input),
            caddy_names: dms::caddy_site_names(input),
            caddy_site: dms::caddy_site(input),
            files: plan_files(cert_sync_files(input)),
            cert_sync_script: dms::CERT_SYNC_SCRIPT_PATH.to_string(),
            cert_sync_unit: dms::CERT_SYNC_UNIT.to_string(),
            ..empty
        },
        "mailu" => TrialPlan {
            directory: input.mailu_path.clone(),
            trial_compose: mailu::staging_compose_contents(input),
            final_compose: mailu::compose_contents(input),
            caddy_names: mailu::caddy_site_names(input),
            caddy_site: mailu::caddy_site(input),
            files: plan_files(mailu_cert_sync_files(input)),
            cert_sync_script: mailu::CERT_SYNC_SCRIPT_PATH.to_string(),
            cert_sync_unit: mailu::CERT_SYNC_UNIT.to_string(),
            ..empty
        },
        "mailcow" => TrialPlan {
            directory: input.mailcow_path.clone(),
            trial_settings: mailcow::staging_port_settings(),
            final_settings: mailcow::public_port_settings(),
            conf_path: mailcow::mailcow_conf_path(input),
            caddy_names: mailcow::caddy_site_names(input),
            caddy_site: mailcow::caddy_site(input),
            domains: mailcow::mail_domains(input),
            files: plan_files(mailcow_cert_sync_files(input)),
            cert_sync_script: mailcow::CERT_SYNC_SCRIPT_PATH.to_string(),
            cert_sync_unit: mailcow::CERT_SYNC_UNIT.to_string(),
            ..empty
        },
        _ => return None,
    })
}

pub fn save_plan(plan: &TrialPlan) -> Result<(), String> {
    let text = serde_json::to_string_pretty(plan).map_err(|err| format!("could not describe the trial install: {err}"))?;
    crate::util::write_file_atomic(&Path::new(&plan.directory).join(FILE), text.as_bytes(), 0o600)
        .map_err(|err| format!("could not save the trial install's plan: {err}"))
}

pub fn read_plan(directory: &Path) -> Option<TrialPlan> {
    let text = std::fs::read_to_string(directory.join(FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Whether this host holds a trial of the engine
pub fn is_trial(label: &str, directory: &Path) -> bool {
    match label {
        "stalwart" => read_stalwart_plan(directory).is_some(),
        _ => read_plan(directory).is_some_and(|plan| plan.label == label),
    }
}

fn project_of(label: &str) -> Option<&'static str> {
    match label {
        "docker-mailserver" => Some(dms::COMPOSE_PROJECT),
        "mailu" => Some(mailu::COMPOSE_PROJECT),
        "mailcow" => None,
        _ => None,
    }
}

fn firewall_label(label: &str) -> &'static str {
    match label {
        "docker-mailserver" => DMS_FIREWALL_LABEL,
        "mailu" => MAILU_FIREWALL_LABEL,
        "mailcow" => MAILCOW_FIREWALL_LABEL,
        _ => STALWART_FIREWALL_LABEL,
    }
}

fn public_ports(label: &str) -> Vec<firewall::Port> {
    match label {
        "docker-mailserver" => mail_firewall_ports(&dms::firewall_ports()),
        "mailu" => mail_firewall_ports(&mailu::firewall_ports()),
        "mailcow" => mail_firewall_ports(&mailcow::firewall_ports()),
        _ => Vec::new(),
    }
}

async fn bring_up(plan: &TrialPlan, sink: &EventSink) -> Result<(), String> {
    let dir = PathBuf::from(&plan.directory);
    match project_of(&plan.label) {
        Some(project) => compose_up(project, &dir, sink).await,
        None => run_mailcow_compose_retrying(&dir, &["compose".to_string(), "up".to_string(), "-d".to_string()], 2, sink).await,
    }
}

fn apply_compose(plan: &TrialPlan, text: &str) -> Result<(), String> {
    write_managed_text(&Path::new(&plan.directory).join("docker-compose.yml"), text.to_string())
        .map_err(|err| format!("could not write the compose file: {err}"))
}

fn apply_settings(plan: &TrialPlan, settings: &[(String, String)]) -> Result<(), String> {
    let path = Path::new(&plan.conf_path);
    let conf = std::fs::read_to_string(path).map_err(|err| format!("could not read {}: {err}", path.display()))?;
    let patched = mailcow::apply_settings(&conf, settings);
    if patched != conf {
        std::fs::write(path, patched).map_err(|err| format!("could not write {}: {err}", path.display()))?;
    }
    Ok(())
}

pub async fn go_live(plan: &TrialPlan) -> Result<(), String> {
    let sink = EventSink::detached();
    if plan.label == "mailcow" {
        apply_settings(plan, &plan.final_settings)?;
    } else {
        apply_compose(plan, &plan.final_compose)?;
    }
    bring_up(plan, &sink).await?;
    open_mail_firewall_ports_raw(&plan.label, &sink).await?;
    let files: Vec<ManagedFile> =
        plan.files.iter().map(|file| ManagedFile { path: PathBuf::from(&file.path), contents: file.contents.clone(), mode: file.mode }).collect();
    install_cert_sync_unit(&files, &plan.cert_sync_script, &plan.cert_sync_unit, &sink).await?;
    write_caddy_site(&plan.caddy_names, &plan.caddy_site)?;
    if plan.label == "mailcow" {
        write_autoconfig_site(&plan.domains).await?;
    }
    reload_caddy(&sink).await
}

async fn open_mail_firewall_ports_raw(label: &str, sink: &EventSink) -> Result<(), String> {
    let text = firewall_step_text(firewall::apply_service_ports(firewall_label(label), &public_ports(label)).await)?;
    let _ = sink.step(text).await;
    Ok(())
}

pub async fn back_to_trial(plan: &TrialPlan) -> Result<(), String> {
    let sink = EventSink::detached();
    firewall::apply_service_ports(firewall_label(&plan.label), &[]).await?;
    let _ = run_quiet(&systemctl_bin(), &["disable", "--now", &format!("{}.timer", plan.cert_sync_unit)]).await;
    forget_service_sites(&plan.label).await?;
    if plan.label == "mailcow" {
        apply_settings(plan, &plan.trial_settings)?;
    } else {
        apply_compose(plan, &plan.trial_compose)?;
    }
    bring_up(plan, &sink).await
}

pub async fn finish_trial(plan: &TrialPlan, sink: &EventSink) -> Result<(), String> {
    save_plan(plan)?;
    let _ = sink.step(format!("{} runs as a trial: no public ports and no web address until the migration is finished", plan.label)).await;
    Ok(())
}

/// The certificate-sync unit an engine installs
pub fn cert_sync_unit_of(label: &str) -> Option<&'static str> {
    match label {
        "docker-mailserver" => Some(dms::CERT_SYNC_UNIT),
        "mailu" => Some(mailu::CERT_SYNC_UNIT),
        "mailcow" => Some(mailcow::CERT_SYNC_UNIT),
        "stalwart" => Some(stalwart::CERT_SYNC_UNIT),
        _ => None,
    }
}

pub async fn set_cert_sync(label: &str, on: bool) {
    let Some(unit) = cert_sync_unit_of(label) else { return };
    let timer = format!("{unit}.timer");
    let _ = if on {
        run_quiet(&systemctl_bin(), &["enable", "--now", &timer]).await
    } else {
        run_quiet(&systemctl_bin(), &["disable", "--now", &timer]).await
    };
}

/// The trial of any engine takes the public ports
pub async fn go_live_of(label: &str, directory: &Path) -> Result<(), String> {
    if label == "stalwart" {
        let plan = read_stalwart_plan(directory).ok_or("the trial's plan for going live is missing")?;
        return stalwart_go_live(&plan).await;
    }
    let plan = read_plan(directory).filter(|plan| plan.label == label).ok_or("the trial's plan for going live is missing")?;
    go_live(&plan).await
}

pub async fn back_to_trial_of(label: &str, directory: &Path) -> Result<(), String> {
    if label == "stalwart" {
        let plan = read_stalwart_plan(directory).ok_or("the trial's plan is missing")?;
        return stalwart_back_to_trial(&plan).await;
    }
    let plan = read_plan(directory).filter(|plan| plan.label == label).ok_or("the trial's plan is missing")?;
    back_to_trial(&plan).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> Input {
        Input { domain: "example.com".to_string(), ..Input::default() }
    }

    #[test]
    fn every_engine_but_stalwart_has_a_plan_and_a_trial_port() {
        for label in ["docker-mailserver", "mailu", "mailcow"] {
            assert!(plan_for(label, &input()).is_some(), "{label}");
            assert!(imap_port(label).is_some(), "{label}");
        }
        assert!(plan_for("vaultwarden", &input()).is_none());
        assert_eq!(imap_port("stalwart"), Some(8993));
    }

    #[test]
    fn the_trial_ports_are_all_different() {
        let mut ports: Vec<u16> = ["stalwart", "docker-mailserver", "mailu", "mailcow"].iter().filter_map(|label| imap_port(label)).collect();
        ports.sort();
        ports.dedup();
        assert_eq!(ports.len(), 4);
    }

    #[test]
    fn a_dms_trial_publishes_only_imaps_on_loopback() {
        let plan = plan_for("docker-mailserver", &input()).unwrap();
        assert!(plan.trial_compose.contains("\"127.0.0.1:8994:993\""));
        for port in ["25:25", "143:143", "465:465", "587:587", "\"993:993\"", "4190:4190"] {
            assert!(!plan.trial_compose.contains(port), "{port}");
            assert!(plan.final_compose.contains(port.trim_matches('"')), "{port}");
        }
    }

    #[test]
    fn a_mailu_trial_publishes_only_imaps_on_loopback() {
        let plan = plan_for("mailu", &input()).unwrap();
        assert!(plan.trial_compose.contains("\"127.0.0.1:8995:993\""));
        for port in ["\"25:25\"", "\"465:465\"", "\"993:993\"", "\"4190:4190\""] {
            assert!(!plan.trial_compose.contains(port), "{port}");
            assert!(plan.final_compose.contains(port), "{port}");
        }
        assert!(plan.trial_compose.contains("127.0.0.1:8085:80"), "the web address stays on loopback");
    }

    #[test]
    fn a_mailcow_trial_binds_every_mail_port_to_loopback() {
        let plan = plan_for("mailcow", &input()).unwrap();
        assert!(plan.trial_settings.iter().all(|(_, value)| value.starts_with("127.0.0.1:")));
        assert!(plan.trial_settings.contains(&("IMAPS_PORT".to_string(), "127.0.0.1:8996".to_string())));
        assert!(plan.final_settings.contains(&("IMAPS_PORT".to_string(), "993".to_string())));
        assert_eq!(plan.trial_settings.len(), plan.final_settings.len());
    }

    #[test]
    fn the_plan_survives_a_round_trip() {
        let plan = plan_for("mailu", &input()).unwrap();
        let text = serde_json::to_string(&plan).unwrap();
        assert_eq!(serde_json::from_str::<TrialPlan>(&text).unwrap(), plan);
    }
}
